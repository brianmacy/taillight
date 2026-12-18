//! The user's settings, kept in YAML: see docs/adr/0003-bypass-list.md.

use std::{
    fmt::Write as _,
    fs,
    io::{self, Write as _},
    net::IpAddr,
    path::Path,
};

use serde::Deserialize;

use crate::bypass::{BypassEntry, EntryError, Notice, parse_entry};

/// The most entries the bypass list may have.
pub const MAX_BYPASS: usize = 256;

/// The settings of a new install.
const DEFAULTS: &str = include_str!("../../../config/defaults.yaml");

/// The word in [`Settings::exit_nodes`] for any other exit node that is healthy (ADR 0007).
pub const AUTO: &str = "auto";

/// What happens while an exit node is wanted and none is healthy (ADR 0007).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WhenNoExitNode {
    /// Traffic that would leave through an exit node is dropped; the tailnet and the bypass list still work.
    #[default]
    Block,
    /// Traffic leaves the normal way until an exit node is healthy again.
    Direct,
}

impl WhenNoExitNode {
    /// The word in the settings file.
    pub fn as_str(self) -> &'static str {
        match self {
            WhenNoExitNode::Block => "block",
            WhenNoExitNode::Direct => "direct",
        }
    }
}

/// Whether `auto` moves from a working exit node to a clearly better one (ADR 0007).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AutoSwitch {
    /// Only when this Mac's traffic is quiet, so no busy flow is reset.
    #[default]
    WhenIdle,
    /// Only when the node in use fails.
    Never,
}

impl AutoSwitch {
    /// The word in the settings file.
    pub fn as_str(self) -> &'static str {
        match self {
            AutoSwitch::WhenIdle => "when_idle",
            AutoSwitch::Never => "never",
        }
    }
}

/// What the user has chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The exit nodes in the order they are tried: names or tailnet addresses, and [`AUTO`] for any other.
    /// Empty for none.
    pub exit_nodes: Vec<String>,
    /// What happens while none of them is healthy.
    pub when_no_exit_node: WhenNoExitNode,
    /// Whether `auto` moves to a clearly better node while the one in use works.
    pub auto_switch: AutoSwitch,
    /// Whether other devices' subnet routes are used.
    pub accept_routes: bool,
    /// Whether the tailnet's DNS settings and MagicDNS are used.
    pub accept_dns: bool,
    /// What goes directly while an exit node is on.
    pub bypass: Vec<BypassEntry>,
    /// The DNS servers asked, through the exit node, while one is on and the tailnet names none.
    pub exit_node_resolvers: Vec<IpAddr>,
    /// Log targets whose debug lines go to the system log too, such as
    /// `ts_runtime::path_discoverer`: for finding a fault, not for every day.
    pub debug_log: Vec<String>,
    /// Where files sent to this Mac go (Taildrop), with `~` for the home folder; empty takes none.
    pub taildrop_folder: String,
}

/// The file as written, before it is checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// The setting of earlier versions: one exit node, read as a list of one.
    exit_node: Option<String>,
    exit_nodes: Option<Vec<String>>,
    when_no_exit_node: Option<String>,
    auto_switch: Option<String>,
    accept_routes: Option<bool>,
    accept_dns: Option<bool>,
    bypass: Option<Vec<String>>,
    exit_node_resolvers: Option<Vec<String>>,
    debug_log: Option<Vec<String>>,
    taildrop_folder: Option<String>,
}

/// Why a settings file can't be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}{kind}", line.map(|line| format!("line {line}: ")).unwrap_or_default())]
pub struct SettingsError {
    /// The line, counted from 1, if known.
    pub line: Option<usize>,
    /// What is wrong.
    pub kind: SettingsErrorKind,
}

/// What is wrong with a settings file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SettingsErrorKind {
    /// It is not YAML of the expected shape.
    #[error("{0}")]
    Yaml(String),
    /// A bypass entry was refused.
    #[error(transparent)]
    Entry(#[from] EntryError),
    /// `local` is on the list twice.
    #[error("\"local\" is on the bypass list twice")]
    DuplicateLocal,
    /// The list is too long.
    #[error("the bypass list has {0} entries; at most {MAX_BYPASS} are allowed")]
    TooMany(usize),
    /// An exit node resolver is not an IP address.
    #[error("{0:?} in exit_node_resolvers is not an IP address")]
    Resolver(String),
    /// The list of exit nodes has an empty or repeated entry.
    #[error("exit_nodes: {0}")]
    ExitNodes(String),
    /// `when_no_exit_node` is neither `block` nor `direct`.
    #[error("when_no_exit_node is {0:?}; it must be block or direct")]
    WhenNoExitNode(String),
    /// `auto_switch` is neither `when_idle` nor `never`.
    #[error("auto_switch is {0:?}; it must be when_idle or never")]
    AutoSwitch(String),
    /// Both the old `exit_node` and `exit_nodes` are set.
    #[error("exit_node and exit_nodes are both set; keep exit_nodes")]
    BothExitNodeKeys,
}

/// Why the settings could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The file could not be read.
    #[error("reading the settings: {0}")]
    Io(#[from] io::Error),
    /// The file is not valid.
    #[error("the settings are not valid: {0}")]
    Settings(#[from] SettingsError),
}

impl Settings {
    /// The settings of a new install, from `config/defaults.yaml`.
    pub fn defaults() -> Settings {
        match Self::from_yaml(DEFAULTS) {
            Ok((settings, _)) => settings,
            Err(e) => unreachable!("config/defaults.yaml is checked by a test: {e}"),
        }
    }

    /// Reads and checks settings. A key that is left out takes its default.
    pub fn from_yaml(text: &str) -> Result<(Settings, Vec<Notice>), SettingsError> {
        let file = parse_file(text)?;
        let defaults = parse_file(DEFAULTS)?;
        // The list's lines are those of the text it was read from.
        let (entries, source) = match file.bypass {
            Some(entries) => (entries, text),
            None => (defaults.bypass.unwrap_or_default(), DEFAULTS),
        };
        let error = |kind| SettingsError { line: None, kind };
        let exit_nodes = match (file.exit_node, file.exit_nodes) {
            (Some(_), Some(_)) => return Err(error(SettingsErrorKind::BothExitNodeKeys)),
            (Some(one), None) => vec![one],
            (None, Some(list)) => list,
            (None, None) => defaults.exit_nodes.unwrap_or_default(),
        };
        let when_no_exit_node = match file
            .when_no_exit_node
            .or(defaults.when_no_exit_node)
            .as_deref()
            .map(str::trim)
        {
            None | Some("block") => WhenNoExitNode::Block,
            Some("direct") => WhenNoExitNode::Direct,
            Some(other) => return Err(error(SettingsErrorKind::WhenNoExitNode(other.into()))),
        };
        let auto_switch = match file
            .auto_switch
            .or(defaults.auto_switch)
            .as_deref()
            .map(str::trim)
        {
            None | Some("when_idle") => AutoSwitch::WhenIdle,
            Some("never") => AutoSwitch::Never,
            Some(other) => return Err(error(SettingsErrorKind::AutoSwitch(other.into()))),
        };
        let mut settings = Settings {
            exit_nodes: exit_node_list(exit_nodes).map_err(error)?,
            when_no_exit_node,
            auto_switch,
            accept_routes: file
                .accept_routes
                .or(defaults.accept_routes)
                .unwrap_or(true),
            accept_dns: file.accept_dns.or(defaults.accept_dns).unwrap_or(true),
            taildrop_folder: file
                .taildrop_folder
                .or(defaults.taildrop_folder)
                .unwrap_or_default()
                .trim()
                .to_string(),
            debug_log: file
                .debug_log
                .unwrap_or_default()
                .into_iter()
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect(),
            bypass: Vec::with_capacity(entries.len()),
            exit_node_resolvers: file
                .exit_node_resolvers
                .or(defaults.exit_node_resolvers)
                .unwrap_or_default()
                .iter()
                .map(|r| {
                    r.trim().parse().map_err(|_| SettingsError {
                        line: None,
                        kind: SettingsErrorKind::Resolver(r.clone()),
                    })
                })
                .collect::<Result<_, _>>()?,
        };
        if entries.len() > MAX_BYPASS {
            return Err(SettingsError {
                line: None,
                kind: SettingsErrorKind::TooMany(entries.len()),
            });
        }
        let lines = entry_lines(source);
        let mut notices = Vec::new();
        for (index, written) in entries.iter().enumerate() {
            let line = lines.get(index).copied();
            let (entry, notice) = parse_entry(written).map_err(|e| SettingsError {
                line,
                kind: e.into(),
            })?;
            if entry == BypassEntry::Local && settings.bypass.contains(&entry) {
                return Err(SettingsError {
                    line,
                    kind: SettingsErrorKind::DuplicateLocal,
                });
            }
            if !settings.bypass.contains(&entry) {
                settings.bypass.push(entry);
            }
            notices.extend(notice);
        }
        Ok((settings, notices))
    }

    /// Writes the settings in the layout of `config/defaults.yaml`.
    pub fn to_yaml(&self) -> String {
        let mut out = String::from("# Taillight's settings. See docs/adr/0003-bypass-list.md.\n");
        let nodes: Vec<String> = self.exit_nodes.iter().map(|n| quoted(n)).collect();
        let _ = writeln!(
            out,
            "exit_nodes: [{}]  # names or tailnet addresses, tried in order; auto for any other; empty for none",
            nodes.join(", ")
        );
        let _ = writeln!(
            out,
            "when_no_exit_node: {}  # block or direct, while none of them is healthy",
            self.when_no_exit_node.as_str()
        );
        let _ = writeln!(
            out,
            "auto_switch: {}  # when_idle or never: auto moves to a clearly better node",
            self.auto_switch.as_str()
        );
        let _ = writeln!(
            out,
            "accept_routes: {}  # use other devices' subnet routes",
            self.accept_routes
        );
        let _ = writeln!(
            out,
            "accept_dns: {}  # use the tailnet's DNS settings and MagicDNS",
            self.accept_dns
        );
        let _ = writeln!(
            out,
            "taildrop_folder: {}  # where files sent to this Mac go; \"\" takes none",
            quoted(&self.taildrop_folder)
        );
        if self.bypass.is_empty() {
            out.push_str("bypass: []  # goes directly while an exit node is on\n");
        } else {
            out.push_str("bypass:  # goes directly while an exit node is on\n");
            for entry in &self.bypass {
                let _ = writeln!(out, "  - {}", quoted(&entry.to_string()));
            }
        }
        out.push_str(
            "exit_node_resolvers:  # DNS while an exit node is on and the tailnet names none\n",
        );
        for resolver in &self.exit_node_resolvers {
            let _ = writeln!(out, "  - {}", quoted(&resolver.to_string()));
        }
        if !self.debug_log.is_empty() {
            out.push_str("debug_log:  # log targets that also log debug lines\n");
            for target in &self.debug_log {
                let _ = writeln!(out, "  - {}", quoted(target));
            }
        }
        out
    }

    /// Whether an exit node is wanted.
    pub fn wants_exit_node(&self) -> bool {
        !self.exit_nodes.is_empty()
    }

    /// Reads and checks the settings file.
    pub fn load(path: &Path) -> Result<(Settings, Vec<Notice>), LoadError> {
        let text = fs::read_to_string(path)?;
        Ok(Self::from_yaml(&text)?)
    }

    /// Replaces the settings file in one step: a new file in the same folder, then a rename.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
        let mut temp_name = std::ffi::OsString::from(".");
        temp_name.push(name);
        temp_name.push(format!(".{}.tmp", std::process::id()));
        let temp = path.with_file_name(temp_name);
        let written = (|| {
            let mut file = fs::File::create(&temp)?;
            file.write_all(self.to_yaml().as_bytes())?;
            file.sync_all()?;
            fs::rename(&temp, path)
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temp);
        }
        written
    }
}

/// Reads the file's shape, without checking its values.
fn parse_file(text: &str) -> Result<File, SettingsError> {
    serde_saphyr::from_str(text).map_err(|e| SettingsError {
        line: None,
        kind: SettingsErrorKind::Yaml(e.to_string()),
    })
}

/// Quotes a scalar when YAML would read it otherwise.
fn quoted(text: &str) -> String {
    let plain = !text.is_empty()
        && !text.starts_with([':', '-', '?', '#', '"', '\'', '[', '{', '&', '*', '!'])
        && !text.contains(['#', '"', '\\', '\n', '\t'])
        && !text.contains(": ")
        && text.trim() == text
        && !matches!(text, "true" | "false" | "null" | "~" | "yes" | "no");
    if plain {
        return text.to_owned();
    }
    let mut out = String::from('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The line of each entry of the block list under `bypass:`, counted from 1. For a list written
/// in one line, `[a, b]`, every entry gets that line.
fn entry_lines(text: &str) -> Vec<usize> {
    let mut lines = text.lines().enumerate();
    let Some((key_index, key_line)) =
        lines.find(|(_, line)| line.trim_start().starts_with("bypass:"))
    else {
        return Vec::new();
    };
    let after_key = key_line.trim_start()["bypass:".len()..].trim_start();
    if after_key.starts_with('[') {
        let count = after_key.matches(',').count() + 1;
        return vec![key_index + 1; count];
    }
    lines
        .take_while(|(_, line)| line.is_empty() || line.starts_with([' ', '\t', '-', '#']))
        .filter(|(_, line)| line.trim_start().starts_with('-'))
        .map(|(index, _)| index + 1)
        .collect()
}

/// Trims the entries and checks them: none empty, none twice. An empty string alone, as the old
/// `exit_node: ""`, means none.
fn exit_node_list(list: Vec<String>) -> Result<Vec<String>, SettingsErrorKind> {
    let list: Vec<String> = list.iter().map(|n| n.trim().to_owned()).collect();
    if list.len() == 1 && list[0].is_empty() {
        return Ok(Vec::new());
    }
    let mut seen: Vec<String> = Vec::new();
    for name in &list {
        if name.is_empty() {
            return Err(SettingsErrorKind::ExitNodes("an entry is empty".into()));
        }
        if seen.iter().any(|s| s.eq_ignore_ascii_case(name)) {
            return Err(SettingsErrorKind::ExitNodes(format!(
                "{name:?} is on the list twice"
            )));
        }
        seen.push(name.clone());
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> BypassEntry {
        BypassEntry::Net(text.parse().unwrap())
    }

    #[test]
    fn defaults_are_the_adr_example() {
        assert_eq!(
            Settings::defaults(),
            Settings {
                exit_nodes: vec![],
                when_no_exit_node: WhenNoExitNode::Block,
                auto_switch: AutoSwitch::WhenIdle,
                accept_routes: true,
                accept_dns: true,
                debug_log: vec![],
                taildrop_folder: "~/Downloads".into(),
                bypass: vec![
                    BypassEntry::Local,
                    net("17.0.0.0/8"),
                    net("2620:149::/32"),
                    net("2a01:b740::/32"),
                    net("2403:300::/32"),
                ],
                exit_node_resolvers: vec![
                    "9.9.9.9".parse().unwrap(),
                    "149.112.112.112".parse().unwrap()
                ],
            }
        );
    }

    #[test]
    fn exit_node_resolvers_must_be_addresses() {
        let (settings, _) =
            Settings::from_yaml("exit_node_resolvers: [1.1.1.1, \"2606:4700:4700::1111\"]")
                .unwrap();
        assert_eq!(
            settings.exit_node_resolvers,
            [
                "1.1.1.1".parse::<std::net::IpAddr>().unwrap(),
                "2606:4700:4700::1111".parse().unwrap()
            ]
        );
        let err = Settings::from_yaml("exit_node_resolvers: [dns.quad9.net]").unwrap_err();
        assert_eq!(
            err.kind,
            SettingsErrorKind::Resolver("dns.quad9.net".into())
        );
    }

    #[test]
    fn yaml_round_trips() {
        let mut settings = Settings::defaults();
        assert_eq!(
            Settings::from_yaml(&settings.to_yaml()).unwrap().0,
            settings
        );
        settings.exit_nodes = vec!["a \"strange\" # name: yes".into(), AUTO.into()];
        settings.when_no_exit_node = WhenNoExitNode::Direct;
        settings.auto_switch = AutoSwitch::Never;
        settings.bypass = vec![net("::1/128"), net("10.0.0.0/8")];
        settings.accept_dns = false;
        settings.debug_log = vec!["ts_runtime::path_discoverer".into()];
        assert_eq!(
            Settings::from_yaml(&settings.to_yaml()).unwrap().0,
            settings
        );
        settings.bypass.clear();
        assert_eq!(
            Settings::from_yaml(&settings.to_yaml()).unwrap().0,
            settings
        );
    }

    #[test]
    fn an_error_names_the_line() {
        let text = "exit_node: \"\"\nbypass:\n  - local\n  - 17.0.0.0/8\n  - bogus\n";
        assert_eq!(
            Settings::from_yaml(text),
            Err(SettingsError {
                line: Some(5),
                kind: SettingsErrorKind::Entry(EntryError::NotANetwork("bogus".into())),
            })
        );
        let text = "bypass:\n  # Apple\n  - 17.0.0.0/8\n\n  - 0.0.0.0/0\n";
        assert_eq!(Settings::from_yaml(text).unwrap_err().line, Some(5));
        let text = "bypass: [local, bogus]\n";
        assert_eq!(Settings::from_yaml(text).unwrap_err().line, Some(1));
    }

    #[test]
    fn local_twice_or_too_many() {
        let text = "bypass:\n  - local\n  - local\n";
        assert_eq!(
            Settings::from_yaml(text),
            Err(SettingsError {
                line: Some(3),
                kind: SettingsErrorKind::DuplicateLocal,
            })
        );
        let mut text = String::from("bypass:\n");
        for i in 0..=MAX_BYPASS {
            text.push_str(&format!("  - 10.{}.{}.0/24\n", i / 256, i % 256));
        }
        assert_eq!(
            Settings::from_yaml(&text).unwrap_err().kind,
            SettingsErrorKind::TooMany(257)
        );
    }

    #[test]
    fn missing_keys_take_defaults_unknown_keys_are_errors() {
        let (settings, _) = Settings::from_yaml("exit_node: home\n").unwrap();
        assert_eq!(settings.exit_nodes, ["home"]);
        let (settings, _) = Settings::from_yaml("exit_node: \"\"\n").unwrap();
        assert!(settings.exit_nodes.is_empty());
        assert_eq!(settings.bypass, Settings::defaults().bypass);
        assert!(settings.accept_routes && settings.accept_dns);

        let (settings, _) = Settings::from_yaml("bypass: []\n").unwrap();
        assert!(settings.bypass.is_empty());

        let error = Settings::from_yaml("exit_nodes: home\n").unwrap_err();
        assert!(matches!(error.kind, SettingsErrorKind::Yaml(_)), "{error}");
    }

    #[test]
    fn notices_and_repeats() {
        let (settings, notices) =
            Settings::from_yaml("bypass:\n  - 17.1.2.3/8\n  - 17.0.0.0/8\n").unwrap();
        assert_eq!(settings.bypass, vec![net("17.0.0.0/8")]);
        assert_eq!(notices.len(), 1);
    }

    #[test]
    fn save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.yaml");
        let mut settings = Settings::defaults();
        settings.exit_nodes = vec!["exit".into()];
        settings.save(&path).unwrap();
        assert_eq!(Settings::load(&path).unwrap().0, settings);
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("settings.yaml")]);
    }

    #[test]
    fn a_failed_save_keeps_the_old_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.yaml");
        Settings::defaults().save(&path).unwrap();
        let before = fs::read(&path).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        let mut changed = Settings::defaults();
        changed.exit_nodes = vec!["other".into()];
        let result = changed.save(&path);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(result.is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn loading_a_missing_file_is_an_io_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            Settings::load(&dir.path().join("none.yaml")),
            Err(LoadError::Io(_))
        ));
    }

    #[test]
    fn exit_nodes_in_order_with_auto() {
        let (settings, _) =
            Settings::from_yaml("exit_nodes: [nas, \" mini \", auto]\nwhen_no_exit_node: direct\n")
                .unwrap();
        assert_eq!(settings.exit_nodes, ["nas", "mini", AUTO]);
        assert_eq!(settings.when_no_exit_node, WhenNoExitNode::Direct);
        assert_eq!(settings.auto_switch, AutoSwitch::WhenIdle);
        assert!(settings.wants_exit_node());
        let (never, _) = Settings::from_yaml("auto_switch: never\n").unwrap();
        assert_eq!(never.auto_switch, AutoSwitch::Never);
        assert_eq!(
            Settings::defaults().when_no_exit_node,
            WhenNoExitNode::Block
        );
        assert!(!Settings::defaults().wants_exit_node());
    }

    #[test]
    fn exit_nodes_refused() {
        let kind = |text: &str| Settings::from_yaml(text).unwrap_err().kind;
        assert!(matches!(
            kind("exit_nodes: [nas, NAS]"),
            SettingsErrorKind::ExitNodes(_)
        ));
        assert!(matches!(
            kind("exit_nodes: [nas, \"\"]"),
            SettingsErrorKind::ExitNodes(_)
        ));
        assert!(matches!(
            kind("exit_nodes: [auto, auto]"),
            SettingsErrorKind::ExitNodes(_)
        ));
        assert_eq!(
            kind("exit_node: a\nexit_nodes: [b]"),
            SettingsErrorKind::BothExitNodeKeys
        );
        assert_eq!(
            kind("auto_switch: always"),
            SettingsErrorKind::AutoSwitch("always".into())
        );
        assert_eq!(
            kind("when_no_exit_node: leak"),
            SettingsErrorKind::WhenNoExitNode("leak".into())
        );
    }
}
