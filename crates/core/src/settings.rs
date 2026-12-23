//! The user's settings, kept in YAML: see docs/adr/0003-bypass-list.md.

use std::{io, net::IpAddr};

use crate::{
    bypass::{BypassEntry, EntryError, Notice},
    layer::{self, Layer},
};

/// The most entries the bypass list may have.
pub const MAX_BYPASS: usize = 256;

/// The settings of a new install.
pub(crate) const DEFAULTS: &str = include_str!("../../../config/defaults.yaml");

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
    /// Whether Taillight looks for a new version of itself once a day (ADR 0008). Only the app reads it.
    pub check_for_updates: bool,
    /// Whether it installs one by itself while no exit node is chosen. Only the app reads it.
    pub install_updates: bool,
    /// Whether the tunnel keeps the node's keys in the Keychain, encrypted, rather than in a file (Tailscale's
    /// `EncryptState`). Read when the tunnel starts.
    pub encrypt_state: bool,
    /// Whether the tunnel may check for a captive portal while the exit node can't be reached (ADR 0013).
    pub captive_portal_check: bool,
    /// Whether the user may open a time-limited window to sign in to a captive portal (ADR 0013).
    pub captive_portal_window: bool,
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
    /// The document is of a form that this version does not know.
    #[error("version {0} is newer than this Taillight")]
    Version(u32),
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
        layer::defaults().over(Settings {
            exit_nodes: Vec::new(),
            when_no_exit_node: WhenNoExitNode::default(),
            auto_switch: AutoSwitch::default(),
            accept_routes: true,
            accept_dns: true,
            bypass: Vec::new(),
            exit_node_resolvers: Vec::new(),
            debug_log: Vec::new(),
            taildrop_folder: String::new(),
            check_for_updates: true,
            install_updates: false,
            encrypt_state: true,
            captive_portal_check: true,
            captive_portal_window: true,
        })
    }

    /// Reads and checks settings. A key that is left out takes its default.
    pub fn from_yaml(text: &str) -> Result<(Settings, Vec<Notice>), SettingsError> {
        let (layer, notices) = Layer::from_yaml(text)?;
        let settings = layer.over(Settings::defaults());
        if settings.bypass.len() > MAX_BYPASS {
            return Err(SettingsErrorKind::TooMany(settings.bypass.len()).into());
        }
        Ok((settings, notices))
    }

    /// Writes all of the settings that the tunnel needs, in the layout of `config/defaults.yaml`.
    pub fn to_yaml(&self) -> String {
        format!(
            "# Taillight's settings. See docs/adr/0003-bypass-list.md.\n{}",
            Layer::from(self).to_yaml()
        )
    }

    /// Whether an exit node is wanted.
    pub fn wants_exit_node(&self) -> bool {
        !self.exit_nodes.is_empty()
    }

    /// Whether `exit_node_resolvers` is empty while an exit node is wanted, so that Taillight's own defaults are asked
    /// instead ([`Settings::exit_node_resolvers_in_use`]).
    pub fn exit_node_resolvers_defaulted(&self) -> bool {
        self.wants_exit_node() && self.exit_node_resolvers.is_empty()
    }

    /// The resolvers asked through the exit node: for names the tailnet doesn't route, and for the probe that tells
    /// whether the node forwards (ADR 0007). An empty list takes Taillight's own defaults while an exit node is wanted:
    /// with none, every other name would go to the Mac's own resolvers outside the tunnel, and a node that stopped
    /// forwarding would never be failed. Not refused, because a refused setting could keep the tunnel from starting.
    pub fn exit_node_resolvers_in_use(&self) -> Vec<IpAddr> {
        if self.exit_node_resolvers_defaulted() {
            Settings::defaults().exit_node_resolvers
        } else {
            self.exit_node_resolvers.clone()
        }
    }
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
                check_for_updates: true,
                install_updates: false,
                encrypt_state: true,
                captive_portal_check: true,
                captive_portal_window: true,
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
    fn no_exit_node_resolvers_take_the_defaults_while_an_exit_node_is_wanted() {
        let defaults = Settings::defaults().exit_node_resolvers;
        assert!(!defaults.is_empty());
        let (empty, _) =
            Settings::from_yaml("exit_nodes: [auto]\nexit_node_resolvers: []").unwrap();
        assert!(empty.exit_node_resolvers.is_empty());
        assert!(empty.exit_node_resolvers_defaulted());
        assert_eq!(empty.exit_node_resolvers_in_use(), defaults);
        // Without an exit node nothing is asked through one, and an own list is kept as it is.
        let (none, _) = Settings::from_yaml("exit_node_resolvers: []").unwrap();
        assert!(!none.exit_node_resolvers_defaulted());
        assert!(none.exit_node_resolvers_in_use().is_empty());
        let (own, _) =
            Settings::from_yaml("exit_nodes: [auto]\nexit_node_resolvers: [1.1.1.1]").unwrap();
        assert!(!own.exit_node_resolvers_defaulted());
        assert_eq!(
            own.exit_node_resolvers_in_use(),
            ["1.1.1.1".parse::<IpAddr>().unwrap()]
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
