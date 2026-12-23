//! One layer of the settings: only what it sets. Taillight's own defaults lie at the bottom, the company's over them,
//! and what the user changed on top: see docs/adr/0010-company-defaults.md.

use std::{
    fmt::Write as _,
    fs,
    io::{self, Write as _},
    net::IpAddr,
    path::Path,
};

use serde::Deserialize;

use crate::{
    bypass::{BypassEntry, Notice, parse_entry},
    settings::{
        AutoSwitch, DEFAULTS, LoadError, MAX_BYPASS, Settings, SettingsError, SettingsErrorKind,
        WhenNoExitNode,
    },
};

/// The form of the user's file that holds only what the user changed. Earlier files held every setting.
const VERSION: u32 = 2;

/// What one layer sets. What it does not set comes from the layers below it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layer {
    exit_nodes: Option<Vec<String>>,
    when_no_exit_node: Option<WhenNoExitNode>,
    auto_switch: Option<AutoSwitch>,
    accept_routes: Option<bool>,
    accept_dns: Option<bool>,
    taildrop_folder: Option<String>,
    /// The whole list, instead of that of the layers below.
    bypass: Option<Vec<BypassEntry>>,
    /// Put on the list of the layers below.
    bypass_add: Vec<BypassEntry>,
    /// Taken off the list of the layers below.
    bypass_remove: Vec<BypassEntry>,
    exit_node_resolvers: Option<Vec<IpAddr>>,
    debug_log: Option<Vec<String>>,
    check_for_updates: Option<bool>,
    install_updates: Option<bool>,
    encrypt_state: Option<bool>,
    captive_portal_check: Option<bool>,
    captive_portal_window: Option<bool>,
}

/// The document as written, before it is checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: Option<u32>,
    /// The setting of earlier versions: one exit node, read as a list of one.
    exit_node: Option<String>,
    exit_nodes: Option<Vec<String>>,
    when_no_exit_node: Option<String>,
    auto_switch: Option<String>,
    accept_routes: Option<bool>,
    accept_dns: Option<bool>,
    bypass: Option<Vec<String>>,
    bypass_add: Option<Vec<String>>,
    bypass_remove: Option<Vec<String>>,
    exit_node_resolvers: Option<Vec<String>>,
    debug_log: Option<Vec<String>>,
    taildrop_folder: Option<String>,
    check_for_updates: Option<bool>,
    install_updates: Option<bool>,
    encrypt_state: Option<bool>,
    captive_portal_check: Option<bool>,
    captive_portal_window: Option<bool>,
}

impl From<SettingsErrorKind> for SettingsError {
    fn from(kind: SettingsErrorKind) -> Self {
        SettingsError { line: None, kind }
    }
}

impl Layer {
    /// Reads and checks a layer, written in YAML or JSON.
    pub fn from_yaml(text: &str) -> Result<(Layer, Vec<Notice>), SettingsError> {
        Self::read(text).map(|(layer, notices, _)| (layer, notices))
    }

    /// Reads the user's file. In one of an earlier version every setting is written down, so what is as in
    /// Taillight's own defaults is taken as not chosen.
    pub fn own_from_yaml(text: &str) -> Result<Layer, SettingsError> {
        let (layer, _, version) = Self::read(text)?;
        if version.is_some() {
            return Ok(layer);
        }
        let defaults = Settings::defaults();
        Ok(Layer::default().changed(&defaults, &defaults, &layer.over(defaults.clone())))
    }

    fn read(text: &str) -> Result<(Layer, Vec<Notice>, Option<u32>), SettingsError> {
        let file: File = serde_saphyr::from_str(text)
            .map_err(|e| SettingsError::from(SettingsErrorKind::Yaml(e.to_string())))?;
        if let Some(version) = file.version.filter(|&version| version > VERSION) {
            return Err(SettingsErrorKind::Version(version).into());
        }
        let mut notices = Vec::new();
        let mut entries = |key: &str, written: Option<Vec<String>>| {
            written
                .map(|written| entries(text, key, &written, &mut notices))
                .transpose()
        };
        let exit_nodes = match (file.exit_node, file.exit_nodes) {
            (Some(_), Some(_)) => return Err(SettingsErrorKind::BothExitNodeKeys.into()),
            (Some(one), None) => Some(vec![one]),
            (None, list) => list,
        };
        let layer = Layer {
            exit_nodes: exit_nodes.map(exit_node_list).transpose()?,
            when_no_exit_node: match file.when_no_exit_node.as_deref().map(str::trim) {
                None => None,
                Some("block") => Some(WhenNoExitNode::Block),
                Some("direct") => Some(WhenNoExitNode::Direct),
                Some(other) => return Err(SettingsErrorKind::WhenNoExitNode(other.into()).into()),
            },
            auto_switch: match file.auto_switch.as_deref().map(str::trim) {
                None => None,
                Some("when_idle") => Some(AutoSwitch::WhenIdle),
                Some("never") => Some(AutoSwitch::Never),
                Some(other) => return Err(SettingsErrorKind::AutoSwitch(other.into()).into()),
            },
            accept_routes: file.accept_routes,
            accept_dns: file.accept_dns,
            taildrop_folder: file.taildrop_folder.map(|folder| folder.trim().to_string()),
            bypass: entries("bypass", file.bypass)?,
            bypass_add: entries("bypass_add", file.bypass_add)?.unwrap_or_default(),
            bypass_remove: entries("bypass_remove", file.bypass_remove)?.unwrap_or_default(),
            exit_node_resolvers: file.exit_node_resolvers.map(resolvers).transpose()?,
            debug_log: file.debug_log.map(|targets| {
                let targets = targets.iter().map(|t| t.trim().to_string());
                targets.filter(|t| !t.is_empty()).collect()
            }),
            check_for_updates: file.check_for_updates,
            install_updates: file.install_updates,
            encrypt_state: file.encrypt_state,
            captive_portal_check: file.captive_portal_check,
            captive_portal_window: file.captive_portal_window,
        };
        Ok((layer, notices, file.version))
    }

    /// The settings with this layer over those `below`.
    pub fn over(&self, below: Settings) -> Settings {
        let mut bypass = self.bypass.clone().unwrap_or(below.bypass);
        bypass.retain(|entry| !self.bypass_remove.contains(entry));
        for entry in &self.bypass_add {
            if !bypass.contains(entry) {
                bypass.push(*entry);
            }
        }
        Settings {
            exit_nodes: self.exit_nodes.clone().unwrap_or(below.exit_nodes),
            when_no_exit_node: self.when_no_exit_node.unwrap_or(below.when_no_exit_node),
            auto_switch: self.auto_switch.unwrap_or(below.auto_switch),
            accept_routes: self.accept_routes.unwrap_or(below.accept_routes),
            accept_dns: self.accept_dns.unwrap_or(below.accept_dns),
            taildrop_folder: (self.taildrop_folder.clone()).unwrap_or(below.taildrop_folder),
            bypass,
            exit_node_resolvers: (self.exit_node_resolvers.clone())
                .unwrap_or(below.exit_node_resolvers),
            debug_log: self.debug_log.clone().unwrap_or(below.debug_log),
            check_for_updates: self.check_for_updates.unwrap_or(below.check_for_updates),
            install_updates: self.install_updates.unwrap_or(below.install_updates),
            encrypt_state: self.encrypt_state.unwrap_or(below.encrypt_state),
            captive_portal_check: self
                .captive_portal_check
                .unwrap_or(below.captive_portal_check),
            captive_portal_window: self
                .captive_portal_window
                .unwrap_or(below.captive_portal_window),
        }
    }

    /// This layer with what the user changed between `before` and `after`, over `below`. What did not change,
    /// or is as below again, is not written down, so it follows the layers below.
    pub fn changed(&self, below: &Settings, before: &Settings, after: &Settings) -> Layer {
        // What is as below again is no longer a choice of the user's.
        fn set<T: Clone + PartialEq>(own: &mut Option<T>, below: &T, before: &T, after: &T) {
            if before != after {
                *own = (after != below).then(|| after.clone());
            }
        }
        let mut own = self.clone();
        macro_rules! set {
            ($($name:ident),*) => {
                $(set(&mut own.$name, &below.$name, &before.$name, &after.$name);)*
            };
        }
        set!(
            exit_nodes,
            when_no_exit_node,
            auto_switch,
            accept_routes,
            accept_dns,
            taildrop_folder,
            exit_node_resolvers,
            debug_log,
            check_for_updates,
            install_updates,
            encrypt_state,
            captive_portal_check,
            captive_portal_window
        );
        let only_in = |a: &Settings, b: &Settings| -> Vec<BypassEntry> {
            let only = a.bypass.iter().filter(|entry| !b.bypass.contains(entry));
            only.copied().collect()
        };
        for gone in only_in(before, after) {
            own.bypass_add.retain(|entry| *entry != gone);
            match &mut own.bypass {
                Some(list) => list.retain(|entry| *entry != gone),
                None if below.bypass.contains(&gone) => own.bypass_remove.push(gone),
                None => {}
            }
        }
        for new in only_in(after, before) {
            own.bypass_remove.retain(|entry| *entry != new);
            match &mut own.bypass {
                Some(list) => list.push(new),
                None if !below.bypass.contains(&new) => own.bypass_add.push(new),
                None => {}
            }
        }
        own
    }

    /// Writes what this layer sets, with a word about each.
    pub fn to_yaml(&self) -> String {
        let mut out = String::new();
        let mut line = |key: &str, value: String, about: &str| {
            let _ = writeln!(out, "{key}: {value}  # {about}");
        };
        if let Some(nodes) = &self.exit_nodes {
            let nodes: Vec<String> = nodes.iter().map(|n| quoted(n)).collect();
            line(
                "exit_nodes",
                format!("[{}]", nodes.join(", ")),
                "names or tailnet addresses, tried in order; auto for any other; empty for none",
            );
        }
        if let Some(what) = self.when_no_exit_node {
            line(
                "when_no_exit_node",
                what.as_str().into(),
                "block or direct, while none of them is healthy",
            );
        }
        if let Some(when) = self.auto_switch {
            line(
                "auto_switch",
                when.as_str().into(),
                "when_idle or never: auto moves to a clearly better node",
            );
        }
        if let Some(on) = self.accept_routes {
            line(
                "accept_routes",
                on.to_string(),
                "use other devices' subnet routes",
            );
        }
        if let Some(on) = self.accept_dns {
            line(
                "accept_dns",
                on.to_string(),
                "use the tailnet's DNS settings and MagicDNS",
            );
        }
        if let Some(folder) = &self.taildrop_folder {
            line(
                "taildrop_folder",
                quoted(folder),
                "where files sent to this Mac go; \"\" takes none",
            );
        }
        if let Some(on) = self.check_for_updates {
            line(
                "check_for_updates",
                on.to_string(),
                "look for a new version of Taillight once a day",
            );
        }
        if let Some(on) = self.install_updates {
            line(
                "install_updates",
                on.to_string(),
                "install it by itself while no exit node is chosen",
            );
        }
        if let Some(on) = self.encrypt_state {
            line(
                "encrypt_state",
                on.to_string(),
                "keep the keys in the Keychain; read when the tunnel starts",
            );
        }
        if let Some(on) = self.captive_portal_check {
            line(
                "captive_portal_check",
                on.to_string(),
                "check for a captive portal while the exit node can't be reached (ADR 0013)",
            );
        }
        if let Some(on) = self.captive_portal_window {
            line(
                "captive_portal_window",
                on.to_string(),
                "let the user open a 5-minute window to sign in to a captive portal (ADR 0013)",
            );
        }
        let bypass = |entries: &[BypassEntry]| -> Vec<String> {
            entries.iter().map(ToString::to_string).collect()
        };
        let mut list = |key: &str, values: Vec<String>, about: &str| {
            let none = if values.is_empty() { " []" } else { "" };
            let _ = writeln!(out, "{key}:{none}  # {about}");
            for value in values {
                let _ = writeln!(out, "  - {}", quoted(&value));
            }
        };
        if let Some(entries) = &self.bypass {
            list(
                "bypass",
                bypass(entries),
                "goes directly while an exit node is on",
            );
        }
        if !self.bypass_add.is_empty() {
            let about = "on the bypass list besides the defaults";
            list("bypass_add", bypass(&self.bypass_add), about);
        }
        if !self.bypass_remove.is_empty() {
            let about = "of the defaults, not on the bypass list";
            list("bypass_remove", bypass(&self.bypass_remove), about);
        }
        if let Some(resolvers) = &self.exit_node_resolvers {
            list(
                "exit_node_resolvers",
                resolvers.iter().map(ToString::to_string).collect(),
                "DNS while an exit node is on and the tailnet names none",
            );
        }
        if let Some(targets) = &self.debug_log {
            let about = "log targets that also log debug lines";
            list("debug_log", targets.clone(), about);
        }
        out
    }

    /// Reads the user's file; nothing is set if there is none.
    pub fn load_own(path: &Path) -> Result<Layer, LoadError> {
        match fs::read_to_string(path) {
            Ok(text) => Ok(Self::own_from_yaml(&text)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Layer::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Replaces the user's file in one step: a new file in the same folder, then a rename.
    pub fn save_own(&self, path: &Path) -> io::Result<()> {
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
        let mut temp_name = std::ffi::OsString::from(".");
        temp_name.push(name);
        temp_name.push(format!(".{}.tmp", std::process::id()));
        let temp = path.with_file_name(temp_name);
        let written = (|| {
            let mut file = fs::File::create(&temp)?;
            writeln!(
                file,
                "# What you changed in Taillight's settings; the rest follows the defaults.\n\
                 # See docs/adr/0010-company-defaults.md.\nversion: {VERSION}"
            )?;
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

/// A layer that sets everything that the tunnel needs. It does not know what is only the app's, and an older one, as while
/// an update is put in place, would refuse it.
impl From<&Settings> for Layer {
    fn from(settings: &Settings) -> Self {
        let settings = settings.clone();
        Layer {
            exit_nodes: Some(settings.exit_nodes),
            when_no_exit_node: Some(settings.when_no_exit_node),
            auto_switch: Some(settings.auto_switch),
            accept_routes: Some(settings.accept_routes),
            accept_dns: Some(settings.accept_dns),
            taildrop_folder: Some(settings.taildrop_folder),
            bypass: Some(settings.bypass),
            bypass_add: Vec::new(),
            bypass_remove: Vec::new(),
            exit_node_resolvers: Some(settings.exit_node_resolvers),
            debug_log: Some(settings.debug_log).filter(|targets| !targets.is_empty()),
            check_for_updates: None,
            install_updates: None,
            // Written only when off, so that a tunnel of the version before, which does not know it, can still
            // read the settings of a Mac that keeps the default.
            encrypt_state: (!settings.encrypt_state).then_some(false),
            // The same for these.
            captive_portal_check: (!settings.captive_portal_check).then_some(false),
            captive_portal_window: (!settings.captive_portal_window).then_some(false),
        }
    }
}

/// The settings from `own` over `company` over Taillight's defaults.
///
/// Also says why the company's layer can't be used, if it can't: the two lists together may be too long.
pub fn merged(company: Option<&Layer>, own: &Layer) -> (Settings, Settings, Option<SettingsError>) {
    let defaults = Settings::defaults();
    if let Some(company) = company {
        let below = company.over(defaults.clone());
        let mut settings = own.over(below.clone());
        // What a company forbids about captive portals stays forbidden: the user's own file can't allow it (ADR 0013).
        if company.captive_portal_check == Some(false) {
            settings.captive_portal_check = false;
        }
        if company.captive_portal_window == Some(false) {
            settings.captive_portal_window = false;
        }
        if settings.bypass.len() <= MAX_BYPASS {
            return (settings, below, None);
        }
        let why = SettingsErrorKind::TooMany(settings.bypass.len()).into();
        return (own.over(defaults.clone()), defaults, Some(why));
    }
    (own.over(defaults.clone()), defaults, None)
}

/// Taillight's own defaults, from `config/defaults.yaml`.
pub(crate) fn defaults() -> Layer {
    match Layer::from_yaml(DEFAULTS) {
        Ok((layer, _)) => layer,
        Err(e) => unreachable!("config/defaults.yaml is checked by a test: {e}"),
    }
}

/// Checks the entries of the list under `key`. A repeated one is kept once, but `local` twice is an error.
fn entries(
    text: &str,
    key: &str,
    written: &[String],
    notices: &mut Vec<Notice>,
) -> Result<Vec<BypassEntry>, SettingsError> {
    if written.len() > MAX_BYPASS {
        return Err(SettingsErrorKind::TooMany(written.len()).into());
    }
    let lines = entry_lines(text, key);
    let mut entries = Vec::with_capacity(written.len());
    for (index, written) in written.iter().enumerate() {
        let line = lines.get(index).copied();
        let error = |kind| SettingsError { line, kind };
        let (entry, notice) = parse_entry(written).map_err(|e| error(e.into()))?;
        if entry == BypassEntry::Local && entries.contains(&entry) {
            return Err(error(SettingsErrorKind::DuplicateLocal));
        }
        if !entries.contains(&entry) {
            entries.push(entry);
        }
        notices.extend(notice);
    }
    Ok(entries)
}

fn resolvers(written: Vec<String>) -> Result<Vec<IpAddr>, SettingsErrorKind> {
    written
        .into_iter()
        .map(|r| r.trim().parse().map_err(|_| SettingsErrorKind::Resolver(r)))
        .collect()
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

/// The line of each entry of the block list under `key`, counted from 1. For a list written
/// in one line, `[a, b]`, every entry gets that line.
fn entry_lines(text: &str, key: &str) -> Vec<usize> {
    let key = format!("{key}:");
    let mut lines = text.lines().enumerate();
    let Some((key_index, key_line)) = lines.find(|(_, line)| line.trim_start().starts_with(&key))
    else {
        return Vec::new();
    };
    let after_key = key_line.trim_start()[key.len()..].trim_start();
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
    use crate::settings::AUTO;

    #[test]
    fn the_tunnel_sees_encrypt_state_only_when_it_is_off() {
        let defaults = Settings::defaults();
        assert!(defaults.encrypt_state);
        assert!(!defaults.to_yaml().contains("encrypt_state"));
        let (company, _) = Layer::from_yaml("{\"encrypt_state\": false}").unwrap();
        let off = merged(Some(&company), &Layer::default()).0;
        assert!(!off.encrypt_state);
        let (read, _) = Settings::from_yaml(&off.to_yaml()).unwrap();
        assert!(!read.encrypt_state);
    }

    #[test]
    fn the_tunnel_sees_the_captive_portal_switches_only_when_off() {
        let defaults = Settings::defaults();
        assert!(defaults.captive_portal_check && defaults.captive_portal_window);
        assert!(!defaults.to_yaml().contains("captive_portal"));
        let (company, _) = Layer::from_yaml("{\"captive_portal_window\": false}").unwrap();
        let off = merged(Some(&company), &Layer::default()).0;
        assert!(off.captive_portal_check && !off.captive_portal_window);
        let (read, _) = Settings::from_yaml(&off.to_yaml()).unwrap();
        assert!(read.captive_portal_check && !read.captive_portal_window);
        // The user's own file can't allow what the company forbids.
        let (own, _) = Layer::from_yaml("{\"captive_portal_window\": true}").unwrap();
        assert!(!merged(Some(&company), &own).0.captive_portal_window);
        assert!(merged(None, &own).0.captive_portal_window);
    }

    #[test]
    fn updates_are_settings_that_the_tunnel_does_not_see() {
        let defaults = Settings::defaults();
        let changed = Settings {
            check_for_updates: false,
            install_updates: true,
            ..defaults.clone()
        };
        assert!(!changed.to_yaml().contains("_updates"));
        let own = Layer::default().changed(&defaults, &defaults, &changed);
        let read = Layer::own_from_yaml(&format!("version: 2\n{}", own.to_yaml())).unwrap();
        assert_eq!(read.over(defaults.clone()), changed);
        // A company sets them as any other default.
        let (company, _) = Layer::from_yaml("{\"install_updates\": true}").unwrap();
        assert!(merged(Some(&company), &Layer::default()).0.install_updates);
    }

    fn layer(text: &str) -> Layer {
        Layer::from_yaml(text).unwrap().0
    }

    fn entry(text: &str) -> BypassEntry {
        parse_entry(text).unwrap().0
    }

    /// The settings after `change`, and the user's layer that then holds it.
    fn change(
        company: Option<&Layer>,
        own: &Layer,
        change: impl Fn(&mut Settings),
    ) -> (Settings, Layer) {
        let (before, below, _) = merged(company, own);
        let mut after = before.clone();
        change(&mut after);
        let own = own.changed(&below, &before, &after);
        assert_eq!(merged(company, &own).0.bypass.len(), after.bypass.len());
        (after, own)
    }

    #[test]
    fn json_is_read_as_yaml_is() {
        let json = r#"{ "bypass": ["local", "17.0.0.0/8"], "exit_nodes": ["auto"], "accept_routes": false }"#;
        let (settings, _, why) = merged(Some(&layer(json)), &Layer::default());
        assert_eq!(why, None);
        assert_eq!(settings.bypass, [BypassEntry::Local, entry("17.0.0.0/8")]);
        assert_eq!(settings.exit_nodes, [AUTO]);
        assert!(!settings.accept_routes && settings.accept_dns);
    }

    #[test]
    fn the_company_can_add_to_taillights_list_or_replace_it() {
        let added = layer("bypass_add: [192.0.2.0/24]\nbypass_remove: [local]\n");
        let (settings, ..) = merged(Some(&added), &Layer::default());
        let defaults = Settings::defaults();
        assert_eq!(settings.bypass.len(), defaults.bypass.len());
        assert!(!settings.bypass.contains(&BypassEntry::Local));
        assert!(settings.bypass.contains(&entry("192.0.2.0/24")));
        let (settings, ..) = merged(Some(&layer("bypass: [local]")), &Layer::default());
        assert_eq!(settings.bypass, [BypassEntry::Local]);
    }

    #[test]
    fn what_the_user_did_not_change_follows_the_company() {
        let first = layer("bypass: [local, 17.0.0.0/8]\nexit_nodes: [auto]\n");
        let (_, own) = change(Some(&first), &Layer::default(), |s| {
            s.accept_routes = false;
            s.bypass.retain(|e| *e != BypassEntry::Local);
            s.bypass.push(entry("10.1.0.0/16"));
        });
        let then = layer("bypass: [local, 17.0.0.0/8, 192.0.2.0/24]\nexit_nodes: [office]\n");
        let (settings, ..) = merged(Some(&then), &own);
        assert_eq!(settings.exit_nodes, ["office"]);
        assert!(!settings.accept_routes);
        assert_eq!(
            settings.bypass,
            ["17.0.0.0/8", "192.0.2.0/24", "10.1.0.0/16"].map(entry)
        );
    }

    #[test]
    fn a_choice_stays_the_users_even_where_it_is_the_default() {
        let company = layer("exit_nodes: [auto]\n");
        let (off, own) = change(Some(&company), &Layer::default(), |s| s.exit_nodes.clear());
        assert!(!off.wants_exit_node());
        assert!(!merged(Some(&company), &own).0.wants_exit_node());
        // Taking back what was removed leaves nothing to remember.
        let (_, removed) = change(None, &Layer::default(), |s| {
            s.bypass.retain(|e| *e != BypassEntry::Local);
        });
        let (_, back) = change(None, &removed, |s| s.bypass.push(BypassEntry::Local));
        assert_eq!(back, Layer::default());
        let (_, added) = change(None, &Layer::default(), |s| {
            s.bypass.push(entry("10.1.0.0/16"))
        });
        let (_, gone) = change(None, &added, |s| {
            s.bypass.pop();
        });
        assert_eq!(gone, Layer::default());
    }

    #[test]
    fn going_back_to_the_companys_choice_follows_it_again() {
        let first = layer("exit_nodes: [auto]\nbypass: [local, 17.0.0.0/8]\n");
        let (_, off) = change(Some(&first), &Layer::default(), |s| s.exit_nodes.clear());
        let (_, back) = change(Some(&first), &off, |s| s.exit_nodes = vec![AUTO.into()]);
        assert_eq!(back, Layer::default());
        // The company no longer lets a range go directly, adds another, and names an exit node.
        let then = layer("exit_nodes: [office, auto]\nbypass: [local, 192.0.2.0/24]\n");
        let (settings, ..) = merged(Some(&then), &back);
        assert_eq!(settings.exit_nodes, ["office", AUTO]);
        assert_eq!(settings.bypass, [BypassEntry::Local, entry("192.0.2.0/24")]);
    }

    #[test]
    fn an_earlier_file_gives_only_what_differs_from_the_defaults() {
        let mut all = Settings::defaults();
        assert_eq!(
            Layer::own_from_yaml(&all.to_yaml()).unwrap(),
            Layer::default()
        );
        all.accept_dns = false;
        all.bypass.remove(0);
        all.bypass.push(entry("10.1.0.0/16"));
        let own = Layer::own_from_yaml(&all.to_yaml()).unwrap();
        assert_eq!(
            own,
            layer("accept_dns: false\nbypass_remove: [local]\nbypass_add: [10.1.0.0/16]")
        );
        assert_eq!(merged(None, &own).0, all);
    }

    #[test]
    fn the_users_file_holds_only_the_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.yaml");
        assert_eq!(Layer::load_own(&path).unwrap(), Layer::default());
        let (_, own) = change(None, &Layer::default(), |s| {
            s.exit_nodes = vec!["a \"strange\" # name: yes".into(), AUTO.into()];
            s.bypass.remove(0);
            s.bypass.push(entry("10.1.0.0/16"));
            s.exit_node_resolvers.clear();
        });
        own.save_own(&path).unwrap();
        assert_eq!(Layer::load_own(&path).unwrap(), own);
        let text = fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains("accept_dns") && !text.contains("17.0.0.0/8"),
            "{text}"
        );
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
        Layer::default().save_own(&path).unwrap();
        let before = fs::read(&path).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        let result = layer("exit_nodes: [other]").save_own(&path);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(result.is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_layer_with_a_mistake_is_refused_whole() {
        for text in [
            "bypas: [local]",
            "bypass: [everything]",
            "bypass_add: [0.0.0.0/0]",
            "version: 3",
            "[local]",
        ] {
            assert!(Layer::from_yaml(text).is_err(), "{text}");
        }
        let error = Layer::from_yaml("bypass: [local]\nbypass_add:\n  - local\n  - x\n");
        assert_eq!(error.unwrap_err().line, Some(4));
    }

    #[test]
    fn too_long_a_list_together_leaves_the_company_out() {
        let nets = |second: u8| {
            let nets: Vec<String> = (0..200).map(|i| format!("10.{second}.{i}.0/24")).collect();
            nets.join(", ")
        };
        let company = layer(&format!("bypass: [{}]", nets(1)));
        let own = layer(&format!("bypass_add: [{}]", nets(2)));
        let (settings, below, why) = merged(Some(&company), &own);
        assert!(why.is_some());
        assert_eq!(below, Settings::defaults());
        assert_eq!(settings.bypass.len(), below.bypass.len() + 200);
    }
}
