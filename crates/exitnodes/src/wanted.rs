//! What the user wants: the exit nodes in the order they are tried, and what happens when none is healthy.

/// The word in the list for any other exit node that is healthy (ADR 0007).
pub const AUTO: &str = "auto";

/// What happens while an exit node is wanted and none is healthy (ADR 0007).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WhenNone {
    /// Traffic that would leave through an exit node is dropped; the tailnet and the bypass list still work.
    #[default]
    Block,
    /// Traffic leaves the normal way until an exit node is healthy again.
    Direct,
}

impl WhenNone {
    /// The word in the settings file.
    pub fn as_str(self) -> &'static str {
        match self {
            WhenNone::Block => "block",
            WhenNone::Direct => "direct",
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

/// The exit nodes wanted, as the settings say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wanted<'a> {
    /// The exit nodes in the order they are tried: names or tailnet addresses, and [`AUTO`] for any other. Empty for
    /// none.
    pub list: &'a [String],
    /// What happens while none is healthy.
    pub when_none: WhenNone,
    /// Whether `auto` moves to a clearly better node.
    pub auto_switch: AutoSwitch,
}

/// Checks a list of exit nodes: none empty, none twice (ignoring case). The error says why, for the settings' own
/// message.
pub fn validate(list: &[String]) -> Result<(), String> {
    let mut seen: Vec<&String> = Vec::new();
    for name in list {
        if name.is_empty() {
            return Err("an entry is empty".into());
        }
        if seen.iter().any(|s| s.eq_ignore_ascii_case(name)) {
            return Err(format!("{name:?} is on the list twice"));
        }
        seen.push(name);
    }
    Ok(())
}
