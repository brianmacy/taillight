//! The command line: what was asked, and how status reads. No I/O.

use std::{
    fmt::Write as _,
    net::{IpAddr, SocketAddr},
};

use taillight_core::{
    ipc::{CaptivePortal, Device, ExitCandidate, NetworkReport, State, Status, User},
    traffic::{Line, Sample, stats},
};

/// What to print when the command line is wrong.
pub const USAGE: &str = "\
usage: taillight <command>

  install            install the tunnel and its VPN configuration (asks for approval)
  up                 connect, and stay connected (at boot, after a drop) until down
  down               disconnect, and stay so
  status [--json]    this Mac, the other devices and the exit node
  traffic [--json]   this Mac's traffic of the last minute in Mbit/s, and through the exit node: now, average and peak
  ip [DEVICE]        the tailnet addresses of this Mac, or of a device
  whois WHO [--json] the device with this address (also ip:port) or name, and its user
  ping DEVICE        ping a device through the tunnel until the way to it is direct, at most 10 times
  netcheck [--json]  the network this Mac is in: UDP, outside addresses, port mappings, and the relays' latency
  login              sign in: opens the sign-in page in the browser (also after this Mac's key expired)
  logout             sign out: control expires this Mac's key, and Taillight disconnects
  exit-node NAME...  send everything through the first healthy one of NAME... (names, MagicDNS names,
                     addresses, or auto for any other); see docs/adr/0007-exit-node-failover.md
  exit-node auto     any healthy exit node of your tailnet's own (a shared-in one only if named,
                     or if Tailscale suggests it)
  exit-node off      stop using an exit node
  exit-node list     the devices that offer themselves as exit nodes
  bypass list        what goes directly while an exit node is on
  bypass add ENTRY   add a network (17.0.0.0/8, 2620:149::/32) or `local`
  bypass remove ENTRY
  bypass reload      apply the settings file after editing it by hand
  portal check       check whether this network wants a sign-in (a captive portal); see docs/adr/0013-captive-portals.md
  portal sign-in     after asking, go direct for up to 5 minutes to sign in to this network
  portal end         end that now, and block again
  routes on|off      use other devices' subnet routes
  dns on|off         use the tailnet's DNS settings and MagicDNS; off only to find a fault
  defaults           the defaults your company set with MDM, or why they are not used
  login-item on|off  open the menu bar app at login
  file cp FILE... DEVICE  send files to one of your devices (Taildrop)
  file targets       the devices files can be sent to
  update check       look for a new version of Taillight, and download it
  update install     install it: Taillight opens again and the connection drops for a few seconds
  version            this build's version";

/// A command of the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Install the extension and save the VPN configuration.
    Install,
    /// Connect.
    Up,
    /// Disconnect.
    Down,
    /// Show the status, as text or JSON.
    Status {
        /// JSON instead of text.
        json: bool,
    },
    /// The last minute's traffic.
    Traffic {
        /// The samples as JSON instead of text.
        json: bool,
    },
    /// The addresses of this Mac, or of the device named.
    Ip(Option<String>),
    /// Who is at an address.
    Whois {
        /// An address, with or without a port, or a name.
        who: String,
        /// JSON instead of text.
        json: bool,
    },
    /// Ping a device: a name or an address.
    Ping(String),
    /// What is known about the network.
    Netcheck {
        /// JSON instead of text.
        json: bool,
    },
    /// Sign in.
    Login,
    /// Sign out.
    Logout,
    /// Choose the exit node, or none.
    ExitNode(Vec<String>),
    /// List the exit nodes.
    ExitNodeList,
    /// Show or change the bypass list.
    Bypass(BypassCommand),
    /// A captive portal on this network (ADR 0013).
    Portal(PortalCommand),
    /// Use other devices' subnet routes, or not.
    Routes(bool),
    /// Use the tailnet's DNS settings, or not.
    Dns(bool),
    /// Show the company's defaults.
    Defaults,
    /// Open the menu bar app at login, or not.
    LoginItem(bool),
    /// Send files to a device.
    FileCp {
        /// The files.
        files: Vec<String>,
        /// The device: a name or an address.
        target: String,
    },
    /// List the devices files can be sent to.
    FileTargets,
    /// Look for a new version and download it.
    UpdateCheck,
    /// Install a new version.
    UpdateInstall,
    /// Print the version.
    Version,
}

/// What to do about a captive portal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortalCommand {
    /// Check this network once.
    Check,
    /// After asking, open the window to sign in.
    SignIn,
    /// End the window.
    End,
}

/// What to do with the bypass list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BypassCommand {
    /// Print it.
    List,
    /// Add an entry.
    Add(String),
    /// Remove an entry.
    Remove(String),
    /// Apply the file after a hand edit.
    Reload,
}

fn on_off(word: &str) -> Option<bool> {
    match word {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

/// Reads the command line, without the program's name.
pub fn parse(args: &[String]) -> Result<Command, String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["install"] => Ok(Command::Install),
        ["up"] => Ok(Command::Up),
        ["down"] => Ok(Command::Down),
        ["status"] => Ok(Command::Status { json: false }),
        ["status", "--json"] => Ok(Command::Status { json: true }),
        ["traffic"] => Ok(Command::Traffic { json: false }),
        ["traffic", "--json"] => Ok(Command::Traffic { json: true }),
        ["ip"] => Ok(Command::Ip(None)),
        ["ip", device] => Ok(Command::Ip(Some(device.to_string()))),
        ["whois", who] | ["whois", who, "--json"] | ["whois", "--json", who]
            if *who != "--json" =>
        {
            Ok(Command::Whois {
                who: who.to_string(),
                json: args.len() == 3,
            })
        }
        ["ping", device] => Ok(Command::Ping(device.to_string())),
        ["netcheck"] => Ok(Command::Netcheck { json: false }),
        ["netcheck", "--json"] => Ok(Command::Netcheck { json: true }),
        ["login"] => Ok(Command::Login),
        ["logout"] => Ok(Command::Logout),
        ["exit-node", "off"] => Ok(Command::ExitNode(Vec::new())),
        ["exit-node", "list"] => Ok(Command::ExitNodeList),
        ["exit-node", names @ ..]
            if !names.is_empty() && names.iter().all(|n| !n.trim().is_empty()) =>
        {
            Ok(Command::ExitNode(
                names.iter().map(|n| n.trim().to_string()).collect(),
            ))
        }
        ["bypass", "list"] => Ok(Command::Bypass(BypassCommand::List)),
        ["portal", "check"] => Ok(Command::Portal(PortalCommand::Check)),
        ["portal", "sign-in"] => Ok(Command::Portal(PortalCommand::SignIn)),
        ["portal", "end"] => Ok(Command::Portal(PortalCommand::End)),
        ["bypass", "add", entry] => Ok(Command::Bypass(BypassCommand::Add(entry.to_string()))),
        ["bypass", "remove", entry] => {
            Ok(Command::Bypass(BypassCommand::Remove(entry.to_string())))
        }
        ["bypass", "reload"] => Ok(Command::Bypass(BypassCommand::Reload)),
        ["routes", word] if on_off(word).is_some() => {
            Ok(Command::Routes(on_off(word) == Some(true)))
        }
        ["dns", word] if on_off(word).is_some() => Ok(Command::Dns(on_off(word) == Some(true))),
        ["defaults"] => Ok(Command::Defaults),
        ["login-item", word] if on_off(word).is_some() => {
            Ok(Command::LoginItem(on_off(word) == Some(true)))
        }
        ["file", "targets"] => Ok(Command::FileTargets),
        ["file", "cp", files @ .., target] if !files.is_empty() => Ok(Command::FileCp {
            files: files.iter().map(ToString::to_string).collect(),
            target: target.to_string(),
        }),
        ["update", "check"] => Ok(Command::UpdateCheck),
        ["update", "install"] => Ok(Command::UpdateInstall),
        ["version"] => Ok(Command::Version),
        _ => Err(USAGE.to_string()),
    }
}

/// How a state reads.
pub fn state_text(state: State) -> &'static str {
    match state {
        State::NoState | State::Starting => "Starting",
        State::NeedsLogin => "Needs sign-in: run `taillight login`",
        State::NeedsMachineAuth => "Waiting for an admin to approve this Mac",
        State::Running => "Connected",
        State::Stopped => "Stopped",
    }
}

/// The state as a line, with why the tunnel stopped if it says.
pub fn state_line(status: &Status) -> String {
    let state = state_text(status.state);
    if status.problem.is_empty() {
        state.to_string()
    } else {
        format!("{state}: {}", status.problem)
    }
}

/// How soon this Mac's sign-in (its node key) expires, from 14 days before; `now` in
/// seconds since the epoch. `None` further ahead, without an expiry, or once expired (the state
/// says that).
pub fn key_expiry_line(status: &Status, now: u64) -> Option<String> {
    const DAY: u64 = 24 * 60 * 60;
    let left = status.key_expiry?.checked_sub(now).filter(|&s| s > 0)?;
    match left.div_ceil(DAY) {
        days if days > 14 => None,
        1 if left <= 60 * 60 => Some("This Mac’s sign-in expires within the hour".into()),
        1 => Some(format!(
            "This Mac’s sign-in expires in {} hours",
            left.div_ceil(60 * 60)
        )),
        days => Some(format!("This Mac’s sign-in expires in {days} days")),
    }
}

/// The menu's note on Tailnet Lock, when it keeps this Mac from devices of the network.
pub fn tailnet_lock_note(status: &Status) -> Option<&'static str> {
    let lock = status.tailnet_lock.as_ref()?;
    if !lock.problem.is_empty() {
        Some("Tailnet Lock can’t check devices: they’re left out")
    } else if lock.locked_out {
        Some("Tailnet Lock: sign this Mac from a trusted device")
    } else {
        None
    }
}

/// What Tailnet Lock does on this Mac, as a sentence; `None` while the network doesn't use it.
pub fn tailnet_lock_sentence(status: &Status) -> Option<String> {
    let lock = status.tailnet_lock.as_ref()?;
    let left_out = match lock.left_out {
        0 => String::new(),
        1 => " It leaves out 1 device without a valid signature.".into(),
        n => format!(" It leaves out {n} devices without a valid signature."),
    };
    Some(if !lock.problem.is_empty() {
        "Tailnet Lock is on, but this Mac can’t check devices with it, so it leaves out those that need \
         a signature."
            .into()
    } else if lock.locked_out {
        format!(
            "Tailnet Lock is on, and this Mac isn’t signed: other devices ignore it until someone \
             signs it from a trusted device.{left_out}"
        )
    } else {
        format!("Tailnet Lock is on.{left_out}")
    })
}

/// Seconds since the epoch.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What status says while the internet is blocked.
pub const BLOCKED: &str =
    "No internet: no exit node is healthy, and Taillight blocks rather than go direct";

const NOT_YET: &str = "No internet until Taillight has connected";

/// The status as text: the state, then one line per device, this Mac first.
pub fn format_status(status: &Status) -> String {
    let mut out = state_line(status);
    if let Some(exit) = &status.exit_node {
        let _ = write!(out, ", exit node {exit}");
    }
    out.push('\n');
    if status.blocking {
        out.push_str(if status.state == State::Running {
            BLOCKED
        } else {
            NOT_YET
        });
        out.push_str(": `taillight exit-node off` to go direct\n");
    }
    if status.exit_node_resolvers_defaulted {
        out.push_str("exit_node_resolvers is empty: Taillight's default resolvers are asked through the exit node\n");
    }
    if let Some(left) = status.portal_window_left {
        out.push_str(&format!(
            "signing in to this network: {}:{:02} left, then blocking again; `taillight portal end` to end it now\n",
            left / 60,
            left % 60
        ));
    } else {
        match status.captive_portal {
            Some(CaptivePortal::Found) if status.portal_window_forbidden => {
                out.push_str("this network wants a sign-in: `taillight exit-node off` to go direct\n");
            }
            Some(CaptivePortal::Found) => {
                out.push_str("this network wants a sign-in: `taillight portal sign-in`\n");
            }
            Some(CaptivePortal::Maybe) => out.push_str(
                "no internet through the exit node; this network may want a sign-in: `taillight portal check`\n",
            ),
            None => {}
        }
    }
    if let Some(line) = key_expiry_line(status, now()) {
        out.push_str(&line);
        out.push('\n');
    }
    if status.keys_not_in_keychain {
        out.push_str("This Mac's keys are still in keys.json: the Keychain did not take them; see the system log\n");
    }
    for message in &status.control_messages {
        let _ = writeln!(out, "control says: {}", message.line());
        if message.action_url.starts_with("https://") {
            let _ = writeln!(out, "  {}", message.action_url);
        }
    }
    if let Some(line) = tailnet_lock_sentence(status) {
        out.push_str(&line);
        out.push('\n');
    }
    let rows: Vec<(&Device, bool)> = status
        .this_device
        .iter()
        .map(|d| (d, true))
        .chain(status.peers.iter().map(|d| (d, false)))
        .collect();
    let width = rows.iter().map(|(d, _)| d.name.len()).max().unwrap_or(0);
    for (device, this) in rows {
        let mut notes = Vec::new();
        if this {
            notes.push("this Mac".to_string());
        } else {
            notes.push(if device.online { "online" } else { "offline" }.to_string());
        }
        // As Go's `tailscale status` shows the way to a peer with recent traffic.
        if !device.cur_addr.is_empty() {
            notes.push(match device.small_packets {
                true => format!("direct (small packets) {}", device.cur_addr),
                false => format!("direct {}", device.cur_addr),
            });
        } else if !device.peer_relay.is_empty() {
            notes.push(format!("peer relay {}", device.peer_relay));
        } else if !device.relay.is_empty() {
            notes.push(format!("relay \"{}\"", device.relay));
        }
        if !this && !device.post_quantum {
            notes.push("no post-quantum handshake, can't connect".into());
        }
        if device.offers_exit_node() {
            notes.push("offers exit node".into());
        }
        if !device.subnet_routes.is_empty() {
            notes.push(format!("routes {}", device.subnet_routes.join(" ")));
        }
        let _ = writeln!(
            out,
            "{:<15}  {:<width$}  {}",
            device.address_text(),
            device.name,
            notes.join(", ")
        );
    }
    out
}

/// The device that `who` means: a name or an address, also with a port as a log or a server shows it.
pub fn find<'a>(status: &'a Status, who: &str) -> Result<&'a Device, String> {
    let address = who.parse::<SocketAddr>().map(|at| at.ip());
    let address = address.or_else(|_| who.trim_matches(['[', ']']).parse::<IpAddr>());
    match address {
        Ok(address) => status.find_device(&address.to_string()),
        Err(_) => status.find_device(who),
    }
}

/// A device and its user, as text. One with tags acts as them, so it has no user.
pub fn format_whois(device: &Device, user: Option<&User>) -> String {
    let addresses: Vec<String> = device.addresses().map(|a| a.to_string()).collect();
    let addresses = match addresses.is_empty() {
        true => "none".to_string(),
        false => addresses.join(", "),
    };
    let mut out = format!("{}\n  addresses  {addresses}\n", device.dns_name);
    if !device.os.is_empty() {
        let _ = writeln!(out, "  system     {}", device.os);
    }
    if device.tagged {
        out.push_str("  user       none: the device has tags\n");
    } else if let Some(user) = user {
        let _ = write!(out, "  user       {}", user.login_name);
        if !user.display_name.is_empty() {
            let _ = write!(out, " ({})", user.display_name);
        }
        out.push('\n');
    }
    out
}

/// How a ping's answer came, as [`Response::Ping`](taillight_core::ipc::Response::Ping) says.
#[derive(Debug, Clone, Copy, Default)]
pub struct Way<'a> {
    pub cur_addr: &'a str,
    pub relay: &'a str,
    pub peer_relay: &'a str,
}

/// One ping's answer as a line.
pub fn format_ping(device: &Device, round_trip_us: Option<u64>, way: Way) -> String {
    let Some(round_trip) = round_trip_us else {
        return format!("no answer from {} ({})", device.name, device.address_text());
    };
    let way = match way {
        Way {
            cur_addr: "",
            peer_relay: "",
            relay: "",
        } => String::new(),
        Way {
            cur_addr: "",
            peer_relay: "",
            relay,
        } => format!(" through relay \"{relay}\""),
        Way {
            cur_addr: "",
            peer_relay,
            ..
        } => format!(" through peer relay {peer_relay}"),
        Way { cur_addr, .. } => format!(" directly at {cur_addr}"),
    };
    format!(
        "answer from {} ({}){way} in {}",
        device.name,
        device.address_text(),
        milliseconds(round_trip)
    )
}

fn milliseconds(us: u64) -> String {
    format!("{:.1} ms", us as f64 / 1000.0)
}

/// What is known about the network, as text.
pub fn format_network(report: &NetworkReport) -> String {
    let yes_no = |yes| if yes { "yes" } else { "no" };
    let or_none = |list: &[String]| {
        if list.is_empty() {
            "none".to_string()
        } else {
            list.join(", ")
        }
    };
    let direct = match report.mapping_varies_by_dest_ip {
        Some(true) => "hard to find: the router uses another port for each destination",
        Some(false) => "easy to find: the router keeps one port for all destinations",
        None => "not known yet",
    };
    let mut out = format!(
        "UDP                {}\noutside addresses  {}\ndirect paths       {direct}\nport mapping       {}\n\
         router speaks      {}\n",
        yes_no(report.udp),
        or_none(&report.addresses),
        report.port_mapping.as_deref().unwrap_or("none"),
        or_none(&report.port_mapping_protocols),
    );
    if report.relays.is_empty() {
        out.push_str("No relay has answered yet\n");
        return out;
    }
    out.push_str("relays, nearest first (* = this Mac's own)\n");
    for relay in &report.relays {
        let _ = writeln!(
            out,
            "{} {:<4}  {:>9}  {}",
            if relay.is_home { "*" } else { " " },
            relay.code,
            milliseconds(relay.latency_us),
            relay.name
        );
    }
    out
}

/// The last minute's traffic as a table of Mbit/s: now, average and peak for each line.
pub fn format_traffic(samples: &[Sample]) -> String {
    if samples.is_empty() {
        return "No traffic counted yet\n".into();
    }
    let mut out = format!(
        "The last {} s, in Mbit/s\n{:<16}  {:>8}  {:>8}  {:>8}\n",
        samples.len(),
        "",
        "now",
        "average",
        "peak"
    );
    for line in Line::ALL {
        let s = stats(samples, line);
        let _ = writeln!(
            out,
            "{:<16}  {:>8.2}  {:>8.2}  {:>8.2}",
            line.name(),
            s.current,
            s.average,
            s.peak
        );
    }
    out
}

/// The peers that offer themselves as exit nodes, in the order they are tried, `*` on the one in use,
/// with their scores (ADR 0007), then why the one in use was chosen.
pub fn format_exit_nodes(status: &Status) -> String {
    let offering: Vec<&Device> = status
        .peers
        .iter()
        .filter(|d| d.offers_exit_node())
        .collect();
    if offering.is_empty() {
        return "No device offers itself as an exit node\n".into();
    }
    let candidate = |d: &Device| status.exit_candidates.iter().position(|c| c.id == d.id);
    let mut ordered = offering;
    ordered.sort_by_key(|d| candidate(d).unwrap_or(usize::MAX));
    let width = ordered.iter().map(|d| d.name.len()).max().unwrap_or(0);
    let mut out = String::new();
    for device in ordered {
        let mark = if status.exit_node_id.as_deref() == Some(device.id.as_str()) {
            "*"
        } else {
            " "
        };
        let online = if device.online { "online" } else { "offline" };
        let score = candidate(device)
            .map(|i| score_text(&status.exit_candidates[i]))
            .unwrap_or_default();
        let line = format!(
            "{mark} {:<width$}  {:<15}  {online:<7}  {score}",
            device.name,
            device.address_text()
        );
        let _ = writeln!(out, "{}", line.trim_end());
    }
    if let Some(label) = &status.exit_node {
        let _ = writeln!(out, "In use: {label}");
    }
    out
}

/// A candidate's score as the list and the menu show it, such as `score 35 ms (25 ms, DERP)`.
pub fn score_text(c: &ExitCandidate) -> String {
    let Some(score) = c.score_ms else {
        return "not measured".into();
    };
    let mut parts = vec![format!("{} ms", c.round_trip_ms.unwrap_or(score))];
    if !c.direct {
        parts.push("DERP".into());
    }
    if c.loss_percent > 0 {
        parts.push(format!("{}% lost", c.loss_percent));
    }
    if c.failed_recently {
        parts.push("failed recently".into());
    }
    format!("score {score} ms ({})", parts.join(", "))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use taillight_core::ipc::RelayLatency;

    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn commands() {
        let cases = [
            ("install", Command::Install),
            ("up", Command::Up),
            ("down", Command::Down),
            ("status", Command::Status { json: false }),
            ("status --json", Command::Status { json: true }),
            ("traffic", Command::Traffic { json: false }),
            ("traffic --json", Command::Traffic { json: true }),
            ("ip", Command::Ip(None)),
            ("ip mini", Command::Ip(Some("mini".into()))),
            (
                "whois 100.64.0.2:5900",
                Command::Whois {
                    who: "100.64.0.2:5900".into(),
                    json: false,
                },
            ),
            (
                "whois --json mini",
                Command::Whois {
                    who: "mini".into(),
                    json: true,
                },
            ),
            (
                "whois mini --json",
                Command::Whois {
                    who: "mini".into(),
                    json: true,
                },
            ),
            ("ping mini", Command::Ping("mini".into())),
            ("netcheck", Command::Netcheck { json: false }),
            ("netcheck --json", Command::Netcheck { json: true }),
            ("login", Command::Login),
            ("logout", Command::Logout),
            ("exit-node mini", Command::ExitNode(vec!["mini".into()])),
            (
                "exit-node 100.64.0.2",
                Command::ExitNode(vec!["100.64.0.2".into()]),
            ),
            (
                "exit-node nas mini auto",
                Command::ExitNode(vec!["nas".into(), "mini".into(), "auto".into()]),
            ),
            ("exit-node auto", Command::ExitNode(vec!["auto".into()])),
            ("exit-node off", Command::ExitNode(vec![])),
            ("exit-node list", Command::ExitNodeList),
            ("bypass list", Command::Bypass(BypassCommand::List)),
            ("portal check", Command::Portal(PortalCommand::Check)),
            ("portal sign-in", Command::Portal(PortalCommand::SignIn)),
            ("portal end", Command::Portal(PortalCommand::End)),
            (
                "bypass add 17.0.0.0/8",
                Command::Bypass(BypassCommand::Add("17.0.0.0/8".into())),
            ),
            (
                "bypass remove local",
                Command::Bypass(BypassCommand::Remove("local".into())),
            ),
            ("bypass reload", Command::Bypass(BypassCommand::Reload)),
            ("update check", Command::UpdateCheck),
            ("update install", Command::UpdateInstall),
            ("routes on", Command::Routes(true)),
            ("routes off", Command::Routes(false)),
            ("dns off", Command::Dns(false)),
            ("login-item on", Command::LoginItem(true)),
            ("login-item off", Command::LoginItem(false)),
            ("file targets", Command::FileTargets),
            (
                "file cp a.jpg b.pdf phone",
                Command::FileCp {
                    files: vec!["a.jpg".into(), "b.pdf".into()],
                    target: "phone".into(),
                },
            ),
            ("version", Command::Version),
        ];
        for (line, command) in cases {
            assert_eq!(parse(&args(line)), Ok(command), "{line}");
        }
    }

    #[test]
    fn wrong_command_lines_get_the_usage() {
        for line in [
            "",
            "help",
            "status --yaml",
            "exit-node",
            "up now",
            "whois",
            "whois --json",
            "ping",
            "ip a b",
            "file cp phone",
            "file",
        ] {
            assert_eq!(parse(&args(line)), Err(USAGE.to_string()), "{line:?}");
        }
        assert!(parse(&["exit-node".into(), "  ".into()]).is_err());
        assert!(parse(&["exit-node".into(), "a".into(), " ".into()]).is_err());
    }

    fn device(name: &str, last: u8, online: bool, exit: bool, routes: &[&str]) -> Device {
        Device {
            id: format!("id-{name}"),
            name: name.into(),
            dns_name: format!("{name}.example.ts.net"),
            ipv4: Ipv4Addr::new(100, 64, 0, last),
            ipv6: format!("fd7a:115c:a1e0::{last}").parse().unwrap(),
            online,
            exit_node_option: exit,
            subnet_routes: routes.iter().map(|r| r.to_string()).collect(),
            key: String::new(),
            os: String::new(),
            app: String::new(),
            user_id: 0,
            cur_addr: String::new(),
            relay: String::new(),
            peer_relay: String::new(),
            post_quantum: true,
            ..Default::default()
        }
    }

    #[test]
    fn status_text() {
        let status = Status {
            state: State::Running,
            this_device: Some(device("macbook", 1, true, false, &[])),
            peers: vec![
                Device {
                    cur_addr: "192.0.2.1:41641".into(),
                    ..device("mini", 2, true, true, &["192.168.50.0/24"])
                },
                device("phone", 3, false, false, &[]),
                Device {
                    relay: "nyc".into(),
                    ..device("nas", 4, true, false, &[])
                },
                Device {
                    cur_addr: "198.51.100.7:41641".into(),
                    small_packets: true,
                    ..device("pppoe", 6, true, false, &[])
                },
                Device {
                    post_quantum: false,
                    ..device("old", 5, true, false, &[])
                },
            ],
            exit_node: Some("mini".into()),
            ..Status::default()
        };
        assert_eq!(
            format_status(&status),
            "Connected, exit node mini\n\
             100.64.0.1       macbook  this Mac\n\
             100.64.0.2       mini     online, direct 192.0.2.1:41641, offers exit node, routes 192.168.50.0/24\n\
             100.64.0.3       phone    offline\n\
             100.64.0.4       nas      online, relay \"nyc\"\n\
             100.64.0.6       pppoe    online, direct (small packets) 198.51.100.7:41641\n\
             100.64.0.5       old      online, no post-quantum handshake, can't connect\n"
        );
    }

    #[test]
    fn whois_text() {
        let mut mini = device("mini", 2, true, false, &[]);
        mini.user_id = 7;
        mini.os = "macOS".into();
        let status = Status {
            peers: vec![mini],
            users: vec![User {
                id: 7,
                login_name: "someone@example.com".into(),
                display_name: "Someone".into(),
            }],
            ..Status::default()
        };
        for who in [
            "mini",
            "100.64.0.2",
            "100.64.0.2:5900",
            "[fd7a:115c:a1e0::2]:22",
            "fd7a:115c:a1e0::2",
        ] {
            let device = find(&status, who).unwrap();
            assert_eq!(
                format_whois(device, status.owner(device)),
                "mini.example.ts.net\n  addresses  100.64.0.2, fd7a:115c:a1e0::2\n  system     macOS\n  \
                 user       someone@example.com (Someone)\n"
            );
        }
        assert!(find(&status, "100.64.0.3").is_err());
        let tagged = Device {
            tagged: true,
            ..status.peers[0].clone()
        };
        assert!(format_whois(&tagged, status.owner(&tagged)).contains("none: the device has tags"));
    }

    #[test]
    fn ping_lines() {
        let mini = device("mini", 2, true, false, &[]);
        let relay = Way {
            relay: "nyc",
            ..Way::default()
        };
        assert_eq!(
            format_ping(&mini, Some(34_210), relay),
            "answer from mini (100.64.0.2) through relay \"nyc\" in 34.2 ms"
        );
        let direct = Way {
            cur_addr: "192.0.2.1:41641",
            ..Way::default()
        };
        assert_eq!(
            format_ping(&mini, Some(800), direct),
            "answer from mini (100.64.0.2) directly at 192.0.2.1:41641 in 0.8 ms"
        );
        // A peer relay is named before the DERP region, which may still be known.
        let peer_relay = Way {
            peer_relay: "192.0.2.9:7777:vni:7",
            relay: "nyc",
            ..Way::default()
        };
        assert_eq!(
            format_ping(&mini, Some(2_000), peer_relay),
            "answer from mini (100.64.0.2) through peer relay 192.0.2.9:7777:vni:7 in 2.0 ms"
        );
        assert_eq!(
            format_ping(&mini, None, relay),
            "no answer from mini (100.64.0.2)"
        );
    }

    /// A device that control gave no address of a family (fork #59) shows only those it has, and none made up.
    #[test]
    fn a_device_without_an_address_shows_only_those_it_has() {
        let mini = device("mini", 2, true, false, &[]);
        let only_v6 = Device {
            ipv4: std::net::Ipv4Addr::UNSPECIFIED,
            ..mini.clone()
        };
        assert_eq!(only_v6.address_text(), mini.ipv6.to_string());
        assert!(!format_whois(&only_v6, None).contains("0.0.0.0"));
        let none = Device {
            ipv6: std::net::Ipv6Addr::UNSPECIFIED,
            ..only_v6.clone()
        };
        assert_eq!(none.address_text(), "-");
        assert!(format_whois(&none, None).contains("addresses  none"));
        assert_eq!(
            format_ping(&none, None, Way::default()),
            "no answer from mini (-)"
        );
        let status = Status {
            peers: vec![none.clone()],
            ..Status::default()
        };
        assert!(
            find(&status, "0.0.0.0").is_err(),
            "no device is at an address it lacks"
        );
        assert!(!format_status(&status).contains("0.0.0.0"));
    }

    #[test]
    fn network_text() {
        let relay = |code: &str, name: &str, latency_us, is_home| RelayLatency {
            code: code.into(),
            name: name.into(),
            latency_us,
            is_home,
        };
        let report = NetworkReport {
            udp: true,
            addresses: vec!["192.0.2.1:41641".into()],
            mapping_varies_by_dest_ip: Some(false),
            port_mapping: Some("192.0.2.1:41641".into()),
            port_mapping_protocols: vec!["NAT-PMP".into(), "UPnP".into()],
            relays: vec![
                relay("nyc", "New York City", 12_300, true),
                relay("tor", "Toronto", 25_000, false),
            ],
        };
        assert_eq!(
            format_network(&report),
            "UDP                yes\n\
             outside addresses  192.0.2.1:41641\n\
             direct paths       easy to find: the router keeps one port for all destinations\n\
             port mapping       192.0.2.1:41641\n\
             router speaks      NAT-PMP, UPnP\n\
             relays, nearest first (* = this Mac's own)\n\
             * nyc     12.3 ms  New York City\n  tor     25.0 ms  Toronto\n"
        );
        let nothing = format_network(&NetworkReport::default());
        assert!(nothing.starts_with("UDP                no\noutside addresses  none\n"));
        assert!(nothing.ends_with("No relay has answered yet\n"));
    }

    #[test]
    fn exit_node_list() {
        let status = Status {
            state: State::Running,
            this_device: None,
            peers: vec![
                device("mini", 2, true, true, &[]),
                device("phone", 3, true, false, &[]),
                device("pi", 4, false, true, &[]),
            ],
            exit_node: Some("mini (first choice)".into()),
            exit_node_id: Some("id-mini".into()),
            ..Status::default()
        };
        assert_eq!(
            format_exit_nodes(&status),
            "* mini  100.64.0.2       online\n  pi    100.64.0.4       offline\nIn use: mini (first choice)\n"
        );
        // With auto's scores: in the order they are tried.
        let scored = Status {
            exit_node: Some("pi (auto, best: 21 ms)".into()),
            exit_node_id: Some("id-pi".into()),
            exit_candidates: vec![
                ExitCandidate {
                    id: "id-pi".into(),
                    name: "pi".into(),
                    score_ms: Some(21),
                    round_trip_ms: Some(21),
                    direct: true,
                    ..ExitCandidate::default()
                },
                ExitCandidate {
                    id: "id-mini".into(),
                    name: "mini".into(),
                    score_ms: Some(386),
                    round_trip_ms: Some(21),
                    loss_percent: 20,
                    failed_recently: true,
                    ..ExitCandidate::default()
                },
            ],
            ..status.clone()
        };
        assert_eq!(
            format_exit_nodes(&scored),
            "* pi    100.64.0.4       offline  score 21 ms (21 ms)\n  \
             mini  100.64.0.2       online   score 386 ms (21 ms, DERP, 20% lost, failed recently)\n\
             In use: pi (auto, best: 21 ms)\n"
        );
        let none = Status {
            peers: vec![device("phone", 3, true, false, &[])],
            ..status
        };
        assert_eq!(
            format_exit_nodes(&none),
            "No device offers itself as an exit node\n"
        );
    }

    #[test]
    fn a_stopped_tunnel_says_why() {
        let status = Status {
            state: State::Stopped,
            problem: "control says the node key has expired".into(),
            key_expiry: None,
            ..Status::default()
        };
        assert_eq!(
            format_status(&status),
            "Stopped: control says the node key has expired\n"
        );
        let waiting = Status {
            state: State::NeedsMachineAuth,
            ..Status::default()
        };
        assert_eq!(
            state_line(&waiting),
            "Waiting for an admin to approve this Mac"
        );
    }

    #[test]
    fn status_before_sign_in() {
        let status = Status {
            state: State::NeedsLogin,
            this_device: None,
            peers: vec![],
            exit_node: None,
            ..Status::default()
        };
        assert_eq!(
            format_status(&status),
            "Needs sign-in: run `taillight login`\n"
        );
    }

    #[test]
    fn key_expiry_from_two_weeks_before() {
        const DAY: u64 = 24 * 60 * 60;
        let now = 1_800_000_000;
        let expiring = |at: Option<u64>| {
            key_expiry_line(
                &Status {
                    key_expiry: at,
                    ..Status::default()
                },
                now,
            )
        };
        assert_eq!(expiring(None), None);
        assert_eq!(expiring(Some(now + 15 * DAY)), None);
        assert_eq!(
            expiring(Some(now + 14 * DAY)).as_deref(),
            Some("This Mac’s sign-in expires in 14 days")
        );
        assert_eq!(
            expiring(Some(now + DAY + 1)).as_deref(),
            Some("This Mac’s sign-in expires in 2 days")
        );
        assert_eq!(
            expiring(Some(now + 5 * 60 * 60)).as_deref(),
            Some("This Mac’s sign-in expires in 5 hours")
        );
        assert_eq!(
            expiring(Some(now + 60)).as_deref(),
            Some("This Mac’s sign-in expires within the hour")
        );
        // Expired: the state says so.
        assert_eq!(expiring(Some(now)), None);
        assert_eq!(expiring(Some(now - DAY)), None);
    }

    #[test]
    fn traffic_table() {
        let mbit = |at: u64, sent: u64, received: u64, exit_node: u64| Sample {
            at,
            sent_bytes: sent * 125_000,
            received_bytes: received * 125_000,
            exit_node_bytes: exit_node * 125_000,
            ..Sample::default()
        };
        let samples = [mbit(1, 1, 10, 0), mbit(2, 3, 50, 40), mbit(3, 2, 30, 20)];
        assert_eq!(
            format_traffic(&samples),
            "The last 3 s, in Mbit/s\n                       now   average      peak\n\
             sent                  2.00      2.00      3.00\n\
             received             30.00     30.00     50.00\n\
             total                32.00     32.00     53.00\n\
             exit node            20.00     20.00     40.00\n"
        );
        assert_eq!(format_traffic(&[]), "No traffic counted yet\n");
    }
}
