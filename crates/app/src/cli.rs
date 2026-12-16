//! The command line: what was asked, and how status reads. No I/O.

use std::fmt::Write as _;

use taillight_core::ipc::{Device, State, Status};

/// What to print when the command line is wrong.
pub const USAGE: &str = "\
usage: taillight <command>

  install            install the tunnel and its VPN configuration (asks for approval)
  up                 connect
  down               disconnect
  status [--json]    this Mac, the other devices and the exit node (JSON as Go's `tailscale status --json`)
  whois [--json] IP  the device with this tailnet address, and its owner
  login              sign in: opens the sign-in page in the browser
  exit-node NAME     send everything through NAME (name, MagicDNS name or address)
  exit-node off      stop using an exit node
  exit-node list     the devices that offer themselves as exit nodes
  bypass list        what goes directly while an exit node is on
  bypass add ENTRY   add a network (17.0.0.0/8, 2620:149::/32) or `local`
  bypass remove ENTRY
  bypass reload      apply the settings file after editing it by hand
  routes on|off      use other devices' subnet routes
  dns on|off         use the tailnet's DNS settings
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
    /// Show the device with this tailnet address.
    Whois {
        /// The address.
        address: std::net::IpAddr,
        /// JSON instead of text.
        json: bool,
    },
    /// Sign in.
    Login,
    /// Choose the exit node, or none.
    ExitNode(Option<String>),
    /// List the exit nodes.
    ExitNodeList,
    /// Show or change the bypass list.
    Bypass(BypassCommand),
    /// Use other devices' subnet routes, or not.
    Routes(bool),
    /// Use the tailnet's DNS settings, or not.
    Dns(bool),
    /// Print the version.
    Version,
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
        ["whois", address] | ["whois", "--json", address] => Ok(Command::Whois {
            address: address
                .parse()
                .map_err(|_| format!("not an address: {address}"))?,
            json: args.len() == 3,
        }),
        ["login"] => Ok(Command::Login),
        ["exit-node", "off"] => Ok(Command::ExitNode(None)),
        ["exit-node", "list"] => Ok(Command::ExitNodeList),
        ["exit-node", name] if !name.trim().is_empty() => {
            Ok(Command::ExitNode(Some(name.trim().to_string())))
        }
        ["bypass", "list"] => Ok(Command::Bypass(BypassCommand::List)),
        ["bypass", "add", entry] => Ok(Command::Bypass(BypassCommand::Add(entry.to_string()))),
        ["bypass", "remove", entry] => {
            Ok(Command::Bypass(BypassCommand::Remove(entry.to_string())))
        }
        ["bypass", "reload"] => Ok(Command::Bypass(BypassCommand::Reload)),
        ["routes", word] if on_off(word).is_some() => {
            Ok(Command::Routes(on_off(word) == Some(true)))
        }
        ["dns", word] if on_off(word).is_some() => Ok(Command::Dns(on_off(word) == Some(true))),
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

/// The status as text: the state, then one line per device, this Mac first.
pub fn format_status(status: &Status) -> String {
    let mut out = state_line(status);
    if let Some(exit) = &status.exit_node {
        let _ = write!(out, ", exit node {exit}");
    }
    out.push('\n');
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
            notes.push(format!("direct {}", device.cur_addr));
        } else if !device.relay.is_empty() {
            notes.push(format!("relay \"{}\"", device.relay));
        }
        if device.exit_node_option {
            notes.push("offers exit node".into());
        }
        if !device.subnet_routes.is_empty() {
            notes.push(format!("routes {}", device.subnet_routes.join(" ")));
        }
        let _ = writeln!(
            out,
            "{:<15}  {:<width$}  {}",
            device.ipv4.to_string(),
            device.name,
            notes.join(", ")
        );
    }
    out
}

/// `whois` as text, from its JSON: the device's name, then its owner, system and app.
pub fn format_whois(whois: &serde_json::Value) -> String {
    let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_owned();
    let node = &whois["Node"];
    let mut out = format!("{}\n", text(&node["Name"]).trim_end_matches('.'));
    let owner = text(&whois["UserProfile"]["LoginName"]);
    for (label, value) in [
        ("owner", owner),
        ("os", text(&node["Hostinfo"]["OS"])),
        ("app", text(&node["Hostinfo"]["App"])),
    ] {
        if !value.is_empty() {
            let _ = writeln!(out, "  {label:<6}{value}");
        }
    }
    out
}

/// The peers that offer themselves as exit nodes, `*` on the one in use.
pub fn format_exit_nodes(status: &Status) -> String {
    let offering: Vec<&Device> = status.peers.iter().filter(|d| d.exit_node_option).collect();
    if offering.is_empty() {
        return "No device offers itself as an exit node\n".into();
    }
    let width = offering.iter().map(|d| d.name.len()).max().unwrap_or(0);
    let mut out = String::new();
    for device in offering {
        let mark = if status.exit_node.as_deref() == Some(device.name.as_str()) {
            "*"
        } else {
            " "
        };
        let online = if device.online { "online" } else { "offline" };
        let _ = writeln!(
            out,
            "{mark} {:<width$}  {:<15}  {online}",
            device.name,
            device.ipv4.to_string()
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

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
            (
                "whois 100.64.0.2",
                Command::Whois {
                    address: "100.64.0.2".parse().unwrap(),
                    json: false,
                },
            ),
            (
                "whois --json fd7a:115c:a1e0::2",
                Command::Whois {
                    address: "fd7a:115c:a1e0::2".parse().unwrap(),
                    json: true,
                },
            ),
            ("login", Command::Login),
            ("exit-node mini", Command::ExitNode(Some("mini".into()))),
            (
                "exit-node 100.64.0.2",
                Command::ExitNode(Some("100.64.0.2".into())),
            ),
            ("exit-node off", Command::ExitNode(None)),
            ("exit-node list", Command::ExitNodeList),
            ("bypass list", Command::Bypass(BypassCommand::List)),
            (
                "bypass add 17.0.0.0/8",
                Command::Bypass(BypassCommand::Add("17.0.0.0/8".into())),
            ),
            (
                "bypass remove local",
                Command::Bypass(BypassCommand::Remove("local".into())),
            ),
            ("bypass reload", Command::Bypass(BypassCommand::Reload)),
            ("routes on", Command::Routes(true)),
            ("routes off", Command::Routes(false)),
            ("dns off", Command::Dns(false)),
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
            "exit-node a b",
        ] {
            assert_eq!(parse(&args(line)), Err(USAGE.to_string()), "{line:?}");
        }
        assert!(parse(&["exit-node".into(), "  ".into()]).is_err());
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
             100.64.0.4       nas      online, relay \"nyc\"\n"
        );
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
            exit_node: Some("mini".into()),
            ..Status::default()
        };
        assert_eq!(
            format_exit_nodes(&status),
            "* mini  100.64.0.2       online\n  pi    100.64.0.4       offline\n"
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
}
