//! The command line: what was asked, and how status reads. No I/O.

use std::fmt::Write as _;

use taillight_core::ipc::{Device, State, Status};

/// What to print when the command line is wrong.
pub const USAGE: &str = "\
usage: taillight <command>

  install            install the tunnel and its VPN configuration (asks for approval)
  up                 connect
  down               disconnect
  status [--json]    this Mac, the other devices and the exit node
  login              sign in: opens the sign-in page in the browser
  exit-node NAME     send everything through NAME (name, MagicDNS name or address)
  exit-node off      stop using an exit node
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
    /// Sign in.
    Login,
    /// Choose the exit node, or none.
    ExitNode(Option<String>),
    /// Print the version.
    Version,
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
        ["login"] => Ok(Command::Login),
        ["exit-node", "off"] => Ok(Command::ExitNode(None)),
        ["exit-node", name] if !name.trim().is_empty() => {
            Ok(Command::ExitNode(Some(name.trim().to_string())))
        }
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

/// The status as text: the state, then one line per device, this Mac first.
pub fn format_status(status: &Status) -> String {
    let mut out = String::from(state_text(status.state));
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
            ("login", Command::Login),
            ("exit-node mini", Command::ExitNode(Some("mini".into()))),
            (
                "exit-node 100.64.0.2",
                Command::ExitNode(Some("100.64.0.2".into())),
            ),
            ("exit-node off", Command::ExitNode(None)),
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
        }
    }

    #[test]
    fn status_text() {
        let status = Status {
            state: State::Running,
            this_device: Some(device("macbook", 1, true, false, &[])),
            peers: vec![
                device("mini", 2, true, true, &["192.168.50.0/24"]),
                device("phone", 3, false, false, &[]),
            ],
            exit_node: Some("mini".into()),
        };
        assert_eq!(
            format_status(&status),
            "Connected, exit node mini\n\
             100.64.0.1       macbook  this Mac\n\
             100.64.0.2       mini     online, offers exit node, routes 192.168.50.0/24\n\
             100.64.0.3       phone    offline\n"
        );
    }

    #[test]
    fn status_before_sign_in() {
        let status = Status {
            state: State::NeedsLogin,
            this_device: None,
            peers: vec![],
            exit_node: None,
        };
        assert_eq!(
            format_status(&status),
            "Needs sign-in: run `taillight login`\n"
        );
    }
}
