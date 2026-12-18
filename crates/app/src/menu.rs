//! The menu bar app: the menu's contents from the tunnel's state, and its actions.

use std::sync::{Mutex, PoisonError};

use taillight_core::{
    ipc::{State, Status},
    settings::AUTO,
};
use taillight_mac_sys::{
    login_item,
    menu_bar::{MenuAction, MenuEntry, MenuHandler, MenuState},
    traffic_window::TrafficSource,
    vpn::{Manager, VpnStatus},
};

use crate::{cli, run};

/// What the menu knows besides the tunnel: the outcome of the last action, if it is worth showing.
#[derive(Default)]
pub struct AppMenu {
    notice: Mutex<Option<String>>,
}

impl AppMenu {
    fn set_notice(&self, notice: Option<String>) {
        *self.notice.lock().unwrap_or_else(PoisonError::into_inner) = notice;
    }

    fn notice(&self) -> Option<String> {
        self.notice
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl TrafficSource for AppMenu {
    fn samples(&self, since: u64) -> Result<Vec<taillight_core::traffic::Sample>, String> {
        let manager = run::installed()?;
        if manager.status() != VpnStatus::Connected {
            return Err("Taillight is disconnected".into());
        }
        run::ask_traffic(&manager, since)
    }
}

impl MenuHandler for AppMenu {
    fn state(&self) -> MenuState {
        let notice = self.notice();
        let manager = match Manager::load() {
            Ok(manager) => manager,
            Err(message) => return menu_state(Tunnel::Unknown(message), notice.as_deref()),
        };
        let tunnel = match manager {
            None => Tunnel::NotInstalled,
            Some(manager) => match manager.status() {
                VpnStatus::Connected => match run::ask_status(&manager) {
                    Ok(status) => Tunnel::Up(Box::new(status)),
                    Err(message) => Tunnel::Unknown(message),
                },
                VpnStatus::Connecting | VpnStatus::Reasserting => Tunnel::Connecting,
                _ => Tunnel::Down,
            },
        };
        let mut state = menu_state(tunnel, notice.as_deref());
        state.entries.extend(login_entries(login_item::is_on()));
        state
    }

    fn act(&self, action: MenuAction) {
        self.set_notice(match action {
            MenuAction::Install => Some("Allow Taillight in System Settings when asked".into()),
            MenuAction::SignIn => Some("Signing in…".into()),
            _ => None,
        });
        let is_sign_in = action == MenuAction::SignIn;
        let result = match action {
            MenuAction::Install => run::install(),
            MenuAction::Connect => run::up(),
            MenuAction::Disconnect => run::installed().and_then(|m| run::down(&m)),
            MenuAction::SignOut => run::installed().and_then(|m| run::sign_out(&m)),
            MenuAction::ExitNode(name) => run::load_settings().and_then(|settings| {
                run::apply(&taillight_core::Settings {
                    exit_nodes: name,
                    ..settings
                })
            }),
            // The menu bar opens the window itself, on the main thread.
            MenuAction::Traffic => Ok(()),
            MenuAction::StartAtLogin(on) => login_item::set(on),
            MenuAction::SignIn => run::installed()
                .and_then(|m| run::start_login(&m))
                .map(|url| {
                    self.set_notice(url.map(|_| "Finish signing in in the browser".into()));
                }),
        };
        match result {
            Ok(()) if !is_sign_in => self.set_notice(None),
            Ok(()) => {}
            Err(message) => self.set_notice(Some(message)),
        }
    }
}

/// The tunnel as the menu sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tunnel {
    /// No VPN configuration yet.
    NotInstalled,
    /// Disconnected.
    Down,
    /// Coming up.
    Connecting,
    /// Connected, with the tunnel's status.
    Up(Box<Status>),
    /// Something failed while asking.
    Unknown(String),
}

fn item(title: &str, action: MenuAction) -> MenuEntry {
    MenuEntry::Item {
        title: title.into(),
        action,
        checked: false,
        enabled: true,
    }
}

/// The Exit Node submenu: the node in use and why, None, Auto, then each peer that offers itself, with
/// in the order they are tried with their scores, and a check mark on the one in use (ADR 0007).
/// Choosing a peer makes it the only one wanted.
fn exit_node_menu(status: &Status) -> MenuEntry {
    let mut entries = Vec::new();
    if let Some(label) = &status.exit_node {
        entries.push(MenuEntry::Item {
            title: format!("In use: {label}"),
            action: MenuAction::ExitNode(status.exit_nodes.clone()),
            checked: false,
            enabled: false,
        });
        entries.push(MenuEntry::Separator);
    }
    entries.push(MenuEntry::Item {
        title: "None".into(),
        action: MenuAction::ExitNode(Vec::new()),
        checked: status.exit_nodes.is_empty(),
        enabled: true,
    });
    entries.push(MenuEntry::Item {
        title: "Auto".into(),
        action: MenuAction::ExitNode(vec![AUTO.into()]),
        checked: status.exit_nodes == [AUTO],
        enabled: true,
    });
    let mut offering: Vec<_> = status.peers.iter().filter(|d| d.exit_node_option).collect();
    let candidate = |id: &str| status.exit_candidates.iter().position(|c| c.id == id);
    offering.sort_by_key(|d| candidate(&d.id).unwrap_or(usize::MAX));
    if !offering.is_empty() {
        entries.push(MenuEntry::Separator);
    }
    for device in offering {
        let title = match candidate(&device.id) {
            Some(i) => format!(
                "{} — {}",
                device.name,
                cli::score_text(&status.exit_candidates[i])
            ),
            None => device.name.clone(),
        };
        entries.push(MenuEntry::Item {
            title,
            action: MenuAction::ExitNode(vec![device.name.clone()]),
            checked: status.exit_node_id.as_deref() == Some(device.id.as_str()),
            enabled: device.online,
        });
    }
    MenuEntry::Submenu {
        title: "Exit Node".into(),
        entries,
    }
}

/// The last entries before Quit: whether macOS opens Taillight at login; a click turns it over.
pub fn login_entries(on: bool) -> [MenuEntry; 2] {
    [
        MenuEntry::Separator,
        MenuEntry::Item {
            title: "Start at Login".into(),
            action: MenuAction::StartAtLogin(!on),
            checked: on,
            enabled: true,
        },
    ]
}

/// The menu's contents.
pub fn menu_state(tunnel: Tunnel, notice: Option<&str>) -> MenuState {
    let (mut lines, entries, connected) = match tunnel {
        Tunnel::NotInstalled => (
            vec!["Not installed".to_string()],
            vec![item("Install…", MenuAction::Install)],
            false,
        ),
        Tunnel::Down => (
            vec!["Disconnected".to_string()],
            vec![item("Connect", MenuAction::Connect)],
            false,
        ),
        Tunnel::Connecting => (
            vec!["Connecting…".to_string()],
            vec![item("Disconnect", MenuAction::Disconnect)],
            false,
        ),
        Tunnel::Unknown(message) => (
            vec![message],
            vec![item("Disconnect", MenuAction::Disconnect)],
            false,
        ),
        Tunnel::Up(status) => {
            let mut lines = vec![cli::state_line(&status)];
            if let Some(me) = &status.this_device {
                lines.push(format!("{}  {}", me.name, me.ipv4));
            }
            if let Some(exit) = &status.exit_node {
                lines.push(format!("Exit node: {exit}"));
            }
            lines.extend(cli::key_expiry_line(&status, cli::now()));
            let mut entries = Vec::new();
            if status.state == State::NeedsLogin {
                entries.push(item("Sign In…", MenuAction::SignIn));
            }
            if status.state == State::Running {
                entries.push(exit_node_menu(&status));
                entries.push(item("Traffic…", MenuAction::Traffic));
                entries.push(item("Sign Out", MenuAction::SignOut));
            }
            entries.push(item("Disconnect", MenuAction::Disconnect));
            (lines, entries, status.state == State::Running)
        }
    };
    if let Some(notice) = notice {
        lines.push(notice.to_string());
    }
    MenuState {
        lines,
        entries,
        connected,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use taillight_core::ipc::Device;

    use super::*;

    fn me() -> Device {
        Device {
            id: "id-macbook".into(),
            name: "macbook".into(),
            dns_name: "macbook.example.ts.net".into(),
            ipv4: Ipv4Addr::new(100, 64, 0, 1),
            ipv6: "fd7a:115c:a1e0::1".parse().unwrap(),
            online: true,
            exit_node_option: false,
            subnet_routes: vec![],
            key: String::new(),
            os: String::new(),
            app: String::new(),
            user_id: 0,
            cur_addr: String::new(),
            relay: String::new(),
            post_quantum: true,
        }
    }

    #[test]
    fn each_state_offers_the_next_step() {
        assert_eq!(
            menu_state(Tunnel::NotInstalled, None).entries,
            [item("Install…", MenuAction::Install)]
        );
        assert_eq!(
            menu_state(Tunnel::Down, None).entries,
            [item("Connect", MenuAction::Connect)]
        );
        let needs_login = Status {
            state: State::NeedsLogin,
            this_device: None,
            peers: vec![],
            exit_node: None,
            ..Status::default()
        };
        assert_eq!(
            menu_state(Tunnel::Up(Box::new(needs_login)), None).entries,
            [
                item("Sign In…", MenuAction::SignIn),
                item("Disconnect", MenuAction::Disconnect)
            ]
        );
    }

    #[test]
    fn connected_shows_this_mac_and_the_exit_node() {
        let status = Status {
            state: State::Running,
            this_device: Some(me()),
            peers: vec![],
            exit_node: Some("mini".into()),
            ..Status::default()
        };
        let state = menu_state(
            Tunnel::Up(Box::new(status)),
            Some("Finish signing in in the browser"),
        );
        assert!(state.connected);
        assert_eq!(
            state.lines,
            [
                "Connected",
                "macbook  100.64.0.1",
                "Exit node: mini",
                "Finish signing in in the browser"
            ]
        );
        assert_eq!(
            state.entries[1..],
            [
                item("Traffic…", MenuAction::Traffic),
                item("Sign Out", MenuAction::SignOut),
                item("Disconnect", MenuAction::Disconnect)
            ]
        );
    }

    #[test]
    fn a_key_that_expires_soon_shows_and_an_expired_one_asks_to_sign_in() {
        let soon = Status {
            state: State::Running,
            key_expiry: Some(cli::now() + 3 * 24 * 60 * 60),
            ..Status::default()
        };
        let lines = menu_state(Tunnel::Up(Box::new(soon)), None).lines;
        assert_eq!(lines, ["Connected", "Key expires in 3 days"]);

        let expired = Status {
            state: State::NeedsLogin,
            problem: "this Mac's key has expired: sign in again".into(),
            key_expiry: Some(cli::now() - 60),
            ..Status::default()
        };
        let state = menu_state(Tunnel::Up(Box::new(expired)), None);
        assert_eq!(
            state.lines,
            ["Needs sign-in: run `taillight login`: this Mac's key has expired: sign in again"]
        );
        assert_eq!(state.entries[0], item("Sign In…", MenuAction::SignIn));
    }

    #[test]
    fn start_at_login_shows_its_state_and_turns_it_over() {
        for on in [false, true] {
            let [separator, login] = login_entries(on);
            assert_eq!(separator, MenuEntry::Separator);
            assert_eq!(
                login,
                MenuEntry::Item {
                    title: "Start at Login".into(),
                    action: MenuAction::StartAtLogin(!on),
                    checked: on,
                    enabled: true,
                }
            );
        }
    }

    fn peer(name: &str, online: bool, exit: bool) -> Device {
        Device {
            name: name.into(),
            id: format!("id-{name}"),
            online,
            exit_node_option: exit,
            ..me()
        }
    }

    fn check(title: &str, wanted: &[&str], checked: bool, enabled: bool) -> MenuEntry {
        MenuEntry::Item {
            title: title.into(),
            action: MenuAction::ExitNode(wanted.iter().map(|s| s.to_string()).collect()),
            checked,
            enabled,
        }
    }

    #[test]
    fn exit_node_submenu() {
        let peers = vec![
            peer("mini", true, true),
            peer("phone", true, false),
            peer("pi", false, true),
        ];
        let status = Status {
            state: State::Running,
            peers,
            exit_node: Some("mini (nas failed: no reply through it)".into()),
            exit_node_id: Some("id-mini".into()),
            exit_nodes: vec!["nas".into(), "mini".into()],
            ..Status::default()
        };
        let MenuEntry::Submenu { title, entries } = exit_node_menu(&status) else {
            panic!("not a submenu")
        };
        assert_eq!(title, "Exit Node");
        assert_eq!(
            entries,
            [
                check(
                    "In use: mini (nas failed: no reply through it)",
                    &["nas", "mini"],
                    false,
                    false
                ),
                MenuEntry::Separator,
                check("None", &[], false, true),
                check("Auto", &[AUTO], false, true),
                MenuEntry::Separator,
                check("mini", &["mini"], true, true),
                check("pi", &["pi"], false, false),
            ]
        );
    }

    #[test]
    fn exit_nodes_show_their_scores_in_order() {
        let status = Status {
            state: State::Running,
            peers: vec![peer("mini", true, true), peer("pi", true, true)],
            exit_node: Some("pi (auto, best: 21 ms)".into()),
            exit_node_id: Some("id-pi".into()),
            exit_nodes: vec![AUTO.into()],
            exit_candidates: vec![
                taillight_core::ipc::ExitCandidate {
                    id: "id-pi".into(),
                    name: "pi".into(),
                    score_ms: Some(21),
                    round_trip_ms: Some(21),
                    direct: true,
                    ..Default::default()
                },
                taillight_core::ipc::ExitCandidate {
                    id: "id-mini".into(),
                    name: "mini".into(),
                    ..Default::default()
                },
            ],
            ..Status::default()
        };
        let MenuEntry::Submenu { entries, .. } = exit_node_menu(&status) else {
            panic!("not a submenu")
        };
        assert_eq!(
            entries[5..],
            [
                check("pi — score 21 ms (21 ms)", &["pi"], true, true),
                check("mini — not measured", &["mini"], false, true),
            ]
        );
    }

    #[test]
    fn none_healthy_is_shown_with_auto_checked() {
        let status = Status {
            state: State::Running,
            exit_node: Some("none healthy, blocking".into()),
            exit_nodes: vec![AUTO.into()],
            ..Status::default()
        };
        let MenuEntry::Submenu { entries, .. } = exit_node_menu(&status) else {
            panic!("not a submenu")
        };
        assert_eq!(
            entries,
            [
                check("In use: none healthy, blocking", &[AUTO], false, false),
                MenuEntry::Separator,
                check("None", &[], false, true),
                check("Auto", &[AUTO], true, true),
            ]
        );
    }
}
