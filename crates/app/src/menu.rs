//! The menu bar app: the menu's contents from the tunnel's state, and its actions.

use std::sync::{Mutex, PoisonError};

use taillight_core::{
    ipc::{Device, State, Status},
    settings::AUTO,
    taildrop,
};
use taillight_mac_sys::{
    login_item,
    menu_bar::{MenuAction, MenuEntry, MenuHandler, MenuState},
    notification,
    traffic_window::TrafficSource,
    vpn::{Manager, VpnStatus},
};

use crate::{cli, run};

/// What the menu knows besides the tunnel: the outcome of the last action, if it is worth showing.
#[derive(Default)]
pub struct AppMenu {
    notice: Mutex<Option<String>>,
    /// Whether the last state was blocking, to notify once when blocking starts.
    blocking: Mutex<bool>,
}

impl AppMenu {
    pub(crate) fn set_notice(&self, notice: Option<String>) {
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
        let blocking = matches!(&tunnel, Tunnel::Up(status) if status.blocking);
        let was_blocking = std::mem::replace(
            &mut *self.blocking.lock().unwrap_or_else(PoisonError::into_inner),
            blocking,
        );
        if blocking && !was_blocking {
            notification::post(
                "blocking",
                "Internet blocked",
                "No exit node is healthy, so Taillight stopped internet traffic. To go online without \
                 one, choose Turn Exit Node Off in the Taillight menu.",
            );
        }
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
            // The menu bar opens the window and copies itself, on the main thread.
            MenuAction::Traffic | MenuAction::Copy(_) | MenuAction::ChooseFiles(_) => Ok(()),
            MenuAction::SendFiles { target, files } => {
                self.set_notice(Some(format!("Sending to {target}…")));
                run::installed()
                    .and_then(|m| run::ask_status(&m))
                    .and_then(|status| run::send_files(&status, &target, &files))
                    .and_then(|results| sent_line(&target, &results))
                    .map(|line| notification::post("taildrop-sent", &line, ""))
            }
            MenuAction::StartAtLogin(on) => login_item::set(on),
            MenuAction::SignIn => run::installed()
                .and_then(|m| run::start_login(&m))
                .map(|url| {
                    self.set_notice(url.map(|_| "Continue in your browser to sign in".into()));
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
        let label = if status.blocking {
            "none is healthy, so the internet is blocked"
        } else {
            label.as_str()
        };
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
            Some(i) => format!("{}  {}", device.name, quality(&status.exit_candidates[i])),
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

/// How an exit node is doing, for its menu item: the round trip, and whether it is relayed, loses
/// packets or failed lately.
fn quality(c: &taillight_core::ipc::ExitCandidate) -> String {
    let Some(score) = c.score_ms else {
        return "not measured yet".into();
    };
    let mut parts = vec![format!("{} ms", c.round_trip_ms.unwrap_or(score))];
    if !c.direct {
        parts.push("relayed".into());
    }
    if c.loss_percent > 0 {
        parts.push(format!("{}% lost", c.loss_percent));
    }
    if c.failed_recently {
        parts.push("failed recently".into());
    }
    parts.join(", ")
}

/// The first lines of the menu while the tunnel is up: the state in the menu's words, and why it
/// stopped, if it says, on a line of its own.
fn state_lines(status: &Status) -> Vec<String> {
    let state = match status.state {
        _ if status.blocking => "Internet blocked: no exit node is healthy",
        State::NeedsLogin => "Signed out",
        state => cli::state_text(state),
    };
    let mut lines = vec![state.to_string()];
    if !status.problem.is_empty() {
        lines.push(sentence(&status.problem));
    }
    lines
}

/// `text` with a capital first letter, as a line of the menu starts.
fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// The last entries before Quit: whether macOS opens Taillight at login; a click turns it over.
pub fn login_entries(on: bool) -> [MenuEntry; 2] {
    [
        MenuEntry::Separator,
        MenuEntry::Item {
            title: "Open at Login".into(),
            action: MenuAction::StartAtLogin(!on),
            checked: on,
            enabled: true,
        },
    ]
}

/// The menu's contents.
pub fn menu_state(tunnel: Tunnel, notice: Option<&str>) -> MenuState {
    let (mut lines, entries, connected, badge) = match tunnel {
        Tunnel::NotInstalled => (
            vec!["Not installed".to_string()],
            vec![item("Install…", MenuAction::Install)],
            false,
            "",
        ),
        Tunnel::Down => (
            vec!["Disconnected".to_string()],
            vec![item("Connect", MenuAction::Connect)],
            false,
            "",
        ),
        Tunnel::Connecting => (
            vec!["Connecting…".to_string()],
            vec![item("Disconnect", MenuAction::Disconnect)],
            false,
            "",
        ),
        Tunnel::Unknown(message) => (
            vec![message],
            vec![item("Disconnect", MenuAction::Disconnect)],
            false,
            "",
        ),
        Tunnel::Up(status) => {
            let mut lines = state_lines(&status);
            lines.extend(account(&status).map(str::to_string));
            if let Some(me) = &status.this_device {
                lines.push(format!("{}  {}", me.name, me.ipv4));
            }
            if let Some(exit) = &status.exit_node
                && !status.blocking
            {
                lines.push(format!("Exit node: {exit}"));
            }
            lines.extend(cli::key_expiry_line(&status, cli::now()));
            let mut entries = Vec::new();
            if status.blocking {
                entries.push(item("Turn Exit Node Off", MenuAction::ExitNode(Vec::new())));
                entries.push(MenuEntry::Separator);
            }
            if status.state == State::NeedsLogin {
                entries.push(item("Sign In…", MenuAction::SignIn));
            }
            if status.state == State::Running {
                entries.extend(device_menus(&status));
                entries.push(exit_node_menu(&status));
                entries.push(MenuEntry::Separator);
                entries.push(item("Show Traffic", MenuAction::Traffic));
                entries.push(MenuEntry::Separator);
            }
            entries.push(item("Disconnect", MenuAction::Disconnect));
            if status.state == State::Running {
                entries.push(item("Sign Out", MenuAction::SignOut));
            }
            let badge = if status.blocking { "Blocked" } else { "" };
            (
                lines,
                entries,
                status.state == State::Running && !status.blocking,
                badge,
            )
        }
    };
    if let Some(notice) = notice {
        lines.push(sentence(notice));
    }
    MenuState {
        lines,
        entries,
        connected,
        badge: badge.into(),
    }
}

/// The account this Mac is signed in with, as its login name.
fn account(status: &Status) -> Option<&str> {
    let me = status.this_device.as_ref()?;
    let user = status.users.iter().find(|u| u.id == me.user_id)?;
    Some(user.login_name.as_str()).filter(|n| !n.is_empty())
}

/// *My Devices*, this user's other devices, then *Network Devices*, everyone else's, if any. Each
/// says whether it is online; a click copies its address.
/// What sending said: how many files went, or the first failure.
fn sent_line(target: &str, results: &[Result<u64, String>]) -> Result<String, String> {
    if let Some(Err(message)) = results.iter().find(|result| result.is_err()) {
        return Err(message.clone());
    }
    Ok(match results.len() {
        1 => format!("Sent a file to {target}"),
        n => format!("Sent {n} files to {target}"),
    })
}

fn device_menus(status: &Status) -> Vec<MenuEntry> {
    let mine = |d: &&Device| {
        status
            .this_device
            .as_ref()
            .is_some_and(|me| me.user_id == d.user_id)
    };
    let entry = |d: &Device| MenuEntry::Item {
        title: format!(
            "{}  {}{}",
            d.name,
            d.ipv4,
            if d.online { "" } else { "  offline" }
        ),
        action: MenuAction::Copy(d.ipv4.to_string()),
        checked: false,
        enabled: true,
    };
    let (own, others): (Vec<&Device>, Vec<&Device>) = status.peers.iter().partition(mine);
    let mut menus = vec![MenuEntry::Submenu {
        title: "My Devices".into(),
        entries: if own.is_empty() {
            vec![MenuEntry::Item {
                title: "No other devices".into(),
                action: MenuAction::Copy(String::new()),
                checked: false,
                enabled: false,
            }]
        } else {
            own.into_iter().map(entry).collect()
        },
    }];
    if !others.is_empty() {
        menus.push(MenuEntry::Submenu {
            title: "Network Devices".into(),
            entries: others.into_iter().map(entry).collect(),
        });
    }
    if status.taildrop {
        let targets = taildrop::targets(status);
        menus.push(MenuEntry::Submenu {
            title: "Send File To".into(),
            entries: if targets.is_empty() {
                vec![MenuEntry::Item {
                    title: "No device can receive files now".into(),
                    action: MenuAction::Copy(String::new()),
                    checked: false,
                    enabled: false,
                }]
            } else {
                targets
                    .into_iter()
                    .map(|d| MenuEntry::Item {
                        title: format!("{}…", d.name),
                        action: MenuAction::ChooseFiles(d.name.clone()),
                        checked: false,
                        enabled: true,
                    })
                    .collect()
            },
        });
    }
    menus
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use taillight_core::ipc::User;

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
            ..Default::default()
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
            Some("Continue in your browser to sign in"),
        );
        assert!(state.connected);
        assert_eq!(
            state.lines,
            [
                "Connected",
                "macbook  100.64.0.1",
                "Exit node: mini",
                "Continue in your browser to sign in"
            ]
        );
        assert_eq!(
            state.entries[2..],
            [
                MenuEntry::Separator,
                item("Show Traffic", MenuAction::Traffic),
                MenuEntry::Separator,
                item("Disconnect", MenuAction::Disconnect),
                item("Sign Out", MenuAction::SignOut)
            ]
        );
    }

    #[test]
    fn shows_the_account_and_the_devices_with_a_click_that_copies() {
        let status = Status {
            state: State::Running,
            this_device: Some(Device { user_id: 7, ..me() }),
            peers: vec![
                Device {
                    user_id: 7,
                    ..peer("mini", true, true)
                },
                Device {
                    ipv4: Ipv4Addr::new(100, 64, 0, 3),
                    user_id: 7,
                    ..peer("nas", false, false)
                },
                Device {
                    user_id: 8,
                    ..peer("printer", true, false)
                },
            ],
            users: vec![User {
                id: 7,
                login_name: "pat@example.com".into(),
                display_name: "Pat".into(),
            }],
            ..Status::default()
        };
        let state = menu_state(Tunnel::Up(Box::new(status)), None);
        assert_eq!(
            state.lines,
            ["Connected", "pat@example.com", "macbook  100.64.0.1"]
        );
        assert_eq!(state.badge, "");
        let copy = |title: &str, address: &str| MenuEntry::Item {
            title: title.into(),
            action: MenuAction::Copy(address.into()),
            checked: false,
            enabled: true,
        };
        assert_eq!(
            state.entries[..2],
            [
                MenuEntry::Submenu {
                    title: "My Devices".into(),
                    entries: vec![
                        copy("mini  100.64.0.1", "100.64.0.1"),
                        copy("nas  100.64.0.3  offline", "100.64.0.3"),
                    ],
                },
                MenuEntry::Submenu {
                    title: "Network Devices".into(),
                    entries: vec![copy("printer  100.64.0.1", "100.64.0.1")],
                },
            ]
        );
    }

    #[test]
    fn send_file_lists_own_devices_that_take_files() {
        let status = Status {
            state: State::Running,
            this_device: Some(Device { user_id: 7, ..me() }),
            peers: vec![
                Device {
                    user_id: 7,
                    peerapi_port: Some(41000),
                    ..peer("phone", true, false)
                },
                Device {
                    user_id: 8,
                    peerapi_port: Some(41000),
                    ..peer("theirs", true, false)
                },
            ],
            taildrop: true,
            ..Status::default()
        };
        let send = |status: &Status| {
            device_menus(status).into_iter().find(
                |entry| matches!(entry, MenuEntry::Submenu { title, .. } if title == "Send File To"),
            )
        };
        assert_eq!(
            send(&status),
            Some(MenuEntry::Submenu {
                title: "Send File To".into(),
                entries: vec![MenuEntry::Item {
                    title: "phone…".into(),
                    action: MenuAction::ChooseFiles("phone".into()),
                    checked: false,
                    enabled: true,
                }],
            })
        );
        assert_eq!(
            send(&Status {
                taildrop: false,
                ..status
            }),
            None
        );
        assert_eq!(
            sent_line("phone", &[Ok(1), Ok(2)]),
            Ok("Sent 2 files to phone".to_string())
        );
        assert_eq!(
            sent_line("phone", &[Ok(1), Err("no".into())]),
            Err("no".into())
        );
    }

    #[test]
    fn blocking_says_so_and_offers_the_way_out_first() {
        let status = Status {
            state: State::Running,
            this_device: Some(me()),
            exit_node: Some("none healthy, blocking: gone not found".into()),
            exit_nodes: vec!["gone".into()],
            blocking: true,
            ..Status::default()
        };
        let state = menu_state(Tunnel::Up(Box::new(status)), None);
        assert_eq!(state.badge, "Blocked");
        assert!(!state.connected, "the icon shows the internet as cut off");
        assert_eq!(
            state.lines,
            [
                "Internet blocked: no exit node is healthy",
                "macbook  100.64.0.1"
            ]
        );
        assert_eq!(
            state.entries[0],
            item("Turn Exit Node Off", MenuAction::ExitNode(Vec::new()))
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
            ["Signed out", "This Mac's key has expired: sign in again"]
        );
        assert_eq!(state.entries[0], item("Sign In…", MenuAction::SignIn));
    }

    #[test]
    fn open_at_login_shows_its_state_and_turns_it_over() {
        for on in [false, true] {
            let [separator, login] = login_entries(on);
            assert_eq!(separator, MenuEntry::Separator);
            assert_eq!(
                login,
                MenuEntry::Item {
                    title: "Open at Login".into(),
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
                check("pi  21 ms", &["pi"], true, true),
                check("mini  not measured yet", &["mini"], false, true),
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
