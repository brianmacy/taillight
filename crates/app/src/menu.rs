//! The menu bar app: the menu's contents from the tunnel's state, and its actions.

use std::sync::{Mutex, PoisonError};

use taillight_core::ipc::{State, Status};
use taillight_mac_sys::{
    menu_bar::{MenuAction, MenuHandler, MenuState},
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
                    Ok(status) => Tunnel::Up(status),
                    Err(message) => Tunnel::Unknown(message),
                },
                VpnStatus::Connecting | VpnStatus::Reasserting => Tunnel::Connecting,
                _ => Tunnel::Down,
            },
        };
        menu_state(tunnel, notice.as_deref())
    }

    fn act(&self, action: MenuAction) {
        self.set_notice(match action {
            MenuAction::Install => Some("Allow Taillight in System Settings when asked".into()),
            MenuAction::SignIn => Some("Signing in…".into()),
            _ => None,
        });
        let result = match action {
            MenuAction::Install => run::install(),
            MenuAction::Connect => run::up(),
            MenuAction::Disconnect => run::installed().and_then(|m| m.stop()),
            MenuAction::SignIn => run::installed()
                .and_then(|m| run::start_login(&m))
                .map(|url| {
                    self.set_notice(url.map(|_| "Finish signing in in the browser".into()));
                }),
        };
        match result {
            Ok(()) if action != MenuAction::SignIn => self.set_notice(None),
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
    Up(Status),
    /// Something failed while asking.
    Unknown(String),
}

/// The menu's contents.
pub fn menu_state(tunnel: Tunnel, notice: Option<&str>) -> MenuState {
    let (mut lines, actions, connected) = match tunnel {
        Tunnel::NotInstalled => (
            vec!["Not installed".to_string()],
            vec![MenuAction::Install],
            false,
        ),
        Tunnel::Down => (
            vec!["Disconnected".to_string()],
            vec![MenuAction::Connect],
            false,
        ),
        Tunnel::Connecting => (
            vec!["Connecting…".to_string()],
            vec![MenuAction::Disconnect],
            false,
        ),
        Tunnel::Unknown(message) => (vec![message], vec![MenuAction::Disconnect], false),
        Tunnel::Up(status) => {
            let mut lines = vec![cli::state_text(status.state).to_string()];
            if let Some(me) = &status.this_device {
                lines.push(format!("{}  {}", me.name, me.ipv4));
            }
            if let Some(exit) = &status.exit_node {
                lines.push(format!("Exit node: {exit}"));
            }
            let mut actions = Vec::new();
            if status.state == State::NeedsLogin {
                actions.push(MenuAction::SignIn);
            }
            actions.push(MenuAction::Disconnect);
            (lines, actions, status.state == State::Running)
        }
    };
    if let Some(notice) = notice {
        lines.push(notice.to_string());
    }
    MenuState {
        lines,
        actions,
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
        }
    }

    #[test]
    fn each_state_offers_the_next_step() {
        assert_eq!(
            menu_state(Tunnel::NotInstalled, None).actions,
            [MenuAction::Install]
        );
        assert_eq!(
            menu_state(Tunnel::Down, None).actions,
            [MenuAction::Connect]
        );
        let needs_login = Status {
            state: State::NeedsLogin,
            this_device: None,
            peers: vec![],
            exit_node: None,
        };
        assert_eq!(
            menu_state(Tunnel::Up(needs_login), None).actions,
            [MenuAction::SignIn, MenuAction::Disconnect]
        );
    }

    #[test]
    fn connected_shows_this_mac_and_the_exit_node() {
        let status = Status {
            state: State::Running,
            this_device: Some(me()),
            peers: vec![],
            exit_node: Some("mini".into()),
        };
        let state = menu_state(Tunnel::Up(status), Some("Finish signing in in the browser"));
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
        assert_eq!(state.actions, [MenuAction::Disconnect]);
    }
}
