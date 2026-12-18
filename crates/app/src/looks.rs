//! `taillight looks FOLDER`, in debug builds only: writes the menu in sample states as text and draws the
//! traffic window into FOLDER, for reviewing the design, without showing anything on the screen. The
//! devices are made up.

use std::{net::Ipv4Addr, path::PathBuf};

use taillight_core::{
    ipc::{Device, ExitCandidate, State, Status, User},
    traffic::Sample,
};
use taillight_mac_sys::{
    menu_bar::{self, MenuAction, MenuHandler, MenuState},
    traffic_window::TrafficSource,
};

use crate::menu::{self, Tunnel};

fn device(name: &str, last: u8, user_id: i64, online: bool) -> Device {
    Device {
        id: format!("id-{name}"),
        name: name.into(),
        dns_name: format!("{name}.example-tailnet.ts.net"),
        ipv4: Ipv4Addr::new(100, 64, 0, last),
        ipv6: format!("fd7a:115c:a1e0::{last}")
            .parse()
            .expect("an address"),
        online,
        user_id,
        post_quantum: true,
        peerapi_port: online.then_some(41641),
        ..Device::default()
    }
}

fn connected() -> Status {
    let mut nas = device("home-nas", 4, 1, true);
    nas.exit_node_option = true;
    let mut cloud = device("cloud-exit", 9, 1, true);
    cloud.exit_node_option = true;
    Status {
        state: State::Running,
        this_device: Some(device("work-macbook", 2, 1, true)),
        peers: vec![
            device("studio-mini", 3, 1, true),
            nas,
            device("phone", 5, 1, true),
            device("old-imac", 6, 1, false),
            cloud,
            device("shared-printer", 7, 2, true),
        ],
        exit_node: Some("home-nas (first choice)".into()),
        exit_node_id: Some("id-home-nas".into()),
        exit_nodes: vec!["home-nas".into(), "auto".into()],
        exit_candidates: vec![ExitCandidate {
            id: "id-home-nas".into(),
            name: "home-nas".into(),
            score_ms: Some(12),
            round_trip_ms: Some(8),
            loss_percent: 0,
            direct: true,
            failed_recently: false,
        }],
        users: vec![User {
            id: 1,
            login_name: "someone@example.com".into(),
            display_name: "Someone".into(),
        }],
        magic_dns_suffix: "example-tailnet.ts.net".into(),
        taildrop: true,
        ..Status::default()
    }
}

fn state(tunnel: Tunnel, notice: Option<&str>) -> MenuState {
    let mut state = menu::menu_state(tunnel, notice);
    state.entries.extend(menu::login_entries(true));
    state
}

/// Five minutes of made-up traffic: a download through the exit node, and a file sent to a device.
struct SampleTraffic;

impl TrafficSource for SampleTraffic {
    fn samples(&self, since: u64) -> Result<Vec<Sample>, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        Ok((now - 300..now)
            .filter(|at| *at > since)
            .map(|at| {
                let t = (at % 300) as f64;
                let wave = (t / 9.0).sin().abs();
                let download = if (60.0..200.0).contains(&t) {
                    2_400_000.0 * (0.6 + 0.4 * wave)
                } else {
                    40_000.0
                };
                let upload = if (220.0..260.0).contains(&t) {
                    1_200_000.0
                } else {
                    15_000.0 * wave
                };
                Sample {
                    at,
                    sent_bytes: upload as u64,
                    received_bytes: download as u64,
                    sent_packets: (upload / 1200.0) as u64,
                    received_packets: (download / 1200.0) as u64,
                    exit_node_bytes: if (60.0..200.0).contains(&t) {
                        download as u64
                    } else {
                        0
                    },
                }
            })
            .collect())
    }
}

impl MenuHandler for SampleTraffic {
    fn state(&self) -> MenuState {
        MenuState::default()
    }

    fn act(&self, _: MenuAction) {}
}

/// Writes the menus and the traffic window into `folder`, off-screen, or with `on_screen` opens each
/// once on the screen and captures it; only the states named in `only`, if any. Does not return.
pub fn run(folder: PathBuf, on_screen: bool, only: &[String]) -> ! {
    let blocked = Status {
        exit_node: Some("none of home-nas, auto is healthy".into()),
        exit_node_id: None,
        blocking: true,
        ..connected()
    };
    let needs_login = Status {
        state: State::NeedsLogin,
        this_device: None,
        peers: vec![],
        ..Status::default()
    };
    let states = vec![
        (
            "connected".to_string(),
            state(Tunnel::Up(Box::new(connected())), None),
        ),
        (
            "blocked".to_string(),
            state(Tunnel::Up(Box::new(blocked)), None),
        ),
        (
            "needs-login".to_string(),
            state(Tunnel::Up(Box::new(needs_login)), None),
        ),
        ("connecting".to_string(), state(Tunnel::Connecting, None)),
        ("disconnected".to_string(), state(Tunnel::Down, None)),
        (
            "not-installed".to_string(),
            state(Tunnel::NotInstalled, None),
        ),
        (
            "error".to_string(),
            state(
                Tunnel::Down,
                Some("the VPN configuration can't be read: permission denied"),
            ),
        ),
    ];
    let states = states
        .into_iter()
        .filter(|(name, _)| only.is_empty() || only.contains(name))
        .collect();
    if on_screen {
        menu_bar::looks_on_screen(SampleTraffic, states, only.is_empty(), folder)
    }
    menu_bar::looks(SampleTraffic, states, folder)
}
