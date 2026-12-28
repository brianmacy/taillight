//! `taillight looks FOLDER`, in debug builds only: writes the menu in sample states as text, or opens the
//! menu and the windows and saves a picture of each, for reviewing the design. The devices are made up.

use std::{
    net::Ipv4Addr,
    path::PathBuf,
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
};

use taillight_core::{
    Settings,
    ipc::{Device, ExitCandidate, State, Status, TailnetLock, User},
    traffic::Sample,
};
use taillight_mac_sys::{
    looks::{self, DOWN, Key, Look, RETURN, RIGHT, SPACE, Shot},
    menu_bar::{MenuAction, MenuHandler, MenuState},
    settings_window::{Page, SettingsChange, SettingsSource, SettingsView},
    traffic_window::TrafficSource,
};
use taillight_updates::{ELSEWHERE, State as Updates, Version};

use crate::{
    menu::{self, Tunnel},
    preferences,
    updates::{self, Switch},
};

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

/// Connected in a network with Tailnet Lock, as `lock` says.
fn locked(lock: TailnetLock) -> Status {
    Status {
        tailnet_lock: Some(lock),
        ..connected()
    }
}

fn connected() -> Status {
    let mut nas = device("home-nas", 4, 1, true);
    nas.exit_node_option = true;
    let mut cloud = device("cloud-exit", 9, 1, true);
    cloud.exit_node_option = true;
    let mut web = device("web-server", 8, 1, true);
    web.tagged = true;
    Status {
        state: State::Running,
        this_device: Some(device("macbook", 2, 1, true)),
        peers: vec![
            device("studio-mini", 3, 1, true),
            nas,
            device("phone", 5, 1, true),
            device("old-imac", 6, 1, false),
            cloud,
            web,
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
            automatic: false,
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

/// An app whose only real part is the switch.
#[derive(Default)]
struct SampleApp {
    /// Whether the switch was turned off.
    off: AtomicBool,
    /// Whether there was no traffic yet.
    quiet: bool,
}

/// Five minutes of made-up traffic: a download through the exit node, and a file sent to a device.
impl TrafficSource for SampleApp {
    fn samples(&self, since: u64) -> Result<Vec<Sample>, String> {
        if self.quiet {
            return Ok(Vec::new());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        // A hump of `height` bytes a second, `width` seconds wide, `middle` seconds ago.
        let hump = |age: f64, middle: f64, width: f64, height: f64| {
            height * (-((age - middle) / width).powi(2)).exp()
        };
        Ok((now - 299..=now)
            .filter(|at| *at > since)
            .map(|at| {
                let age = (now - at) as f64;
                let ripple = 1.0 + 0.12 * (age / 2.3).sin() + 0.08 * (age / 5.1).cos();
                let download =
                    hump(age, 190.0, 34.0, 2_000_000.0) + hump(age, 80.0, 22.0, 1_400_000.0);
                let received = (download + 90_000.0) * ripple;
                let sent = (hump(age, 128.0, 18.0, 800_000.0) + 60_000.0) * ripple;
                Sample {
                    at,
                    sent_bytes: sent as u64,
                    received_bytes: received as u64,
                    sent_packets: (sent / 1200.0) as u64,
                    received_packets: (received / 1200.0) as u64,
                    exit_node_bytes: (download * ripple) as u64,
                }
            })
            .collect())
    }
}

impl SettingsSource for SampleApp {
    fn settings(&self) -> Result<SettingsView, String> {
        Ok(exit_settings(&["auto"]))
    }

    /// Says what the app would, and keeps nothing.
    fn change(&self, change: SettingsChange) -> Result<Option<String>, String> {
        preferences::changed(&Settings::defaults(), change).map(|(_, notice)| notice)
    }
}

impl MenuHandler for SampleApp {
    fn state(&self) -> MenuState {
        // Whatever the switch did last.
        menu::menu_state(
            if self.off.load(Ordering::Relaxed) {
                Tunnel::Down
            } else {
                Tunnel::Up(Box::new(connected()))
            },
            None,
        )
    }

    fn act(&self, action: MenuAction, changed: &dyn Fn()) {
        if action == MenuAction::Quit {
            taillight_mac_sys::program::quit();
        }
        self.off
            .store(action == MenuAction::Disconnect, Ordering::Relaxed);
        changed();
    }
}

fn up(status: Status) -> Tunnel {
    Tunnel::Up(Box::new(status))
}

fn settings_view(tunnel: Tunnel) -> SettingsView {
    preferences::view(&Settings::defaults(), true, &tunnel)
}

/// With an exit node, and updates in this state.
fn updates_settings(state: Updates) -> SettingsView {
    let switch = |on| Switch { on, forced: false };
    SettingsView {
        updates: updates::view(&state, (switch(true), switch(false)), true),
        ..exit_settings(&["auto"])
    }
}

/// With these exit nodes in the settings.
fn exit_settings(names: &[&str]) -> SettingsView {
    let settings = Settings {
        exit_nodes: names.iter().map(ToString::to_string).collect(),
        ..Settings::defaults()
    };
    preferences::view(&settings, true, &up(connected()))
}

/// Connected, with exit nodes that do well and badly, and `wanted` in the settings.
fn many_exit_nodes(wanted: &str) -> Status {
    let exit = |name, last, online| Device {
        exit_node_option: true,
        ..device(name, last, 1, online)
    };
    let candidate = |name: &str, ms| ExitCandidate {
        id: format!("id-{name}"),
        name: name.into(),
        score_ms: ms,
        round_trip_ms: ms,
        direct: true,
        automatic: wanted == "auto",
        ..ExitCandidate::default()
    };
    Status {
        peers: vec![
            exit("home-nas", 4, true),
            exit("cloud-exit", 9, true),
            exit("garage-mini", 10, true),
            exit("attic-pi", 11, true),
            exit("old-imac", 6, false),
        ],
        exit_nodes: vec![wanted.into()],
        exit_candidates: vec![
            candidate("home-nas", Some(8)),
            ExitCandidate {
                direct: false,
                loss_percent: 2,
                ..candidate("cloud-exit", Some(31))
            },
            ExitCandidate {
                failed_recently: true,
                ..candidate("attic-pi", Some(90))
            },
            candidate("garage-mini", None),
        ],
        ..connected()
    }
}

/// The menu in each state.
fn states() -> Vec<(&'static str, MenuState)> {
    let state = |state| Status {
        state,
        ..Status::default()
    };
    let none_working = Status {
        exit_node: Some("none of home-nas, auto is healthy".into()),
        exit_node_id: None,
        ..connected()
    };
    let no_exit_node = Status {
        exit_node: None,
        exit_node_id: None,
        exit_nodes: Vec::new(),
        ..connected()
    };
    let blocked = Status {
        blocking: true,
        ..none_working.clone()
    };
    let expires = Status {
        key_expiry: Some(crate::cli::now() + 3 * 24 * 60 * 60),
        ..connected()
    };
    let unknown = Tunnel::Unknown("the tunnel gave no answer".into());
    [
        ("connected", up(connected()), None),
        ("blocked", up(blocked), None),
        ("no-exit-node", up(no_exit_node), None),
        ("none-working", up(none_working), None),
        ("needs-login", up(state(State::NeedsLogin)), None),
        (
            "signing-in",
            up(state(State::NeedsLogin)),
            Some("Continue in your browser to sign in."),
        ),
        (
            "waiting-for-approval",
            up(state(State::NeedsMachineAuth)),
            None,
        ),
        ("stopped", up(state(State::Stopped)), None),
        ("key-expires", up(expires), None),
        (
            "lock-locked-out",
            up(locked(TailnetLock {
                locked_out: true,
                ..TailnetLock::default()
            })),
            None,
        ),
        (
            "lock-problem",
            up(locked(TailnetLock {
                problem: "the stored chain can't be read".into(),
                ..TailnetLock::default()
            })),
            None,
        ),
        ("connecting", Tunnel::Connecting, None),
        ("disconnecting", Tunnel::Disconnecting, None),
        ("disconnected", Tunnel::Down, None),
        ("not-installed", Tunnel::NotInstalled, None),
        ("not-answering", unknown, None),
        (
            "failed",
            Tunnel::Down,
            Some("Connecting took longer than 30 seconds. Turn Taillight on to try again."),
        ),
    ]
    .map(|(name, tunnel, notice)| {
        let menu = menu::menu_state(tunnel, notice);
        (
            name,
            menu::with_updates(menu, &updates::menu_title(&Updates::Idle)),
        )
    })
    .into()
}

/// `version` with its last number one higher, and a build number: 0.1.2 gives 0.1.3-120.
fn next_patch(version: &str) -> String {
    let (start, patch) = version.rsplit_once('.').unwrap_or(("0.1", "0"));
    let patch: u64 = patch.parse().unwrap_or(0);
    format!("{start}.{}-120", patch + 1)
}

/// Writes the menus as text into `folder`; with `--light` or `--dark`, opens the menus and the windows
/// in turn and captures each instead, or only those named. `--contrast` is as with Increase Contrast, and
/// `-AppleAccentColor 6` as with the pink accent colour: AppKit itself reads that one.
pub fn run(folder: PathBuf, args: &[String]) -> ExitCode {
    let has = |wanted: &str| args.iter().any(|arg| arg == wanted);
    let look = Look {
        dark: has("--dark"),
        contrast: has("--contrast"),
    };
    let only: Vec<&String> = args.iter().filter(|arg| !arg.starts_with('-')).collect();
    if !look.dark && !has("--light") {
        for (name, state) in states() {
            let path = folder.join(format!("{name}.txt"));
            if let Err(e) = std::fs::write(&path, looks::outline(&state)) {
                eprintln!("{}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        }
        return ExitCode::SUCCESS;
    }
    let open = |status| {
        let menu = menu::menu_state(up(status), None);
        menu::with_updates(menu, &updates::menu_title(&Updates::Idle))
    };
    let connected = || open(connected());
    let not_signed_in = Status {
        state: State::NeedsLogin,
        ..Status::default()
    };
    let blocked = states()
        .into_iter()
        .find_map(|(name, state)| (name == "blocked").then_some(state))
        .unwrap_or_default();
    let keys = |down: usize, then: &[Key]| [vec![DOWN; down], then.to_vec()].concat();
    let now = std::time::SystemTime::now();
    // One patch past this build, so that the update is newer than "You have Taillight …".
    let newer: Version = match next_patch(env!("CARGO_PKG_VERSION")).parse() {
        Ok(version) => version,
        Err(why) => unreachable!("{why}"),
    };
    let update_ready = menu::with_updates(
        menu::menu_state(up(self::connected()), None),
        &updates::menu_title(&Updates::Ready(newer)),
    );
    let organization = Switch {
        on: true,
        forced: true,
    };
    let forced_updates = SettingsView {
        updates: updates::view(&Updates::UpToDate(now), (organization, organization), true),
        ..exit_settings(&["auto"])
    };
    let mut shots: Vec<(String, Shot)> = states()
        .into_iter()
        .map(|(name, state)| (name.to_string(), Shot::Menu(state, vec![])))
        .collect();
    shots.extend(
        [
            ("header-chosen", Shot::Menu(connected(), keys(1, &[]))),
            (
                "turned-by-return",
                Shot::Menu(connected(), keys(1, &[RETURN])),
            ),
            (
                "turned-back-by-space",
                Shot::Menu(connected(), keys(1, &[RETURN, SPACE])),
            ),
            // The header loses a line while the menu is open.
            (
                "turned-from-blocked",
                Shot::Menu(blocked.clone(), keys(1, &[RETURN])),
            ),
            ("this-device", Shot::Menu(connected(), keys(2, &[RIGHT]))),
            (
                "exit-nodes",
                Shot::Menu(open(many_exit_nodes("home-nas")), keys(3, &[RIGHT])),
            ),
            (
                "exit-nodes-automatic",
                Shot::Menu(open(many_exit_nodes("auto")), keys(3, &[RIGHT])),
            ),
            (
                "devices",
                Shot::Menu(connected(), keys(4, &[RIGHT, DOWN, RIGHT])),
            ),
            ("icons", Shot::Icons),
            (
                "settings",
                Shot::Settings(settings_view(up(self::connected())), Page::General, None),
            ),
            (
                "settings-exit-nodes",
                Shot::Settings(exit_settings(&["auto"]), Page::ExitNodes, None),
            ),
            (
                "settings-exit-nodes-one",
                Shot::Settings(exit_settings(&["home-nas"]), Page::ExitNodes, None),
            ),
            (
                "settings-exit-nodes-off",
                Shot::Settings(exit_settings(&[]), Page::ExitNodes, None),
            ),
            (
                "settings-refused",
                Shot::Settings(
                    exit_settings(&["auto"]),
                    Page::ExitNodes,
                    Some("17.0.0.0/8".into()),
                ),
            ),
            (
                "settings-corrected",
                Shot::Settings(
                    exit_settings(&["auto"]),
                    Page::ExitNodes,
                    Some("192.168.7.9/24".into()),
                ),
            ),
            (
                "settings-lock-on",
                Shot::Settings(
                    settings_view(up(locked(TailnetLock {
                        left_out: 2,
                        ..TailnetLock::default()
                    }))),
                    Page::General,
                    None,
                ),
            ),
            (
                "settings-lock-locked-out",
                Shot::Settings(
                    settings_view(up(locked(TailnetLock {
                        locked_out: true,
                        ..TailnetLock::default()
                    }))),
                    Page::General,
                    None,
                ),
            ),
            (
                "settings-signed-out",
                Shot::Settings(settings_view(up(not_signed_in)), Page::General, None),
            ),
            (
                "settings-not-connected",
                Shot::Settings(settings_view(Tunnel::Down), Page::General, None),
            ),
            (
                "settings-updates",
                Shot::Settings(
                    updates_settings(Updates::UpToDate(now)),
                    Page::Updates,
                    None,
                ),
            ),
            (
                "settings-updates-ready",
                Shot::Settings(updates_settings(Updates::Ready(newer)), Page::Updates, None),
            ),
            (
                "settings-updates-downloading",
                Shot::Settings(
                    updates_settings(Updates::Downloading(newer)),
                    Page::Updates,
                    None,
                ),
            ),
            (
                "settings-updates-offline",
                Shot::Settings(
                    updates_settings(Updates::CheckFailed(String::new())),
                    Page::Updates,
                    None,
                ),
            ),
            (
                "settings-updates-failed",
                Shot::Settings(
                    updates_settings(Updates::Failed(String::new())),
                    Page::Updates,
                    None,
                ),
            ),
            (
                "settings-updates-forced",
                Shot::Settings(forced_updates, Page::Updates, None),
            ),
            (
                "settings-updates-none",
                Shot::Settings(
                    updates_settings(Updates::Unsupported(ELSEWHERE.into())),
                    Page::Updates,
                    None,
                ),
            ),
            ("menu-update-ready", Shot::Menu(update_ready, vec![])),
            (
                "sign-out",
                Shot::SignOut(settings_view(up(self::connected()))),
            ),
            ("traffic", Shot::Traffic(connected(), Some(135))),
            ("traffic-blocked", Shot::Traffic(blocked, None)),
            ("traffic-empty", Shot::Traffic(connected(), None)),
        ]
        .map(|(name, shot)| (name.to_string(), shot)),
    );
    shots.retain(|(name, _)| only.is_empty() || only.contains(&name));
    // The window keeps the samples it has, so this one is taken by itself.
    let app = SampleApp {
        quiet: only == ["traffic-empty"],
        ..SampleApp::default()
    };
    looks::on_screen(app, shots, look, folder)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sample_update_is_newer_than_this_build() {
        assert_eq!(next_patch("0.1.2"), "0.1.3-120");
        let newer: Version = next_patch(env!("CARGO_PKG_VERSION"))
            .parse()
            .expect("a version");
        let this: Version = format!("{}-0", env!("CARGO_PKG_VERSION"))
            .parse()
            .expect("a version");
        assert!(newer > this);
    }
}
