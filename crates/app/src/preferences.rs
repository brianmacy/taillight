//! The Settings window's contents and its changes.

use taillight_core::{
    Settings,
    ipc::{State, Status},
    settings::{AUTO, AutoSwitch, WhenNoExitNode},
};
use taillight_mac_sys::{
    login_item,
    settings_window::{ExitChoice, Question, SettingsChange, SettingsSource, SettingsView},
};

use crate::{
    cli, edit,
    menu::{self, AppMenu, Tunnel, lock, log_failure, sentence},
    run, updates,
};

impl SettingsSource for AppMenu {
    fn settings(&self) -> Result<SettingsView, String> {
        let settings = run::load_settings().map_err(|why| {
            let words = "The settings could not be read. Close this window and open it again.";
            log_failure(words, &why);
            words.to_string()
        })?;
        Ok(SettingsView {
            updates: updates::shown(&settings),
            ..view(&settings, login_item::is_on(), &menu::tunnel())
        })
    }

    fn change(&self, change: SettingsChange) -> Result<Option<String>, String> {
        // These take long, and say how they are doing themselves.
        match change {
            SettingsChange::CheckNow => {
                updates::check_now();
                return Ok(None);
            }
            SettingsChange::InstallUpdate => {
                updates::install_now();
                return Ok(None);
            }
            // As from the menu, whose notes say how it goes.
            SettingsChange::SignIn => return self.sign_in(),
            _ => {}
        }
        let _changing = lock(&run::CHANGING);
        // A sentence for people; why it failed goes to the system log.
        let or_say = |words: &'static str| {
            move |why: String| {
                log_failure(words, &why);
                words.to_string()
            }
        };
        match change {
            SettingsChange::OpenAtLogin(on) => login_item::set(on)
                .map(|()| None)
                .map_err(or_say("Open at Login could not be changed. Try again.")),
            SettingsChange::SignOut => run::installed()
                .and_then(|m| run::sign_out(&m))
                .map(|()| Some("This Mac is signed out.".into()))
                .map_err(or_say("This Mac could not sign out. Try again.")),
            SettingsChange::CheckForUpdates(_) | SettingsChange::InstallUpdates(_) => {
                // The tunnel does not need to know.
                run::load_settings()
                    .and_then(|settings| changed(&settings, change))
                    .and_then(|(settings, _)| run::save_settings(&settings))
                    .map(|()| None)
                    .map_err(or_say("The change did not take effect. Try again."))
            }
            change => {
                let failed = "The change did not take effect. Try again.";
                let settings = run::load_settings().map_err(or_say(failed))?;
                // What is wrong with an entry is for people already.
                let (settings, notice) =
                    changed(&settings, change).map_err(|problem| sentence(&problem))?;
                run::apply(&settings).map_err(or_say(failed))?;
                Ok(notice.map(|notice| sentence(&notice)))
            }
        }
    }
}

/// The settings after `change`, and what to say about it.
pub(crate) fn changed(
    settings: &Settings,
    change: SettingsChange,
) -> Result<(Settings, Option<String>), String> {
    let settings = settings.clone();
    Ok(match change {
        SettingsChange::Routes(accept_routes) => (
            Settings {
                accept_routes,
                ..settings
            },
            None,
        ),
        SettingsChange::ExitNodes(exit_nodes) => (
            Settings {
                exit_nodes,
                ..settings
            },
            None,
        ),
        SettingsChange::MoveToBetter(on) => (
            Settings {
                auto_switch: if on {
                    AutoSwitch::WhenIdle
                } else {
                    AutoSwitch::Never
                },
                ..settings
            },
            None,
        ),
        SettingsChange::BlockWithout(on) => (
            Settings {
                when_no_exit_node: if on {
                    WhenNoExitNode::Block
                } else {
                    WhenNoExitNode::Direct
                },
                ..settings
            },
            None,
        ),
        SettingsChange::AddBypass(entry) => edit::bypass_add(&settings, &entry)?,
        SettingsChange::RemoveBypass(entry) => (edit::bypass_remove(&settings, &entry)?, None),
        SettingsChange::ReplaceBypass { old, new } => edit::bypass_replace(&settings, &old, &new)?,
        SettingsChange::CheckForUpdates(check_for_updates) => (
            Settings {
                check_for_updates,
                ..settings
            },
            None,
        ),
        SettingsChange::InstallUpdates(install_updates) => (
            Settings {
                install_updates,
                ..settings
            },
            None,
        ),
        SettingsChange::OpenAtLogin(_)
        | SettingsChange::SignOut
        | SettingsChange::SignIn
        | SettingsChange::CheckNow
        | SettingsChange::InstallUpdate => (settings, None),
    })
}

/// What the window shows.
pub fn view(settings: &Settings, open_at_login: bool, tunnel: &Tunnel) -> SettingsView {
    let (account, account_detail, sign_out) = account(tunnel);
    SettingsView {
        open_at_login,
        routes: settings.accept_routes,
        exit_nodes: exit_choices(settings, tunnel),
        exit_node_wanted: settings.wants_exit_node(),
        exit_node_detail: exit_node_detail(&settings.exit_nodes),
        move_to_better: settings.auto_switch == AutoSwitch::WhenIdle,
        can_move: settings.exit_nodes.iter().any(|name| name == AUTO),
        block_without: settings.when_no_exit_node == WhenNoExitNode::Block,
        bypass: settings.bypass.iter().map(ToString::to_string).collect(),
        account,
        account_detail,
        sign_out,
        sign_in: matches!(tunnel, Tunnel::Up(status) if status.state == State::NeedsLogin),
        ..SettingsView::default()
    }
}

/// What these exit nodes do with internet traffic.
fn exit_node_detail(exit_nodes: &[String]) -> String {
    match exit_nodes {
        [] => {
            "Internet traffic leaves directly. The settings below count once you choose one.".into()
        }
        [auto] if auto == AUTO => {
            "Taillight picks the device that internet traffic leaves through.".into()
        }
        [one] => format!("Internet traffic leaves through {one}."),
        _ => "Internet traffic leaves through the first of these that works.".into(),
    }
}

/// What can be chosen as the exit node: as in the menu, and what the settings say if that is something else.
fn exit_choices(settings: &Settings, tunnel: &Tunnel) -> Vec<ExitChoice> {
    let chosen = &settings.exit_nodes;
    let choice = |title: &str, wanted: Vec<String>, enabled| ExitChoice {
        title: title.into(),
        chosen: wanted == *chosen,
        wanted,
        enabled,
    };
    let mut choices = vec![
        choice("Off", Vec::new(), true),
        choice("Automatic", vec![AUTO.into()], true),
    ];
    if let Tunnel::Up(status) = tunnel {
        let mut offering: Vec<_> = status
            .peers
            .iter()
            .filter(|d| d.offers_exit_node())
            .collect();
        offering.sort_by_key(|d| (!d.online, d.name.to_lowercase()));
        choices.extend(offering.iter().map(|d| {
            let offline = if d.online { "" } else { " (offline)" };
            let title = format!("{}{offline}", d.name);
            choice(&title, vec![status.exit_node_name(d)], d.online)
        }));
    }
    if !choices.iter().any(|choice| choice.chosen) {
        let names: Vec<&str> = (chosen.iter())
            .map(|name| if name == AUTO { "automatic" } else { name })
            .collect();
        choices.push(choice(&names.join(", then "), chosen.clone(), true));
    }
    choices
}

/// The account, a sentence about it, and the question before signing out, if that can be done now.
fn account(tunnel: &Tunnel) -> (String, String, Option<Question>) {
    match tunnel {
        Tunnel::Up(status) if status.state == State::Running => {
            let account = menu::account(status);
            let detail = status
                .this_device
                .as_ref()
                .map(|me| format!("This Mac is {} on your network.", me.name))
                .into_iter()
                .chain(cli::tailnet_lock_sentence(status))
                .reduce(|a, b| format!("{a} {b}"));
            let question = Question {
                title: match account {
                    Some(name) => format!("Sign out {name}?"),
                    None => "Sign out of Taillight?".into(),
                },
                detail: what_ends(status),
            };
            (
                account.unwrap_or("Signed in").into(),
                detail.unwrap_or_default(),
                Some(question),
            )
        }
        Tunnel::Up(status) if status.state == State::NeedsLogin => (
            "Not signed in".into(),
            "Sign in to reach your other devices.".into(),
            None,
        ),
        Tunnel::Up(status) if status.state == State::NeedsMachineAuth => (
            "Waiting for approval".into(),
            "An admin of your network has to approve this Mac.".into(),
            None,
        ),
        Tunnel::Up(status) if status.state != State::Stopped => (
            "Connecting…".into(),
            "Your account shows once Taillight is connected.".into(),
            None,
        ),
        _ => (
            "Not connected".into(),
            "Your account shows while Taillight is connected, and you can sign out then.".into(),
            None,
        ),
    }
}

/// What signing out ends.
fn what_ends(status: &Status) -> String {
    // What matters most to someone using this Mac from elsewhere comes first.
    let mut text = String::from(
        "If you’re using this Mac from another device, you’ll lose that connection.\n\nThis Mac \
         leaves your network, and connections to your other devices end.",
    );
    if let Some(name) = menu::exit_node_name(status) {
        text.push_str(&format!(" Internet traffic stops going through {name}."));
    } else if status.blocking {
        text.push_str(" Internet traffic is no longer blocked.");
    }
    text.push_str(" To come back, sign in again in your browser.");
    text
}

#[cfg(test)]
mod tests {
    use taillight_core::ipc::{Device, TailnetLock, User};

    use super::*;

    fn running() -> Status {
        Status {
            state: State::Running,
            this_device: Some(Device {
                name: "macbook".into(),
                user_id: 7,
                ..Device::default()
            }),
            users: vec![User {
                id: 7,
                login_name: "pat@example.com".into(),
                display_name: "Pat".into(),
            }],
            ..Status::default()
        }
    }

    #[test]
    fn the_window_shows_the_settings_and_the_account() {
        let shown = view(
            &Settings::defaults(),
            true,
            &Tunnel::Up(Box::new(running())),
        );
        assert!(shown.open_at_login && shown.routes);
        assert_eq!(shown.bypass[..2], ["local", "17.0.0.0/8"]);
        assert_eq!(shown.account, "pat@example.com");
        assert_eq!(shown.account_detail, "This Mac is macbook on your network.");
        assert_eq!(shown.sign_out.unwrap().title, "Sign out pat@example.com?");
    }

    #[test]
    fn exit_nodes_are_offered_and_the_chosen_one_is_marked() {
        let exit = |name: &str, online| Device {
            name: name.into(),
            online,
            exit_node_option: true,
            ..Device::default()
        };
        let tunnel = Tunnel::Up(Box::new(Status {
            peers: vec![exit("attic", false), exit("nas", true)],
            ..running()
        }));
        let shown = |names: &[&str], tunnel: &Tunnel| {
            let settings = Settings {
                exit_nodes: names.iter().map(ToString::to_string).collect(),
                ..Settings::defaults()
            };
            let view = view(&settings, true, tunnel);
            let chosen: Vec<_> = view.exit_nodes.iter().filter(|c| c.chosen).collect();
            assert_eq!(chosen.len(), 1, "{names:?}");
            (chosen[0].title.clone(), view)
        };
        let (title, off) = shown(&[], &tunnel);
        assert_eq!(title, "Off");
        assert!(!off.exit_node_wanted && !off.can_move && off.move_to_better);
        let titles: Vec<_> = off
            .exit_nodes
            .iter()
            .map(|c| (&*c.title, c.enabled))
            .collect();
        assert_eq!(
            titles,
            [
                ("Off", true),
                ("Automatic", true),
                ("nas", true),
                ("attic (offline)", false)
            ]
        );
        let (title, automatic) = shown(&["auto"], &tunnel);
        assert_eq!(title, "Automatic");
        assert!(automatic.can_move && automatic.move_to_better);
        let (title, one) = shown(&["nas"], &tunnel);
        assert_eq!(title, "nas");
        assert!(one.exit_node_wanted && !one.can_move);
        assert_eq!(one.exit_node_detail, "Internet traffic leaves through nas.");
        assert_eq!(shown(&["nas"], &Tunnel::Down).0, "nas");
        assert_eq!(shown(&["nas", "auto"], &tunnel).0, "nas, then automatic");
    }

    #[test]
    fn signing_out_needs_a_connection() {
        for (tunnel, account, sign_in) in [
            (Tunnel::Down, "Not connected", false),
            (Tunnel::Connecting, "Not connected", false),
            (
                Tunnel::Up(Box::new(Status {
                    state: State::NeedsLogin,
                    ..Status::default()
                })),
                "Not signed in",
                true,
            ),
        ] {
            let shown = view(&Settings::defaults(), false, &tunnel);
            assert_eq!(shown.account, account);
            assert_eq!(shown.sign_out, None);
            assert_eq!(shown.sign_in, sign_in);
        }
        let signed_in = view(
            &Settings::defaults(),
            false,
            &Tunnel::Up(Box::new(running())),
        );
        assert!(!signed_in.sign_in && signed_in.sign_out.is_some());
    }

    #[test]
    fn the_account_says_what_tailnet_lock_does() {
        let detail = |lock: Option<TailnetLock>| {
            let status = Status {
                tailnet_lock: lock,
                ..running()
            };
            account(&Tunnel::Up(Box::new(status))).1
        };
        assert_eq!(detail(None), "This Mac is macbook on your network.");
        assert_eq!(
            detail(Some(TailnetLock::default())),
            "This Mac is macbook on your network. Tailnet Lock is on."
        );
        assert_eq!(
            detail(Some(TailnetLock {
                left_out: 2,
                ..TailnetLock::default()
            })),
            "This Mac is macbook on your network. Tailnet Lock is on. It leaves out 2 devices \
             without a valid signature."
        );
        assert!(
            detail(Some(TailnetLock {
                locked_out: true,
                ..TailnetLock::default()
            }))
            .ends_with("signs it from a trusted device.")
        );
        assert!(
            detail(Some(TailnetLock {
                problem: "unreadable".into(),
                ..TailnetLock::default()
            }))
            .contains("can’t check devices with it")
        );
    }

    #[test]
    fn the_question_says_what_ends() {
        let plain = what_ends(&running());
        assert!(plain.starts_with("If you’re using this Mac from another device"));
        assert!(!plain.contains("Internet traffic"));
        let through = what_ends(&Status {
            exit_node_id: Some("id-nas".into()),
            peers: vec![Device {
                id: "id-nas".into(),
                name: "nas".into(),
                ..Device::default()
            }],
            ..running()
        });
        assert!(through.contains("stops going through nas."));
        let blocked = what_ends(&Status {
            blocking: true,
            ..running()
        });
        assert!(blocked.contains("no longer blocked"));
    }

    #[test]
    fn each_change_changes_its_setting_alone() {
        let start = Settings::defaults();
        let change = |change| changed(&start, change).unwrap().0;
        assert_eq!(
            change(SettingsChange::ExitNodes(vec!["nas".into()])),
            Settings {
                exit_nodes: vec!["nas".into()],
                ..start.clone()
            }
        );
        assert_eq!(
            change(SettingsChange::MoveToBetter(false)).auto_switch,
            AutoSwitch::Never
        );
        assert_eq!(
            change(SettingsChange::BlockWithout(false)).when_no_exit_node,
            WhenNoExitNode::Direct
        );
        assert_eq!(
            change(SettingsChange::Routes(false)),
            Settings {
                accept_routes: false,
                ..start.clone()
            }
        );
        let added = change(SettingsChange::AddBypass("192.0.2.0/24".into()));
        assert_eq!(added.bypass.len(), start.bypass.len() + 1);
        assert!(changed(&start, SettingsChange::AddBypass("everything".into())).is_err());
    }
}
