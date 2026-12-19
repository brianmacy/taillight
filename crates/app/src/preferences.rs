//! The Settings window's contents and its changes.

use taillight_core::{
    Settings,
    ipc::{State, Status},
};
use taillight_mac_sys::{
    login_item,
    settings_window::{Question, SettingsChange, SettingsSource, SettingsView},
};

use crate::{
    edit,
    menu::{self, AppMenu, Tunnel, lock, log_failure, sentence},
    run,
};

impl SettingsSource for AppMenu {
    fn settings(&self) -> Result<SettingsView, String> {
        let settings = run::load_settings().map_err(|why| {
            let words = "The settings could not be read. Close this window and open it again.";
            log_failure(words, &why);
            words.to_string()
        })?;
        Ok(view(&settings, login_item::is_on(), &menu::tunnel()))
    }

    fn change(&self, change: SettingsChange) -> Result<Option<String>, String> {
        let _changing = lock(&self.changing);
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
        SettingsChange::Dns(accept_dns) => (
            Settings {
                accept_dns,
                ..settings
            },
            None,
        ),
        SettingsChange::Routes(accept_routes) => (
            Settings {
                accept_routes,
                ..settings
            },
            None,
        ),
        SettingsChange::AddBypass(entry) => edit::bypass_add(&settings, &entry)?,
        SettingsChange::RemoveBypass(entry) => (edit::bypass_remove(&settings, &entry)?, None),
        SettingsChange::ReplaceBypass { old, new } => edit::bypass_replace(&settings, &old, &new)?,
        SettingsChange::OpenAtLogin(_) | SettingsChange::SignOut => (settings, None),
    })
}

/// What the window shows.
pub fn view(settings: &Settings, open_at_login: bool, tunnel: &Tunnel) -> SettingsView {
    let (account, account_detail, sign_out) = account(tunnel);
    SettingsView {
        open_at_login,
        dns: settings.accept_dns,
        routes: settings.accept_routes,
        bypass: settings.bypass.iter().map(ToString::to_string).collect(),
        account,
        account_detail,
        sign_out,
    }
}

/// The account, a sentence about it, and the question before signing out, if that can be done now.
fn account(tunnel: &Tunnel) -> (String, String, Option<Question>) {
    match tunnel {
        Tunnel::Up(status) if status.state == State::Running => {
            let account = menu::account(status);
            let detail = status
                .this_device
                .as_ref()
                .map(|me| format!("This Mac is {} on your network.", me.name));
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
            "Choose Sign In… in the Taillight menu.".into(),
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
    let mut text = String::from(
        "This Mac leaves your network. Connections to and from your other devices end, such as screen \
         sharing and file copies. If you are using this Mac from another device, you lose that \
         connection.",
    );
    if let Some(name) = menu::exit_node_name(status) {
        text.push_str(&format!(
            "\n\nInternet traffic stops going through {name} and leaves directly."
        ));
    } else if status.blocking {
        text.push_str("\n\nInternet traffic is no longer blocked and leaves directly.");
    }
    text.push_str("\n\nTo come back, sign in again in your browser.");
    text
}

#[cfg(test)]
mod tests {
    use taillight_core::ipc::{Device, User};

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
        assert!(shown.open_at_login && shown.dns && shown.routes);
        assert_eq!(shown.bypass[..2], ["local", "17.0.0.0/8"]);
        assert_eq!(shown.account, "pat@example.com");
        assert_eq!(shown.account_detail, "This Mac is macbook on your network.");
        assert_eq!(shown.sign_out.unwrap().title, "Sign out pat@example.com?");
    }

    #[test]
    fn signing_out_needs_a_connection() {
        for (tunnel, account) in [
            (Tunnel::Down, "Not connected"),
            (Tunnel::Connecting, "Not connected"),
            (
                Tunnel::Up(Box::new(Status {
                    state: State::NeedsLogin,
                    ..Status::default()
                })),
                "Not signed in",
            ),
        ] {
            let shown = view(&Settings::defaults(), false, &tunnel);
            assert_eq!(shown.account, account);
            assert_eq!(shown.sign_out, None);
        }
    }

    #[test]
    fn the_question_says_what_ends() {
        let plain = what_ends(&running());
        assert!(plain.contains("from another device, you lose that connection."));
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
        assert!(through.contains("stops going through nas and leaves directly"));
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
            change(SettingsChange::Dns(false)),
            Settings {
                accept_dns: false,
                ..start.clone()
            }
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
