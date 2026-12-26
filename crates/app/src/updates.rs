//! Keeping Taillight up to date (ADR 0008): looking once a day, and what the menu, Settings and the command line say.

use std::{sync::Mutex, thread, time::Duration};

use taillight_core::Settings;
use taillight_mac_sys::{
    company, dates, program,
    settings_window::{self, SettingsChange, Toggle, UpdatesView},
};
use taillight_updates::{Config, ELSEWHERE, State, Updater, Version, Way};

use crate::{
    menu::{lock, log_failure},
    run,
};

/// Beside the settings: the addresses to try an update from a folder on this Mac, see `package/test-update.sh`.
const TRIAL: &str = "updates.yaml";
/// The switches that a configuration profile can force, with Tailscale's names.
const FORCED_CHECK: &str = "SUEnableAutomaticChecks";
const FORCED_INSTALL: &str = "SUAutomaticallyUpdate";
/// How often the app looks whether it is time to check, or a good moment to install.
/// Also how often the tunnel is told again whether updates install by themselves, so that its word doesn't lapse.
const FOLLOW: Duration = taillight_core::ipc::ALLOWS_UPDATE_EVERY;

static STATE: Mutex<State> = Mutex::new(State::Idle);

/// Where the app is with updates.
pub(crate) fn state() -> State {
    lock(&STATE).clone()
}

fn set(state: State) {
    if let State::CheckFailed(why) | State::Failed(why) = &state {
        log_failure("updating", why);
    }
    *lock(&STATE) = state;
    settings_window::refresh();
}

fn updater() -> Result<Updater, String> {
    if program::build().is_none() {
        return Err(ELSEWHERE.into());
    }
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    let config = Config::load(&run::settings_path()?.with_file_name(TRIAL))?;
    Updater::new(config, home.as_ref(), &program::bundle())
}

/// A switch that the user, the company or Taillight's defaults set, unless a profile forces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Switch {
    pub on: bool,
    pub forced: bool,
}

impl Switch {
    fn new(setting: bool, key: &str) -> Self {
        let forced = company::forced(key).unwrap_or_else(|why| {
            log_failure("what a profile says about updates can't be read", &why);
            None
        });
        Self {
            on: forced.unwrap_or(setting),
            forced: forced.is_some(),
        }
    }

    fn shown(self, sentence: &str) -> Toggle {
        let sentence = if self.forced {
            "Set by your organization."
        } else {
            sentence
        };
        Toggle {
            on: self.on,
            enabled: !self.forced,
            sentence: sentence.into(),
        }
    }
}

/// Whether to look for updates, and whether to install them, by itself.
fn switches(settings: &Settings) -> (Switch, Switch) {
    (
        Switch::new(settings.check_for_updates, FORCED_CHECK),
        Switch::new(settings.install_updates, FORCED_INSTALL),
    )
}

/// Whether this copy installs updates by itself now: it can update itself, and it looks for updates and installs them
/// by itself, by the user's switches or a profile's. An exit node only puts an installation off, so it doesn't count.
pub(crate) fn installs_by_itself(settings: &Settings) -> bool {
    let (check, install) = switches(settings);
    check.on && install.on && updater().is_ok_and(|updater| updater.way() == Ok(Way::Swap))
}

/// Looks for updates when it is time, for as long as the app runs, and installs them if the user wants that.
pub(crate) fn follow() {
    thread::spawn(|| {
        let updater = match updater() {
            Ok(updater) => updater,
            Err(why) => {
                log_failure("this copy does not update itself", &why);
                return set(State::Unsupported(ELSEWHERE.into()));
            }
        };
        set(updater.start());
        while !matches!(state(), State::Unsupported(_)) {
            match run::load_settings() {
                Ok(settings) => {
                    // Again now and then: a tunnel that started again since knows nothing of it.
                    run::tell_allows_update(&settings);
                    when_due(&updater, &settings);
                }
                Err(why) => log_failure("no update check without the settings", &why),
            }
            thread::sleep(FOLLOW);
        }
    });
}

fn when_due(updater: &Updater, settings: &Settings) {
    let (check, install) = switches(settings);
    if check.on && updater.is_due() {
        look(updater);
    }
    if install.on
        && let State::Ready(version) = state()
        && updater.way() == Ok(Way::Swap)
        && !settings.wants_exit_node()
    {
        put_in_place(updater, version);
    }
}

/// Begins `what`, unless something is going on already.
fn begin(what: State) -> bool {
    let mut state = lock(&STATE);
    let free = !state.is_busy();
    if free {
        *state = what;
        drop(state);
        settings_window::refresh();
    }
    free
}

fn look(updater: &Updater) {
    if begin(State::Checking) {
        set(or_waiting(updater, updater.look(set)));
    }
}

/// `state`, or the version that still waits to be installed when looking for a newer one failed.
fn or_waiting(updater: &Updater, state: State) -> State {
    match &state {
        State::CheckFailed(why) | State::Failed(why) => match updater.waiting() {
            Some(version) => {
                log_failure(
                    "looking for a newer version than the one that is ready",
                    why,
                );
                State::Ready(version)
            }
            None => state,
        },
        _ => state,
    }
}

/// Installs `version`, and ends this app for the new one.
fn put_in_place(updater: &Updater, version: Version) {
    if !begin(State::Installing(version)) {
        return;
    }
    match updater.install(version) {
        // The user did not give the password.
        Ok(false) => set(State::Ready(version)),
        Ok(true) => match updater.relaunch() {
            Ok(()) => program::quit(),
            Err(why) => set(State::Failed(why)),
        },
        Err(why) => set(State::Failed(why)),
    }
}

/// Looks for updates because the user asked, unless one is ready. Returns once it is done.
pub(crate) fn check_now() {
    if matches!(state(), State::Ready(_) | State::Unsupported(_)) {
        return;
    }
    match updater() {
        Ok(updater) => look(&updater),
        Err(why) => set(State::CheckFailed(why)),
    }
}

/// Installs the update that is ready.
pub(crate) fn install_now() {
    if let State::Ready(version) = state() {
        match updater() {
            Ok(updater) => put_in_place(&updater, version),
            Err(why) => set(State::Failed(why)),
        }
    }
}

/// The menu's item about updates.
pub(crate) fn menu_title(state: &State) -> String {
    match state {
        State::Ready(version) => format!("Update to {}…", version.short()),
        _ => "Check for Updates…".into(),
    }
}

/// What Settings shows about updates now.
pub(crate) fn shown(settings: &Settings) -> UpdatesView {
    view(&state(), switches(settings), settings.wants_exit_node())
}

/// What Settings shows about updates.
pub(crate) fn view(
    state: &State,
    (check, install): (Switch, Switch),
    exit_node: bool,
) -> UpdatesView {
    let yours = format!("You have Taillight {}.", env!("CARGO_PKG_VERSION"));
    let at = |time| {
        format!(
            "{yours} Last checked {}.",
            dates::date_and_time(time).trim_end_matches('.')
        )
    };
    let (title, sentence) = match state {
        State::Idle => ("Not checked yet".into(), yours),
        State::Checking => ("Checking for updates…".into(), yours),
        State::UpToDate(time) => ("Taillight is up to date".into(), at(*time)),
        State::NoReleases(time) => ("No published releases yet".into(), at(*time)),
        State::Downloading(version) => {
            (format!("Downloading Taillight {}…", version.short()), yours)
        }
        State::Ready(version) => (
            format!("Taillight {} is ready", version.short()),
            format!(
                "{yours} Updating disconnects this Mac from your network for a few seconds.{}",
                if exit_node {
                    " Meanwhile internet traffic leaves directly, not through the exit node."
                } else {
                    ""
                }
            ),
        ),
        State::Installing(version) => (format!("Updating to {}…", version.short()), yours),
        State::CheckFailed(_) => (
            "Taillight could not check for updates".into(),
            "Check that this Mac is online, then choose Check Now.".into(),
        ),
        State::Failed(_) => (
            "Taillight could not be updated".into(),
            format!("{yours} Choose Check Now to try again."),
        ),
        State::Unsupported(why) => ("This copy does not update itself".into(), why.clone()),
    };
    let button = match state {
        State::Unsupported(_) => None,
        State::Ready(_) | State::Installing(_) => {
            Some(("Update and Relaunch", SettingsChange::InstallUpdate))
        }
        _ => Some(("Check Now", SettingsChange::CheckNow)),
    };
    UpdatesView {
        title,
        sentence,
        failed: matches!(state, State::CheckFailed(_) | State::Failed(_)),
        button: button.map(|(title, change)| (title.into(), change)),
        busy: state.is_busy(),
        check: check.shown("Taillight asks GitHub once a day. GitHub sees this Mac’s address."),
        install: install.shown("This Mac disconnects for a few seconds. Only while no exit node is chosen, and if no password is needed."),
    }
}

/// `taillight update check`.
pub(crate) fn check_command() -> Result<(), String> {
    let updater = updater()?;
    println!("{}", look_command(&updater)?.1);
    Ok(())
}

/// Looks, and says in words where that ended.
fn look_command(updater: &Updater) -> Result<(Option<Version>, String), String> {
    let running = updater.running();
    let state = match updater.start() {
        // Not downloaded again if it is still the latest.
        State::Unsupported(why) => return Err(why),
        _ => or_waiting(
            updater,
            updater.look(|state| {
                if let State::Downloading(version) = state {
                    println!("Downloading {version}…");
                }
            }),
        ),
    };
    Ok(match state {
        State::Ready(version) => (
            Some(version),
            format!("{version} is ready: `taillight update install`"),
        ),
        State::NoReleases(_) => (None, "No published releases yet".into()),
        State::CheckFailed(why) | State::Failed(why) => return Err(why),
        _ => (None, format!("Taillight {running} is up to date")),
    })
}

/// `taillight update install`. The menu bar app starts again; it then replaces the tunnel's extension.
pub(crate) fn install_command() -> Result<(), String> {
    let updater = updater()?;
    let (Some(version), _) = look_command(&updater)? else {
        println!("Taillight {} is up to date", updater.running());
        return Ok(());
    };
    if !updater.install(version)? {
        return Err("not installed: no password was given".into());
    }
    program::quit_others()?;
    updater.relaunch()?;
    println!("Installed {version}. Taillight opens again, and connects again if it was connected.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::*;

    const ON: Switch = Switch {
        on: true,
        forced: false,
    };

    fn version() -> Version {
        "0.1.1-120".parse().unwrap()
    }

    #[test]
    fn the_button_does_what_comes_next() {
        let button = |state| {
            view(&state, (ON, ON), false)
                .button
                .map(|(_, change)| change)
        };
        assert_eq!(button(State::Idle), Some(SettingsChange::CheckNow));
        assert_eq!(
            button(State::Ready(version())),
            Some(SettingsChange::InstallUpdate)
        );
        assert_eq!(button(State::Unsupported("No.".into())), None);
        assert!(view(&State::Checking, (ON, ON), false).busy);
        assert_eq!(menu_title(&State::Ready(version())), "Update to 0.1.1…");
        assert_eq!(
            menu_title(&State::UpToDate(SystemTime::now())),
            "Check for Updates…"
        );
    }

    #[test]
    fn why_it_failed_is_for_the_log() {
        let shown = view(&State::Failed("codesign: -67062".into()), (ON, ON), false);
        assert!(shown.failed && !shown.sentence.contains("67062"));
        assert!(!shown.sentence.contains("online"));
        let shown = view(&State::CheckFailed("curl: 6".into()), (ON, ON), false);
        assert!(shown.failed && shown.sentence.contains("online"));
    }

    #[test]
    fn an_update_says_what_it_does_to_the_exit_node() {
        let shown = |exit| view(&State::Ready(version()), (ON, ON), exit).sentence;
        assert!(shown(true).contains("exit node"));
        assert!(!shown(false).contains("exit node"));
    }

    #[test]
    fn a_profile_wins() {
        let forced = Switch {
            on: false,
            forced: true,
        };
        let shown = view(&State::Idle, (forced, ON), false);
        assert!(!shown.check.enabled && !shown.check.on);
        assert_eq!(shown.check.sentence, "Set by your organization.");
        assert!(shown.install.enabled);
        // Without a profile, the settings count.
        assert_eq!(Switch::new(true, "NoSuchSwitchOfTaillight"), ON);
    }
}
