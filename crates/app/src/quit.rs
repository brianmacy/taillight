//! *Quit Taillight* stops Taillight, the tunnel included, and opening the app again connects (brianmacy/taillight#42).
//!
//! Only the user's own quit comes here ([`MenuAction::Quit`]): *Quit Taillight* in the menu or ⌘Q, and, while a window
//! puts the app in the Dock, *Quit* in the Dock or Q in the app switcher. Every other way the app ends leaves the tunnel
//! and "connect always" alone: logging out, restarting and shutting down, the app ending for its own update and
//! `taillight` quitting it for an update or a new extension. A crash or a forced quit runs nothing at all.
//!
//! [`MenuAction::Quit`]: taillight_mac_sys::menu_bar::MenuAction::Quit

use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use taillight_mac_sys::vpn::{Manager, VpnStatus};

use crate::{menu::lock, run};

/// Held while the next start looks at the note and keeps the tunnel connected, and while the user's word forgets the
/// note: so that a switch turned off at the same time comes after, and wins.
static NOTE: Mutex<()> = Mutex::new(());

/// The file that says the user's quit disconnected the tunnel, under the user's home: while it is there, the next start
/// of the app connects.
const QUIT_DISCONNECTED: &str = "Library/Application Support/Taillight/quit-disconnected";
/// How long quitting may wait for the tunnel to be down before the app ends anyway.
pub(crate) const QUIT_LIMIT: Duration = Duration::from_secs(5);

/// The folder of [`QUIT_DISCONNECTED`] and the file itself.
fn marker() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(PathBuf::from(home).join(QUIT_DISCONNECTED))
}

/// Whether the tunnel counts as on when the user quits: macOS keeps it connected, or it is connected or on its way.
/// A user who had disconnected before quitting stays disconnected.
fn was_on(stays_connected: bool, status: VpnStatus) -> bool {
    stays_connected
        || matches!(
            status,
            VpnStatus::Connected | VpnStatus::Connecting | VpnStatus::Reasserting
        )
}

/// Notes that the user's quit disconnected the tunnel.
fn remember(file: &Path) -> Result<(), String> {
    if let Some(folder) = file.parent() {
        std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    }
    std::fs::write(file, b"").map_err(|e| e.to_string())
}

/// Whether the last quit disconnected the tunnel, which this then forgets: true once.
fn take(file: &Path) -> Result<bool, String> {
    match std::fs::remove_file(file) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

/// Forgets the note in `file`, after the user's own word, which has the last word.
fn forget_at(file: &Path) -> Result<(), String> {
    let _held = lock(&NOTE);
    take(file).map(|_| ())
}

/// Forgets that a quit disconnected the tunnel: the user turned it on or off since, or signed out, which has the last
/// word.
pub(crate) fn forget() {
    if let Err(why) = marker().and_then(|file| forget_at(&file)) {
        crate::menu::log_failure("what the last quit did could not be forgotten", &why);
    }
}

/// Whether the last quit disconnected the tunnel and the next start has not connected it yet.
pub(crate) fn noted() -> Result<bool, String> {
    let file = marker()?;
    file.try_exists().map_err(|e| e.to_string())
}

/// The user's quit, given whether the tunnel `was_on` and how to disconnect it: notes it, so that the next start
/// connects, and disconnects, also if the note can't be written, which is then said in the error.
fn stop_with(
    file: &Path,
    was_on: bool,
    disconnect: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if !was_on {
        return Ok(());
    }
    let noted = remember(file).map_err(|why| format!("the next start won't connect: {why}"));
    match (disconnect(), noted) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(why), Ok(())) | (Ok(()), Err(why)) => Err(why),
        (Err(down), Err(note)) => Err(format!("{down}; {note}")),
    }
}

/// Disconnects for the user's quit, as `taillight down` does, "connect always" included, and waits until macOS says it
/// is disconnected, within `limit`. Nothing if the tunnel was off.
fn stop(manager: &Manager, file: &Path, limit: Duration) -> Result<(), String> {
    let start = Instant::now();
    let on = was_on(manager.stays_connected(), manager.status());
    stop_with(file, on, || {
        run::down(manager)?;
        let left = limit.saturating_sub(start.elapsed());
        if run::wait_until(left, || manager.status() == VpnStatus::Disconnected) {
            Ok(())
        } else {
            Err(format!("still {:?}", manager.status()))
        }
    })
}

/// The user's quit: stops the tunnel, within [`QUIT_LIMIT`] in all, and says why it couldn't. The app ends after this
/// whatever it returns; a stop still under way is left to macOS.
pub(crate) fn stop_tunnel() -> Result<(), String> {
    let (done, finished) = mpsc::channel();
    thread::spawn(move || {
        let stopped = marker().and_then(|file| match Manager::load()? {
            Some(manager) => stop(&manager, &file, QUIT_LIMIT),
            // Not installed: nothing to stop.
            None => Ok(()),
        });
        // Without a receiver the app has ended meanwhile.
        done.send(stopped).ok();
    });
    finished
        .recv_timeout(QUIT_LIMIT + Duration::from_secs(1))
        .unwrap_or_else(|_| Err(format!("macOS did not answer in {QUIT_LIMIT:?}")))
}

/// At the start, if the note in `file` says the user's quit disconnected the tunnel: turns "connect always" on with
/// `keep_connected` first, so that macOS connects whenever it can, also if there is no network now, and then
/// connects with `connect`, which says whether it is connected; it is told to give up once the note is gone. The note
/// stays until it is connected, so that a start that couldn't connect, or a quit meanwhile, leaves it for the next
/// start. The user's word meanwhile forgets the note, and wins: nothing is done after it.
fn connect_again(
    file: &Path,
    keep_connected: impl FnOnce() -> Result<(), String>,
    connect: impl FnOnce(&dyn Fn() -> bool) -> Result<bool, String>,
) -> Result<(), String> {
    {
        let _held = lock(&NOTE);
        if !file.try_exists().map_err(|e| e.to_string())? {
            return Ok(());
        }
        keep_connected()?;
    }
    let still_wanted = || file.try_exists().unwrap_or(false);
    let connected = connect(&still_wanted)?;
    if !still_wanted() {
        // The user's word since: theirs is done.
        return Ok(());
    }
    if !connected {
        return Err(format!("not connected after {:?}", run::CONNECT_WAIT));
    }
    let _held = lock(&NOTE);
    take(file).map(|_| ())
}

/// At the start of the app: connects, and keeps it connected, if the user's quit is what disconnected it.
pub(crate) fn connect_if_quit_disconnected() {
    let connected = marker().and_then(|file| {
        connect_again(
            &file,
            || {
                let manager = run::installed()?;
                if manager.stays_connected() {
                    Ok(())
                } else {
                    manager.set_stays_connected(true)
                }
            },
            |still_wanted| Ok(run::connect(still_wanted)?.is_some()),
        )
    });
    if let Err(why) = connected {
        crate::menu::log_failure("connecting again after quitting", &why);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Quit while connected, or while macOS keeps it connected: it is on. Quit while disconnected: it stays off.
    #[test]
    fn only_a_tunnel_that_was_on_is_turned_on_again() {
        for status in [
            VpnStatus::Connected,
            VpnStatus::Connecting,
            VpnStatus::Reasserting,
        ] {
            assert!(was_on(false, status), "{status:?}");
        }
        for status in [
            VpnStatus::Disconnected,
            VpnStatus::Disconnecting,
            VpnStatus::Invalid,
        ] {
            assert!(!was_on(false, status), "{status:?}");
            // "Connect always" on: macOS would connect it again, so it counts as on.
            assert!(was_on(true, status), "{status:?}");
        }
    }

    /// The next start connects once after a quit that disconnected, and not again; with nothing remembered, never.
    #[test]
    fn the_next_start_connects_once_after_a_quit_that_disconnected() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join(QUIT_DISCONNECTED);
        assert!(!take(&file).unwrap(), "nothing quit yet");
        remember(&file).unwrap();
        assert!(take(&file).unwrap(), "the start after the quit");
        assert!(!take(&file).unwrap(), "the start after that");
        // Remembered twice, as by two quits without a start between: still once.
        remember(&file).unwrap();
        remember(&file).unwrap();
        assert!(take(&file).unwrap());
        assert!(!take(&file).unwrap());
    }

    /// The note can't be written, as on a full disk or a folder the app may not write: it disconnects all the same, and
    /// says so.
    #[test]
    fn a_note_that_cant_be_written_still_disconnects() {
        let home = tempfile::tempdir().unwrap();
        // A file where the note's folder would be.
        std::fs::write(home.path().join("Library"), b"").unwrap();
        let file = home.path().join(QUIT_DISCONNECTED);
        let mut disconnected = false;
        let stopped = stop_with(&file, true, || {
            disconnected = true;
            Ok(())
        });
        assert!(disconnected);
        assert!(
            stopped
                .unwrap_err()
                .contains("the next start won't connect")
        );
        // A failed disconnect is said too, with the note in place for the next start.
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join(QUIT_DISCONNECTED);
        assert_eq!(
            stop_with(&file, true, || Err("no answer".into())),
            Err("no answer".into())
        );
        assert!(file.exists());
    }

    /// Quit while it was off: no note, and nothing disconnects.
    #[test]
    fn quitting_while_off_changes_nothing() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join(QUIT_DISCONNECTED);
        stop_with(&file, false, || panic!("disconnected")).unwrap();
        assert!(!file.exists());
    }

    /// The next start: "connect always" first, then connecting; the note goes once it is connected.
    #[test]
    fn the_next_start_keeps_it_connected_before_connecting() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join(QUIT_DISCONNECTED);
        remember(&file).unwrap();
        let kept = std::cell::Cell::new(false);
        connect_again(
            &file,
            || {
                kept.set(true);
                Ok(())
            },
            |still_wanted| {
                assert!(kept.get() && still_wanted());
                Ok(true)
            },
        )
        .unwrap();
        assert!(!file.exists());
        // Without a note, nothing.
        connect_again(&file, || panic!("kept"), |_| panic!("connected")).unwrap();
    }

    /// Opened without a network, or quit again before it connected: the note stays for the next start, and "connect
    /// always" is on, so macOS connects when it can.
    #[test]
    fn a_start_that_doesnt_connect_keeps_the_note() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join(QUIT_DISCONNECTED);
        remember(&file).unwrap();
        assert!(connect_again(&file, || Ok(()), |_| Ok(false)).is_err());
        assert!(file.exists());
        assert!(connect_again(&file, || Ok(()), |_| Err("no network".into())).is_err());
        assert!(file.exists());
        // "Connect always" couldn't be turned on: the note stays too.
        assert!(connect_again(&file, || Err("no answer".into()), |_| panic!("connected")).is_err());
        assert!(file.exists());
    }

    /// The user turns the switch off while it connects: connecting is told to give up, and nothing comes after.
    #[test]
    fn the_users_switch_meanwhile_wins() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join(QUIT_DISCONNECTED);
        remember(&file).unwrap();
        connect_again(
            &file,
            || Ok(()),
            |still_wanted| {
                // The switch: forgets the note, then disconnects, after "connect always" was turned on.
                forget_at(&file).unwrap();
                assert!(!still_wanted());
                Ok(false)
            },
        )
        .unwrap();
        assert!(!file.exists());
        // Forgotten before the start looks: nothing is turned on.
        remember(&file).unwrap();
        forget_at(&file).unwrap();
        connect_again(&file, || panic!("kept"), |_| panic!("connected")).unwrap();
    }

    /// A file that can't be removed is an error to log, not a yes.
    #[test]
    fn a_marker_that_cant_be_read_says_no() {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("folder");
        std::fs::create_dir(&file).unwrap();
        std::fs::write(file.join("inside"), b"").unwrap();
        assert!(take(&file).is_err());
    }
}
