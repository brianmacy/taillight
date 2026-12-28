//! *Quit Taillight* stops Taillight, the tunnel included, and opening the app again connects (brianmacy/taillight#42).
//!
//! Only the user's own quit, *Quit Taillight* in the menu or ⌘Q ([`MenuAction::Quit`]), comes here. Every other way
//! the app ends goes through AppKit's own `terminate:` and leaves the tunnel and "connect always" alone: logging out,
//! restarting and shutting down (macOS asks the app to quit), the app ending for its own update and `taillight` quitting
//! it for an update or a new extension. A crash or a forced quit runs nothing at all.
//!
//! [`MenuAction::Quit`]: taillight_mac_sys::menu_bar::MenuAction::Quit

use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use taillight_mac_sys::vpn::{Manager, VpnStatus};

use crate::run;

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

/// Forgets that a quit disconnected the tunnel: the user turned it on or off since, which has the last word.
pub(crate) fn forget() {
    if let Err(why) = marker().and_then(|file| take(&file).map(|_| ())) {
        crate::menu::log_failure("what the last quit did could not be forgotten", &why);
    }
}

/// Disconnects for the user's quit, as `taillight down` does, "connect always" included, and waits until macOS says it
/// is disconnected, within `limit`. Remembers it first, so that the next start connects even if this fails. Nothing if
/// the tunnel was off.
fn stop(manager: &Manager, file: &Path, limit: Duration) -> Result<(), String> {
    let start = Instant::now();
    if !was_on(manager.stays_connected(), manager.status()) {
        return Ok(());
    }
    remember(file)?;
    run::down(manager)?;
    let left = limit.saturating_sub(start.elapsed());
    if run::wait_until(left, || manager.status() == VpnStatus::Disconnected) {
        Ok(())
    } else {
        Err(format!("still {:?}", manager.status()))
    }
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

/// At the start of the app: connects, and keeps it connected, if the user's quit is what disconnected it.
pub(crate) fn connect_if_quit_disconnected() {
    let wanted = match marker().and_then(|file| take(&file)) {
        Ok(wanted) => wanted,
        Err(why) => {
            crate::menu::log_failure("what the last quit did could not be read", &why);
            return;
        }
    };
    if !wanted {
        return;
    }
    let connected = run::connect(|| true).and_then(|manager| match manager {
        Some(manager) => manager.set_stays_connected(true),
        None => Err(format!("not connected after {:?}", run::CONNECT_WAIT)),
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
