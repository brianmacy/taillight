//! This program: its app bundle, and ending it.

use std::{
    path::PathBuf,
    process, thread,
    time::{Duration, Instant},
};

use objc2_app_kit::{NSApplication, NSRunningApplication};
use objc2_foundation::{NSBundle, NSString};

use crate::views::on_main;

/// How long the menu bar app may take to quit.
const QUIT: Duration = Duration::from_secs(10);

/// The app bundle that this program is in, also for the command line.
pub fn bundle() -> PathBuf {
    NSBundle::mainBundle().bundlePath().to_string().into()
}

/// The app's build (`CFBundleVersion`), which its extension has too; `None` outside an app.
pub fn build() -> Option<String> {
    let build = NSBundle::mainBundle()
        .objectForInfoDictionaryKey(&NSString::from_str("CFBundleVersion"))?;
    Some(build.downcast::<NSString>().ok()?.to_string())
}

/// This bundle's version, such as `0.1.7` (`CFBundleShortVersionString`); `None` outside a bundle.
pub fn version() -> Option<String> {
    let version = NSBundle::mainBundle()
        .objectForInfoDictionaryKey(&NSString::from_str("CFBundleShortVersionString"))?;
    Some(version.downcast::<NSString>().ok()?.to_string())
}

/// Quits this app, from any thread.
pub fn quit() {
    on_main(|main| NSApplication::sharedApplication(main).terminate(None));
}

/// Whether a process runs. AppKit's own answer needs the main run loop, which the command line does not have.
fn runs(process: libc::pid_t) -> bool {
    // SAFETY: signal 0 only asks whether the process is there.
    unsafe { libc::kill(process, 0) == 0 }
}

/// Quits the menu bar app, for the command line. Returns once it is gone.
pub fn quit_others() -> Result<(), String> {
    let identifier = NSBundle::mainBundle()
        .bundleIdentifier()
        .ok_or("this program is in no app")?;
    let me = process::id().cast_signed();
    let others: Vec<_> = NSRunningApplication::runningApplicationsWithBundleIdentifier(&identifier)
        .iter()
        .filter(|app| app.processIdentifier() != me)
        .collect();
    for app in &others {
        app.terminate();
    }
    let start = Instant::now();
    while others.iter().any(|app| runs(app.processIdentifier())) {
        if start.elapsed() > QUIT {
            return Err("the menu bar app did not quit".into());
        }
        thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_runs_until_it_ends() {
        let mut child = process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let id = child.id().cast_signed();
        assert!(runs(id));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!runs(id));
    }

    #[test]
    fn a_test_is_in_no_app() {
        assert_eq!(build(), None);
        assert!(quit_others().is_err());
    }
}
