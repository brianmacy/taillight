//! Finding, checking and installing new releases of Taillight: see docs/adr/0008-updates.md.
//!
//! Everything here blocks, for as long as a download takes: call it off the main thread.

mod config;
mod install;
mod release;
mod run;
mod trust;
mod version;

use std::{
    cell::Cell,
    fs::{self, File, TryLockError},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Deserialize;

pub use config::Config;
pub use install::{Way, relaunch, way};
pub use trust::Trust;
pub use version::Version;

use crate::{run::at, trust::version_of};

/// Why a copy that is not signed as a release does not update itself, for the user.
pub const ELSEWHERE: &str = "Only Taillight from its published releases updates itself. This copy was built somewhere else.";

/// How long after a check that did not end well the next one is.
const SOON: Duration = Duration::from_secs(3600);

/// Where Taillight is with updates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum State {
    /// Has not looked yet.
    #[default]
    Idle,
    /// Asking GitHub.
    Checking,
    /// Nothing newer at the time of the check.
    UpToDate(SystemTime),
    /// GitHub shows no release, which it also says of a private repository. At the time of the check.
    NoReleases(SystemTime),
    /// Getting this version.
    Downloading(Version),
    /// This version is downloaded and checked.
    Ready(Version),
    /// Putting this version in place.
    Installing(Version),
    /// The latest release could not be asked for, and why, for the log.
    CheckFailed(String),
    /// Getting, checking or installing a new version failed, and why, for the log.
    Failed(String),
    /// This copy does not update itself, and why, for the user.
    Unsupported(String),
}

impl State {
    /// Whether something is going on, so that nothing else can be started.
    pub fn is_busy(&self) -> bool {
        matches!(
            self,
            Self::Checking | Self::Downloading(_) | Self::Installing(_)
        )
    }
}

/// The app that runs, and what it needs to update itself.
#[derive(Debug, Clone)]
pub struct Updater {
    config: Config,
    trust: Trust,
    /// Holds the downloads.
    folder: PathBuf,
    app: PathBuf,
    running: Version,
}

/// When the last check began, and what it found if that was nothing to download.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checked {
    /// In seconds since the epoch.
    at: u64,
    /// The version that checked.
    running: String,
    found: Found,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Found {
    /// The check did not end, or failed.
    Open,
    /// A newer version.
    Newer,
    /// Nothing newer.
    Nothing,
    /// No release at all.
    NoReleases,
}

impl Updater {
    /// For the bundle `app`, with downloads in the folder `config` names in `home`.
    pub fn new(config: Config, home: &Path, app: &Path) -> Result<Self, String> {
        Ok(Self {
            trust: Trust::release(&config),
            folder: config.folder(home),
            running: version_of(app)?,
            app: app.to_owned(),
            config,
        })
    }

    /// The version that runs.
    pub fn running(&self) -> Version {
        self.running
    }

    /// How the app can be replaced, or why it can't, in words for the user.
    pub fn way(&self) -> Result<Way, String> {
        way(&self.app)
    }

    /// Where the app stands when it starts: whether it can update itself, whether a checked download is waiting, and
    /// what the last check found.
    pub fn start(&self) -> State {
        if !self.trust.is_release(&self.app) {
            return State::Unsupported(ELSEWHERE.into());
        }
        if let Err(why) = self.way() {
            return State::Unsupported(why);
        }
        if let Some(version) = self.find_staged() {
            return State::Ready(version);
        }
        self.last().unwrap_or_default()
    }

    /// The version that is downloaded and checked, and waits to be installed.
    pub fn waiting(&self) -> Option<Version> {
        self.find_staged()
    }

    /// Whether it is time to check again.
    pub fn is_due(&self) -> bool {
        // A check in the future was made with a wrong clock.
        self.checked().is_none_or(|last| {
            let wait = match last.found {
                Found::Open => SOON,
                _ => self.config.interval(),
            };
            (SystemTime::now().duration_since(time(last.at))).map_or(true, |since| since >= wait)
        })
    }

    /// Asks GitHub for the latest release, and downloads and checks it if it is newer than the running one. Tells
    /// `progress` when it begins to download. Returns where it ends.
    pub fn look(&self, progress: impl Fn(State)) -> State {
        let downloading = Cell::new(false);
        let found = self.look_or_fail(|state| {
            downloading.set(true);
            progress(state);
        });
        found.unwrap_or_else(|why| match downloading.get() {
            true => State::Failed(why),
            false => State::CheckFailed(why),
        })
    }

    /// Puts the checked `version` in the place of the app. Returns whether it did: not if the user does not give the
    /// password. The app that runs has to end then; [`Updater::relaunch`] starts the new one.
    pub fn install(&self, version: Version) -> Result<bool, String> {
        let _only_one = self.lock()?;
        if version <= self.running {
            return Err(format!("{version} is not newer than {}", self.running));
        }
        // Another copy of the app may have been updated or replaced meanwhile.
        if version_of(&self.app)? >= version {
            return Err(format!("{version} is installed already"));
        }
        let installed = install::install(&self.trust, &self.staged(version), &self.app, version)?;
        if installed {
            self.clean(None)?;
        }
        Ok(installed)
    }

    /// Starts the app once this program has ended.
    pub fn relaunch(&self) -> Result<(), String> {
        relaunch(&self.app)
    }

    /// Where the download of `version` goes.
    fn stage(&self, version: Version) -> PathBuf {
        self.folder.join(version.to_string())
    }

    /// The checked app of `version`.
    fn staged(&self, version: Version) -> PathBuf {
        self.stage(version).join(self.config.app())
    }

    /// Makes the folder for downloads, which only this user can open, and keeps every other Taillight from using it, be
    /// it the app or the command line, for as long as the answer lives.
    fn lock(&self) -> Result<Lock, String> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.folder)
            .map_err(at(&self.folder))?;
        let path = self.folder.join("lock");
        let file = File::create(&path).map_err(at(&path))?;
        match file.try_lock() {
            Ok(()) => Ok(Lock(file)),
            Err(TryLockError::WouldBlock) => {
                Err("Taillight is already checking for updates or installing one".into())
            }
            Err(TryLockError::Error(e)) => Err(at(&path)(e)),
        }
    }

    /// Removes the downloads, except `keep`.
    fn clean(&self, keep: Option<Version>) -> Result<(), String> {
        let keep = keep.map(|version| self.stage(version));
        for entry in fs::read_dir(&self.folder).map_err(at(&self.folder))? {
            let entry = entry.map_err(at(&self.folder))?;
            let path = entry.path();
            if keep.as_ref() != Some(&path) && entry.file_type().map_err(at(&path))?.is_dir() {
                fs::remove_dir_all(&path).map_err(at(&path))?;
            }
        }
        Ok(())
    }

    fn checked(&self) -> Option<Checked> {
        let text = fs::read_to_string(self.folder.join("checked.yaml")).ok()?;
        serde_saphyr::from_str(&text).ok()
    }

    fn remember(&self, found: Found) -> Result<State, String> {
        let now = (SystemTime::now().duration_since(UNIX_EPOCH))
            .map_err(|e| format!("this Mac's clock: {e}"))?
            .as_secs();
        let (word, state) = match found {
            Found::Open => ("open", State::Idle),
            Found::Newer => ("newer", State::Idle),
            Found::Nothing => ("nothing", State::UpToDate(time(now))),
            Found::NoReleases => ("no_releases", State::NoReleases(time(now))),
        };
        let path = self.folder.join("checked.yaml");
        let text = format!(
            "# Taillight's last check for updates.\nat: {now}\nrunning: {}\nfound: {word}\n",
            self.running
        );
        fs::write(&path, text).map_err(at(&path))?;
        Ok(state)
    }

    /// What the last check found, if it found nothing new and this version made it.
    fn last(&self) -> Option<State> {
        let last = self.checked()?;
        if last.running != self.running.to_string() {
            return None;
        }
        match last.found {
            Found::Open | Found::Newer => None,
            Found::Nothing => Some(State::UpToDate(time(last.at))),
            Found::NoReleases => Some(State::NoReleases(time(last.at))),
        }
    }

    /// A version newer than the running one that was downloaded and checked before, if there is one.
    fn find_staged(&self) -> Option<Version> {
        let entries = fs::read_dir(&self.folder).ok()?;
        let versions =
            entries.filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<Version>().ok());
        // Not just the newest, whose download may have failed.
        versions
            .filter(|version| *version > self.running)
            .filter(|version| (self.trust.check_app(&self.staged(*version), *version)).is_ok())
            .max()
    }

    fn look_or_fail(&self, progress: impl Fn(State)) -> Result<State, String> {
        let _only_one = self.lock()?;
        self.remember(Found::Open)?;
        let Some(release) = release::latest(&self.config, self.running)? else {
            self.clean(None)?;
            return self.remember(Found::NoReleases);
        };
        let version = release.version;
        if version <= self.running {
            self.clean(None)?;
            return self.remember(Found::Nothing);
        }
        if (self.trust.check_app(&self.staged(version), version)).is_ok() {
            self.remember(Found::Newer)?;
            return Ok(State::Ready(version));
        }
        progress(State::Downloading(version));
        let stage = self.stage(version);
        // What a download that failed left. An older version that is ready stays until this one is.
        if stage.exists() {
            fs::remove_dir_all(&stage).map_err(at(&stage))?;
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&stage)
            .map_err(at(&stage))?;
        let image = stage.join(self.config.image(version));
        release::download(&self.config, self.running, &release, &image)?;
        self.trust.unpack(&image, &stage, version)?;
        fs::remove_file(&image).map_err(at(&image))?;
        self.clean(Some(version))?;
        self.remember(Found::Newer)?;
        Ok(State::Ready(version))
    }
}

fn time(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// Holds the folder for downloads.
struct Lock(File);

impl Drop for Lock {
    /// Closing the file is not enough: a program that another thread starts at this moment has it open too until it
    /// runs, and would keep the lock.
    fn drop(&mut self) {
        if let Err(e) = self.0.unlock() {
            eprintln!("taillight: the folder for updates stays locked: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, os::unix::fs::PermissionsExt};

    use super::*;
    use crate::{
        run::{output, text},
        trust::tests::{app, image, test_trust},
    };

    /// An installed app, and a release in a folder instead of on GitHub.
    struct Trial {
        folder: tempfile::TempDir,
        updater: Updater,
    }

    impl Trial {
        fn new(running: &str) -> Self {
            let folder = tempfile::tempdir().unwrap();
            let installed = app(
                &folder.path().join("Applications"),
                "test.taillight",
                running,
            );
            let mut config = Config::built_in();
            let here = format!("file://{}/", text(folder.path()).unwrap());
            config.latest = format!("{here}latest.json");
            config.downloads = here;
            let mut updater = Updater::new(config, folder.path(), &installed).unwrap();
            updater.trust = test_trust();
            Self { folder, updater }
        }

        /// Publishes `version`, signed with `identifier`.
        fn publish(&self, version: &str, identifier: &str) {
            let number: Version = version.parse().unwrap();
            let folder = self.folder.path().join(format!("v{}", number.short()));
            fs::create_dir(&folder).unwrap();
            let name = self.updater.config.image(number);
            let file = folder.join(&name);
            let source = tempfile::tempdir().unwrap();
            image(&app(source.path(), identifier, version), &file);
            let sum = output("/usr/bin/shasum", &["-a", "256", text(&file).unwrap()]).unwrap();
            let json = serde_json::json!({
                "tag_name": format!("v{}", number.short()),
                "draft": false,
                "prerelease": false,
                "assets": [{
                    "name": name,
                    "state": "uploaded",
                    "size": fs::metadata(&file).unwrap().len(),
                    "digest": format!("sha256:{}", sum.split(' ').next().unwrap()),
                    "browser_download_url": format!("file://{}", text(&file).unwrap()),
                }],
            });
            fs::write(self.folder.path().join("latest.json"), json.to_string()).unwrap();
        }

        fn look(&self) -> (State, Vec<State>) {
            let told = RefCell::new(Vec::new());
            let state = self.updater.look(|state| told.borrow_mut().push(state));
            (state, told.into_inner())
        }
    }

    #[test]
    fn a_newer_release_is_downloaded_checked_and_installed() {
        let trial = Trial::new("0.1.0-113");
        let updater = &trial.updater;
        assert_eq!(updater.start(), State::Idle);
        assert!(updater.is_due());
        trial.publish("0.1.1-120", "test.taillight");
        let version = "0.1.1-120".parse().unwrap();
        let (state, told) = trial.look();
        assert_eq!(state, State::Ready(version));
        assert_eq!(told, [State::Downloading(version)]);
        assert!(!updater.is_due());
        let mode = fs::metadata(&updater.folder).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        // It waits, also for the next start, and is not downloaded twice.
        assert_eq!(updater.start(), State::Ready(version));
        assert_eq!(trial.look(), (State::Ready(version), vec![]));
        assert_eq!(updater.install(version), Ok(true));
        assert_eq!(version_of(&updater.app), Ok(version));
        assert!(!updater.stage(version).exists());
        // Not a second time.
        assert!(updater.install(version).is_err());
    }

    #[test]
    fn the_folder_is_free_again_although_a_started_program_has_the_lock_open() {
        let trial = Trial::new("0.1.0-113");
        let lock = trial.updater.lock().unwrap();
        // As a program has it between its start and its running.
        let inherited = lock.0.try_clone().unwrap();
        assert!(trial.updater.lock().is_err());
        drop(lock);
        assert!(trial.updater.lock().is_ok());
        drop(inherited);
    }

    #[test]
    fn an_older_or_the_same_release_is_nothing_new() {
        let trial = Trial::new("0.1.0-113");
        trial.publish("0.1.0-113", "test.taillight");
        assert!(matches!(trial.look(), (State::UpToDate(_), told) if told.is_empty()));
        assert!(matches!(trial.updater.start(), State::UpToDate(_)));
        trial.publish("0.0.9-100", "test.taillight");
        assert!(matches!(trial.look().0, State::UpToDate(_)));
        let older = "0.0.9-100".parse().unwrap();
        assert!(trial.updater.install(older).is_err());
    }

    #[test]
    fn another_developers_release_is_refused() {
        let trial = Trial::new("0.1.0-113");
        trial.publish("0.1.1-120", "test.other");
        assert!(matches!(trial.look().0, State::Failed(_)));
        assert_eq!(trial.updater.find_staged(), None);
        // The next try is not at once.
        assert!(!trial.updater.is_due());
        assert_eq!(trial.updater.start(), State::Idle);
    }

    #[test]
    fn a_failure_leaves_the_version_that_is_ready() {
        let trial = Trial::new("0.1.0-113");
        let updater = &trial.updater;
        trial.publish("0.1.1-120", "test.taillight");
        let ready = "0.1.1-120".parse().unwrap();
        assert_eq!(trial.look().0, State::Ready(ready));
        // GitHub does not answer.
        fs::write(trial.folder.path().join("latest.json"), "no").unwrap();
        let state = trial.look().0;
        assert!(matches!(state, State::CheckFailed(_)), "{state:?}");
        assert_eq!(updater.waiting(), Some(ready));
        // A newer one is refused.
        trial.publish("0.1.2-130", "test.other");
        let state = trial.look().0;
        assert!(matches!(state, State::Failed(_)), "{state:?}");
        assert_eq!(updater.waiting(), Some(ready));
        // A good one takes its place.
        fs::remove_dir_all(trial.folder.path().join("v0.1.2")).unwrap();
        trial.publish("0.1.2-130", "test.taillight");
        let newer = "0.1.2-130".parse().unwrap();
        assert_eq!(trial.look().0, State::Ready(newer));
        assert!(!updater.stage(ready).exists());
    }

    #[test]
    fn only_one_checks_at_a_time() {
        let trial = Trial::new("0.1.0-113");
        let held = trial.updater.lock().unwrap();
        assert!(matches!(trial.look().0, State::CheckFailed(why) if why.contains("already")));
        drop(held);
        trial.publish("0.1.0-113", "test.taillight");
        assert!(matches!(trial.look().0, State::UpToDate(_)));
    }

    #[test]
    fn a_copy_built_elsewhere_does_not_update_itself() {
        let mut trial = Trial::new("0.1.0-113");
        trial.updater.trust = Trust::release(&trial.updater.config);
        assert!(matches!(trial.updater.start(), State::Unsupported(_)));
    }
}
