//! Where releases are and what they must be.

use std::{
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;

use crate::Version;

const BUILT_IN: &str = include_str!("../../../config/updates.yaml");

/// How Taillight updates itself, from `config/updates.yaml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// GitHub's address of the latest release.
    pub(crate) latest: String,
    /// Where the release's files are. They have to be there.
    pub(crate) downloads: String,
    /// The Developer ID's team, which signs releases.
    pub(crate) team: String,
    /// The app's bundle identifier.
    pub(crate) identifier: String,
    /// The app's name, as in `NAME.app` and `NAME-1.2.3-456.dmg`.
    pub(crate) name: String,
    check_hours: u64,
    pub(crate) max_megabytes: u64,
    /// In the home folder. Holds downloads until they are installed.
    folder: PathBuf,
}

/// What a file beside the settings may change, to try an update from a folder on this Mac. Who signs releases is not in it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trial {
    latest: String,
    downloads: String,
}

impl Config {
    /// The one that is built in, with the two addresses of the file `trial` if there is one.
    pub fn load(trial: &Path) -> Result<Self, String> {
        let mut config = Self::built_in();
        match fs::read_to_string(trial) {
            Ok(text) => {
                let trial: Trial = serde_saphyr::from_str(&text)
                    .map_err(|e| format!("{}: {e}", trial.display()))?;
                for address in [&trial.latest, &trial.downloads] {
                    if !is_plain(address) {
                        return Err(format!(
                            "{address:?} is neither an https:// nor a file:/// address"
                        ));
                    }
                }
                config.latest = trial.latest;
                config.downloads = trial.downloads;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", trial.display())),
        }
        Ok(config)
    }

    pub(crate) fn built_in() -> Self {
        match serde_saphyr::from_str(BUILT_IN) {
            Ok(config) => config,
            Err(e) => unreachable!("config/updates.yaml is checked by a test: {e}"),
        }
    }

    pub(crate) fn image(&self, version: Version) -> String {
        format!("{}-{version}.dmg", self.name)
    }

    pub(crate) fn app(&self) -> String {
        format!("{}.app", self.name)
    }

    pub(crate) fn max_bytes(&self) -> u64 {
        self.max_megabytes << 20
    }

    pub(crate) fn interval(&self) -> Duration {
        Duration::from_secs(self.check_hours.max(1) * 3600)
    }

    /// The folder for downloads.
    pub fn folder(&self, home: &Path) -> PathBuf {
        home.join(&self.folder)
    }
}

/// Whether `address` is one that curl may get: no option, no other scheme or host for a file, and nothing in it that
/// an address has to escape.
fn is_plain(address: &str) -> bool {
    let rest = (address.strip_prefix("https://")).or_else(|| address.strip_prefix("file://"));
    let is_file = address.starts_with("file://");
    rest.is_some_and(|rest| {
        !rest.is_empty()
            && rest.starts_with('/') == is_file
            && rest.bytes().all(|b| b.is_ascii_graphic())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_one_is_for_taillight() {
        let config = Config::built_in();
        assert_eq!(config.team, "YRJ3RU94RD");
        assert_eq!(config.identifier, "com.brianmacy.taillight");
        assert_eq!(config.interval(), Duration::from_secs(24 * 3600));
        let version = Version::new("0.1.1", "120").unwrap();
        assert_eq!(config.image(version), "Taillight-0.1.1-120.dmg");
        assert!(config.latest.starts_with("https://") && config.downloads.starts_with("https://"));
    }

    #[test]
    fn a_trial_changes_only_the_addresses() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("updates.yaml");
        assert_eq!(
            Config::load(&file).unwrap().latest,
            Config::built_in().latest
        );
        fs::write(&file, "latest: file:///a.json\ndownloads: file:///b/\n").unwrap();
        let config = Config::load(&file).unwrap();
        assert_eq!(
            (config.latest.as_str(), config.downloads.as_str()),
            ("file:///a.json", "file:///b/")
        );
        assert_eq!(config.team, Config::built_in().team);
        for address in [
            "-K/tmp/options",
            "http://example.com/",
            "file://example.com/a",
            "https://",
            "https:///a",
            "https://example.com/a b",
        ] {
            fs::write(&file, format!("latest: {address}\ndownloads: file:///b/\n")).unwrap();
            assert!(Config::load(&file).is_err(), "{address}");
            fs::write(&file, format!("latest: file:///b\ndownloads: {address}\n")).unwrap();
            assert!(Config::load(&file).is_err(), "{address}");
        }
        fs::write(
            &file,
            "latest: file:///a\ndownloads: file:///b/\nteam: OTHER\n",
        )
        .unwrap();
        assert!(Config::load(&file).is_err());
    }
}
