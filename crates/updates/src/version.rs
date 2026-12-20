//! Versions with their builds.

use std::{fmt, str::FromStr};

/// A version and its build, like 1.2.3-456. The build decides which is newer: it grows with each commit, and macOS
/// replaces the tunnel's extension only with one of another build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    build: u64,
    number: (u64, u64, u64),
}

/// A number as written in a version: neither "+1" nor "01".
fn number(text: &str) -> Option<u64> {
    let is_number = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    (is_number && (text == "0" || !text.starts_with('0')))
        .then(|| text.parse().ok())
        .flatten()
}

impl Version {
    /// From `CFBundleShortVersionString` and `CFBundleVersion`.
    pub fn new(short: &str, build: &str) -> Result<Self, String> {
        let wrong = || format!("not a version: {short} ({build})");
        let mut parts = short.split('.').map(number);
        let mut next = || parts.next().flatten().ok_or_else(wrong);
        let short_number = (next()?, next()?, next()?);
        if parts.next().is_some() {
            return Err(wrong());
        }
        Ok(Self {
            build: number(build).ok_or_else(wrong)?,
            number: short_number,
        })
    }

    /// The version without its build, as people know it.
    pub fn short(&self) -> String {
        let (major, minor, patch) = self.number;
        format!("{major}.{minor}.{patch}")
    }

    /// The build.
    pub fn build(&self) -> u64 {
        self.build
    }
}

impl FromStr for Version {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let (short, build) = text
            .split_once('-')
            .ok_or_else(|| format!("not a version with its build: {text}"))?;
        Self::new(short, build)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.short(), self.build)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_numbers() {
        let version = |text: &str| text.parse::<Version>().unwrap();
        assert!(version("0.1.0-120") > version("0.1.0-113"));
        assert!(version("0.1.10-120") > version("0.1.9-99"));
        // A release of an older commit is not newer, whatever it is called.
        assert!(version("0.2.0-100") < version("0.1.0-113"));
        assert_eq!(version("1.2.3-4").to_string(), "1.2.3-4");
        assert_eq!(version("1.2.3-4").short(), "1.2.3");
        for wrong in [
            "1.2-3",
            "1.2.3",
            "1.2.3.4-5",
            "1.2.3-rc1",
            "1.2.3-4-5",
            "01.2.3-4",
            "1..3-4",
            "+1.2.3-4",
            " 1.2.3-4",
            "1.2.3-",
            "",
        ] {
            assert!(wrong.parse::<Version>().is_err(), "{wrong}");
        }
    }
}
