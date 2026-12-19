//! Changes to the settings that the CLI and the menu make. No I/O: each returns new, checked settings.

use taillight_core::{Settings, parse_entry};

/// The settings, checked by the same rules as the file: a round trip through YAML.
pub fn checked(settings: &Settings) -> Result<Settings, String> {
    Settings::from_yaml(&settings.to_yaml())
        .map(|(settings, _)| settings)
        .map_err(|e| e.to_string())
}

/// Adds `entry` to the bypass list. Returns the notice to show, if the entry was changed on the way.
pub fn bypass_add(settings: &Settings, entry: &str) -> Result<(Settings, Option<String>), String> {
    let (entry, notice) = parse_entry(entry).map_err(|e| e.to_string())?;
    if settings.bypass.contains(&entry) {
        return Err(format!("{entry} is already in the list"));
    }
    let mut new = settings.clone();
    new.bypass.push(entry);
    Ok((checked(&new)?, notice.map(|n| n.to_string())))
}

/// Removes `entry` from the bypass list.
pub fn bypass_remove(settings: &Settings, entry: &str) -> Result<Settings, String> {
    let (entry, _) = parse_entry(entry).map_err(|e| e.to_string())?;
    if !settings.bypass.contains(&entry) {
        return Err(format!("{entry} is not in the list"));
    }
    let mut new = settings.clone();
    new.bypass.retain(|e| *e != entry);
    checked(&new)
}

/// Puts `new` where `old` is on the bypass list. Returns the notice to show, as [`bypass_add`].
pub fn bypass_replace(
    settings: &Settings,
    old: &str,
    new: &str,
) -> Result<(Settings, Option<String>), String> {
    let (old, _) = parse_entry(old).map_err(|e| e.to_string())?;
    let (entry, notice) = parse_entry(new).map_err(|e| e.to_string())?;
    let Some(place) = settings.bypass.iter().position(|e| *e == old) else {
        return Err(format!("{old} is not in the list"));
    };
    if entry != old && settings.bypass.contains(&entry) {
        return Err(format!("{entry} is already in the list"));
    }
    let mut new = settings.clone();
    new.bypass[place] = entry;
    Ok((checked(&new)?, notice.map(|n| n.to_string())))
}

#[cfg(test)]
mod tests {
    use taillight_core::{BypassEntry, MAX_BYPASS};

    use super::*;

    fn entries(settings: &Settings) -> Vec<String> {
        settings.bypass.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn add_and_remove() {
        let start = Settings {
            bypass: vec![BypassEntry::Local],
            ..Settings::defaults()
        };
        let (added, notice) = bypass_add(&start, "17.0.0.0/8").unwrap();
        assert_eq!(entries(&added), ["local", "17.0.0.0/8"]);
        assert_eq!(notice, None);
        let removed = bypass_remove(&added, "17.0.0.0/8").unwrap();
        assert_eq!(removed, start);
    }

    #[test]
    fn replace_keeps_the_place() {
        let start = Settings {
            bypass: vec![BypassEntry::Local],
            ..Settings::defaults()
        };
        let (start, _) = bypass_add(&start, "17.0.0.0/8").unwrap();
        let (new, notice) = bypass_replace(&start, "local", "192.0.2.7/24").unwrap();
        assert_eq!(entries(&new), ["192.0.2.0/24", "17.0.0.0/8"]);
        assert!(notice.is_some());
        for (old, new) in [
            ("local", "17.0.0.0/8"),
            ("local", "apple.com"),
            ("10.0.0.0/8", "local"),
        ] {
            assert!(bypass_replace(&start, old, new).is_err(), "{old} {new}");
        }
    }

    #[test]
    fn host_bits_are_cleared_with_a_notice() {
        let start = Settings {
            bypass: vec![],
            ..Settings::defaults()
        };
        let (added, notice) = bypass_add(&start, "17.1.2.3/8").unwrap();
        assert_eq!(entries(&added), ["17.0.0.0/8"]);
        assert!(notice.is_some());
    }

    #[test]
    fn refused_and_repeated_entries_change_nothing() {
        let start = Settings::defaults();
        for entry in [
            "17.0.0.0/8",
            "17.9.9.9/8",
            "local",
            "0.0.0.0/0",
            "100.100.0.0/16",
            "apple.com",
        ] {
            assert!(bypass_add(&start, entry).is_err(), "{entry}");
        }
        assert!(bypass_remove(&start, "10.0.0.0/8").is_err());
    }

    #[test]
    fn the_file_limit_holds() {
        let full = Settings {
            bypass: (0..MAX_BYPASS)
                .map(|i| {
                    BypassEntry::Net(format!("10.{}.{}.0/24", i / 256, i % 256).parse().unwrap())
                })
                .collect(),
            ..Settings::defaults()
        };
        assert!(bypass_add(&full, "192.168.0.0/16").is_err());
    }
}
