//! What Time Machine leaves out.

use std::path::Path;

use objc2_foundation::{NSNumber, NSString, NSURL, NSURLIsExcludedFromBackupKey};

/// Keeps `folder`, and everything in it, out of backups from now on.
pub fn exclude(folder: &Path) -> Result<(), String> {
    let name = || folder.display().to_string();
    let path = folder
        .to_str()
        .ok_or_else(|| format!("{}: not UTF-8", name()))?;
    let url = NSURL::fileURLWithPath(&NSString::from_str(path));
    let yes = NSNumber::new_bool(true);
    // SAFETY: the key is a constant of Foundation, and the value for it is a boolean number, as it must be.
    unsafe { url.setResourceValue_forKey_error(Some(&yes), NSURLIsExcludedFromBackupKey) }
        .map_err(|e| format!("{}: {}", name(), e.localizedDescription()))
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn time_machine_skips_the_folder() {
        let folder = std::env::temp_dir().join(format!("taillight-backup-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("keys.json");
        std::fs::write(&file, "x").unwrap();
        let excluded = exclude(&folder);
        let asked = Command::new("/usr/bin/tmutil")
            .arg("isexcluded")
            .arg(&folder)
            .output();
        std::fs::remove_dir_all(&folder).unwrap();
        excluded.unwrap();
        let said = String::from_utf8(asked.unwrap().stdout).unwrap();
        assert!(said.contains("[Excluded]"), "{said}");
    }
}
