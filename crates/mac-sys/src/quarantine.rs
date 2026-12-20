//! Marking files that came from elsewhere, so that Gatekeeper checks them before they run.

use std::path::Path;

use objc2::runtime::AnyObject;
use objc2_foundation::{NSDictionary, NSString, NSURL, NSURLQuarantinePropertiesKey};

/// Puts `file` in quarantine, as a browser does with a download. macOS adds this app's name and the time.
pub fn set(file: &Path) -> Result<(), String> {
    let name = || file.display().to_string();
    let path = file
        .to_str()
        .ok_or_else(|| format!("{}: not UTF-8", name()))?;
    let url = NSURL::fileURLWithPath(&NSString::from_str(path));
    // The values of kLSQuarantineTypeKey and kLSQuarantineTypeOtherDownload.
    let kind = NSString::from_str("LSQuarantineType");
    let download = NSString::from_str("LSQuarantineTypeOtherDownload");
    let properties = NSDictionary::from_retained_objects(&[&*kind], &[download]);
    let properties: &AnyObject = &properties;
    // SAFETY: the key is a constant of Foundation, and its value is a dictionary of strings, as it must be.
    unsafe { url.setResourceValue_forKey_error(Some(properties), NSURLQuarantinePropertiesKey) }
        .map_err(|e| format!("{}: {}", name(), e.localizedDescription()))
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn a_file_is_in_quarantine() {
        let file =
            std::env::temp_dir().join(format!("taillight-quarantine-{}", std::process::id()));
        std::fs::write(&file, "x").unwrap();
        let marked = set(&file);
        let asked = Command::new("/usr/bin/xattr")
            .args(["-p", "com.apple.quarantine"])
            .arg(&file)
            .output();
        std::fs::remove_file(&file).unwrap();
        marked.unwrap();
        let said = String::from_utf8(asked.unwrap().stdout).unwrap();
        // The flags, the time, the app's name if it has one, and an id.
        assert_eq!(said.trim().split(';').count(), 4, "{said}");
    }
}
