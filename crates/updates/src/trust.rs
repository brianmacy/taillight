//! Whether a disk image and the app in it are a release: signed with the Developer ID of Taillight's team and notarized
//! by Apple. Uses macOS's own tools, which are what macOS itself trusts.

use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use crate::{
    Config, Version,
    run::{at, output, quoted, text},
};

/// Code signed with a Developer ID Application certificate, which only Apple hands out.
const DEVELOPER_ID: &str = "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
                            and certificate leaf[field.1.2.840.113635.100.6.1.13] exists";
/// What `spctl` says of something that Apple has notarized.
const NOTARIZED: &str = "source=Notarized Developer ID";

/// What has to be true of a disk image and of the app in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trust {
    /// Code requirements, as `codesign` reads them.
    image: String,
    app: String,
    /// Whether Gatekeeper has to accept them as notarized. Only tests leave this out.
    notarized: bool,
    /// What the app is called in the disk image.
    name: String,
}

impl Trust {
    /// What a release must be.
    pub fn release(config: &Config) -> Self {
        let image = format!(
            "{DEVELOPER_ID} and certificate leaf[subject.OU] = \"{}\"",
            config.team
        );
        Self {
            app: format!("identifier \"{}\" and {image}", config.identifier),
            image,
            notarized: true,
            name: config.app(),
        }
    }

    /// Checks the disk image itself.
    fn check_image(&self, image: &Path) -> Result<(), String> {
        let path = text(image)?;
        let requirement = format!("={}", self.image);
        let arguments = ["--verify", "--strict", "-R", &requirement, path];
        output("/usr/bin/codesign", &arguments)
            .map_err(|e| format!("the disk image is not signed by Taillight's developer: {e}"))?;
        if self.notarized {
            gatekeeper(&[
                "--assess",
                "--type",
                "open",
                "--context",
                "context:primary-signature",
                "-vv",
                path,
            ])
            .map_err(|e| format!("the disk image: {e}"))?;
        }
        Ok(())
    }

    /// Checks an app and everything in it, and that it has `version`.
    pub(crate) fn check_app(&self, app: &Path, version: Version) -> Result<(), String> {
        let path = text(app)?;
        let requirement = format!("={}", self.app);
        let arguments = ["--verify", "--strict", "--deep", "-R", &requirement, path];
        output("/usr/bin/codesign", &arguments)
            .map_err(|e| format!("the app is not signed by Taillight's developer: {e}"))?;
        if self.notarized {
            gatekeeper(&["--assess", "--type", "execute", "-vv", path])
                .map_err(|e| format!("the app: {e}"))?;
        }
        let found = version_of(app)?;
        if found != version {
            return Err(format!("the app is version {found}, not {version}"));
        }
        Ok(())
    }

    /// Whether the running app is signed as a release. Only such a one updates itself.
    pub(crate) fn is_release(&self, app: &Path) -> bool {
        let requirement = format!("={}", self.app);
        let path = app.to_string_lossy();
        let arguments = ["--verify", "--strict", "-R", &requirement, &path];
        output("/usr/bin/codesign", &arguments).is_ok()
    }

    /// Checks a disk image, then copies the app out of it into `folder` and checks the copy. Returns the copy.
    pub(crate) fn unpack(
        &self,
        image: &Path,
        folder: &Path,
        version: Version,
    ) -> Result<PathBuf, String> {
        self.check_image(image)?;
        let mount = folder.join("mount");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&mount)
            .map_err(at(&mount))?;
        let arguments = [
            "attach",
            "-readonly",
            "-nobrowse",
            "-noautoopen",
            "-mountpoint",
            text(&mount)?,
            text(image)?,
        ];
        output("/usr/bin/hdiutil", &arguments)?;
        let app = folder.join(&self.name);
        let copied = text(&mount.join(&self.name))
            .and_then(|from| output("/usr/bin/ditto", &["--noqtn", from, text(&app)?]));
        let detached = detach(&mount);
        copied?;
        detached?;
        fs::remove_dir(&mount).map_err(at(&mount))?;
        self.check_app(&app, version)?;
        Ok(app)
    }

    /// The same as `check_app`, as commands for the shell, which end it if something is wrong.
    pub(crate) fn shell_check(&self, app: &str, version: Version) -> String {
        let requirement = quoted(&format!("={}", self.app));
        let mut lines = vec![format!(
            "codesign --verify --strict --deep -R {requirement} {app}"
        )];
        if self.notarized {
            lines.push(format!(
                "out=$(spctl --assess --type execute -vv {app} 2>&1)\n\
                 case $out in *override=*) exit 1 ;; esac\n\
                 printf '%s\\n' \"$out\" | grep -qx {}",
                quoted(NOTARIZED)
            ));
        }
        for (key, value) in [
            (SHORT, version.short()),
            (BUILD, version.build().to_string()),
        ] {
            lines.push(format!(
                "test \"$(plutil -extract {key} raw -o - {app}/Contents/Info.plist)\" = {}",
                quoted(&value)
            ));
        }
        lines.join("\n")
    }
}

const SHORT: &str = "CFBundleShortVersionString";
const BUILD: &str = "CFBundleVersion";

/// The version that an app says it has.
pub(crate) fn version_of(app: &Path) -> Result<Version, String> {
    let info = app.join("Contents/Info.plist");
    let value = |key| {
        let arguments = ["-extract", key, "raw", "-o", "-", text(&info)?];
        output("/usr/bin/plutil", &arguments)
    };
    Version::new(value(SHORT)?.trim(), value(BUILD)?.trim())
}

fn detach(mount: &Path) -> Result<(), String> {
    let path = text(mount)?;
    output("/usr/bin/hdiutil", &["detach", path])
        .or_else(|_| output("/usr/bin/hdiutil", &["detach", "-force", path]))
        .map(|_| ())
}

/// Asks Gatekeeper, which also knows whether Apple has notarized it.
fn gatekeeper(arguments: &[&str]) -> Result<(), String> {
    let answer = Command::new("/usr/sbin/spctl")
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("spctl: {e}"))?;
    let words = String::from_utf8_lossy(&answer.stderr);
    if answer.status.success() && is_notarized(&words) {
        return Ok(());
    }
    Err(format!(
        "Gatekeeper does not accept it as notarized: {}",
        words.trim()
    ))
}

/// Whether `spctl` has said that Apple has notarized it. With Gatekeeper turned off, it accepts everything and says so.
fn is_notarized(answer: &str) -> bool {
    let mut lines = answer.lines().map(str::trim);
    !answer.contains("override=") && lines.any(|line| line == NOTARIZED)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An app, signed on the spot with this identifier and version, in a new folder.
    pub fn app(folder: &Path, identifier: &str, version: &str) -> PathBuf {
        let version: Version = version.parse().unwrap();
        let app = folder.join("Taillight.app");
        fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        fs::copy("/usr/bin/true", app.join("Contents/MacOS/Taillight")).unwrap();
        let info = format!(
            "<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Taillight</string>\
             <key>CFBundleIdentifier</key><string>{identifier}</string>\
             <key>{SHORT}</key><string>{}</string><key>{BUILD}</key><string>{}</string></dict></plist>",
            version.short(),
            version.build()
        );
        fs::write(app.join("Contents/Info.plist"), info).unwrap();
        let arguments = ["--force", "--sign", "-", text(&app).unwrap()];
        output("/usr/bin/codesign", &arguments).unwrap();
        app
    }

    /// Checks only the signature that the tests make.
    pub fn test_trust() -> Trust {
        Trust {
            image: "identifier \"test.image\"".into(),
            app: "identifier \"test.taillight\"".into(),
            notarized: false,
            name: "Taillight.app".into(),
        }
    }

    /// A disk image with `app` in it, signed on the spot.
    pub fn image(app: &Path, file: &Path) {
        let file = text(file).unwrap();
        let source = text(app.parent().unwrap()).unwrap();
        // `hdiutil create` would attach the image to fill it, and sometimes leave it so; then it can't be attached again.
        let arguments = [
            "image",
            "create",
            "from",
            "--format",
            "UDZO",
            "--volumeName",
            "Taillight",
            source,
            file,
        ];
        // Under load, with other disk images being made at the same time, macOS sometimes fails with error 156: once
        // more then, and only then (#41).
        let create = || output("/usr/sbin/diskutil", &arguments);
        let created = create().or_else(|first| {
            if !first.contains("error code 156") {
                return Err(first);
            }
            eprintln!("making the disk image failed, once more (#41): {first}");
            if Path::new(file).exists() {
                fs::remove_file(file).unwrap();
            }
            create()
        });
        created.unwrap();
        let arguments = ["--force", "--sign", "-", "--identifier", "test.image", file];
        output("/usr/bin/codesign", &arguments).unwrap();
    }

    #[test]
    fn only_notarized_is_notarized() {
        let ok = "/Applications/X.app: accepted\nsource=Notarized Developer ID\norigin=Developer ID Application: X (A)\n";
        assert!(is_notarized(ok));
        for wrong in [
            "/Applications/X.app: accepted\nsource=Developer ID\n",
            "/Applications/X.app: rejected\nsource=Unnotarized Developer ID\n",
            // Gatekeeper is turned off.
            "/Applications/X.app: accepted\noverride=security disabled\nsource=Notarized Developer ID\n",
        ] {
            assert!(!is_notarized(wrong), "{wrong}");
        }
    }

    #[test]
    fn what_is_signed_on_the_spot_is_no_release() {
        let folder = tempfile::tempdir().unwrap();
        let folder = folder.path();
        let version = "9.9.9-999".parse().unwrap();
        let real = app(&folder.join("app"), "com.brianmacy.taillight", "9.9.9-999");
        let trust = Trust::release(&Config::built_in());
        assert!(trust.check_app(&real, version).is_err());
        assert!(!trust.is_release(&real));
        let file = folder.join("image.dmg");
        image(&real, &file);
        assert!(trust.check_image(&file).is_err());
        // Gatekeeper alone refuses it too.
        let gatekeeper_only = Trust {
            notarized: true,
            ..test_trust()
        };
        let other = app(&folder.join("other"), "test.taillight", "9.9.9-999");
        test_trust().check_app(&other, version).unwrap();
        assert!(gatekeeper_only.check_app(&other, version).is_err());
        assert!(gatekeeper_only.check_image(&file).is_err());
    }

    #[test]
    fn the_app_comes_out_of_the_image_checked() {
        let folder = tempfile::tempdir().unwrap();
        let folder = folder.path();
        let version = "9.9.9-999".parse().unwrap();
        let original = app(&folder.join("app"), "test.taillight", "9.9.9-999");
        let file = folder.join("image.dmg");
        image(&original, &file);
        let trust = test_trust();
        let stage = folder.join("stage");
        fs::create_dir(&stage).unwrap();
        let copy = trust.unpack(&file, &stage, version).unwrap();
        trust.check_app(&copy, version).unwrap();
        assert!(!stage.join("mount").exists());
        for other in ["9.9.10-999", "9.9.9-1000"] {
            assert!(trust.check_app(&copy, other.parse().unwrap()).is_err());
        }
        // Changed after it was signed.
        fs::write(copy.join("Contents/MacOS/Taillight"), b"#!/bin/sh\n").unwrap();
        assert!(trust.check_app(&copy, version).is_err());
        // Another identifier.
        let other = app(&folder.join("other"), "test.other", "9.9.9-999");
        assert!(trust.check_app(&other, version).is_err());
    }
}
