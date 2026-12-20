//! Putting a checked app in the place of the running one, and starting it.

use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{self, Command, Stdio},
};

use rustix::fs::{Access, CWD, RenameFlags, StatVfsMountFlags, access, renameat_with, statvfs};

use crate::{
    Trust, Version,
    run::{as_root, at, output, quoted, text},
};

/// How the app can be replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// The user may write there.
    Swap,
    /// Needs an administrator's password.
    AsRoot,
}

/// How the app at `app` can be replaced, or why it can't, in words for the user.
pub fn way(app: &Path) -> Result<Way, String> {
    let move_it =
        || "Move Taillight to the Applications folder, and open it from there.".to_owned();
    if app
        .components()
        .any(|part| part.as_os_str() == "AppTranslocation")
    {
        return Err(move_it());
    }
    let folder = app.parent().ok_or_else(move_it)?;
    let read_only = statvfs(folder).map(|it| it.f_flag.contains(StatVfsMountFlags::RDONLY));
    if read_only.unwrap_or(true) {
        return Err(move_it());
    }
    let may_write = |path| access(path, Access::WRITE_OK).is_ok();
    Ok(if may_write(folder) && may_write(app) {
        Way::Swap
    } else {
        Way::AsRoot
    })
}

/// Replaces `app` by the checked `staged`. Returns whether it did: not if the user does not give the password.
pub(crate) fn install(
    trust: &Trust,
    staged: &Path,
    app: &Path,
    version: Version,
) -> Result<bool, String> {
    match way(app)? {
        Way::Swap => swap(trust, staged, app, version).map(|()| true),
        Way::AsRoot => as_root(
            &root_command(trust, staged, app, version)?,
            &format!("Taillight wants to update itself to {}.", version.short()),
        ),
    }
}

/// A folder next to `app` that only this user can open.
fn beside(app: &Path) -> Result<PathBuf, String> {
    let folder = app.parent().ok_or("the app has no folder")?;
    let beside = folder.join(format!(".taillight-update-{}", process::id()));
    if beside.exists() {
        fs::remove_dir_all(&beside).map_err(at(&beside))?;
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&beside)
        .map_err(at(&beside))?;
    Ok(beside)
}

/// Copies `staged` next to `app`, checks the copy, and swaps the two in one step. The old app is removed.
fn swap(trust: &Trust, staged: &Path, app: &Path, version: Version) -> Result<(), String> {
    let beside = beside(app)?;
    let new = beside.join("new.app");
    let result = (|| {
        output("/usr/bin/ditto", &["--noqtn", text(staged)?, text(&new)?])?;
        trust.check_app(&new, version)?;
        renameat_with(CWD, &new, CWD, app, RenameFlags::EXCHANGE)
            .map_err(|e| format!("swapping the apps: {e}"))
    })();
    // Holds the old app now, or the new one if something went wrong.
    fs::remove_dir_all(&beside).map_err(at(&beside))?;
    result
}

/// What replaces `app` as root. It works with a copy that nobody but root can change after the check: the copy keeps
/// neither the owner nor the modes and access lists that the user's files had, which no signature covers.
fn root_command(
    trust: &Trust,
    staged: &Path,
    app: &Path,
    version: Version,
) -> Result<String, String> {
    let word = |path: &Path| text(path).map(quoted);
    let folder = app.parent().ok_or("the app has no folder")?;
    let folder = word(&folder.join(".taillight-update.XXXXXX"))?;
    let check = trust.shell_check("\"$dir/new.app\"", version);
    Ok(format!(
        "set -eu\n\
         umask 022\n\
         app={app}\n\
         dir=$(mktemp -d {folder})\n\
         trap 'rm -rf \"$dir\"' EXIT\n\
         ditto --noqtn {staged} \"$dir/new.app\"\n\
         chown -R root:wheel \"$dir/new.app\" 2>/dev/null || [ \"$(id -u)\" != 0 ]\n\
         chmod -RN \"$dir/new.app\"\n\
         chmod -R u=rwX,go=rX \"$dir/new.app\"\n\
         {check}\n\
         mv \"$app\" \"$dir/old.app\"\n\
         mv \"$dir/new.app\" \"$app\" || {{ mv \"$dir/old.app\" \"$app\"; exit 1; }}",
        app = word(app)?,
        staged = word(staged)?,
    ))
}

/// Starts `app` once this program has ended.
pub fn relaunch(app: &Path) -> Result<(), String> {
    Command::new("/bin/sh")
        .args([
            "-c",
            "while kill -0 \"$1\" 2>/dev/null; do sleep 0.2; done; exec /usr/bin/open \"$2\"",
            "sh",
        ])
        .arg(process::id().to_string())
        .arg(app)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("starting Taillight again: {e}"))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::trust::{
        tests::{app, test_trust},
        version_of,
    };

    fn count(folder: &Path) -> usize {
        fs::read_dir(folder).unwrap().count()
    }

    #[test]
    fn a_moved_or_read_only_app_is_not_replaced() {
        let moved = "/private/var/folders/x/AppTranslocation/ABC/d/Taillight.app";
        assert!(way(Path::new(moved)).is_err());
        // Nobody may write to the system's volume.
        assert!(way(Path::new("/System/Applications/Calculator.app")).is_err());
        let folder = tempfile::tempdir().unwrap();
        let app = folder.path().join("Taillight.app");
        fs::create_dir(&app).unwrap();
        assert_eq!(way(&app), Ok(Way::Swap));
    }

    #[test]
    fn the_new_app_takes_the_place_of_the_old_one() {
        let folder = tempfile::tempdir().unwrap();
        let folder = folder.path();
        let applications = folder.join("Applications");
        let installed = app(&applications, "test.taillight", "1.0.0-1");
        let staged = app(&folder.join("stage"), "test.taillight", "9.9.9-999");
        let trust = test_trust();
        let version = "9.9.9-999".parse().unwrap();
        assert_eq!(install(&trust, &staged, &installed, version), Ok(true));
        assert_eq!(version_of(&installed), Ok(version));
        assert_eq!(count(&applications), 1);

        // Changed after the check.
        let staged = app(&folder.join("stage2"), "test.taillight", "9.9.10-1000");
        fs::write(staged.join("Contents/MacOS/Taillight"), b"#!/bin/sh\n").unwrap();
        let newer = "9.9.10-1000".parse().unwrap();
        assert!(install(&trust, &staged, &installed, newer).is_err());
        assert_eq!(version_of(&installed), Ok(version));
        assert_eq!(count(&applications), 1);
    }

    /// What will run as root, but as this user.
    #[test]
    fn the_command_as_root_installs_only_what_was_checked() {
        let folder = tempfile::tempdir().unwrap();
        let folder = folder.path().join("\"it's\" $(x)");
        let applications = folder.join("Applications");
        let installed = app(&applications, "test.taillight", "1.0.0-1");
        let staged = app(&folder.join("stage"), "test.taillight", "9.9.9-999");
        let trust = test_trust();
        let run = |version: &str| {
            let version = version.parse().unwrap();
            let command = root_command(&trust, &staged, &installed, version).unwrap();
            output("/bin/sh", &["-c", &command])
        };
        assert!(run("9.9.8-999").is_err() && run("9.9.9-998").is_err());
        assert_eq!(version_of(&installed).unwrap().build(), 1);
        // Whoever staged it left others a way to change it.
        let program = "Contents/MacOS/Taillight";
        let open = fs::Permissions::from_mode(0o6777);
        fs::set_permissions(staged.join(program), open).unwrap();
        let list = "everyone allow write";
        output(
            "/bin/chmod",
            &["+a", list, text(&staged.join(program)).unwrap()],
        )
        .unwrap();
        run("9.9.9-999").unwrap();
        assert_eq!(version_of(&installed).unwrap().build(), 999);
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&installed.join(program)), 0o755);
        assert_eq!(mode(&installed), 0o755);
        let listed = output("/bin/ls", &["-le", text(&installed.join(program)).unwrap()]).unwrap();
        assert!(!listed.contains("allow"), "{listed}");
        fs::write(staged.join("Contents/MacOS/Taillight"), b"#!/bin/sh\n").unwrap();
        assert!(run("9.9.9-999").is_err());
        // Nothing stays behind.
        assert_eq!(count(&applications), 1);
    }
}
