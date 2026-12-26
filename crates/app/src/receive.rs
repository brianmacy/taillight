//! Taildrop's receiving side in the menu bar app (plan, task 9.2). The tunnel runs the PeerAPI on its
//! own TCP/IP stack, so no socket of macOS listens and the firewall's "block all incoming connections"
//! is not in the way; files wait in the tunnel. While the app runs and the `taildrop_folder` setting
//! names a folder, it turns that on, moves each file that arrived into the folder, owned by the user,
//! and Notification Center says who sent what. It asks for
//! files again and again: half a minute after the app is gone, the tunnel takes no more. Between two looks it waits for
//! the tunnel's next change, which a file's arrival is, rather than asking every few seconds (#29).

use std::{
    collections::HashMap,
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use base64::Engine as _;
use taillight_core::{
    ipc::{InboxFile, Request, Response, State},
    taildrop,
};
use taillight_mac_sys::{notification, quarantine, vpn::VpnStatus};

use crate::{
    menu::{log_failure, log_private_failure},
    run,
};

/// How often the app looks for files and checks the tunnel takes them while the tunnel can't say when they come.
const LOOK_AGAIN: Duration = Duration::from_secs(2);

/// How long a file that could not be saved waits for its next try.
const TRY_AGAIN: Duration = Duration::from_secs(60);

/// Starts the thread that does it, for as long as the app runs.
pub fn start() {
    std::thread::spawn(|| {
        let mut files = Files::default();
        let mut last_problem = None;
        let mut seen = None;
        loop {
            let problem = step(&mut files).err();
            // Once, not every time it looks.
            if problem != last_problem
                && let Some(why) = &problem
            {
                log_failure("files can't be taken", why);
            }
            last_problem = problem;
            seen = wait(seen);
        }
    });
}

/// Waits until the tunnel's status changes from `seen`, as a file arriving changes it, or [`taillight_core::ipc::WAIT_FOR_CHANGE`] at
/// most, which is shorter than the half minute the tunnel keeps taking files after the app last asked; returns the
/// count of changes. Without a tunnel that can tell, as one of the version before, waits [`LOOK_AGAIN`].
fn wait(seen: Option<u64>) -> Option<u64> {
    let changed = run::installed()
        .ok()
        .filter(|manager| manager.status() == VpnStatus::Connected)
        .and_then(
            |manager| match run::ask(&manager, &Request::WaitForChange { seen }) {
                Ok(Response::Changed { count }) => Some(count),
                _ => None,
            },
        );
    if changed.is_none() {
        std::thread::sleep(LOOK_AGAIN);
    }
    changed
}

/// What became of the files that still wait in the tunnel.
#[derive(Default)]
struct Files {
    /// Saved, but the tunnel has not deleted its copy yet.
    saved: HashMap<String, PathBuf>,
    /// Not saved, and when that was last tried.
    failed: HashMap<String, Instant>,
}

impl Files {
    /// Saves and takes `file` unless it failed a moment ago. One that fails does not keep others waiting.
    fn take(
        &mut self,
        file: &InboxFile,
        save: impl FnOnce() -> Result<PathBuf, String>,
        taken: impl FnOnce() -> Result<(), String>,
    ) {
        let name = &file.name;
        if self
            .failed
            .get(name)
            .is_some_and(|at| at.elapsed() < TRY_AGAIN)
        {
            return;
        }
        let saved = match self.saved.get(name) {
            Some(_) => Ok(()),
            None => save().map(|path| {
                announce(file, &path);
                self.saved.insert(name.clone(), path);
            }),
        };
        match saved.and_then(|()| taken()) {
            Ok(()) => {
                self.saved.remove(name);
                self.failed.remove(name);
            }
            Err(why) => {
                log_private_failure("a file was not taken", &format!("{name}: {why}"));
                let first = self.failed.insert(name.clone(), Instant::now()).is_none();
                if first && !self.saved.contains_key(name) {
                    notification::post(
                        &notification_id(),
                        &format!("{name} could not be saved"),
                        "Taillight keeps it and tries again every minute. Check that the folder for \
                         received files exists, has room, and is on a disk that can mark downloads.",
                    );
                }
            }
        }
    }

    /// Forgets files that no longer wait.
    fn keep(&mut self, inbox: &[InboxFile]) {
        let waits = |name: &String| inbox.iter().any(|file| file.name == *name);
        self.saved.retain(|name, _| waits(name));
        self.failed.retain(|name, _| waits(name));
    }
}

fn step(files: &mut Files) -> Result<(), String> {
    let manager = run::installed()?;
    if manager.status() != VpnStatus::Connected {
        return Ok(());
    }
    let status = run::ask_status(&manager)?;
    if status.state != State::Running {
        return Ok(());
    }
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    let folder = taildrop::folder(&run::load_settings()?.taildrop_folder, home.as_ref());
    let on = status.taildrop && folder.is_some();
    // Each time while it is on: the tunnel stops taking files when the app no longer asks.
    if on || status.peerapi_port.is_some() {
        expect_ok(run::ask(&manager, &Request::Taildrop { on })?)?;
    }
    files.keep(&status.inbox);
    let Some(folder) = folder else {
        return Ok(());
    };
    for file in &status.inbox {
        let name = || file.name.clone();
        let chunk = |offset| match run::ask(
            &manager,
            &Request::TakeFile {
                name: name(),
                offset,
            },
        )? {
            Response::FileChunk { data, end } => base64::engine::general_purpose::STANDARD
                .decode(data)
                .map(|bytes| (bytes, end))
                .map_err(|e| format!("{}: {e}", file.name)),
            Response::Error { message } => Err(message),
            other => Err(format!("unexpected answer: {other:?}")),
        };
        files.take(
            file,
            || save(&folder, &file.name, chunk),
            || expect_ok(run::ask(&manager, &Request::FileTaken { name: name() })?),
        );
    }
    Ok(())
}

fn expect_ok(response: Response) -> Result<(), String> {
    match response {
        Response::Ok => Ok(()),
        Response::Error { message } => Err(message),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

/// Writes the file `name` into `folder` from the chunks that `chunk` gives from an offset, into a
/// partial file first, and gives it its name, or the next free one, once it is whole.
fn save(
    folder: &Path,
    name: &str,
    mut chunk: impl FnMut(u64) -> Result<(Vec<u8>, bool), String>,
) -> Result<PathBuf, String> {
    taildrop::valid_name(name)?;
    let mut partial = tempfile::Builder::new()
        .prefix(&format!(".{name}."))
        .suffix(taildrop::PARTIAL)
        .tempfile_in(folder)
        .map_err(|e| format!("{}: {e}", folder.display()))?;
    // Before it has its name: whoever opens it gets macOS's check of what came from elsewhere. Also before anything is
    // fetched: on a disk that refuses the mark, each try would otherwise copy the whole file for nothing.
    quarantine::set(partial.path())?;
    let mut offset = 0;
    loop {
        let (data, end) = chunk(offset)?;
        partial.write_all(&data).map_err(|e| e.to_string())?;
        offset += data.len() as u64;
        if end {
            break;
        }
        if data.is_empty() {
            return Err(format!("{name}: the tunnel gave nothing more"));
        }
    }
    partial.as_file().sync_all().map_err(|e| e.to_string())?;
    // Another file may take the name meanwhile; then the next free one is tried.
    loop {
        let path = taildrop::free_name(folder, name);
        match partial.persist_noclobber(&path) {
            Ok(_) => return Ok(path),
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => partial = e.file,
            Err(e) => return Err(format!("{}: {}", path.display(), e.error)),
        }
    }
}

/// An id of its own for a notification about a file. The system log shows it, so it does not name the file.
fn notification_id() -> String {
    use std::hash::BuildHasher;
    let drawn = std::hash::RandomState::new().hash_one(0);
    format!("taildrop-{drawn:x}")
}

fn announce(file: &InboxFile, path: &Path) {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let sender = if file.sender.is_empty() {
        "a device"
    } else {
        &file.sender
    };
    notification::post(
        &notification_id(),
        &format!("Received {name}"),
        &format!("From {sender}, in {}", folder_name(path)),
    );
}

/// The name of the folder that `path` is in.
fn folder_name(path: &Path) -> String {
    path.parent()
        .and_then(Path::file_name)
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_saved_whole_from_its_chunks_beside_one_of_the_same_name() {
        let folder = tempfile::tempdir().unwrap();
        std::fs::write(folder.path().join("a.txt"), b"older").unwrap();
        let body = b"hello, mac".to_vec();
        let marks = |path: &Path| {
            let marks = std::process::Command::new("/usr/bin/xattr")
                .arg(path)
                .output()
                .unwrap();
            String::from_utf8(marks.stdout).unwrap()
        };
        let path = save(folder.path(), "a.txt", |offset| {
            // In quarantine before anything is fetched, so a disk that refuses the mark costs no copy of the file.
            let partial = std::fs::read_dir(folder.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| path.to_string_lossy().ends_with(taildrop::PARTIAL))
                .expect("a partial file");
            assert!(marks(&partial).contains("com.apple.quarantine"));
            let start = offset as usize;
            let end = (start + 4).min(body.len());
            Ok((body[start..end].to_vec(), end == body.len()))
        })
        .unwrap();
        assert_ne!(path, folder.path().join("a.txt"));
        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert!(marks(&path).contains("com.apple.quarantine"));
        assert_eq!(
            std::fs::read(folder.path().join("a.txt")).unwrap(),
            b"older"
        );
        let names: Vec<_> = std::fs::read_dir(folder.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), 2, "no partial file is left: {names:?}");
    }

    #[test]
    fn a_file_that_fails_waits_for_its_next_try() {
        let mut files = Files::default();
        let file = InboxFile {
            name: "a.txt".into(),
            sender: "phone".into(),
            bytes: 1,
        };
        files
            .saved
            .insert("a.txt".into(), "/somewhere/a.txt".into());
        let save = || -> Result<PathBuf, String> { panic!("it is saved already") };
        files.take(&file, save, || Err("the tunnel is busy".into()));
        files.take(&file, save, || panic!("too soon"));
        files.failed.clear();
        files.take(&file, save, || Ok(()));
        assert!(files.saved.is_empty() && files.failed.is_empty());
    }

    #[test]
    fn a_failed_transfer_leaves_nothing() {
        let folder = tempfile::tempdir().unwrap();
        let result = save(folder.path(), "b.txt", |offset| {
            if offset == 0 {
                Ok((b"part".to_vec(), false))
            } else {
                Err("the tunnel stopped".into())
            }
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 0);
    }

    #[test]
    fn the_notification_names_the_folder_without_its_path() {
        let path = Path::new("/Users/someone/Downloads/lawn plan.pdf");
        assert_eq!(folder_name(path), "Downloads");
    }

    #[test]
    fn notifications_about_files_have_ids_of_their_own() {
        assert_ne!(notification_id(), notification_id());
    }

    #[test]
    fn a_bad_name_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        assert!(save(folder.path(), "../x", |_| Ok((Vec::new(), true))).is_err());
    }
}
