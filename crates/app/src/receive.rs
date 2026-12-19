//! Taildrop's receiving side in the menu bar app (plan, task 9.2). The tunnel runs the PeerAPI on its
//! own TCP/IP stack, so no socket of macOS listens and the firewall's "block all incoming connections"
//! is not in the way; files wait in the tunnel. While the app runs and the `taildrop_folder` setting
//! names a folder, it turns that on, moves each file that arrived into the folder, owned by the user,
//! and Notification Center says who sent what. Without the app running, the tunnel takes no files.

use std::{
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

use base64::Engine as _;
use taillight_core::{
    ipc::{InboxFile, Request, Response, State},
    taildrop,
};
use taillight_mac_sys::notification;

use crate::run;

/// How often the app looks for files and checks the tunnel takes them.
const LOOK_AGAIN: Duration = Duration::from_secs(2);

/// Starts the thread that does it, for as long as the app runs.
pub fn start() {
    std::thread::spawn(|| {
        loop {
            if let Err(message) = step() {
                eprintln!("Taildrop: {message}");
            }
            std::thread::sleep(LOOK_AGAIN);
        }
    });
}

fn step() -> Result<(), String> {
    let manager = run::installed()?;
    let status = run::ask_status(&manager)?;
    if status.state != State::Running {
        return Ok(());
    }
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    let folder = taildrop::folder(&run::load_settings()?.taildrop_folder, home.as_ref());
    let on = status.taildrop && folder.is_some();
    if status.peerapi_port.is_some() != on {
        expect_ok(run::ask(&manager, &Request::Taildrop { on })?)?;
    }
    let Some(folder) = folder else {
        return Ok(());
    };
    for file in &status.inbox {
        let chunk = |offset| match run::ask(
            &manager,
            &Request::TakeFile {
                name: file.name.clone(),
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
        let path = save(&folder, &file.name, chunk)?;
        expect_ok(run::ask(
            &manager,
            &Request::FileTaken {
                name: file.name.clone(),
            },
        )?)?;
        announce(file, &path);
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
        &format!("taildrop-{}", path.display()),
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
        let path = save(folder.path(), "a.txt", |offset| {
            let start = offset as usize;
            let end = (start + 4).min(body.len());
            Ok((body[start..end].to_vec(), end == body.len()))
        })
        .unwrap();
        assert_ne!(path, folder.path().join("a.txt"));
        assert_eq!(std::fs::read(&path).unwrap(), body);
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
    fn a_bad_name_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        assert!(save(folder.path(), "../x", |_| Ok((Vec::new(), true))).is_err());
    }
}
