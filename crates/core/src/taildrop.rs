//! Taildrop's rules (plan, phase 9), as Go's `feature/taildrop`: which names a received file may
//! have, where it goes, who may send to this Mac, and to whom this Mac may send. Taillight takes and
//! sends files only between the user's own untagged devices; other users' and tagged devices need
//! peer capabilities that the fork does not report yet.

use std::path::{Path, PathBuf};

use crate::ipc::{Device, Status};

/// The suffix of a file while it arrives.
pub const PARTIAL: &str = ".partial";

/// The folder the `taildrop_folder` setting names, with `~` as `home`; `None` if it is empty, which
/// takes no files.
pub fn folder(setting: &str, home: &Path) -> Option<PathBuf> {
    match setting.trim() {
        "" => None,
        "~" => Some(home.to_owned()),
        other => Some(match other.strip_prefix("~/") {
            Some(rest) => home.join(rest),
            None => PathBuf::from(other),
        }),
    }
}

/// The name a file arrives under, or why it is refused (Go's `validFilename`).
pub fn valid_name(name: &str) -> Result<&str, &'static str> {
    if name.is_empty() {
        return Err("the name is empty");
    }
    if name.starts_with('.') {
        return Err("the name starts with a dot");
    }
    if name.contains(['/', '\\']) {
        return Err("the name holds a slash");
    }
    if name.chars().any(char::is_control) {
        return Err("the name holds a control character");
    }
    if name.ends_with(PARTIAL) {
        return Err("the name ends in .partial");
    }
    Ok(name)
}

/// `name` in `dir`, or `name (1).ext`, `name (2).ext`… if it is taken, as Go's macOS app names them.
pub fn free_name(dir: &Path, name: &str) -> PathBuf {
    // Not `exists`, which follows links: the name of a link that leads nowhere is taken too.
    let taken = |path: &Path| path.symlink_metadata().is_ok();
    let path = dir.join(name);
    if !taken(&path) {
        return path;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem, format!(".{ext}")),
        _ => (name, String::new()),
    };
    (1..)
        .map(|n| dir.join(format!("{stem} ({n}){ext}")))
        .find(|path| !taken(path))
        .expect("a free name")
}

/// Whether `sender` may send files to `me`: one of the same user's own untagged devices, and not one
/// that may only reach the PeerAPI unsigned (Go's `canPutFile`, without peer capabilities).
pub fn may_send(sender: &Device, me: &Device) -> bool {
    sender.user_id == me.user_id && !sender.tagged && !sender.unsigned_peer_api_only
}

/// The devices this Mac may send files to (Go's `FileTargets`, without peer capabilities): the same
/// user's online untagged devices that run a PeerAPI, if the tailnet allows Taildrop.
pub fn targets(status: &Status) -> Vec<&Device> {
    let Some(me) = status.this_device.as_ref().filter(|_| status.taildrop) else {
        return Vec::new();
    };
    status
        .peers
        .iter()
        .filter(|peer| {
            peer.online && peer.peerapi_port.is_some() && peer.user_id == me.user_id && !peer.tagged
        })
        .collect()
}

/// The device `name` names among the targets: its short name, its full name, or an address.
pub fn find_target<'a>(status: &'a Status, name: &str) -> Option<&'a Device> {
    let name = name.trim_end_matches('.');
    targets(status).into_iter().find(|device| {
        device.name.eq_ignore_ascii_case(name)
            || device.dns_name.eq_ignore_ascii_case(name)
            || device.ipv4.to_string() == name
            || device.ipv6.to_string() == name
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(name: &str, user_id: i64) -> Device {
        Device {
            name: name.into(),
            dns_name: format!("{name}.example.ts.net"),
            user_id,
            online: true,
            peerapi_port: Some(1),
            ..Default::default()
        }
    }

    #[test]
    fn folders() {
        let home = Path::new("/Users/someone");
        assert_eq!(folder("~/Downloads", home), Some(home.join("Downloads")));
        assert_eq!(folder("~", home), Some(home.to_owned()));
        assert_eq!(folder("/tmp/in", home), Some(PathBuf::from("/tmp/in")));
        assert_eq!(folder(" ", home), None);
    }

    #[test]
    fn names() {
        assert_eq!(valid_name("photo.jpg"), Ok("photo.jpg"));
        assert_eq!(valid_name("a b (1).txt"), Ok("a b (1).txt"));
        for name in [
            "",
            ".",
            "..",
            ".x",
            "a/b",
            "a\\b",
            "a\0b",
            "a\nb",
            "x.partial",
        ] {
            assert!(valid_name(name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn free_names() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(free_name(dir.path(), "a.txt"), dir.path().join("a.txt"));
        std::fs::write(dir.path().join("a.txt"), "").unwrap();
        assert_eq!(free_name(dir.path(), "a.txt"), dir.path().join("a (1).txt"));
        std::fs::write(dir.path().join("a (1).txt"), "").unwrap();
        assert_eq!(free_name(dir.path(), "a.txt"), dir.path().join("a (2).txt"));
        std::fs::write(dir.path().join("README"), "").unwrap();
        assert_eq!(
            free_name(dir.path(), "README"),
            dir.path().join("README (1)")
        );
    }

    #[test]
    fn a_link_that_leads_nowhere_takes_its_name() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("nowhere", dir.path().join("a.txt")).unwrap();
        assert_eq!(free_name(dir.path(), "a.txt"), dir.path().join("a (1).txt"));
    }

    #[test]
    fn who_may_send() {
        let me = device("mac", 1);
        assert!(may_send(&device("phone", 1), &me));
        assert!(!may_send(&device("theirs", 2), &me));
        let tagged = Device {
            tagged: true,
            ..device("server", 1)
        };
        assert!(!may_send(&tagged, &me));
        let shared_in = Device {
            unsigned_peer_api_only: true,
            ..device("shared", 1)
        };
        assert!(!may_send(&shared_in, &me));
    }

    #[test]
    fn whom_to_send_to() {
        let mut status = Status {
            this_device: Some(device("mac", 1)),
            peers: vec![
                device("phone", 1),
                device("theirs", 2),
                Device {
                    online: false,
                    ..device("away", 1)
                },
                Device {
                    peerapi_port: None,
                    ..device("old", 1)
                },
                Device {
                    tagged: true,
                    ..device("server", 1)
                },
            ],
            taildrop: true,
            ..Default::default()
        };
        let names = |status: &Status| -> Vec<String> {
            targets(status).iter().map(|d| d.name.clone()).collect()
        };
        assert_eq!(names(&status), ["phone"]);
        assert_eq!(find_target(&status, "PHONE").unwrap().name, "phone");
        assert_eq!(
            find_target(&status, "phone.example.ts.net.").unwrap().name,
            "phone"
        );
        assert!(find_target(&status, "theirs").is_none());
        status.taildrop = false;
        assert!(names(&status).is_empty());
    }
}
