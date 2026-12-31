//! Where the node's keys are kept: in a store of secrets, the Keychain on a Mac, or else in `keys.json` in the state
//! folder (docs/adr/0012-keys-in-the-keychain.md). The keys move between the two when the tunnel starts, so a device
//! keeps who it is.

use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};

use tailscale::keys::PersistState;

/// The node's keys, in the state folder, where no store of secrets is used.
pub(crate) const KEY_FILE: &str = "keys.json";

/// What kind of store holds a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// One that is tied to this device, as the data protection keychain: what the fork's `docs/device-posture.md` counts
    /// as encrypted.
    Protected,
    /// One that a key on the same disk opens, as the System keychain.
    FileBased,
}

/// A place for one secret, kept apart from files.
pub trait Secrets: Send + Sync {
    /// The secret and what holds it; `None` if there is none.
    fn read(&self) -> Result<Option<(Vec<u8>, Kept)>, String>;
    /// Keeps `secret`, in place of any before, and says what holds it.
    fn write(&self, secret: &[u8]) -> Result<Kept, String>;
    /// Removes the secret, if there is one.
    fn delete(&self) -> Result<(), String>;
}

/// The keys as they are written: as in `keys.json`.
#[derive(serde::Serialize, serde::Deserialize)]
struct Written {
    key_state: PersistState,
}

/// Where the keys are kept.
pub(crate) struct Keys {
    file: PathBuf,
    /// The store of secrets, if they are kept there.
    secrets: Option<Box<dyn Secrets>>,
    /// What in the store holds the keys, once they were read from it or kept in it.
    kept: Mutex<Option<Kept>>,
}

impl Keys {
    /// The keys of the state folder `state_dir`, in `secrets` if given.
    pub(crate) fn new(state_dir: &Path, secrets: Option<Box<dyn Secrets>>) -> Self {
        Keys {
            file: state_dir.join(KEY_FILE),
            secrets,
            kept: Mutex::new(None),
        }
    }

    /// Reads the keys, making new ones for a new device. They move into the store of secrets if they are kept there,
    /// and out of it if not.
    pub(crate) async fn load(&self) -> Result<PersistState, String> {
        let Some(secrets) = &self.secrets else {
            return self.load_file().await;
        };
        let file = self.file.exists();
        let kept = match secrets.read() {
            Ok(kept) => kept,
            // The keys may be in it: new ones would make this another device.
            Err(e) if !file => return Err(format!("the Keychain can't be read: {e}")),
            Err(e) => {
                tracing::warn!("the Keychain can't be read, so the keys stay in their file: {e}");
                return self.load_file().await;
            }
        };
        if let Some((kept, by)) = kept {
            *self.kept.lock().unwrap_or_else(|e| e.into_inner()) = Some(by);
            let keys = parse(&kept)?;
            if file {
                self.remove_file("they are in the Keychain");
            }
            return Ok(keys);
        }
        let keys = if file {
            self.load_file().await?
        } else {
            PersistState::default()
        };
        match self.keep(secrets.as_ref(), &keys) {
            Ok(()) if file => self.remove_file("they moved to the Keychain"),
            Ok(()) => {}
            Err(e) => {
                tracing::warn!("the keys stay in their file: {e}");
                self.save_file(&keys).await?;
            }
        }
        Ok(keys)
    }

    /// Whether the keys are in their file although they should be in the store of secrets: it could not take them.
    pub(crate) fn not_where_wanted(&self) -> bool {
        self.secrets.is_some() && self.file.exists()
    }

    /// Whether every one of the node's private keys is read from the store of secrets: one is used, and `keys.json`,
    /// where they stay whenever the store can't take them or can't be read, is not there.
    pub(crate) fn in_store(&self) -> bool {
        self.secrets.is_some() && !self.file.exists()
    }

    /// Whether the keys count as kept encrypted for control: all of them in the store of secrets ([`Keys::in_store`]),
    /// and held there by what is tied to this device. The System keychain, which a key on the same disk opens, is not
    /// (brianmacy/taillight#44).
    pub(crate) fn encrypted(&self) -> bool {
        self.in_store()
            && *self.kept.lock().unwrap_or_else(|e| e.into_inner()) == Some(Kept::Protected)
    }

    /// Whether `keys.json` is there.
    pub(crate) fn file_exists(&self) -> bool {
        self.file.exists()
    }

    /// Saves keys that changed, where [`Keys::load`] put them.
    pub(crate) async fn save(&self, keys: &PersistState) -> Result<(), String> {
        match &self.secrets {
            Some(secrets) if !self.file.exists() => self.keep(secrets.as_ref(), keys),
            _ => self.save_file(keys).await,
        }
    }

    /// Moves keys that are in `secrets` back into their file, for a tunnel that no longer keeps them there.
    pub(crate) async fn take_out_of(&self, secrets: &dyn Secrets) -> Result<(), String> {
        let Some((kept, _)) = secrets.read()? else {
            return Ok(());
        };
        if !self.file.exists() {
            self.save_file(&parse(&kept)?).await?;
        }
        secrets.delete()?;
        tracing::info!("the keys moved out of the Keychain, into their file");
        Ok(())
    }

    /// Keeps `keys` in `secrets` and reads them back, to be sure before their file goes.
    fn keep(&self, secrets: &dyn Secrets, keys: &PersistState) -> Result<(), String> {
        let written = serde_json::to_vec(&Written {
            key_state: keys.clone(),
        })
        .map_err(|e| e.to_string())?;
        let by = secrets.write(&written)?;
        match secrets.read()? {
            Some((read, _)) if read == written => {
                *self.kept.lock().unwrap_or_else(|e| e.into_inner()) = Some(by);
                Ok(())
            }
            _ => Err("the Keychain did not give the keys back as they were kept".into()),
        }
    }

    async fn load_file(&self) -> Result<PersistState, String> {
        tailscale::config::load_key_file(&self.file, Default::default())
            .await
            .map_err(|e| format!("the keys can't be read: {e}"))
    }

    async fn save_file(&self, keys: &PersistState) -> Result<(), String> {
        tailscale::config::save_key_file(&self.file, keys)
            .await
            .map_err(|e| format!("the keys can't be saved: {e}"))
    }

    fn remove_file(&self, why: &str) {
        match std::fs::remove_file(&self.file) {
            Ok(()) => tracing::info!("removed {}: {why}", self.file.display()),
            Err(e) => tracing::warn!("can't remove {}: {e}", self.file.display()),
        }
    }
}

fn parse(kept: &[u8]) -> Result<PersistState, String> {
    serde_json::from_slice::<Written>(kept)
        .map(|written| written.key_state)
        .map_err(|e| format!("the keys in the Keychain can't be read: {e}"))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A store of secrets in memory, which says it is the data protection keychain or, with the second field, a
    /// file-based one: the Keychain itself is tested in taillight-mac-sys.
    #[derive(Clone, Default)]
    struct Memory(Arc<Mutex<Option<Vec<u8>>>>, bool);

    impl Memory {
        fn kept(&self) -> Kept {
            if self.1 {
                Kept::FileBased
            } else {
                Kept::Protected
            }
        }
    }

    impl Secrets for Memory {
        fn read(&self) -> Result<Option<(Vec<u8>, Kept)>, String> {
            Ok(self.0.lock().unwrap().clone().map(|s| (s, self.kept())))
        }
        fn write(&self, secret: &[u8]) -> Result<Kept, String> {
            *self.0.lock().unwrap() = Some(secret.to_vec());
            Ok(self.kept())
        }
        fn delete(&self) -> Result<(), String> {
            *self.0.lock().unwrap() = None;
            Ok(())
        }
    }

    /// One that can't be used.
    struct Broken;

    impl Secrets for Broken {
        fn read(&self) -> Result<Option<(Vec<u8>, Kept)>, String> {
            Err("locked".into())
        }
        fn write(&self, _: &[u8]) -> Result<Kept, String> {
            Err("locked".into())
        }
        fn delete(&self) -> Result<(), String> {
            Err("locked".into())
        }
    }

    fn machine(keys: &PersistState) -> String {
        keys.machine_key.to_string()
    }

    #[tokio::test]
    async fn keys_move_from_their_file_into_the_keychain_and_back() {
        let dir = tempfile::tempdir().unwrap();
        let before = Keys::new(dir.path(), None).load().await.unwrap();
        assert!(dir.path().join(KEY_FILE).exists());

        let memory = Memory::default();
        let keys = Keys::new(dir.path(), Some(Box::new(memory.clone())));
        let moved = keys.load().await.unwrap();
        assert_eq!(machine(&moved), machine(&before));
        assert!(!dir.path().join(KEY_FILE).exists());
        assert!(memory.read().unwrap().is_some());
        // Read again, from the Keychain.
        assert_eq!(machine(&keys.load().await.unwrap()), machine(&before));

        Keys::new(dir.path(), None)
            .take_out_of(&memory)
            .await
            .unwrap();
        assert!(memory.read().unwrap().is_none());
        let back = Keys::new(dir.path(), None).load().await.unwrap();
        assert_eq!(machine(&back), machine(&before));
    }

    #[tokio::test]
    async fn a_new_device_writes_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let memory = Memory::default();
        let keys = Keys::new(dir.path(), Some(Box::new(memory.clone())));
        let new = keys.load().await.unwrap();
        assert!(!dir.path().join(KEY_FILE).exists());
        let mut renewed = new.clone();
        renewed.renew_node_key();
        keys.save(&renewed).await.unwrap();
        assert!(!dir.path().join(KEY_FILE).exists());
        let read = keys.load().await.unwrap();
        assert_eq!(read.node_key.to_string(), renewed.node_key.to_string());
    }

    #[tokio::test]
    async fn a_keychain_that_fails_never_makes_new_keys() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            Keys::new(dir.path(), Some(Box::new(Broken)))
                .load()
                .await
                .is_err()
        );
        // With a file, the keys stay in it.
        let before = Keys::new(dir.path(), None).load().await.unwrap();
        let kept = Keys::new(dir.path(), Some(Box::new(Broken)));
        assert_eq!(machine(&kept.load().await.unwrap()), machine(&before));
        assert!(dir.path().join(KEY_FILE).exists());
    }

    /// The keys count as kept encrypted only while every one of them is read from the store of secrets.
    #[tokio::test]
    async fn the_keys_are_in_the_store_only_without_their_file() {
        let dir = tempfile::tempdir().unwrap();
        let plain = Keys::new(dir.path(), None);
        plain.load().await.unwrap();
        assert!(!plain.in_store(), "no store, a file");
        // The store can't take them: they stay in their file.
        let refused = Keys::new(dir.path(), Some(Box::new(Broken)));
        refused.load().await.unwrap();
        assert!(!refused.in_store(), "a store that refuses, a file");
        let stored = Keys::new(dir.path(), Some(Box::new(Memory::default())));
        stored.load().await.unwrap();
        assert!(stored.in_store(), "moved into the store");
    }

    /// The keys count as encrypted only in a store tied to this device: in a file-based one, as the System keychain that
    /// the tunnel gets, they don't, whether they moved there just now or were read from it (#44).
    #[tokio::test]
    async fn keys_in_a_file_based_keychain_are_not_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        Keys::new(dir.path(), None).load().await.unwrap();
        let file_based = Memory(Arc::default(), true);
        let moved = Keys::new(dir.path(), Some(Box::new(file_based.clone())));
        moved.load().await.unwrap();
        assert!(moved.in_store());
        assert!(!moved.encrypted(), "moved into a file-based keychain");
        let read = Keys::new(dir.path(), Some(Box::new(file_based)));
        read.load().await.unwrap();
        assert!(!read.encrypted(), "read from a file-based keychain");

        let dir = tempfile::tempdir().unwrap();
        let protected = Memory::default();
        let new = Keys::new(dir.path(), Some(Box::new(protected.clone())));
        new.load().await.unwrap();
        assert!(new.encrypted(), "kept in the data protection keychain");
        let read = Keys::new(dir.path(), Some(Box::new(protected)));
        read.load().await.unwrap();
        assert!(read.encrypted(), "read from the data protection keychain");
        let plain = Keys::new(dir.path(), None);
        assert!(!plain.encrypted(), "no store");
    }
}
