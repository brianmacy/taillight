//! One item in the Keychain, where the tunnel keeps the node's keys (docs/adr/0012-keys-in-the-keychain.md).
//!
//! The item is in the first keychain that macOS gives the program: the data protection keychain, tied to this Mac and
//! readable once it has been unlocked after it started; otherwise the file-based keychain, which for root is the
//! System keychain, unlocked at start-up. None asks anybody for a password: the item belongs to the
//! program that made it.

use std::ptr;

use objc2_core_foundation::{
    CFBoolean, CFData, CFDictionary, CFRetained, CFString, CFType, kCFBooleanFalse, kCFBooleanTrue,
};
use objc2_security::{
    SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate, errSecDuplicateItem,
    errSecItemNotFound, errSecMissingEntitlement, errSecNotAvailable,
};

/// One of the Security framework's constants.
macro_rules! sec {
    ($name:ident) => {{
        // SAFETY: a constant of the Security framework, set when it loads and never changed.
        unsafe { objc2_security::$name }
    }};
}

/// The status that Security's functions return.
type OSStatus = i32;

const NOT_FOUND: OSStatus = errSecItemNotFound;
const DUPLICATE: OSStatus = errSecDuplicateItem;
/// What macOS answers a program that may not use a keychain, or for which it has none: the next one is tried.
const UNAVAILABLE: [OSStatus; 2] = [errSecMissingEntitlement, errSecNotAvailable];

/// Which keychain holds an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keychain {
    /// The data protection keychain.
    DataProtection,
    /// The file-based keychain: the System keychain for root, the login keychain for a user.
    File,
}

impl Keychain {
    /// Where an item is looked for and kept, in that order.
    const ALL: [Keychain; 2] = [Keychain::DataProtection, Keychain::File];
}

/// A password item, named by its service and account.
#[derive(Debug, Clone)]
pub struct Item {
    service: String,
    account: String,
}

/// What went wrong, with the code that macOS gave.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the Keychain refused to {what}: error {status}")]
pub struct Error {
    what: &'static str,
    status: OSStatus,
}

impl Item {
    /// The item of `service` and `account`.
    pub fn new(service: &str, account: &str) -> Self {
        Item {
            service: service.into(),
            account: account.into(),
        }
    }

    /// What the item holds, and where, from the first keychain that has it; `None` if none has. An error if macOS
    /// gave no keychain at all, as the item may then be in one that is not there now.
    pub fn read(&self) -> Result<Option<(Vec<u8>, Keychain)>, Error> {
        let mut unavailable = None;
        for keychain in Keychain::ALL {
            let query = self.query(
                keychain,
                &[
                    (sec!(kSecReturnData), yes()),
                    (sec!(kSecMatchLimit), sec!(kSecMatchLimitOne)),
                ],
            );
            let mut found: *const CFType = ptr::null();
            // SAFETY: the query is a dictionary of the keys SecItem documents, and `found` is a place for the one
            // object that it returns, which we then own.
            let status = unsafe { SecItemCopyMatching(opaque(&query), &mut found) };
            match status {
                0 => {
                    // SAFETY: SecItemCopyMatching returned a retained object, which is data as kSecReturnData asks.
                    let found = unsafe {
                        CFRetained::from_raw(ptr::NonNull::new(found.cast_mut()).ok_or(Error {
                            what: "read the item",
                            status,
                        })?)
                    };
                    let data = found.downcast::<CFData>().map_err(|_| Error {
                        what: "read the item",
                        status,
                    })?;
                    return Ok(Some((data.to_vec(), keychain)));
                }
                NOT_FOUND => unavailable = Some(None),
                status if UNAVAILABLE.contains(&status) => {
                    unavailable.get_or_insert(Some(status));
                }
                status => {
                    return Err(Error {
                        what: "read the item",
                        status,
                    });
                }
            }
        }
        match unavailable {
            Some(Some(status)) => Err(Error {
                what: "read the item",
                status,
            }),
            _ => Ok(None),
        }
    }

    /// Keeps `data` in the item, in the first keychain that macOS gives, and says which. An item in another keychain
    /// is removed, so that only one holds the keys.
    pub fn write(&self, data: &[u8]) -> Result<Keychain, Error> {
        let data = CFData::from_bytes(data);
        let mut last = errSecNotAvailable;
        for keychain in Keychain::ALL {
            match self.write_in(keychain, &data) {
                Ok(()) => {
                    for other in Keychain::ALL.into_iter().filter(|k| *k != keychain) {
                        self.delete_in(other)?;
                    }
                    return Ok(keychain);
                }
                Err(e) if UNAVAILABLE.contains(&e.status) => last = e.status,
                Err(e) => return Err(e),
            }
        }
        Err(Error {
            what: "keep the item",
            status: last,
        })
    }

    /// Removes the item from every keychain.
    pub fn delete(&self) -> Result<(), Error> {
        Keychain::ALL
            .into_iter()
            .try_for_each(|keychain| self.delete_in(keychain))
    }

    fn write_in(&self, keychain: Keychain, data: &CFData) -> Result<(), Error> {
        let value: &CFType = data;
        let mut attributes = vec![(sec!(kSecValueData), value)];
        if keychain != Keychain::File {
            attributes.push((
                sec!(kSecAttrAccessible),
                sec!(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly),
            ));
        }
        let query = self.query(keychain, &attributes);
        // SAFETY: the dictionary holds the keys SecItem documents; no result is asked for.
        let status = unsafe { SecItemAdd(opaque(&query), ptr::null_mut()) };
        if status != DUPLICATE {
            return check(status, "keep the item");
        }
        let query = self.query(keychain, &[]);
        let changes = dictionary(&[(sec!(kSecValueData), value)]);
        // SAFETY: as above, with the item's name to find it and its new data.
        check(
            unsafe { SecItemUpdate(opaque(&query), opaque(&changes)) },
            "change the item",
        )
    }

    fn delete_in(&self, keychain: Keychain) -> Result<(), Error> {
        // SAFETY: the dictionary holds the keys SecItem documents.
        match unsafe { SecItemDelete(opaque(&self.query(keychain, &[]))) } {
            NOT_FOUND => Ok(()),
            status if UNAVAILABLE.contains(&status) => Ok(()),
            status => check(status, "remove the item"),
        }
    }

    /// The item's name in `keychain`, with `more`.
    fn query(
        &self,
        keychain: Keychain,
        more: &[(&CFString, &CFType)],
    ) -> CFRetained<CFDictionary<CFString, CFType>> {
        let service = CFString::from_str(&self.service);
        let account = CFString::from_str(&self.account);
        let modern = if keychain == Keychain::File {
            no()
        } else {
            yes()
        };
        let mut pairs: Vec<(&CFString, &CFType)> = vec![
            (sec!(kSecClass), sec!(kSecClassGenericPassword)),
            (sec!(kSecAttrService), &service),
            (sec!(kSecAttrAccount), &account),
            (sec!(kSecUseDataProtectionKeychain), modern),
        ];
        pairs.extend_from_slice(more);
        dictionary(&pairs)
    }
}

fn dictionary(pairs: &[(&CFString, &CFType)]) -> CFRetained<CFDictionary<CFString, CFType>> {
    let (keys, values): (Vec<&CFString>, Vec<&CFType>) = pairs.iter().copied().unzip();
    CFDictionary::from_slices(&keys, &values)
}

fn opaque(dictionary: &CFDictionary<CFString, CFType>) -> &CFDictionary {
    dictionary.as_ref()
}

fn yes() -> &'static CFBoolean {
    // SAFETY: a constant of CoreFoundation, always there.
    unsafe { kCFBooleanTrue }.expect("kCFBooleanTrue")
}

fn no() -> &'static CFBoolean {
    // SAFETY: as above.
    unsafe { kCFBooleanFalse }.expect("kCFBooleanFalse")
}

fn check(status: OSStatus, what: &'static str) -> Result<(), Error> {
    if status == 0 {
        Ok(())
    } else {
        Err(Error { what, status })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item() -> Item {
        Item::new(
            "com.brianmacy.taillight.test",
            &format!("keychain-{}", std::process::id()),
        )
    }

    // A test program has no entitlements, so this uses the login keychain, as the tunnel would the System keychain.
    #[test]
    fn an_item_is_kept_changed_and_removed() {
        let item = item();
        let result = (|| {
            assert_eq!(item.read()?, None);
            let kept = item.write(b"first")?;
            assert_eq!(item.read()?, Some((b"first".to_vec(), kept)));
            assert_eq!(item.write(b"second")?, kept);
            assert_eq!(item.read()?, Some((b"second".to_vec(), kept)));
            item.delete()?;
            assert_eq!(item.read()?, None);
            item.delete()
        })();
        let _ = item.delete();
        result.unwrap();
    }
}
