# 0012: The node's keys are in the Keychain

**Status: accepted (2026-12-21) and built.** The code is in `crates/mac-sys/src/keychain.rs` and `crates/engine/src/keys.rs`.

## Why

The tunnel kept the node's machine and node keys in `keys.json`, in its sandbox folder. Only root could read the file, and it was
kept out of backups, but it was not encrypted, and any program running as root could copy it. Tailscale's own Mac apps keep their
state in the Keychain, and so do Apple's guidelines for secrets.

## Decision

1. **The keys are one item in the Keychain**, a password item of `com.brianmacy.taillight.tunnel` and `node-keys`, holding the same
   JSON as `keys.json`.
2. **The first keychain that macOS gives the tunnel.** That would be the data protection keychain, tied to this Mac. But macOS
   gives a system extension that runs as root none (`errSecNotAvailable`, tried on macOS 27), so the tunnel's item is in the
   System keychain, `/Library/Keychains/System.keychain`, which macOS unlocks at start-up. The tunnel logs which keychain it
   used. The user-independent keychain for daemons, `kSecUseUserIndependentKeychain`, is not in macOS 27's Security framework.
3. **Nobody is asked for a password.** The item belongs to the tunnel that made it, and the tunnel has no window to ask from: a
   keychain that refuses gives an error.
4. **The keys move when the tunnel starts.** With keys in `keys.json` and none in the Keychain, the tunnel keeps them in the
   Keychain, reads them back, and only then removes the file. The device keeps who it is, and nobody signs in again.
5. **A Keychain that fails never makes new keys.** A read counts as "no keys" only if some keychain answered. If none can be read
   and there is a file, the keys stay in the file. If there is
   no file, the tunnel does not start, as new keys would make this another device; with `when_no_exit_node: block`, internet
   traffic is blocked meanwhile ([ADR 0007](0007-exit-node-failover.md)). The same holds with `encrypt_state: false`: if the
   keys can't move out of a Keychain that fails and there is no file, the tunnel does not start (before 2026-12-21 it went on
   and made new keys).
   Keys left in their file are not silent (2026-12-21, brianmacy/taillight#3): the status says so (`keys_not_in_keychain`, a
   field with a default, so a reader of the version before skips it), the menu shows *This Mac’s keys couldn’t move to the
   Keychain* with the warning triangle, `taillight status` says so, and the tunnel tries again at each start.
6. **A company can turn it off** with `encrypt_state: false` among its defaults ([ADR 0010](0010-company-defaults.md)), as
   Tailscale's `EncryptState`. The keys then move back into `keys.json` when the tunnel next starts. The setting is written into
   the tunnel's settings only when off, so that a tunnel of the version before still reads the settings of a Mac that keeps the
   default ([ADR 0011](0011-message-versions.md)). The user's own setting still wins over the company's, as for every setting: nothing is locked (ADR 0010).

7. **Control is told** whether the keys are kept encrypted (`HostInfo.StateEncrypted`, fork `.36`): yes only while every
   private key of the node (machine, node and Tailnet Lock keys) is read from the Keychain, no while `keys.json` is there,
   whether from `encrypt_state: false` or because the Keychain can't take or give them. An encrypted disk doesn't count.
   Since 0.1.11 the keychain counts too (brianmacy/taillight#44): yes only for the data protection keychain, tied to this
   Mac, as the fork's `docs/device-posture.md` defines it. The System keychain, which the tunnel gets (2.), is unlocked by
   a key on the same disk, so control is told no there.

## What it does not do

A program running as root can still do much on a Mac: it can't read the item without being the tunnel, but it can, for example,
replace the tunnel. The Keychain keeps the keys encrypted at rest and out of reach of other programs and copies of the disk.
