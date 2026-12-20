# 0011: Apps and tunnels of neighbouring versions understand each other

**Status: accepted (2026-12-20) and built.** The code is in `crates/core/src/ipc.rs`.

## Why

The app, the tunnel and other apps of the team, such as Porthole ([ADR 0009](0009-status-for-the-teams-apps.md)), exchange JSON
messages with a version. Each side refused every version but its own. When Taillight went from 2 to 3, Porthole, built for 2,
found no Macs any more. Taillight now updates itself ([ADR 0008](0008-updates.md)), so such a gap is the normal case and not an
accident.

## Decision

1. **The version before still works (n-1).** Each side reads its own version and the one before.
2. **The answer has the question's version.** A new tunnel answers an app of version 2 in version 2. That also works for apps
   that were built before this decision.
3. **A newer app asks an older tunnel again.** If the answer comes in the version before, it refused the question, and the app
   asks once more in that version.
4. **Most changes do not raise the version.** A new field gets `#[serde(default)]`, and older readers skip it. Only what the
   version before can't read raises it: something taken out or with another meaning, or a new value of `State`. The answer to
   an old question then has to be put in the old way.
5. **The tests talk to the real code of the version before**, taken from this repository by its tag. Raising the version without
   moving that tag, or breaking version n-1, fails them.
6. **Two versions apart is refused**, with a message that says to update the older app.

What the Taillight app alone asks is not all covered: version 2's request `peer_api` is gone, because the tunnel does that work
itself since version 3. An app of version 2 gets an error for it. The app and its tunnel come from the same bundle.

`taillight status --json` has no version. Fields are only ever added to it.
