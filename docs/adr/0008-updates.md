# ADR 0008: Updates

**Status: accepted (2026-12-20) and built.** Phase 10. The code is `crates/updates` and `crates/app/src/updates.rs`; the
notarized disk image comes from `package/build.sh --release`. The first release is 0.1.0.

## Context

Taillight ships as a notarized disk image (build 82 on). Updating means a new app in `/Applications`, then macOS replacing
the tunnel's system extension, which it does only for a newer `CFBundleVersion` from the same team. Porthole made the same
choices in its own design (its app-updates design): Tailscale's behaviour as the model, own Rust code rather than Sparkle,
checking on by default, installing on a click by default. Taillight follows it so that both apps behave alike.

## Decision

1. **Checking.** On by default: once a day, and now with *Check for Updates…* in the menu or `taillight update check`. A
   check that failed is made again after an hour. It never takes away an update that is ready. It asks GitHub's "latest release" of `brianmacy/taillight` over HTTPS,
   outgoing only. Until one is published it says "No published releases yet". The address, the interval and the size
   limit are in `config/updates.yaml`. A release has the tag `v1.2.3` and one disk image `Taillight-1.2.3-456.dmg`, with
   the build that `build.sh` gave it; the build decides what is newer.
2. **Checking the download.** The disk image goes to a folder only the user can open. It is used only if:
   - its SHA-256 matches the one the release states;
   - it and the app inside are signed by a Developer ID of the owner's team, and Gatekeeper accepts them as notarized;
   - the app has Taillight's bundle ID, and its build is the release's and newer than the running one.

   Self-built copies are not signed that way, so they never update themselves.
3. **Installing.**
   - The menu's *Update to 0.1.x…* opens *Settings > Updates*, which says what an update interrupts; its button does it,
     and so does `taillight update install`.
   - It swaps the new app into `/Applications` in one step and relaunches it. At its start the app compares its build with
     the extension's that macOS runs. If they differ, it disconnects, has macOS replace the extension, and connects again
     if it was connected. That also covers an app that was replaced by hand. An older build never replaces a newer
     extension: to go back, remove the app first, which removes the extension.
     The app that asks makes this check, because macOS asks only that app. So a signed copy from before the check
     (0.1.2 or older) can still put its own extension in place; nothing in a newer version can prevent that, and it takes
     somebody who can run that copy and get it into `/Applications`. The build is the number of commits on `main`, and the
     release workflow refuses a tag that is not on `main`, so a later release never has a lower one
     (brianmacy/taillight#17).
   - The tunnel restarts once, a cut of some seconds. There is no tunnel meanwhile, so internet traffic leaves directly,
     also with an exit node and `when_no_exit_node: block`. Settings says so before the click.
   - If the user can't write to `/Applications`, macOS asks for an administrator's password. The copy then belongs to
     root, and modes and access lists of the user's files are not kept.
4. **Settings.**
   - `check_for_updates: true` and `install_updates: false` in `settings.yaml`; a company can set both among its
     defaults (ADR 0010). The tunnel never sees them, because an older one would refuse keys it does not know.
   - With `install_updates: true`, an update is installed only while no exit node is chosen and no password is needed,
     so the cut never lands mid-call through an exit node.
   - Control is told whether this copy installs updates by itself (`HostInfo.AllowsUpdate`, fork `.36`): yes only while
     both switches are on, by the user or a profile, and the copy can update itself. The menu bar app says so to the
     tunnel after each change of the settings and every 10 minutes while it runs, in a request of its own, since the
     tunnel never sees the switches, and says no when it quits. A tunnel that started since it last told one (an update of
     the extension, a new connection, an engine started again) says in its status that it hasn't heard
     (`allows_update_heard`), and the menu tells it at once: before, control heard no for up to 10 minutes after each
     update. The tunnel takes a yes for 25 minutes, a bit more than
     two of the app's rounds (`ipc::ALLOWS_UPDATE_EVERY` and `ALLOWS_UPDATE_LAPSES`, side by side), and then tells
     control no, checked at its refresh that runs every 30 s anyway: a crash or a forced quit leaves no yes behind, since
     access rules may rest on it. An exit node only puts an installation off, so it doesn't change the answer.
   - MDM can lock both with Tailscale's names (`SUEnableAutomaticChecks`, `SUAutomaticallyUpdate`) in Taillight's
     domain.
5. **Tests.** Real `codesign`, `spctl`, `hdiutil` and files, no mocks:
   - an image signed on the spot is refused;
   - a recorded GitHub answer is read correctly;
   - an older build is refused;
   - the swap works on a copy in a temporary folder.

   The whole path, with a notarized disk image in a folder instead of GitHub, is tried with `package/test-update.sh`. The
   file it writes can change only the two addresses, never who signs releases. They have to start with `https://` or
   `file:///`.

## Open for the owner

- Whether to share the updater with Porthole as one crate. Proposed: not yet, because the two differ (a service there,
  a system extension here). Copy the checks, and merge them if a third app ever needs them.
