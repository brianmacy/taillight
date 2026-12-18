# ADR 0008: Updates

**Status: proposed (2026-12-18), for the owner's yes.** Phase 10. Nothing here is built yet. The notarized disk image is
built: `package/build.sh --release` makes it.

## Context

Taillight ships as a notarized disk image (build 82 on). Updating means a new app in `/Applications`, then macOS replacing
the tunnel's system extension, which it does only for a newer `CFBundleVersion` from the same team. Porthole made the same
choices in its own design (its app-updates design): Tailscale's behaviour as the model, own Rust code rather than Sparkle,
checking on by default, installing on a click by default. Taillight follows it so that both apps behave alike.

## Decision

1. **Checking.** On by default: at start and every 3 days, and now with *Check for Updates…* in the menu or
   `taillight update check`. It asks GitHub's "latest release" of `brianmacy/taillight` over HTTPS, outgoing only. While
   the repository is private there is no release to see: the automatic check stays quiet, and the manual one says "No
   published releases yet". The address, the interval and the size limit live in the settings YAML.
2. **Checking the download.** The disk image goes to a folder only the user can open. It is used only if:
   - its SHA-256 matches the one the release states;
   - it and the app inside are signed by a Developer ID of the owner's team, and Gatekeeper accepts them as notarized;
   - the app has Taillight's bundle ID, and its build is the release's and newer than the running one.

   Self-built copies are not signed that way, so they never update themselves.
3. **Installing.** When an update is ready, the menu says *Install Taillight 0.1.x and Relaunch…* (and
   `taillight update install` does it).
   - The click swaps the new app into `/Applications` in one step and relaunches it. The new app asks macOS to replace
     the extension, as *Install* does now.
   - The tunnel restarts once, a cut of a few seconds. With `when_no_exit_node: block` nothing leaks meanwhile: the
     routes stay until the new tunnel takes over.
   - If the user can't write to `/Applications`, macOS asks for an administrator's password.
4. **Settings.**
   - `check_for_updates: true` and `install_updates: false` in `settings.yaml`.
   - With `install_updates: true`, an update is installed only while no exit node is in use and no password is needed,
     so the cut never lands mid-call through an exit node.
   - MDM can lock both with Tailscale's names (`SUEnableAutomaticChecks`, `SUAutomaticallyUpdate`) in Taillight's
     domain.
5. **Tests.** Real `codesign`, `spctl`, `hdiutil` and files, no mocks:
   - an image signed on the spot is refused;
   - a recorded GitHub answer is read correctly;
   - an older build is refused;
   - the swap works on a copy in a temporary folder.

   The whole path, with a published notarized release, can only be tried once the repository publishes one; until then
   the owner tries it with a local release file.

## Open for the owner

- Publishing releases needs the repository, or at least its releases, to be public, or a token in the app; Porthole has
  the same question. Until it is answered, updates are manual: download the disk image and drag the app over the old one.
- Whether to share the updater with Porthole as one crate. Proposed: not yet, because the two differ (a service there,
  a system extension here). Copy the checks, and merge them if a third app ever needs them.
