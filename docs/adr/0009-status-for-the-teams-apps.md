# ADR 0009: How the team's apps reach Taillight's status

**Status: accepted (2026-12-18).**

## Context

`taillight-client` (used by Porthole) asks the tunnel extension over its Mach service, `NEMachServiceName` in the
extension's Info.plist. On the MacBook, after build 79 replaced build 77 without a restart, Porthole got "No such
process" for that name.

launchd logged the reason when Network Extension submitted the new job:

> The endpoint "…com.brianmacy.taillight.tunnel" defined in plist already exists and is owned by:
> NetworkExtension.com.brianmacy.taillight.tunnel.0.1.0.77

- The old job still held the name when the new one was loaded. A moment later it was removed, but the new job never
  got the endpoint.
- The extension's listener then failed to activate ("Operation not permitted").
- `launchctl print system/NetworkExtension.com.brianmacy.taillight.tunnel.0.1.0.79` lists no endpoints.

So every update of the extension loses the Mach service until the next restart. The app and the command line are not
affected: they use `sendProviderMessage`.

## Decision

`taillight-client` asks the Mach service first and, when it is missing, runs Taillight's command line (`status --json`,
in `/Applications/Taillight.app` unless given another path).

- It runs it only after `codesign --verify --strict -R=<requirement>` finds it signed by the same team and with
  Taillight's identifier.
- On the Mach route, the extension answers only Taillight and Porthole (`ipc::READERS`), and the client talks only to
  the extension: the team alone is not enough, because it also signs programs that have nothing to do with this. A new
  app that asks has to be added there. A release build of the extension also asks that they be signed with the team's
  Developer ID, not with one of its certificates for development; a development build lets those in, so that the
  readers' own development builds still work (#38). A Mac App Store signature meets neither, as its leaf certificate
  is Apple's and names no team: readers are shipped signed with Developer ID.
- The answer is the same `Status`.
- It has the same timeout, and the output is read as it comes.

A Mach service name per build would avoid the clash, but a client can't know which build's extension is running. The
command line is always there with the app.

## Tests

- Real `codesign` on a script signed ad hoc in the test: it is asked when it meets the requirement, and not when it
  meets another or is unsigned.
- A slow command is stopped; a 300 KB answer is read whole.
- Ignored by default, run on the MacBook with `TAILLIGHT_TEAM_ID` set:
  - `the_installed_command_line_answers` asks the installed app's command line;
  - `asks_the_real_taillight` takes the whole path.

  Both passed against build 79 on 2026-12-18: Running, 6 peers.
