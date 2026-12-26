# ADR 0002: What the official app does, and what we build

- **Status:** decided 2026-12-16. Checked against the fork's code at `0.8.0+brianmacy.9` (`3f2a5fd`), not only its README.

## Decision

Taillight replaces Tailscale's macOS app on a Mac when it has every row marked **must** below. **Should** rows come after the
MacBook has switched, before the mini does. **No** rows are left out; each says why.

## Parity

| Feature of the official app | Need | The fork today (code) | Work | Phase |
|---|---|---|---|---|
| **Sign in** in the browser | must | `AuthUrl` gives the login URL (`control_runner.rs`); registration works | engine: open the URL through the app | 3 |
| Device approval, "waiting for approval" | must | reported as a rejected key; the `register-errors` change says why | fork `login-states`: keep polling, report "needs approval" | 7 |
| **Sign out** | must | nothing: keys are fixed at `Device::new` | fork `login-states`: tell control the key expires now, delete the key file | 7 |
| Key expiry: sign in again | must | not handled; expired *peers* are handled since `.3` | fork `login-states`: notice `NodeKeyExpired`, ask for the browser | 7 |
| **Menu bar:** on/off, this device and its address, devices with copy address, exit node chooser, settings | must | none, the fork is a library | app | 3, 4, 6 |
| **Traffic window:** live graph of Mbit/s sent, received and total; 1 min to 1 h; current, average, peak; `taillight traffic` | should | none | engine ring buffer of `traffic.rs`, a read-only IPC request, an app window | 6 |
| **Reach peers** over the tunnel (any program, not only ours) | must | only through the fork's own netstack sockets | fork `packet-overlay`; engine moves packets | 2, 3 |
| **Exit nodes:** list, use one, none | must | `accepted_routes` takes every peer's AllowedIPs (`ts_control/src/node.rs:417`), so every exit node's `0.0.0.0/0` goes into one table and one wins at random | fork `route-policy`: default routes only from the chosen exit node | 4 |
| Allow local network access | must | none | our [bypass list](0003-bypass-list.md), entry `local` | 4 |
| **Bypass list** (new, not in the official app) | must | none | core and app, [ADR 0003](0003-bypass-list.md) | 4 |
| **Subnet routes:** use them, switch | must | always used, no switch; `primary_routes` is parsed (`ts_control_serde/src/node.rs:145`) but not used | fork `route-policy`: switch, and Go's rule of primary routes | 4 |
| **MagicDNS:** device names, search domain | must | DNS config is parsed and dropped (`StateUpdate` has no DNS); README lists it as unsupported | fork `dns-config` carries it; engine answers at 100.100.100.100 | 5 |
| Split DNS (routes per domain), extra records | must | same | same | 5 |
| Exit node `auto` and fail-over: an ordered list, health checked through the node, fail-over in place and back, `block` or `direct` when none is healthy | must | Go has `auto:any` only, from the netmap and DERP regions, with no check that the node forwards | ADR 0007, engine | 4 |
| DNS through the exit node | must | none | for now plain DNS through the exit node to `exit_node_resolvers` (phase 5, task 5.4); later fork `exit-node-dns`: the exit node's peer API, as Go | 5 |
| **CLI:** `status`, `status --json`, `whois --json`, `up`, `down`, `login`, `logout`, `ip`, `set --exit-node --accept-routes --accept-dns`, `exit-node list`, `version` | must | none | app in CLI mode, in Taillight's own JSON; Porthole asks through `taillight-client` | 3, 4, 6 |
| `ping`, `netcheck` | should | none | built: `ping` with the engine's own echo requests, `netcheck` from the fork's `Device::network_report` (`.22`) | 6 |
| **Start at login** (the menu) | must | n/a | `SMAppService.mainApp`, as Porthole | 6 |
| **Connect at boot,** stay connected | must | n/a | VPN on-demand rule "connect always"; the tunnel keeps its settings in the VPN configuration | 6 |
| **Sleep and wake** | must | link monitor and network-loss recovery since `.1` | provider's `sleep`/`wake` tell the engine; tested in the soak | 6 |
| **Network changes** (Wi-Fi ↔ hotspot ↔ Ethernet) | must | link monitor, rebind of a dead socket, repair of one blocked peer (`rebind-blocked-socket`, 2b) | routes and `local` set again on change | 6 |
| **Automatic macOS updates** | must | n/a | system extensions and VPN configurations survive updates; on-demand reconnects after the restart. Checked in the soak | 8 |
| Taildrop, send and receive | should | none: no peer API | fork `peerapi-taildrop` | 9 |
| App updates | should | n/a | built (ADR 0008); from Porthole's update design ([its ADR 0016](https://github.com/brianmacy/porthole/blob/main/docs/adr/0016-app-updates.md)) | 10 |
| Tailnet Lock | no, unless the tailnet turns it on | since `.27` the fork checks signatures and leaves out peers without a good one | accepted; the menu and Settings say when this Mac is locked out or its chain can't be used ([ADR 0004](0004-fixes-and-security.md#tailnet-lock)) | |
| Several accounts or tailnets | no | | one tailnet | |
| Mullvad exit nodes | no | | | |
| Being an exit node or subnet router | no | | the MacBook and the mini only use them | |
| Serve, Funnel, HTTPS certificates | no | | | |
| Tailscale SSH server | no | | Porthole has its own SSH | |
| Taildrive | no | | | |
| Log upload to Tailscale | no | | not sending them is also a privacy gain | |
| Device posture | partly | | the app's version, whether the keys are kept encrypted, whether it updates itself (README, *What control is told*); not how it was installed | |

## Not already in the fork's list of gaps

The owner's review of 2026-12-14 (not public) listed 61 missing capabilities of a full `tailscaled`. Most are for servers, routers,
Linux or Kubernetes. The table above takes only what a Mac that *uses* the tailnet needs.

## Where the work goes

- **Fork change sets,** each a branch off upstream `main` in our own clone, named as above: `packet-overlay`, `route-policy`,
  `dns-config`, `exit-node-dns`, `status-api`, `login-states`, `peerapi-taildrop`. They are behaviour ported from Go's client, not
  invented. They reach the fork's `main` and a tag through the gap-design session and the main session.
- **The app's own crates** hold what is Mac-specific or app-specific: the menu, the CLI, the settings, the bypass list, and the
  MagicDNS answering (which moves into the fork if upstream adds its own).
- **Until a tag has them,** the app builds against a local branch `app-next` of our clone: fork `main` with our branches merged.
