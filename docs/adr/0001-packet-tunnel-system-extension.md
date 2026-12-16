# ADR 0001: A packet tunnel in a system extension, all in Rust

- **Status:** decided 2026-12-16 by the design session, under the owner's standing rule to decide without asking. Not built yet.
- **Goal, in the owner's words:** "build a tailscale-rs-app to replace the macOS tailscale app with a Rust version with both the
  fixes, security improvements, and a "bypass" subnet list for when exit nodes are available (not just allow local) so we can do
  things like allow 17/8 for apple to go direct"

## Decision

1. **The app is called Taillight.** The repository keeps the name `tailscale-rs-app`. The product name avoids Tailscale's trademark,
   so nobody takes it for Tailscale's own app. Bundle ids `com.brianmacy.taillight` and `com.brianmacy.taillight.tunnel`.
2. **The node runs in a Network Extension packet tunnel, packaged as a system extension** (`NEPacketTunnelProvider`), signed with
   the owner's Developer ID and notarized. This is how Tailscale's own standalone macOS app works, which the owner runs today
   (its extension `io.tailscale.ipn.macsys.network-extension` is active on the MacBook).
3. **The node is the fork of tailscale-rs**, post-quantum only (no classical WireGuard handshake). No Go, no `tailscaled`.
4. **Everything is Rust.** The provider class, the menu bar app and the CLI are written with `objc2`, as Porthole's app is. All
   `unsafe` lives in one crate, `mac-sys`, each block with `// SAFETY:`. Every other crate has `unsafe_code = "forbid"`.
5. **One app binary is the menu bar app and the CLI,** as in Tailscale's app: `Taillight.app/Contents/MacOS/Taillight status`. The
   CLI talks to the tunnel through the same Network Extension call as the menu (`sendProviderMessage`). There is no local socket and
   no local TCP port.
6. **Settings are YAML,** `~/Library/Application Support/Taillight/settings.yaml`, written by the app and the CLI. Each change is
   also stored in the VPN configuration's `providerConfiguration`, so the tunnel has it at boot, before anybody logs in.

## The parts

| Crate | Kind | What it does | `unsafe` |
|---|---|---|---|
| `core` | library | settings (YAML), the bypass list, the tunnel's routes and DNS from the netmap, the messages between app and tunnel, status in Go's JSON shape | forbidden |
| `engine` | library | runs the fork's node in packet mode, moves packets, answers the app's messages, MagicDNS | forbidden |
| `mac-sys` | library | the Objective-C side: the provider class, packet flow, tunnel settings, VPN configuration, system extension activation, menu bar, login item, `os_log` | only here |
| `tunnel` | binary | the system extension: registers the provider class, starts system extension mode | forbidden |
| `app` | binary | the menu bar app, and the CLI when started with a command | forbidden |

`core` and `engine` know nothing about Objective-C, so they are tested with `cargo test` on any Mac without signing.

## How a packet moves

```
apps on the Mac
   │  (macOS routes 100.64.0.0/10, fd7a:115c:a1e0::/48, accepted subnets, and the default route while an exit node is on)
   ▼
utun ── NEPacketTunnelFlow ── engine ── fork: overlay "packets" transport ── WireGuard ── UDP / DERP ── peers
                                 │
                                 └── UDP to 100.100.100.100:53 → MagicDNS in the engine, before the fork
```

- **The fork gets a second overlay transport** that carries raw IP packets: change set `packet-overlay`. Its data plane already
  has the shape for it: overlay transports are channels of packets (`DataplaneActor::new_overlay_transport`), and its outbound
  router has a `Loopback` route meant for MagicDNS. Today the netstack is the only overlay.
- **MagicDNS is answered in the engine, at the packet level** (changed 2026-12-16, while planning phase 5): the engine takes UDP
  packets for `100.100.100.100:53` and `[fd7a:115c:a1e0::53]:53` out of what macOS sends before they reach the fork, and writes the
  answers back. The fork installs no route for those addresses in production, and in packet mode its netstack receives nothing, so
  the loopback route would have needed both changed for no gain.
- **The extension's own sockets never enter the tunnel.** macOS keeps a packet tunnel provider's traffic out of its own tunnel, so
  the fork's UDP and DERP connections go out over Wi-Fi or Ethernet as now.
- **Routes and DNS are set with `setTunnelNetworkSettings`** and set again when the netmap, the settings or the Mac's networks
  change. See [ADR 0003](0003-bypass-list.md) for the routes.

## Signing and entitlements

Both are signed with the Developer ID Application certificate, the hardened runtime and a timestamp, each with its own Developer
ID provisioning profile embedded.

| Bundle | Entitlements |
|---|---|
| `Taillight.app` | `com.apple.developer.networking.networkextension` = `[packet-tunnel-provider-systemextension]`; `com.apple.developer.system-extension.install` = true; `com.apple.application-identifier` and `com.apple.developer.team-identifier` as in its profile |
| `com.brianmacy.taillight.tunnel.systemextension` | `com.apple.developer.networking.networkextension` = `[packet-tunnel-provider-systemextension]`; `com.apple.security.app-sandbox` = true; `com.apple.security.application-groups` = `[<team>.com.brianmacy.taillight]`; `com.apple.security.network.client` = true; `com.apple.security.network.server` = true; identifier entitlements as in its profile |

- **The `-systemextension` value** is the one for Developer ID. The plain `packet-tunnel-provider` is for the App Store only.
- **The extension is sandboxed,** although a system extension need not be. It reads packets from strangers before it knows who sent
  them, so it gets only the network and its own container. If the sandbox forbids something the fork needs (the route socket of
  `ts_netmon` is the likely one), phase 2 finds it, and the entitlement for exactly that is added, not the sandbox removed.
- **One app group, for a name only.** The extension's `NEMachServiceName` must start with an app group it holds, so it holds
  `<team>.com.brianmacy.taillight` and its Mach service is `<team>.com.brianmacy.taillight.tunnel` (the official app does the
  same). The app holds no group: the two share nothing on disk and talk through the Network Extension call. A team-prefixed group
  needs no registration in the developer account. Changed 2026-12-16, while building phase 2.
- The extension sits at `Contents/Library/SystemExtensions/com.brianmacy.taillight.tunnel.systemextension`. Its `Info.plist` names
  the provider class under `NetworkExtension` → `NEProviderClasses` → `com.apple.networkextension.packet-tunnel`.

## What the owner does in the Apple developer account

Once, before phase 3 of the [plan](../plan.md). The design session cannot do any of it.

1. **Identifiers → App IDs:** register `com.brianmacy.taillight` with the capabilities *Network Extensions* and *System Extension*,
   and `com.brianmacy.taillight.tunnel` with *Network Extensions*.
2. **Profiles:** make two *Developer ID* provisioning profiles, one for each App ID, both with the existing Developer ID Application
   certificate. Download them. Their place on disk goes into `package/signing.yaml`, which is not committed.
3. **Notarization:** the same Apple ID or API key as for Porthole, as a `notarytool` keychain profile. Nothing new if Porthole's
   works.

On the MacBook, at the first start (the owner's clicks; Claude never approves these):

4. Move the app to `/Applications`. macOS activates a system extension only from there.
5. **System Settings → General → Login Items & Extensions → Network Extensions:** allow Taillight.
6. Allow the VPN configuration when macOS asks.
7. Sign in in the browser, and approve the new device in the tailnet's admin page if the tailnet requires it.

## Why not

| Instead | Why not |
|---|---|
| A root `launchd` daemon with a `utun` device, as open-source `tailscaled` | needs no entitlement, but we would own the routing table, DNS (`/etc/resolver`) and their repair after every network change. Exit nodes don't work in open-source `tailscaled` on macOS without an unmerged change (tailscale/tailscale#18202). The packet tunnel gets included and excluded routes and scoped DNS from macOS, and macOS restores them |
| An app extension (`.appex`) | App Store only |
| A Swift provider calling Rust | adds a second language and its toolchain for about 200 lines. `objc2` has bindings for NetworkExtension, and Porthole already builds its whole app this way |
| A LocalAPI socket or TCP port for the CLI, as Tailscale has | another way in that we would have to protect. The Network Extension call is limited by macOS to the signed app |
| Settings only in the VPN configuration | the owner's rule: configuration and data are YAML |

## Risks

- **A Rust class as the principal class.** NetworkExtension creates the provider by its class name. `objc2`'s `define_class!`
  registers it, and `tunnel` must do so before `startSystemExtensionMode`. Phase 2 proves it with an ad-hoc build that macOS loads.
- **Two VPNs.** The official app and Taillight both route `100.64.0.0/10`. Only one may be connected. See [ADR 0005](0005-rollout.md).
- **The CLI as a second instance of the app binary** must not start the menu: it checks its arguments first.
