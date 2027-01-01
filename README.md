# Taillight

A macOS app for a Tailscale network, written in Rust on [our fork of tailscale-rs](https://github.com/brianmacy/tailscale-rs).
It is meant to replace Tailscale's own macOS app on the owner's Macs. It is not made by or affiliated with Tailscale.

**Status:** in daily use on the owner's MacBook. [Download the latest release](https://github.com/brianmacy/taillight/releases/latest)
for Apple silicon Macs with macOS 26 or newer. Quit and remove Tailscale's own app first, because the two conflict; then drag
Taillight to Applications, open it, and choose *Install* in its menu. What is still missing is in the
[list of capabilities](docs/adr/0002-parity.md).

Or with Homebrew, then open Taillight and choose *Install* in its menu:

```sh
brew tap brianmacy/tap
brew trust brianmacy/tap
brew install --cask brianmacy/tap/taillight
```

Installs the same notarized build as the release; Taillight still updates itself.

## What it adds

- **The fork's fixes:** a peer that macOS's firewall blocks is repaired alone, instead of every peer stalling; WireGuard only with
  the post-quantum handshake; the fixes of the owner's review of the fork.
- **A bypass list:** addresses that go directly while an exit node is on, such as Apple's `17.0.0.0/8`. IPv4 and IPv6, in YAML,
  edited in the app or with the CLI. See [ADR 0003](docs/adr/0003-bypass-list.md).
- **No local control port, a sandboxed extension, no telemetry.** See [ADR 0004](docs/adr/0004-fixes-and-security.md).

## Design

| ADR | Decision |
|---|---|
| [0001](docs/adr/0001-packet-tunnel-system-extension.md) | A Network Extension packet tunnel as a system extension, all in Rust; entitlements and the Apple account steps |
| [0002](docs/adr/0002-parity.md) | What the official app does, what is a must, and the fork's gaps |
| [0003](docs/adr/0003-bypass-list.md) | The bypass list |
| [0004](docs/adr/0004-fixes-and-security.md) | The fixes and security improvements |
| [0005](docs/adr/0005-rollout.md) | The MacBook first, the mini last |
| [0006](docs/adr/0006-speed.md) | Speed against the official app |
| [0007](docs/adr/0007-exit-node-failover.md) | Exit nodes in order of preference, `auto`, and fail-over |
| [0010](docs/adr/0010-company-defaults.md) | Company defaults from MDM |
| [0011](docs/adr/0011-message-versions.md) | Apps and tunnels of neighbouring versions understand each other |
| [0012](docs/adr/0012-keys-in-the-keychain.md) | The node's keys are in the Keychain |

[Exit nodes on macOS: acceptance matrix](docs/exit-node-acceptance.md) says what makes Taillight more reliable through exit
nodes than Tailscale's Go client, and what proves each part so far.

## Building

```bash
cargo test
```

Build `build/<build number>/Taillight.app`, with the tunnel inside:

```bash
package/build.sh --release
```

A release build uses fat LTO with one codegen unit (`[profile.release]` in `Cargo.toml`): the binaries are about a
third smaller and the build takes about a minute longer; packets per second are the same.
`package/build.sh` and the release workflow turn on `apple-private-batching` (a feature of `taillight-tunnel`), with
which the fork sends up to 32 UDP datagrams per system call through `sendmsg_x`. That is not public API, so a build
for the App Store leaves the feature out; the builds for GitHub and Homebrew check that the tunnel imports it.

It signs ad hoc unless `package/signing.yaml` names a Developer ID identity, the team and the two provisioning profiles (copy
[`signing.example.yaml`](package/signing.example.yaml); the file is not committed). An ad-hoc bundle verifies but macOS will not
run its extension. A Developer ID build is notarized and stapled when `signing.yaml` names a `notary_profile` (a
`notarytool` keychain profile); without it macOS will not install the extension either. A notarized build also gets
`build/<build number>/Taillight-<version>-<build>.dmg`, the app and a link to Applications, itself signed, notarized and
stapled: drag Taillight to Applications, open it, and choose *Install* in its menu.

### Releasing

Releases are built and signed on the owner's Mac, or by the *Release* workflow on GitHub once its secrets are there.

1. Raise `version` in `Cargo.toml`, run `cargo update --workspace`, commit, and wait for GitHub's *Check*.
2. `package/build.sh --release` with a `notary_profile`. Try the disk image with `package/test-update.sh`.
3. Either make a GitHub release with the tag `v<version>` and that one disk image, its name unchanged; or push the tag
   `v<version>` and let `.github/workflows/release.yml` build, sign and notarize the same disk image on GitHub (one job builds
   with a pinned Rust and no secrets; another, which runs no cargo, checks the binaries' digests and signs them), record a signed
   build provenance attestation for it (`gh attestation verify Taillight-<version>-<build>.dmg --repo brianmacy/taillight`),
   and attach it to a draft release. Check the draft, then publish it by hand.

The workflow needs these secrets in the repository's environment `release`, limited to `v*` tags: the Developer ID Application
certificate and its key as a base64 `.p12` (`DEVELOPER_ID_APPLICATION_P12`) and its password
(`DEVELOPER_ID_APPLICATION_P12_PASSWORD`); an App Store Connect API key for notarizing (`NOTARY_API_KEY_P8`, the `.p8`'s text,
`NOTARY_API_KEY_ID`, `NOTARY_API_ISSUER_ID`); and the Developer ID provisioning profiles of the app and of its tunnel, base64
(`TAILLIGHT_APP_PROFILE`, `TAILLIGHT_TUNNEL_PROFILE`), which macOS needs to run the system extension.

## Using it

With no arguments `Taillight` is the menu bar app; it turns *Open at Login* on at its first start, so macOS opens it when you log in; after that only you change it, in Settings or with `taillight login-item on|off`. The menu bar icon is a firefly: its light is white while connected and internet traffic leaves directly, shines yellow with rays while it leaves through an exit node, is crossed out while not connected, and is a red sign beside *Blocked* while Taillight blocks the internet. The icon, the menu's first lines and what VoiceOver reads follow the routes the tunnel has in place, not the ones it is still putting in place, and the tunnel's routes win over more specific ones of other networks, so traffic can't leave on the LAN while the icon says otherwise. With an exit node chosen and `when_no_exit_node: block`, internet traffic is blocked from the moment the tunnel starts, also if Taillight can't start. If the tunnel stops passing traffic because of a fault inside, it starts again by itself; until it works, the menu says *Internet blocked* or *Stopped*, and Notification Center says so once. No device's subnet route is used for this Mac's own loopback, link-local, multicast or broadcast addresses, and no packet from them comes out of the tunnel. A device that Tailnet Lock lets reach only this Mac's PeerAPI is never offered or used as an exit node, its subnet routes are not used, and it reaches nothing of this Mac but the PeerAPI; it gets no MagicDNS name, and this Mac's apps can't reach it. Signing out removes Tailnet Lock's stored chain, so that the next sign-in, which may be to another tailnet, starts afresh.

The menu starts with the state and a switch that connects and disconnects; a click, Return or Space turns it. Below it a small graph shows the last minute's traffic, sent upwards and received downwards, with the current rates beside it as ↓ received and ↑ sent; a click on it opens the traffic window, which draws them the same way. It counts everything this Mac sends and receives over Wi-Fi and Ethernet, with and without an exit node, so the two compare; it is counted each second while the tunnel carries anything or the graph is shown, and otherwise once a minute, as that minute's average; traffic with the local network counts too, and through an exit node the tunnel's own overhead adds about 5%. *This Device* shows this Mac's address and copies its addresses and names. *Exit Node* offers *Off*, *Automatic* and each device that can be one, with how it is doing. *(auto)* beside the one in use means that Taillight picked it. *Devices* lists the others in groups, each with the same things to copy and *Send File…* if it takes files. *Show Traffic* opens the graph. *Check for Updates…* looks for a new version, and reads *Update to …* once one is ready. *Quit Taillight* (or ⌘Q), and *Quit* in the Dock or the app switcher while a window has put Taillight there, stops Taillight, the tunnel included: it disconnects as `taillight down` does, so macOS doesn't connect it again, waits up to 5 seconds for that, and then quits, also if it couldn't, which the system log says. It disconnects also if it can't note that it did. With an exit node in use or the internet blocked, the Mac then has its normal connection. Opening Taillight again connects, if quitting is what disconnected it; if you had disconnected before quitting, it stays disconnected, and the switch, `taillight up`, `down` or `logout` meanwhile has the last word. When it opens, it turns "connect always" on first, so that macOS connects as soon as it can, also if there is no network yet; if it couldn't connect, the next start tries again. With *Open at Login* on, the next login opens Taillight, so it connects then; until someone logs in after a quit, nothing connects it at startup. After a quit, `taillight logout` can't reach the tunnel to sign out, and says so. Logging out, restarting or shutting down, an update quitting the app, and a crash or a forced quit leave the tunnel as it is, and it connects at startup as before. *Settings…* has three tabs. *General* has Open at Login, subnet routes, the account and *Sign Out…*, or *Sign In…* while this Mac is not signed in. *Exit Nodes* has the exit node, whether Taillight may move to a better one, what happens while none works, and the bypass list (*Skip the Exit Node*); what counts only with an exit node is disabled without one. *Updates* says whether there is a new version, installs it, and has the switches for checking once a day and for installing by itself. While no exit node works and Taillight blocks the internet, Notification Center says so once, and *Turn Off Exit Node* comes first in the menu. The menu says when this Mac's sign-in expires within two weeks; *Sign In…* signs in again once it has. In a tailnet with Tailnet Lock, the menu warns when this Mac's key isn't signed, so that other devices ignore it, or when the lock's stored chain can't be used and devices are left out; *Settings* says that the lock is on and how many devices it leaves out. When something fails, the menu says what to do, and the system log says why (category `menu`). The menu follows the tunnel's changes as the tunnel reports them, not by asking every few seconds, and the tunnel follows the Mac's networks as macOS reports their changes.

With a command it is the command line, for example
`/Applications/Taillight.app/Contents/MacOS/Taillight status`:

```text
install            install the tunnel and its VPN configuration (asks for approval)
up                 connect, and stay connected (at boot, after a drop) until down
down               disconnect, and stay so
status [--json]    this Mac, the other devices and the exit node
traffic [--json]   the last minute's traffic of this Mac in Mbit/s, and how much of it through the exit node: now, average and peak; the menu's Show Traffic draws it
ip [DEVICE]        the tailnet addresses of this Mac, or of a device
whois WHO [--json] the device with this address (also ip:port) or name, and its user
ping DEVICE        ping a device through the tunnel until the way to it is direct, at most 10 times
netcheck [--json]  the network this Mac is in: UDP, outside addresses, port mappings, and the relays' latency
login              sign in: opens the sign-in page in the browser (also after this Mac's key expired)
logout             sign out: control expires this Mac's key, and Taillight disconnects
exit-node NAME...  send everything through the first healthy one of NAME... (names, MagicDNS
                   names, addresses, or auto for any other); fails over and back by itself
exit-node auto     any healthy exit node of your tailnet's own (a shared-in one only if named,
                   or if Tailscale suggests it)
exit-node off      stop using an exit node
exit-node list     the devices that offer themselves as exit nodes, in order, with auto's scores
bypass list        what goes directly while an exit node is on
bypass add ENTRY   add a network (17.0.0.0/8, 2620:149::/32) or `local`
bypass remove ENTRY
bypass reload      apply the settings file after editing it by hand
portal check       check whether this network wants a sign-in (a captive portal)
portal sign-in     after asking, go direct for up to 5 minutes to sign in to this network
portal end         end that now, and block again
routes on|off      use other devices' subnet routes
dns on|off         use the tailnet's DNS settings and MagicDNS; off only to find a fault
defaults           the defaults your company set with MDM, or why they are not used
login-item on|off  open the menu bar app at login
file cp FILE... DEVICE  send files to one of your devices (Taildrop)
file targets       the devices files can be sent to now
update check       look for a new version of Taillight, and download it
update install     install it: Taillight opens again and the connection drops for a few seconds
version            this build's version
```

Settings live in `~/Library/Application Support/Taillight/settings.yaml`, which holds only what you changed; the rest comes from
your company's defaults, if it set any ([how](docs/company-defaults.md)), and from [config/defaults.yaml](config/defaults.yaml).

**Updates.** Taillight asks GitHub once a day for its latest release ([how](docs/adr/0008-updates.md)), and uses a download
only if it is signed by this project's developer and notarized by Apple. It installs one when you say so, or by itself with
`install_updates: true`, then only while no exit node is chosen. The connection drops for some seconds, and internet traffic
leaves directly meanwhile. A copy you built yourself does not update itself. To try an update without publishing one, see
[`package/test-update.sh`](package/test-update.sh).

**What control is told of the app.** Besides what Tailscale's own app sends about the Mac, the admin console and its device
posture rules see:
- the app as `tailscale-rs (Taillight 0.1.7)`, with the version from its bundle, and the node's version as
  `taillight-0.1.7`, so that the admin console doesn't take it for an old release of Tailscale's own app;
- whether the node's keys are kept encrypted: yes only while every one of them is read from the Keychain, no while they
  are in `keys.json` ([ADR 0012](docs/adr/0012-keys-in-the-keychain.md)). An encrypted disk doesn't count;
- whether it installs its updates by itself: yes only while the menu bar app runs, both switches are on (or a profile
  sets them), and this copy can update itself ([ADR 0008](docs/adr/0008-updates.md)). The app says so again every 10
  minutes, and at once to a tunnel that started since (after an update, a new connection or an engine started again),
  and it says no when it quits; if it stops without saying so, as in a crash, control is told no 25 minutes after it
  last said yes. An update that an admin starts from the console is answered as not supported.

How it was installed (Homebrew or the disk image) is not sent, since the copies are the same and it can't be told for
certain.

**What control says is wrong.** When control says something is wrong with this Mac, the menu shows it under its header,
with the warning triangle if it affects the connection, and a link to control's page if it gives one; `taillight status`
prints it too. One case: when the Mac's system changed since it last connected, control may send it without its
addresses until it is signed in again. Taillight then stays *Connecting…* and carries no traffic, and shows why.

**Devices without an address.** Control may give a device no IPv4 or no IPv6 address. The menu, the CLI and MagicDNS then
show only the address it has, and `-` for one with none; none is made up. A device without IPv4 can't be pinged or
measured as an exit node, since both go over IPv4. A path through a peer relay shows as `peer relay` with the relay's
address, as Tailscale's own `PeerRelay`. A direct path that takes small packets only, as behind PPPoE or another VPN, shows as `direct (small
packets)`: it stays direct, with what goes to the device kept small. Taildrop to a device without IPv4 goes to its IPv6 address at the PeerAPI's
IPv4 port, as a Taillight node has one port for both; a node of Tailscale's own app may have another for IPv6.

**Taildrop.** While the menu bar app runs and Taillight is connected, your own devices can send files to this Mac: they land
in `taildrop_folder` (`~/Downloads` unless set; `""` takes none) under their own name, or `name (1).ext` if it is taken, and
Notification Center says who sent what. They are in quarantine, as a browser's downloads are, so macOS checks a program among them before it runs. *Send File…* in the menu, or `taillight file cp`, sends to them. Only devices of
the same user that have no tags count, both ways; the tailnet must allow Taildrop. A send that fails starts again from the
beginning. Files are taken inside the tunnel, on its own TCP/IP stack, so no port of macOS listens: it works with the
firewall set to block all incoming connections. They wait there until the menu bar app moves them to the folder; half a minute after the app is gone, no more are taken. A file may have up to 100 GiB, and 10 GiB of the disk stay free. On a disk with less free than that, 256 MiB of files may wait at a time, down to 2 GiB free. One device, known by its node key, has at most 8 connections at once over IPv4 and IPv6 together, of 32, and a file that comes slower than 256 KiB a minute is given up.

**DNS.** With `dns on`, macOS asks `100.100.100.100`, over UDP or TCP, for the tailnet's names, its split-DNS domains and its reverse zones; other
names stay with the Mac's own resolvers. Where the tailnet's domain is under `ts.net` and control sends no route for `ts.net`
itself, `ts.net` is asked there too, so that devices shared from other tailnets resolve; a name under it that MagicDNS doesn't
know goes on to the network's own resolvers. While an exit node is on, or when the tailnet overrides local DNS, every name is asked
there and goes where the traffic goes: through the exit node to `exit_node_resolvers` (Quad9 by default) unless the tailnet names
resolvers. Resolvers given as `https://` addresses, such as NextDNS and Cloudflare, are asked over HTTPS; their own address comes
from the tailnet or from `exit_node_resolvers`. Resolvers over TLS (`tls://`) are skipped, and the menu says so when none is left.
An empty `exit_node_resolvers` takes the defaults while an exit node is on, so that names still go through it and the node's
health can still be checked; the menu, `taillight status` and the log say so. The resolvers of a name's route are asked together, the
next 200 ms after the one before, and the first answer is taken; one that didn't answer is asked last for a minute. A name
is only ever asked of its own route's resolvers. An answer to a query over UDP that is larger than the client takes (512 bytes, or its
EDNS size) or than one packet of the tunnel is cut to its question with TC set, so the client asks again over TCP; a query
that comes over TCP is asked over TCP too, and over UDP if the resolver has no DNS over TCP. Through the tunnel, a query is
sent again each second until it is answered.

**Captive portals.** A hotel's or train's network that wants a sign-in also stops the exit node, and under `block` its sign-in
page can't load. While no exit node works, the tunnel checks Apple's portal page outside the tunnel (only if Apple's
`17.0.0.0/8` is on the bypass list, as by default; otherwise it asks first), and the menu says that the network wants a
sign-in. *Sign In to This Network…*, or `taillight portal sign-in`, asks first, then lets everything out directly for up to 5
minutes and opens `captive.apple.com` in the browser, which the network sends on to its page. `block` comes back as soon as
the network lets the Mac out, after 5 minutes, with *End Sign-In*, or when the Mac sleeps, changes network, or the app quits.
Nothing is opened without your click. A company can turn the check or the window off (`captive_portal_check: false`,
`captive_portal_window: false`). See [ADR 0013](docs/adr/0013-captive-portals.md).

**Logs.** The tunnel writes its errors, the app's requests (not the frequent status), each peer's change of path (direct or
DERP) and any crash to the system log, which keeps them. In zsh, `log` alone is a built-in command that prints nothing, hence the
full path:

```bash
/usr/bin/log show --last 1h --predicate 'subsystem == "com.brianmacy.taillight"'
```

Names of files, and why one could not be saved or sent, show as `<private>`, since other programs can read this log.
The menu bar app writes there too, in the category `notifications`: whether macOS lets Taillight notify, its settings
for Taillight at launch, and each notification handed over or refused. A notification macOS took but did not show was most
likely held back by a Focus, which tells the app nothing; System Settings > Focus can let Taillight through.

To find a fault, list log targets under `debug_log:` in the settings file, for example `ts_runtime::path_discoverer` and
`ts_runtime::disco`, and run `taillight bypass reload`: their debug lines go to the system log too, until the list is emptied.

**Other apps.** Apps signed by the same team can ask the running Taillight for its status (state, this Mac, the devices and
their owners) with the `taillight-client` crate, without running the CLI. The extension serves this on its Mach service
(`TEAM.com.brianmacy.taillight.tunnel`, its `NEMachServiceName`), and XPC checks both ends' signatures: the extension answers only
the team's apps, and the crate talks only to the team's extension. The service only reads; signing in and out and the settings
stay with the Taillight app. Without Taillight, or while its extension is not running, `status()` fails at once with
`Unavailable`.

## Licence

Apache-2.0. The fork of tailscale-rs is BSD-3-Clause.
