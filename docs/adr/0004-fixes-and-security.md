# ADR 0004: The fixes and the security improvements

- **Status:** decided 2026-12-16.

## Decision

Taillight is built only on a fork release that has all of the following, and adds the app-side items. The rows say what each one
changes compared with Tailscale's app 1.106.

## Inherited from the fork

| | Tailscale's app 1.106 | Taillight | In the fork since |
|---|---|---|---|
| **A peer blocked by macOS's firewall** ("Block all incoming") | opens its one socket again and forgets every peer's path, so all peers stall; the fix is in open pull requests (tailscale/tailscale#23123, #23124) | only the blocked peer gets a second socket on the same port, connected to its address; every other peer keeps its path ([Porthole ADR 0017, step 2b](https://github.com/brianmacy/porthole/blob/main/docs/adr/0017-finding-a-direct-path.md#2b-repairing-one-peer)) | `.9` |
| **Post-quantum WireGuard** | hybrid handshake if control allows; classical fallback | post-quantum only: the classical handshake is not in the program (the fork's default since `.14`; before, its feature `post-quantum-only`). No crate may turn on the fork's `classical-fallback`: the engine's `post_quantum` tests don't build if one does; a classical initiation (recorded from a build that has it) gets no answer, and the hybrid handshake completes. Peers older than 1.106, or with hybrid turned off by the tailnet's policy, can't connect: status marks them and the log warns. On the owner's tailnet all peers have it (checked with build 44 on 2026-12-16, after the JetKVM went from 1.96.4 to 1.106.6). **Builds up to 37 did not turn the feature on and had the classical fallback**; on from build 44 | `.1` |
| Handshake floods | cookies and rate limits | the same, by rate | `.2` |
| A dead direct path | given up after 6.5 s | the same | `.3` |
| Disco from strangers; malformed disco | ignored | ignored; no crash | `.3` |
| Expired peers | cut off | cut off | `.3` |
| A fixed UDP port, path-change log | 41641 | its own port, so a router rule can match it; every path change logged | `.9` |
| **The node's actors waiting for each other** (the mini's hang of 2026-12-15) | n/a | fixed: every bus message says whether it merges, drops or waits (`BusMessage`), packet queues are bounded, and reconnects to control no longer lock up. Packets from macOS wait for space, as Go's TUN reader does | `.10` |

Taillight needs **`.16` or later** (replies from beyond the tailnet); build 61 is on `.16` (4be33f3), and builds 62 to 64 on `.17` (40e8289: only the chosen exit node, and one peer for each shared route both ways; build 64 passed the exit-node test on the MacBook); build 68 is on `.18` (4ec9fb6: a whole node answers pings, as in Go), checked by the fork's and Taillight's tests only so far, taken from the fork's local `main` before it is pushed. Until a tag has our own change sets, it builds from `app-next` (ADR 0002), which is `main` of
the day plus them.

## Still open in the fork, from the owner's review of 2026-12-14

| Finding | What we do | When |
|---|---|---|
| Capability version 152 claims features that are not there (M6) | port Retry-After (capability versions 137 and 147), the one that changes how control treats us. 152 itself is needed for the post-quantum handshake | fork `retry-after`, phase 7 (done 2026-12-18, build 74) |
| No node-key renewal; device approval looks like a rejected key (M9) | fork `login-states` | phase 7 (done 2026-12-18, build 74) |
| Tailnet Lock is not enforced (M8) | from 2026-12-20 Taillight refused a tailnet that had it on. Since `.27` the fork checks the signatures (brianmacy/tailscale-rs#5): it keeps the authority's chain in step with control, leaves out every peer without a good signature from a trusted key, and lets control turn the lock off only with a secret that the chain accepts. Taillight no longer refuses such a tailnet; see [below](#tailnet-lock) | checking: `.27`, 2026-12-21 |
| After an idle spell, the first direct path waited up to 5 s on DERP again (3 of 6 trials with build 47 on `.14`, 0 of 3 with our `path-sooner` on build 36) | `.15` takes the direct path from the first pong, as Go: 0.02 s in the fork's tests; a restarted peer is back in 0.2 s, not 112 s | `.15`, build 51: on the MacBook, after 62 s idle, 9 of 9 trials direct in 0 to 0.25 s (2026-12-16) |
| The flood limit counts single IPv6 addresses | a /64 network counts as one sender | `.23` |
| What a peer, or control, can make the node do: pings to addresses that a peer names, queues that one peer fills, addresses that pile up, a control server that stops halfway | each has a limit; see the fork's CHANGELOG | `.23` |

## Added by the app

| | Tailscale's app | Taillight |
|---|---|---|
| **Local control interface** | a LocalAPI that local programs reach | no control from outside. The menu and the CLI reach the tunnel through `sendProviderMessage`, which macOS allows only to our signed app. Other apps of the same Developer ID team (Porthole) may only *read* the status, over the extension's Mach service: both ends check the other's code signature, and every other request is refused |
| **The extension** | not sandboxed (as far as we know) | sandboxed: network and its own container only, see [ADR 0001](0001-packet-tunnel-system-extension.md#signing-and-entitlements) |
| **The node's keys** | the Keychain | the Keychain too, since 2026-12-21: one item in the System keychain, which the tunnel uses as a system extension running as root; a `keys.json` of mode 0600 left from before is moved into it and removed ([ADR 0012](0012-keys-in-the-keychain.md)). Until then a file of mode 0600 in the extension's container, owned by root, written in one step (fork `atomic-key-file`) |
| **Telemetry** | logs and metrics to Tailscale | none: no log upload, no posture, no metrics |
| **Logs** | its own files | `os_log` under `com.brianmacy.taillight`. No keys, no auth URLs with tokens, no packet contents. No names of files or of who sent them: where one helps to find a fault, as when a file could not be saved, it goes into a private part of the line, which macOS shows as `<private>`. The rest of each line is public, so that a fault can be found on a Mac without a logging profile. Addresses of peers at debug level only |
| **Code** | Go and Swift | Rust; `unsafe` only in `mac-sys`, each block with `// SAFETY:` |
| **Dependencies** | | `cargo deny check` and `cargo audit` before each release, as Porthole. Not set up yet: with CI, phase 10 |
| **Replies from beyond the tailnet** | let in: Go's filter keeps the UDP flows this node sent and lets in TCP other than a first SYN and ICMP replies and errors | the same, from the fork's `return-traffic` (build 59; in `.16` with gap-design's additions: fragments, ICMPv6 "packet too big" and "parameter problem", SCTP); checked live with two exit nodes in build 61; before it, the fork's filter dropped every reply through an exit node or subnet router, because control's rules name only tailnet sources |
| **IPv6 while an exit node is on** | sent through the exit node | the same, and never directly unless on the bypass list ([ADR 0003](0003-bypass-list.md)) |

## Not chosen

- **The Keychain for the node's keys at first:** a sandboxed system extension running as root uses the System keychain, which needed
  more of the Security framework in `mac-sys` and a test on both Macs. It came later, with its own test:
  [ADR 0012](0012-keys-in-the-keychain.md) (2026-12-21).
- **Pinning the address family or interface** of the fork's sockets: the fork already sends from one fixed port; macOS keeps a packet
  tunnel's own sockets out of the tunnel.

## Checked against the code (2026-12-16)

Post-quantum-only was claimed but not on (fixed, above), the local interface row missed the read-only status service, and the
dependency checks are not set up yet. The rest holds: `unsafe` only in `mac-sys`; the extension's entitlements have the sandbox;
no log line has a URL or a key; no telemetry; the key file is written in one step with mode 0600 (fork `atomic-key-file`). (The keys
have been in the Keychain since 2026-12-21, ADR 0012.)

## Tailnet Lock

Decided 2026-12-21, on fork `.27`.

- **Accepted.** The tunnel no longer stops in a tailnet with Tailnet Lock. The fork checks peers' node-key signatures
  (direct, rotation and credential) and leaves out those without a good one, logging each.
- **The chain is kept** in the folder `tailnet-lock` of the tunnel's state folder, beside its other state, so that after a
  restart the tunnel goes on checking against the keys it already trusts instead of trusting control afresh.
- **The status says what it does** (`tailnet_lock` in the status message, a field with a default, so version 2 and older
  builds of version 3 skip it; no new message version, ADR 0011): whether this Mac's own key is unsigned (`locked_out`: the
  devices that check leave it out, and someone has to sign it from a device with a trusted key), whether the stored chain
  can't be used (`problem`: every device that needs a signature is left out), and how many devices are left out.
- **The menu** shows a note and the header's warning triangle when this Mac is locked out or the chain can't be used.
  *Settings → General* says that Tailnet Lock is on, and how many devices it leaves out. `taillight status` says the same.
- **Signing out removes the chain (2026-12-21, brianmacy/taillight#22).** The chain belongs to the tailnet it came from. Kept,
  it refused the next tailnet: one without the lock can't send a disablement secret that the old chain accepts, and one
  with a lock of its own has another chain. So *Sign Out* and `taillight logout` remove the `tailnet-lock` folder once control
  has taken the sign-out, and fail saying so if it can't be removed. The fork holds the chain it opened until the engine
  starts again, so a sign-in in the same run answers `Restart` (an answer version 2 already knows), and the app starts the
  tunnel again first. Left as before: signing in again after the key expired keeps the chain, as it is meant to; if that
  sign-in is to another tailnet, sign out first.
- **Peers that may reach only the PeerAPI carry no traffic (2026-12-21, brianmacy/taillight#20).** The fork marks a peer
  `unsigned_peer_api_only` when the lock lets it in for the PeerAPI alone (a device shared in from another tailnet). Its routes
  are not signed, so Taillight never offers or chooses it as exit node and leaves out its subnet routes, whatever the fork
  does with them (the fork's own fix, in `.28`, is brianmacy/tailscale-rs#20: such a peer no longer gets `0.0.0.0/0` or `::/0`). `Device::offers_exit_node` is the one rule the engine's
  choice, the menu, Settings and the CLI use. The engine also says `exit_node_option: false` for such a peer, so an app of the
  version before does not offer it either. Beyond the PeerAPI it reaches nothing of this Mac: the engine drops its packets
  that the PeerAPI does not take, as Go's packet filter does for such a peer. Nor does anything of this Mac reach it
  (brianmacy/taillight#23): packets from macOS to its addresses are dropped, and MagicDNS gives it no name, since control
  may give it a real device's. The list is read again as soon as the peers change (`Device::peer_changes`, fork
  `.32`), and the fork refuses replies on a tracked flow from such a peer (fork #27, `.32`).
- **The tailnet's rules decide who opens a connection to the PeerAPI (2026-12-22, fork `.29`, brianmacy/tailscale-rs#4).**
  Go lets every peer's first SYN to the PeerAPI port past the rules. From `.29` the fork lets it in only if the rules grant
  that peer this Mac's PeerAPI port, or the internet on TCP port 53 (Go's probe for an exit node's DNS proxy). With the
  default policy every peer may still send files; the full-path test sends one through the fork's filter.
- **No subnet route over this Mac's own addresses (2026-12-22, after Tailscale's TS-2026-011).** Tailscale's bulletin is
  about 4via6 routers forwarding to their own loopback, link-local and metadata addresses; Taillight routes no subnet and
  unmaps no 4via6 address, so it does not apply as such. Its client-side counterpart did: an approved subnet route of a
  peer inside loopback, link-local (169.254.169.254, the cloud metadata service, included), multicast or broadcast
  space went into the tunnel's routes, so macOS sent this Mac's own traffic for those addresses to that peer.
  `routes::usable_subnet_route` now leaves such routes out (`plan::used_subnet_routes`; the status still shows them),
  and the receive loop drops packets from those addresses (`routes::from_host_scoped`). TS-2026-013 (eMudhra) is covered
  by the fork, whose `ts_tls_util` has trusted no eMudhra root since its first tag, and by macOS, whose trust store has none, for
  the updater's curl.
- **Not covered,** as in the fork: compacting the stored chain, `DisallowedTKAStateIDs`, signing and the lock's admin commands.
  Taillight can't sign this Mac or clear a chain that can't be used; a chain that can't be used stays until the folder is
  removed. Nothing was tried against a real tailnet with the lock on: the owner's tailnet doesn't use it, and turning it on is
  not an option.
