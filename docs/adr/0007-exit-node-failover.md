# ADR 0007: Exit node "auto" with fail-over

- **Status:** decided 2026-12-16; built in phase 4 (task 4.3), build 49; live tests to do.
- **Why:** with Tailscale's own app, rolling outages of an exit node end in broken connections and a tunnel that has to be
  restarted. The exit node must be chosen and changed without the user, and a failed one noticed within seconds.

## Decision

### Settings

```yaml
exit_nodes: [nas, mini, auto]   # tried in this order; `auto` means any other healthy exit node
when_no_exit_node: block        # block | direct
```

- `exit_nodes` is an ordered preference list of names or tailnet addresses, and the word `auto`. An empty list means no exit node.
  The old `exit_node: NAME` is read as `exit_nodes: [NAME]`.
- CLI: `taillight exit-node auto` (sets `[auto]`), `exit-node NAME…`, `exit-node off`. The menu shows *Auto* and the nodes.
- Status and menu show the node in use and why: "nas (first choice)", "mini (nas failed 14:02: no reply through it)",
  "none: all exit nodes down, traffic blocked".

### Choosing

1. Candidates are peers that offer both default routes, in the list's order; `auto` stands for the rest of the tailnet's own.
   A device shared in from another tailnet is `auto`'s only if control marks it with `suggest-exit-node`: all traffic would
   go through somebody else's device that the user never chose (#48). Named in the list, it is used. With only such a
   device, the status says why none is used.
2. A candidate is **healthy** when its health checks pass (below). The first healthy one in the list's order is used.
3. Within `auto`, the one with the best measured path is used: direct before DERP, then the lowest latency. A different one
   replaces the one in use only if it is clearly better, by Go's rule for DERP home regions: at least 10 ms and a third faster,
   measured over at least 15 s. A failure is not subject to this.

### Health

Several signals, so that one lost packet is not a failure. While it is in use, the exit node is **failed** when either:

- we sent through it and got nothing back for 5 s: no WireGuard handshake completed within the handshake's retries, or no
  packet received from it while sending (WireGuard's own keepalive rule); or
- two consecutive probes failed: a disco ping to the node, and a probe *through* it (a DNS query or a TCP connect to a fixed
  outside address, sent with the exit node's default route), every 2 s while traffic flows and every 10 s when idle.

It is also failed at once when its path is lost (the path discoverer has neither a direct path nor DERP for it).

The netmap's "offline" alone does not fail a node that is in use and whose probes pass, because control and DERP outages leave
the netmap stale while the data path works. It only keeps an offline node from being chosen.

### Fail-over and fail-back

- On failure the next healthy candidate is used **in place**: only the exit node in `RoutePrefs` changes. The VPN and the tunnel
  stay up, the tunnel's settings are not set again (the default routes already point into the tunnel), and flows through the
  old node are reset by their ends. It is logged and shown as a short notice.
- A node that failed is tried again after 30 s, then with backoff to 5 min. The preferred one is used again after it has been
  healthy for 60 s straight: online in the netmap for 60 s, and (from build 60) answering a ping since it failed. The netmap
  can call a dead node online for minutes, and failing back to one cuts traffic for the ~5 s until it fails again.
- Fail-back to a named node does not wait for quiet traffic: the user asked for that node first, and new flows recover after a
  brief reset. Only `auto` waits for quiet before moving to a better node.

### Names

An entry is a tailnet address, a full MagicDNS name or a short name. A short name that several devices have, as when
another tailnet shares one, names none of them, and status says so. The menu and Settings write the full name then.

### None healthy

- `block` (the default): the default routes stay in the tunnel and the engine drops what would leave through an exit node, as Go's
  `UnresolvedExitNodeID` does. Tailnet traffic and the bypass list still work. The menu shows "Exit node: none healthy, blocking".

  **Making the block obvious (2026-12-18).** On 2026-12-18 the MacBook lost all internet this way twice: the test exit nodes
  couldn't forward. The block is the tunnel's, so it stays when the menu app quits, and the menu gave no clear way out. Since
  build 76:
  - `Status::blocking` says so;
  - the icon has *Blocked* beside it;
  - the menu's second line says why, and *Turn Off Exit Node* comes first;
  - Notification Center says so once when blocking starts;
  - `taillight status` says so and names `taillight exit-node off`.

  **What was applied, not what was planned (2026-12-21, brianmacy/taillight#21).** The status's exit node and `blocking`
  come from the exit node the fork took and the routes macOS took, and are set as soon as those are applied, before the rest
  of the status. Before, they came from the plan and were written only at the end of a refresh, so a failure on the way
  (macOS refusing the settings, or a later lookup) left an icon of yellow rays or *Blocked* while traffic left directly. Now:
  no default routes in the tunnel is directly, whatever the fork was told; default routes with the fork's exit node is through
  it; default routes without one is blocked. Before the tunnel has connected, the same holds with no exit node.

  The tunnel's default routes alone did not decide where traffic went: a more specific route of another interface, which a
  hostile DHCP server or a local process can add, won over them, and that traffic left on the LAN while the icon said an
  exit node or *Blocked*. So the VPN configuration sets `enforceRoutes`: the tunnel's routes win over other interfaces'.
  Its excluded routes, the bypass list, still go outside. Not `includeAllNetworks`, which would take the bypass list and the
  LAN too. A configuration saved by an older version gets it at the next connect or settings change, since both save it.

  **From the very start, and when the tunnel can't start (2026-12-21, brianmacy/taillight#13).** The block held only once
  `addresses.yaml` was there, so not before the first sign-in, nor at the first start after an update of a Mac that was
  signed in; and any error before the engine was up (the Keychain, the state folder) meant no tunnel and no block. Now,
  with an exit node wanted and `block`:
  - without known addresses the tunnel uses stand-in ones (`192.0.2.1`, RFC 5737, and `100::1`, RFC 6666) until the real
    ones are known, and blocks;
  - if the engine can't start, the tunnel still comes up, with the default routes in it and nothing behind them. Its status
    says *Stopped*, why, and `blocking`, so the menu offers *Turn Off Exit Node*; new settings are taken, and without
    `block` they let traffic out directly. Other requests answer that Taillight is not running. Without `block`, a failure
    to start stops the tunnel as before.

  **When the engine breaks (2026-12-23, brianmacy/taillight#6).** A panic loses only the batch of packets it came with, and a
  task of the engine that panics runs again after a second. But three in a row over at least 2 s with nothing passed in
  between, or the fork's side of the tunnel ending, left the tunnel *Running* and passing nothing, with only a line in the
  log. Now that engine is stopped and another one started with the settings as they are then:
  - at once the first time; if that one breaks too, after 30 s, doubling to 10 min. After 10 min of work it starts over;
  - until it runs, the status says *Stopped* and why. With `block` and an exit node wanted, the default routes stay in the
    tunnel, so nothing leaves; with `direct`, traffic leaves directly. macOS keeps the tunnel's settings in between, so
    there is no moment without them;
  - the menu bar app notifies once when the tunnel stops working, whether that blocks the internet or not.

  Bad packets among good ones never restart the engine. If a peer knew a packet that makes the engine panic, it could still
  force restarts of a tunnel that passes nothing else; the pauses keep that from using up the Mac, and `block` holds.

  **Packets that find no space (2026-12-23, brianmacy/taillight#10).** Packets from macOS wait while the tailnet's side is
  full, but at most 1 s in all, whatever gets through meanwhile; then they are dropped, as a network would. A stop lets them
  go at once: they hold the lock that it needs.

  Quitting the app still leaves the block in place: it is the point of `block`. `taillight exit-node off` from a terminal is
  the way out without the app.

  **From the start (2026-12-20).** The block also holds before the tunnel has connected. The extension keeps this Mac's
  tailnet addresses in `addresses.yaml` beside its keys while it is signed in, and with them sets the default routes
  before macOS counts the tunnel as up. *Turn Off Exit Node* is in the menu then too. There are two exceptions:
  - before the first sign-in, and at the first start after an update to this version, there are no addresses;
  - while control asks for a sign-in or an admin's approval, traffic leaves directly, because that takes a browser.
- `direct`: the tunnel's settings are set without the default routes until a node is healthy again, so traffic leaves the
  normal way. The menu says so.
- Either way, it recovers by itself as soon as a candidate passes its checks.

## How this goes further than Go

Go's `--exit-node=auto:any` takes the node that control's suggestion or the nearest DERP region gives (`suggestExitNodeUsingDERP`
in `ipn/ipnlocal/local.go`), picking among the peers that the netmap says are reachable. It looks again when the netmap or the
network changes. It does not measure whether the node forwards traffic, so a node that is online in the netmap but not forwarding
stays in use. It has no preference list and no direct fallback. Its blackhole without a node is the same as our `block`. Go takes only
peers that control marks with `suggest-exit-node`; Taillight requires that mark only of devices shared in from another
tailnet, as many tailnets never set it and `auto` would then take nothing (#48).

## As built (build 49)

- Settings, choice, fail-over in place, fail-back, backoff, `block` and `direct`, and the status labels are as above. Labels read
  "mini (nas failed: no reply through it)" and "none healthy, blocking: gone not found".
- Health: the probe *through* the node is a DNS query for the root's name servers to the `exit_node_resolvers`, sent into the
  tunnel from our tailnet address, to all resolvers at once. A node just chosen is probed at once (2.5 s for its first answer);
  then every 2 s while this Mac sends anything and every 10 s when it sends nothing, judged over at least 2 s (a round that a
  wake starts right after another keeps the last verdict, #37); an unanswered round is followed by another
  after 1 s. Two rounds in a row without an answer fail the node: a broken node is noticed within 6 s of being chosen (15 s
  while its first handshake waits: see "A node just taken" below), and a node
  that breaks in use within 7 s while anything is sent (build 54; build 53 took 18 s in the live test, as it waited a full
  period first, called a curl every 5 s idle, and asked the resolvers one after the other). A resolver on the bypass list is not asked; with none left the
  node is not judged. An empty `exit_node_resolvers` takes Taillight's defaults while an exit node is wanted (2026-12-23):
  before, it left the probe nothing to ask, so a node that stopped forwarding was never failed, and names went to the Mac's
  own resolvers outside the tunnel. It is not refused, because a refused setting could keep the tunnel from starting. The
  menu, `taillight status` and the log say so.
- Sleep (build 66): while the Mac sleeps, and for 15 s after it wakes, an unanswered round does not count against the node, so
  the Wi-Fi coming back after a wake is not taken for a failed exit node. An answered round counts as always.
- Network changes (build 67): the same 15 s after the Mac's own networks change (Wi-Fi to a hotspot or Ethernet), and no
  unanswered round counts while it has no network at all. They are looked at on each refresh (5 s) and again at each unanswered
  round, so losing Wi-Fi is seen before it can fail the node.
- The fork's own signals (handshake not completed or given up, nothing received while sending) fail the node in use sooner
  since 0.1.8: see "The tunnel's word" below. A lost path and the disco pings are not used, by decision.

### Scores for `auto` (build 50)

- **Measure:** while an exit node is wanted, and with none wanted only while the menu is open and for two minutes after
  (from 0.1.7, brianmacy/taillight#25: each ping opens a WireGuard session that tells the node's owner where this Mac is
  and that it is online, so a node that is not used should not hear from it). The open menu asks every 30 s with
  `MeasureExitNodes`; a tunnel of the version before answers an error and keeps measuring always. Builds 148 to 0.1.6
  measured always, so that the menu could say how each node is before one is chosen; from build 54 only while one was
  wanted, and before that only with `auto`. Every online exit node is pinged (ICMP echo to its tailnet address, through the
  tunnel) once a minute, and at once when one has never been. A node without a score gets 3 pings 300 ms apart, so it has one within about a second (build 55;
  before, one ping a minute left it "not measured" for up to a minute). Each round is logged ("pinged an exit node"). The last 5 pings count. The DNS probe *through* a node can only go
  through the node in use, because the fork sends all default-route traffic to the one chosen exit node.
- **The others' way out** (brianmacy/taillight#34): each other online exit node with a PeerAPI is asked, at most every
  5 min and only while the pings run (#25), for the root's name servers over DNS over HTTPS at its PeerAPI
  (`POST /dns-query`, which Go's PeerAPI answers for an exit node). Never a name that the user looked up. It goes over the
  tunnel's own TCP/IP stack, in a task of its own per node, one at a time per node, within 8 s (past Go's own 5 s, so
  Go's answer to that is heard), so never on the data path. The answers are told apart as Go gives them:
  - The root's name servers come back: the node reaches the internet.
  - A forwarding failure: HTTP 500 (Go's resolvers failed, or its own 5 s limit was up), or SERVFAIL from a resolver
    behind it. As its first answer, its score gets +300 ms at once.
  - Anything else says nothing, and costs nothing, ever: a check that can't be made must never make a node look bad.
    No PeerAPI; no DNS service on it, as on the fork's own nodes and older versions (404); no permission (403: the
    tailnet's rules don't let this Mac ask); a name the node's rules don't allow (REFUSED, as on an app connector); Go's
    500 on a system it can't ask the resolvers of ("unsupported exit node OS"); nothing within 8 s; NOTIMP, or NOERROR
    without records (what some home routers' resolvers give for NS queries).
  - After the node answered once, two failures in a row give the +300 ms, until it answers again; checks that say
    nothing between them don't break the row. One is not enough: a single failure would reorder the nodes, and after a
    network change every node may have one.
  - It counts only for nodes that are not in use. A node coming into use loses what was said before, and an answer
    that arrives for it once it is in use is dropped: the probes through it say more.
  - A node's answer is logged when it changes, not at every round.
  - **The limit of the check:** a node whose resolvers work but that forwards no packets still answers, and a node
    that can't be asked stays unknown.
  - It shows that the node resolves names, not that it forwards packets: a node without NAT still answers. So it only
    counts against a score and never stands in for the probe through the node in use.
- **Score** (ms, lower is better): the middle round trip of the answered pings, + 25 ms through DERP, + a share of 200 ms for the
  share lost, + 300 ms if it failed in the last 10 min; that window doubles with each failure in a row (up to a day) and
  starts again once the node has worked in use for 5 min, so a node that pings well but does not forward (broken NAT) is taken
  again after 13, 36, 79, 162 min rather than every 13 min (build 53). + 300 ms if it is not in use and its DNS service
  says it has no way out (below). Under 2 answers: no score ("not measured").
- **Order:** named nodes keep their order; `auto` is the rest, best score first, then the unmeasured, direct first. Scores
  within 10% or 5 ms (whichever is more) of the best of a group are equal; among equals, and among the unmeasured, the node in
  use keeps its place, then the node whose home DERP region is nearer to this Mac goes first, then one in this Mac's own home
  region, then by name (#34). A node whose region is unknown comes after those with one, and is still a candidate. A tie
  never counts as a gain, so it never moves the node in use.
- **First choice:** before any score exists, the first in that order ("auto, not measured yet"); as soon as the pings are in (a
  few seconds), it moves to the best if that is better at all and traffic is quiet.
- **Switching while in use** (`auto_switch: when_idle`, the default; `never` turns it off): only to a node of `auto` whose score
  is at least 30% and 20 ms lower, has stayed so for 3 min, after the node in use has had 10 min, and while traffic is quiet:
  this Mac has sent no more than 20 packets a second for 30 s. A named node is never left for a better score.
- **Status:** each candidate with its score, round trip, loss, DERP and a recent failure (`exit-node list`, `status --json`, the
  menu), and why the node in use was chosen, such as "beta (auto, 45 ms against alpha's 60 ms)", or "beta (auto, 54 ms, tied
  with alpha; nearer region nyc)" when the region broke a tie.
- **Regions:** each node's home region comes from the netmap, and this Mac's round trip to each region from the fork's own
  network report, read again at each refresh.

### The tunnel's word (#34)

The fork tells how the tunnel to each peer is doing (`Device::peer_health`): when the peer was last heard from, since when
data has gone to it unanswered, since when a handshake waits, and whether the last one gave up. A round of probes through the
node in use that goes unanswered fails it at once, without waiting for the second, if nothing came from the node during the
round and:

- a handshake has waited 5 s or more (one repeat unanswered): "no handshake answer through it";
- the last handshake gave up: "the handshake through it gave up"; or
- data has gone to it for 13 s or more with nothing back: "nothing back while sending". WireGuard answers one-way traffic only
  with a keepalive after 10 s, so up to that is normal; 13 s leaves a margin.

**A node just taken** (brianmacy/taillight#37): until a round through it has been answered, or anything has come from it,
since it came into use, a round while its first handshake waits less than 15 s, and hasn't given up, counts for nothing,
by the rounds or by the tunnel's word. (A handshake can still show as waiting after another has gone through, so being
heard from ends it.) WireGuard tries a handshake every 5 s, and the first two can be lost while the path is still being found,
as at a start. Without this, the first node was failed 5 to 7 s after the start, while its handshake waited, and taken
again only after its hold and the next ping round, about a minute; with both nodes failed so, `block` cut this Mac off
for that time. A node that is dead when taken is left after about 15 s rather than 5.

Otherwise the rounds decide as before: being heard from never keeps a node that doesn't answer its probes, as one that lost
its way out still answers WireGuard. When the fork says the tunnel to a peer changed in a way that matters (a handshake
started, repeated or given up, 15 s without an answer) for the node in use, the next round of probes runs at once rather
than after its pause. The fork tells the changes of all peers at once, so the engine compares the node in use's with what
they were at the last change; other peers' wake nothing.

This is expected to help where the tunnel knew before the probes did: after sleep or a network change, or while this Mac
is idle and probed every 10 s. That is not measured yet: the live runs L1 and L3 decide whether it stays. A node that
goes dark in the middle of traffic is still failed by two rounds, about 4 s, before the tunnel's 13 and 15 s. Measured
in the end-to-end tests (exit_node_test.rs, 4 runs each, before and after): a node that stops forwarding 9.1 s (one
6.1 s) both ways; one that goes away 9.1 s before, 9.1 s and 7.6 s after (twice each). The time includes the test's own
sending every half second.
Again on 2026-12-29, 10 runs each, taking turns, against the same code with only the tunnel's word switched off (its
failing a node at once, and its waking the probes; a node just taken keeps its first handshake's time in both):

| | without the tunnel's word | with it |
|---|---|---|
| a node that stops forwarding | 6.0–6.6 s, median 6.1 s | 4.0–6.1 s, median 5.5 s (three runs 4.0 s, two 5.0 s) |
| a node that goes away | 6.0 s every time | 4.0–6.5 s, median 6.0 s (one run 4.0 s) |

So the tunnel's word sometimes saves a round, about 2 s, and the medians are no slower (one run with it took 6.5 s,
where every run without it took 6.0 s); two rounds still decide most runs.
A build from before f2f1f68 itself can't be measured: it doesn't build with the fork's .37 on its own, and the test
measured from the wrong moment then.

**Not used, by decision (2026-12-29): a lost path, and the fork's disco pings.** A lost direct path already shows as no
direct path: the score carries the DERP penalty, and `auto` prefers a node with a direct one. A path that is lost
altogether leaves the node in use unanswered, and the probes and the handshake signals above fail it. The disco pings
answer whether a path to the node works, not whether the node forwards traffic, which the probes through it already
show. Reporting them would be fork work with nothing for failover to gain, so the fork is not asked for them.

### Live, 2026-12-16

With a JetKVM (Tailscale 1.106.6) as the only exit node: its kernel has no netfilter, so it forwards nothing (Tailscale's health:
"create table ... protocol not supported"). A curl to an outside site every 5 s with a 3 s timeout:

| Build | Chosen to failed | What else |
|---|---|---|
| 53 | 18 s | "not measured" throughout: pings only with `auto`, one a minute |
| 54 | 6 s | still "not measured" |
| 55 | about 6 s | pings answered (such as 28.4 ms); 8 s after choosing it: "score 307 ms (7 ms, failed recently)" |

Each time `block` held (no curl got through) and the internet came back with `exit-node off`. Still to do: fail-over between
two working exit nodes (containers on the mini), fail-back, and cutting this Mac off from control and DERP.

With two exit nodes that do forward (`exit-test-a` and `-b`, Tailscale 1.106.6 in userspace mode in containers on the mini;
the official app gets through them): build 55 failed both within 5 s and blocked, and no curl got through while one was in use.
Not a probe that was too strict: the fork dropped every reply from beyond the tailnet (control's rules name only tailnet
sources, and the fork had none of Go's exceptions for replies), so **no exit node had ever forwarded for Taillight**. The
JetKVM hid it, being broken itself. Build 59 has the fork's fix (`return-traffic`), and a round of probes also counts as
answered when anything else came back from beyond the tailnet meanwhile, so a slow node carrying traffic is not failed for a
lost probe.

Build 59, the same two nodes, `exit-node exit-test-a exit-test-b`, curl every 2–6 s: **fail-over in about 5 s** after
`tailscale down` on a (curl 000 at +1 s, 200 through b at +5 s). No fail-back in 115 s, because a's container had stopped (a
was dead, though the netmap still said online): Taillight tried a again at +30 s and +100 s and found it dead within 5 s each
time, with a curl 000 during one of them. Build 60 fails back only to a node that has answered a ping since it failed.

Build 61 (fork `.16`), 2026-12-17, `exit-node exit-test-a-2 exit-test-b`, the outage made with `iptables -I OUTPUT -j DROP` in
a-2's container, which keeps the node and its state:

| Step | Time (ET) | |
|---|---|---|
| Through a-2 | 06:15:53 | HTTP 200 |
| a-2 cut | 06:16:05 | requests fail from about 06:16:10 |
| **Fail-over** to b | 06:16:17 | **12 s** from the cut, about 7 s of failed requests |
| a-2 restored | 06:16:52 | |
| **Fail-back** to a-2 | 06:18:15 | **83 s** after the restore: within the 30 s hold and the 60 s ping window; HTTP 200 throughout |

Fail-over took longer than the 5 s of build 59, where a's whole node went away: here a-2 stayed in the netmap and only stopped
answering, so it took two missed probe rounds.

Build 64 (fork `.17`), 2026-12-17, the same nodes and outage: **fail-over in 9 s** (a-2 cut 11:56:51 ET, through b with HTTP 200
at 11:57:00) and **fail-back 60 s after the restore** (back on a-2 at 11:58:35). Pings to peers, SSH to the mini and HTTP to a
subnet device worked alongside.

Build 68 (fork `.18`), 2026-12-17 18:25–18:29 ET, with a pf anchor dropping this Mac's traffic to and from control (Tailscale's
192.200.0.0/24 and 2606:b740:49::/64) and to every DERP node in the default map, no exit node set: in 18 rounds, about 8 s
apart, the mini, the NAS, the JetKVM and the iPhone answered pings (mostly 4–14 ms; the sleeping iPhone sometimes about 1.1 s),
all four paths stayed direct, a new SSH connection to the mini and an HTTP request worked each round, and the state stayed
Connected. After the unload, control answered, the state was Running and the mini direct. Not yet shown: that connections
already open were cut too. A new connection to control was refused, but the log has no "control went silent", which the fork
logs at error after 120 s without a word from control, and the home region changed at 18:28:38 with fresh latencies. pf keeps
passing a flow it already has state for, so the next run kills those states after loading (`pfctl -k`) and is checked by that
log line. Exit-node behaviour without control or DERP is also still to do.

Build 74, 2026-12-18 12:36–12:39 ET, the same cut-off with states killed and exit node the NAS (direct) under `block`: the exit
node held and the NAS, JetKVM and iPhone stayed reachable, but the mini fell back to DERP at 12:36:13 and could not be reached
until 12:39:57, after the unload. Its last pong came about 5 s into the cut-off, and the log kept no debug lines. Build 77
reran it at 14:00–14:04 (exit node the NAS) and 14:06–14:10 (none) with `debug_log` on for path discovery: everything held both
times. One sample at 14:00:19 lost the mini, JetKVM and iPhone together when they went inactive and their path search restarted,
and direct paths came back without DERP 9–12 s later. A fork test (`direct-without-derp`) also keeps a direct path for 40 s
after the relay is cut. **Not reproduced; watch for it.** If it recurs, keep `debug_log` on (`ts_runtime::path_discoverer`,
`ts_runtime::disco`, `ts_runtime::direct`), ping the mini's LAN addresses outside the tunnel at the same time, and get the
mini's own log.

## Tests

What each behaviour's evidence is, and the live tests still to run, are in the
[acceptance matrix](../exit-node-acceptance.md).

- Unit (engine, pure): the choice for a list and a table of health states; hysteresis; fail-back timing; `block` and `direct`.
- Fork: the health signals from real endpoints in the fork's test harness (no handshake, no reply, path lost).
- Live, with two exit nodes on the tailnet: stop the first node's `tailscaled`, block its UDP, let it flap every 20 s, stop both,
  and cut this Mac off from control and DERP while the direct path stays up. Measure the time from the failure to traffic through
  the second node; the target is under 10 s, aiming for 5.
