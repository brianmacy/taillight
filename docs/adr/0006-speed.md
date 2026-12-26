# ADR 0006: Speed against Tailscale's own app

- **Status:** decided 2026-12-16: Taillight is not slower than Tailscale's own app. Measured again after each change.

## Target

No worse than Tailscale's own app on the same path: round trip, time to a direct path, and download speed.

## How it is measured

`package/measure.sh PEER URL [PROCESS]` measures from this Mac, the same way for either app:

- the warm round trip to `PEER` (median of 20 pings);
- three times, after 62 s without traffic (tailscale-rs forgets a peer that has been idle for 45 s), how long the first pings
  take before the round trip falls to the warm one, i.e. how long the peer is reached through DERP;
- a download of `URL` 40 times over one connection;
- the tunnel process's CPU and memory after it.

Run it with Taillight connected, then with Tailscale's own app connected and `io.tailscale.ipn.macsys.network-extension` as
`PROCESS`, on the same Mac, network and peer, one right after the other.

`package/measure-exit.sh DOWN_URL UP_URL PING_HOST [PROCESS]` does the same through an exit node that is already on, to
hosts outside the tailnet (brianmacy/taillight#32): the round trip to `PING_HOST` idle and during a download (median and
95%, lost pings counted), three downloads of `DOWN_URL` and three uploads of 100 MB to `UP_URL` (each speed and the
median), and the tunnel's processor time over the whole run and its largest memory. It changes no setting. `TRIES`,
`UP_BYTES`, `LOADED` and `MAX_TIME` change how much it does. The fail-over time is live test L1's.

## Measurements

The MacBook on Wi-Fi; the peer is a NAS on another subnet of the same house, reached directly over UDP through the router.

| | Taillight build 34 | Tailscale's own app |
|---|---|---|
| Warm round trip | 4.9 ms | not yet |
| On DERP after an idle spell | 0 s in 2 of 3 trials, 5 s in 1 (7 more trials: 0 s in 5, 5 s in 2) | not yet |
| Round trip while on DERP | 23–44 ms | not yet |
| Download, 33 MB | 45 Mbit/s (other runs 29 and 79 Mbit/s: the Wi-Fi varies) | not yet |
| Tunnel process | about 5% CPU during the download; memory 230 MB, then 295 MB and 363 MB after downloads, not returned | not yet |

Build 36, the same way (after the two fixes below):

| | Taillight build 36 | Tailscale's own app 1.106.4 |
|---|---|---|
| Warm round trip | 5.1 ms | 4.5 ms |
| On DERP after an idle spell | 0–0.25 s in 3 of 3 trials | 0 s |
| Download, 33 MB | 30–156 Mbit/s over 9 runs, median about 80 | 134.9 Mbit/s (one run) |
| Tunnel process | 24% CPU, 34–37 MB, flat | 72% CPU, 80 MB |

Build 37, five downloads with each app, back to back on the same Wi-Fi:

| | Taillight build 37 | Tailscale's own app 1.106.4 |
|---|---|---|
| Downloads, Mbit/s | 26.7, 89.6, 61.6, 70.9, 74.6 | 42.4, 54.4, 64.0, 34.9, 39.3 |
| Median | 70.9 | 42.4 |

The Wi-Fi's spread is larger than any difference between the apps; the earlier 134.9 Mbit/s was a lucky run. Build 37's
`traffic` lines over those downloads: nothing refused, at most 11.4 ms a second spent handing packets to macOS, 7.7 ms for the
longest batch, batches of up to 125 packets (one TCP window).

The first download right after `up` was slow both times (26.7 Mbit/s): the peer was reached directly only 12 s after the start,
so the download went through DERP. Fixed below.

Build 47, on the fork's `.14`: downloads from a NAS on the tailnet at 97.5 and 93.7 Mbit/s, 16–18% CPU, 35 MB; the first download after `up`
is no longer slow. After an idle spell, 3 of 6 trials stayed on DERP for 5 s (0 of 3 on build 36 with `path-sooner`): open in
the fork, see ADR 0004. Build 51, on `.15` (2026-12-16): all peers direct within 20 s. Against the NAS, 3 runs:

| Run | Warm round trip | Download | CPU, memory |
|---|---|---|---|
| 1 | 6.9 ms | 101.2 Mbit/s | 25.7%, 35 MB |
| 2 | 5.6 ms | 111.3 Mbit/s | 26.7%, 35 MB |
| 3 | 6.3 ms | 89.6 Mbit/s | 16.3%, 35 MB |

After 62 s idle, 9 of 9 trials went direct in 0 to 0.25 s, most first round trips under 15 ms: `.14`'s wait on DERP is gone.

## Found and fixed

- **5 s on DERP after an idle spell.** A direct path that a probe's pong proved was only used at the next probe round, every
  5 s. An idle peer starts path discovery anew, so this came back after every quiet spell. Go uses the path when the pong
  arrives. Fixed in the fork (branch `path-sooner`, in `app-next`): without a path, the first one a pong proves is used at once.
- **Memory that grows with the traffic.** The extension handed packets to macOS from the engine's threads, which have no
  autorelease pool: what macOS autoreleases in `writePackets` stayed until the thread ended, which it never does. Each call now
  has its own pool (`Tunnel::write_packets`, `Tunnel::set_settings`). To check after installing: memory stays flat over repeated
  downloads.

- **5 to 15 s on DERP after `up`.** Both sides start together, and the peer's `CallMeMaybe` (sent through DERP) was answered
  with pings that the path discoverer did not know, so their pongs were dropped and the first path waited for our own next
  probe round. As Go's `handleCallMeMaybe`, the peer's endpoints are now pinged as probes at once. Our fork branch
  `path-sooner` did this on `.10`; `.14` has the fork's own version (the first path is taken after half a probe period, so
  several pongs can be compared), and `path-sooner` is no longer used.
- **Small UDP socket buffers.** The fork left them at macOS's default (786 kB to receive); a fast download lost 594 datagrams
  for full socket buffers. They are now 7 MB both ways, as Go asks (fork branch `udp-buffers`).

## Not the cause of the slow downloads

- **Full UDP socket buffers.** `netstat -s -p udp` counts datagrams dropped for full socket buffers, without root. Over 5
  downloads of 41 to 87 Mbit/s, none were dropped; 594 were, during a download of 156 Mbit/s. The fork leaves the buffers at
  macOS's default (786 kB), where Go asks for 7 MB: worth doing, but not what slows the slow runs.
- **A standing queue.** Pings during a download take 3–9 ms, as without one.
- **CPU.** The extension used 5–24% of a core while downloading, so the packet path is not bound by computation.
- **The packet path between macOS and the engine.** Packets cross in batches both ways (`readPackets`, `writePackets`), with one
  copy each way.

## Seen, not yet explained

- **macOS refused whole batches.** On build 34, `writePackets` refused three batches of 639, 486 and 126 packets within a second
  (`packets for macOS were not taken` in the log): over 1,200 packets lost at once. Not seen on build 36 so far, nor in this
  Mac's log of 2026-12-19 to 12-26 (579 minutes with traffic, the busiest 25,342 packets and 31 MB to the Mac in one).
  macOS says only that it refused, not which packet or why. Since 0.1.7 a refused batch is written again packet by packet,
  so only the packets macOS refuses again are lost, and the log names how many and the first one's IP version and length
  (#35). A packet of the refused batch that macOS took after all may then arrive twice.
- **Batches of hundreds of packets.** The writer to macOS can only get such batches when it has fallen behind, so there are
  stalls in which packets pile up and then go out in a burst. Downloads that vary 5x without loss at the socket or a standing
  queue fit stalls.

Since build 37 the engine logs, every second while there is traffic, for each direction: packets, bytes, batches and the
largest, the time spent handing them on (to macOS or to the tailnet) and the longest, and what was refused (`traffic` lines in
the log). That shows where a slow download waits.

## Still to do

- Update the fork to `0.8.0+brianmacy.10`, whose packet queues are bounded, and measure again.
