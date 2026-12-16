# ADR 0004: Speed against Tailscale's own app

- **Status:** open, 2026-12-16. Taillight is measured; Tailscale's own app on the same path is not yet.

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

## Measurements

The MacBook on Wi-Fi; the peer is a NAS on another subnet of the same house, reached directly over UDP through the router.

| | Taillight build 34 | Tailscale's own app |
|---|---|---|
| Warm round trip | 4.9 ms | not yet |
| On DERP after an idle spell | 0 s in 2 of 3 trials, 5 s in 1 (7 more trials: 0 s in 5, 5 s in 2) | not yet |
| Round trip while on DERP | 23–44 ms | not yet |
| Download, 33 MB | 45 Mbit/s (other runs 29 and 79 Mbit/s: the Wi-Fi varies) | not yet |
| Tunnel process | about 5% CPU during the download; memory 230 MB, then 295 MB and 363 MB after downloads, not returned | not yet |

## Found and fixed

- **5 s on DERP after an idle spell.** A direct path that a probe's pong proved was only used at the next probe round, every
  5 s. An idle peer starts path discovery anew, so this came back after every quiet spell. Go uses the path when the pong
  arrives. Fixed in the fork (branch `path-sooner`, in `app-next`): without a path, the first one a pong proves is used at once.
- **Memory that grows with the traffic.** The extension handed packets to macOS from the engine's threads, which have no
  autorelease pool: what macOS autoreleases in `writePackets` stayed until the thread ended, which it never does. Each call now
  has its own pool (`Tunnel::write_packets`, `Tunnel::set_settings`). To check after installing: memory stays flat over repeated
  downloads.

## Not the cause

- **CPU.** The extension used about 5% of a core while downloading, so the packet path is not bound by computation.
- **The packet path between macOS and the engine.** Packets cross in batches both ways (`readPackets`, `writePackets`), with one
  copy each way.

## Still to do

- Measure Tailscale's own app with the same script, and fill in the table.
- Update the fork to `0.8.0+brianmacy.10`, whose packet queues are bounded, and measure again.
- If downloads stay slower: a profile of the extension during a download (`sample` needs root), and the UDP socket's buffer
  sizes and batching in the fork.
