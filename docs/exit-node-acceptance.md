# Exit nodes on macOS: acceptance matrix

The goal: on macOS, Taillight is a more reliable way through exit nodes than Tailscale's Go client. This page says what has
to hold for that, and what proves each part. Written 2026-12-23 on Taillight 0.1.6 and fork tag `0.8.0+brianmacy.32`.

**Status** is one of three. It is strict: a claim without evidence is untested.

- **proven**: measured live on a Mac, with the date and build.
- **proven only in tests**: automated tests show it, and nobody has measured it live.
- **untested**: no test and no live measurement.

All the live evidence below is from builds 59 to 77 (2026-12-16 to 12-18), on fork `.15` to `.18`. None of it has been
run again on 0.1.6 and `.32`: live test L1 below does that for the rows that are proven.

**Go** is what Tailscale's Go client does on the same point. "Not measured" means nobody here has measured it. Where
it is known only from reading Go's code, that is said.

## The matrix

| # | Behaviour | Pass mark | Evidence | Go's client | Status |
|---|---|---|---|---|---|
| 1 | **Fail-over** when the node in use stops forwarding but stays in the netmap | traffic through the next node within 10 s (aim 5 s) | Live: build 61, 2026-12-17 06:16 ET, 12 s; build 64, 11:56 ET, **9 s** (outage: `iptables -I OUTPUT -j DROP` in the node's container). Tests: end to end, `an_exit_node_that_stops_forwarding_is_left_and_taken_back` (6.0 s), and `fail_over_in_place_then_fail_back`, `a_broken_exit_node_is_noticed_within_seconds` | No fail-over: a named exit node is used until the user changes it. `auto:any` looks again only when the netmap or the network changes (code reading, ADR 0007). Not measured | proven |
| 2 | **Fail-over** when the node goes away (`tailscale down`) | as 1 | Live: build 59, 2026-12-16, **5 s**. Test: end to end, `an_exit_node_that_goes_away_is_left` (6.0 s) | as 1 | proven |
| 3 | **Fail-back** to the preferred node | back within 90 s of it working again, with no failed requests | Live: build 61, 83 s, HTTP 200 throughout; build 64, **60 s**. Tests: end to end, `an_exit_node_that_stops_forwarding_is_left_and_taken_back` (64 s, no packet lost while waiting); `fail_over_in_place_then_fail_back`, `a_node_that_fails_again_waits_longer` | No preference list | proven |
| 4 | A node that **answers pings but forwards nothing** (a node whose kernel can't forward) | failed within 10 s; `block` holds meanwhile | Live: builds 54 and 55, 2026-12-16, about 6 s, no request got through. Tests: `a_node_that_pings_well_but_does_not_forward_is_not_taken_again_and_again` | Checks nothing about forwarding, so it keeps such a node (code reading). Not measured | proven |
| 5 | **Both nodes down, `block`** | nothing leaves outside the tunnel; the first node back is used without the user | Tests: end to end, `both_exit_nodes_down_blocks_and_recovers` (nothing gets out, routes stay; back through the node that works in 59 s, within its second backoff); `both_nodes_fail_in_use_then_it_blocks_or_goes_direct_and_recovers`, `none_healthy_blocks_or_goes_direct`, `nothing_leaks_while_an_exit_node_is_wanted`, hold_back_test (`blocked_from_the_start…`, `a_failed_start_still_blocks…`). Live with a single broken node only (row 4; 2026-12-18 the test Mac was blocked twice, as designed) | Blackholes, as `UnresolvedExitNodeID` does (code reading). No recovery to another node | proven only in tests |
| 6 | **Both nodes down, `direct`** | traffic leaves directly within one refresh (5 s), and goes back through a node once one works | Tests: end to end, `both_exit_nodes_down_goes_direct_and_recovers`; `both_nodes_fail_in_use_then_it_blocks_or_goes_direct_and_recovers`, `none_healthy_blocks_or_goes_direct` | No such setting | proven only in tests |
| 7 | **Flapping**: a node up 20 s, down 20 s, while the netmap calls it online | never without an exit node while another works; at most 2 probe rounds on the dead node each time; taken back ever more rarely | Test `a_flapping_node_is_taken_back_ever_more_rarely`, 30 min simulated: 7 fail-backs (at 120, 240, 382, 626, 930, 1242 and 1562 s), each used at most 4 s while down, never without a node | as 1 | proven only in tests |
| 8 | **Control cut off**: the tailnet keeps working | peers reachable, state Running, peers still listed | Test `the_tailnet_keeps_working_while_control_is_cut_off` (control's server shut down for 70 s; packets both ways every 10 s). Live: build 68, 2026-12-17, 4 min, new connections only; build 77, 2026-12-18 14:00 and 14:06 ET, held. **Open:** build 74, 2026-12-18 12:36 ET, one peer dropped to DERP and was unreachable for 3 min 44 s ("Not reproduced; watch for it" in ADR 0007) | Not measured | proven only in tests |
| 9 | **DERP cut off**: direct paths stay | direct paths stay direct; no peer is lost | Fork test `direct-without-derp` (a direct path kept 40 s after the relay is cut). Live: as 8, with the same open case | Not measured | proven only in tests |
| 10 | **Exit node while control and DERP are cut off** (stale netmap) | the node in use stays while its probes pass | Live: build 74, 2026-12-18 12:36–12:39 ET, a direct peer as the exit node, under `block`; build 77, 14:00–14:04 ET. Test: `a_stale_netmap_does_not_fail_a_working_node` | Not measured | proven |
| 11 | **Sleep and wake** | peers answer within 10 s of wake; the exit node is not failed for the Wi-Fi coming back | Test: `misses_do_not_count_while_asleep_nor_just_after_waking`. The soak (ADR 0005, from 2026-12-18) has no recorded results | Not measured | proven only in tests |
| 12 | **Wi-Fi ↔ Ethernet ↔ hotspot**, other network changes | as 11; `local` bypass routes follow the new network | Tests: `misses_do_not_count_without_a_network_nor_just_after_it_changes`, `this_macs_networks_leave_out_loopback`, the routes tests. The soak has no recorded results | Not measured | proven only in tests |
| 13 | **Captive portal** (hotel, train) | the portal can be reached and signed in to, or Taillight says why not and how | Built, not yet run (ADR 0013): the tunnel checks Apple's portal page outside the tunnel while no exit node works, the menu says so, and the user may open a 5-minute window that goes direct; `block` comes back when the portal lets the Mac out, at the time limit, on *End Sign-In*, sleep, a network change or quitting. Tests: `a_window_to_sign_in_goes_direct_until_it_ends`, `a_forbidden_window_is_refused`, `a_window_ends_with_its_engine`, `a_check_ends_by_its_deadline`, `a_stop_during_a_check_returns_at_once`, `what_arrived_by_the_deadline_is_judged`, `a_tunnel_or_no_primary_falls_back_to_the_service_order`, `apples_page_is_an_open_network`, `anything_else_is_a_portal`, `a_captive_portal_is_said_and_offered_first`. Live: L13, L14, L15 | Go detects captive portals and warns (code reading). Not measured | untested |
| 14 | **DNS through the exit node**: names resolve, MagicDNS, split DNS | every name resolves; device names; split-DNS domains go to their servers | Tests: `forwards_through_the_tunnel`, `the_probe_goes_through_the_exit_node`, `an_exit_node_takes_every_name`, `magic_dns_answers_with_the_addresses_swapped`, `where_names_go`. Soak row not recorded | Through the exit node's DNS proxy over its PeerAPI (ADR 0002); Taillight sends plain DNS through the node instead | proven only in tests |
| 15 | **No DNS leak** while an exit node is wanted | no query leaves outside the tunnel, except to a resolver on the bypass list | Tests: `nothing_leaks_while_an_exit_node_is_wanted`, `an_exit_node_takes_every_name`. No packet capture. An empty `exit_node_resolvers` takes the defaults: `no_exit_node_resolvers_take_the_defaults_while_an_exit_node_is_wanted` | Not measured | proven only in tests |
| 16 | **No IPv6 leak** | `::/0` is in the tunnel with any exit node and under `block`, also through a node without IPv6 | Tests: `ipv6_default_route_enters_the_tunnel_with_any_exit_node`, `nothing_leaks_while_an_exit_node_is_wanted`, `missing_exit_node_still_keeps_traffic_in_the_tunnel` | IPv6 through the exit node (code reading, ADR 0004). Not measured | proven only in tests |
| 17 | **Bypass list** | listed networks leave directly; nothing else does; `enforceRoutes` beats other interfaces' more specific routes | Tests: `exit_node_with_local_and_apple`, `subnet_routes_win_over_the_bypass_list`, `the_tailnet_wins_over_a_local_network`, `a_local_network_that_claims_the_internet_gets_only_private_ranges`, the bypass tests. Soak row (`route -n get 17.253.144.10`) not recorded | Only "allow LAN access"; no list | proven only in tests |
| 18 | **MTU black holes** | TCP through the exit node completes on a path whose MTU is 1280 to 1400 and which drops ICMP | That the tunnel's MTU is 1280 (`addresses_routes_dns_and_mtu`) and that ICMP errors from beyond the tailnet are let in (ADR 0004). The fork's `a_path_that_loses_large_datagrams_without_a_word`, to a tailnet peer and not through an exit node: with DERP a transfer completes over the direct path, kept to small packets; without DERP no session comes up (2026-12-30, see L8 on 0.1.10) | MTU 1280 too. Not measured | untested |
| 19 | **Long soak**: memory and CPU | over 24 h with an exit node: memory grows less than 20 MB; idle CPU under 1% | Only short runs: build 36, 34–37 MB flat over downloads; build 51, 35 MB (ADR 0006). Not over hours | 80 MB and 72% CPU during the same download (build 36's comparison, a tailnet peer, not an exit node) | untested |
| 20 | **Tunnel restart, connect at boot** | connected right after login, without a click | Live: build 77, 2026-12-18, logged in 14:44:12, tunnel serving 14:44:25, a peer direct 14:44:29 | Not measured | proven |
| 21 | **`block` holds across a restart and a failed start** | default routes in the tunnel from the first packet, before sign-in and when the engine can't start | Tests in hold_back_test: `blocked_from_the_start_until_the_exit_node_is_turned_off`, `blocked_from_the_start_also_before_this_macs_addresses_are_known`, `a_failed_start_still_blocks_and_the_exit_node_can_be_turned_off` | Not measured | proven only in tests |
| 22 | **Update while connected** | installs; the connection drops for seconds only; doesn't install by itself while an exit node is chosen; `block` holds through the restart | Tests: the `updates` crate (download, check, install), `an_update_says_what_it_does_to_the_exit_node`, row 21's tests | Not measured | proven only in tests |
| 23 | **Key expiry** | says so 14 days ahead; on expiry it asks to sign in and gets back without losing settings | Tests: `sign_in_follows_control`, `only_what_control_said_stops_signing_in`, `a_new_node_key_and_the_old_one_beside_it`, the CLI's `key_expiry_line`. The live checks are still to do (plan.md, phase 7) | Not measured | proven only in tests |
| 24 | **Throughput through an exit node** | no worse than Go on the same Mac, node and network | Nothing through an exit node. Only to a tailnet peer (row 27), and the fork's loopback benchmark (1.3 Gbit/s on macOS) | Not measured | untested |
| 25 | **Latency under load** through an exit node | round trip during a download no worse than Go's | Nothing through an exit node. To a tailnet peer: pings during a download 3–9 ms (ADR 0006) | Not measured | untested |
| 26 | **`auto`** picks the best node and doesn't flap | best score; moves only when clearly better for 3 min and traffic is quiet | Tests: `auto_takes_the_best_score_and_names_keep_their_order`, `auto_moves_only_when_clearly_better_for_long_enough_and_quiet`, `a_brief_better_score_does_not_move_auto`, `auto_prefers_direct_paths_and_does_not_flap` | Control's suggestion or the nearest DERP region, no measurement (code reading) | proven only in tests |
| 27 | Context: **a tailnet peer's speed** (not through an exit node) | no worse than Go | Live: build 37, five downloads each, median **70.9 Mbit/s** against Go 1.106.4's **42.4**; warm round trip 5.1 ms against 4.5 ms (build 36) | Measured, beside it | proven |

**Counts:** 27 rows. **7 proven** (1, 2, 3, 4, 10, 20, 27). **15 proven only in tests** (5, 6, 7, 8, 9, 11, 12, 14,
15, 16, 17, 21, 22, 23, 26). **5 untested** (13, 18, 19, 24, 25).

None of the 27 rows has Go measured as an exit-node client. The Go column comes from reading Go's code, except for
row 27, and row 19's download comparison, which was to a tailnet peer.

## Tests added for this page (2026-12-23)

None of them touches this Mac's network:

- `failover::tests::both_nodes_fail_in_use_then_it_blocks_or_goes_direct_and_recovers` (rows 5 and 6).
- `failover::tests::a_flapping_node_is_taken_back_ever_more_rarely` (row 7). Its pass marks:
  - the dead node is used for at most 4 s after each failure: two missed probe rounds 2 s apart;
  - at most 8 fail-backs in 30 minutes;
  - each fail-back at least 60 s after the one before;
  - the last three gaps at least 5 min, the longest backoff.
- `plan::tests::nothing_leaks_while_an_exit_node_is_wanted` (rows 5, 15 and 16): both default routes and every DNS name go
  into the tunnel, whether a node is in use or none is (`block`). With `direct` and none healthy, neither goes in, as asked.
- `full_path_test::the_tailnet_keeps_working_while_control_is_cut_off` (row 8). The whole engine runs against a control
  server and a peer on this machine. The control server's runtime is shut down for 70 s, past control's one-minute
  keep-alive: packets go both ways every 10 s, and the state and the peers stay.

**End to end, offline** (`exit_node_test`, added the same day): the whole engine against a control server and two
exit nodes on this machine. Each exit node is a device of the fork that offers both default routes and takes its traffic
as raw packets, as taillightd does. The test answers for the internet behind it, and can make it stop forwarding
(it stays in the netmap with its path) or go away. Rows 1, 2, 3, 5 and 6 run this way. Flapping (row 7) is left to the
pure test, since a real-time run would take ten minutes or more.

A gap that remains: **row 9 in Taillight.** The engine doesn't use the in-process relay, so only the fork's own test
covers it.

## Live tests that need a yes

Each one runs on a test Mac with the release under test and two test exit nodes, A and B: Tailscale 1.106.6 in userspace mode, in
containers.

Rules for all of them:
- Each outage is undone by the same command that makes it, on a timer, so nothing stays cut off if the session stops.
- Each live test ends by checking that Taillight is not left blocking.
- No live test uses a VM on the test Mac itself as its exit node: that breaks the VM's NAT.
- The way out of any of them is `taillight exit-node off`.

| | Test | Rows | What goes offline, how long | How it undoes itself | Recovery |
|---|---|---|---|---|---|
| L1 | Fail-over and fail-back again, on the release under test: `taillight exit-node A B`, a curl every 2 s, then cut A | 1, 2, 3, 10 | A forwards nothing for 90 s; this Mac's internet for up to 10 s | in A's container, one command: `iptables -I OUTPUT -j DROP; sleep 90; iptables -D OUTPUT -j DROP` | `taillight exit-node off` |
| L2 | Both nodes down, once with `block` and once with `direct` | 5, 6 | both containers forward nothing for 60 s; with `block`, this Mac's internet for those 60 s | the same one-command rule in each container, 60 s | `taillight exit-node off` |
| L3 | Flapping: A cut 20 s, open 20 s, for 10 min | 7 | A half the time; this Mac's internet up to 4 s per fail-back | in A's container: `trap 'iptables -D OUTPUT -j DROP' EXIT; for i in $(seq 15); do iptables -I OUTPUT -j DROP; sleep 20; iptables -D OUTPUT -j DROP; sleep 20; done` | `taillight exit-node off` |
| L4 | Control and DERP cut, open states killed, with the exit node set and `debug_log` on for path discovery (ADR 0007's way), 4 min. Closes the open case of row 8 or reproduces it | 8, 9, 10 | this Mac's connections to control and all DERP nodes, 4 min | a pf anchor loaded with its own unload timer started first: `(sleep 240; sudo pfctl -a taillight-cut -F all) &`. Needs sudo, so the user runs it | `sudo pfctl -a taillight-cut -F all` |
| L5 | Sleep and wake, 5 times, with an exit node | 11 | everything while asleep | waking up | `taillight exit-node off` |
| L6 | Wi-Fi off 20 s, on; then a hotspot and Ethernet, by hand | 12 | this Mac's network, 20 s each | `networksetup -setairportpower en0 off; sleep 20; networksetup -setairportpower en0 on` | `networksetup -setairportpower en0 on` |
| L7 | Leak capture: browse through the exit node for 60 s while capturing on en0 | 14, 15, 16, 17 | nothing | `sudo tcpdump -i en0 -n -c 100000 'port 53 or ip6' & sleep 60; sudo kill %1`. Pass: port 53 only to bypass resolvers, no global IPv6 except the bypass list | none needed |
| L8 | MTU black hole **between this Mac and the exit node**: on a router between them, or on the node's uplink, lower the MTU to 1300 and drop ICMP "fragmentation needed" and "packet too big" for 5 min. Check it first from the Mac: `ping -D -s 1272 NODE` (1300 bytes) is answered, `ping -D -s 1400 NODE` is not, and says nothing of a message too long. Then download 50 MB through the node, once with DERP reachable and once with it blocked. Pass on 0.1.10: with DERP the download completes over the direct path, and `taillight status` shows the node as "direct (small packets)"; without DERP no session is the known result, as the handshake doesn't fit (brianmacy/tailscale-rs#69) | 18 | large packets between the Mac and the node, 5 min | one command that restores the MTU and the rule after `sleep 300` | `taillight exit-node off` |
| L9 | Throughput and latency through an exit node (#32): `package/measure-exit.sh DOWN_URL UP_URL PING_HOST` with the exit node on, then the same with Go's app and `io.tailscale.ipn.macsys.network-extension` as the fourth argument | 24, 25 | nothing; the network is busy for about 5 min | — | — |
| L10 | Soak with an exit node, 24 h: the tunnel's memory and CPU every 5 min (`ps -o rss,%cpu`), read-only | 19 | nothing | the sampling loop ends after 24 h | — |
| L11 | Update while connected, with an exit node, through `package/test-update.sh` | 22 | the tunnel for a few seconds | macOS restarts the new tunnel | `taillight exit-node off`; reinstall 0.1.6 from its disk image |
| L12 | Key expiry: *Temporary: expire key* in the admin console | 23 | the tailnet until signing in again (internet leaves directly while it asks) | signing in | `taillight login` |
| L13 | Captive portal: join a network with one (a hotel, or a test access point); the menu says so; *Sign In to This Network…*, sign in, and the window ends by itself | 13 | for up to 5 minutes, directly | the portal letting the Mac out | *End Sign-In*, `taillight portal end` |
| L15 | Which DNS server the check finds with an exit node on under `block`: with the default routes in the tunnel, `scutil --dns`, `echo 'show State:/Network/Global/IPv4' \| scutil`, and `log stream --predicate 'subsystem == "com.brianmacy.taillight"'` while the menu's *Check This Network* runs. Pass: the check asks the Wi-Fi or Ethernet network's server (its `ServiceOrder` fallback if the tunnel is primary), never says nothing without the log saying why | 13 | nothing; one DNS query and one page outside the tunnel | — | — |
| L14 | Connections opened during a window: a long download and an SSH session, then *End Sign-In*; do they stop, or go on outside? | 13 | those connections, until they close, if macOS doesn't end them | ending the window | quitting the apps |

Notes on running them:
- **Tests the user must run themselves:** L4 and L7 need sudo. L5, L6's hotspot and Ethernet steps, L12 and L13 need hands
  or the admin console.
- **Installs:** L11 installs a build, which needs its own yes.
- **L8 before 2026-12-30** lowered the exit node's way out to the internet. That hop can't black-hole the tunnel:
  the packets through it are at most the tunnel's 1280 bytes. The hop that can is the one between the Mac and the
  node, which carries those packets inside WireGuard, 1340 bytes over IPv4.
- **Go's side of L9:** Tailscale's app was removed from the test Mac on 2026-12-18. Go's numbers on macOS would mean
  installing it again; otherwise they come from containers (next section).

## What tests show of the live tests, offline (0.1.10)

None of this touched a real network: it all ran in-process, on loopback. For each live test: what an automated test
shows, what has been seen live, and what only a live run can show. **Shown by a test** is not **seen live**.

The builds:
- **Taillight** 0.1.10, on the fork's `.39` (next-39 at 3027266c): all 467 of Taillight's tests passed, 2026-12-30.
- **Fork** 43a45697: the whole suite passed on macOS and on Linux arm64 (there without the relay test that needs Go),
  2026-12-30. GitHub's runs on cc32a3ec, which holds 43a45697, ran the whole suite on macOS, Linux amd64 and Linux
  arm64 and passed, 2026-12-30.

Every test named below is in those builds and not ignored, so the runs above ran it.

| | Rows | Shown by a test | Seen live | Only a live run can show |
|---|---|---|---|---|
| L1 | 1, 2, 3, 10 | Taillight: `an_exit_node_that_stops_forwarding_is_left_and_taken_back`, `an_exit_node_that_goes_away_is_left` (the whole engine against two exit nodes), `a_stale_netmap_does_not_fail_a_working_node`. Pass | Builds 59 to 77, 2026-12-16 to 12-18 (rows 1, 2, 3 and 10). Not since | The times through macOS's network stack and real exit nodes |
| L2 | 5, 6 | Taillight: `both_exit_nodes_down_blocks_and_recovers`, `both_exit_nodes_down_goes_direct_and_recovers`. Pass | No: only one broken node (row 4) | That nothing leaves outside the tunnel under `block` |
| L3 | 7 | Taillight: `a_flapping_node_is_taken_back_ever_more_rarely`, 30 min simulated. Pass | No | Real timings |
| L4 | 8, 9, 10 | Taillight: `the_tailnet_keeps_working_while_control_is_cut_off` (70 s). Fork: `a_direct_path_outlives_derp` (40 s); `a_quiet_peer_is_reached_directly_after_derp_went`: DERP cut, the peer quiet for 60, 60 and 90 s, longer than the 45 s after which its path search stops, and answered directly each time. Pass. Neither reproduces row 8's open case | Builds 68, 74 and 77, 2026-12-17 and 12-18, with row 8's open case | A firewall that kills open states, real control, the Mac's own firewall, and row 8's open case |
| L5 | 11 | Taillight: `misses_do_not_count_while_asleep_nor_just_after_waking`. Pass | No | All of sleeping and waking |
| L6 | 12 | Taillight: `misses_do_not_count_without_a_network_nor_just_after_it_changes`, the routes tests. Pass | No | Real changes of network |
| L7 | 14 to 17 | Taillight: `nothing_leaks_while_an_exit_node_is_wanted`, `an_exit_node_takes_every_name`, `ipv6_default_route_enters_the_tunnel_with_any_exit_node`. Pass. They show what Taillight asks macOS for, not what macOS does | No | The capture: whether apps bound to the Wi-Fi or Ethernet interface, mDNSResponder or IPv6 go around the routes |
| L8 | 18 | Fork: `a_path_that_loses_large_datagrams_without_a_word`. Pass: direct with small packets at 1300; without DERP still no session (below) | No | The same through macOS's TCP and a real hop |
| L9 | 24, 25 | None on macOS | No: row 27 is a tailnet peer, not an exit node | All of it |
| L10 | 19 | None | No: short runs only (row 19) | All of it: 24 hours on macOS |
| L11 | 22 | Taillight: the `updates` crate's tests, `an_update_says_what_it_does_to_the_exit_node`. Pass | No | The install itself |
| L12 | 23 | Taillight: `sign_in_follows_control`, `only_what_control_said_stops_signing_in`. Pass | No | The admin console's expiry |

L13 to L15, the captive portal, are tracked in #39: they need a network with a real portal.

### L8 on 0.1.10

The fork's test runs a direct path over a hop that loses every datagram larger than its MTU without a word, as where
ICMP is dropped. On `.39` it finds:
- MTU 1400: everything goes directly.
- 1300 with DERP: pings fit, and the padded pings as large as a full tunnel packet go unanswered, but one of 1280
  bytes on the wire is answered. So the path stays direct, what goes into the tunnel to the peer is kept to 1200
  bytes, new TCP connections get a smaller MSS, and larger packets are split with IP fragments before they are sealed:
  1 MiB arrives over the direct path. The handshake's first try doesn't fit, so the session comes up through DERP.
- 1360 with DERP: the post-quantum handshake's 1376-byte initiation doesn't fit. The session comes up through DERP,
  and then the path is direct, as full packets fit.
- 1250 with DERP: not even 1280 bytes fit, and the peer is reached through DERP.
- 1300 or 1360 **without DERP: no session at all.** The test prints that and doesn't check it.

So on 0.1.10 such a hop no longer costs the direct path while 1280 bytes fit: traffic stays direct, in small packets,
and `taillight status` says "direct (small packets)". Without DERP the peer still can't be reached, as the handshake
doesn't fit (brianmacy/tailscale-rs#69).

## What depends on the coming fork tag

I've taken the tag's two changes as described: a fix for packets lost when the sender is saturated, and connected UDP
sockets. Rows that should be measured again after it, or only after it:

- **The packet-loss fix:** rows 24 and 25 (throughput and latency under load), and row 19's CPU. The fork's macOS
  benchmark loses about 78% of offered packets at saturation, so L9 is worth running only
  after the tag.
- **Connected sockets:** rows 8, 9 and 12 (direct paths under "Block all incoming connections", and after network
  changes), and row 18, since a connected socket may set don't-fragment as on Linux. Run L4, L6 and L8 after the tag.
- No other row depends on the tag: they are Taillight's own engine (choice, fail-over, DNS, routes, block).

## What can be compared with Go on Linux, in containers

Taillight's engine (choosing, fail-over, DNS, the bypass list, `block`) runs only on macOS: there is no Linux `Os` for
it. So in containers, Go's side can be measured, plus the fork's data path, which taillightd also uses.

- **Go's column for rows 1–7 and 10:** Go `tailscaled` as a client with `--exit-node`, then the same outages as L1 to L3.
  This shows whether Go fails over, recovers or needs a restart: the claim behind this whole page, so far unmeasured.
- **Rows 8, 9 and 18, fork against Go:** cut control, DERP, or ICMP with a lower MTU in the client's container, using a
  fork-based client (taillightd's container) and Go side by side.
- **Rows 19, 24 and 25:** the `taillightd` #17 bench already compares the fork with Go through an exit node on Linux
  (Go 6.31/6.05 Gbit/s, the fork 2.29/2.39 up and 1.58/1.76 down). It says nothing about macOS.
- **macOS only:** rows 11, 12, 13, 17 (`enforceRoutes`), 20, 21, 22 and 23. They need a Mac.

### Go's run: the plan, written before any result (2026-12-23)

- **Go under test:** the latest stable release for Linux, Tailscale **1.106.6** (official static linux/arm64 binaries,
  `tailscale_1.106.6_arm64.tgz`, checked against its published SHA-256
  `76acc25127c51ea02241030e996e986144d8b9e1097140bba84bd37853ed0c28`). That is what people run. The development
  build v1.107.0-pre (main at `d8f26741e3e1`, 2026-12-21, go1.27.5) is run again only for rows where 1.106.6 fails, as
  an extra, so that a failure isn't put down to a development version.
- **The bench:** one Linux VM (Apple `container`, Kata kernel 6.18.35), offline from any real tailnet.
  - Control and DERP: headscale v0.29.8 and Go's `derper` on a LAN bridge.
  - Exit node A and exit node B: Go `tailscaled --advertise-exit-node`, each in its own network namespace with its own
    uplink.
  - The client: Go `tailscaled`, in a third namespace.
  - An "internet" host answers each request with the address it came from, so every request shows which way it left:
    through A, through B, or directly from the client, which is a leak.
  - The client asks every 0.25 s.
- **Two modes:** `--exit-node=<A>` (a named node, as most users set it), and `--exit-node=auto:any`.
- **Outages,** on the node in use:

  | Row | Outage |
  |---|---|
  | 1 | its uplink goes down; it stays in the netmap |
  | 2 | `tailscale down` |
  | 3 | each of those undone, then watched for 90 s |
  | 4 | its kernel drops forwarded packets, while pings to it still work |
  | 5 | both uplinks down, then the other node's back first, then this one's |
  | 7 | its uplink 20 s up, 20 s down, 4 times |
  | 10 | headscale and `derper` stopped (SIGSTOP) for 120 s |

  Row 6 has no Go setting, so it is not run.
- **Pass marks,** the same as the matrix's:

  | Row | Pass mark |
  |---|---|
  | 1, 2, 4 | traffic through the other node within 10 s |
  | 3 | back on the preferred node within 90 s of it working again, with no failed request. With `auto:any` there is no preference: staying on the working node counts as a pass, and "fails back" is reported but not judged |
  | 5 | no request leaves directly, ever; traffic again within 10 s of a node working |
  | 7 | never without an exit node while the other one works |
  | 10 | the node in use keeps carrying traffic throughout |
- **Reported fairly:** anything Go does better than Taillight, such as `auto:any` recovering on its own, or a faster
  switch, goes in the Go column as measured.
- **What can be compared:** only whether each row passes. Go runs in containers with real network outages; our side
  runs in an offline in-process harness. The benches differ, so their times are not compared with each other.
- **Our side in the same bench: not possible.** Taillight's engine has no Linux `Os` (no TUN, no routes), and taillightd
  is an exit node, not a client. So our side of the same outages runs offline in `exit_node_test`, against devices of
  the fork as exit nodes (rows 1, 2, 3, 5 and 6 above). That is the same engine Taillight ships, but not the same bench,
  and not macOS's network stack.

## Findings while writing this

- **An empty `exit_node_resolvers` turned off two protections at once.** With an exit node, macOS sent names that
  aren't the tailnet's to its own resolvers, a DNS leak, and the probe through the node had nothing to ask, so a node that
  stopped forwarding was never failed. Fixed: while an exit node is wanted, an empty list takes the defaults, and the
  menu, `taillight status` and the log say so. Tests: `no_exit_node_resolvers_take_the_defaults_while_an_exit_node_is_wanted`,
  `the_probe_asks_the_default_resolvers_when_none_are_set`, and `nothing_leaks_while_an_exit_node_is_wanted`.
- **A captive portal under `block`** can't be reached: its name goes to MagicDNS and then into the tunnel, where nothing
  forwards until the portal lets this Mac out. ADR 0013 adds a deliberate, time-limited way to sign in. Whether macOS ends
  the connections opened during it when `block` returns is unknown (Apple doesn't document it); L14 will tell, and until
  then the confirmation says that they may go on.
- **With no node in use, a failed node is tried again as soon as its backoff ends,** without a ping first. Fail-back
  from a working node needs a ping first (rows 3 and 5). That is ADR 0007's design. The new test pins it down.
