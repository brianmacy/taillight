# Changelog

What changed for users, newest first. Earlier versions are described in their release commits.

## 0.1.13

- At the end of a window to sign in to a portal, also one ended by a change of network, `block` comes back at once,
  also when the tunnel can't refresh its routes then; before, traffic went on directly until a refresh succeeded (#48).
- Windows to sign in with no portal found count against the 30 minutes of any hour too, so `block` is off at most that
  long; before, a change of network could add another 10 minutes of every 30 (#48).
- A file sent with a name that holds a character that isn't drawn but changes how the name reads, such as a right-to-left
  override (U+202E) that makes an app's name look like a PDF's, is refused. Names in right-to-left scripts, and emoji
  made with joiners, still arrive (#48).
- Names under `ts.net` that MagicDNS doesn't know are asked of the Mac's DNS servers only on their own network
  interface, as Tailscale's own client does: beside another VPN they go into it or nowhere. A DNS server on the Mac
  itself, such as 127.0.0.1, is asked as before. A DNS proxy, as an app may set one up, counts as encrypted DNS, so
  those names are no longer asked past it in the clear (#48).
- `auto` no longer takes a device shared in from another tailnet, unless Tailscale marks it as a suggested exit node:
  all traffic would go through somebody else's device you never chose. Named, it is still used, and with only such a
  device the menu says why none is used (#48).
- The fork's 0.8.0+brianmacy.42. A device of your tailnet can no longer stop receiving files and DNS over TCP with a
  long transfer, nor have this Mac send empty packets in a loop (fork #80, #81), and ICMP errors are taken only from the
  device that the traffic went to (fork #82). When the part of the tunnel that moves packets fails, the tunnel now always
  ends, so that it is started again; now and then it went on without traffic (fork #87).

## 0.1.12

- Where a profile or app has this Mac ask DNS over HTTPS or TLS, names under `ts.net` that MagicDNS doesn't know, such
  as Funnel addresses, go to that resolver, no longer to the network's DNS servers in the clear; devices shared from
  other tailnets still resolve here (#46).
- Windows to sign in to a network found to be a captive portal take at most 30 minutes of any hour, and every window
  takes at least 30 seconds of its limit (#44).
- When receiving files stops by itself, it starts again after a pause that grows each time, at most 6 times in 10
  minutes, and a start that fails is tried again (#45).
- The fork's 0.8.0+brianmacy.41. One packet that the system refuses to send no longer moves a peer off its direct route
  (fork #78), Tailscale hears of this Mac's addresses with each new connection (fork #79), and the tunnel announces
  capability version 154, from which on Tailscale may leave the route for `ts.net` to it (#43).

## 0.1.11

- A device of your tailnet could stop part of the tunnel with one packet: receiving files and answering DNS queries over
  TCP. It took a TCP connection to this Mac's Taillight, in versions 0.1.8 to 0.1.10 (fork #72).
- A device of your tailnet can no longer have this machine send large packets to addresses of its choice (fork #73).
- When the system refuses to send on a direct route, as without a route or behind a firewall, the traffic takes another
  way at once, no longer only after 6.5 s (fork #68).
- The fork's 0.8.0+brianmacy.40.
- When the app says that updates don't install by themselves, as it does when it quits, and the tunnel can't pass that on
  to control at once, the tunnel tries again at its next refresh. Before, control could keep hearing yes (#44).
- Control is told that this Mac's keys are kept encrypted only where they are in the data protection keychain. The tunnel
  gets the System keychain, which a key on the same disk unlocks, so control is now told no: a posture rule on
  `node:tsStateEncrypted` no longer lets this Mac in for it (#44).
- Control's messages reach the menu and `taillight status` without the invisible characters that change how text reads,
  such as a right-to-left override, and a link with one is not shown (#44).
- Taildrop comes back by itself when a fault ends the tunnel's own TCP/IP stack for it, as one crafted packet from a
  peer could (fork #72), on the same port. Before, files were no longer taken until the tunnel reconnected (#45).
- Names under `ts.net` that MagicDNS doesn't know go where this Mac's own resolving sends them: with another VPN that
  has the Mac's default, to its resolvers, rather than past it to the local network's. If that VPN has none, `ts.net`
  is left out (#46).
- When an exit node is turned on, the `ts.net` route to the Mac's resolvers is gone before macOS gets the exit node's
  routes, so that no such name leaves outside the tunnel meanwhile (#46).
- Windows to sign in to a network's portal that the check didn't find may take 10 minutes of any 30 together, across
  changes of network, rather than one window per 30 minutes on each network. Changing networks again and again no
  longer keeps blocking off, and a window cut short by a flaky network takes only the time it was open (#44).

## 0.1.10

- On a direct route that drops large packets without saying so, as behind PPPoE, another VPN or a tunnel that lowers
  the MTU, a transfer no longer stands still while small packets still pass: the route stays direct, with what goes
  to that device kept small, rather than going through a relay (fork #69). `taillight status` shows such a device as
  "direct (small packets)". The status message has a new `small_packets` field for it, which an older app ignores and
  an older tunnel doesn't send.
- Devices shared from other tailnets resolve by name: where the tailnet's domain is under `ts.net` and Tailscale's
  server sends no route for `ts.net` itself, names under it go to MagicDNS, and those it doesn't know to the network's
  own resolvers, as Tailscale's own client does (#43).
- Stopping the tunnel no longer logs panics and errors from parts that have already ended. One line about a closing
  relay connection can still appear (fork #71).
- A stopped tunnel no longer keeps part of its memory until Taillight quits. The tunnel starts anew for each
  connection, so this used to add up over a long session.
- The fork's 0.8.0+brianmacy.39.

Known limit: where even the handshake's first packet doesn't fit on the direct route and Tailscale's relays can't be
reached, no connection to the device comes up (fork #69).

## 0.1.9

- *Quit Taillight*, ⌘Q, and *Quit* in the Dock or the app switcher stop Taillight, the tunnel included, and the Mac has its normal connection again, also with an
  exit node in use or the internet blocked. Opening Taillight again connects, if quitting is what disconnected it;
  with *Open at Login* on, that is at the next login. Logging out, restarting, shutting down, updates and crashes
  leave the tunnel alone (#42).
- Right after Taillight starts, the first exit node is no longer given up while its connection is still being made,
  which could leave this Mac on another node, or with the internet blocked, for about a minute (#37).
- An exit node that stops working is left sooner while this Mac is busy (#37).
- Other exit nodes are asked less often whether they reach the internet, and a node that can't be asked never counts
  as broken (#34).
- The first connection to a device is made within about a second, rather than after 5 to 10 s, when the device hears
  of this Mac a moment after this Mac hears of it, or before the connection to Tailscale's relays is up (fork #63, #65).
- On a Mac whose firewall blocks all incoming connections, transfers from another device, and traffic that flows one
  way only, such as a stream, no longer stop for several seconds (fork #67).
- The fork's 0.8.0+brianmacy.38, and fixes to the tests.

Known limit: on a direct route that drops large packets without saying so, a transfer can stand still while small
packets still pass (fork #69).

## 0.1.8

- Faster file transfers with Taildrop, above all with devices far away (#36).
- An exit node that is gone may be left sooner: Taillight moves to the next one as soon as the tunnel itself says the
  node has gone quiet. With auto, exit nodes that are about as fast are ordered by how near they are (#34).
- Connections through a peer relay work, and `taillight status` and `taillight ping` say when one is used.
- What Tailscale's server says is wrong with this Mac, such as that it must sign in again, is shown under the menu's
  header and in `taillight status`, with its link if it has one.
- The admin console no longer marks this version as missing a security update: the version Taillight gives is now its
  own, not taken for an old release of Tailscale's app.
- Devices with only IPv4 or only IPv6 addresses work; Taildrop and exit node measurements still need IPv4.
- Stopping Taildrop on this Mac makes a file that is still coming fail at its sender at once, rather than hang.
- On a new network, its captive portal's sign-in gets its window at once (#40).
- A tunnel that has just started is told at once whether this copy installs updates by itself.
- The fork's 0.8.0+brianmacy.37, and fixes to the tests (#37, #41).
