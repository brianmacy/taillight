# ADR 0013: Captive portals while an exit node is wanted

- **Status:** decided 2026-12-23. Row 13 of the [acceptance matrix](../exit-node-acceptance.md).

## The problem

A hotel, train or airport network lets nothing out until someone signs in on its web page, the portal. With an exit node
wanted:

- **The exit node can't be reached,** because the portal also stops the WireGuard packets. With `block` (the default),
  nothing gets out, as designed.
- **The portal can't be reached either.** Every name goes to MagicDNS and then through the exit node. Bypassing an
  address doesn't change where its name is resolved ([ADR 0003](0003-bypass-list.md)). So macOS's own check can't even
  resolve `captive.apple.com`, although that host is in Apple's `17.0.0.0/8`, which is on the default bypass list. As a
  result, macOS never shows its sign-in window. The way out today is `taillight exit-node off`, and nothing tells the user.
- **Go's client** detects captive portals and warns (from reading Go's code; not measured). With an exit node set, it
  blackholes just the same, and its only way to sign in is to turn the exit node off.

The aim is to notice the portal, say so plainly, and give a deliberate way to sign in that ends by itself.

## Decision

### What may leave outside the tunnel, and when

- **Without a click,** only the check below, and only to addresses that the tunnel's routes already leave outside: the
  bypass list as applied, `local` included. The network's DNS server is usually on a local network; Apple's page is in
  `17.0.0.0/8`, on the default list.
- **With the user's click,** the check (when its address isn't on the list) or the sign-in window.
- **Nothing else.** In particular, no automatic window, and no address that the network names.

### Detect

- **When it checks:** while an exit node is wanted and none of them works: at once after the Mac's networks change, then
  every 30 s.
- **The check:** the tunnel extension fetches `http://captive.apple.com/hotspot-detect.html` with a 3 s timeout, and
  reads at most 64 KiB of the reply.
  - **The name:** resolved by the network's own DNS server, which the tunnel reads from macOS's settings
    (`State:/Network/Service/<id>/DNS`) for the primary network service. With the default routes in the tunnel macOS
    may name the tunnel itself as primary, so then the first service in the user's order
    (`Setup:/Network/Global/IPv4`'s `ServiceOrder`) that is up on an interface other than a VPN's (`utun`, `ipsec`, `ppp`), for IPv4 or IPv6,
    and has DNS servers, is taken instead. If none is found the tunnel logs it and checks nothing. The server and the
    answer must both be outside the tunnel's routes. The service's servers outside the routes are asked in turn, each for up
    to `CHECK_TIMEOUT` with the query sent again halfway, so that one server down or one lost packet doesn't hide a portal
    (2026-12-23; before, only the first was asked, once).
  - **The fetch:** goes outside the tunnel, as the bypass list's traffic does. What has arrived when the time is up
    counts: a portal that answers but keeps the connection open is still a portal; no bytes at all is no answer.
  - **Time:** each step has `CHECK_TIMEOUT`, 3 s; a check during a window also ends at the window's end, so `block`
    comes back on time whatever the network does.
- **The results:**
  - **Portal:** any reply other than Apple's `Success` page, such as a redirect or other HTML.
  - **No portal:** Apple's page as expected. The internet is open, so the exit node's failure is something else, and
    nothing changes.
  - **Nothing can be said:** no answer, or an answer outside the bypass list. Nothing changes.
- **If the user took Apple's ranges off the bypass list,** nothing is resolved or fetched outside the tunnel by itself.
  The menu says "No internet through the exit node. This network may want a sign-in", and offers *Check This Network*.
  That click runs the same check once, as a task of its own: the request is answered at once, so that a stop or a
  restart of the engine never waits for the network, and the status says how it went (`portal_check`: checking,
  portal, open, no answer). The app waits on the status for up to 10 s.
- **A private answer is a portal.** Apple's host is never on a private, link-local, CGNAT, loopback or documentation
  address. An answer there is the network's own, as portals give, so it counts as a portal and is never connected to:
  a hostile network can't point the check at a device of its LAN.
- **The reply is untrusted input.** It is read only to tell Apple's page from anything else. The size and time limits
  above hold, nothing in it is parsed beyond that, and a redirect's address is neither followed, kept nor shown.
- **What the check reveals:** to the network, that this Mac fetched Apple's portal page, which macOS itself does on every
  network. No app's traffic goes with it.
- **Company setting:** `captive_portal_check: false` turns it off, click included ([ADR 0010](0010-company-defaults.md)).

### Tell

- **Status:** new fields, each with a default, so a reader of the version before skips them (n-1,
  [ADR 0011](0011-message-versions.md)):
  - `captive_portal`: `found`, `maybe` (the check may not run by itself), or none;
  - `portal_window_left`: the seconds left of an open window;
  - `portal_window_forbidden`: whether a company forbids the window.
- **Menu:** "This network wants a sign-in", with *Sign In to This Network…* first, above *Turn Off Exit Node*.
- **Notification Center:** once per network.
- **`taillight status`:** the same line. `taillight portal check`, `taillight portal sign-in` (it asks the same question)
  and `taillight portal end` do what the menu does.
- **The log:** the detection, and its outcome.

### Sign in: a time-limited window

*Sign In to This Network…*, or `taillight portal`, first asks for confirmation:

> Everything on this Mac goes out directly, not through the exit node, for up to 5 minutes, so that you can sign in.
> This network can see what you load meanwhile and can choose what the page shows. Connections opened meanwhile may go
> on outside the exit node until they close.

The last sentence goes once the live test below shows that macOS ends them.

- **What changes:** the tunnel's settings are those of `direct`:
  - the default routes leave the tunnel;
  - DNS goes back to the network's servers for every name except the tailnet's.

  The tailnet itself stays up.
- **Opening the page:** the app opens only `http://captive.apple.com/` in the default browser. The portal redirects
  that, as any network can. Taillight never opens or shows an address the network gave it.
- **When it ends,** at the first of:
  1. the check sees Apple's page, so the portal has let this Mac out (checked every 5 s during the window);
  2. 5 minutes;
  3. the user's *End Sign-In*;
  4. the app quits, however AppKit quits it (its `willTerminate` notification). If the app crashes, the time limit
     still ends the window;
  5. the tunnel stops or restarts, or its engine breaks: what stands in for it (`Held`) and the engine that takes over
     start without a window and apply `block` from the settings. Only if macOS refused those settings would the
     window's routes stay, and the status would then say that nothing blocks;
  6. the Mac goes to sleep;
  7. the Mac's networks change.

  Then `block` and the exit node come back at once: `block` is applied as the window ends, without waiting for the
  routes' refresh, which may fail or wait on control (#48). **Block always wins.**
- **Never remembered:** a window lives only in the running tunnel's memory. It isn't saved anywhere, so a restarted
  tunnel starts without one.
- **No extension:** another 5 minutes needs a new window, with a new confirmation. Asking while one is open leaves
  its end where it is.
- **Without a portal found:** a window still opens, as the check can miss a portal, but such windows take at most 10
  minutes of any 30 together (`UNCONFIRMED_TIME`, `UNCONFIRMED_SPAN`), so that asking again and again can't keep
  `block` off (#38). A window gets only what is left of the 10 minutes, and opens only with a minute left at least. Every
  window, with a portal found or not, also counts against a second limit, a generous one: 30 minutes of any 60
  (`FOUND_TIME`, `FOUND_SPAN`), for portals that ask again after a while and sign-ins that take a few tries, while a
  network that only answers as a portal can't keep `block` off for good (#44). A window on a portal the last check
  found counts against that limit only. The two limits don't add up: after 30 minutes of windows on a portal, a change
  of networks, which forgets the portal, gets no more (#48). A portal that the check sees while a
  window is open counts as found. What was found is for one network: when the Mac's networks change, it starts again,
  so a window on the next network's portal isn't refused for want of the last one's (#40). The 10 minutes count across
  networks (#44): changing networks again and again, which code running as the user can do, doesn't keep `block` off
  either. A window that a change of networks cut short takes only the time it was open, so a flaky network at a
  portal, as on a train whose Wi-Fi drops every minute, still gets the next one. Each window takes 30 seconds of its
  limit at least (`LEAST_TAKEN`), so windows opened and ended in a loop can't grow the list the limits keep (#44). A check by itself that was still running when the
  networks changed, or when its window opened or ended, counts for nothing. The check the user asks for counts while
  the network is the same, whatever the window did meanwhile, as a user at a portal asks for one and then signs in; a
  change of networks clears its answer, and its result from before is dropped.
- **How it shows while open:**
  - **Icon and menu:** the icon shows *Direct*, and the menu says "Signing in to this network: 4:12 left" with
    *End Sign-In*.
  - **Status:** `blocking` is false, and `portal_window_left` gives the seconds left.
  - **Log:** one line at the start and one at the end.
- **Never automatic:** a window opens only on the user's click or command, never because a portal was seen.
- **Company setting:** allowed by default; a company can forbid it with `captive_portal_window: false`. Then the menu
  still says that the network wants a sign-in, and offers only *Turn Off Exit Node*. Unlike other company defaults, a
  company's `false` for either switch binds: the user's own file can't turn it back on.

### Connections opened during the window

This is the real leak, and what happens to them is **not known yet**:

- **When the window ends,** the tunnel applies the `block` settings again: the default routes are back in the tunnel,
  under `enforceRoutes` ([ADR 0007](0007-exit-node-failover.md)).
- **A connection whose packets then follow the routes** enters the tunnel with the Wi-Fi address as its source. The
  exit node's WireGuard accepts only this Mac's tailnet addresses as a source, so it drops them. The connection stalls
  and ends, and nothing leaks.
- **A connection pinned to the Wi-Fi interface** may go on outside, as Network.framework connections keep their path.
- **Apple's documentation doesn't say which happens.** A developer report says applying settings with `enforceRoutes`
  ends ("defuncts") connected sockets. That would end these connections, but it is unconfirmed and was unreadable
  here (rate-limited).
- **So this is a live test (L14):** during a window, open a long download and an SSH session, end the window, and
  watch whether they stop. Until it passes, the confirmation says that such connections may go on.

## Tests to write

- **Detection, pure, from canned answers:**
  - redirect, other HTML, Apple's `Success` page, a reply over 64 KiB, timeout;
  - an answer outside the bypass list;
  - it runs only in the cases above, and runs nothing outside the tunnel without the bypass list or a click.
- **The window, in the engine harness:**
  - `direct` settings while open;
  - back to `block` on a passed check, the time limit, *End Sign-In*, sleep, a network change and stop;
  - never opened without the request, and never restored after a restart;
  - the status fields and the company switches.
- **Live:**
  - L13: a real portal, or a test access point with one;
  - L14: connections opened during a window.

## Not chosen

- **Turning the exit node off for the user:** that leaves it off, and the user may not notice for days.
- **Opening the portal's own address:** the network chooses it, so a hostile network could send the user anywhere.
  `captive.apple.com` is a fixed address, and the redirect is the network's, visibly.
- **Letting only `captive.apple.com` out, by name:** a portal page is rarely there. It would also need DNS-learned routes
  ([ADR 0003](0003-bypass-list.md), Limits).
- **Detecting from macOS's own Captive Network Assistant:** under `block` it can't resolve its name, so it never fires.
  Its state isn't available to a system extension either.
