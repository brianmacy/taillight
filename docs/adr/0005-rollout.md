# ADR 0005: MacBook first, the mini last

- **Status:** decided 2026-12-16.

## Decision

1. **The MacBook first.** Taillight is installed next to Tailscale's app, which stays installed and is never changed by us.
2. **One of the two is connected at a time.** Both route `100.64.0.0/10`. To try Taillight, the owner turns Tailscale's app off in
   its menu, then Taillight on. To go back, the other way round. Taillight is a new device in the tailnet, with its own name and
   address; the owner's devices and rules reach it as the same user.
3. **The switch happens when phase 8's checks pass,** then a soak of 7 days of daily use.
4. **The mini keeps Tailscale's app until the MacBook's soak has passed,** and then switches only with the owner's yes, through
   the main session, with the safety net below. The tailnet is the mini's only way in.

## What the soak checks (MacBook, 7 days)

| Check | Pass |
|---|---|
| Sleep and wake, 20 times or more over the week | peers answer within 10 s of wake |
| Home ↔ phone hotspot ↔ home | peers answer within 10 s; no global stall when another peer is blocked |
| Restart, and one automatic macOS update if one comes | connected before the owner logs in, or right after, without a click |
| Exit node on, bypass list as default | `route -n get 17.253.144.10` names Wi-Fi or Ethernet, not the tunnel; a site that shows the public address shows the exit node's; IPv6 that is not on the list never leaves directly |
| MagicDNS and split DNS | short names and full names of devices resolve; a split-DNS domain goes to its server |
| Porthole's viewer | finds the mini and connects, using `taillight status --json` |
| The node | no hang: every peer update is handled (the log shows it), at least one sleep with 100+ changes from control |
| Tailnet Lock | the admin page shows it is off; with it on, Taillight checks signatures since `.27` ([ADR 0004](0004-fixes-and-security.md#tailnet-lock)), not yet tried on a real tailnet |

Any failure goes back to Tailscale's app on the MacBook, a fix, and the soak starts again.

**Started 2026-12-18 14:44 ET** on build 79, after the restart test. Tailscale's app was removed from the MacBook that day
(its extension uninstalled at that restart), so Taillight is its only client; going back now means reinstalling Tailscale's
app. The soak ends 2026-12-25 14:44 ET at the earliest.

## The mini's safety net

- **Porthole's host on the mini has its own Tailscale node** (`rdd`, [Porthole ADR 0003](https://github.com/brianmacy/porthole/blob/main/docs/adr/0003-tailscale-node-in-the-host.md)).
  It does not use the Mac's VPN. If Taillight fails on the mini, Porthole and its SSH still reach it. This is what makes the switch
  acceptable at all.
- **Before the switch:** check that connecting at boot works with nobody logged in on the MacBook (the mini is headless and may sit
  at the login window after an update). If it doesn't, the mini does not switch.
- **A fallback job:** a `launchd` agent on the mini that, if Taillight has not been connected for 5 minutes, turns Taillight off and
  Tailscale's app on (`scutil --nc` by service name). It is tried on the MacBook first.
- The mini's switch is planned with the owner; nothing is done on the mini without the yes for that step.

## Not chosen

- **Both connected at once** with different routes: the tailnet's addresses are the same for both, and DNS for the tailnet would
  conflict. No gain worth the confusion.
- **The mini first,** because it is always on: it is the one Mac that cannot be reached when the tunnel breaks.
