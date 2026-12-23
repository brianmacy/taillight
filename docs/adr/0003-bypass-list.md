# ADR 0003: The bypass list

- **Status:** decided 2026-12-16.

## Decision

While an exit node is on, traffic to the addresses on the **bypass list** goes out directly, not through the exit node. The list
holds IPv4 and IPv6 CIDRs and the word `local`. It is edited in the app or with the CLI. These are the defaults; `settings.yaml` holds
what the user changed, and a company can set its own defaults ([ADR 0010](0010-company-defaults.md)).

```yaml
# config/defaults.yaml
exit_nodes: []           # names or tailnet addresses, tried in order; auto for any other; ADR 0007
when_no_exit_node: block # block or direct, while none of them is healthy
auto_switch: when_idle   # when_idle or never: auto moves to a clearly better node
accept_routes: true      # use other devices' subnet routes
accept_dns: true         # use the tailnet's DNS settings and MagicDNS
bypass:                  # goes directly while an exit node is on
  - local                # the networks this Mac is on, as "Allow local network access"
  - 17.0.0.0/8           # Apple
  - 2620:149::/32        # Apple
  - 2a01:b740::/32       # Apple
  - 2403:300::/32        # Apple
```

The four Apple ranges were checked with `whois` on 2026-12-16 (`APPLE-WWNET`, `APPLE-INTERNET`, `APPLE-SG`). They are the defaults
for a new install, and can be removed like any other line.

## How it works

The tunnel tells macOS which routes enter it (`includedRoutes`) and which do not (`excludedRoutes`), for IPv4 and IPv6 separately.

| | Included | Excluded |
|---|---|---|
| No exit node | the tailnet (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), and accepted subnet routes | nothing. The list does nothing, because everything else goes directly anyway |
| An exit node | the above, plus `0.0.0.0/0` and `::/0` | the bypass list, minus the tailnet and minus accepted subnet routes |

- **The tailnet always wins.** We subtract the tailnet's ranges and the subnet routes from each bypass entry ourselves, so the excluded
  routes never overlap an included route other than the default. We do not depend on how macOS ranks two overlapping routes.
- **`local`** means the networks of this Mac's interfaces other than the tunnel, read from the system, plus the link-local ranges
  `169.254.0.0/16` and `fe80::/10`. It is set again whenever the networks change. Without `local`, the printer and the router are
  reached through the exit node, which usually fails, as in the official app with "Allow local network access" off.
  Only the private parts of those networks count: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, and
  `198.18.0.0/15`, which containers use. A network tells this Mac itself how large it is, so one that claims
  addresses of the internet would otherwise pull their traffic and DNS out of the exit node. In a network with
  public addresses, put its range on the list to reach its devices directly.

  Accepted limits (brianmacy/taillight#12):
  - A network that claims all of `10.0.0.0/8` gets all of it. Such networks exist, in companies above all, and a smallest
    size would cut their users off from devices beside them. None of these addresses are on the internet, so no internet
    traffic or public resolver leaves the exit node this way, and subnet routes of the tailnet inside the range still win.
    Who wants none of it takes `local` off the list.
  - A network with public addresses, IPv4 or IPv6, or with those of `100.64.0.0/10`, is not local. Nothing tells its claim
    from a hostile one: even a single `/64` could hold the resolver.
- **IPv6 never leaks.** With an exit node on, `::/0` always enters the tunnel, also when the exit node offers no IPv6. Such packets
  are then dropped in the tunnel, not sent directly. Only IPv6 entries on the bypass list go directly.
- **DNS is not affected.** Names are resolved as the [DNS settings](0002-parity.md) say, also for bypassed addresses. A name of
  Apple's is resolved through the exit node, and its answer then goes directly if it is in `17.0.0.0/8`.

## Rules for entries

| Entry | Result |
|---|---|
| a CIDR, IPv4 or IPv6, also a single address (`/32`, `/128`) | accepted. Host bits are cleared: `17.1.2.3/8` becomes `17.0.0.0/8`, and the app says so |
| `local` | accepted, once |
| `0.0.0.0/0`, `::/0` | refused: it would switch the exit node off for that family. Turn the exit node off instead |
| inside the tailnet's ranges | refused: the tailnet cannot be bypassed |
| overlapping an accepted subnet route | accepted, and the app shows that the subnet route wins for the overlap |
| anything else, or more than 256 entries | refused with the line number. 256 keeps the route table small; Apple documents no limit |

A file with an invalid entry is not used at all. The tunnel keeps the last valid list and the app shows the error. Half a list
could send traffic out that the owner meant to keep in, or the other way round.

## Editing

- **App:** *Settings → Exit Nodes → Skip the Exit Node* shows the list; each entry is edited in place and checked when it is entered.
- **CLI:** `taillight bypass list`, `taillight bypass add 17.0.0.0/8`, `taillight bypass remove 17.0.0.0/8`.
- **The file** (`~/Library/Application Support/Taillight/settings.yaml`) may be edited by hand. The app reads it again at start, and
  with `taillight bypass reload`.
- Every change is written to the YAML file in one step (a new file, then renamed), then into the VPN configuration, then sent to
  the tunnel, which sets its routes again. Connections already open are not interrupted.

## Limits

- **Only addresses, not names.** Apple also serves from other companies' networks, which then go through the exit node. Routing by
  domain name needs routes learned from DNS answers, as Tailscale's app connectors do. Not now.
- **Bypassed traffic shows this Mac's own public address**, which is the point, but also to the sites on the list.

## Not chosen

- **Bypass in the engine** (sending such packets out of a socket of our own): it would need NAT for whole connections. macOS
  already does this right with excluded routes.
- **A list per exit node:** one list is what was asked for. It can become a map later without changing the file's meaning.
