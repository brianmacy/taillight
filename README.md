# Taillight

A macOS app for a Tailscale network, written in Rust on [our fork of tailscale-rs](https://github.com/brianmacy/tailscale-rs).
It is meant to replace Tailscale's own macOS app on the owner's Macs. It is not made by or affiliated with Tailscale.

**Status:** design done (2026-12-16); building phase 0 of the [plan](docs/plan.md). Nothing runs yet.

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

## Building

```bash
cargo test
```

The app bundle and its signing come in phase 2.

## Licence

Apache-2.0. The fork of tailscale-rs is BSD-3-Clause.
