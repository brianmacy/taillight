# Taillight Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use
> checkbox (`- [ ]`) syntax for tracking.

**Goal:** a Rust macOS app on the tailscale-rs fork that replaces Tailscale's app on the owner's Macs, with the fork's fixes, its
security improvements, and a bypass list for exit nodes.

**Architecture:** a Network Extension packet tunnel as a system extension runs the fork's node in packet mode; one app binary is the
menu bar app and the CLI; settings are YAML. See [ADR 0001](adr/0001-packet-tunnel-system-extension.md).

**Tech stack:** Rust 2024, the fork `tailscale`, post-quantum only (its default since `.14`), `objc2` (NetworkExtension, AppKit, ServiceManagement),
`serde` + `serde-saphyr`, `ipnet`, `tokio`, `tracing`.

**Spec:** [ADR 0001](adr/0001-packet-tunnel-system-extension.md) to [ADR 0005](adr/0005-rollout.md).

**Execution:** native (the design session implements each task itself), decided by the session under the owner's rule; the work is
mostly sequential and each phase ends with its own test.

## Global Constraints

- Rust edition 2024. `cargo fmt` and `cargo clippy --all-targets --all-features -- -D warnings` pass on every commit.
- `unsafe_code = "forbid"` in every crate except `mac-sys`; there each block has `// SAFETY:`.
- No Go, no GPL, AGPL or LGPL code or crates (`cargo deny check` with Porthole's `deny.toml` licences).
- Every tailscale-rs fork dependency is on the fork's newest `0.8.0+brianmacy.N` tag: CI's `package/check-fork-tag.sh`
  fails otherwise, so Taillight never falls behind its own fork (2026-12-21).
- CI also runs `cargo audit` (exceptions in `.cargo/audit.toml`, the same as `deny.toml`'s), `cargo vet --locked` and zizmor on
  the workflows (2026-12-22). cargo vet imports the audits of Mozilla, Google, the Bytecode Alliance, Zcash, ISRG and Embark;
  every other crate from crates.io is exempted in `supply-chain/config.toml`, and the fork's crates count as our own. A new or
  changed dependency needs `cargo vet` locally: an audit (`cargo vet certify`), or `cargo vet regenerate exemptions`.
- The fork's `ts_smoltcp` is a renamed copy of smoltcp, so advisories for smoltcp don't name it. CI's
  `package/check-upstream-advisories.sh` takes the smoltcp release from `ts_smoltcp`'s description ("smoltcp X.Y.Z ...") and
  has `cargo audit` check that release against the database it has just fetched; an advisory for it fails the check (#44,
  2026-12-31), also one that `cargo audit` counts as a warning, "unsound" or "unmaintained", which without `--deny` lets
  it pass. Besides each change, `.github/workflows/advisories.yml` runs it, `cargo deny check advisories` and `cargo audit`
  every Monday, for advisories published while the repository is quiet (#48).
- Configuration and data in YAML. No file names hardcoded outside YAML or one `const` per crate that names the default.
- Tests use real implementations, not mocks. Files end with a newline.
- Commits local, author `Brian Macy <24964308+brianmacy@users.noreply.github.com>`. No push, tag, PR, install or change on the mini
  without the owner's yes through the main session.
- No tailnet names, IP addresses of the owner's devices, keys or work details in either repository.
- The fork: one change set per branch, each off upstream `main`; gap-design's branches are not touched.

## Review Focus

1. **A bypass entry written loosely** (`17.1.2.3/8`, ` 17.0.0.0/8 `, `17/8`): cleared host bits are accepted with a notice; `17/8`
   is refused because Rust's parser and people disagree on it — Task 0.2.
2. **A bypass entry that overlaps a subnet route or the tailnet:** the tailnet and subnet routes always win — Task 0.3.
3. **A settings file broken by hand:** the last valid settings stay in force and the error names the line — Task 0.2.
4. **A crash or kill during a save:** the old file stays whole — Task 0.2.
5. **An exit node without IPv6:** `::/0` still enters the tunnel — Task 0.3.

## Phases

Each phase ends with a test that shows it works. Points marked **owner** need the owner, through the main session.

| Phase | What | Test that ends it | Needs |
|---|---|---|---|
| 0 | Workspace; `core`: settings YAML, bypass list, tunnel routes | `cargo test -p taillight-core` | |
| 1 | Fork: `packet-overlay`, `route-policy`, `status-api` | fork tests: a packet put into the overlay comes out of WireGuard to the right peer; route choice per exit node | |
| 2 | `mac-sys`, `tunnel`, `app` skeleton; packaging with entitlements; IPC messages | ad-hoc signed bundle passes `codesign --verify --deep --strict`, `plutil -lint`; IPC round trip in a unit test | |
| 3 | First light on the MacBook: sign in, reach a peer, on/off from menu and CLI | owner: Apple steps of ADR 0001, install, approvals, sign in; then `taillight status` shows peers and `ping` of a peer's tailnet address works | **owner** |
| 4 | Exit nodes and the bypass list in tunnel, menu and CLI; exit node `auto` and fail-over (ADR 0007) | the exit node and bypass rows of ADR 0005's soak table | |
| 5 | Fork `dns-config`, `exit-node-dns`; MagicDNS and split DNS in the engine | resolver tests on real sockets; names resolve on the MacBook | |
| 6 | Menu complete, start at login, connect at boot, sleep/wake, network changes; Porthole asks through `taillight-client` (decided 2026-12-16, in place of Go-format `status --json`/`whois --json`); the traffic window | Porthole's viewer finds the mini through Taillight; restart test | Done 2026-12-18 (builds 68–79) |
| 7 | Fork `login-states`, `retry-after`: sign out, approval, key expiry | fork tests on the register state machine; sign out and in on the MacBook | |
| 8 | Switch the MacBook, 7-day soak | ADR 0005's soak table | **owner**; soak started 2026-12-18 14:44 ET (build 79) |
| 9 | Fork `peerapi-taildrop`; Taildrop in app and CLI | send a file each way between the MacBook and a phone | |
| 10 | Notarized disk image, updates; the mini | ADR 0005's safety net tried on the MacBook; then the mini | **owner** |

Phases 1 and 2 do not depend on each other. Phase 3 needs both. Phase 5 needs phase 3.

---

## Phase 0: the workspace and `core`

### File structure

| File | Responsibility |
|---|---|
| `Cargo.toml` | workspace, lints, shared dependencies |
| `config/defaults.yaml` | the settings of a new install (ADR 0003's example) |
| `crates/core/Cargo.toml` | package `taillight-core` |
| `crates/core/src/lib.rs` | module list, re-exports |
| `crates/core/src/settings.rs` | `Settings`, as the tunnel gets them |
| `crates/core/src/layer.rs` | `Layer`: what the user, the company or Taillight sets; YAML load/validate/save (ADR 0010) |
| `crates/core/src/bypass.rs` | `BypassEntry`, parsing one entry |
| `crates/core/src/routes.rs` | tailnet ranges, CIDR subtraction, `tunnel_routes` |

### Task 0.1: Workspace

**Files:** create `Cargo.toml`, `.gitignore`, `crates/core/Cargo.toml`, `crates/core/src/lib.rs`, `README.md`.

- [ ] **Step 1:** workspace `Cargo.toml` with `resolver = "3"`, `members = ["crates/*"]`, `[workspace.package]` edition 2024,
  version `0.1.0`, license `Apache-2.0`, `publish = false`; lints as Porthole's (`missing_docs = "warn"`, `unsafe_code = "forbid"`,
  `unsafe_op_in_unsafe_fn = "deny"`, clippy `undocumented_unsafe_blocks = "deny"`).
- [ ] **Step 2:** `crates/core` with `ipnet` (serde feature), `serde`, `serde-saphyr`, `thiserror`; dev: `tempfile`.
- [ ] **Step 3:** `cargo build && cargo clippy --all-targets --all-features -- -D warnings` → no output but `Finished`.
- [ ] **Step 4:** commit "Start the workspace".

### Task 0.2: Settings and bypass entries

**Interfaces — produces:**

```rust
// bypass.rs
pub enum BypassEntry { Local, Net(ipnet::IpNet) }
pub enum Notice { HostBitsCleared { written: String, used: ipnet::IpNet } }
pub enum EntryError { NotANetwork(String), WholeFamily(ipnet::IpNet), InsideTailnet(ipnet::IpNet) }
pub fn parse_entry(text: &str) -> Result<(BypassEntry, Option<Notice>), EntryError>;

// settings.rs
pub struct Settings { pub exit_node: String, pub accept_routes: bool, pub accept_dns: bool, pub bypass: Vec<BypassEntry> }
pub struct SettingsError { pub line: Option<usize>, pub kind: SettingsErrorKind }
pub enum SettingsErrorKind { Yaml(String), Entry(EntryError), DuplicateLocal, TooMany(usize) }
pub const MAX_BYPASS: usize = 256;
impl Settings {
    pub fn defaults() -> Settings;                                  // parses config/defaults.yaml (include_str!)
    pub fn from_yaml(text: &str) -> Result<(Settings, Vec<Notice>), SettingsError>;
    pub fn to_yaml(&self) -> String;
    pub fn load(path: &Path) -> Result<(Settings, Vec<Notice>), LoadError>;   // LoadError: Io | Settings
    pub fn save(&self, path: &Path) -> std::io::Result<()>;        // temp file in the same folder, fsync, rename
}
```

- [ ] **Step 1: failing tests** in `bypass.rs` and `settings.rs`:
  - `parse_entry("17.0.0.0/8")` → `Net(17.0.0.0/8)`, no notice; `" 17.0.0.0/8 "` the same (trimmed).
  - `parse_entry("17.1.2.3/8")` → `Net(17.0.0.0/8)` with `HostBitsCleared`.
  - `parse_entry("1.2.3.4")` → `Net(1.2.3.4/32)`; `parse_entry("2620:149::1")` → `/128`.
  - `parse_entry("local")` → `Local`; `"LOCAL"` → `NotANetwork`.
  - `"0.0.0.0/0"`, `"::/0"` → `WholeFamily`; `"100.100.0.0/16"`, `"fd7a:115c:a1e0::/64"`, `"100.0.0.0/8"` → `InsideTailnet`
    (overlap either way); `"17/8"`, `"apple"` → `NotANetwork`.
  - `Settings::defaults()` equals ADR 0003's example: empty exit node, both flags true, `local` and the four Apple ranges.
  - `from_yaml(defaults().to_yaml())` round-trips.
  - A file with `bypass: [local, "17.0.0.0/8", "bogus"]` on its own lines → `SettingsError { line: Some(4), Entry(NotANetwork) }`
    (1-based line of the entry).
  - Two `local` → `DuplicateLocal`; 257 entries → `TooMany(257)`; missing keys take the defaults; unknown keys are an error.
  - `save` then `load` round-trips; after `save`, no temp file is left in the folder; saving over a file whose folder is read-only
    fails and leaves the old file unchanged.
- [ ] **Step 2:** `cargo test -p taillight-core` → the new tests fail to compile.
- [ ] **Step 3:** implement. Lines come from scanning the text for each entry's position (serde-saphyr gives no spans for sequence
  items); the YAML is small.
- [ ] **Step 4:** `cargo test -p taillight-core` → pass; fmt and clippy clean.
- [ ] **Step 5:** commit "Read, check and write the settings and the bypass list".

### Task 0.3: The tunnel's routes

**Interfaces — consumes:** `BypassEntry`. **Produces:**

```rust
// routes.rs
pub const TAILNET_V4: ipnet::Ipv4Net;   // 100.64.0.0/10
pub const TAILNET_V6: ipnet::Ipv6Net;   // fd7a:115c:a1e0::/48
pub const LINK_LOCAL: [ipnet::IpNet; 2]; // 169.254.0.0/16, fe80::/10
pub fn subtract(net: ipnet::IpNet, holes: &[ipnet::IpNet]) -> Vec<ipnet::IpNet>;   // sorted, minimal
pub struct RouteInputs<'a> {
    pub exit_node: bool,
    pub subnet_routes: &'a [ipnet::IpNet],   // already filtered by accept_routes
    pub bypass: &'a [BypassEntry],
    pub local_networks: &'a [ipnet::IpNet],  // this Mac's interfaces, not the tunnel
}
pub struct Routes { pub included: Vec<ipnet::IpNet>, pub excluded: Vec<ipnet::IpNet> }
pub fn tunnel_routes(inputs: &RouteInputs) -> Routes;
```

- [ ] **Step 1: failing tests:**
  - `subtract(10.0.0.0/8, [10.1.0.0/16])` → the 8 networks `10.0.0.0/16, 10.2.0.0/15, 10.4.0.0/14, … 10.128.0.0/9`, and their union
    plus the hole is `10.0.0.0/8` again (property check over 200 random cases with a fixed seed, no new crate: a small LCG).
  - `subtract(x, [x])` → empty; `subtract(x, [])` → `[x]`; a hole outside → `[x]`; a hole larger than `x` → empty.
  - No exit node: `included` = tailnet v4, tailnet v6, subnet routes; `excluded` empty, whatever the bypass list says.
  - Exit node, bypass `[local, 17.0.0.0/8]`, local `[192.168.1.0/24]`: `included` adds `0.0.0.0/0` and `::/0`; `excluded` =
    `17.0.0.0/8`, `192.168.1.0/24`, `169.254.0.0/16`, `fe80::/10`.
  - Exit node, subnet route `17.5.0.0/16`, bypass `17.0.0.0/8`: `excluded` is `subtract(17.0.0.0/8, [17.5.0.0/16])` (8 networks),
    and `17.5.0.0/16` stays in `included`.
  - Exit node, local network `100.101.0.0/16` (a hotel that uses the shared range): it is subtracted from `excluded` too.
  - Exit node, bypass without `local`: `LINK_LOCAL` and the local networks are not excluded.
  - Output lists are sorted and without duplicates.
- [ ] **Step 2:** run → fail. **Step 3:** implement. **Step 4:** run → pass; fmt, clippy.
- [ ] **Step 5:** commit "Work out the tunnel's routes from the settings".

---

## Phase 1: the fork

Each task is a branch off `upstream/main` in `tsr-app-fork`, then merged into the local `app-next` (fork `origin/main` + ours).
Tests run with `cargo test -p <crate>` in the fork; fmt and clippy as the fork's `CONTRIBUTING.md` says.

### Task 1.1: `packet-overlay`

**Produces (fork, `src/lib.rs`):**

```rust
pub struct PacketTunnel { pub tx: PacketSender, pub rx: PacketReceiver }   // raw IPv4/IPv6 packets
impl Device { pub async fn packet_tunnel(&self) -> Result<PacketTunnel, Error>; }
impl PacketSender { pub async fn send(&self, packets: Vec<bytes::BytesMut>) -> Result<(), Error>; }
impl PacketReceiver { pub async fn recv(&mut self) -> Option<Vec<bytes::BytesMut>>; }
```

- Inbound: packets for the node's own tailnet addresses go to the packet transport once one exists, instead of the netstack.
  Outbound: what the embedder sends is routed by the overlay router as the netstack's packets are.
- `100.100.100.100/32` and `fd7a:115c:a1e0::53/128`: no route in the fork; the engine answers them (ADR 0001, phase 5).
- **Tests:** in `ts_runtime`, two runtimes joined by the data plane's in-memory underlay as the existing tests do; a UDP/IPv4 and an
  IPv6 packet sent into A's tunnel arrive at B's tunnel unchanged; a packet to an address no peer has is dropped; a packet to
  100.100.100.100 does not leave.

### Task 1.2: `route-policy`

**Produces:** `pub struct RoutePrefs { pub exit_node: Option<NodeId>, pub accept_subnet_routes: bool }`,
`Device::set_route_prefs(RoutePrefs)`, and on `NodeInfo`: `pub fn offers_exit_node(&self) -> bool` (both default routes in AllowedIPs,
as Go's `tsaddr.ContainsExitRoutes`), `pub subnet_routes: Vec<IpNet>` (primary routes minus the node's own addresses and the default
routes).

- Ported from Go's `ipn/ipnlocal` peer route selection: a peer's own addresses always; its default routes only if it is the chosen
  exit node; its other primary routes only with `accept_subnet_routes`.
- **Tests:** a netmap of three peers (one exit node, one subnet router, one plain) gives the expected outbound table for each of the
  four combinations of prefs; choosing an exit node that goes offline keeps the routes (traffic stops, as in Go, rather than leaking).

### Task 1.3: `status-api`

**Produces:** `Device::status() -> Status` with self and peers: id, name, DNS name, OS, user, addresses, online, last seen,
`offers_exit_node`, subnet routes, current path (direct address / DERP region) when `path-changes` provides it; and the login state.
Enough for `taillight status --json` in Go's field names (phase 6).

- **Tests:** status of a runtime fed a recorded netmap (the fork's existing serde test data) lists the peers with the right fields.

### Phase 1 result (2026-12-16)

Branches `packet-overlay` (`7db0f25`), `route-policy` (`d7b2d25`), `status-api` (`400bec1`) in `tsr-app-fork`, each off upstream
`0499070`, each signed off. `app-next` = fork `main` (`.9`) + the three; conflicts were additive (tests, re-exports, changelog).
The live tests (`tests/packet_tunnel.rs`, `tests/peers.rs`) are gated on `TS_RS_TEST_NET` and a reusable auth key, and have **not**
run yet: the owner has to run them with a reusable key of the tailnet; Claude never handles keys.

---

## Phase 2: the bundle, the provider, and the messages

### File structure

| File | Responsibility |
|---|---|
| `crates/core/src/ipc.rs` | `Request`, `Response` between app/CLI and tunnel, JSON |
| `crates/core/src/tunnel_settings.rs` | `TunnelSettings` (addresses, routes, DNS, MTU) from netmap facts + settings |
| `crates/mac-sys/src/tunnel.rs` | `define_class!` subclass of `NEPacketTunnelProvider` calling a Rust `TunnelHandler`; read loop and write of `NEPacketTunnelFlow` |
| `crates/mac-sys/src/network_settings.rs` | `TunnelSettings` → `NEPacketTunnelNetworkSettings` |
| `crates/mac-sys/src/vpn.rs` | app side: `NETunnelProviderManager` load, save, start, stop, `sendProviderMessage` |
| `crates/mac-sys/src/system_extension.rs` | `OSSystemExtensionRequest` activation |
| `crates/tunnel/src/main.rs` | registers the class, `NEProvider.startSystemExtensionMode`, `dispatch_main` |
| `crates/app/src/main.rs` | CLI when given a command, else the menu bar app |
| `package/build.sh`, `package/*-Info.plist`, `package/*.entitlements`, `package/signing.example.yaml` | the bundle, signed ad-hoc or with `package/signing.yaml` |

### Task 2.1: IPC messages (core)

**Produces:** `enum Request { Status, Up, Down, Login, Logout, Apply(Settings) }`, `enum Response { Status(StatusReply), Ok,
NeedsLogin(String /* URL */), Error(String) }`, `fn encode<T: Serialize>(&T) -> Vec<u8>`, `fn decode<T>(&[u8]) -> Result<T, IpcError>`;
a version field in each message; messages over 1 MiB refused.
**Tests:** round trip of each variant; a message from a newer version is refused with `IpcError::Version`; 1 MiB + 1 refused.

### Task 2.2: Tunnel settings (core)

**Produces:** `struct TunnelSettings { ipv4: Ipv4Addr, ipv6: Ipv6Addr, routes: Routes, dns: Option<DnsSettings>, mtu: u16 }`,
`fn tunnel_settings(self_addrs, &Settings, exit_node_on, subnet_routes, local_networks) -> TunnelSettings`; MTU 1280.
**Tests:** addresses carried; routes are `tunnel_routes`' result; `accept_dns: false` gives `dns: None`.

### Task 2.3: `mac-sys` provider and packet flow

`TunnelHandler` trait (`start(tunnel, options) -> Result<TunnelSettings, String>`, `stop()`, `message(Vec<u8>) -> Vec<u8>`,
`sleep()`, `wake()`, `packets_from_os(Vec<Vec<u8>>)`), set once per process by `tunnel::run`. `start` also gets a `Tunnel`
handle (`set_settings`, `write_packets`), because routes and DNS change while the tunnel runs. Each provider call goes to the
handler on its own thread. The class name `TaillightTunnelProvider` is fixed in the extension's `Info.plist`; the settings
text travels in `providerConfiguration["settings"]`. **Test:** `tests/provider.rs` registers the class and checks that
`NSClassFromString` finds it under `NEPacketTunnelProvider` (no entitlement needed); unit tests read the
`NEPacketTunnelNetworkSettings` back and compare them with the `TunnelSettings` they came from.
**Done:** 5 tests pass.

### Task 2.4: `tunnel` and `app` binaries, bundle and signing

`package/build.sh [--release]` builds both, assembles `build/<build number>/Taillight.app` with the extension inside, writes the version, signs
inside out (ad-hoc without `package/signing.yaml`), and runs `codesign --verify --deep --strict` and `plutil -lint`.
**Test:** the script exits 0 on this Mac; `codesign -d --entitlements -` shows the entitlements of ADR 0001 on both.
`app` and `vpn.rs`/`system_extension.rs` move to phase 3: until then the tunnel's handler refuses to start ("no engine yet") and
the app only answers `taillight version`. `@TEAM_ID@` and `@VERSION@` in the plists and entitlements are filled in at build time.
**Done:** the script exits 0 with ad-hoc signing; both bundles show ADR 0001's entitlements.

## Phase 3: first light

The code is written while the owner does the Apple steps; only task 3.5 waits for them.

### File structure

| File | Responsibility |
|---|---|
| `crates/engine/src/lib.rs` | `Engine`: runs the fork's `Device` in packet mode, signs in, keeps routes and the tunnel's settings current, answers IPC |
| `crates/engine/src/plan.rs` | pure: peers + settings + local networks → `RoutePrefs`, `TunnelSettings`, the exit node's name |
| `crates/mac-sys/src/interfaces.rs` | the Mac's own networks (`getifaddrs`), for `local` in the bypass list |
| `crates/mac-sys/src/vpn.rs` | app side: `NETunnelProviderManager` load or create, save, start, stop, `sendProviderMessage` |
| `crates/mac-sys/src/system_extension.rs` | `OSSystemExtensionRequest` activation, waiting for the user's approval |
| `crates/tunnel/src/main.rs` | `TunnelHandler` over `Engine`; `Os` over `mac_sys::tunnel::Tunnel` |
| `crates/app/src/cli.rs`, `run.rs` | `taillight install | up | down | status [--json] | login | exit-node NAME...|auto|off | version` |
| `crates/app/src/menu.rs`, `crates/mac-sys/src/menu_bar.rs` | the menu bar item: state lines, Install / Connect / Disconnect / Sign In, Quit |

### Task 3.1: engine

**Produces:** `trait Os { set_settings(&TunnelSettings), write_packets(&[Vec<u8>]), local_networks() -> Vec<IpNet> }`;
`Engine::start(os, settings_yaml: Option<&str>, state_dir: &Path) -> Result<Engine, String>`, `message(&[u8]) -> Vec<u8>`,
`packets_from_os(Vec<Vec<u8>>)`, `stop()`. The fork comes in as a path dependency on `../tsr-app-fork` (branch `app-next`) until the
owner approves pushing it; then a git dependency on a tag.
Decisions:
- `start` returns at once; the tunnel is up but carries nothing (`TunnelHandler::start` returns `Ok(None)`) until the device is
  signed in and has addresses. Then the engine sets the real settings. macOS's start does not wait on a browser.
- Status is a snapshot, refreshed every 5 s and after each `Apply`; a refresh that changes `RoutePrefs` or `TunnelSettings` applies
  them. (The fork has no netmap watch yet.)
- **An exit node that is set but not found** (renamed, gone, not offering) keeps the default routes in the tunnel, where nothing
  answers: traffic stops rather than leaking out of the tunnel. Status shows the name with "(not found)".
- DNS stays off (`dns: None`) until phase 5 brings MagicDNS; until then the Mac's own resolvers are used.
**Tests (plan.rs):** exit node found by name, MagicDNS name and address; not found keeps default routes in; subnet routes only
with `accept_routes`; status sorted by name. **Done:** 6 tests pass; the fork's `status-api` also re-exports `NodeStatus`.

### Task 3.2: tunnel over the engine

`TunnelHandler::start` returns `Result<Option<TunnelSettings>, String>`; `None` means bare settings (no addresses, no routes).
State lives in the extension's sandbox container (`$HOME/Library/Application Support/Taillight`), and its keys in the Keychain
([ADR 0012](adr/0012-keys-in-the-keychain.md)).
**Test:** mac-sys unit test: bare settings have no IPv4, IPv6 or DNS settings. `interfaces::local_networks` (getifaddrs) leaves
out loopback, point-to-point links and IPv6 link-local; if it fails, `local` keeps nothing out (traffic stays in).
**Done:** mac-sys has 7 unit tests and 1 integration test, all passing; the bundle builds with the engine inside.

### Task 3.3: app side of macOS

`system_extension::activate() -> Result<Activation, String>` (`Activated`, `NeedsApproval`, `NeedsReboot`);
`vpn::Manager::load_or_create()`, `save_settings(yaml)`, `start()`, `stop()`, `status()`, `send(&[u8]) -> Result<Vec<u8>, String>`.
**Test:** compiles; the configuration dictionary round-trips the settings text. The real test is task 3.5. `off_main::run`
runs a command's work off the main thread, because macOS answers `saveToPreferences` there. **Done:** 9 mac-sys tests pass.

### Task 3.4: CLI and a first menu

CLI as in the file table; `status --json` in the app's own shape for now (Go's shape comes in phase 6). The menu: Connect /
Disconnect, Sign in, the device's address, Quit.
**Test:** argument parsing table; `status` output for a `Status` fixture; the menu's contents for each state.
**Done:** 6 app tests pass; the menu app starts and stays up unsigned (it cannot reach the VPN without the entitlement).

### Task 3.5 (owner): first light

After the Apple steps: `package/build.sh --release`, copy to `/Applications`, `taillight install`, approve, `taillight up`,
`taillight login`, approve the device; `taillight status` lists peers; `ping` a peer's tailnet address.

## Phase 4: exit nodes and the bypass list

The engine already applies both (task 3.1). What is left is choosing them.

### Task 4.1: CLI

`exit-node list` (the peers that offer, `*` on the one in use), `bypass list | add ENTRY | remove ENTRY | reload`,
`routes on|off` (other devices' subnet routes), `dns on|off` (the tailnet's DNS). Every change goes through one `apply`: the
settings are checked by a round trip through `Settings::from_yaml` (so the file's rules hold: no duplicate `local`, at most 256
entries), written to the file in one step, saved into the VPN configuration, and sent to the tunnel if it is up. A file with an
error is not applied; `bypass reload` says which line.
**Tests:** parsing table for the new commands; `bypass add` of a duplicate or a refused entry changes nothing; `remove` of a missing
entry is an error; host bits are cleared with a notice. **Done:** 11 app tests pass.

### Task 4.2: menu

An *Exit Node* submenu: *None*, then each peer that offers itself, offline ones disabled, a check mark on the one in use. The
menu's actions carry data (`ExitNode(Option<String>)`), so the menu bar keeps each build's actions in a list and a click finds its
action by the item's tag. *Settings → Bypass* (ADR 0003) comes with the settings window in phase 6.
**Tests:** the submenu for a status with two exit nodes, one in use and one offline. **Done:** 13 app tests pass.

### Task 4.3: exit node `auto` and fail-over (ADR 0007)

Settings `exit_nodes` (ordered, with `auto`; the old `exit_node` is read as a list of one) and `when_no_exit_node: block|direct`.
`engine/src/failover.rs` (now `exitnodes/src/failover.rs`, the crate `taillight-exitnodes` that taillightd shares) chooses, from the peers, the probe results and the time, which node is used and why; `refresh` applies
its choice, and `watch_exit_node` probes the node in use through it (a DNS query for the root to the exit node resolvers, every
2 s while this Mac sends and 10 s when idle; failed after 2 rounds without an answer). Status carries the label, the id in use and
the list; the CLI takes `exit-node NAME... | auto | off`, the menu shows *In use: …*, *None*, *Auto* and the nodes.
**Tests:** settings (list, old key, refused entries); fail-over table: order, fail-over in place, fail-back after 60 s, backoff
30 s doubling to 5 min, a stale netmap, a lost path, none healthy with `block` and `direct`, `auto` without flapping; the probe
through the tunnel (answered, unanswered, bypassed resolver); CLI and menu.
**Done (build 49):** 30 engine and 52 core tests pass.
**Scores for `auto` (build 50):** pings of the candidates (`core/src/icmp.rs`, `engine/src/ping.rs`), scores, order and switch
rules in `failover.rs`, `auto_switch: when_idle|never`, scores in status, `exit-node list` and the menu. Tests: scoring and
hysteresis from fixed series of pings (a brief better score never moves it; 30 against 60 ms moves after the hold; busy waits;
`never` stays); the ping and ICMP packets. 37 engine, 52 core and 15 app tests pass.
**Shared-in devices (#48):** `auto` never takes a device shared in from another tailnet unless control marks it with
`suggest-exit-node` (Go's `nodecap.SuggestExitNode`, in the peer's capabilities); named in `exit_nodes`, it is used. Go's
`suggestExitNodeUsingDERP` takes only marked peers, its own tailnet's too; Taillight asks the mark only of shared-in ones,
as many tailnets never set it and `auto` would then stop working for them. The fork doesn't give Go's `Sharer`, so a peer
counts as shared in when its MagicDNS name is outside this Mac's tailnet domain, as a shared-in node keeps its own
tailnet's name (`plan::mark_shared_in`); without this Mac's domain, every peer does. With only such a device under `auto`,
the status says none is healthy and that it is shared from another tailnet, with the way to use it: name it.
**Still to do:** the live tests of ADR 0007 with two exit nodes; the fork's signals (handshake, path lost, disco ping).

## Phase 5: DNS

### Decisions

- **Where queries are answered.** The engine takes UDP packets for `100.100.100.100:53` and `[fd7a:115c:a1e0::53]:53` out of
  `packets_from_os` and answers them itself (ADR 0001). TCP to port 53 there is not answered; macOS asks over UDP, and MagicDNS
  answers are small.
- **What macOS sends to us** (`NEDNSSettings`): servers `100.100.100.100` and `fd7a:115c:a1e0::53`; match domains are the tailnet's
  domain, the split-DNS domains (`Routes`) and the reverse zones `64.100.in-addr.arpa` … and `0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa`;
  everything else stays with the Mac's own resolvers. `ts.net` too (#43, as Go's af91a8820) where MagicDNS is on, a domain it
  answers for alone lies under `ts.net`, control sends no `ts.net` route, the tailnet takes no other names, no exit node takes the
  default routes, and the Mac's default resolvers are others than MagicDNS's own: names under it that MagicDNS doesn't
  know go to those, read again when the network or its DNS servers change. The default resolvers are the primary service's,
  also another VPN's, as the Mac itself would ask them, never this tunnel's: while it is primary, the network's (#46). Another
  VPN that is primary without resolvers, or no resolvers at all, leaves `ts.net` out. A query to them is sent from a
  socket bound to their service's interface (`IP_BOUND_IF`), as Go binds its forwarder's to the default route's
  (`netns_darwin.go`): beside another VPN it goes into that VPN or nowhere, not out on the network beneath it, whichever
  way the extension's own routes go (#48); an interface without an index leaves `ts.net` out. Where a configuration of
  the Mac's (a profile's or an app's) asks over HTTPS or TLS, or sends the Mac's queries to a DNS proxy, those names would
  leave in the clear instead (#46, #48). There, unlike Go,
  `ts.net` isn't a match domain: the exact names MagicDNS knows under it outside the tailnet's domains and routes, such as
  shared devices' (none for a peer that Tailnet Lock lets reach only the PeerAPI), are, answered by MagicDNS alone and
  following the netmap, and every other name under `ts.net`, such as a Funnel's, goes to that encrypted resolver as macOS
  sends it. Go routes all of `ts.net` instead, "avoiding per-peer OS split-DNS limits" (af91a8820), which is why this is
  only for the encrypted case. macOS documents no limit on match domains; at most 64 such names are given
  (`MOST_TS_NET_NAMES`), the first by name, and more are logged. The tailnet's own domains and routes never count against
  it. A match domain also takes the names under it (resolver(5): the longest match by labels), which MagicDNS answers as
  unknown. Such configurations aren't in SystemConfiguration's store; they are found by their classes' names (`NEDNSOverHTTPSSettings`,
  `NEDNSOverTLSSettings`, `NEDNSProxyProviderProtocol`) in `/Library/Preferences/com.apple.networkextension.plist`, turned on or not, as the archive's encoding of that isn't
  known without one installed, and if that file can't be read it counts as encrypted. All of this is for a tailnet whose
  control sends no `ts.net` route of its own: control may stop sending that route to nodes of capability version 154, so
  only from then on. All names (`""`) only when the tailnet sets global resolvers
  ("override local DNS") or an exit node is on, so DNS goes where the traffic goes. Search domains: the tailnet's `Domains`.
  They are match domains too, also next to `""`: macOS searches only those for ordinary queries, so short names need them.
- **Answers.** Names of the tailnet (self, peers, `ExtraRecords`): A, AAAA, and PTR for their addresses; NXDOMAIN for other names
  in the tailnet's domain. Split-DNS domains and everything else are forwarded: to the route's or the global resolvers, or, with an
  exit node and no global resolvers, to the exit node's DNS (task 5.4). A route with no resolvers (`Routes` value empty or nil)
  means "answer from MagicDNS only", as Go.
- **Forwarding** sends plain DNS over UDP. A resolver the tunnel routes (a tailnet or subnet address, or anything while an exit node
  is on) is reached with packets built from this device's tailnet address and sent into the fork; their answers are taken out of
  what the fork returns, by source port, before macOS sees them. Any other resolver is asked from an ordinary socket of the
  extension, which macOS keeps out of the tunnel. DoT resolvers in the netmap are skipped with a warning.
- **DNS over HTTPS** (`engine::doh`, added 2026-12-19): one HTTP/2 connection per resolver. Where the tunnel routes the resolver, it
  runs on a userspace TCP/IP stack in the engine (`engine::stack`, shared with Taildrop's PeerAPI), so it goes through the exit node.
- **DNS parsing** uses `simple-dns` (MIT; its only dependency is `bitflags`), not hand-written parsing. `hickory-proto` was the
  first choice, but it brings in far more code than MagicDNS needs.

### Task 5.1: fork `dns-config`

`ts_control::DnsConfig` (owned: resolvers, routes, search domains, MagicDNS on, extra records, exit-node-filtered set) in
`StateUpdate`; a nil `DNSConfig` keeps the last one (capability 2021-04-12); `Device::dns_config()`. Off upstream main, its own
change set, merged into `app-next`.
**Tests:** a map response with a `DNSConfig` gives the owned config; one without it leaves the last one; a resolver `"1.1.1.1"`
becomes `1.1.1.1:53`.

### Task 5.2: MagicDNS answers (core)

`core::magic_dns`: `Records` (names → addresses, built from self, peers and extra records, lower-cased, without the final dot) and
`answer(&Records, query: &[u8]) -> Answer { Reply(Vec<u8>), Forward, Drop }`; `Records::new(domains)` takes the domains
answered here alone.
**Tests:** A and AAAA for a peer; PTR for its address; NXDOMAIN for an unknown name in the tailnet's domain; `Forward` for names
outside; case and the final dot do not matter; a malformed query gets FORMERR. **Done:** 5 tests; an unused tailnet address's
reverse name gets NXDOMAIN, another network's is forwarded.

### Task 5.3: engine DNS

Packet interception (IPv4 and IPv6 UDP, checksums), forwarding as above with a 5 s timeout and at most 256 queries in flight,
and the tunnel's DNS settings from the config. **Tests:** a query packet in gives a reply packet with addresses and ports swapped
and valid checksums; DNS settings for: no exit node, exit node, global resolvers, `accept_dns: false` (no DNS settings at all).
**Done:** `core::udp` (4 tests, one with checksums worked out apart in Python), `core::dns` (6), `Routes::carries` (1),
`engine::dns` (4: MagicDNS answer with addresses swapped, SERVFAIL with nowhere to go, forwarding to a real UDP resolver on
localhost, forwarding through the tunnel with the answer taken out of the packets for macOS), plan (DNS settings with an exit node
and with `accept_dns: false`). The setting `exit_node_resolvers` is in `config/defaults.yaml`. A route whose resolvers are all
DoT is left out, so its names fall through to the global or exit node resolvers instead of getting NXDOMAIN.

### Task 5.4: fork `exit-node-dns`

With an exit node and no global resolvers, Go asks the exit node's peer API (DoH at `/dns-query`). That needs TCP over the tailnet
in packet mode, which the fork does not have yet; this task adds it. Until then the engine forwards those queries over UDP to the
resolvers in the settings file's `exit_node_resolvers` (default Quad9: `9.9.9.9`, `149.112.112.112`), through the exit node, so
nothing leaves this Mac outside the tunnel.
**Deferred** (2026-12-16) until after first light: the interim above is built and keeps DNS in the tunnel, and TCP in packet
mode is a piece of its own (a TCP client for the engine's own use, alongside the packets macOS sends).

## Phase 6: the rest of the app (tasks written so far)

### Task 6.1: the traffic window

**Engine:** the per-second counts of `traffic.rs` also go into a ring buffer of one hour (3600 samples of bytes and packets
each way, with a timestamp); the log line stays. **IPC:** `Request::Traffic { since: u64 }` (seconds since the epoch) answers
the samples after it; it is read-only, so the status service may answer it too. **CLI:** `taillight traffic [--json]` prints the
last minute (`--json`: the samples). **App:** *Traffic…* in the menu opens a native window with a line graph of Mbit/s sent,
received and total, each second; 5 min by default, with 1 min, 15 min and 1 h to choose; current, average and peak for each line;
the exact values under the pointer; a legend; the system colours, so the three lines differ in light and dark mode. The window asks
once a second while it is open; nothing runs while it is closed. **Later, if cheap:** by peer, and tailnet vs. exit node.
**Tests:** ring buffer (wraps, `since` in the middle, empty); the request's round trip; the CLI's text; the graph's scale and
statistics from a fixed series (the drawing itself is checked by eye).
**Done (build 58):** `core/src/traffic.rs` (the hour's ring, statistics, axis, points, the sample under the pointer),
`Request::Traffic` (read-only, so the status service answers it too), `taillight traffic [--json]`, and
`mac-sys/src/traffic_window.rs`: *Traffic…* in the menu while connected. The legend gives now, average and peak; 1 min, 5 min,
15 min and 1 h to choose from; the values under the pointer; a gap where the tunnel was down; system colours, so light and dark
mode both work. The example `traffic_window` draws a fixed series into PNGs, which is how the drawing was checked, in both modes.
Tailnet vs. exit node (build 71): a fourth line, *exit node*, counts the bytes either way whose far end is beyond the
tailnet and its subnet routes (`routes::{from_beyond, to_beyond}`); the tailnet's share is the total less it. By peer is left
out: the engine sees packets, not which peer carries them, so it would need counts from the fork.

### Task 6.2: start at login

**mac-sys:** `login_item::{is_on, set}` over `SMAppService.mainAppService`, as in Porthole. **App:** *Start at Login* at the
end of the menu, checked while it is on; a click turns it over, and macOS's refusal (an app outside a folder of applications,
or not signed) shows in the menu. **Tests:** the menu entries for on and off; the call itself is checked on the MacBook.
**Done (build 63):** as above; nothing changes until the user turns it on. **Changed (build 79):** after the restart test
found the menu app not started at login, it turns *Start at Login* on once at its first start, as Porthole does (its ADR 0014),
and keeps `login-offered.yaml` beside the settings once macOS took it; after that only the user changes it, in the menu or
with `taillight login-item on|off`.

### Task 6.3: connect at boot, stay connected

**mac-sys:** `Manager::{stays_connected, set_stays_connected}`: VPN on demand with one rule, connect on any network. **App:**
`up` (and *Connect*) turns it on once connected, so macOS connects at boot and again after a drop; `down` (and *Disconnect*)
turns it off before stopping, or macOS would connect again at once. **Tests:** none can run here without the VPN on this Mac;
checked on the MacBook: connect, restart, connected; disconnect, restart, disconnected.
**Done (build 64):** as above; checking on the MacBook is the owner's.

### Task 6.4: sleep and wake

**Tunnel:** the provider's `sleep` and `wake` go to `Engine::{sleep, wake}`, which log them. **Engine:** while the Mac sleeps and
for `WAKE_GRACE` (15 s) after it wakes, an unanswered exit-node probe does not count (ADR 0007); an answered one does. Getting
peers back after a wake is the fork's link monitor's (since `.1`), checked in the soak (ADR 0005: peers answer within 10 s).
**Tests:** `misses_do_not_count_while_asleep_nor_just_after_waking`. **Done (build 66).**

### Task 6.5: network changes

Already so since first light: each refresh (5 s) reads the Mac's own networks and sets the tunnel's settings again if `local`
changed what stays out; the fork's link monitor rebinds the tailnet's sockets. **Engine:** a change of those networks starts the
same 15 s as a wake, and with no network at all no unanswered exit-node probe counts; at an unanswered probe they are read again
first. **Tests:** `misses_do_not_count_without_a_network_nor_just_after_it_changes`; `this_macs_networks_leave_out_loopback`
reads this Mac's real interfaces. Switching Wi-Fi, hotspot and Ethernet is checked on the MacBook (ADR 0005's soak).
**Done (build 67).**

**Without control and DERP** (ADR 0007, build 68, 2026-12-17): with new connections to both blocked for 4 minutes, peers,
SSH and direct paths kept working and Taillight stayed connected. To do: the same with connections already open cut too
(the pf states killed), and with an exit node set.

### Phase 6 result (2026-12-18)

**Porthole's viewer finds the mini through Taillight:** Porthole's branch `viewer-tailnets` (the `taillight` feature, asking
through `taillight-client`), its live test signed with the team's Developer ID and run against build 68 on the MacBook: Taillight
answered with the mini's Porthole host, online, and the other two Macs; Tailscale's own app answered that it was not connected.
That branch merges once Taillight is published. **Restart test (owner):** connect, restart the MacBook, connected before or right
after logging in; then disconnect, restart, still disconnected (task 6.3). **Done (build 77, 2026-12-18 ET):** the user logged
in at 14:44:12, the tunnel served at 14:44:25 and the mini was direct at 14:44:29.

---

## Phase 7: sign out, approval, key expiry

Go's client (`controlclient/direct.go`, `auto.go`) is the model; nothing upstream yet (checked 2026-12-18). Approval is already
the fork's `login-approval` (Go's `NeedsMachineAuth`: keep asking, say "needs approval"). Each fork change set is a branch on
the latest release (`.18`), checked without features and with `--all-features`, with a CHANGELOG entry and a handover note for
gap-design's release.

### Task 7.1: fork `retry-after`

Capability versions 137 and 147, which the fork already claims: a `429`, or a `503` with `Retry-After`, from `/machine/register`,
`/machine/map` or a map update is not a failure but a wait. `ts_control`: `Error::RateLimited { retry_after, message }`;
`retry_after` reads seconds or an HTTP date, and anything missing, not positive or over an hour is 5–10 s at random (Go's
`parseRateLimitError`). `ts_runtime::control_runner`: waits that long, at most 5 min (`maxRetryWindow`), before the same request
again, and logs it once at warn. **Tests:** the header's forms; the status codes that count (a `503` without the header does
not); the runner against the fork's test control: a `429` with `Retry-After: 2` on register, then success after 2 s of paused time.

**Done (2026-12-18):** fork branch `retry-after` (c0d4233) on `.18`, merged into `app-next`, where `login-approval`'s
`next_step` gains `Next::Wait`. The test uses real time, since the test control is real sockets: register again after 2 s, the
stream after 4.

### Task 7.2: fork `login-states`

- **Sign out** (`TryLogout`): `Device::logout()` sends the register request for the current node key with `Expiry` far in the
  past (Go's `time.Unix(123, 0)`); control expires the node. Without a connection to control it fails, and the app says so.
- **A new node key** (Go's `regen`, after expiry or for an interactive login): `tailscale::Config::old_node_key` goes into the
  register request as `OldNodeKey`; control answers with a sign-in URL and moves the node to the new key once signed in.
  `PersistState::renew_node_key() -> NodePublicKey` makes a new node key and returns the old public one, keeping the machine and
  network-lock keys (Go keeps the machine key); `tailscale::save_key_file` writes the state with the same care as loading it.
- **Tests:** the register request carries `old_node_key` and the past expiry (JSON, against Go's field names); the key file
  round-trips with a renewed node key and the same machine key; `logout` against the test control.

**Done (2026-12-18):** fork branch `login-states` (af88324) on `.18`, merged into `app-next`. `Device::logout` asks the control
runner, which answers `LoggedOut::{Yes, Failed}`; a node that is not registered has nothing to expire.

### Task 7.3: Taillight

- **Sign out:** *Sign Out* in the menu and `taillight logout`: the engine calls `Device::logout()`, renews the node key on
  disk, and answers; the app then disconnects as `down` does (VPN on demand off). The next `up` asks for a sign-in.
- **Key expiry:** the engine sees its own key expire (`self_node().expired`, or `NodeKeyExpired` on register) and goes to
  `NeedsLogin` with the reason "key expired". `taillight login` (or *Sign In…*) then renews the node key on disk, keeps the old
  public key beside it (`renew.yaml`), and the app restarts the tunnel; the engine registers with `old_node_key`, and the sign-in
  URL opens. Once signed in, `renew.yaml` goes.
- **Expiry ahead:** the menu says "Key expires in N days" from 14 days before, as Tailscale's app does.
- **Tests:** engine phases for an expired self node and for `NodeKeyExpired`; the renew file round trip; menu entries for each
  state; the CLI's text. **Owner, on the MacBook:** sign out and in again; approval with "Device approval" on in a test tailnet if
  there is one; key expiry by setting this Mac's key to expire from the admin console (*Temporary: expire key*).

**Done (build 74), checked by tests only:** `Phase::KeyExpired`, `Status::key_expiry`, `Response::Restart` and `core::renew`;
the app restarts the tunnel (`run::restart`). The owner's checks on the MacBook are still to do.

## Phase 9: Taildrop

Facts from Go (`feature/taildrop`, `ipn/ipnlocal/peerapi.go`, BSD-3) and from the fork (`app-next`):
- **The PeerAPI.** A node runs an HTTP server on its tailnet addresses and advertises the port as `Hostinfo.Services`
  `peerapi4`/`peerapi6`. A file is `PUT /v0/put/<path-escaped name>` with the bytes as the body. Taillight won't resume
  partial files (`GET /v0/put/`, `Range`): a failed send starts again.
- **Who may send to this Mac.** Go's `canPutFile`: the peer is not `UnsignedPeerAPIOnly`, and it is either this user's own
  untagged device or has the peer capability `file-sharing-send`, granted through the packet filter's `CapGrant`s.
- **Who this Mac may send to.** Go's `FileTargets`: online peers with a PeerAPI port that are this user's own untagged
  devices, or that grant `file-sharing-target`. This Mac must have the node capability `https://tailscale.com/cap/file-sharing`.
- **Received files** go to `~/Downloads`, as in Go's macOS app. They are written as `<name>.partial` and renamed when done,
  to `name (1).ext` if the name is taken. Names that are empty, start with `.`, hold `/`, `\` or control characters, or are
  not valid UTF-8 are refused with `400` (Go's `validFilename`). Unlike Go, so are names with a format character that
  isn't drawn but changes how the name reads, such as a right-to-left override, which makes `invoice\u{202E}fdp.app`
  show as `invoiceppa.pdf` in the notification and in Finder (#48). The zero-width joiner and non-joiner stay, as some
  scripts and emoji need them, and so do a flag's tags after U+1F3F4; names in right-to-left scripts need none of the
  characters refused.
- **The fork has:**
  - `ts_control_serde::Service` with `PeerApi4`/`PeerApi6`;
  - `ts_peercapability::{FILE_SHARING_SEND, FILE_SHARING_TARGET}`;
  - `CapGrant` parsed in `ts_packetfilter_serde`, but unused;
  - `Node::{user_id, tags, unsigned_peer_api_only}`.
- **The fork lacks:**
  - advertising services in `Hostinfo`;
  - a peer's PeerAPI port on `ts_control::Node`;
  - the capabilities a peer is granted toward this node.

**Where Taillight ran it at first** (now the tunnel: see *Moved into the tunnel* below)**:** the menu bar app, not the tunnel. The app runs as the user, so files land in their Downloads
with their ownership. Under the packet overlay, a socket bound to this Mac's tailnet address is reached through the tunnel
like any other. The app tells the tunnel its port, and the tunnel advertises it. Without the app running, Taillight
advertises no port, so nothing can send.

### Task 9.1: fork `peerapi-taildrop`

- `ts_control::Config::services: Vec<Service>`, sent in every map request's `Hostinfo`. `Device::set_services`
  (a control runner message) changes them and sends a map update.
- `ts_control::Node::peerapi: Option<u16>`, from the peer's `peerapi4` service (`peerapi6` if only that).
- `ts_packetfilter`: `caps_granted(src: IpAddr, dst: IpAddr) -> BTreeSet<String>`, the `CapGrant` capabilities of every rule
  whose source matches `src` and whose grant destinations hold `dst` (Go's `filter.CapsWithValues`).
  `Device::peer_capabilities(src)` asks it against this node's own addresses.
- CHANGELOG "Added (Rust API)".

**As built (2026-12-18):** narrowed to what Taildrop between the user's own devices needs, which is all the owner's
tailnet uses: `Device::set_peerapi_port(Option<u16>)` (a retained bus message, so a restarted control runner keeps it)
advertises `peerapi4` and `peerapi6`; `Node::peerapi_port` and `Node::unsigned_peer_api_only`. `caps_granted` and
`peer_capabilities` (other users' and tagged devices, through `CapGrant`) are left for a later change set: the fork drops
application rules when it converts the packet filter, so it needs them kept beside the filter first. Until then Taillight
sends to and takes files from only this user's own untagged devices.

**Tests:**
- `Hostinfo` JSON with `Services` in Go's form;
- `Node::peerapi` from a map response with and without services;
- `caps_granted` against a filter with two grants, one to another destination;
- `set_services` reaching the test control in a map update.

### Task 9.2: Taillight receives

- `core::taildrop`:
  - `valid_name(&str) -> Result<&str, String>` and `free_name(dir, name) -> PathBuf`;
  - `allowed(sender: &Device, me: &Device) -> bool`, from the facts above;
  - YAML settings: `taildrop: { receive: true, folder: ~/Downloads }`.
- `ipc`:
  - `Device` gains `peerapi: Option<u16>`, `can_send_to_me: bool` and `file_target: bool`, filled in by the engine;
  - `Request::PeerApi { port: Option<u16> }`.
- App:
  - a `tokio` HTTP/1 server (hyper, already a fork dependency) on this Mac's tailnet addresses, on a port the OS picks, which
    it tells the tunnel;
  - it handles only `PUT /v0/put/<name>`, looks up the sender by source address in the latest status, and streams the body
    to `.partial`;
  - when a file is done, a menu line "Received <name> from <device>", which reveals it in Finder.

**Tests:**
- names, including `..`, `a/b`, `.x`, "" and a NUL;
- `free_name` with two clashes;
- `allowed` for own, other-user, tagged-with-grant and unsigned-only peers;
- the server on `127.0.0.1` against a real `hyper` client: a file arrives whole; a refused sender gets `403`; a bad name
  gets `400`; a sender that drops mid-file leaves no file.

### Task 9.3: Taillight sends

- `taillight file cp FILE... DEVICE`, as `tailscale file cp`, and `taillight file targets`.
- Menu: *Send File…*, a submenu of targets, then an open panel (`mac-sys`: `NSOpenPanel`, multiple files).
- The app `PUT`s each file to `http://<peer address>:<peerapi>/v0/put/<name>` over the OS, through the tunnel, with
  `Content-Length`.

**Tests:**
- `file cp` parsing;
- targets from a status;
- send against the 9.2 server on `127.0.0.1`, both ends real.

**As built (2026-12-18), tasks 9.2 and 9.3:**
- New crate `taillight-taildrop`: `serve` (hyper HTTP/1; `PUT /v0/put/<name>` into a hidden temporary file in the folder,
  renamed to a free name once whole, so a sender that drops leaves nothing; `GET` on the same path answers `[]`, nothing to
  resume; `403` for a refused sender, `400` for a bad name) and `send` (streams the file with `Content-Length`).
- `core::taildrop`: `valid_name`, `free_name`, `folder`, `may_send`, `targets`, `find_target`. One setting,
  `taildrop_folder` (`~/Downloads`; empty takes nothing), in place of the planned `taildrop: {receive, folder}`.
- IPC: `Device::{tagged, peerapi_port, unsigned_peer_api_only}`, `Status::{taildrop, peerapi_port}` (the tailnet's
  `https://tailscale.com/cap/file-sharing` on this node, and the port advertised), `Request::PeerApi { port }`.
- App: `receive.rs` reads the status every 5 s and serves on this Mac's tailnet IPv4 while connected, moving with the
  address and the setting, and tells the tunnel the port again whenever its status lacks it (a restarted tunnel has
  forgotten it). Received files are announced in Notification Center, not in a menu line. *Send File…* is a submenu of the
  targets; a click opens an Open panel (`mac-sys`, `NSOpenPanel`) and sends the chosen files one after another.
- CLI: `file cp FILE... DEVICE`, `file targets`.

**Moved into the tunnel:** a listening socket of macOS does not work with the firewall set to block all incoming
connections, so the tunnel runs the PeerAPI on its own TCP/IP stack (`engine::peerapi`), on a port from 20000 to 39999: macOS
gives its own connections ports from 49152, whose packets the stack would take.
- IPC, version 3: `Request::Taildrop { on }` in place of `Request::PeerApi`, `TakeFile`, `FileTaken` and `Status::inbox`.
- Files wait in the tunnel's state folder, at most 500. `receive.rs` looks after each change of the tunnel's status (a file arriving is one), at least every 25 s (every 2 s with a tunnel that can't wait), saves each to `taildrop_folder` and has
  the tunnel delete its copy. One that can't be saved does not hold up the others; it is tried again each minute, and
  Notification Center says so once.
- The app's request holds for 30 s, so the tunnel stops taking files soon after the app quits or crashes. When it stops,
  as then or when Taildrop is switched off, each open connection is reset, also one still waiting to be taken, so a file
  still coming fails at its sender within a second, even where nothing else on the Mac answers, as behind a firewall that
  blocks all incoming connections. The connections are counted from the stack's own packets, and the stack is kept until
  their resets are out.
  When the whole tunnel stops, its connections are not reset: the device closes too, so the resets might not get out,
  and waiting for them would hold up every stop. To a sender that is the same as this Mac going to sleep.
- At most 32 connections at once from devices that may send and 4 from others. One that sends nothing for 15 s before its
  request or 60 s within a file is closed.

**Owner check:** a file each way between the MacBook and the iPhone, and one that is too big for the phone's storage to
see it refused cleanly.
