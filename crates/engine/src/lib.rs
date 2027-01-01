//! The engine: the fork's `Device` in packet mode, behind the tunnel. It signs in, keeps the routes and the tunnel's
//! settings current, carries packets between macOS and the tailnet, and answers the app's messages.

mod changes;
pub mod debug_log;
pub mod dns;
mod dns_tcp;
mod doh;
/// Which exit node is used, and when to change it: ADR 0007, in `taillight-exitnodes`.
use taillight_exitnodes as failover;
mod faults;
mod held;
mod keeper;
mod keys;
mod peerapi;
mod ping;
pub mod plan;
mod portal;
mod stack;
mod traffic;
mod watched;
mod way_out;

use std::{
    hash::{Hash, Hasher},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
/// The fork's packet buffer, which macOS is given without a copy.
pub use tailscale::PacketMut;

use base64::Engine as _;
use ipnet::IpNet;
use taillight_core::{
    Settings, addresses,
    dns::{PORT, Resolver, TailnetDns},
    ipc::{self, Request, Response, State, Status},
    tunnel_settings::TunnelSettings,
    udp,
};
use tailscale::{
    AuthState, Config, Device, DnsConfig, DnsResolver, DnsResolverAddr, NodeInfo, PacketSender,
    PacketTunnel, PeerPath, RoutePrefs, StableNodeId, TailnetLockState, config::AppInfo,
};
use tokio::{
    runtime::Runtime,
    sync::{Notify, watch},
};

pub use crate::{
    changes::Changes,
    keeper::Keeper,
    keys::{Kept, Secrets},
};
use crate::{
    faults::{Faults, OnBroken},
    held::Held,
    keys::Keys,
    plan::Peer,
};

/// What the engine reports to control as the client's name.
const CLIENT_NAME: &str = "Taillight";
/// Where files that arrived wait for the app, beside it.
const TAILDROP_FOLDER: &str = "taildrop";
/// The PeerAPI's ports: below those macOS gives to its own connections, whose packets it would take,
/// and those of the engine's DNS.
const PEERAPI_PORTS: std::ops::Range<u16> = 20000..40000;
/// Why a device whose node key has expired is not connected.
const KEY_EXPIRED: &str = "this Mac's key has expired: sign in again";
/// Where the chain of Tailnet Lock's updates is kept, beside the keys (ADR 0004).
const TAILNET_LOCK_FOLDER: &str = "tailnet-lock";
/// How often the status and the Mac's networks are read again while no exit node is wanted, should a change go
/// unnoticed. The peers are read as soon as the netmap changes ([`next_refresh`]), the networks as soon as macOS says
/// they changed ([`Os::watch_networks`]).
const REFRESH: Duration = Duration::from_secs(30);
/// How often while an exit node is wanted: the peers' paths, which choosing one needs, change without a netmap.
/// Also the most a status may be behind when the app asks for it.
const REFRESH_SOON: Duration = Duration::from_secs(5);
/// How often the exit node's watch looks again while none is wanted and none is measured; a refresh wakes it sooner.
const NOTHING_TO_WATCH: Duration = Duration::from_secs(60);
/// How long a login request waits for the engine to reach control.
const LOGIN_WAIT: Duration = Duration::from_secs(15);
/// How often the sign-in state is read while signing in.
const AUTH_POLL: Duration = Duration::from_secs(2);
/// The pause before signing in again after an error that can pass.
const SIGN_IN_RETRY: Duration = Duration::from_secs(5);
/// How long stopping may take before the engine's tasks are dropped.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// How long packets from macOS wait for space on the tailnet's side. Then they are dropped, as a network would.
const SEND_WAIT: Duration = Duration::from_secs(1);
/// How often the traffic's counts are logged, while there is traffic: often enough to see a stall in a short download.
const TRAFFIC_LOG: Duration = Duration::from_secs(1);
/// How often they are read while the tunnel carries nothing and the app doesn't show them; packets wake it at once.
const TRAFFIC_IDLE: Duration = Duration::from_secs(60);
/// How long after the app last asked for the traffic it is read each second: it asks each second while it shows it.
const TRAFFIC_WATCHED: Duration = Duration::from_secs(10);
/// The most seconds a quiet while's bytes are spread over.
const SPREAD_AT_MOST: u64 = 3600;
/// How often the exit node in use is probed while this Mac sends anything, and while it sends nothing:
/// ADR 0007.
const PROBE_BUSY: Duration = Duration::from_secs(2);
const PROBE_IDLE: Duration = Duration::from_secs(10);
/// How long a probe waits for its answer.
const PROBE_WAIT: Duration = Duration::from_millis(1500);
/// How long the first probe of a node just chosen waits.
const PROBE_FIRST_WAIT: Duration = Duration::from_millis(2500);
/// How soon a round that went unanswered is followed by the next.
const PROBE_RETRY: Duration = Duration::from_secs(1);
/// How often the exit nodes are pinged while one is wanted, and how long a ping waits.
const PING_EVERY: Duration = Duration::from_secs(60);
/// How long the exit nodes are measured after the app last asked with [`Request::MeasureExitNodes`], while none
/// is wanted: the app asks every [`ipc::MEASURE_ASK_EVERY`] while its menu is open.
const MEASURE_FOR: Duration = Duration::from_secs(120);
const PING_WAIT: Duration = Duration::from_secs(2);
/// The time between the pings of a node without a score.
const PING_GAP: Duration = Duration::from_millis(300);
/// Packets a second from this Mac above which its traffic is busy: `auto` does not move flows then.
const BUSY_RATE: u64 = 20;
/// How long the traffic must have been below [`BUSY_RATE`] to be quiet.
const QUIET_AFTER: Duration = Duration::from_secs(30);
/// How long after a wake or a change of the Mac's networks an unanswered probe does not count: the
/// network may still be coming back.
const SETTLE: Duration = Duration::from_secs(15);

/// What the engine needs from macOS.
pub trait Os: Send + Sync + 'static {
    /// Applies the tunnel's network settings; may block until macOS has.
    fn set_settings(&self, settings: &TunnelSettings) -> Result<(), String>;
    /// Hands packets from the tailnet to macOS, which keeps them as long as it needs: no copy is made of them, and each
    /// buffer goes back to the fork when macOS releases it.
    fn write_packets(&self, packets: Vec<PacketMut>) -> Result<(), String>;
    /// The Mac's own networks, for `local` in the bypass list.
    fn local_networks(&self) -> Result<Vec<IpNet>, String>;
    /// What the Mac's network interfaces have sent and received, for the traffic's graph.
    fn counters(&self) -> Result<taillight_core::traffic::Counters, String>;
    /// The name the device registers with, as Tailscale's own app names it.
    fn host_name(&self) -> Option<String>;
    /// The app's own version, from its bundle, for control. `None` if it can't be told.
    fn app_version(&self) -> Option<String> {
        None
    }
    /// Where the node's keys are kept apart from files: the Keychain on a Mac. `None` keeps them in the state folder.
    fn secrets(&self) -> Option<Box<dyn Secrets>> {
        None
    }
    /// The DNS servers of the network the Mac is on, not the tunnel's or another VPN's, with their port: for the
    /// captive portal check (ADR 0013). Empty if they can't be told, and then nothing is checked.
    fn network_resolvers(&self) -> Vec<SocketAddr> {
        Vec::new()
    }
    /// The DNS servers that the Mac's own resolving asks, with their port: those of another VPN that has the Mac's
    /// default, never this tunnel's (#46). For names under `ts.net` that MagicDNS doesn't know (#43). Empty if they
    /// can't be told, and then `ts.net` is left to control's routes.
    fn default_resolvers(&self) -> Vec<SocketAddr> {
        Vec::new()
    }
    /// Whether the Mac's own resolving is encrypted, over HTTPS or TLS, as a profile or app sets it up: then names under
    /// `ts.net` that MagicDNS doesn't know are answered as unknown, not asked of [`Os::default_resolvers`] in the clear
    /// (#46). It should say yes if it can't tell.
    fn encrypted_dns(&self) -> bool {
        false
    }
    /// Calls `changed` when the Mac's networks change, until what it returns is dropped; `None` if they can't be
    /// watched, and then they are read again at each `REFRESH`.
    fn watch_networks(&self, changed: Box<dyn Fn() + Send + Sync>) -> Option<NetworkWatch> {
        let _ = changed;
        None
    }
}

/// What [`Os::watch_networks`] returns: the watch stops when it is dropped.
pub type NetworkWatch = Box<dyn Send + Sync>;

/// Where the engine is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Starting,
    NeedsLogin(String),
    /// Signed in; an admin of the tailnet has yet to approve the device.
    NeedsApproval,
    /// This device's node key has expired: a sign-in with a new key is needed (plan, task 7.3).
    KeyExpired,
    Running,
    Failed(String),
}

/// What was last applied, so a refresh changes only what differs.
#[derive(Default)]
struct Applied {
    prefs: Option<(Option<String>, bool)>,
    tunnel: Option<TunnelSettings>,
    /// This device's tailnet addresses, as saved beside the keys.
    addresses: Option<(Ipv4Addr, Ipv6Addr)>,
    /// The tailnet's DNS config as control last sent it, and what was made of it.
    dns: Option<(DnsConfig, TailnetDns)>,
}

struct Shared {
    os: Arc<dyn Os>,
    device: Device,
    /// Where the node's addresses are, and `renew.yaml` while it moves to a new key.
    state_dir: std::path::PathBuf,
    /// Where the node's keys are.
    keys: Keys,
    settings: Mutex<Settings>,
    phase: watch::Sender<Phase>,
    sender: Mutex<Option<PacketSender>>,
    status: Mutex<Status>,
    applied: Mutex<Applied>,
    refresh: Notify,
    /// A window to sign in to a portal ended: `block` comes back without waiting for a refresh (#48).
    window_ended: Notify,
    /// Held while the tunnel's settings are changed after the engine connected, so that a refresh begun during a
    /// window never puts it back once it has ended.
    changing_tunnel: tokio::sync::Mutex<()>,
    /// Counts the refreshes: whatever follows the exit node's choice or the status waits for its change.
    refreshed: watch::Sender<u64>,
    /// Something in the status changed outside a refresh.
    touched: Notify,
    /// When the last refresh ended.
    refreshed_at: Mutex<std::time::Instant>,
    /// The exit node in use as the last refresh put it in place: what is probed. The failover's choice is ahead of it
    /// while a refresh puts a new one in place.
    in_place: watch::Sender<Option<String>>,
    /// Wakes the exit node's watch, as when the app asks for the exit nodes to be measured.
    wake_exit_watch: Notify,
    /// The changes the app waits for, across engines.
    changes: Arc<Changes>,
    /// What the status looked like when last looked at, hashed: see [`look_again`].
    status_seen: Mutex<Option<u64>>,
    dns: dns::Dns,
    traffic: traffic::Traffic,
    /// Which exit node is used: ADR 0007.
    failover: Mutex<failover::Failover>,
    /// Pings the candidate exit nodes.
    pinger: ping::Pinger,
    /// The exit nodes whose DNS service is being asked about their way out now: one check at a time per node.
    way_out_asking: Mutex<std::collections::HashSet<String>>,
    /// The last hour's traffic, a sample a second.
    history: Mutex<taillight_core::traffic::History>,
    /// When this Mac last sent more than [`BUSY_RATE`] packets a second.
    busy_at: Mutex<tokio::time::Instant>,
    /// The peers' subnet routes, so that what comes from them is not taken for the exit node's.
    subnet_routes: Mutex<Arc<Vec<IpNet>>>,
    /// Packets received from beyond the tailnet and its subnet routes: through the exit node.
    from_beyond: AtomicU64,
    /// Whether the Mac sleeps, and whether its networks are settled.
    rest: Mutex<Rest>,
    /// Taildrop's PeerAPI, while the menu bar app wants files taken.
    peerapi: Mutex<Option<Arc<peerapi::PeerApi>>>,
    /// Held while that is started or stopped.
    changing_peerapi: tokio::sync::Mutex<()>,
    /// Whether the app last asked for files to be taken: a restart by itself is only for a PeerAPI still wanted.
    taildrop_on: AtomicBool,
    /// When the PeerAPI was started again by itself (#45).
    restarts: Mutex<peerapi::Restarts>,
    /// Signed out since the engine started: the next sign-in starts it again.
    signed_out: AtomicBool,
    /// Until when the exit nodes are measured with none wanted, since the app's menu asked (#25).
    measure_until: Mutex<Option<tokio::time::Instant>>,
    /// The addresses of the peers that Tailnet Lock lets reach only the PeerAPI: their other packets are dropped.
    peerapi_only: Mutex<Vec<IpAddr>>,
    /// Tests: a refresh fails right after it has read the peers, as when a later step does.
    #[cfg(test)]
    fail_after_peers: AtomicBool,
    /// Tests: how many of the next starts of the PeerAPI fail.
    #[cfg(test)]
    fail_peerapi_starts: AtomicU64,
    /// The keys should be in the Keychain but are still in their file.
    keys_not_in_keychain: bool,
    /// What control says is wrong with this device now, as [`follow_control_messages`] last heard it.
    control_messages: Mutex<Vec<ipc::ControlMessage>>,
    /// Panics, and who hears when the engine is broken.
    faults: Faults,
    /// The engine is about to stop: nothing waits any longer.
    stopping: watch::Sender<bool>,
    /// A captive portal on this network, and the user's window to sign in to it (ADR 0013).
    portal: Mutex<portal::Portal>,
    /// What control was last told of the app.
    app_info: Mutex<AppInfo>,
    /// Until when the app's word that it installs updates by itself holds: see [`ipc::ALLOWS_UPDATE_LAPSES`]. Held
    /// while control is told, so that a word and a lapse are told in turn and neither undoes the other's deadline.
    allows_update_until: tokio::sync::Mutex<Option<std::time::Instant>>,
    /// Whether the app's word on that has been taken since this engine started: see [`ipc::Status::allows_update_heard`].
    allows_update_heard: AtomicBool,
    /// MagicDNS over TCP, from the first such connection on.
    dns_tcp: Mutex<Option<Arc<dns_tcp::DnsTcp>>>,
}

/// The Mac's sleep, as macOS tells the tunnel, and its own networks, as last seen.
#[derive(Debug, Clone, Default)]
struct Rest {
    asleep: bool,
    /// When it last woke or its networks last changed.
    unsettled_at: Option<tokio::time::Instant>,
    networks: Option<Vec<IpNet>>,
}

impl Rest {
    /// Notes the Mac's own networks; a change, such as Wi-Fi to a hotspot, unsettles them. Returns
    /// whether they changed.
    fn networks_seen(&mut self, networks: &[IpNet], now: tokio::time::Instant) -> bool {
        let mut networks = networks.to_vec();
        networks.sort();
        networks.dedup();
        let changed = self.networks.as_ref().is_some_and(|last| *last != networks);
        if changed {
            self.unsettled_at = Some(now);
        }
        self.networks = Some(networks);
        changed
    }

    /// Whether an unanswered probe counts against the exit node at `now`: not while the Mac sleeps
    /// or has no network of its own, nor for [`SETTLE`] after it woke or its networks changed.
    fn misses_count(&self, now: tokio::time::Instant) -> bool {
        !self.asleep
            && self.networks.as_ref().is_none_or(|n| !n.is_empty())
            && self
                .unsettled_at
                .is_none_or(|at| now.duration_since(at) >= SETTLE)
    }
}

impl Shared {
    /// Notes the Mac's own networks.
    fn networks_seen(&self, networks: &[IpNet], now: tokio::time::Instant) {
        if lock(&self.rest).networks_seen(networks, now) {
            // Connections made from the network that went away are dead.
            self.dns.doh.forget();
            // A window, and what was known of a portal, were for that network (#40).
            portal::network_changed(self);
        }
    }

    /// The tunnel's sender; none until the device is signed in.
    fn sender(&self) -> Result<PacketSender, String> {
        lock(&self.sender)
            .clone()
            .ok_or_else(|| "not signed in yet".into())
    }

    /// Puts packets into the tunnel, and waits while the tailnet's side is full, as Go's reader of a TUN
    /// device does: the packets that come meanwhile wait in macOS's tunnel. See [`Shared::bounded`].
    /// Each packet is copied once, into a buffer of the fork's with room for its headers, so sealing neither moves
    /// nor grows it.
    async fn send(&self, packets: &[&[u8]]) -> Result<(), String> {
        let sender = self.sender()?;
        let owned = packets
            .iter()
            .map(|packet| {
                let mut buffer = sender.buffer(packet.len());
                buffer.extend_from_slice(packet);
                buffer
            })
            .collect();
        self.bounded(sender.send_packets(owned))
            .await?
            .map_err(|e| e.to_string())
    }

    /// Waits for `sent`, at most [`SEND_WAIT`] in all, whatever else gets through meanwhile, and not once the engine
    /// is about to stop: the caller holds the lock that a stop needs (brianmacy/taillight#10).
    async fn bounded<T>(&self, sent: impl Future<Output = T>) -> Result<T, String> {
        let mut stopping = self.stopping.subscribe();
        tokio::select! {
            biased;
            sent = sent => Ok(sent),
            _ = stopping.wait_for(|stopping| *stopping) => Err("the engine stops".into()),
            () = tokio::time::sleep(SEND_WAIT) => {
                Err("the tailnet's side stayed full, so they were dropped".into())
            }
        }
    }

    /// The engine can't go on: `what` failed. Not while it stops, when its parts end one by one.
    fn broken(&self, what: &str) {
        if !*self.stopping.borrow() {
            self.faults.broken(what);
        }
    }

    /// Puts packets into the tunnel, or drops them if the tailnet's side is full, as the network would.
    fn send_or_drop(&self, packets: Vec<Vec<u8>>) -> Result<(), String> {
        self.sender()?
            .send_or_drop(packets)
            .map_err(|e| e.to_string())
    }
}

/// The running engine.
pub struct Engine {
    runtime: Runtime,
    shared: Arc<Shared>,
    /// The Mac's networks, watched while the engine runs.
    _networks: Option<NetworkWatch>,
}

impl Engine {
    /// Starts the device and returns at once; it signs in and sets the tunnel's settings in the background.
    /// `settings_yaml` is the settings file's text (the defaults without it); `state_dir` keeps the node's keys.
    /// `adjust` makes a last change to the device's config: for tests, another control server. `on_broken` hears when
    /// the engine can't go on.
    fn start_with(
        os: Arc<dyn Os>,
        settings_yaml: Option<&str>,
        state_dir: &Path,
        adjust: impl FnOnce(&mut Config),
        on_broken: OnBroken,
        changes: Arc<Changes>,
    ) -> Result<Engine, String> {
        let settings = match settings_yaml {
            Some(text) => {
                Settings::from_yaml(text)
                    .map_err(|e| format!("the settings can't be used: {e}"))?
                    .0
            }
            None => Settings::defaults(),
        };
        debug_log::set(&settings.debug_log);
        std::fs::create_dir_all(state_dir)
            .map_err(|e| format!("can't make {}: {e}", state_dir.display()))?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("taillight-engine")
            .build()
            .map_err(|e| format!("can't start the engine's threads: {e}"))?;
        let keys = Keys::new(state_dir, os.secrets().filter(|_| settings.encrypt_state));
        let key_state = runtime.block_on(async {
            if !settings.encrypt_state
                && let Some(secrets) = os.secrets()
                && let Err(e) = keys.take_out_of(secrets.as_ref()).await
            {
                // Without their file, new keys would make this another device.
                if !keys.file_exists() {
                    return Err(format!("the keys can't move out of the Keychain: {e}"));
                }
                tracing::warn!("the keys can't move out of the Keychain: {e}");
            }
            keys.load().await
        })?;
        let keys_not_in_keychain = keys.not_where_wanted();
        if keys_not_in_keychain {
            tracing::error!("the keys are still in their file: the Keychain did not take them");
        }
        let host_name = os.host_name();
        let app_info = AppInfo {
            version: os.app_version(),
            // Whether it was installed by Homebrew or from the disk image can't be told for certain: the copies are
            // the same.
            package: None,
            // Until the app says it does.
            allows_update: false,
            state_encrypted: Some(keys.encrypted()),
        };
        let old_node_key = old_node_key(state_dir);
        let device = runtime
            .block_on(async {
                let mut config = Config {
                    key_state,
                    ..Config::default()
                };
                config.client_name = Some(CLIENT_NAME.into());
                config.app_info = app_info.clone();
                config.requested_hostname = host_name;
                config.old_node_key = old_node_key;
                config.tailnet_lock_dir = Some(state_dir.join(TAILNET_LOCK_FOLDER));
                adjust(&mut config);
                Device::new(&config, None).await
            })
            .map_err(|e| format!("the engine did not start: {e}"))?;
        note_exit_node_resolvers(&settings);
        let shared = Arc::new(Shared {
            os,
            device,
            state_dir: state_dir.to_owned(),
            keys,
            settings: Mutex::new(settings),
            phase: watch::Sender::new(Phase::Starting),
            sender: Mutex::new(None),
            status: Mutex::new(plan::status(State::Starting, None, &[], None)),
            applied: Mutex::new(Applied {
                addresses: saved_addresses(state_dir),
                ..Applied::default()
            }),
            refresh: Notify::new(),
            window_ended: Notify::new(),
            changing_tunnel: tokio::sync::Mutex::default(),
            refreshed: watch::Sender::new(0),
            touched: Notify::new(),
            refreshed_at: Mutex::new(std::time::Instant::now()),
            in_place: watch::Sender::new(None),
            wake_exit_watch: Notify::new(),
            changes,
            status_seen: Mutex::default(),
            dns: dns::Dns::default(),
            traffic: traffic::Traffic::default(),
            failover: Mutex::new(failover::Failover::default()),
            pinger: ping::Pinger::default(),
            way_out_asking: Mutex::default(),
            busy_at: Mutex::new(tokio::time::Instant::now()),
            subnet_routes: Mutex::default(),
            from_beyond: AtomicU64::new(0),
            peerapi: Mutex::new(None),
            changing_peerapi: tokio::sync::Mutex::new(()),
            taildrop_on: AtomicBool::new(false),
            restarts: Mutex::default(),
            rest: Mutex::new(Rest::default()),
            history: Mutex::default(),
            signed_out: AtomicBool::new(false),
            measure_until: Mutex::default(),
            peerapi_only: Mutex::default(),
            #[cfg(test)]
            fail_after_peers: AtomicBool::new(false),
            #[cfg(test)]
            fail_peerapi_starts: AtomicU64::new(0),
            keys_not_in_keychain,
            control_messages: Mutex::default(),
            faults: Faults::new(on_broken),
            stopping: watch::Sender::new(false),
            portal: Mutex::default(),
            app_info: Mutex::new(app_info),
            allows_update_until: tokio::sync::Mutex::default(),
            allows_update_heard: AtomicBool::new(false),
            dns_tcp: Mutex::default(),
        });
        // Before macOS counts the tunnel as up, so that nothing leaves meanwhile.
        hold_back(&shared, &Phase::Starting)?;
        runtime.spawn(bring_up(shared.clone()));
        runtime.spawn(report_changes(shared.clone()));
        runtime.spawn(portal::block_after_windows(shared.clone()));
        let weak = Arc::downgrade(&shared);
        let networks = shared.os.watch_networks(Box::new(move || {
            if let Some(shared) = weak.upgrade() {
                shared.refresh.notify_one();
            }
        }));
        if networks.is_none() {
            tracing::warn!("the Mac's networks can't be watched: they are read every {REFRESH:?}");
        }
        Ok(Engine {
            runtime,
            shared,
            _networks: networks,
        })
    }

    /// Answers a message from the app.
    pub fn message(&self, message: &[u8]) -> Vec<u8> {
        let question = ipc::read(message);
        question.answer(&self.respond(&question.body))
    }

    /// Answers a request from the app, read once by the caller.
    pub fn respond(&self, request: &Result<Request, ipc::IpcError>) -> Response {
        let response = match request {
            Ok(request) => {
                let request = request.clone();
                let name = request.name();
                // Status is asked every few seconds, by the menu and by Porthole.
                if request.reads_only() {
                    tracing::debug!(request = name, "a request");
                } else {
                    tracing::info!(request = name, "a request from the app");
                }
                let response = self.answer(request);
                if let Response::Error { message } = &response {
                    tracing::warn!(request = name, %message, "answered with an error");
                }
                response
            }
            Err(e) => {
                tracing::warn!(error = %e, "a message from the app could not be read");
                Response::Error {
                    message: e.to_string(),
                }
            }
        };
        // Whatever a request may have changed is looked at again; asking only for figures changes nothing.
        if !matches!(request, Ok(Request::Status | Request::Traffic { .. })) {
            self.shared.touched.notify_one();
        }
        response
    }

    fn answer(&self, request: Request) -> Response {
        match request {
            Request::Status => {
                // An old status is answered at once, and a newer one follows as a change.
                if lock(&self.shared.refreshed_at).elapsed() >= REFRESH_SOON {
                    self.shared.refresh.notify_one();
                }
                Response::Status(Box::new(self.status()))
            }
            Request::Traffic { since } => {
                self.shared.traffic.watched();
                Response::Traffic {
                    samples: lock(&self.shared.history).since(since),
                }
            }
            Request::Login if *self.shared.phase.borrow() == Phase::KeyExpired => {
                match self.runtime.block_on(renew_node_key(
                    &self.shared.state_dir,
                    &self.shared.keys,
                    true,
                )) {
                    Ok(()) => Response::Restart,
                    Err(message) => Response::Error { message },
                }
            }
            Request::Login if self.shared.signed_out.load(Ordering::Relaxed) => Response::Restart,
            Request::Login => login_answer(&self.runtime, &self.shared.phase, LOGIN_WAIT),
            Request::Logout => match self.runtime.block_on(self.logout()) {
                Ok(()) => Response::Ok,
                Err(message) => Response::Error { message },
            },
            Request::Taildrop { on } => match self.runtime.block_on(set_taildrop(&self.shared, on))
            {
                Ok(()) => Response::Ok,
                Err(message) => Response::Error { message },
            },
            Request::TakeFile { name, offset } => {
                match self
                    .wanted_peerapi()
                    .and_then(|api| api.chunk(&name, offset))
                {
                    Ok((data, end)) => Response::FileChunk {
                        data: base64::engine::general_purpose::STANDARD.encode(data),
                        end,
                    },
                    Err(message) => Response::Error { message },
                }
            }
            Request::FileTaken { name } => {
                match self.wanted_peerapi().and_then(|api| api.taken(&name)) {
                    Ok(()) => Response::Ok,
                    Err(message) => Response::Error { message },
                }
            }
            Request::Ping { address } => self
                .runtime
                .block_on(ping(&self.shared, address))
                .unwrap_or_else(|message| Response::Error { message }),
            Request::MeasureExitNodes => {
                *lock(&self.shared.measure_until) = Some(tokio::time::Instant::now() + MEASURE_FOR);
                // Wakes the exit node's watch, which pings.
                self.shared.wake_exit_watch.notify_one();
                Response::Ok
            }
            // The Keeper waits for it, outside its lock; here only the count is said.
            Request::WaitForChange { .. } => Response::Changed {
                count: self.shared.changes.wait(None, Duration::ZERO),
            },
            // Started, not waited for: the Keeper's lock is held while a request is answered (#10).
            Request::CheckForPortal => match portal::start_check(&self.shared, &self.runtime) {
                Ok(()) => Response::Ok,
                Err(message) => Response::Error { message },
            },
            Request::PortalWindow { open: true } => match portal::open_window(&self.shared) {
                Ok(()) => Response::Ok,
                Err(message) => Response::Error { message },
            },
            Request::PortalWindow { open: false } => {
                portal::end_window(&self.shared, "the user ended it");
                Response::Ok
            }
            Request::Network => match self.runtime.block_on(self.shared.device.network_report()) {
                Ok(report) => Response::Network(network_report(report)),
                Err(e) => Response::Error {
                    message: e.to_string(),
                },
            },
            Request::AllowsUpdate { allows_update } => match self.runtime.block_on(
                told_allows_update(&self.shared, allows_update, std::time::Instant::now()),
            ) {
                Ok(()) => Response::Ok,
                Err(message) => Response::Error { message },
            },
            Request::Apply { settings_yaml } => match Settings::from_yaml(&settings_yaml) {
                Ok((settings, _)) => {
                    debug_log::set(&settings.debug_log);
                    note_exit_node_resolvers(&settings);
                    if !portal::window_allowed(&settings) {
                        portal::end_window(&self.shared, "the settings no longer allow it");
                    }
                    *lock(&self.shared.settings) = settings;
                    self.shared.refresh.notify_one();
                    Response::Ok
                }
                Err(e) => Response::Error {
                    message: format!("the settings can't be used: {e}"),
                },
            },
        }
    }

    /// The status, with the current state and the files that wait now.
    pub fn status(&self) -> Status {
        status_of(&self.shared)
    }

    /// Packets from macOS for the tailnet. Queries to MagicDNS are answered here; the rest are
    /// dropped until the device is signed in.
    ///
    /// It waits while the tailnet's side is full, at most `SEND_WAIT`, so it must not be called from the engine's own
    /// threads: macOS calls it from the queue of its packet flow. A panic would end the extension, and what was blocked
    /// would leave directly until macOS starts it again; `Faults::guard` keeps it to these packets.
    pub fn packets_from_os(&self, packets: &[&[u8]]) {
        let faults = &self.shared.faults;
        faults.guard(&faults.from_mac, "packets from macOS", || {
            self.pass_from_os(packets);
        });
    }

    fn pass_from_os(&self, packets: &[&[u8]]) {
        use taillight_core::routes::{Header, TCP, UDP, is_beyond};
        let mut for_tailnet = Vec::with_capacity(packets.len());
        // A peer that Tailnet Lock lets reach only the PeerAPI gets nothing of this Mac's apps (#23).
        let peerapi_only = lock(&self.shared.peerapi_only).clone();
        let subnets = lock(&self.shared.subnet_routes).clone();
        let mut exit_node_bytes = 0;
        // The same destination, packet after packet, in a bulk flow: asked once.
        let mut to = LastAnswer::default();
        for &packet in packets {
            // Read once; each check below needs what it says, so a packet it can't read passes on as before.
            if let Some(header) = Header::parse(packet) {
                let (refused, beyond) = to.get(header.destination, |to| {
                    (peerapi_only.contains(&to), is_beyond(to, &subnets))
                });
                if refused {
                    continue;
                }
                if dns::is_magic_dns(header.destination) {
                    // Never into the tailnet: answered here, or dropped if that can't start.
                    if header.protocol == TCP && dns_tcp::is_for_magic_dns(packet) {
                        if let Some(dns_tcp) = self.dns_tcp() {
                            dns_tcp.take(packet);
                        }
                        continue;
                    }
                    if header.protocol == UDP
                        && let Some(query) = udp::parse(packet).filter(dns::is_query)
                    {
                        self.answer_dns(query.src, query.dst, query.payload.to_vec());
                        continue;
                    }
                }
                if beyond {
                    exit_node_bytes += packet.len();
                }
            }
            for_tailnet.push(packet);
        }
        if !for_tailnet.is_empty() {
            let (count, bytes) = (for_tailnet.len(), for_tailnet.iter().map(|p| p.len()).sum());
            let started = std::time::Instant::now();
            let sent = self.runtime.block_on(self.shared.send(&for_tailnet));
            let took = started.elapsed();
            self.shared
                .traffic
                .from_mac
                .record(count, bytes, exit_node_bytes, took, sent.is_err());
            self.shared.traffic.moved();
            if let Err(message) = sent {
                tracing::debug!(%message, "packets from macOS were not taken");
            }
        }
    }

    /// Answers a DNS query from macOS in the background: `client` asked `server`.
    fn answer_dns(&self, client: SocketAddr, server: SocketAddr, payload: Vec<u8>) {
        let shared = self.shared.clone();
        self.runtime.spawn(async move {
            let send = |packet| shared.send_or_drop(vec![packet]);
            let reply = shared.dns.query(&send, client, server, &payload).await;
            if let Some(reply) = reply
                && let Err(message) = shared.os.write_packets(vec![PacketMut::from(&reply[..])])
            {
                tracing::warn!(%message, "a DNS answer was not taken");
            }
        });
    }

    /// MagicDNS over TCP, started if it doesn't run.
    fn dns_tcp(&self) -> Option<Arc<dns_tcp::DnsTcp>> {
        let mut running = lock(&self.shared.dns_tcp);
        if let Some(dns_tcp) = running.as_ref().filter(|it| it.runs()) {
            return Some(dns_tcp.clone());
        }
        let weak = Arc::downgrade(&self.shared);
        let answer = move |query: Vec<u8>| {
            let weak = weak.clone();
            async move {
                let shared = weak.upgrade()?;
                let send = |packet| shared.send_or_drop(vec![packet]);
                shared.dns.answer(&send, &query, true).await
            }
        };
        let weak = Arc::downgrade(&self.shared);
        let out = move |packet: Vec<u8>| {
            if let Some(shared) = weak.upgrade()
                && let Err(message) = shared.os.write_packets(vec![PacketMut::from(&packet[..])])
            {
                tracing::debug!(%message, "a packet of MagicDNS over TCP was not taken");
            }
        };
        match self.runtime.block_on(dns_tcp::DnsTcp::start(answer, out)) {
            Ok(dns_tcp) => {
                let dns_tcp = Arc::new(dns_tcp);
                *running = Some(dns_tcp.clone());
                Some(dns_tcp)
            }
            Err(message) => {
                tracing::warn!(%message, "MagicDNS over TCP can't start");
                None
            }
        }
    }

    /// The Mac is about to sleep.
    pub fn sleep(&self) {
        tracing::info!("the Mac sleeps");
        lock(&self.shared.rest).asleep = true;
        portal::end_window(&self.shared, "the Mac went to sleep");
    }

    /// The Mac woke up: for a moment the exit node's silence does not count against it.
    pub fn wake(&self) {
        tracing::info!("the Mac woke up");
        let mut rest = lock(&self.shared.rest);
        rest.asleep = false;
        rest.unsettled_at = Some(tokio::time::Instant::now());
        drop(rest);
        self.shared.dns.doh.forget();
        self.shared.refresh.notify_one();
    }

    /// The settings as they are now.
    fn settings(&self) -> Settings {
        lock(&self.shared.settings).clone()
    }

    /// Whether macOS has the tunnel's default routes, so that internet traffic goes nowhere without the engine.
    fn keeps_internet_in(&self) -> bool {
        plan::leaving(None, lock(&self.shared.applied).tunnel.as_ref()).blocking
    }

    /// Lets go whoever waits in [`Engine::packets_from_os`]: a stop follows.
    fn let_go(&self) {
        self.shared.stopping.send_replace(true);
    }

    /// Stops the device, waiting for it to clean up (at most `STOP_TIMEOUT`), then its tasks. Called from macOS's
    /// queue, not from the engine's threads. A file still coming is not reset, unlike when only Taildrop stops: the
    /// device closes too, so its sender sees this Mac go as if it went to sleep (docs/plan.md).
    pub fn stop(self) {
        self.let_go();
        let device = &self.shared.device;
        // Forced: the engine's tasks still hold the device through `Shared`, and a plain shutdown would only count
        // this reference down.
        let stopped = self
            .runtime
            .block_on(device.force_shutdown(Some(STOP_TIMEOUT)));
        if stopped != tailscale::ShutdownStatus::Success {
            tracing::warn!(?stopped, "the device did not stop in time");
        }
        self.runtime.shutdown_timeout(STOP_TIMEOUT);
    }
}

/// Waits until control has said whether a login is needed, then answers a login request.
/// Called from threads outside the runtime: the timer is made inside `block_on`, where the runtime's clock is.
fn login_answer(runtime: &Runtime, phase: &watch::Sender<Phase>, wait: Duration) -> Response {
    let mut phases = phase.subscribe();
    // A timeout leaves Starting, answered below.
    runtime.block_on(async {
        tokio::time::timeout(wait, phases.wait_for(|phase| *phase != Phase::Starting))
            .await
            .is_ok()
    });
    match phase.borrow().clone() {
        Phase::NeedsLogin(url) => Response::NeedsLogin { url },
        Phase::NeedsApproval => Response::Error {
            message: "signed in; an admin of the tailnet has to approve this Mac".into(),
        },
        Phase::Running => Response::Ok,
        // Answered by Engine::message before this; here only if the key expired meanwhile.
        Phase::KeyExpired => Response::Error {
            message: KEY_EXPIRED.into(),
        },
        Phase::Failed(message) => Response::Error { message },
        Phase::Starting => Response::Error {
            message: "control has not answered yet; try again".into(),
        },
    }
}

impl Engine {
    /// Signs out: control expires the node key, and a new one is saved for the next sign-in. The
    /// app then disconnects.
    /// The PeerAPI, for an app that takes files from it.
    fn wanted_peerapi(&self) -> Result<Arc<peerapi::PeerApi>, String> {
        let api = lock(&self.shared.peerapi).clone();
        api.inspect(|api| api.wanted())
            .ok_or_else(|| "Taildrop is off".into())
    }

    async fn logout(&self) -> Result<(), String> {
        self.shared
            .device
            .logout()
            .await
            .map_err(|e| e.to_string())?;
        renew_node_key(&self.shared.state_dir, &self.shared.keys, false).await?;
        forget_addresses(&self.shared);
        // The next sign-in may be to another tailnet, whose lock the old chain would refuse. The fork holds the
        // chain it opened until the engine starts again, which a sign-in after this one asks for.
        self.shared.signed_out.store(true, Ordering::Relaxed);
        forget_tailnet_lock(&self.shared.state_dir)?;
        self.shared
            .phase
            .send_replace(Phase::NeedsLogin(String::new()));
        Ok(())
    }
}

/// Removes Tailnet Lock's chain: the device is signed out, and the chain belongs to the tailnet it was in.
fn forget_tailnet_lock(state_dir: &Path) -> Result<(), String> {
    let path = state_dir.join(TAILNET_LOCK_FOLDER);
    match std::fs::remove_dir_all(&path) {
        Ok(()) => {
            tracing::info!("signed out: the Tailnet Lock chain is removed");
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "signed out, but the Tailnet Lock chain in {} could not be removed: {e}",
            path.display()
        )),
    }
}

/// Saves a new node key where the keys are, keeping the machine key (Go's `regen`). With `keep_old`,
/// the old public key goes into `renew.yaml`, for the next registration to name; without, any
/// `renew.yaml` goes, as after signing out the node starts afresh.
async fn renew_node_key(
    state_dir: &std::path::Path,
    keys: &Keys,
    keep_old: bool,
) -> Result<(), String> {
    let mut state = keys.load().await?;
    let old = state.renew_node_key();
    let renew = state_dir.join(taillight_core::renew::FILE);
    if keep_old {
        std::fs::write(&renew, taillight_core::renew::to_yaml(&old.to_string()))
            .map_err(|e| format!("can't write {}: {e}", renew.display()))?;
    } else {
        forget_old_node_key(state_dir);
    }
    keys.save(&state).await?;
    tracing::info!(%old, keep_old, "saved a new node key; it is used from the next start");
    Ok(())
}

/// The node key this node is moving away from, from `renew.yaml`, if there is one.
fn old_node_key(state_dir: &std::path::Path) -> Option<tailscale::keys::NodePublicKey> {
    let path = state_dir.join(taillight_core::renew::FILE);
    let text = std::fs::read_to_string(&path).ok()?;
    let parsed = taillight_core::renew::from_yaml(&text)
        .and_then(|key| key.parse().map_err(|_| format!("{key} is not a node key")));
    match parsed {
        Ok(key) => Some(key),
        Err(message) => {
            tracing::warn!(%message, "the old node key is left out");
            None
        }
    }
}

/// Removes `renew.yaml`: the node has moved to its new key, or starts afresh.
fn forget_old_node_key(state_dir: &std::path::Path) {
    let path = state_dir.join(taillight_core::renew::FILE);
    match std::fs::remove_file(&path) {
        Ok(()) => tracing::info!("signed in with the new node key"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(error = %e, "can't remove {}", path.display()),
    }
}

/// A lock whose holder panicked still guards consistent data here: every critical section is a single assignment.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Sets the tunnel's settings for a `phase` before [`Phase::Running`]: with an exit node wanted and `when_no_exit_node`
/// at `block`, internet traffic goes nowhere until there is one, also while control has not answered, and also before
/// this Mac's addresses are known (ADR 0007). Only to sign in, which takes a browser, it goes directly.
///
/// The status then says how internet traffic leaves from the settings macOS took, also when this failed: the fork sends
/// nothing to an exit node yet, so default routes in the tunnel block.
///
/// It waits for macOS, so it must not be called on the engine's threads without telling the runtime.
fn hold_back(shared: &Shared, phase: &Phase) -> Result<(), String> {
    let held = set_held_back(shared, phase);
    let leaving = plan::leaving(None, lock(&shared.applied).tunnel.as_ref());
    let mut status = lock(&shared.status);
    status.exit_node_id = leaving.exit_node_id;
    status.blocking = leaving.blocking;
    held
}

fn set_held_back(shared: &Shared, phase: &Phase) -> Result<(), String> {
    let settings = lock(&shared.settings).clone();
    let blocking = matches!(phase, Phase::Starting | Phase::Failed(_)) && held::blocks(&settings);
    if !blocking && lock(&shared.applied).tunnel.is_none() {
        return Ok(());
    }
    let addresses = lock(&shared.applied).addresses;
    let tunnel = held::tunnel(shared.os.as_ref(), &settings, addresses, blocking);
    if lock(&shared.applied).tunnel.as_ref() != Some(&tunnel) {
        tracing::info!(blocking, "the tunnel's settings until it has connected");
        shared.os.set_settings(&tunnel)?;
        lock(&shared.applied).tunnel = Some(tunnel);
    }
    Ok(())
}

/// Keeps [`hold_back`]'s settings in step with the phase, the settings and the Mac's networks. Never returns. Dropping it
/// never leaves a change of the settings under way.
async fn keep_holding_back(shared: &Shared) {
    let mut phases = shared.phase.subscribe();
    loop {
        let phase = phases.borrow_and_update().clone();
        if let Err(message) = tokio::task::block_in_place(|| hold_back(shared, &phase)) {
            tracing::warn!(%message, "the tunnel's settings were not changed");
        }
        tokio::select! {
            // It fails only without a sender, and `shared` has one.
            _ = phases.changed() => {}
            () = shared.refresh.notified() => {}
            () = tokio::time::sleep(REFRESH) => {}
        }
    }
}

/// The addresses from the last time this device was signed in.
fn saved_addresses(state_dir: &Path) -> Option<(Ipv4Addr, Ipv6Addr)> {
    let path = state_dir.join(addresses::FILE);
    let read = match std::fs::read_to_string(&path) {
        Ok(text) => addresses::from_yaml(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => Err(format!("{}: {e}", path.display())),
    };
    read.inspect_err(|message| tracing::warn!(%message, "the last addresses are unknown"))
        .ok()
}

/// Saves this device's addresses if they are new.
fn save_addresses(shared: &Shared, now: (Ipv4Addr, Ipv6Addr)) {
    if lock(&shared.applied).addresses == Some(now) {
        return;
    }
    let path = shared.state_dir.join(addresses::FILE);
    let saved = addresses::to_yaml(now).and_then(|text| {
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
    });
    match saved {
        Ok(()) => lock(&shared.applied).addresses = Some(now),
        Err(message) => {
            tracing::warn!(%message, "at the next start, internet traffic will not be held back");
        }
    }
}

/// Removes the saved addresses: the device is signed out.
fn forget_addresses(shared: &Shared) {
    lock(&shared.applied).addresses = None;
    let path = shared.state_dir.join(addresses::FILE);
    if let Err(e) = std::fs::remove_file(&path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(error = %e, "can't remove {}", path.display());
    }
}

async fn bring_up(shared: Arc<Shared>) {
    // A task of its own, so that a panic does not leave the phase as it was.
    let connecting = shared.clone();
    let connected = match tokio::spawn(async move { connect(&connecting).await }).await {
        Err(ended) if ended.is_panic() => {
            shared.broken("connecting");
            Err("connecting failed inside; see the system log".into())
        }
        // The runtime stops.
        Err(_) => return,
        Ok(connected) => connected,
    };
    if let Err(message) = connected {
        tracing::error!(%message, "the engine stopped");
        if *shared.phase.borrow() != Phase::KeyExpired {
            shared.phase.send_replace(Phase::Failed(message));
        }
        // The exit node can still be turned off.
        keep_holding_back(&shared).await;
    }
}

async fn connect(shared: &Arc<Shared>) -> Result<(), String> {
    let text = |e: tailscale::Error| e.to_string();
    tokio::select! {
        signed_in = sign_in(shared) => signed_in?,
        () = keep_holding_back(shared) => {}
    }
    // Signed in with the new key: control has moved the node to it.
    forget_old_node_key(&shared.state_dir);
    let PacketTunnel {
        sender,
        mut receiver,
    } = shared.device.packet_tunnel().await.map_err(text)?;
    *lock(&shared.sender) = Some(sender);
    let weak = Arc::downgrade(shared);
    shared.dns.doh.set_out(Arc::new(move |packet| {
        if let Some(shared) = weak.upgrade() {
            // One that does not fit is lost, as on a network: TCP sends it again.
            let _ = shared.send_or_drop(vec![packet]);
        }
    }));
    let for_os = shared.clone();
    tokio::spawn(async move {
        while let Some(packets) = receiver.recv_packets().await {
            let faults = &for_os.faults;
            faults.guard(&faults.to_mac, "packets for macOS", || {
                pass_to_os(&for_os, packets);
            });
        }
        // It ends with the device; before that, nothing comes in any more.
        for_os.broken("the tailnet's side");
    });
    keep(shared, "counting the traffic", log_traffic);
    // Before the addresses: control may send this Mac without them, and say why (fork #59).
    keep(
        shared,
        "following what control says",
        follow_control_messages,
    );
    refresh(shared).await?;
    let ipv4 = shared.device.ipv4_addr().await.map_err(text)?;
    save_addresses(
        shared,
        (ipv4, shared.device.ipv6_addr().await.map_err(text)?),
    );
    shared.phase.send_replace(Phase::Running);
    keep(shared, "following the tailnet", keep_current);
    keep(shared, "watching the exit node", watch_exit_node);
    keep(
        shared,
        "following the tunnel to each peer",
        follow_peer_health,
    );
    keep(shared, "watching for a captive portal", portal::watch);
    Ok(())
}

/// Runs `task` for as long as the engine does, also after a panic.
fn keep<F>(shared: &Arc<Shared>, what: &'static str, task: fn(Arc<Shared>) -> F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let shared = shared.clone();
    tokio::spawn(async move {
        let run = || task(shared.clone());
        shared.faults.keep_running(what, run).await;
    });
}

/// The status as the app sees it.
fn status_of(shared: &Shared) -> Status {
    let mut status = lock(&shared.status).clone();
    let peerapi = lock(&shared.peerapi).clone();
    status.peerapi_port = peerapi.as_ref().map(|api| api.port());
    {
        let portal = lock(&shared.portal);
        status.captive_portal = portal.found;
        status.portal_window_left = portal.window_left(tokio::time::Instant::now());
        status.portal_check = portal.asked;
    }
    status.portal_window_forbidden = !lock(&shared.settings).captive_portal_window;
    status.inbox = peerapi.map(|api| api.inbox()).unwrap_or_default();
    status.keys_not_in_keychain = shared.keys_not_in_keychain;
    status.control_messages = lock(&shared.control_messages).clone();
    status.allows_update_heard = Some(shared.allows_update_heard.load(Ordering::Relaxed));
    status.state = match &*shared.phase.borrow() {
        Phase::Starting => State::Starting,
        Phase::NeedsLogin(_) => State::NeedsLogin,
        Phase::NeedsApproval => State::NeedsMachineAuth,
        Phase::KeyExpired => {
            status.problem = KEY_EXPIRED.into();
            State::NeedsLogin
        }
        Phase::Running => State::Running,
        Phase::Failed(problem) => {
            status.problem.clone_from(problem);
            State::Stopped
        }
    };
    status
}

/// Bumps [`Shared::changes`] if what the app sees of the status, or the settings, changed since they were last looked
/// at: the app reads settings that the status doesn't show, such as the folder for received files, again after each
/// change (#29). The seconds left of a sign-in window are left out: the app counts them down itself while its menu is
/// open.
fn look_again(shared: &Shared) {
    let mut seen = lock(&shared.status_seen);
    let mut status = status_of(shared);
    status.portal_window_left = status.portal_window_left.map(|_| 0);
    let mut hasher = std::hash::DefaultHasher::new();
    ipc::encode(&status).hash(&mut hasher);
    lock(&shared.settings).to_yaml().hash(&mut hasher);
    let now = hasher.finish();
    if *seen != Some(now) {
        *seen = Some(now);
        shared.changes.bump();
    }
}

/// Looks at the status again after a refresh, a change of phase, or a change outside them ([`Shared::touched`]), while
/// an app waits; while none does, the next wait looks first ([`Changes`]).
async fn report_changes(shared: Arc<Shared>) {
    let (mut refreshed, mut phases) = (shared.refreshed.subscribe(), shared.phase.subscribe());
    let weak = Arc::downgrade(&shared);
    shared.changes.set_look(Some(Arc::new(move || {
        if let Some(shared) = weak.upgrade() {
            look_again(&shared);
        }
    })));
    loop {
        if shared.changes.anyone_waits() {
            look_again(&shared);
        }
        tokio::select! {
            changed = refreshed.changed() => if changed.is_err() { return },
            changed = phases.changed() => if changed.is_err() { return },
            () = shared.touched.notified() => {}
        }
    }
}

/// Packets from the tailnet: those for the engine's own parts go there, the rest to macOS.
fn pass_to_os(shared: &Shared, mut packets: Vec<PacketMut>) {
    use taillight_core::routes::{Header, ICMP, TCP, UDP, is_beyond, is_host_scoped};
    let peerapi = lock(&shared.peerapi).clone();
    let peerapi_only = lock(&shared.peerapi_only).clone();
    let subnets = lock(&shared.subnet_routes).clone();
    let (mut beyond, mut exit_node_bytes) = (0, 0);
    // The same source, packet after packet, in a bulk flow: asked once.
    let mut from = LastAnswer::default();
    packets.retain(|packet| {
        // Read once; each taker is asked only for its own protocol, and checks without a lock whether it waits.
        // They come before the refusal below, so each must take only what it asked for, by source address and port:
        // a reply from the resolver at the port that waits for it, its own echo, its own flow, or the PeerAPI's port,
        // which a PeerAPI-only peer may reach anyway (#38).
        let header = Header::parse(packet);
        let protocol = header.map(|h| h.protocol);
        let taken = match protocol {
            Some(UDP) => shared.dns.take_reply(packet),
            Some(TCP) => {
                shared.dns.doh.take(packet) || peerapi.as_ref().is_some_and(|api| api.take(packet))
            }
            Some(ICMP) => shared.pinger.take_reply(packet),
            _ => false,
        };
        let Some(header) = header.filter(|_| !taken) else {
            return !taken;
        };
        // Beyond the PeerAPI, a peer that Tailnet Lock lets reach only that reaches nothing of this Mac. No device
        // sends from this Mac's own loopback, link-local, multicast or broadcast addresses.
        let (refused, from_beyond) = from.get(header.source, |from| {
            (
                peerapi_only.contains(&from) || is_host_scoped(from),
                is_beyond(from, &subnets),
            )
        });
        if refused {
            return false;
        }
        if from_beyond {
            beyond += 1;
            exit_node_bytes += packet.len();
        }
        true
    });
    if packets.is_empty() {
        return;
    }
    shared
        .from_beyond
        .fetch_add(beyond as u64, Ordering::Relaxed);
    let (count, bytes) = (
        packets.len(),
        packets.iter().map(|packet| packet.len()).sum(),
    );
    let started = std::time::Instant::now();
    let written = shared.os.write_packets(packets);
    let took = started.elapsed();
    shared
        .traffic
        .to_mac
        .record(count, bytes, exit_node_bytes, took, written.is_err());
    shared.traffic.moved();
    if let Err(message) = written {
        tracing::warn!(%message, "packets for macOS were not taken");
    }
}

/// What a batch's checks said of the last address they were asked about. It lives as long as one batch, whose
/// settings (subnet routes, PeerAPI-only peers) are read once at its start, so the address is all an answer depends on.
#[derive(Default)]
struct LastAnswer<T> {
    last: Option<(IpAddr, T)>,
}

impl<T: Copy> LastAnswer<T> {
    /// The answer for `address`: the last one if it was for the same address, else what `ask` says.
    fn get(&mut self, address: IpAddr, ask: impl FnOnce(IpAddr) -> T) -> T {
        match self.last {
            Some((last, answer)) if last == address => answer,
            _ => {
                let answer = ask(address);
                self.last = Some((address, answer));
                answer
            }
        }
    }
}

/// Starts or stops taking files (Taildrop): the PeerAPI on this Mac's tailnet addresses, on the tunnel's
/// own TCP/IP stack, and advertised to peers. Starting needs the device signed in.
async fn set_taildrop(shared: &Arc<Shared>, on: bool) -> Result<(), String> {
    let _changing = shared.changing_peerapi.lock().await;
    shared.taildrop_on.store(on, Ordering::Relaxed);
    let running = lock(&shared.peerapi).clone();
    if let Some(api) = running.as_ref().filter(|_| on) {
        api.wanted();
    }
    if on == running.is_some() {
        return Ok(());
    }
    if !on {
        let stopped = lock(&shared.peerapi).take();
        // A file still coming is cut: its sender hears it at once.
        if let Some(api) = stopped {
            api.stop().await;
        }
        return shared
            .device
            .set_peerapi_port(None)
            .await
            .map_err(|e| format!("the PeerAPI can't be withdrawn: {e}"));
    }
    start_taildrop(shared, peerapi_port()).await
}

/// Starts the PeerAPI on `port`, and has it started again on the same port whenever it ends by itself. Called with
/// [`Shared::changing_peerapi`] held, with none running.
async fn start_taildrop(shared: &Arc<Shared>, port: u16) -> Result<(), String> {
    shared.sender()?;
    #[cfg(test)]
    if shared
        .fail_peerapi_starts
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
        .is_ok()
    {
        return Err("a start that fails, for a test".into());
    }
    let text = |e: tailscale::Error| e.to_string();
    let ips = vec![
        IpAddr::V4(shared.device.ipv4_addr().await.map_err(text)?),
        IpAddr::V6(shared.device.ipv6_addr().await.map_err(text)?),
    ];
    let weak = Arc::downgrade(shared);
    let senders: Arc<taillight_taildrop::Senders> = Arc::new({
        let weak = weak.clone();
        move |from| {
            weak.upgrade()
                .and_then(|shared| may_send(&lock(&shared.status), from))
        }
    });
    let out = move |packet| {
        if let Some(shared) = weak.upgrade() {
            let _ = shared.send_or_drop(vec![packet]);
        }
    };
    let api = peerapi::PeerApi::start(
        ips,
        port,
        shared.state_dir.join(TAILDROP_FOLDER),
        senders,
        out,
    )
    .await?;
    let weak = Arc::downgrade(shared);
    api.on_arrival(move || {
        if let Some(shared) = weak.upgrade() {
            shared.touched.notify_one();
        }
    });
    let api = Arc::new(api);
    *lock(&shared.peerapi) = Some(api.clone());
    let advertised = shared.device.set_peerapi_port(Some(port)).await;
    if advertised.is_err() {
        // So that the next request tries again.
        lock(&shared.peerapi).take();
    } else {
        tokio::spawn(heal_taildrop(Arc::downgrade(shared), &api));
    }
    advertised.map_err(|e| format!("the PeerAPI can't be advertised: {e}"))
}

/// Waits for `api` to end, and if it ended by itself while it is still the one running, as when a fault ended its
/// stack's task (#45), starts it again on the same port, after a pause that grows with each restart and within a limit
/// ([`peerapi::Restarts`]). A start that fails is tried again in the same way. One that was stopped or replaced, or that
/// the app no longer wants, is left as it is, and isn't counted.
fn heal_taildrop(
    shared: std::sync::Weak<Shared>,
    api: &Arc<peerapi::PeerApi>,
) -> impl Future<Output = ()> + Send + 'static {
    let ended = api.ended();
    let port = api.port();
    // The PeerAPI to replace: the one that ended, and after a start that failed, none.
    let mut ours = Some(Arc::downgrade(api));
    async move {
        ended.await;
        loop {
            let pause = {
                let Some(shared) = shared.upgrade() else {
                    return;
                };
                let _changing = shared.changing_peerapi.lock().await;
                if !still_to_heal(&shared, ours.as_ref()) {
                    return;
                }
                lock(&shared.restarts).next(std::time::Instant::now())
            };
            let pause_ms = pause.as_millis() as u64;
            if ours.is_some() {
                tracing::warn!(
                    port,
                    pause_ms,
                    "the PeerAPI ended by itself: it starts again"
                );
            } else {
                tracing::warn!(port, pause_ms, "the PeerAPI is tried again");
            }
            tokio::time::sleep(pause).await;
            let Some(shared) = shared.upgrade() else {
                return;
            };
            let _changing = shared.changing_peerapi.lock().await;
            if !still_to_heal(&shared, ours.as_ref()) {
                return;
            }
            lock(&shared.peerapi).take();
            // Boxed, as starting it again starts this again.
            let again: std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + Send>> =
                Box::pin(start_taildrop(&shared, port));
            match again.await {
                Ok(()) => return,
                Err(message) => {
                    tracing::error!(%message, "the PeerAPI did not start again: it is tried again");
                    ours = None;
                }
            }
        }
    }
}

/// Whether the PeerAPI is still to be started again by [`heal_taildrop`]: the engine isn't stopping, the app still
/// wants files taken, and what runs is still `ours`, the one that ended, or none after a start that failed. Called with
/// [`Shared::changing_peerapi`] held.
fn still_to_heal(shared: &Shared, ours: Option<&std::sync::Weak<peerapi::PeerApi>>) -> bool {
    if *shared.stopping.borrow() || !shared.taildrop_on.load(Ordering::Relaxed) {
        return false;
    }
    match (lock(&shared.peerapi).as_ref(), ours) {
        (Some(running), Some(ours)) => std::sync::Weak::ptr_eq(&Arc::downgrade(running), ours),
        (None, None) => true,
        _ => false,
    }
}

/// MagicDNS's names, as [`plan::magic_dns_records`] has them, with control's extra records.
fn magic_dns_records(
    shared: &Shared,
    tailnet_dns: &TailnetDns,
    me: &ipc::Device,
    peers: &[Peer],
) -> taillight_core::magic_dns::Records {
    let mut records = plan::magic_dns_records(tailnet_dns, me, peers);
    if let Some((config, _)) = &lock(&shared.applied).dns {
        for extra in &config.extra_records {
            records.add(&extra.name, extra.address);
        }
    }
    records
}

/// Stops taking files if the app no longer asks for them.
async fn stop_unwanted_taildrop(shared: &Arc<Shared>) -> Result<(), String> {
    if lock(&shared.peerapi)
        .as_ref()
        .is_some_and(|api| api.is_unwanted())
    {
        tracing::info!("no files are taken: the app is gone");
        set_taildrop(shared, false).await?;
    }
    Ok(())
}

/// One of [`PEERAPI_PORTS`], different at each start, as Go's.
fn peerapi_port() -> u16 {
    use std::hash::BuildHasher;
    let drawn = std::hash::RandomState::new().hash_one(0);
    PEERAPI_PORTS.start + (drawn % PEERAPI_PORTS.len() as u64) as u16
}

/// The name of the peer at `from`, if it may send this Mac files: the same user's, untagged.
fn may_send(status: &Status, from: IpAddr) -> Option<taillight_taildrop::Sender> {
    let me = status.this_device.as_ref()?;
    let peer = status
        .peers
        .iter()
        .find(|peer| peer.addresses().any(|a| a == from))?;
    taillight_core::taildrop::may_send(peer, me).then(|| taillight_taildrop::Sender {
        key: peer.key.clone(),
        name: peer.name.clone(),
    })
}

/// Logs the traffic's counts every few seconds while there is traffic, to see where a slow transfer waits.
async fn log_traffic(shared: Arc<Shared>) {
    // Also keeps the last hour's seconds for the traffic window.
    // Each second goes to the debug log; the info log has a line a minute.
    let (mut minute, mut seconds) = ((0u64, 0u64, 0u64, 0u64), 0);
    let mut every = tokio::time::interval(TRAFFIC_LOG);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut before: Result<_, String> = Err(String::new());
    let mut last_at: Option<u64> = None;
    let mut quiet = false;
    loop {
        if quiet && !shared.traffic.is_watched(TRAFFIC_WATCHED) {
            // Nothing through the tunnel, and nobody looking: read again when packets go or in a while.
            shared.traffic.idle.store(true, Ordering::Relaxed);
            tokio::select! {
                () = shared.traffic.wake.notified() => {}
                () = tokio::time::sleep(TRAFFIC_IDLE) => {}
            }
            shared.traffic.idle.store(false, Ordering::Relaxed);
            every.reset();
        } else {
            every.tick().await;
        }
        let (to_mac, from_mac) = (shared.traffic.to_mac.take(), shared.traffic.from_mac.take());
        let counters = shared.os.counters();
        if let Err(why) = &counters
            && before.as_ref().err() != Some(why)
        {
            tracing::warn!("the graph shows only the tunnel's traffic: {why}");
        }
        let (sent_bytes, received_bytes) = match (&before, &counters) {
            (Ok(before), Ok(now)) => taillight_core::traffic::between(before, now),
            _ => (from_mac.bytes, to_mac.bytes),
        };
        before = counters;
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let packets = to_mac.packets + from_mac.packets;
        quiet = packets == 0;
        // Each second since the last sample gets its share, so that a quiet while leaves neither a gap nor a spike.
        let spread = last_at.map_or(1, |last| at.saturating_sub(last).clamp(1, SPREAD_AT_MOST));
        last_at = Some(at);
        let mut history = lock(&shared.history);
        for back in (0..spread).rev() {
            let share = |bytes: u64| bytes / spread + u64::from(back == 0) * (bytes % spread);
            let newest = back == 0;
            history.push(taillight_core::traffic::Sample {
                at: at - back,
                sent_bytes: share(sent_bytes),
                received_bytes: share(received_bytes),
                sent_packets: if newest { from_mac.packets } else { 0 },
                received_packets: if newest { to_mac.packets } else { 0 },
                exit_node_bytes: if newest {
                    from_mac.exit_node_bytes + to_mac.exit_node_bytes
                } else {
                    0
                },
            });
        }
        drop(history);
        if packets > 0 {
            tracing::debug!(target: "taillight_engine::traffic", "to the Mac: {to_mac}; from the Mac: {from_mac}");
        }
        minute.0 += to_mac.packets;
        minute.1 += to_mac.bytes;
        minute.2 += from_mac.packets;
        minute.3 += from_mac.bytes;
        seconds += spread;
        if seconds >= 60 {
            let (to_packets, to_bytes, from_packets, from_bytes) = minute;
            if to_packets + from_packets > 0 {
                tracing::info!(
                    target: "taillight_engine::traffic",
                    "the last minute: to the Mac {to_packets} packets, {to_bytes} bytes; from the Mac {from_packets} packets, {from_bytes} bytes"
                );
            }
            (minute, seconds) = ((0, 0, 0, 0), 0);
        }
    }
}

/// Whether an error stands until something changes: what control said about this device.
fn is_final(error: &tailscale::Error) -> bool {
    matches!(
        error,
        tailscale::Error::AuthKeyRejected
            | tailscale::Error::RegistrationRejected(_)
            | tailscale::Error::NodeKeyExpired
    )
}

/// The phase for an auth state while signing in; `None` once authorized, when the netmap is awaited.
fn sign_in_phase(state: &AuthState) -> Option<Phase> {
    match state {
        AuthState::NotAuthorized(url) => Some(Phase::NeedsLogin(url.to_string())),
        AuthState::NeedsApproval => Some(Phase::NeedsApproval),
        AuthState::Authorized => None,
    }
}

/// Returns once the device is signed in and the first netmap has come, trying again after errors
/// that can pass (the network, control restarting) and keeping the phase current meanwhile.
async fn sign_in(shared: &Arc<Shared>) -> Result<(), String> {
    loop {
        let result = tokio::select! {
            result = shared.device.self_node() => result.map(|_| ()),
            error = follow_auth(shared) => Err(error),
        };
        match result {
            Ok(()) => return Ok(()),
            Err(tailscale::Error::NodeKeyExpired) => {
                tracing::warn!("this Mac's node key has expired: sign in again");
                shared.phase.send_replace(Phase::KeyExpired);
                return Err(KEY_EXPIRED.into());
            }
            Err(e) if is_final(&e) => return Err(e.to_string()),
            Err(e) => {
                tracing::warn!(error = %e, "signing in failed; trying again");
                tokio::time::sleep(SIGN_IN_RETRY).await;
            }
        }
    }
}

/// Keeps the phase in step with control's answer on authorization; returns only an error.
async fn follow_auth(shared: &Arc<Shared>) -> tailscale::Error {
    loop {
        match shared.device.is_authorized().await {
            Ok(state) => {
                if let Some(phase) = sign_in_phase(&state) {
                    shared.phase.send_if_modified(|current| {
                        let changed = *current != phase;
                        *current = phase;
                        changed
                    });
                }
            }
            Err(e) => return e,
        }
        tokio::time::sleep(AUTH_POLL).await;
    }
}

/// Refreshes every few seconds, after each change of the settings, and as soon as the peers change: a peer that
/// Tailnet Lock lets reach only the PeerAPI is cut off at once, not up to [`REFRESH`] later (#23).
async fn keep_current(shared: Arc<Shared>) {
    let mut peer_changes = None;
    loop {
        if peer_changes.is_none() {
            // It fails until the device's runtime is up; the next round tries again.
            match shared.device.peer_changes().await {
                Ok(changes) => peer_changes = Some(changes),
                Err(e) => tracing::debug!(error = %e, "the peers' changes can't be watched yet"),
            }
        }
        let every = if lock(&shared.settings).wants_exit_node() {
            REFRESH_SOON
        } else {
            REFRESH
        };
        if !next_refresh(&shared.refresh, peer_changes.as_mut(), every).await {
            tracing::warn!("the peers' changes stopped; reading them every few seconds");
            peer_changes = None;
        }
        if let Err(message) = stop_unwanted_taildrop(&shared).await {
            tracing::warn!(%message, "Taildrop was not stopped");
        }
        if let Err(message) = refresh(&shared).await {
            tracing::warn!(%message, "the routes and the status were not refreshed");
        }
        *lock(&shared.refreshed_at) = std::time::Instant::now();
        let now_in_place = lock(&shared.failover).current().map(str::to_owned);
        shared.in_place.send_if_modified(|in_place| {
            let changed = *in_place != now_in_place;
            if changed {
                in_place.clone_from(&now_in_place);
            }
            changed
        });
        shared
            .refreshed
            .send_modify(|count| *count = count.wrapping_add(1));
    }
}

/// Says in the log when Taillight's default resolvers stand in for an empty `exit_node_resolvers`.
fn note_exit_node_resolvers(settings: &Settings) {
    if settings.exit_node_resolvers_defaulted() {
        tracing::warn!(
            resolvers = ?settings.exit_node_resolvers_in_use(),
            "exit_node_resolvers is empty: the defaults are asked through the exit node"
        );
    }
}

/// Waits for a reason to refresh: a change of the settings, of the peers, or `every`. False if the peers' changes
/// ended, as when the device's runtime stops.
async fn next_refresh(
    refresh: &Notify,
    peer_changes: Option<&mut watch::Receiver<u64>>,
    every: Duration,
) -> bool {
    let changed = async {
        match peer_changes {
            Some(changes) => changes.changed().await.is_ok(),
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        () = refresh.notified() => true,
        () = tokio::time::sleep(every) => true,
        ok = changed => ok,
    }
}

/// Probes the exit node in use through it, and makes the choice again when it fails: ADR 0007. A
/// round answers if any of the exit node resolvers does; resolvers on the bypass list are not asked,
/// and with none left the node is not judged.
async fn watch_exit_node(shared: Arc<Shared>) {
    let mut in_place = shared.in_place.subscribe();
    let mut seen = (shared.traffic.from_mac.total(), tokio::time::Instant::now());
    let mut pinged_at: Option<tokio::time::Instant> = None;
    // The node probed last, and whether its last round went unanswered.
    let mut last: Option<String> = None;
    let mut missed = false;
    // Whether this Mac sent anything in the last window that could tell.
    let mut busy = false;
    loop {
        let now = tokio::time::Instant::now();
        let total = shared.traffic.from_mac.total();
        let sent = total.saturating_sub(seen.0);
        let seconds = now.duration_since(seen.1).as_secs().max(1);
        if sent / seconds > BUSY_RATE {
            *lock(&shared.busy_at) = now;
        }
        if let Some(sending) = sending(sent, now.duration_since(seen.1)) {
            busy = sending;
            seen = (total, now);
        }
        // Only while one is wanted, or the app's menu asked so that it can say how each one is before one is
        // chosen: each ping opens a WireGuard session that tells the node's owner where this Mac is (#25).
        let wanted = lock(&shared.settings).wants_exit_node();
        if measuring(wanted, *lock(&shared.measure_until), now) && ping_due(&shared, pinged_at, now)
        {
            pinged_at = Some(now);
            tokio::spawn(ping_candidates(shared.clone()));
        }
        let pause = if wanted || measuring(wanted, *lock(&shared.measure_until), now) {
            probe_pause(missed, busy)
        } else {
            NOTHING_TO_WATCH
        };
        wait_or_new_exit_node(&shared, &mut in_place, last.as_deref(), pause).await;
        let Some(node) = in_place.borrow().clone() else {
            (last, missed) = (None, false);
            continue;
        };
        // A node just chosen gets a little longer for its first answer: its path may be new.
        let wait = if last.as_deref() == Some(node.as_str()) {
            PROBE_WAIT
        } else {
            PROBE_FIRST_WAIT
        };
        let before = shared.from_beyond.load(Ordering::Relaxed);
        let began = tokio::time::Instant::now();
        let probed = probe_round(&shared, wait).await;
        let traffic = shared.from_beyond.load(Ordering::Relaxed) > before;
        let now = tokio::time::Instant::now();
        let answered = round_answered(probed, traffic).filter(|&answered| {
            answered || {
                // Lost Wi-Fi looks like a dead exit node: look at the Mac's networks first.
                if let Ok(networks) = shared.os.local_networks() {
                    shared.networks_seen(&networks, now);
                }
                lock(&shared.rest).misses_count(now)
            }
        });
        last = Some(node.clone());
        let Some(answered) = answered else {
            missed = false;
            continue;
        };
        missed = !answered;
        let tunnel = if answered {
            None
        } else {
            tunnel_of(&shared, &node).await
        };
        if lock(&shared.failover).probed_with(
            &node,
            answered,
            tunnel,
            began.into_std(),
            now.into_std(),
        ) {
            missed = false;
            shared.refresh.notify_one();
        }
    }
}

/// What the tunnel says of the peer with the stable id `node`, if the fork says anything of it (#34).
async fn tunnel_of(shared: &Shared, node: &str) -> Option<failover::Tunnel> {
    let key = key_of(shared, node)?;
    let health = shared.device.peer_health().await.ok()?;
    let (_, health) = health.into_iter().find(|(k, _)| k.to_string() == key)?;
    Some(failover::Tunnel {
        last_received: health.last_received,
        unanswered_since: health.unanswered_since,
        handshake_pending_since: health.handshake_pending.map(|pending| pending.since),
        handshake_failed: health.handshake_failed,
    })
}

/// The node key of the peer with the stable id `node`, as text.
fn key_of(shared: &Shared, node: &str) -> Option<String> {
    let status = lock(&shared.status);
    Some(status.peers.iter().find(|d| d.id == node)?.key.clone())
}

/// What the tunnel says of the peer `key` that matters for the exit node in use: all but the times of the last packets
/// each way, which move on with each of them, and since when what was sent is unanswered, which comes and goes with
/// each round trip while there is traffic. When nothing answers for 15 s, the fork starts a handshake, so
/// `handshake_pending` tells that change (ts_tunnel endpoint.rs, `NoAnswer`).
fn health_that_matters(
    health: &[(String, tailscale::PeerHealth)],
    key: &str,
) -> Option<tailscale::PeerHealth> {
    let (_, health) = health.iter().find(|(k, _)| k == key)?;
    Some(tailscale::PeerHealth {
        last_received: None,
        last_sent: None,
        unanswered_since: None,
        ..health.clone()
    })
}

/// Whether the tunnel to the node in use, `key`, changed since `last`, which this then holds: so that the changes of
/// other peers, such as offline ones whose handshakes are repeated every 5 s, wake nothing (#34).
fn node_in_use_changed(
    last: &mut Option<(String, Option<tailscale::PeerHealth>)>,
    key: Option<&str>,
    health: &[(String, tailscale::PeerHealth)],
) -> bool {
    let Some(key) = key else {
        *last = None;
        return false;
    };
    let now = (key.to_owned(), health_that_matters(health, key));
    let changed = last.as_ref() != Some(&now);
    *last = Some(now);
    changed
}

/// Wakes the watch of the exit node in use when the fork says that the tunnel to it changed in a way that matters,
/// such as a handshake that waits or gave up, or a long silence: its next round comes at once (#34). The fork tells
/// changes for all peers at once, so the node in use's own are picked out.
async fn follow_peer_health(shared: Arc<Shared>) {
    let mut changes = match shared.device.peer_health_changes().await {
        Ok(changes) => changes,
        Err(e) => {
            tracing::warn!(error = %e, "the tunnel's word on its peers can't be followed");
            // Kept running: tries again later, not at once.
            tokio::time::sleep(PING_EVERY).await;
            return;
        }
    };
    let mut last = None;
    while changes.changed().await.is_ok() {
        changes.borrow_and_update();
        let Ok(health) = shared.device.peer_health().await else {
            continue;
        };
        let health: Vec<(String, tailscale::PeerHealth)> = health
            .into_iter()
            .map(|(k, h)| (k.to_string(), h))
            .collect();
        let node = shared.in_place.borrow().clone();
        let key = node.and_then(|node| key_of(&shared, &node));
        if node_in_use_changed(&mut last, key.as_deref(), &health) {
            shared.wake_exit_watch.notify_one();
        }
    }
}

/// Keeps [`Shared::control_messages`] as control says, and has a waiting app look again at each change.
async fn follow_control_messages(shared: Arc<Shared>) {
    let mut messages = match shared.device.control_messages().await {
        Ok(messages) => messages,
        Err(e) => {
            tracing::warn!(error = %e, "what control says of this Mac can't be followed");
            // Kept running: tries again later, not at once.
            tokio::time::sleep(PING_EVERY).await;
            return;
        }
    };
    loop {
        let now = control_messages(&messages.borrow_and_update());
        *lock(&shared.control_messages) = now;
        shared.touched.notify_one();
        if messages.changed().await.is_err() {
            return;
        }
    }
}

/// Control's messages as the app shows them, in the order of their IDs. Their text goes to the menu and the terminal
/// as it is, so it is cleaned here: see [`shown`] and [`link`].
fn control_messages(
    messages: &std::collections::BTreeMap<String, tailscale::DisplayMessage>,
) -> Vec<ipc::ControlMessage> {
    messages
        .values()
        .map(|m| {
            let action = m.primary_action.as_ref();
            let url = action.and_then(|a| link(&a.url)).unwrap_or_default();
            ipc::ControlMessage {
                title: shown(&m.title, 200),
                text: shown(&m.text, 1000),
                severity: shown(&m.severity, 20),
                impacts_connectivity: m.impacts_connectivity,
                action_label: if url.is_empty() {
                    String::new()
                } else {
                    action.map(|a| shown(&a.label, 60)).unwrap_or_default()
                },
                action_url: url,
            }
        })
        .collect()
}

/// Control's text as it may be shown: each control character, such as a line break or the start of a terminal's
/// escape sequence, becomes a space, each format character that could change how it reads ([`unseen`]) is left out, and
/// past `most` characters it is cut, with "…" in their place.
fn shown(text: &str, most: usize) -> String {
    let clean: String = text
        .chars()
        .filter(|c| !unseen(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean = clean.trim();
    if clean.chars().count() <= most {
        return clean.to_string();
    }
    let mut cut: String = clean.chars().take(most - 1).collect();
    cut.push('…');
    cut
}

/// Control's link, whole, or none: one that has a space, a control character or a format character ([`unseen`]) in it,
/// or is longer than 2048 characters, is dropped rather than cut.
fn link(url: &str) -> Option<String> {
    let fine = url.len() <= 2048
        && !url.is_empty()
        && !url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || unseen(c));
    fine.then(|| url.to_string())
}

/// Whether `c` is a format character (Unicode's category Cf) that isn't drawn but changes how what's around it reads: the
/// marks and overrides of direction, such as U+202E, which reverses the text after it, and the isolates U+2066 to
/// U+2069; zero-width spaces, the byte order mark and the invisible operators; the tags; and the rest of Cf (#44). The
/// zero-width non-joiner and joiner, U+200C and U+200D, stay: some scripts and emoji need them, and they move nothing.
fn unseen(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{600}'..='\u{605}'
            | '\u{61c}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{180e}'
            | '\u{200b}'
            | '\u{200e}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

/// The DERP regions as this Mac measured them last, for the exit nodes' tie-breaker (#34).
fn regions_of(report: &tailscale::NetworkReport) -> failover::Regions {
    failover::Regions {
        latency: report
            .regions
            .iter()
            .map(|r| (r.id.0.get(), (r.code.clone(), r.latency)))
            .collect(),
        home: report
            .regions
            .iter()
            .find(|r| r.is_home)
            .map(|r| r.id.0.get()),
    }
}

/// Whether a round shows the exit node in use works: a probe answered, or anything else came back
/// from beyond the tailnet through it meanwhile, such as a slow node's replies to this Mac's own
/// traffic. `None` if it can't be told.
fn round_answered(probed: Option<bool>, traffic: bool) -> Option<bool> {
    if traffic { Some(true) } else { probed }
}

/// Whether this Mac sent anything in a window of `window` in which it sent `sent` packets, or `None` if it sent nothing
/// in a window too short to tell, shorter than [`PROBE_BUSY`], such as after a round that a wake started at once: the
/// window then goes on. Without this, a busy Mac was taken for idle there, and its node in use probed only after
/// [`PROBE_IDLE`] (brianmacy/taillight#37).
fn sending(sent: u64, window: Duration) -> Option<bool> {
    if sent > 0 {
        Some(true)
    } else if window >= PROBE_BUSY {
        Some(false)
    } else {
        None
    }
}

/// How long to wait before the next round of probes: soon after one went unanswered, every
/// [`PROBE_BUSY`] while this Mac sends (see [`sending`]), else every [`PROBE_IDLE`].
fn probe_pause(missed: bool, busy: bool) -> Duration {
    if missed {
        PROBE_RETRY
    } else if busy {
        PROBE_BUSY
    } else {
        PROBE_IDLE
    }
}

/// Waits `pause`, or less if the exit node in place is no longer `last`, so a new one is probed as soon as a refresh
/// has put it in place, or if the watch is woken.
async fn wait_or_new_exit_node(
    shared: &Shared,
    in_place: &mut watch::Receiver<Option<String>>,
    last: Option<&str>,
    pause: Duration,
) {
    let until = tokio::time::sleep(pause);
    tokio::pin!(until);
    loop {
        if in_place.borrow_and_update().as_deref() != last {
            return;
        }
        tokio::select! {
            () = &mut until => return,
            () = shared.wake_exit_watch.notified() => return,
            changed = in_place.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

/// One round of probes through the exit node in use, to all its resolvers at once: whether any
/// answered, or `None` if none could be asked through it.
async fn probe_round(shared: &Arc<Shared>, wait: Duration) -> Option<bool> {
    let targets = probe_targets(&lock(&shared.settings));
    let mut probes = tokio::task::JoinSet::new();
    for target in targets {
        let shared = shared.clone();
        probes.spawn(async move {
            let send = |packet| shared.send_or_drop(vec![packet]);
            shared.dns.probe(&send, target, wait).await
        });
    }
    let mut answered = None;
    while let Some(result) = probes.join_next().await {
        match result.ok().flatten() {
            Some(true) => return Some(true),
            Some(false) => answered = Some(false),
            None => {}
        }
    }
    answered
}

/// Where a round of probes through the exit node asks: its resolvers, Taillight's defaults if the list is empty.
fn probe_targets(settings: &Settings) -> Vec<SocketAddr> {
    settings
        .exit_node_resolvers_in_use()
        .into_iter()
        .map(|ip| SocketAddr::new(ip, PORT))
        .collect()
}

/// Whether the exit nodes are measured at all: while one is wanted, or until the time the app's menu asked for.
fn measuring(wanted: bool, until: Option<tokio::time::Instant>, now: tokio::time::Instant) -> bool {
    wanted || until.is_some_and(|until| now < until)
}

/// Whether the candidate exit nodes are due a ping: every [`PING_EVERY`], and at once when one has
/// never been pinged.
fn ping_due(
    shared: &Shared,
    pinged_at: Option<tokio::time::Instant>,
    now: tokio::time::Instant,
) -> bool {
    if pinged_at.is_none_or(|at| now.duration_since(at) >= PING_EVERY) {
        return true;
    }
    // The status before the failover, as everywhere both are held: the other order can wait forever
    // on ping_candidates, which holds the status and waits for the failover.
    let status = lock(&shared.status);
    let failover = lock(&shared.failover);
    status
        .peers
        .iter()
        .any(|d| d.offers_exit_node() && d.online && failover.unpinged(&d.id))
}

/// Pings each online exit node, all at the same time, and makes the choice again: once, or
/// [`failover::MIN_ANSWERS`] + 1 times in a row for one without a score yet, so it has one within a
/// second or two. Logs what came back, so the log shows whether the pings work.
async fn ping_candidates(shared: Arc<Shared>) {
    let (ours, nodes) = {
        let status = lock(&shared.status);
        let Some(me) = &status.this_device else {
            return;
        };
        let failover = lock(&shared.failover);
        let now = tokio::time::Instant::now();
        let nodes: Vec<(String, String, Ipv4Addr, usize)> = status
            .peers
            .iter()
            .filter(|d| d.offers_exit_node() && d.online)
            // Pinged over IPv4: one without that address can't be measured (fork #59).
            .filter_map(|d| {
                let count = if failover.score(&d.id, now.into_std()).is_some() {
                    1
                } else {
                    failover::MIN_ANSWERS + 1
                };
                Some((d.id.clone(), d.name.clone(), d.known_ipv4()?, count))
            })
            .collect();
        (me.ipv4, nodes)
    };
    ask_ways_out(&shared);
    let mut pings = tokio::task::JoinSet::new();
    for (id, name, ip, count) in nodes {
        let shared = shared.clone();
        pings.spawn(async move {
            let send = |packet| shared.send_or_drop(vec![packet]);
            let mut round_trips = Vec::with_capacity(count);
            for i in 0..count {
                if i > 0 {
                    tokio::time::sleep(PING_GAP).await;
                }
                round_trips.push(shared.pinger.ping(&send, ours, ip, PING_WAIT).await);
            }
            (id, name, round_trips)
        });
    }
    while let Some(Ok((id, name, round_trips))) = pings.join_next().await {
        // Not the addresses: ADR 0004.
        tracing::info!(node = %name, ?round_trips, "pinged an exit node");
        let mut failover = lock(&shared.failover);
        let now = tokio::time::Instant::now();
        for round_trip in round_trips {
            failover.pinged(&id, round_trip, now.into_std());
        }
    }
    shared.refresh.notify_one();
}

/// Asks the DNS service of each online exit node but the one in use, through its PeerAPI, whether it reaches the
/// internet (#34), each in a task of its own: never on the data path, at most one at a time per node and once every
/// [`failover::ASK_WAY_OUT_EVERY`], each within [`way_out::WAIT`]. Called with the pings, so only while they run (#25).
/// The node in use is probed through itself.
fn ask_ways_out(shared: &Arc<Shared>) {
    let nodes: Vec<(String, String, SocketAddr)> = {
        let status = lock(&shared.status);
        let current = lock(&shared.failover).current().map(str::to_owned);
        status
            .peers
            .iter()
            .filter(|d| d.offers_exit_node() && d.online && current.as_ref() != Some(&d.id))
            .filter_map(|d| {
                Some((
                    d.id.clone(),
                    d.name.clone(),
                    SocketAddr::new(d.address()?, d.peerapi_port?),
                ))
            })
            .collect()
    };
    let now = tokio::time::Instant::now();
    for (id, name, at) in nodes {
        if !lock(&shared.failover).way_out_due(&id, now.into_std()) {
            continue;
        }
        if !lock(&shared.way_out_asking).insert(id.clone()) {
            continue;
        }
        let asking = Asking(shared.clone(), id);
        tokio::spawn(async move {
            let Asking(shared, id) = &asking;
            let answer = shared.dns.ask_way_out(at).await;
            if lock(&shared.failover).way_out(id, answer) {
                // Not the addresses: ADR 0004.
                tracing::info!(node = %name, ?answer, "an exit node's DNS service answers otherwise about its way out");
            }
        });
    }
}

/// A check of a node's way out under way: it is no longer once this is dropped, even by a panic.
struct Asking(Arc<Shared>, String);

impl Drop for Asking {
    fn drop(&mut self) {
        lock(&self.0.way_out_asking).remove(&self.1);
    }
}

/// Pings a peer once for the app, and says how it is reached after that.
async fn ping(shared: &Shared, address: Ipv4Addr) -> Result<Response, String> {
    let (ours, key) = {
        let status = lock(&shared.status);
        let me = status.this_device.as_ref().ok_or("not connected yet")?;
        let peer = status
            .peers
            .iter()
            .find(|d| d.known_ipv4() == Some(address));
        let peer = peer.ok_or("that is the address of no other device of the tailnet")?;
        (me.ipv4, peer.key.clone())
    };
    let send = |packet| shared.send_or_drop(vec![packet]);
    let round_trip = shared.pinger.ping(&send, ours, address, PING_WAIT).await;
    let paths = shared
        .device
        .peer_paths()
        .await
        .map_err(|e| e.to_string())?;
    let path = paths.iter().find(|(k, _)| k.to_string() == key);
    let (cur_addr, relay, peer_relay) = path_text(path.map(|(_, path)| path));
    Ok(Response::Ping {
        round_trip_us: round_trip.map(micros),
        cur_addr,
        relay,
        peer_relay,
    })
}

fn micros(time: Duration) -> u64 {
    u64::try_from(time.as_micros()).unwrap_or(u64::MAX)
}

fn network_report(report: tailscale::NetworkReport) -> ipc::NetworkReport {
    let relays = report.regions.into_iter().map(|region| ipc::RelayLatency {
        code: region.code,
        name: region.name,
        latency_us: micros(region.latency),
        is_home: region.is_home,
    });
    ipc::NetworkReport {
        udp: report.udp,
        addresses: report.addresses.iter().map(ToString::to_string).collect(),
        mapping_varies_by_dest_ip: report.mapping_varies_by_dest_ip,
        port_mapping: report.port_mapping.map(|address| address.to_string()),
        port_mapping_protocols: report
            .port_mapping_protocols
            .iter()
            .map(ToString::to_string)
            .collect(),
        relays: relays.collect(),
    }
}

/// The node capability with which the tailnet lets a device send and take files (Go's
/// `tailcfg.CapabilityFileSharing`).
const FILE_SHARING: &str = "https://tailscale.com/cap/file-sharing";

/// Reads the peers again, applies what changed, and updates the status.
async fn refresh(shared: &Shared) -> Result<(), String> {
    // First, since it runs anyway, and nothing after it may keep it from running.
    lapse_allows_update(shared, std::time::Instant::now()).await;
    let text = |e: tailscale::Error| e.to_string();
    let peers: Vec<Peer> = shared
        .device
        .peers()
        .await
        .map_err(text)?
        .iter()
        .map(peer)
        .collect();
    // First, before anything else can fail: a peer that Tailnet Lock now lets reach only the PeerAPI loses the rest
    // at once (#38).
    *lock(&shared.peerapi_only) = peers
        .iter()
        .filter(|p| p.device.unsigned_peer_api_only)
        .flat_map(|p| p.device.addresses())
        .collect();
    #[cfg(test)]
    if shared.fail_after_peers.load(Ordering::Relaxed) {
        return Err("failing after the peers, as the test asked".into());
    }
    let me = shared.device.self_node().await.map_err(text)?;
    if me.expired
        && shared.phase.send_if_modified(|phase| {
            let running = *phase == Phase::Running;
            if running {
                *phase = Phase::KeyExpired;
            }
            running
        })
    {
        tracing::warn!("this Mac's node key has expired: sign in again");
    }
    let taildrop = me.node_capabilities.contains_key(FILE_SHARING);
    let tailnet_lock = tailnet_lock(&shared.device.tailnet_lock_status().await.map_err(text)?);
    let key_expiry = me
        .node_key_expiry
        .and_then(|at| u64::try_from(at.as_second()).ok());
    // The paths first: the choice of exit node prefers direct ones.
    let paths = shared.device.peer_paths().await.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "the paths to the peers are unknown");
        Vec::new()
    });
    let paths: Vec<(String, PeerPath)> = paths
        .into_iter()
        .map(|(key, path)| (key.to_string(), path))
        .collect();
    let small = shared
        .device
        .peer_health()
        .await
        .map(|all| {
            all.into_iter()
                .filter(|(_, health)| health.small_packets)
                .map(|(key, _)| key.to_string())
                .collect()
        })
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "which paths take small packets only is unknown");
            std::collections::HashSet::new()
        });
    let mut peers = peers;
    add_paths(&mut peers, &paths, &small);
    let settings = lock(&shared.settings).clone();
    // Without them, `local` keeps nothing out of the tunnel: traffic stays in rather than leaking.
    let local_networks = shared.os.local_networks().unwrap_or_else(|message| {
        tracing::warn!(%message, "the Mac's own networks are unknown");
        Vec::new()
    });
    // Without both (fork #59), nothing is changed: the tunnel keeps its settings, and at the start the engine waits for
    // them in `Device::ipv4_addr`, while the menu shows what control says is wrong.
    let (Some(ipv4), Some(ipv6)) = (me.tailnet_address.ipv4, me.tailnet_address.ipv6) else {
        tracing::warn!(
            address = ?me.tailnet_address,
            "control sent this Mac without both of its tailnet addresses: the tunnel's settings stay as they are"
        );
        return Ok(());
    };
    let addresses = (ipv4.addr(), ipv6.addr());
    let tailnet_dns = tailnet_dns(shared, shared.device.dns_config().await.map_err(text)?);
    let now = tokio::time::Instant::now();
    shared.networks_seen(&local_networks, now);
    let quiet = now.duration_since(*lock(&shared.busy_at)) >= QUIET_AFTER;
    // Read only: the fork measures them by itself.
    let regions = shared
        .device
        .network_report()
        .await
        .ok()
        .map(|r| regions_of(&r));
    let (choice, exit_candidates, windowed) = {
        let mut failover = lock(&shared.failover);
        if let Some(regions) = regions {
            failover.note_regions(regions);
        }
        let (wanted, exit_peers) = (settings.wanted_exit_nodes(), plan::exit_peers(&peers));
        let choice = failover.choose(&wanted, &exit_peers, quiet, now.into_std());
        // The user's window to sign in to a captive portal: direct, until it ends (ADR 0013).
        let windowed = portal::window_allowed(&settings) && lock(&shared.portal).window_open(now);
        let choice = if windowed {
            portal::window_choice()
        } else {
            choice
        };
        (
            choice,
            failover.status(&wanted, &exit_peers, now.into_std()),
            windowed,
        )
    };
    *lock(&shared.subnet_routes) = Arc::new(plan::used_subnet_routes(&peers));
    let version = lock(&shared.app_info).version.clone();
    let me = this_mac(peer(&me), version.as_deref());
    let mut records = magic_dns_records(shared, &tailnet_dns, &me.device, &peers);
    let tailnet_dns = plan::tailnet_dns_in_use(
        tailnet_dns,
        &settings,
        &choice,
        || (!shared.os.encrypted_dns()).then(|| shared.os.default_resolvers()),
        records.names(),
    );
    records.set_domains(&tailnet_dns.magic_domains());
    let plan = plan::plan(
        &settings,
        &choice,
        addresses,
        &peers,
        &local_networks,
        &tailnet_dns,
    );

    let routes = plan.tunnel.routes.clone();
    if choice.default_routes {
        // Until the view below, names would still go by the last one, with `ts.net` to the Mac's resolvers, while
        // macOS already sends everything to the exit node (#46).
        shared.dns.set_tailnet(tailnet_dns.clone());
    }
    let applying = apply(shared, &plan, windowed).await;
    // Whether or not all of it was applied: the icon must not say an exit node or blocking that is not so.
    let leaving = leaving(shared);
    {
        let mut status = lock(&shared.status);
        status.exit_node_id.clone_from(&leaving.exit_node_id);
        status.blocking = leaving.blocking;
    }
    applying?;
    let dns_unusable = settings.accept_dns && tailnet_dns.unusable;
    shared.dns.set_view(dns::View {
        records,
        tailnet: tailnet_dns,
        exit_node: plan.exit_node_label.is_some(),
        exit_node_resolvers: settings
            .exit_node_resolvers_in_use()
            .iter()
            .map(|ip| Resolver::Plain(SocketAddr::new(*ip, PORT)))
            .collect(),
        routes,
        addresses: Some(addresses),
        peerapi_only: lock(&shared.peerapi_only).clone(),
    });
    let mut ids: Vec<i64> = std::iter::once(me.device.user_id)
        .chain(peers.iter().map(|p| p.device.user_id))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    let mut users = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(user) = shared.device.user(id).await.map_err(text)? {
            users.push(ipc::User {
                id,
                login_name: user.login_name,
                display_name: user.display_name.unwrap_or_default(),
            });
        }
    }
    let magic_dns_suffix = me
        .device
        .dns_name
        .split_once('.')
        .map(|(_, suffix)| suffix.to_owned());
    *lock(&shared.status) = Status {
        users,
        exit_node_id: leaving.exit_node_id,
        exit_candidates,
        exit_nodes: settings.exit_nodes.clone(),
        magic_dns_suffix: magic_dns_suffix.unwrap_or_default(),
        key_expiry,
        blocking: leaving.blocking,
        dns_unusable,
        exit_node_resolvers_defaulted: settings.exit_node_resolvers_defaulted(),
        taildrop,
        tailnet_lock,
        ..plan::status(
            State::Running,
            Some(me.device),
            &peers,
            plan.exit_node_label,
        )
    };
    Ok(())
}

/// Gives the fork the plan's exit node and macOS the plan's tunnel settings, each only if it changed, and notes what
/// was applied.
/// `windowed`: the plan is a window's, to sign in to a portal; it is not applied once the window has ended.
async fn apply(shared: &Shared, plan: &plan::Plan, windowed: bool) -> Result<(), String> {
    let text = |e: tailscale::Error| e.to_string();
    let prefs = (plan.exit_node_id.clone(), plan.accept_subnet_routes);
    if lock(&shared.applied).prefs.as_ref() != Some(&prefs) {
        let route_prefs = RoutePrefs {
            exit_node: prefs.0.clone().map(StableNodeId),
            accept_subnet_routes: prefs.1,
        };
        shared
            .device
            .set_route_prefs(route_prefs)
            .await
            .map_err(text)?;
        // The new exit node does not know the connections made through the old one.
        shared.dns.doh.forget();
        lock(&shared.applied).prefs = Some(prefs);
    }
    let _changing = shared.changing_tunnel.lock().await;
    if windowed && !lock(&shared.portal).window_open(tokio::time::Instant::now()) {
        return Err("the window to sign in ended meanwhile".into());
    }
    if lock(&shared.applied).tunnel.as_ref() != Some(&plan.tunnel) {
        let (os, tunnel) = (shared.os.clone(), plan.tunnel.clone());
        tokio::task::spawn_blocking(move || os.set_settings(&tunnel))
            .await
            .map_err(|e| e.to_string())??;
        lock(&shared.applied).tunnel = Some(plan.tunnel.clone());
    }
    Ok(())
}

/// How internet traffic leaves, from what was last applied.
fn leaving(shared: &Shared) -> plan::Leaving {
    let applied = lock(&shared.applied);
    let exit_node = applied.prefs.as_ref().and_then(|(id, _)| id.as_deref());
    plan::leaving(exit_node, applied.tunnel.as_ref())
}

/// What the status says of Tailnet Lock: nothing while it is off. The fork checks the signatures and leaves out the
/// peers without a good one; the user has to know when that keeps this Mac apart.
fn tailnet_lock(state: &TailnetLockState) -> Option<ipc::TailnetLock> {
    let problem = state.problem.clone().unwrap_or_default();
    (state.enabled || !problem.is_empty()).then(|| ipc::TailnetLock {
        locked_out: state.locked_out,
        problem,
        left_out: u32::try_from(state.filtered_peers.len()).unwrap_or(u32::MAX),
    })
}

/// The tailnet's DNS settings, with the resolvers Taillight can ask: not those over TLS. Worked
/// out again only when control sends a new config.
fn tailnet_dns(shared: &Shared, config: Option<DnsConfig>) -> TailnetDns {
    let config = config.unwrap_or_default();
    let mut applied = lock(&shared.applied);
    if let Some((last, made)) = &applied.dns
        && *last == config
    {
        return made.clone();
    }
    let usable = |what: &str, resolvers: &[DnsResolver]| -> Vec<Resolver> {
        let usable: Vec<Resolver> = resolvers
            .iter()
            .filter_map(|r| match &r.addr {
                DnsResolverAddr::Plaintext(addr) => Some(Resolver::Plain(*addr)),
                DnsResolverAddr::Https(url) => {
                    doh::resolver(url, &r.bootstrap_resolution).map(Resolver::Https)
                }
                _ => None,
            })
            .collect();
        if usable.len() < resolvers.len() {
            tracing::warn!(%what, "resolvers that Taillight can't ask, such as those over TLS, are skipped");
        }
        usable
    };
    let resolvers = usable("all names", &config.resolvers);
    let made = TailnetDns {
        magic_dns: config.magic_dns,
        search_domains: config.search_domains.clone(),
        routes: config
            .routes
            .iter()
            // A route whose resolvers can't be used is left out rather than answered by MagicDNS.
            .filter_map(|(domain, resolvers)| {
                let usable = usable(domain, resolvers);
                (resolvers.is_empty() || !usable.is_empty()).then(|| (domain.clone(), usable))
            })
            .collect(),
        unusable: !config.resolvers.is_empty() && resolvers.is_empty(),
        resolvers,
    };
    applied.dns = Some((config, made.clone()));
    made
}

/// Takes the app's word, given `at`, on whether it installs updates by itself, and tells control: a yes holds until
/// [`ipc::ALLOWS_UPDATE_LAPSES`] after `at`. A no holds as one that has already lapsed until the fork took it, so that
/// the next refresh tells it again if the fork didn't (#44).
async fn told_allows_update(
    shared: &Shared,
    allows_update: bool,
    at: std::time::Instant,
) -> Result<(), String> {
    let mut until = shared.allows_update_until.lock().await;
    *until = Some(if allows_update {
        at + ipc::ALLOWS_UPDATE_LAPSES
    } else {
        at
    });
    tell_allows_update(shared, allows_update).await?;
    if !allows_update {
        *until = None;
    }
    shared.allows_update_heard.store(true, Ordering::Relaxed);
    Ok(())
}

/// Tells control that updates don't install by themselves once the app's yes lapsed, as `now`: the app crashed or was
/// forced to quit. If control can't be told, it is tried again at the next refresh.
async fn lapse_allows_update(shared: &Shared, now: std::time::Instant) {
    let mut until = shared.allows_update_until.lock().await;
    if !until.is_some_and(|until| now >= until) {
        return;
    }
    match tell_allows_update(shared, false).await {
        Ok(()) => {
            tracing::info!(
                "the app didn't say again that updates install by themselves: control is told they don't"
            );
            *until = None;
        }
        Err(message) => {
            tracing::warn!(%message, "control was not told that updates no longer install by themselves");
        }
    }
}

/// How long the fork has to take what the app says of itself.
const APP_INFO_WAIT: Duration = Duration::from_secs(10);

/// Tells control whether the app installs updates by itself, the rest of what it says of itself unchanged.
async fn tell_allows_update(shared: &Shared, allows_update: bool) -> Result<(), String> {
    let info = AppInfo {
        allows_update,
        ..lock(&shared.app_info).clone()
    };
    // The lock on the deadline is held meanwhile: a fork that doesn't answer must not hold it, and the app's next word,
    // for good.
    tokio::time::timeout(APP_INFO_WAIT, shared.device.set_app_info(info.clone()))
        .await
        .map_err(|_| format!("the fork did not take it within {APP_INFO_WAIT:?}"))?
        .map_err(|e| e.to_string())?;
    *lock(&shared.app_info) = info;
    Ok(())
}

/// This Mac as the status shows it: control's view of the node says neither that it is online nor what it runs.
fn this_mac(mut me: Peer, version: Option<&str>) -> Peer {
    me.device.online = true;
    me.device.os = "macOS".into();
    // As the fork announces it (`Config::format_client_name`), with the app's version if it has one.
    let version = version.map(|v| format!(" {v}")).unwrap_or_default();
    me.device.app = format!("tailscale-rs ({CLIENT_NAME}{version})");
    me
}

/// Fills in how each peer is reached; `paths` are by node key, as [`ipc::Device::key`].
/// Those in `small`, by node key, have a direct path that takes small packets only.
fn add_paths(
    peers: &mut [Peer],
    paths: &[(String, PeerPath)],
    small: &std::collections::HashSet<String>,
) {
    for peer in peers {
        let path = paths.iter().find(|(key, _)| *key == peer.device.key);
        (
            peer.device.cur_addr,
            peer.device.relay,
            peer.device.peer_relay,
        ) = path_text(path.map(|(_, path)| path));
        peer.device.small_packets =
            !peer.device.cur_addr.is_empty() && small.contains(&peer.device.key);
    }
}

/// A path as [`ipc::Device::cur_addr`], [`ipc::Device::relay`] and [`ipc::Device::peer_relay`].
fn path_text(path: Option<&PeerPath>) -> (String, String, String) {
    match path {
        Some(PeerPath::Direct(address)) => (address.to_string(), String::new(), String::new()),
        Some(PeerPath::Relay(region)) => (String::new(), region.clone(), String::new()),
        // As Go's `PeerStatus.PeerRelay`.
        Some(PeerPath::PeerRelay { server, vni }) => {
            (String::new(), String::new(), format!("{server}:vni:{vni}"))
        }
        None => (String::new(), String::new(), String::new()),
    }
}

/// A node of the netmap, as the engine plans with it.
fn peer(node: &NodeInfo) -> Peer {
    let dns_name = match &node.tailnet {
        Some(tailnet) => format!("{}.{tailnet}", node.hostname),
        None => node.hostname.clone(),
    };
    // A peer that Tailnet Lock lets reach only the PeerAPI carries none of this Mac's traffic: neither
    // a subnet's nor, as an exit node, the internet's. Not offered, an app of the version before does
    // not offer it either.
    let trusted = !node.unsigned_peer_api_only;
    let subnet_routes: Vec<IpNet> = node.subnet_routes().copied().filter(|_| trusted).collect();
    Peer {
        device: ipc::Device {
            id: node.stable_id.0.clone(),
            name: node.hostname.clone(),
            dns_name,
            // A node may have no address of a family (fork #59): the menu and the CLI leave it out.
            ipv4: node
                .tailnet_address
                .ipv4
                .map_or(Ipv4Addr::UNSPECIFIED, |net| net.addr()),
            ipv6: node
                .tailnet_address
                .ipv6
                .map_or(Ipv6Addr::UNSPECIFIED, |net| net.addr()),
            online: matches!(node.status, tailscale::NodeStatus::Online),
            exit_node_option: trusted && node.offers_exit_node(),
            subnet_routes: subnet_routes.iter().map(ToString::to_string).collect(),
            key: node.node_key.to_string(),
            os: node.os.clone(),
            app: node.app.clone(),
            user_id: node.user_id,
            cur_addr: String::new(),
            relay: String::new(),
            peer_relay: String::new(),
            post_quantum: node.uses_hybrid_handshakes(),
            tagged: !node.tags.is_empty(),
            peerapi_port: node.peerapi_port,
            unsigned_peer_api_only: node.unsigned_peer_api_only,
            // Set with the path, by `add_paths`.
            small_packets: false,
        },
        subnet_routes,
        home_region: node.derp_region.map(|region| region.0.get()),
    }
}

/// Counts the allocations of the tests that ask, as `allocations_test` does.
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: taillight_mac_sys::counting_alloc::Counting =
    taillight_mac_sys::counting_alloc::Counting;
#[cfg(test)]
mod allocations_test;
#[cfg(test)]
mod exit_node_test;
#[cfg(test)]
mod full_path_test;
#[cfg(test)]
mod keeper_test;

#[cfg(test)]
mod tests {
    use super::*;

    /// Control's text reaches the menu and the terminal without the format characters that would change how it reads,
    /// such as a right-to-left override, and a link with one is dropped (#44). The joiners some scripts and emoji need
    /// stay.
    #[test]
    fn controls_text_loses_the_characters_that_reorder_it() {
        let message = |url: &str| {
            tailscale::DisplayMessage {
            title: "Pay \u{202e}gpj.exe\u{202c} now".into(),
            text: "\u{200b} \u{2066}isolated\u{2069} zero\u{200b}width\u{feff} 👩\u{200d}💻 \u{200e}mark".into(),
            severity: "high\u{2067}".into(),
            impacts_connectivity: false,
            primary_action: Some(tailscale::DisplayMessageAction {
                url: url.into(),
                label: "Open\u{202d}".into(),
            }),
        }
        };
        let all = std::collections::BTreeMap::from([
            ("a".to_string(), message("https://login.example.com/a")),
            (
                "b".to_string(),
                message("https://login.example.com/\u{202e}moc.elpmaxe"),
            ),
        ]);
        let shown = control_messages(&all);
        let first = &shown[0];
        assert_eq!(first.title, "Pay gpj.exe now");
        assert_eq!(first.text, "isolated zerowidth 👩\u{200d}💻 mark");
        assert_eq!(first.severity, "high");
        assert_eq!(first.action_label, "Open");
        assert_eq!(first.action_url, "https://login.example.com/a");
        assert_eq!(shown[1].action_url, "", "{:?}", shown[1]);
        assert!(super::unseen('\u{202e}') && !super::unseen('\u{200d}') && !super::unseen('a'));
    }

    /// What control says reaches the menu and the terminal without line breaks or escape sequences, its text cut to a
    /// length that can be shown, and its link whole or not at all.
    #[test]
    fn controls_text_is_cleaned_before_it_is_shown() {
        let message = |url: &str| tailscale::DisplayMessage {
            title: "Sign in\x1b]0;x\x07 again".into(),
            text: format!("line one\nline two {}", "x".repeat(2000)),
            severity: "high".into(),
            impacts_connectivity: true,
            primary_action: Some(tailscale::DisplayMessageAction {
                url: url.into(),
                label: "Re\rauthenticate".into(),
            }),
        };
        let long = format!("https://login.example.com/{}", "a".repeat(3000));
        let all = std::collections::BTreeMap::from([
            ("a".to_string(), message("https://login.example.com/a/1")),
            (
                "b".to_string(),
                message("https://login.example.com/\x1b[2J"),
            ),
            ("c".to_string(), message(&long)),
        ]);
        let shown = control_messages(&all);
        let first = &shown[0];
        assert_eq!(first.title, "Sign in ]0;x  again");
        assert!(first.text.starts_with("line one line two xxx"), "{first:?}");
        assert_eq!(first.text.chars().count(), 1000);
        assert!(first.text.ends_with('…'));
        assert_eq!(first.action_url, "https://login.example.com/a/1");
        assert_eq!(first.action_label, "Re authenticate");
        for message in &shown {
            let all = [
                &message.title,
                &message.text,
                &message.severity,
                &message.action_url,
                &message.action_label,
            ];
            assert!(
                all.iter().all(|s| !s.chars().any(char::is_control)),
                "{message:?}"
            );
            assert!(!message.line().contains('\n'));
        }
        for dropped in &shown[1..] {
            assert_eq!(
                (dropped.action_url.as_str(), dropped.action_label.as_str()),
                ("", ""),
                "{dropped:?}"
            );
        }
    }

    /// A batch asks once per run of the same address, and again for another.
    #[test]
    fn a_batch_asks_once_per_run_of_one_address() {
        let (a, b): (IpAddr, IpAddr) = ("100.64.0.2".parse().unwrap(), "9.9.9.9".parse().unwrap());
        let mut asked = Vec::new();
        let mut last = LastAnswer::default();
        for address in [a, a, a, b, b, a] {
            last.get(address, |address| {
                asked.push(address);
                address == b
            });
        }
        assert_eq!(asked, [a, b, a]);
        assert!(!last.get(a, |_| true), "a's answer, kept from the last ask");
    }

    #[test]
    fn tailnet_lock_status_says_what_keeps_this_mac_apart() {
        let off = TailnetLockState::default();
        assert_eq!(tailnet_lock(&off), None);
        let left_out = |n: usize| {
            (0..n)
                .map(|i| tailscale::FilteredPeer {
                    id: i64::try_from(i).unwrap(),
                    stable_id: StableNodeId(format!("n{i}")),
                    hostname: format!("peer{i}"),
                    node_key: ts_keys::NodePublicKey::random(),
                    reason: "no signature".into(),
                })
                .collect()
        };
        let on = TailnetLockState {
            enabled: true,
            filtered_peers: left_out(2),
            ..TailnetLockState::default()
        };
        assert_eq!(
            tailnet_lock(&on),
            Some(ipc::TailnetLock {
                left_out: 2,
                ..ipc::TailnetLock::default()
            })
        );
        let locked_out = TailnetLockState {
            locked_out: true,
            ..on
        };
        assert!(tailnet_lock(&locked_out).unwrap().locked_out);
        // A chain that can't be used is reported even if the fork no longer counts the lock as on.
        let broken = TailnetLockState {
            problem: Some("the stored chain can't be read".into()),
            ..TailnetLockState::default()
        };
        let lock = tailnet_lock(&broken).unwrap();
        assert_eq!(lock.problem, "the stored chain can't be read");
        assert!(lock.needs_attention());
    }

    fn runtime() -> Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    // The extension asks from a plain thread, outside the runtime, as these tests do.
    /// The longest from a node failing to its being failed over, with [`failover::FAILED_AFTER`] rounds.
    #[test]
    fn a_broken_exit_node_is_noticed_within_seconds() {
        assert_eq!(failover::FAILED_AFTER, 2);
        // Chosen while broken: probed at once, then again soon.
        // A new choice ends the wait at the refresh that made it.
        let chosen = PROBE_FIRST_WAIT + probe_pause(true, false) + PROBE_WAIT;
        assert!(chosen <= Duration::from_secs(6), "{chosen:?}");
        // Breaks while in use and this Mac sends even a little: a curl every 5 s is enough.
        let in_use = probe_pause(false, true) + PROBE_WAIT + probe_pause(true, true) + PROBE_WAIT;
        assert!(in_use <= Duration::from_secs(7), "{in_use:?}");
        // Idle, nobody notices a wait.
        assert_eq!(probe_pause(false, false), PROBE_IDLE);
    }

    /// A round that a wake starts right after another leaves a window of a few milliseconds, with nothing sent in it:
    /// that says nothing, and a busy Mac stays busy until a window as long as [`PROBE_BUSY`] passes without traffic.
    #[test]
    fn a_short_quiet_window_says_nothing_of_whether_the_mac_sends() {
        assert_eq!(sending(3, Duration::from_millis(2)), Some(true));
        assert_eq!(sending(0, Duration::from_millis(2)), None);
        assert_eq!(sending(0, PROBE_BUSY - Duration::from_millis(1)), None);
        assert_eq!(sending(0, PROBE_BUSY), Some(false));
        assert_eq!(sending(1, PROBE_IDLE), Some(true));
    }

    /// An empty `exit_node_resolvers` still leaves the probe something to ask, so a node that stops forwarding is
    /// failed; before, it was never judged.
    #[test]
    fn the_probe_asks_the_default_resolvers_when_none_are_set() {
        let (empty, _) =
            Settings::from_yaml("exit_nodes: [auto]\nexit_node_resolvers: []").unwrap();
        let defaults: Vec<SocketAddr> = Settings::defaults()
            .exit_node_resolvers
            .into_iter()
            .map(|ip| SocketAddr::new(ip, PORT))
            .collect();
        assert!(!defaults.is_empty());
        assert_eq!(probe_targets(&empty), defaults);
        let (own, _) =
            Settings::from_yaml("exit_nodes: [auto]\nexit_node_resolvers: [1.1.1.1]").unwrap();
        assert_eq!(
            probe_targets(&own),
            ["1.1.1.1:53".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn exit_nodes_are_pinged_only_while_one_is_wanted_or_the_menu_asked() {
        let now = tokio::time::Instant::now();
        assert!(!measuring(false, None, now));
        assert!(measuring(true, None, now));
        assert!(measuring(false, Some(now + MEASURE_FOR), now));
        assert!(!measuring(false, Some(now), now + Duration::from_secs(1)));
        // Asked often enough while the menu is open, the measuring never stops in between.
        assert!(ipc::MEASURE_ASK_EVERY < MEASURE_FOR);
    }

    #[test]
    fn traffic_from_beyond_the_tailnet_answers_for_a_slow_exit_node() {
        assert_eq!(round_answered(Some(false), true), Some(true));
        assert_eq!(round_answered(None, true), Some(true));
        assert_eq!(round_answered(Some(false), false), Some(false));
        assert_eq!(round_answered(Some(true), false), Some(true));
        assert_eq!(round_answered(None, false), None);
    }

    #[test]
    fn misses_do_not_count_while_asleep_nor_just_after_waking() {
        let now = tokio::time::Instant::now();
        assert!(Rest::default().misses_count(now));
        let asleep = Rest {
            asleep: true,
            ..Rest::default()
        };
        assert!(!asleep.misses_count(now));
        let woke = Rest {
            unsettled_at: Some(now),
            ..Rest::default()
        };
        assert!(!woke.misses_count(now));
        assert!(!woke.misses_count(now + SETTLE - Duration::from_millis(1)));
        assert!(woke.misses_count(now + SETTLE));
    }

    /// Only the node in use's changes wake its watch: another peer's repeated handshakes don't, nor do the times of
    /// the last packets (#34).
    #[test]
    fn only_the_node_in_use_wakes_its_watch() {
        let now = std::time::Instant::now();
        let pending = |initiations| tailscale::PeerHealth {
            handshake_pending: Some(tailscale::PendingHandshake {
                since: now,
                initiations,
            }),
            ..Default::default()
        };
        let health = |exit: tailscale::PeerHealth, other: tailscale::PeerHealth| {
            vec![("exit".to_owned(), exit), ("other".to_owned(), other)]
        };
        let mut last = None;
        let ok = tailscale::PeerHealth::default();
        // The first word on the node in use.
        assert!(node_in_use_changed(
            &mut last,
            Some("exit"),
            &health(ok.clone(), ok.clone())
        ));
        // Another peer's handshake starts and is repeated.
        for n in 1..4 {
            assert!(!node_in_use_changed(
                &mut last,
                Some("exit"),
                &health(ok.clone(), pending(n))
            ));
        }
        // Packets came and went: nothing that matters.
        let moved = tailscale::PeerHealth {
            last_received: Some(now),
            last_sent: Some(now),
            ..Default::default()
        };
        assert!(!node_in_use_changed(
            &mut last,
            Some("exit"),
            &health(moved, pending(4))
        ));
        // With traffic, what the node in use was sent is unanswered for a moment, again and again, while the other
        // peer's handshake is repeated: nothing that matters either.
        let unanswered = |since| tailscale::PeerHealth {
            unanswered_since: since,
            ..Default::default()
        };
        for (n, since) in [
            Some(now),
            Some(now + Duration::from_millis(30)),
            None,
            Some(now + Duration::from_secs(1)),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(!node_in_use_changed(
                &mut last,
                Some("exit"),
                &health(unanswered(since), pending(5 + n as u32))
            ));
        }
        // After 15 s without an answer the node in use's handshake waits, and is repeated.
        let waiting = tailscale::PeerHealth {
            unanswered_since: Some(now + Duration::from_secs(1)),
            ..pending(1)
        };
        assert!(node_in_use_changed(
            &mut last,
            Some("exit"),
            &health(waiting, pending(9))
        ));
        assert!(node_in_use_changed(
            &mut last,
            Some("exit"),
            &health(pending(2), pending(4))
        ));
        // It drops out of the list: that is a change too.
        assert!(node_in_use_changed(&mut last, Some("exit"), &[]));
        // No node in use: nothing wakes.
        assert!(!node_in_use_changed(
            &mut last,
            None,
            &health(pending(3), ok)
        ));
    }

    #[test]
    fn misses_do_not_count_without_a_network_nor_just_after_it_changes() {
        let nets =
            |list: &[&str]| -> Vec<IpNet> { list.iter().map(|n| n.parse().unwrap()).collect() };
        let now = tokio::time::Instant::now();
        let mut rest = Rest::default();
        // The first look is no change; the same networks in another order are none either.
        assert!(!rest.networks_seen(&nets(&["192.168.1.0/24", "fd00:1::/64"]), now));
        assert!(!rest.networks_seen(&nets(&["fd00:1::/64", "192.168.1.0/24"]), now));
        assert!(rest.misses_count(now));
        // Wi-Fi gone: no network of its own.
        let later = now + Duration::from_secs(60);
        assert!(rest.networks_seen(&[], later));
        assert!(!rest.misses_count(later + SETTLE));
        // On a hotspot: settled only after a while.
        let hotspot = later + Duration::from_secs(5);
        assert!(rest.networks_seen(&nets(&["172.20.10.0/28"]), hotspot));
        assert!(!rest.misses_count(hotspot + SETTLE - Duration::from_millis(1)));
        assert!(rest.misses_count(hotspot + SETTLE));
    }

    #[test]
    fn login_answers_from_outside_the_runtime() {
        let runtime = runtime();
        let phase = watch::Sender::new(Phase::NeedsLogin("https://login.example/a".into()));
        assert_eq!(
            login_answer(&runtime, &phase, LOGIN_WAIT),
            Response::NeedsLogin {
                url: "https://login.example/a".into()
            }
        );
    }

    /// A change of the peers wakes the refresh at once, not at the next tick; one that has ended is told apart.
    #[tokio::test(start_paused = true)]
    async fn the_peers_changing_wakes_the_refresh_at_once() {
        let refresh = Notify::new();
        let every = Duration::from_secs(5);
        let (sender, mut changes) = watch::channel(0_u64);
        changes.borrow_and_update();

        let start = tokio::time::Instant::now();
        sender.send_replace(1);
        assert!(next_refresh(&refresh, Some(&mut changes), every).await);
        assert_eq!(start.elapsed(), Duration::ZERO);

        // Nothing changes: the tick.
        assert!(next_refresh(&refresh, Some(&mut changes), every).await);
        assert_eq!(start.elapsed(), every);

        // Without a watch, the tick alone.
        assert!(next_refresh(&refresh, None, every).await);
        assert_eq!(start.elapsed(), 2 * every);

        drop(sender);
        assert!(!next_refresh(&refresh, Some(&mut changes), every).await);
        assert_eq!(start.elapsed(), 2 * every);
    }

    /// A new node key keeps the machine key; the old public key waits in `renew.yaml` until the
    /// sign-in with the new one, and signing out leaves none.
    #[tokio::test]
    async fn a_new_node_key_and_the_old_one_beside_it() {
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join(keys::KEY_FILE);
        let load = || tailscale::config::load_key_file(&key_file, Default::default());
        let before = load().await.unwrap();
        assert!(old_node_key(dir.path()).is_none());

        renew_node_key(dir.path(), &Keys::new(dir.path(), None), true)
            .await
            .unwrap();
        let after = load().await.unwrap();
        assert_ne!(after.node_key.as_bytes(), before.node_key.as_bytes());
        assert_eq!(after.machine_key.as_bytes(), before.machine_key.as_bytes());
        assert_eq!(
            old_node_key(dir.path()),
            Some(before.node_key.import().public)
        );

        forget_old_node_key(dir.path());
        assert!(old_node_key(dir.path()).is_none());

        renew_node_key(dir.path(), &Keys::new(dir.path(), None), true)
            .await
            .unwrap();
        renew_node_key(dir.path(), &Keys::new(dir.path(), None), false)
            .await
            .unwrap();
        assert!(old_node_key(dir.path()).is_none());
        let signed_out = load().await.unwrap();
        assert_eq!(
            signed_out.machine_key.as_bytes(),
            before.machine_key.as_bytes()
        );
    }

    #[test]
    fn login_waits_for_control() {
        let runtime = runtime();
        let phase = watch::Sender::new(Phase::Starting);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                phase.send_replace(Phase::Running);
            });
            assert_eq!(login_answer(&runtime, &phase, LOGIN_WAIT), Response::Ok);
        });
    }

    #[test]
    fn peers_say_how_they_are_reached() {
        let mut peers = vec![
            plan::tests::peer("nas", 2, false, &[]),
            plan::tests::peer("phone", 3, false, &[]),
            plan::tests::peer("idle", 4, false, &[]),
        ];
        for (peer, key) in peers
            .iter_mut()
            .zip(["nodekey:a", "nodekey:b", "nodekey:c"])
        {
            peer.device.key = key.into();
        }
        let paths = [
            (
                "nodekey:a".to_string(),
                PeerPath::Direct("192.0.2.1:41641".parse().unwrap()),
            ),
            ("nodekey:b".to_string(), PeerPath::Relay("nyc".into())),
        ];
        // Small only where the path is direct: what the fork says of another is left out.
        let small = ["nodekey:a".to_string(), "nodekey:b".to_string()].into();
        add_paths(&mut peers, &paths, &small);
        let ways: Vec<(&str, &str, bool)> = peers
            .iter()
            .map(|p| {
                (
                    p.device.cur_addr.as_str(),
                    p.device.relay.as_str(),
                    p.device.small_packets,
                )
            })
            .collect();
        assert_eq!(
            ways,
            [
                ("192.0.2.1:41641", "", true),
                ("", "nyc", false),
                ("", "", false)
            ]
        );
    }

    #[test]
    fn this_mac_is_online_and_says_what_it_runs() {
        let mut me = plan::tests::peer("mac", 1, false, &[]);
        me.device.online = false;
        let without = this_mac(me.clone(), None);
        assert_eq!(without.device.app, "tailscale-rs (Taillight)");
        let me = this_mac(me, Some("0.1.7"));
        assert!(me.device.online);
        assert_eq!(me.device.os, "macOS");
        assert_eq!(me.device.app, "tailscale-rs (Taillight 0.1.7)");
    }

    #[test]
    fn sign_in_follows_control() {
        assert_eq!(
            sign_in_phase(&AuthState::NotAuthorized(
                "https://login.example/a/1".parse().unwrap()
            )),
            Some(Phase::NeedsLogin("https://login.example/a/1".into()))
        );
        assert_eq!(
            sign_in_phase(&AuthState::NeedsApproval),
            Some(Phase::NeedsApproval)
        );
        assert_eq!(sign_in_phase(&AuthState::Authorized), None);
    }

    #[test]
    fn only_what_control_said_stops_signing_in() {
        assert!(is_final(&tailscale::Error::NodeKeyExpired));
        assert!(is_final(&tailscale::Error::AuthKeyRejected));
        assert!(is_final(&tailscale::Error::RegistrationRejected(
            "no".into()
        )));
        assert!(!is_final(&tailscale::Error::Timeout));
    }

    #[test]
    fn approval_is_a_login_answer() {
        let runtime = runtime();
        let phase = watch::Sender::new(Phase::NeedsApproval);
        assert!(matches!(
            login_answer(&runtime, &phase, LOGIN_WAIT),
            Response::Error { message } if message.contains("approve")
        ));
    }

    #[test]
    fn login_says_when_control_is_silent() {
        let runtime = runtime();
        let phase = watch::Sender::new(Phase::Starting);
        assert!(matches!(
            login_answer(&runtime, &phase, Duration::from_millis(20)),
            Response::Error { .. }
        ));
    }
}

#[cfg(test)]
mod hold_back_test;
