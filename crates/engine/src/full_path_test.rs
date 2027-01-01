//! The whole engine, as the tunnel runs it, against a control server and a peer on this machine: it
//! reaches Running, packets go both ways between macOS and the peer, and they still do, and the state
//! stays Running, once Taildrop takes files on the tunnel's own TCP/IP stack. Build 88 failed all of
//! this: with Taildrop on, the status was never made again, and the receive loop waited on a lock.

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Mutex, mpsc},
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use taillight_core::{
    ipc::{Request, Response, State},
    udp,
};
use tailscale::testing::{Relay, TestControl, TestNode, free_port};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ts_keys::NodeState;

use super::*;

/// The engine's tailnet address, as the test control server gives it.
pub(super) const MAC: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
pub(super) const MAC_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1);
/// The ports of the packets between macOS and the peer.
pub(super) const MAC_PORT: u16 = 5353;
pub(super) const PEER_PORT: u16 = 4242;
/// The longest any step may take.
pub(super) const PATIENCE: Duration = Duration::from_secs(40);

/// macOS, as far as the engine sees it: packets written to the Mac arrive on a channel.
struct Mac(Mutex<mpsc::Sender<Vec<u8>>>);

impl Os for Mac {
    fn set_settings(&self, _: &TunnelSettings) -> Result<(), String> {
        Ok(())
    }

    fn write_packets(&self, packets: Vec<PacketMut>) -> Result<(), String> {
        // As macOS takes them: what allocations_test counts is the engine's, not this channel's.
        if taillight_mac_sys::counting_alloc::counting() {
            return Ok(());
        }
        let to_mac = self.0.lock().unwrap();
        for packet in packets {
            to_mac.send(packet.to_vec()).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn local_networks(&self) -> Result<Vec<IpNet>, String> {
        Ok(Vec::new())
    }

    fn counters(&self) -> Result<taillight_core::traffic::Counters, String> {
        Ok(Default::default())
    }

    fn host_name(&self) -> Option<String> {
        Some("test-mac".into())
    }

    fn app_version(&self) -> Option<String> {
        Some("9.8.7".into())
    }
}

/// Waits until `done` is true of the engine's status.
pub(super) fn wait_for_status(
    engine: &Engine,
    what: &str,
    done: impl Fn(&Status) -> bool,
) -> Status {
    let start = Instant::now();
    loop {
        let status = engine.status();
        if done(&status) {
            return status;
        }
        assert!(
            start.elapsed() < PATIENCE,
            "{what}: still {:?} after {PATIENCE:?} ({})",
            status.state,
            status.problem
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Packets go from the peer to macOS and from macOS to the peer. The peer resends until one arrives,
/// since the first packets may go before the peers have found each other.
fn packets_flow_both_ways(
    engine: &Engine,
    peer_runtime: &tokio::runtime::Runtime,
    peer: &TestNode,
    from_tailnet: &mpsc::Receiver<Vec<u8>>,
    word: &[u8],
) {
    let socket = peer_runtime.block_on(peer.bind(PEER_PORT));
    let peer_at = SocketAddr::new(peer.address().into(), PEER_PORT);
    let mac_at = SocketAddr::new(MAC.into(), MAC_PORT);

    // Tailnet to macOS.
    let start = Instant::now();
    let (mut sent, mut others) = (0, 0);
    let arrived = loop {
        assert!(
            start.elapsed() < PATIENCE,
            "no packet from the peer reached macOS: {sent} sent, {others} other packets came out; {}; {}",
            what_the_engine_sees(engine),
            what_the_peer_sees(peer_runtime, peer)
        );
        peer_runtime.block_on(socket.send_to(mac_at, word)).unwrap();
        sent += 1;
        let Ok(packet) = from_tailnet.recv_timeout(Duration::from_secs(1)) else {
            continue;
        };
        if let Some(datagram) = udp::parse(&packet)
            && datagram.payload == word
        {
            break (datagram.src, datagram.dst);
        }
        others += 1;
    };
    assert_eq!(arrived, (peer_at, mac_at));

    // macOS to the tailnet. One reply has to be enough: it is resent only to tell a lost packet, when a later one
    // arrives, from one that the peer's reader never hears of, when none does.
    let reply = udp::build(mac_at, peer_at, b"reply").unwrap();
    let start = Instant::now();
    let mut sent = 0;
    let arrived = loop {
        engine.packets_from_os(&[&reply]);
        sent += 1;
        let wait = if sent == 1 {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(1)
        };
        if let Ok(got) = peer_runtime
            .block_on(async { tokio::time::timeout(wait, socket.recv_from_bytes()).await })
        {
            break Some(got.unwrap());
        }
        if start.elapsed() > PATIENCE {
            break None;
        }
    };
    let seen = || {
        format!(
            "{}; the engine dropped {:?}; {}",
            what_the_engine_sees(engine),
            engine
                .runtime
                .block_on(engine.shared.device.dropped_packets()),
            what_the_peer_sees(peer_runtime, peer)
        )
    };
    let Some((from, payload)) = arrived else {
        panic!(
            "none of {sent} replies from macOS reached the peer: {}",
            seen()
        );
    };
    assert_eq!(
        sent,
        1,
        "macOS's first reply was lost; reply {sent} reached the peer: {}",
        seen()
    );
    assert_eq!((from, payload.as_ref()), (mac_at, &b"reply"[..]));
}

/// The engine's state and its peers, with the way to each, for a failure's message.
fn what_the_engine_sees(engine: &Engine) -> String {
    let status = engine.status();
    let peers: Vec<String> = status
        .peers
        .iter()
        .map(|p| {
            format!(
                "{} online {} direct {:?} relay {:?}",
                p.dns_name, p.online, p.cur_addr, p.relay
            )
        })
        .collect();
    format!(
        "state {:?} ({}), peers [{}]",
        status.state,
        status.problem,
        peers.join("; ")
    )
}

/// The peer's own view, for a failure's message: whether control has registered it, the peers in its netmap with
/// what it knows of the way to each, the path it sends to each by, and the packets its dataplane dropped. Each
/// question waits at most 2 s, since a peer that has no netmap yet doesn't answer for its peers.
fn what_the_peer_sees(runtime: &tokio::runtime::Runtime, peer: &TestNode) -> String {
    let ask = Duration::from_secs(2);
    runtime.block_on(async {
        let registered = match tokio::time::timeout(
            ask,
            peer.runtime.ask(ts_runtime::ControlConnection),
        )
        .await
        {
            Ok(Ok(connection)) => format!("{}", connection.is_some()),
            Ok(Err(e)) => format!("unknown ({e})"),
            Err(_) => "no answer".into(),
        };
        let peers = match tokio::time::timeout(ask, peer.runtime.ask(ts_runtime::AllPeers)).await {
            Ok(Ok(nodes)) => nodes
                .iter()
                .map(|n| {
                    format!(
                        "{} {} at {:?} region {:?} disco {}",
                        n.hostname,
                        n.node_key,
                        n.underlay_addresses,
                        n.derp_region,
                        n.disco_key.is_some()
                    )
                })
                .collect::<Vec<_>>()
                .join("; "),
            Ok(Err(e)) => format!("unknown ({e})"),
            Err(_) => "no answer: no netmap yet".into(),
        };
        let paths = match tokio::time::timeout(ask, peer.runtime.ask(ts_runtime::PeerPaths)).await {
            Ok(Ok(paths)) => format!("{paths:?}"),
            Ok(Err(e)) => format!("unknown ({e})"),
            Err(_) => "no answer".into(),
        };
        let dropped =
            match tokio::time::timeout(ask, peer.runtime.ask(ts_runtime::DroppedPackets)).await {
                Ok(Ok((dropped,))) => format!("{dropped:?}"),
                Ok(Err(e)) => format!("unknown ({e})"),
                Err(_) => "no answer".into(),
            };
        format!(
            "the peer: registered {registered}, peers [{peers}], paths {paths}, dropped {dropped}"
        )
    })
}

/// A tailnet on this machine: control, a peer, and the engine's keys, written where it keeps them, so that control can
/// name its node key.
pub(super) struct Net {
    pub(super) runtime: tokio::runtime::Runtime,
    /// The control server's own runtime: shutting it down cuts the engine off from control.
    control_runtime: tokio::runtime::Runtime,
    pub(super) control: TestControl,
    pub(super) peer: TestNode,
    pub(super) state_dir: tempfile::TempDir,
    keys: NodeState,
    mac_port: u16,
}

pub(super) fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

impl Net {
    pub(super) fn start() -> Net {
        let (runtime, control_runtime) = (runtime(), runtime());
        let control = control_runtime.block_on(TestControl::start());
        let relay = Relay::default();
        let keys = NodeState::generate();
        let state_dir = tempfile::tempdir().unwrap();
        let (peer, mac_port) = runtime.block_on(async {
            let key_file = state_dir.path().join(keys::KEY_FILE);
            tailscale::config::save_key_file(key_file, &(&keys).into())
                .await
                .unwrap();
            let peer = TestNode::start(2, NodeState::generate(), free_port().await, &relay).await;
            (peer, free_port().await)
        });
        Net {
            runtime,
            control_runtime,
            control,
            peer,
            state_dir,
            keys,
            mac_port,
        }
    }

    /// Has an engine use this control server.
    pub(super) fn config(&self) -> impl Fn(&mut Config) + Send + 'static {
        let (url, port) = (self.control.url.clone(), self.mac_port);
        move |config| {
            config.control_server_url = url.clone();
            config.udp_port = port;
        }
    }

    /// Sends each node its netmap once an engine has asked for one, the `nth` time that one does.
    pub(super) fn send_netmaps(&self, nth: usize) {
        self.send_netmaps_by(nth, None);
    }

    /// As [`Net::send_netmaps`]; returns whether the engine says it has its UDP port ([`Net::mac_has_its_port`]).
    #[must_use]
    pub(super) fn try_send_netmaps(&self, nth: usize) -> bool {
        self.try_send_netmaps_by(nth, None)
    }

    /// As [`Net::send_netmaps`], with each node told that `delay` is the other's endpoint, if there is one.
    fn send_netmaps_by(&self, nth: usize, delay: Option<&Delay>) {
        let port = self.mac_port;
        assert!(
            self.try_send_netmaps_by(nth, delay),
            "the engine didn't say it has UDP port {port}, which the peer is told: another program may have taken it first"
        );
    }

    /// As [`Net::send_netmaps_by`]; returns whether the engine says it has its UDP port ([`Net::mac_has_its_port`]).
    #[must_use]
    fn try_send_netmaps_by(&self, nth: usize, delay: Option<&Delay>) -> bool {
        self.control_runtime
            .block_on(self.control.wait_for(|requests| requests.streams == nth));
        let mut mac = describe_mac(&self.keys, self.control.disco_key(), self.mac_port);
        let mut peer = self.peer.describe();
        if let Some(delay) = delay {
            mac["Endpoints"] = json!([format!("127.0.0.1:{}", delay.for_peer)]);
            peer["Endpoints"] = json!([format!("127.0.0.1:{}", delay.for_mac)]);
        }
        let every_port = json!({"First": 0, "Last": u16::MAX});
        self.control.send(&json!({
            "Node": mac,
            "Peers": [peer],
            "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": every_port}]}],
            "UserProfiles": [{"ID": 1, "LoginName": "someone@example.com", "DisplayName": "Someone"}],
        }));
        self.peer.knows_described(mac, 0..=u16::MAX);
        self.mac_has_its_port()
    }

    /// Whether the engine says, within 30 s, that it has the UDP port that the netmap gives the peer for it, for IPv4
    /// or IPv6 ([`said_its_port`]). With one of the two, the peer finds the Mac on the other loopback address.
    #[must_use]
    pub(super) fn mac_has_its_port(&self) -> bool {
        said_its_port(&self.control_runtime, &self.control, self.mac_port)
    }
}

/// Whether a node tells `control`, within 30 s, that it has UDP `port`. If not, another program likely took it between
/// [`free_port`] and the node's start, and the node took another, which those that know it aren't told: they would
/// send to the wrong port for as long as a test waits (#37).
#[must_use]
pub(super) fn said_its_port(
    runtime: &tokio::runtime::Runtime,
    control: &TestControl,
    port: u16,
) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime.block_on(control.wait_for_endpoint(port))
    }))
    .is_ok()
}

/// The node control describes this Mac as.
pub(super) fn describe_mac(keys: &NodeState, disco_key: Value, udp_port: u16) -> Value {
    let addresses = [format!("{MAC}/32"), format!("{MAC_V6}/128")];
    json!({
        "ID": 1,
        "StableID": "n1",
        "Name": "test-mac.example.ts.net.",
        "User": 1,
        "Cap": 152,
        "Key": keys.node_keys.public,
        "DiscoKey": disco_key,
        "Addresses": addresses,
        "AllowedIPs": addresses,
        "HomeDERP": 1,
        // Both, as a Mac says it is at both: the engine binds the port for each on its own, and may get one of them
        // only (#37).
        "Endpoints": [format!("127.0.0.1:{udp_port}"), format!("[::1]:{udp_port}")],
    })
}

/// The whole test may take this long; past it, something waits forever, as build 88's status did.
const WATCHDOG: Duration = Duration::from_secs(180);

#[test]
fn packets_flow_and_the_state_stays_running_with_taildrop_on() {
    with_watchdog(full_path_with_taildrop);
}

/// What control is told of the app: its version after its name, and as the node's version, keys in a plain file, as
/// this Os keeps them, and updates installed by the app only once it says so.
#[test]
fn control_is_told_the_version_where_the_keys_are_and_whether_updates_install() {
    let Tailnet { engine, net, .. } = tailnet();
    let told = |key: &str| net.control.host_info()[key].clone();
    assert_eq!(told("App"), "tailscale-rs (Taillight 9.8.7)");
    // Whose version it is, so that control doesn't take it for one of Tailscale's own and mark it as out of date.
    assert_eq!(told("IPNVersion"), "taillight-9.8.7");
    assert_eq!(told("StateEncrypted"), false);
    assert_eq!(told("Package"), Value::Null);
    assert!(!told("AllowsUpdate").as_bool().unwrap_or(false));
    // A tunnel that started since the app last told one says so, and the app tells it at once.
    assert_eq!(engine.status().allows_update_heard, Some(false));
    assert_eq!(
        engine.answer(Request::AllowsUpdate {
            allows_update: true
        }),
        Response::Ok
    );
    assert_eq!(engine.status().allows_update_heard, Some(true));
    let start = Instant::now();
    while told("AllowsUpdate") != true {
        assert!(
            start.elapsed() < PATIENCE,
            "control was not told: {}",
            net.control.host_info()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    engine.stop();
}

/// The app's word that it installs updates by itself lapses when it isn't given again in time: told yes and then
/// nothing, control hears no once [`ipc::ALLOWS_UPDATE_LAPSES`] passed; told again in time, it stays yes. The refresh
/// that runs anyway checks with the real time, so here the times are given.
#[test]
fn the_apps_word_on_updates_lapses_unless_given_again() {
    let Tailnet { engine, net, .. } = tailnet();
    let told = || {
        net.control.host_info()["AllowsUpdate"]
            .as_bool()
            .unwrap_or(false)
    };
    let becomes = |wanted: bool| {
        let start = Instant::now();
        while told() != wanted {
            assert!(
                start.elapsed() < PATIENCE,
                "control was not told {wanted}: {}",
                net.control.host_info()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let lapses = taillight_core::ipc::ALLOWS_UPDATE_LAPSES;
    let round = taillight_core::ipc::ALLOWS_UPDATE_EVERY;
    let second = Duration::from_secs(1);
    let shared = &engine.shared;
    let at = |when: Instant| {
        engine
            .runtime
            .block_on(crate::lapse_allows_update(shared, when))
    };

    // Told yes, then nothing.
    let t0 = Instant::now();
    engine
        .runtime
        .block_on(crate::told_allows_update(shared, true, t0))
        .unwrap();
    becomes(true);
    at(t0 + lapses - second);
    std::thread::sleep(second);
    assert!(told(), "it lapsed too soon");
    at(t0 + lapses + second);
    becomes(false);

    // Told yes, and again a round later, as the app does: still yes past the first deadline, no after the second.
    engine
        .runtime
        .block_on(crate::told_allows_update(shared, true, t0))
        .unwrap();
    becomes(true);
    engine
        .runtime
        .block_on(crate::told_allows_update(shared, true, t0 + round))
        .unwrap();
    at(t0 + lapses + second);
    std::thread::sleep(second);
    assert!(told(), "a word given again in time lapsed");
    at(t0 + round + lapses + second);
    becomes(false);

    // A lapse already telling control, and a fresh yes meanwhile: the yes comes last and keeps its deadline.
    let t1 = Instant::now();
    engine
        .runtime
        .block_on(crate::told_allows_update(shared, true, t1))
        .unwrap();
    becomes(true);
    let after_lapse = t1 + lapses + second;
    engine.runtime.block_on(async {
        let (_, yes) = tokio::join!(
            crate::lapse_allows_update(shared, after_lapse),
            crate::told_allows_update(shared, true, after_lapse),
        );
        yes.unwrap();
    });
    becomes(true);
    let until = *engine.runtime.block_on(shared.allows_update_until.lock());
    assert_eq!(
        until,
        Some(after_lapse + lapses),
        "the fresh yes lost its deadline"
    );
    at(after_lapse + lapses + second);
    becomes(false);
    engine.stop();
}

/// A no on updates that the fork didn't take, as when the app quits while the library is stopping, is not given up:
/// it stays due, and the next refresh tells it again (#44). One that was taken is done with.
#[test]
fn a_no_on_updates_that_was_not_taken_is_told_again() {
    let Tailnet { engine, .. } = tailnet();
    let shared = &engine.shared;
    let until = || *engine.runtime.block_on(shared.allows_update_until.lock());
    let t0 = Instant::now();
    engine
        .runtime
        .block_on(crate::told_allows_update(shared, false, t0))
        .unwrap();
    assert_eq!(until(), None, "a no that was taken is still due");

    engine
        .runtime
        .block_on(crate::told_allows_update(shared, true, t0))
        .unwrap();
    // The library stops taking anything, as when the engine stops, and the app says no as it quits.
    engine.let_go();
    engine
        .runtime
        .block_on(shared.device.force_shutdown(Some(Duration::from_secs(5))));
    let t1 = Instant::now();
    let no = engine
        .runtime
        .block_on(crate::told_allows_update(shared, false, t1));
    assert!(no.is_err(), "the stopped library took the no");
    assert_eq!(until(), Some(t1), "a no that wasn't taken was given up");
    // The refresh tries again at once, and keeps it due while it still isn't taken.
    engine
        .runtime
        .block_on(crate::lapse_allows_update(shared, t1));
    assert_eq!(
        until(),
        Some(t1),
        "a no that still wasn't taken was given up"
    );
    engine.stop();
}

/// How long control stays cut off: past a minute, the longest that control's keep-alives leave a stream quiet.
const CONTROL_CUT_OFF: Duration = Duration::from_secs(70);

/// Control goes away, as when this Mac is cut off from it (ADR 0007's live cut-off): the
/// tailnet keeps working on the netmap it has. Packets go both ways and the state stays Running, with the peer in
/// the status, throughout and at the end.
#[test]
fn the_tailnet_keeps_working_while_control_is_cut_off() {
    with_watchdog(tailnet_without_control);
}

fn tailnet_without_control() {
    let Tailnet {
        engine,
        net,
        from_tailnet,
    } = tailnet();
    let Net {
        runtime: peer_runtime,
        control_runtime,
        control: _control,
        peer,
        state_dir: _state_dir,
        ..
    } = net;
    packets_flow_both_ways(&engine, &peer_runtime, &peer, &from_tailnet, b"before");

    // Every connection to control ends, and new ones are refused.
    control_runtime.shutdown_background();
    let cut = Instant::now();
    let mut rounds = 0;
    while cut.elapsed() < CONTROL_CUT_OFF {
        std::thread::sleep(Duration::from_secs(10));
        packets_flow_both_ways(&engine, &peer_runtime, &peer, &from_tailnet, b"cut off");
        let status = engine.status();
        assert_eq!(
            status.state,
            State::Running,
            "{:?} after {:?}",
            status.problem,
            cut.elapsed()
        );
        assert!(
            !status.peers.is_empty(),
            "the peers were forgotten after {:?}",
            cut.elapsed()
        );
        rounds += 1;
    }
    assert!(rounds >= 7);
    engine.stop();
}

/// The engine signed in to the tailnet of `net`.
pub(super) struct Tailnet {
    pub(super) engine: Engine,
    pub(super) net: Net,
    pub(super) from_tailnet: mpsc::Receiver<Vec<u8>>,
}

/// Starts the engine and its peer, and waits until the engine is Running with the peer in its status.
pub(super) fn tailnet() -> Tailnet {
    tailnet_by(|_| None).0
}

/// A UDP path between the peer and the engine on this machine that holds each datagram for half a round trip each
/// way, as a distant peer would (#36). Each side is told that the path is the other's endpoint.
struct Delay {
    /// The port that the peer sends to for the engine.
    for_peer: u16,
    /// The port that the engine sends to for the peer.
    for_mac: u16,
    /// What went each way.
    to_mac: Arc<Way>,
    to_peer: Arc<Way>,
}

/// What one way of a [`Delay`] took in and passed on.
#[derive(Default)]
struct Way {
    /// Datagrams taken in.
    taken: std::sync::atomic::AtomicUsize,
    /// Datagrams passed on, and their bytes.
    passed: std::sync::atomic::AtomicUsize,
    bytes: std::sync::atomic::AtomicUsize,
    /// Datagrams that the system didn't take to send.
    lost: std::sync::atomic::AtomicUsize,
}

impl std::fmt::Display for Way {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [taken, passed, bytes, lost] =
            [&self.taken, &self.passed, &self.bytes, &self.lost].map(|n| n.load(Ordering::Relaxed));
        let held = taken.saturating_sub(passed + lost);
        write!(
            f,
            "taken {taken}, passed {passed} ({bytes} bytes), lost {lost}, held {held}"
        )
    }
}

impl Delay {
    fn start(net: &Net, round_trip: Duration) -> Delay {
        let (peer, mac) = (net.peer.port, net.mac_port);
        net.runtime.block_on(async {
            let bind =
                || async { Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap()) };
            let (for_peer, for_mac) = (bind().await, bind().await);
            let ports = (
                for_peer.local_addr().unwrap().port(),
                for_mac.local_addr().unwrap().port(),
            );
            let hold = round_trip / 2;
            let at = |port| SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
            let (to_mac, to_peer) = (Arc::<Way>::default(), Arc::<Way>::default());
            tokio::spawn(hold_and_pass(
                for_peer.clone(),
                for_mac.clone(),
                at(mac),
                hold,
                to_mac.clone(),
            ));
            tokio::spawn(hold_and_pass(
                for_mac,
                for_peer,
                at(peer),
                hold,
                to_peer.clone(),
            ));
            Delay {
                for_peer: ports.0,
                for_mac: ports.1,
                to_mac,
                to_peer,
            }
        })
    }
}

/// Passes each datagram that comes to `from` on from `by` to `to`, `hold` after it came, in the order they came.
async fn hold_and_pass(
    from: Arc<tokio::net::UdpSocket>,
    by: Arc<tokio::net::UdpSocket>,
    to: SocketAddr,
    hold: Duration,
    way: Arc<Way>,
) {
    let (held, mut due) = tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
    let out = way.clone();
    tokio::spawn(async move {
        while let Some((at, datagram)) = due.recv().await {
            tokio::time::sleep_until(at).await;
            if by.send_to(&datagram, to).await.is_ok() {
                out.passed.fetch_add(1, Ordering::Relaxed);
                out.bytes.fetch_add(datagram.len(), Ordering::Relaxed);
            } else {
                out.lost.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let mut buffer = vec![0; 65536];
    while let Ok((n, _)) = from.recv_from(&mut buffer).await {
        way.taken.fetch_add(1, Ordering::Relaxed);
        if held
            .send((tokio::time::Instant::now() + hold, buffer[..n].to_vec()))
            .is_err()
        {
            return;
        }
    }
}

/// As [`tailnet`], with the peer and the engine reaching each other by the [`Delay`] that `delay` starts, if it does.
fn tailnet_by(delay: impl Fn(&Net) -> Option<Delay>) -> (Tailnet, Option<Delay>) {
    let (tailnet, delay, _) = tailnet_trying(delay, 0);
    (tailnet, delay)
}

/// How often a tailnet is started again because the engine's UDP port was taken (#37).
pub(super) const PORT_TRIES: usize = 3;

/// As [`tailnet_by`], with the engine's UDP port taken by another socket for the first `taken` tries; also returns
/// how many tries it took. The port is chosen free and then let go, as the engine must bind it itself, so another
/// program can take it meanwhile: then the engine takes another, which the peer isn't told, and all starts again with a
/// new port, up to [`PORT_TRIES`] times. Nothing else is tried again (#37).
fn tailnet_trying(
    delay: impl Fn(&Net) -> Option<Delay>,
    taken: usize,
) -> (Tailnet, Option<Delay>, usize) {
    for attempt in 1..=PORT_TRIES {
        let net = Net::start();
        let holders: Vec<std::net::UdpSocket> = if attempt <= taken {
            hold_port(net.mac_port)
        } else {
            Vec::new()
        };
        let delay = delay(&net);
        let (to_mac, from_tailnet) = mpsc::channel();
        let engine = Engine::start_with(
            Arc::new(Mac(Mutex::new(to_mac))),
            None,
            net.state_dir.path(),
            net.config(),
            // Not by signing out either.
            Box::new(|what| panic!("{what} broke")),
            Arc::default(),
        )
        .unwrap();
        if !net.try_send_netmaps_by(1, delay.as_ref()) {
            eprintln!(
                "the engine didn't say it has UDP port {}, which the peer is told: another program may have taken it \
                 first; try {attempt} of {PORT_TRIES}",
                net.mac_port
            );
            engine.stop();
            continue;
        }
        drop(holders);
        wait_for_status(&engine, "running", |s| {
            s.state == State::Running && !s.peers.is_empty()
        });
        let tailnet = Tailnet {
            engine,
            net,
            from_tailnet,
        };
        return (tailnet, delay, attempt);
    }
    panic!("the engine's UDP port was taken {PORT_TRIES} times in a row");
}

/// Control sends this Mac without addresses and says why, as it does when the Mac's system changed since it last
/// connected (fork #59): the engine stays connecting, with control's reason in the status, and goes on once control
/// sends them, when the reason goes. A peer that control gives no IPv4 address shows none.
#[test]
fn control_says_why_this_mac_has_no_addresses_and_it_waits_for_them() {
    const WHY: &str = "This device's OS changed since it last connected: reauthenticate it";
    let net = Net::start();
    let (to_mac, _from_tailnet) = mpsc::channel();
    let engine = Engine::start_with(
        Arc::new(Mac(Mutex::new(to_mac))),
        None,
        net.state_dir.path(),
        net.config(),
        Box::new(|what| panic!("{what} broke")),
        Arc::default(),
    )
    .unwrap();
    net.control_runtime
        .block_on(net.control.wait_for(|requests| requests.streams == 1));
    let mut mac = describe_mac(&net.keys, net.control.disco_key(), net.mac_port);
    mac["Addresses"] = Value::Null;
    mac["AllowedIPs"] = json!([]);
    net.control.send(&json!({
        "Node": mac,
        "Peers": [net.peer.describe()],
        "UserProfiles": [{"ID": 1, "LoginName": "someone@example.com", "DisplayName": "Someone"}],
        "Health": [WHY],
    }));
    let status = wait_for_status(&engine, "control's reason", |s| {
        s.control_messages.iter().any(|m| m.line().contains(WHY))
    });
    assert_eq!(status.state, State::Starting, "{status:?}");
    assert!(status.this_device.is_none(), "no address is made up for it");

    // Control sends the addresses, and a peer with only IPv6.
    let mut peer = net.peer.describe();
    let v6 = format!("{}/128", net.peer.address_v6());
    (peer["Addresses"], peer["AllowedIPs"]) = (json!([v6]), json!([v6]));
    net.control.send(&json!({
        "Node": describe_mac(&net.keys, net.control.disco_key(), net.mac_port),
        "Peers": [peer],
        "UserProfiles": [{"ID": 1, "LoginName": "someone@example.com", "DisplayName": "Someone"}],
        "Health": [],
    }));
    let status = wait_for_status(&engine, "running without the reason", |s| {
        s.state == State::Running && s.control_messages.is_empty() && !s.peers.is_empty()
    });
    let me = status.this_device.as_ref().unwrap();
    assert_eq!((me.ipv4, me.ipv6), (MAC, MAC_V6));
    let peer = &status.peers[0];
    assert_eq!(peer.known_ipv4(), None, "{peer:?}");
    assert_eq!(peer.known_ipv6(), Some(net.peer.address_v6()));
    assert_eq!(
        net.control.requests().streams,
        1,
        "one connection to control all along"
    );
    engine.stop();
}

/// Takes UDP `port` on every address, as another program would: IPv4, and IPv6 too where the system lets it apart.
fn hold_port(port: u16) -> Vec<std::net::UdpSocket> {
    let v4 =
        std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).expect("the chosen port is free");
    let mut held = vec![v4];
    // macOS lets an IPv6 socket share the port with an IPv4 one only if it is IPv6 alone; std's sockets aren't, so this
    // one may be refused, and the IPv4 one then covers what a program on both would.
    if let Ok(v6) = std::net::UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, port)) {
        held.push(v6);
    }
    held
}

/// #37: another program takes the engine's UDP port between the test's choice and the engine's start. The engine takes
/// another, and says so to control; the test sees that its port wasn't said, and starts again with a new one, after
/// which packets flow both ways.
#[test]
fn a_taken_udp_port_is_tried_again_with_another() {
    with_watchdog(|| {
        let (tailnet, _, tries) = tailnet_trying(|_| None, 1);
        assert_eq!(tries, 2);
        packets_flow_both_ways(
            &tailnet.engine,
            &tailnet.net.runtime,
            &tailnet.net.peer,
            &tailnet.from_tailnet,
            b"after",
        );
        tailnet.engine.stop();
    });
}

/// Runs `test` on a thread of its own, and fails if it takes longer than [`WATCHDOG`].
pub(super) fn with_watchdog(test: fn()) {
    let (done, finished) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        test();
        done.send(()).ok();
    });
    match finished.recv_timeout(WATCHDOG) {
        Ok(()) => thread.join().unwrap(),
        // The test panicked: pass its panic on.
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(thread.join().unwrap_err())
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            panic!("the engine hung: no answer in {WATCHDOG:?}")
        }
    }
}

fn full_path_with_taildrop() {
    let Tailnet {
        engine,
        net,
        from_tailnet,
    } = tailnet();
    let Net {
        runtime: peer_runtime,
        control_runtime: _control_runtime,
        control,
        peer,
        state_dir,
        ..
    } = net;
    let running = engine.status();
    assert_eq!(running.peerapi_port, None);
    packets_flow_both_ways(&engine, &peer_runtime, &peer, &from_tailnet, b"before");

    // The peer's own TCP/IP stack answers a ping. The way to it is known by now.
    let answer = engine.answer(Request::Ping {
        address: peer.address(),
    });
    let Response::Ping {
        round_trip_us: Some(_),
        cur_addr,
        relay,
        peer_relay,
    } = &answer
    else {
        panic!("{answer:?}");
    };
    assert!(!cur_addr.is_empty() || !relay.is_empty(), "{answer:?}");
    assert!(
        peer_relay.is_empty(),
        "no peer relay in this tailnet: {answer:?}"
    );
    let to_itself = engine.answer(Request::Ping { address: MAC });
    assert!(
        matches!(&to_itself, Response::Error { message } if message.contains("no other device")),
        "{to_itself:?}"
    );
    let answer = engine.answer(Request::Network);
    assert!(matches!(answer, Response::Network(_)), "{answer:?}");

    // Taildrop on: the PeerAPI is advertised, and the status is still made, with the state Running.
    assert_eq!(engine.answer(Request::Taildrop { on: true }), Response::Ok);
    let with_taildrop = wait_for_status(&engine, "the PeerAPI in the status", |s| {
        s.peerapi_port.is_some()
    });
    assert_eq!(with_taildrop.state, State::Running);
    let peerapi_port = with_taildrop.peerapi_port.unwrap();
    packets_flow_both_ways(&engine, &peer_runtime, &peer, &from_tailnet, b"after");

    // A file sent from the peer arrives through the tunnel's own TCP/IP stack and is in the inbox.
    let answer = peer_runtime.block_on(async {
        let to = SocketAddr::new(MAC.into(), peerapi_port);
        let mut stream = tokio::time::timeout(PATIENCE, peer.tcp_connect(PEER_PORT + 1, to))
            .await
            .expect("the PeerAPI answered the connection")
            .expect("the PeerAPI took the connection");
        let body = b"hello from the peer";
        let head = format!(
            "PUT /v0/put/hello.txt HTTP/1.1\r\nHost: peer\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        let mut answer = vec![0; 1024];
        let n = tokio::time::timeout(PATIENCE, stream.read(&mut answer))
            .await
            .expect("the PeerAPI answered the file")
            .unwrap();
        String::from_utf8_lossy(&answer[..n]).into_owned()
    });
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let with_file = wait_for_status(&engine, "the file in the inbox", |s| !s.inbox.is_empty());
    assert_eq!(with_file.state, State::Running);
    assert_eq!(with_file.inbox[0].name, "hello.txt");
    assert_eq!(with_file.inbox[0].bytes, 19);

    // Signing out takes Tailnet Lock's chain with it, and the next sign-in starts the engine again, so that the
    // fork lets go of the chain it holds: the next tailnet may be another one, with a lock of its own or none.
    let chain = state_dir.path().join(TAILNET_LOCK_FOLDER).join("aums");
    std::fs::create_dir_all(&chain).unwrap();
    std::fs::write(chain.join("head"), b"from the tailnet before").unwrap();
    assert_eq!(engine.answer(Request::Logout), Response::Ok);
    assert_eq!(control.requests().logouts, 1);
    assert!(!state_dir.path().join(TAILNET_LOCK_FOLDER).exists());
    assert_eq!(engine.answer(Request::Login), Response::Restart);

    engine.stop();
}

/// A fault that ends the PeerAPI's stack, as one crafted packet could (fork #72), doesn't stop Taildrop until the
/// tunnel reconnects: the PeerAPI starts again on its port by itself, and a file sent then arrives (#45).
#[test]
fn taildrop_comes_back_after_its_stack_ended() {
    with_watchdog(|| taildrop_after_its_stack_ended(0, 0));
}

/// #45: a restart that fails is tried again by itself, after a longer pause.
#[test]
fn taildrop_comes_back_after_a_restart_failed() {
    with_watchdog(|| taildrop_after_its_stack_ended(1, 0));
}

/// #45: Taildrop turned off and on, more often than restarts may come, is no restart: the stack's end after it is
/// healed after the first pause.
#[test]
fn turning_taildrop_off_and_on_is_no_restart() {
    with_watchdog(|| taildrop_after_its_stack_ended(0, peerapi::RESTARTS_MOST + 1));
}

/// Turns Taildrop off and on `toggles` times, ends the PeerAPI's stack with the next `failing` starts of it failing,
/// and checks that it serves files again; without a failing start, after the first pause.
fn taildrop_after_its_stack_ended(failing: u64, toggles: usize) {
    let Tailnet { engine, net, .. } = tailnet();
    let Net {
        runtime: peer_runtime,
        peer,
        ..
    } = &net;
    assert_eq!(engine.answer(Request::Taildrop { on: true }), Response::Ok);
    for _ in 0..toggles {
        assert_eq!(engine.answer(Request::Taildrop { on: false }), Response::Ok);
        assert_eq!(engine.answer(Request::Taildrop { on: true }), Response::Ok);
    }
    let port = wait_for_status(&engine, "the PeerAPI in the status", |s| {
        s.peerapi_port.is_some()
    })
    .peerapi_port
    .unwrap();
    let ended = lock(&engine.shared.peerapi).clone().unwrap();
    engine
        .shared
        .fail_peerapi_starts
        .store(failing, std::sync::atomic::Ordering::Relaxed);
    ended.end_stack_for_test();
    // Started again by itself: no request for Taildrop comes meanwhile.
    let start = Instant::now();
    while lock(&engine.shared.peerapi)
        .as_ref()
        .is_none_or(|api| Arc::ptr_eq(api, &ended))
    {
        assert!(
            start.elapsed() < PATIENCE,
            "the PeerAPI was not started again"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    if failing == 0 {
        let back = start.elapsed();
        assert!(
            back < peerapi::RESTART_PAUSE + Duration::from_secs(5),
            "back after {back:?}"
        );
    }
    drop(ended);
    assert_eq!(engine.status().peerapi_port, Some(port));
    assert_eq!(
        engine
            .shared
            .fail_peerapi_starts
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "every failing start was tried"
    );

    let answer = peer_runtime.block_on(async {
        let to = SocketAddr::new(MAC.into(), port);
        let mut stream = tokio::time::timeout(PATIENCE, peer.tcp_connect(PEER_PORT + 2, to))
            .await
            .expect("the PeerAPI answered the connection")
            .expect("the PeerAPI took the connection");
        let body = b"after the fault";
        let head = format!(
            "PUT /v0/put/again.txt HTTP/1.1\r\nHost: peer\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        let mut answer = vec![0; 1024];
        let n = tokio::time::timeout(PATIENCE, stream.read(&mut answer))
            .await
            .expect("the PeerAPI answered the file")
            .unwrap();
        String::from_utf8_lossy(&answer[..n]).into_owned()
    });
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let with_file = wait_for_status(&engine, "the file in the inbox", |s| !s.inbox.is_empty());
    assert_eq!(with_file.inbox[0].name, "again.txt");
    engine.stop();
}

/// A query macOS asks MagicDNS over TCP, as it does after a cut-off answer, is answered by the engine through its
/// packet path, and nothing of it goes into the tailnet.
#[test]
fn magic_dns_answers_over_tcp() {
    with_watchdog(magic_dns_over_tcp);
}

fn magic_dns_over_tcp() {
    use ts_netstack_smoltcp::{
        netcore::{self, HasChannel, NetstackControl},
        netsock::CreateSocket,
    };

    let Tailnet {
        engine,
        net: _net,
        from_tailnet,
    } = tailnet();
    let mac_runtime = runtime();
    let (mut mac, pipe) = ts_netstack_smoltcp::piped(netcore::Config::default());
    let channel = mac.command_channel();
    let ts_netstack_smoltcp::WakingPipe {
        rx: mut from_mac,
        tx: to_mac,
    } = pipe;
    mac_runtime.spawn(async move { mac.run_tokio().await });
    mac_runtime
        .block_on(channel.set_ips([IpAddr::from(MAC)]))
        .unwrap();
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|threads| {
        // macOS's packets go to the engine, and the engine's to macOS.
        let (done, engine, mac_runtime) = (&done, &engine, &mac_runtime);
        threads.spawn(move || {
            while !done.load(Ordering::Relaxed) {
                if let Ok(Ok(Some(packet))) = mac_runtime.block_on(async {
                    tokio::time::timeout(Duration::from_millis(100), from_mac.recv_async())
                        .await
                        .map(Ok::<_, ()>)
                }) {
                    engine.packets_from_os(&[&packet]);
                }
            }
        });
        threads.spawn(move || {
            while !done.load(Ordering::Relaxed) {
                if let Ok(packet) = from_tailnet.recv_timeout(Duration::from_millis(100)) {
                    to_mac.send(&packet);
                }
            }
        });
        let reply = mac_runtime.block_on(async {
            let magic = SocketAddr::new(taillight_core::dns::MAGIC_DNS_V4.into(), 53);
            let mut stream = channel
                .tcp_connect(SocketAddr::from((MAC, 50053)), magic)
                .await
                .unwrap();
            // A query for www.example.com, type A, id 0x4242.
            let mut query = vec![0x42, 0x42, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in ["www", "example", "com"] {
                query.push(u8::try_from(label.len()).unwrap());
                query.extend_from_slice(label.as_bytes());
            }
            query.extend_from_slice(&[0, 0, 1, 0, 1]);
            let mut message = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
            message.extend_from_slice(&query);
            stream.write_all(&message).await.unwrap();
            let mut length = [0; 2];
            stream.read_exact(&mut length).await.unwrap();
            let mut reply = vec![0; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut reply).await.unwrap();
            reply
        });
        done.store(true, Ordering::Relaxed);
        // The same id, and marked as a reply.
        assert_eq!(reply[..2], [0x42, 0x42]);
        assert!(reply[2] & 0x80 != 0, "{reply:?}");
    });
    engine.stop();
}

/// How long the idle measurements sit still, after [`SETTLE_BEFORE_IDLE`].
const IDLE_FOR: Duration = Duration::from_secs(70);
const SETTLE_BEFORE_IDLE: Duration = Duration::from_secs(10);

/// For measuring, not for CI: the engine Running with a peer and no traffic. It prints its process id and when the
/// quiet starts and ends, for `top -stats pid,csw` to count the wake-ups in between.
#[test]
#[ignore = "a measurement: run alone, by package/idle-wakeups.sh"]
fn idle_engine() {
    let Tailnet {
        engine, net: _net, ..
    } = tailnet();
    std::thread::sleep(SETTLE_BEFORE_IDLE);
    eprintln!("IDLE-START pid={}", std::process::id());
    std::thread::sleep(IDLE_FOR);
    eprintln!("IDLE-END");
    engine.stop();
}

/// The same harness without the engine: what [`idle_engine`] counts that isn't the engine's.
#[test]
#[ignore = "a measurement: run alone, by package/idle-wakeups.sh"]
fn idle_harness_alone() {
    let _net = Net::start();
    std::thread::sleep(SETTLE_BEFORE_IDLE);
    eprintln!("IDLE-START pid={}", std::process::id());
    std::thread::sleep(IDLE_FOR);
    eprintln!("IDLE-END");
}

/// Packets each way in [`throughput`], and their UDP payload.
const BULK_PACKETS: usize = 200_000;
const BULK_PAYLOAD: usize = 1200;
/// How many packets macOS hands over at once, about what `readPackets` gives under load.
const BULK_BATCH: usize = 64;

/// For measuring, not for CI: UDP packets from macOS to the peer and from the peer to macOS, as fast as the
/// engine takes them; prints how many arrived each way and how fast. Both ends run in this process, so it compares
/// builds of the engine, not networks.
#[test]
#[ignore = "a measurement: run alone, in the build being measured"]
fn throughput() {
    let Tailnet {
        engine,
        net,
        from_tailnet,
    } = tailnet();
    // First until the two have found each other, so that the count starts with a path.
    packets_flow_both_ways(&engine, &net.runtime, &net.peer, &from_tailnet, b"warm");
    let socket = net.runtime.block_on(net.peer.bind(PEER_PORT));
    let peer_at = SocketAddr::new(net.peer.address().into(), PEER_PORT);
    let mac_at = SocketAddr::new(MAC.into(), MAC_PORT);
    let payload = vec![0x5a; BULK_PAYLOAD];
    let report = |way: &str, arrived: usize, took: Duration| {
        let rate = arrived as f64 / took.as_secs_f64();
        eprintln!(
            "THROUGHPUT {way}: {arrived}/{BULK_PACKETS} in {took:.2?}, {:.0} packets/s, {:.0} Mbit/s",
            rate,
            rate * (BULK_PAYLOAD * 8) as f64 / 1e6
        );
    };

    // macOS to the peer: how fast the engine takes them, which includes sealing and sending them on. The peer's own
    // receiving can't keep up with it and drops most, so what arrives is only a check that they went.
    let arrived = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = arrived.clone();
    let counting = net.runtime.spawn(async move {
        while let Ok(Ok((_, bytes))) =
            tokio::time::timeout(Duration::from_secs(1), socket.recv_from_bytes()).await
        {
            if bytes.len() == BULK_PAYLOAD {
                counted.fetch_add(1, Ordering::Relaxed);
            }
        }
        socket
    });
    let packet = udp::build(mac_at, peer_at, &payload).unwrap();
    let start = Instant::now();
    for _ in 0..BULK_PACKETS / BULK_BATCH {
        engine.packets_from_os(&[&packet[..]; BULK_BATCH]);
    }
    report("taken from macOS", BULK_PACKETS, start.elapsed());
    let socket = net.runtime.block_on(counting).unwrap();
    eprintln!(
        "THROUGHPUT of which the peer took {}",
        arrived.load(Ordering::Relaxed)
    );

    // The peer to macOS: macOS counts until nothing comes for a second.
    let sending = net.runtime.spawn(async move {
        for _ in 0..BULK_PACKETS {
            socket.send_to(mac_at, &payload).await.unwrap();
        }
    });
    let start = Instant::now();
    let (mut arrived, mut last) = (0, start);
    while let Ok(packet) = from_tailnet.recv_timeout(Duration::from_secs(1)) {
        if udp::parse(&packet).is_some_and(|d| d.payload.len() == BULK_PAYLOAD) {
            arrived += 1;
            last = Instant::now();
        }
    }
    net.runtime.block_on(sending).unwrap();
    report("to macOS", arrived, last - start);
    engine.stop();
}

/// How long a MagicDNS query waits while macOS sends bulk traffic into the tunnel as fast as the engine takes it (#36):
/// macOS hands packets over on one thread, so a query waits for the batch before it to be taken. Prints the answer
/// times of queries alone and of queries between bulk batches, and how long a bulk batch took to hand over.
#[test]
#[ignore = "a measurement: run alone, in the build being measured"]
fn magic_dns_behind_bulk_traffic() {
    use simple_dns::{CLASS, Name, Packet, QCLASS, QTYPE, Question, TYPE};
    let Tailnet {
        engine,
        net,
        from_tailnet,
    } = tailnet();
    packets_flow_both_ways(&engine, &net.runtime, &net.peer, &from_tailnet, b"warm");
    let name = wait_for_status(&engine, "the peer's name", |s| !s.peers.is_empty()).peers[0]
        .dns_name
        .clone();
    let magic = SocketAddr::new(taillight_core::dns::MAGIC_DNS_V4.into(), 53);
    let client = SocketAddr::new(MAC.into(), 50_053);
    let query = |id: u16| {
        let mut packet = Packet::new_query(id);
        packet.questions.push(Question::new(
            Name::new_unchecked(&name),
            QTYPE::TYPE(TYPE::A),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        udp::build(client, magic, &packet.build_bytes_vec().unwrap()).unwrap()
    };
    // The answers, by id, as they come.
    let answered = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let noted = answered.clone();
    let watching = std::thread::spawn(move || {
        while let Ok(packet) = from_tailnet.recv_timeout(Duration::from_secs(2)) {
            if let Some(datagram) = udp::parse(&packet).filter(|d| d.src == magic)
                && let Ok(reply) = Packet::parse(datagram.payload)
            {
                lock(&noted).insert(reply.id(), Instant::now());
            }
        }
    });
    let mut sent = Vec::new();
    for id in 0..20 {
        sent.push((id, Instant::now()));
        engine.packets_from_os(&[&query(id)[..]]);
        std::thread::sleep(Duration::from_millis(20));
    }
    let peer_at = SocketAddr::new(net.peer.address().into(), PEER_PORT);
    let bulk = udp::build(
        SocketAddr::new(MAC.into(), MAC_PORT),
        peer_at,
        &[0x5a; BULK_PAYLOAD],
    )
    .unwrap();
    let mut handing = Vec::new();
    let start = Instant::now();
    let mut id = 1000;
    while start.elapsed() < Duration::from_secs(3) {
        for _ in 0..16 {
            let at = Instant::now();
            engine.packets_from_os(&[&bulk[..]; BULK_BATCH]);
            handing.push(at.elapsed());
        }
        sent.push((id, Instant::now()));
        engine.packets_from_os(&[&query(id)[..]]);
        id += 1;
    }
    watching.join().unwrap();
    let answered = lock(&answered);
    let times = |ids: std::ops::Range<u16>| {
        let mut times: Vec<Duration> = sent
            .iter()
            .filter(|(id, _)| ids.contains(id))
            .filter_map(|(id, at)| answered.get(id).map(|got| *got - *at))
            .collect();
        let asked = sent.iter().filter(|(id, _)| ids.contains(id)).count();
        times.sort();
        let at = |q: f64| {
            times
                .get(((times.len() as f64 - 1.0) * q) as usize)
                .copied()
                .unwrap_or_default()
        };
        format!(
            "{}/{asked} answered, median {:.2?}, 99% {:.2?}, longest {:.2?}",
            times.len(),
            at(0.5),
            at(0.99),
            times.last().copied().unwrap_or_default()
        )
    };
    handing.sort();
    let at = |q: f64| handing[((handing.len() as f64 - 1.0) * q) as usize];
    eprintln!("MAGICDNS alone: {}", times(0..1000));
    eprintln!("MAGICDNS behind bulk: {}", times(1000..u16::MAX));
    eprintln!(
        "MAGICDNS bulk batches of {BULK_BATCH}: {} handed over, median {:.2?}, 99% {:.2?}, longest {:.2?}",
        handing.len(),
        at(0.5),
        at(0.99),
        handing.last().unwrap()
    );
    engine.stop();
}

/// Out of the tunnel, `pass_to_os` keeps what a peer may send this Mac and drops the rest: anything from a peer that
/// Tailnet Lock lets reach only the PeerAPI (#23), and anything claiming one of this Mac's own addresses.
#[test]
fn packets_from_a_peerapi_only_peer_or_a_host_scoped_source_are_dropped() {
    let Tailnet {
        engine,
        net: _net,
        from_tailnet,
    } = tailnet();
    let mac = SocketAddr::new(MAC.into(), MAC_PORT);
    let from = |source: &str| {
        let source = SocketAddr::new(source.parse().unwrap(), PEER_PORT);
        udp::build(source, mac, source.ip().to_string().as_bytes()).unwrap()
    };
    *lock(&engine.shared.peerapi_only) = vec!["100.64.0.7".parse().unwrap()];
    // Twice each, so that the batch's answer for the last address is used too.
    let packets = [
        "100.64.0.7",
        "100.64.0.7",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.9",
        "100.64.0.9",
    ]
    .map(from)
    .to_vec();
    pass_to_os(
        &engine.shared,
        packets
            .iter()
            .map(|packet| PacketMut::from(&packet[..]))
            .collect(),
    );
    let mut arrived = Vec::new();
    while let Ok(packet) = from_tailnet.recv_timeout(Duration::from_millis(500)) {
        arrived.push(String::from_utf8(udp::parse(&packet).unwrap().payload.to_vec()).unwrap());
    }
    assert_eq!(arrived, ["100.64.0.9", "100.64.0.9"]);
    engine.stop();
}

/// Which peers may reach only the PeerAPI is known again even when the rest of a refresh fails (#38): a peer that
/// Tailnet Lock demotes doesn't keep its access until a refresh succeeds.
#[test]
fn the_peerapi_only_peers_are_known_even_when_a_refresh_fails() {
    let Tailnet {
        engine, net: _net, ..
    } = tailnet();
    let stale: Vec<IpAddr> = vec!["100.64.0.7".parse().unwrap()];
    *lock(&engine.shared.peerapi_only) = stale.clone();
    engine
        .shared
        .fail_after_peers
        .store(true, Ordering::Relaxed);
    let refreshed = engine.runtime.block_on(crate::refresh(&engine.shared));
    assert!(refreshed.is_err());
    assert_ne!(
        *lock(&engine.shared.peerapi_only),
        stale,
        "the list before the refresh was kept"
    );
    engine
        .shared
        .fail_after_peers
        .store(false, Ordering::Relaxed);
    engine.stop();
}

/// What a sender sees when the PeerAPI stops while its file comes, as the app went away or Taildrop was switched off.
/// The test's Mac drops what reaches it, as macOS may behind a firewall that blocks all incoming connections, so only
/// the PeerAPI's reset can tell the sender: within a second, not TCP's own timeout.
#[test]
fn a_sender_hears_at_once_when_files_are_no_longer_taken() {
    with_watchdog(|| {
        for app_gone in [true, false] {
            let Tailnet {
                engine,
                net,
                from_tailnet,
            } = tailnet();
            packets_flow_both_ways(&engine, &net.runtime, &net.peer, &from_tailnet, b"before");
            assert_eq!(engine.answer(Request::Taildrop { on: true }), Response::Ok);
            let port = wait_for_status(&engine, "the PeerAPI", |s| s.peerapi_port.is_some())
                .peerapi_port
                .unwrap();
            let chunk = vec![0x5a; 64 << 10];
            let mut stream = net.runtime.block_on(async {
                let to = SocketAddr::new(MAC.into(), port);
                let mut stream = net.peer.tcp_connect(PEER_PORT + 1, to).await.unwrap();
                let head = "PUT /v0/put/big.bin HTTP/1.1\r\nHost: peer\r\nContent-Length: 1073741824\r\n\r\n";
                // These writes stood still once in a full workspace run, probably the stall of the fork's TCP up to
                // 0.8.0+brianmacy.36 after the window was full (fork #62; not reproduced since): then it fails here,
                // not by the watchdog.
                tokio::time::timeout(PATIENCE, async {
                    stream.write_all(head.as_bytes()).await.unwrap();
                    for _ in 0..16 {
                        stream.write_all(&chunk).await.unwrap();
                    }
                })
                .await
                .expect("the file stood still before the PeerAPI stopped, probably fork #62");
                stream
            });
            std::thread::sleep(Duration::from_millis(300));
            let stopped = Instant::now();
            if app_gone {
                let api = lock(&engine.shared.peerapi).clone().unwrap();
                api.wanted_long_ago();
                engine
                    .runtime
                    .block_on(crate::stop_unwanted_taildrop(&engine.shared))
                    .unwrap();
            } else {
                assert_eq!(engine.answer(Request::Taildrop { on: false }), Response::Ok);
            }
            let heard = net
                .runtime
                .block_on(async {
                    tokio::time::timeout(Duration::from_secs(2), async {
                        loop {
                            if let Err(e) = stream.write_all(&chunk).await {
                                return e;
                            }
                        }
                    })
                    .await
                })
                .expect("the sender heard nothing for 2 s");
            let how = if app_gone {
                "the app went"
            } else {
                "Taildrop was switched off"
            };
            eprintln!(
                "{how}: the sender heard \"{heard}\" after {:?}",
                stopped.elapsed()
            );
            engine.stop();
        }
    });
}

/// A plain resolver on a peer, through the tunnel, that cuts its answer off over UDP: the cut-off answer is given to a
/// UDP client as it is, and the client's query over TCP is asked over TCP, on the engine's own netstack (#30).
#[test]
fn a_resolver_on_the_tailnet_is_asked_over_tcp_through_the_tunnel() {
    use simple_dns::{
        CLASS, Name, Packet, PacketFlag, QCLASS, QTYPE, Question, ResourceRecord, TYPE, rdata,
    };
    use ts_netstack_smoltcp::netsock::CreateSocket;

    let Tailnet {
        engine,
        net,
        from_tailnet,
    } = tailnet();
    // The peers find each other first.
    packets_flow_both_ways(&engine, &net.runtime, &net.peer, &from_tailnet, b"hello");
    let peer = net.peer.address();
    let resolver = SocketAddr::new(peer.into(), 53);
    let reply = |query: &[u8], cut: bool| {
        let query = Packet::parse(query).unwrap();
        let mut reply = Packet::new_reply(query.id());
        reply.questions = query.questions.clone();
        if cut {
            reply.set_flags(PacketFlag::TRUNCATION);
        } else {
            reply.answers.push(ResourceRecord::new(
                query.questions[0].qname.clone(),
                CLASS::IN,
                60,
                rdata::RData::A(rdata::A {
                    address: Ipv4Addr::new(192, 0, 2, 7).into(),
                }),
            ));
        }
        reply.build_bytes_vec().unwrap()
    };
    let over_udp = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    net.runtime.block_on(async {
        let udp = net.peer.bind(53).await;
        let counted = over_udp.clone();
        tokio::spawn(async move {
            while let Ok((from, query)) = udp.recv_from_bytes().await {
                counted.fetch_add(1, Ordering::Relaxed);
                let _ = udp.send_to(from, &reply(&query, true)).await;
            }
        });
        let (channel,) = net.peer.runtime.ask(ts_runtime::GetChannel).await.unwrap();
        let tcp = channel.tcp_listen(resolver).await.unwrap();
        tokio::spawn(async move {
            while let Ok(mut stream) = tcp.accept().await {
                let mut length = [0; 2];
                stream.read_exact(&mut length).await.unwrap();
                let mut query = vec![0; u16::from_be_bytes(length).into()];
                stream.read_exact(&mut query).await.unwrap();
                let reply = reply(&query, false);
                let length = u16::try_from(reply.len()).unwrap().to_be_bytes();
                stream
                    .write_all(&[&length[..], &reply].concat())
                    .await
                    .unwrap();
            }
        });
    });

    let dns = &engine.shared.dns;
    dns.set_view(crate::dns::View {
        tailnet: taillight_core::dns::TailnetDns {
            routes: [(
                "corp.example".into(),
                vec![taillight_core::dns::Resolver::Plain(resolver)],
            )]
            .into(),
            ..Default::default()
        },
        routes: taillight_core::routes::Routes {
            included: vec!["100.64.0.0/10".parse().unwrap()],
            excluded: vec![],
        },
        addresses: Some((MAC, "fd7a:115c:a1e0::1".parse().unwrap())),
        ..Default::default()
    });
    let mut query = Packet::new_query(0x4242);
    query.set_flags(PacketFlag::RECURSION_DESIRED);
    query.questions.push(Question::new(
        Name::new_unchecked("big.corp.example"),
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    let query = query.build_bytes_vec().unwrap();
    let shared = engine.shared.clone();
    let send = move |packet| shared.send_or_drop(vec![packet]);
    let ask = |over_tcp| {
        net.runtime
            .block_on(async {
                tokio::time::timeout(PATIENCE, dns.answer(&send, &query, over_tcp)).await
            })
            .expect("an answer in time")
            .expect("an answer")
    };
    // Over UDP, the cut-off answer as it is: the client asks again over TCP.
    assert!(
        Packet::parse(&ask(false))
            .unwrap()
            .has_flags(PacketFlag::TRUNCATION)
    );
    let answer = ask(true);
    let answer = Packet::parse(&answer).unwrap();
    assert!(!answer.has_flags(PacketFlag::TRUNCATION));
    assert!(matches!(
        &answer.answers[..],
        [ResourceRecord { rdata: rdata::RData::A(a), .. }] if Ipv4Addr::from(a.address) == Ipv4Addr::new(192, 0, 2, 7)
    ));
    assert!(
        over_udp.load(Ordering::Relaxed) >= 1,
        "asked over UDP first"
    );

    // 100 more over TCP: every connection's last packets from the resolver go to the stack, which closes it, and
    // none to macOS.
    while from_tailnet.try_recv().is_ok() {}
    for _ in 0..100 {
        assert!(
            !Packet::parse(&ask(true))
                .unwrap()
                .has_flags(PacketFlag::TRUNCATION)
        );
    }
    let start = Instant::now();
    while let Some(left) = Duration::from_secs(2).checked_sub(start.elapsed()) {
        let Ok(packet) = from_tailnet.recv_timeout(left) else {
            break;
        };
        let header = taillight_core::routes::Header::parse(&packet);
        assert!(
            !header.is_some_and(
                |h| h.protocol == taillight_core::routes::TCP && h.source == IpAddr::from(peer)
            ),
            "a TCP packet of the resolver reached macOS"
        );
    }
    engine.stop();
}

/// How fast a file comes from the peer through the tunnel's own TCP/IP stack into the inbox (#36), on this machine:
/// no round trip to speak of, so the window is not what limits it here.
#[test]
#[ignore = "a measurement: run alone, in the build being measured"]
fn taildrop_throughput() {
    send_a_file(tailnet(), None, "");
}

/// As [`taildrop_throughput`], from a peer at a round trip of `TAILLIGHT_TEST_ROUND_TRIP_MS` (50 if not set), where
/// the windows limit it (#36).
#[test]
#[ignore = "a measurement: run alone, in the build being measured"]
fn taildrop_throughput_over_a_round_trip() {
    let round_trip = Duration::from_millis(
        std::env::var("TAILLIGHT_TEST_ROUND_TRIP_MS")
            .ok()
            .and_then(|ms| ms.parse().ok())
            .unwrap_or(50),
    );
    let (tailnet, delay) = tailnet_by(|net| Some(Delay::start(net, round_trip)));
    let delay = delay.unwrap();
    // The delay is the only way between them.
    let start = Instant::now();
    packets_flow_both_ways(
        &tailnet.engine,
        &tailnet.net.runtime,
        &tailnet.net.peer,
        &tailnet.from_tailnet,
        b"ping",
    );
    assert!(start.elapsed() >= round_trip, "{:?}", start.elapsed());
    send_a_file(
        tailnet,
        Some(&delay),
        &format!(" at a round trip of {round_trip:?}"),
    );
    eprintln!(
        "DELAY to the Mac: {}; to the peer: {}",
        delay.to_mac, delay.to_peer
    );
}

/// Sends a file of `TAILLIGHT_TEST_TAILDROP_MIB` MiB (256 if not set) from the peer into the inbox, and says how long
/// it took. If it stops moving for [`STALLED_AFTER`], fails with how far the sender got and what the path `delay` did.
fn send_a_file(tailnet: Tailnet, delay: Option<&Delay>, how: &str) {
    const CHUNK: usize = 64 << 10;
    let mib: usize = std::env::var("TAILLIGHT_TEST_TAILDROP_MIB")
        .ok()
        .and_then(|mib| mib.parse().ok())
        .unwrap_or(256);
    let size = mib << 20;
    let Tailnet {
        engine,
        net,
        from_tailnet,
    } = tailnet;
    packets_flow_both_ways(&engine, &net.runtime, &net.peer, &from_tailnet, b"before");
    assert_eq!(engine.answer(Request::Taildrop { on: true }), Response::Ok);
    let port = wait_for_status(&engine, "the PeerAPI", |s| s.peerapi_port.is_some())
        .peerapi_port
        .unwrap();
    let written = std::sync::atomic::AtomicUsize::new(0);
    let start = Instant::now();
    // As the app does while it runs: without, the PeerAPI stops when the app has not asked for 30 s, and a file still
    // coming is cut (fork issue #62 was this).
    let done = std::sync::atomic::AtomicBool::new(false);
    // The time is taken when the answer comes, before the scope waits up to a second for the thread that asks.
    let (answer, took) = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                assert_eq!(engine.answer(Request::Taildrop { on: true }), Response::Ok);
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        // Also when the transfer panics, or the scope would wait for the thread for ever.
        struct Done<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let _done = Done(&done);
        net.runtime.block_on(async {
            let transfer = async {
                let to = SocketAddr::new(MAC.into(), port);
                let mut stream = net.peer.tcp_connect(PEER_PORT + 1, to).await.unwrap();
                let head = format!(
                    "PUT /v0/put/big.bin HTTP/1.1\r\nHost: peer\r\nContent-Length: {size}\r\n\r\n"
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                let chunk = vec![0x5a; CHUNK];
                for _ in 0..size / CHUNK {
                    stream.write_all(&chunk).await.unwrap();
                    written.fetch_add(CHUNK, Ordering::Relaxed);
                }
                let mut answer = vec![0; 1024];
                let n = tokio::time::timeout(PATIENCE, stream.read(&mut answer))
                    .await
                    .unwrap()
                    .unwrap();
                String::from_utf8_lossy(&answer[..n]).into_owned()
            };
            // Moving: the sender wrote more, or more than a few segments' worth went through the path.
            let moved = || {
                let bytes = delay.map_or(0, |d| d.to_mac.bytes.load(Ordering::Relaxed));
                (written.load(Ordering::Relaxed), bytes)
            };
            let watchdog = async {
                let (mut last, mut since) = (moved(), Instant::now());
                loop {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    let now = moved();
                    if now.0 > last.0 || now.1 > last.1 + (64 << 10) {
                        (last, since) = (now, Instant::now());
                    } else if since.elapsed() >= STALLED_AFTER {
                        return since;
                    }
                }
            };
            tokio::select! {
                answer = transfer => (answer, start.elapsed()),
                since = watchdog => {
                    let path = delay.map_or_else(
                        || "direct".to_owned(),
                        |d| format!("to the Mac: {}; to the peer: {}", d.to_mac, d.to_peer),
                    );
                    panic!(
                        "STALLED for {STALLED_AFTER:?}, {:.1} s into the transfer: the peer wrote {} of {size} bytes. \
                         Path: {path}.",
                        since.duration_since(start).as_secs_f64(),
                        written.load(Ordering::Relaxed),
                    )
                }
            }
        })
    });
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    eprintln!(
        "TAILDROP {} MiB{how} in {:.2} s: {:.1} MB/s",
        size >> 20,
        took.as_secs_f64(),
        size as f64 / took.as_secs_f64() / 1e6
    );
    engine.stop();
}

/// How long a transfer may stand still before it counts as stalled.
const STALLED_AFTER: Duration = Duration::from_secs(5);

/// This process's resident memory, in bytes, as `ps` reads it.
fn resident() -> u64 {
    let out = std::process::Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .unwrap()
        * 1024
}

/// What Taildrop's connections cost in resident memory (#36): `CONNECTIONS` that are only open, then each after a file
/// of twice the most a buffer grows to (4 MiB), or of `TAILLIGHT_TEST_TCP_BUFFER` if set, that the sender then stops in
/// the middle of. One peer may hold only 8 at once; the cost of 32 is four times that.
#[test]
#[ignore = "a measurement: run alone, in the build being measured"]
fn taildrop_connection_memory() {
    const CONNECTIONS: usize = 8;
    let buffer: usize = std::env::var("TAILLIGHT_TEST_TCP_BUFFER")
        .ok()
        .and_then(|size| size.parse().ok())
        .unwrap_or(4 << 20);
    let Tailnet {
        engine,
        net,
        from_tailnet,
    } = tailnet();
    packets_flow_both_ways(&engine, &net.runtime, &net.peer, &from_tailnet, b"before");
    assert_eq!(engine.answer(Request::Taildrop { on: true }), Response::Ok);
    let port = wait_for_status(&engine, "the PeerAPI", |s| s.peerapi_port.is_some())
        .peerapi_port
        .unwrap();
    let to = SocketAddr::new(MAC.into(), port);
    let settle = || std::thread::sleep(Duration::from_secs(2));
    settle();
    let before = resident();
    let mut streams = net.runtime.block_on(async {
        let mut streams = Vec::new();
        for i in 0..CONNECTIONS {
            streams.push(
                net.peer
                    .tcp_connect(PEER_PORT + 10 + i as u16, to)
                    .await
                    .unwrap(),
            );
        }
        streams
    });
    settle();
    let idle = resident();
    net.runtime.block_on(async {
        let chunk = vec![0x5a; 64 << 10];
        for (i, stream) in streams.iter_mut().enumerate() {
            let head = format!(
                "PUT /v0/put/stalled-{i}.bin HTTP/1.1\r\nHost: peer\r\nContent-Length: {}\r\n\r\n",
                buffer * 4
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            for _ in 0..buffer * 2 / chunk.len() {
                stream.write_all(&chunk).await.unwrap();
            }
        }
    });
    settle();
    let stalled = resident();
    let mib = |bytes: u64| bytes as f64 / (1 << 20) as f64;
    eprintln!(
        "MEMORY buffer {} KiB: {CONNECTIONS} idle +{:.1} MiB, stalled +{:.1} MiB; per connection idle {:.2} MiB, \
         stalled {:.2} MiB",
        buffer >> 10,
        mib(idle.saturating_sub(before)),
        mib(stalled.saturating_sub(before)),
        mib(idle.saturating_sub(before)) / CONNECTIONS as f64,
        mib(stalled.saturating_sub(before)) / CONNECTIONS as f64,
    );
    drop(streams);
    engine.stop();
}

/// macOS for the `ts.net` path (#43, #46): the settings it took are kept, and its default resolvers and whether its DNS
/// is encrypted can be changed, as a change of network would.
struct DnsMac {
    to_mac: Mutex<mpsc::Sender<Vec<u8>>>,
    settings: Mutex<Option<TunnelSettings>>,
    default_resolvers: Mutex<Vec<SocketAddr>>,
    encrypted: std::sync::atomic::AtomicBool,
}

impl Os for DnsMac {
    fn set_settings(&self, settings: &TunnelSettings) -> Result<(), String> {
        *lock(&self.settings) = Some(settings.clone());
        Ok(())
    }

    fn write_packets(&self, packets: Vec<PacketMut>) -> Result<(), String> {
        let to_mac = lock(&self.to_mac);
        for packet in packets {
            to_mac.send(packet.to_vec()).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn local_networks(&self) -> Result<Vec<IpNet>, String> {
        Ok(Vec::new())
    }

    fn counters(&self) -> Result<taillight_core::traffic::Counters, String> {
        Ok(Default::default())
    }

    fn host_name(&self) -> Option<String> {
        Some("test-mac".into())
    }

    fn default_resolvers(&self) -> DefaultResolvers {
        DefaultResolvers {
            at: lock(&self.default_resolvers).clone(),
            // The loopback interface, where the test's resolver is: queries to it are bound there (#48).
            interface: std::num::NonZeroU32::new(1),
        }
    }

    fn encrypted_dns(&self) -> bool {
        self.encrypted.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl DnsMac {
    /// The match domains macOS was last told.
    fn match_domains(&self) -> Vec<String> {
        lock(&self.settings)
            .as_ref()
            .and_then(|s| s.dns.as_ref())
            .map(|dns| dns.match_domains.clone())
            .unwrap_or_default()
    }
}

/// A resolver of the Mac's on this machine: `found.ts.net` gets an address, any other name NXDOMAIN. Returns its address
/// and how many queries it had.
fn ts_net_resolver(
    runtime: &tokio::runtime::Runtime,
) -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use simple_dns::{CLASS, Packet, RCODE, ResourceRecord, rdata::RData};
    let socket = runtime
        .block_on(tokio::net::UdpSocket::bind("127.0.0.1:0"))
        .unwrap();
    let at = socket.local_addr().unwrap();
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = asked.clone();
    runtime.spawn(async move {
        let mut buffer = vec![0; 512];
        loop {
            let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
            counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let query = Packet::parse(&buffer[..length]).unwrap();
            let mut reply = Packet::new_reply(query.id());
            reply.questions = query.questions.clone();
            let name = query.questions[0].qname.clone();
            if name.to_string() == "found.ts.net" {
                reply.answers.push(ResourceRecord::new(
                    name,
                    CLASS::IN,
                    60,
                    RData::A(Ipv4Addr::new(192, 0, 2, 7).into()),
                ));
            } else {
                *reply.rcode_mut() = RCODE::NameError;
            }
            socket
                .send_to(&reply.build_bytes_vec().unwrap(), from)
                .await
                .unwrap();
        }
    });
    (at, asked)
}

/// Asks the engine's MagicDNS for `name`, as macOS would: the answer's code and how many addresses it has.
fn ask_magic_dns(
    engine: &Engine,
    runtime: &tokio::runtime::Runtime,
    name: &str,
) -> (simple_dns::RCODE, usize) {
    use simple_dns::{CLASS, Name, Packet, QCLASS, QTYPE, Question, TYPE};
    let mut query = Packet::new_query(0x4646);
    query.questions.push(Question::new(
        Name::new_unchecked(name),
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    let query = query.build_bytes_vec().unwrap();
    let no_tunnel = |_: Vec<u8>| -> Result<(), String> { Err("not through the tunnel".into()) };
    let reply = runtime
        .block_on(engine.shared.dns.answer(&no_tunnel, &query, false))
        .expect("an answer");
    let reply = Packet::parse(&reply).unwrap();
    (reply.rcode(), reply.answers.len())
}

/// #43, #46, from capability version 154 on, where control sends no route for `ts.net`: the engine routes it itself,
/// through a refresh as it runs. With the Mac's default resolvers, all of `ts.net` comes to MagicDNS, which answers a
/// shared device's name and forwards an unknown one; once a change of network leaves none, `ts.net` is left out; where
/// the Mac's DNS is encrypted, only the shared device's exact name comes, and nothing is asked of those resolvers; and
/// control's own route for `ts.net` wins over all of it.
#[test]
fn ts_net_is_routed_by_the_engine_without_controls_route() {
    with_watchdog(ts_net_without_controls_route);
}

fn ts_net_without_controls_route() {
    let net = Net::start();
    let dns_runtime = runtime();
    let (resolver, asked) = ts_net_resolver(&dns_runtime);
    let (to_mac, _from_tailnet) = mpsc::channel();
    let mac = Arc::new(DnsMac {
        to_mac: Mutex::new(to_mac),
        settings: Mutex::default(),
        default_resolvers: Mutex::new(vec![resolver]),
        encrypted: std::sync::atomic::AtomicBool::new(false),
    });
    let engine = Engine::start_with(
        mac.clone(),
        None,
        net.state_dir.path(),
        net.config(),
        Box::new(|what| panic!("{what} broke")),
        Arc::default(),
    )
    .unwrap();
    net.control_runtime
        .block_on(net.control.wait_for(|requests| requests.streams == 1));
    // The peer is a device shared from another tailnet.
    let mut shared = net.peer.describe();
    shared["Name"] = json!("device.other.ts.net.");
    let netmap = |routes: Value| {
        json!({
            "Node": describe_mac(&net.keys, net.control.disco_key(), net.mac_port),
            "Peers": [shared.clone()],
            "UserProfiles": [{"ID": 1, "LoginName": "someone@example.com", "DisplayName": "Someone"}],
            "DNSConfig": {"Proxied": true, "Domains": ["example.ts.net."], "Routes": routes},
        })
    };
    net.control.send(&netmap(json!({})));
    wait_for_status(&engine, "running", |s| {
        s.state == State::Running && !s.peers.is_empty()
    });
    let told = |what: &str, done: &dyn Fn(&[String]) -> bool| {
        let start = Instant::now();
        loop {
            let domains = mac.match_domains();
            if done(&domains) {
                return domains;
            }
            assert!(start.elapsed() < PATIENCE, "{what}: {domains:?}");
            engine.shared.refresh.notify_one();
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let has = |domains: &[String], domain: &str| domains.iter().any(|d| d == domain);

    let domains = told("ts.net to MagicDNS", &|d| has(d, "ts.net"));
    assert!(has(&domains, "example.ts.net"));
    assert_eq!(
        ask_magic_dns(&engine, &dns_runtime, "device.other.ts.net"),
        (simple_dns::RCODE::NoError, 1),
        "the shared device"
    );
    assert_eq!(
        ask_magic_dns(&engine, &dns_runtime, "found.ts.net"),
        (simple_dns::RCODE::NoError, 1),
        "the Mac's resolver's answer"
    );
    assert_eq!(
        ask_magic_dns(&engine, &dns_runtime, "missing.ts.net").0,
        simple_dns::RCODE::NameError
    );
    let forwarded = asked.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(forwarded, 2, "only the names MagicDNS doesn't know");

    // A change of network leaves the Mac without resolvers: ts.net is left out.
    lock(&mac.default_resolvers).clear();
    told("ts.net left out", &|d| !has(d, "ts.net"));

    // Encrypted DNS, with resolvers again: only the shared device's name comes here.
    *lock(&mac.default_resolvers) = vec![resolver];
    mac.encrypted
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let domains = told("the shared device's name", &|d| {
        has(d, "device.other.ts.net")
    });
    assert!(!has(&domains, "ts.net"), "{domains:?}");
    assert!(has(&domains, "example.ts.net"));
    assert_eq!(
        ask_magic_dns(&engine, &dns_runtime, "device.other.ts.net"),
        (simple_dns::RCODE::NoError, 1)
    );
    assert_eq!(
        asked.load(std::sync::atomic::Ordering::Relaxed),
        forwarded,
        "nothing asked in the clear"
    );

    // Control's own route for ts.net: as control sends it, and no name of ours.
    net.control.send(&netmap(json!({"ts.net.": []})));
    let domains = told("control's route", &|d| {
        has(d, "ts.net") && !has(d, "device.other.ts.net")
    });
    assert!(has(&domains, "example.ts.net"));
    engine.stop();
}
