//! Exit nodes end to end, offline (docs/exit-node-acceptance.md, rows 1 to 6): the whole engine, as the tunnel runs it,
//! against a control server and two exit nodes on this machine. Each exit node is a device of the fork that offers
//! both default routes and takes its traffic as raw packets, as taillightd does; this test answers for the internet
//! behind it, and can make it stop forwarding (it stays in the netmap and keeps its path, as a node whose uplink
//! died) or go away altogether.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use taillight_core::{
    ipc::{State, Status},
    udp,
};
use tailscale::testing::{TestControl, free_port};
use ts_keys::NodeState;

use super::{
    full_path_test::{
        MAC, PATIENCE, PORT_TRIES, describe_mac, runtime, said_its_port, wait_for_status,
        with_watchdog,
    },
    *,
};

/// Where the "internet" is, behind the exit nodes (RFC 5737).
const INTERNET: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 4000);
/// The port of this Mac's "app".
const APP_PORT: u16 = 5000;
/// The resolver that the probe through the exit node asks.
const RESOLVER: &str = "192.0.2.53";
/// The longest any wait for a recovery from both nodes down may take: a second backoff, 60 s, and a fail-over.
const RECOVERY: Duration = Duration::from_secs(90);
/// ADR 0007's pass mark for a fail-over: traffic through the next node within 10 s of the failure.
const FAIL_OVER: Duration = Duration::from_secs(10);
/// The longest the first node may take to be in use with traffic through it after the start: its first handshake may
/// take three of WireGuard's tries ([`failover::FIRST_HANDSHAKE`]), and a little more for the traffic.
const FIRST_IN_USE: Duration = Duration::from_secs(20);

/// macOS, as far as the engine sees it: packets for the Mac arrive on a channel, and the settings it took are kept.
struct Mac {
    to_mac: Mutex<mpsc::Sender<Vec<u8>>>,
    settings: Mutex<Option<TunnelSettings>>,
    /// The network's DNS server, as the captive portal check finds it: one that never answers, as a portal's may not.
    silent_resolver: std::net::UdpSocket,
    /// Another DNS server for the same network, given instead while set.
    other_resolver: Mutex<Option<SocketAddr>>,
}

impl Os for Mac {
    fn set_settings(&self, settings: &TunnelSettings) -> Result<(), String> {
        *self.settings.lock().unwrap() = Some(settings.clone());
        Ok(())
    }

    fn write_packets(&self, packets: Vec<PacketMut>) -> Result<(), String> {
        let to_mac = self.to_mac.lock().unwrap();
        for packet in packets {
            to_mac.send(packet.to_vec()).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// A network of its own: with none, the engine takes this Mac to be offline and counts no missed probe.
    fn network_resolvers(&self) -> Vec<SocketAddr> {
        if let Some(other) = *self.other_resolver.lock().unwrap() {
            return vec![other];
        }
        self.silent_resolver.local_addr().into_iter().collect()
    }

    fn local_networks(&self) -> Result<Vec<IpNet>, String> {
        Ok(vec!["192.168.77.0/24".parse().unwrap()])
    }

    fn counters(&self) -> Result<taillight_core::traffic::Counters, String> {
        Ok(Default::default())
    }

    fn host_name(&self) -> Option<String> {
        Some("test-mac".into())
    }
}

impl Mac {
    /// Whether the tunnel's settings that macOS took send internet traffic into the tunnel.
    fn default_routes_in_tunnel(&self) -> bool {
        self.settings.lock().unwrap().as_ref().is_some_and(|s| {
            s.routes.included.contains(&"0.0.0.0/0".parse().unwrap())
                && s.routes.included.contains(&"::/0".parse().unwrap())
        })
    }
}

/// An exit node on this machine.
struct ExitNode {
    id: u8,
    keys: NodeState,
    port: u16,
    control: TestControl,
    device: Option<Device>,
    /// Whether it forwards: when not, it still answers pings to its own address, as a node with a dead uplink does.
    forwarding: Arc<AtomicBool>,
    /// The packets for the internet that it has answered.
    carried: Arc<AtomicU64>,
    /// When it first answered one since [`ExitNode::watch`].
    first_carried: Arc<Mutex<Option<Instant>>>,
}

impl ExitNode {
    /// Starts node `id`, `100.64.0.<id>`, with a control server of its own, answering for the internet.
    fn start(rt: &tokio::runtime::Runtime, id: u8) -> Self {
        let keys = NodeState::generate();
        let (control, port) =
            rt.block_on(async { (TestControl::start().await, free_port().await) });
        let url = control.url.clone();
        let device = rt
            .block_on(async {
                let config = Config {
                    key_state: (&keys).into(),
                    control_server_url: url,
                    udp_port: port,
                    advertise_routes: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
                    ..Config::default()
                };
                Device::new(&config, None).await
            })
            .unwrap();
        rt.block_on(control.wait_for(|requests| requests.streams == 1));
        let tunnel = rt.block_on(device.packet_tunnel()).unwrap();
        let forwarding = Arc::new(AtomicBool::new(true));
        let carried = Arc::new(AtomicU64::new(0));
        let first_carried = Arc::new(Mutex::new(None));
        rt.spawn(answer(
            tunnel,
            Ipv4Addr::new(100, 64, 0, id),
            forwarding.clone(),
            carried.clone(),
            first_carried.clone(),
        ));
        Self {
            id,
            keys,
            port,
            control,
            device: Some(device),
            forwarding,
            carried,
            first_carried,
        }
    }

    /// From now on, notes when it first answers a packet for the internet: when the engine first sends through it.
    fn watch(&self) {
        *self.first_carried.lock().unwrap() = None;
    }

    /// How long after `from` it first answered a packet for the internet since [`ExitNode::watch`], if it did.
    fn carried_after(&self, from: Instant) -> Option<Duration> {
        let first = (*self.first_carried.lock().unwrap())?;
        Some(first.saturating_duration_since(from))
    }

    fn address(&self) -> Ipv4Addr {
        Ipv4Addr::new(100, 64, 0, self.id)
    }

    /// The node as control describes it: an exit node, offering both default routes.
    fn describe(&self) -> Value {
        let own = [
            format!("{}/32", self.address()),
            format!("fd7a:115c:a1e0::{}/128", self.id),
        ];
        let allowed = [
            own[0].clone(),
            own[1].clone(),
            "0.0.0.0/0".into(),
            "::/0".into(),
        ];
        json!({
            "ID": self.id,
            "StableID": format!("n{}", self.id),
            "Name": format!("exit{}.example.ts.net.", self.id),
            "User": 1,
            "Cap": 152,
            "Key": self.keys.node_keys.public,
            "DiscoKey": self.control.disco_key(),
            "Addresses": own,
            "AllowedIPs": allowed,
            "PrimaryRoutes": ["0.0.0.0/0", "::/0"],
            "HomeDERP": 1,
            "Online": true,
            "Endpoints": [format!("127.0.0.1:{}", self.port)],
        })
    }

    /// Tells the node of this Mac, with every port open both ways.
    fn knows(&self, mac: &Value) {
        let every_port = json!({"First": 0, "Last": u16::MAX});
        self.control.send(&json!({
            "Node": self.describe(),
            "Peers": [mac],
            "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": every_port}]}],
        }));
    }

    /// Takes the node away: its device shuts down, so nothing of it answers any more.
    fn go_away(&mut self, rt: &tokio::runtime::Runtime) {
        if let Some(device) = self.device.take() {
            rt.block_on(device.force_shutdown(Some(Duration::from_secs(5))));
        }
    }
}

/// What an exit node does with the packets it gets: echoes UDP to the internet (which also answers the probe's DNS
/// query, by its id), and answers pings to its own address. While not forwarding, only the pings are answered.
async fn answer(
    tunnel: PacketTunnel,
    ours: Ipv4Addr,
    forwarding: Arc<AtomicBool>,
    carried: Arc<AtomicU64>,
    first_carried: Arc<Mutex<Option<Instant>>>,
) {
    let PacketTunnel {
        sender,
        mut receiver,
    } = tunnel;
    while let Some(packets) = receiver.recv().await {
        let mut replies = Vec::new();
        for packet in &packets {
            if let Some(reply) = echo_reply(packet, ours) {
                replies.push(reply);
            } else if let Some(datagram) = udp::parse(packet)
                && datagram.dst.ip() != IpAddr::V4(ours)
                && forwarding.load(Ordering::Relaxed)
                && let Some(reply) = udp::build(datagram.dst, datagram.src, datagram.payload)
            {
                carried.fetch_add(1, Ordering::Relaxed);
                first_carried
                    .lock()
                    .unwrap()
                    .get_or_insert_with(Instant::now);
                replies.push(reply);
            }
        }
        if !replies.is_empty() && sender.send(replies).await.is_err() {
            return;
        }
    }
}

/// The reply to an ICMP echo request to `ours`: addresses swapped, type 0, checksum adjusted.
fn echo_reply(packet: &[u8], ours: Ipv4Addr) -> Option<Vec<u8>> {
    const IPV4_HEADER: usize = 20;
    if packet.len() < IPV4_HEADER + 8 || packet[0] != 0x45 || packet[9] != 1 {
        return None;
    }
    if packet[16..20] != ours.octets() || packet[IPV4_HEADER] != 8 {
        return None;
    }
    let mut reply = packet.to_vec();
    reply[12..16].copy_from_slice(&packet[16..20]);
    reply[16..20].copy_from_slice(&packet[12..16]);
    reply[IPV4_HEADER] = 0;
    reply[IPV4_HEADER + 2..IPV4_HEADER + 4].copy_from_slice(&[0, 0]);
    let icmp = &reply[IPV4_HEADER..];
    let mut sum: u32 = icmp
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = !(sum as u16);
    reply[IPV4_HEADER + 2..IPV4_HEADER + 4].copy_from_slice(&checksum.to_be_bytes());
    Some(reply)
}

/// The engine, as the tunnel keeps it, signed in to a control server on this machine, with two exit nodes.
struct Setup {
    engine: Keeper,
    mac: Arc<Mac>,
    from_tailnet: mpsc::Receiver<Vec<u8>>,
    nodes: [ExitNode; 2],
    rt: tokio::runtime::Runtime,
    _control_rt: tokio::runtime::Runtime,
    _state_dir: tempfile::TempDir,
}

/// Starts it all with `when_no_exit_node`, and waits until the engine is Running with both nodes as peers. The UDP
/// ports are chosen free and let go, as each node must bind its own: if another program takes one meanwhile, all starts
/// again with new ones, up to [`PORT_TRIES`] times (#37).
fn setup(when_no_exit_node: &str) -> Setup {
    for attempt in 1..=PORT_TRIES {
        if let Some(setup) = setup_once(when_no_exit_node) {
            return setup;
        }
        eprintln!(
            "a node didn't say it has the UDP port it was given: try {attempt} of {PORT_TRIES}"
        );
    }
    panic!("a node's UDP port was taken {PORT_TRIES} times in a row");
}

/// As [`setup`], once; none if a node didn't get the UDP port that the others are told.
fn setup_once(when_no_exit_node: &str) -> Option<Setup> {
    let rt = runtime();
    let control_rt = runtime();
    let control = control_rt.block_on(TestControl::start());
    let nodes = [ExitNode::start(&rt, 2), ExitNode::start(&rt, 3)];
    if !nodes
        .iter()
        .all(|node| said_its_port(&rt, &node.control, node.port))
    {
        return None;
    }

    let state_dir = tempfile::tempdir().unwrap();
    let keys = NodeState::generate();
    rt.block_on(tailscale::config::save_key_file(
        state_dir.path().join(keys::KEY_FILE),
        &(&keys).into(),
    ))
    .unwrap();
    let mac_port = rt.block_on(free_port());
    let (to_mac, from_tailnet) = mpsc::channel();
    let mac = Arc::new(Mac {
        to_mac: Mutex::new(to_mac),
        settings: Mutex::new(None),
        silent_resolver: std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        other_resolver: Mutex::new(None),
    });
    let settings = format!(
        "exit_nodes: [\"100.64.0.2\", \"100.64.0.3\"]\nwhen_no_exit_node: {when_no_exit_node}\n\
         exit_node_resolvers: [{RESOLVER}]\nbypass: []\n"
    );
    let url = control.url.clone();
    let engine = Keeper::default();
    engine
        .start_with(
            mac.clone(),
            Some(&settings),
            state_dir.path(),
            move |config| {
                config.control_server_url = url.clone();
                config.udp_port = mac_port;
            },
        )
        .unwrap();

    control_rt.block_on(control.wait_for(|requests| requests.streams == 1));
    let described = describe_mac(&keys, control.disco_key(), mac_port);
    let every_port = json!({"First": 0, "Last": u16::MAX});
    control.send(&json!({
        "Node": described,
        "Peers": [nodes[0].describe(), nodes[1].describe()],
        "PacketFilter": [{"SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": every_port}]}],
        "UserProfiles": [{"ID": 1, "LoginName": "someone@example.com", "DisplayName": "Someone"}],
    }));
    if !said_its_port(&control_rt, &control, mac_port) {
        engine.stop();
        return None;
    }
    for node in &nodes {
        node.knows(&described);
    }
    engine.on_engine(|engine| {
        wait_for_status(engine, "running with both exit nodes", |s| {
            s.state == State::Running && s.peers.len() == 2
        });
    });
    Some(Setup {
        engine,
        mac,
        from_tailnet,
        nodes,
        rt,
        _control_rt: control_rt,
        _state_dir: state_dir,
    })
}

impl Setup {
    /// Sends one datagram from an app on this Mac to the internet, and says whether its echo came back within 1 s.
    fn reaches_the_internet(&self, word: &[u8]) -> bool {
        let from = SocketAddr::new(MAC.into(), APP_PORT);
        while self.from_tailnet.try_recv().is_ok() {}
        self.engine
            .packets_from_os(&[&udp::build(from, INTERNET, word).unwrap()]);
        let until = Instant::now() + Duration::from_secs(1);
        while let Some(left) = until.checked_duration_since(Instant::now()) {
            let Ok(packet) = self.from_tailnet.recv_timeout(left) else {
                return false;
            };
            if udp::parse(&packet).is_some_and(|d| d.src == INTERNET && d.payload == word) {
                return true;
            }
        }
        false
    }

    /// Sends to the internet every half second, as an app does, until `done` or `limit`; returns how long it took.
    fn until(&self, what: &str, limit: Duration, done: impl Fn(&Self, bool) -> bool) -> Duration {
        let start = Instant::now();
        loop {
            let reached = self.reaches_the_internet(b"ping");
            if done(self, reached) {
                return start.elapsed();
            }
            assert!(start.elapsed() < limit, "{what}: not after {limit:?}");
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    fn carried(&self, i: usize) -> u64 {
        self.nodes[i].carried.load(Ordering::Relaxed)
    }

    /// The answer to a request from the app.
    fn ask(&self, request: &Request) -> Response {
        ipc::decode(&self.engine.message(&ipc::encode(request))).unwrap()
    }

    /// The status; `None` between two engines.
    fn try_status(&self) -> Option<Status> {
        match self.ask(&Request::Status) {
            Response::Status(status) => Some(*status),
            _ => None,
        }
    }

    fn status(&self) -> Status {
        self.try_status().expect("an engine runs")
    }
}

/// Waits until traffic goes through the first node, the one in use: within [`FIRST_IN_USE`], as a node that failed while
/// starting would come back only after its hold and the next ping round. Says what was used meanwhile.
fn through_the_first_node(setup: &Setup) {
    let first_label = std::sync::Mutex::new(None);
    let took = setup.until("through the first node", FIRST_IN_USE, |s, reached| {
        let status = s.status();
        first_label
            .lock()
            .unwrap()
            .get_or_insert(status.exit_node.clone());
        reached && s.carried(0) > 0 && status.exit_node_id.as_deref() == Some("n2")
    });
    let first = first_label.into_inner().unwrap().flatten();
    println!("FIRST NODE in use after {took:?}; at first {first:?}");
}

/// How long after `cut` the engine first sent traffic through the second node: what the engine did, without the test's
/// own steps (its wait of up to 1 s for each echo and its pause of 0.5 s between them).
fn second_carried(setup: &Setup, cut: Instant) -> Duration {
    setup.nodes[1]
        .carried_after(cut)
        .expect("the second node carried traffic")
}

/// Rows 1 and 3: the first node stops forwarding but stays in the netmap; traffic goes through the second within
/// [`FAIL_OVER`], and back through the first after the hold ([`failover::FIRST_BACKOFF`]) and the next ping round.
#[test]
fn an_exit_node_that_stops_forwarding_is_left_and_taken_back() {
    with_watchdog(stops_forwarding_and_comes_back);
}

fn stops_forwarding_and_comes_back() {
    let setup = setup("block");
    through_the_first_node(&setup);
    let before = setup.carried(1);

    setup.nodes[1].watch();
    let cut = Instant::now();
    setup.nodes[0].forwarding.store(false, Ordering::Relaxed);
    let seen = setup.until("through the second node", PATIENCE, |s, reached| {
        reached && s.carried(1) > before
    });
    let took = second_carried(&setup, cut);
    println!(
        "FAILED OVER from a node that stops forwarding in {took:?}; the test's app saw it after {seen:?}"
    );
    assert!(took <= FAIL_OVER, "fail-over took {took:?}");
    let status = setup.status();
    assert_eq!(
        status.exit_node_id.as_deref(),
        Some("n3"),
        "{:?}",
        status.exit_node
    );

    setup.nodes[0].forwarding.store(true, Ordering::Relaxed);
    let first = setup.carried(0);
    let back = Instant::now();
    // The engine's pings are once a minute: fail-back takes the hold and up to one ping round more.
    while setup.status().exit_node_id.as_deref() != Some("n2") {
        assert!(
            back.elapsed() < failover::FAIL_BACK + Duration::from_secs(70),
            "no fail-back after {:?}: {:?}",
            back.elapsed(),
            setup.status().exit_node
        );
        // Asked twice: the nodes reach each other over this machine's loopback, where the kernel drops datagrams
        // when other work floods it ("dlil_input_async lo0 burst limit 8192 exceeded" in its log), and one packet
        // dropped there is not traffic lost by the engine (#37). Lost twice in a row is.
        assert!(
            setup.reaches_the_internet(b"meanwhile")
                || setup.reaches_the_internet(b"meanwhile, again"),
            "lost while waiting to fail back"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
    // Not before the hold after the failure (ADR 0007: the 30 s hold, then the next ping round, at most 60 s later).
    // The failure came after the node stopped forwarding, `took` before the restore.
    assert!(
        took + back.elapsed() >= failover::FIRST_BACKOFF,
        "failed back after {:?}",
        back.elapsed()
    );
    setup.until("through the first node again", RECOVERY, |s, reached| {
        reached && s.carried(0) > first
    });
    setup.engine.stop();
}

/// Row 2: the first node goes away altogether; traffic goes through the second within [`FAIL_OVER`].
#[test]
fn an_exit_node_that_goes_away_is_left() {
    with_watchdog(goes_away);
}

fn goes_away() {
    let mut setup = setup("block");
    through_the_first_node(&setup);
    let before = setup.carried(1);
    setup.nodes[1].watch();
    let Setup { nodes, rt, .. } = &mut setup;
    nodes[0].go_away(rt);
    let cut = Instant::now();
    let seen = setup.until("through the second node", PATIENCE, |s, reached| {
        reached && s.carried(1) > before
    });
    let took = second_carried(&setup, cut);
    println!(
        "FAILED OVER from a node that went away in {took:?}; the test's app saw it after {seen:?}"
    );
    assert!(took <= FAIL_OVER, "fail-over took {took:?}");
    setup.engine.stop();
}

/// Row 5: both stop forwarding under `block`. Nothing gets out, the default routes stay in the tunnel, the status says
/// it blocks; when one forwards again it is used without anyone doing anything.
#[test]
fn both_exit_nodes_down_blocks_and_recovers() {
    with_watchdog(both_down_block);
}

fn both_down_block() {
    let setup = setup("block");
    setup.until("through the first node", PATIENCE, |s, reached| {
        reached && s.carried(0) > 0
    });
    for node in &setup.nodes {
        node.forwarding.store(false, Ordering::Relaxed);
    }
    setup.until("blocking", PATIENCE, |s, reached| {
        !reached && s.status().blocking
    });
    assert!(setup.mac.default_routes_in_tunnel());
    for _ in 0..5 {
        assert!(!setup.reaches_the_internet(b"blocked"));
        assert!(setup.mac.default_routes_in_tunnel());
    }
    setup.nodes[1].forwarding.store(true, Ordering::Relaxed);
    let took = setup.until("through the second node", RECOVERY, |s, reached| {
        reached && !s.status().blocking
    });
    // Each node is tried again when its backoff ends: 30 s after its first failure, 60 s after a second. While both
    // were down, each may have had its second already, so the one that works is used within its second backoff.
    assert!(
        took <= 2 * failover::FIRST_BACKOFF + FAIL_OVER,
        "recovery took {took:?}"
    );
    setup.engine.stop();
}

/// Row 6: both stop forwarding under `direct`. The default routes leave the tunnel, so apps go out the normal way;
/// when one forwards again they come back into it.
#[test]
fn both_exit_nodes_down_goes_direct_and_recovers() {
    with_watchdog(both_down_direct);
}

fn both_down_direct() {
    let setup = setup("direct");
    setup.until("through the first node", PATIENCE, |s, reached| {
        reached && s.carried(0) > 0
    });
    assert!(setup.mac.default_routes_in_tunnel());
    for node in &setup.nodes {
        node.forwarding.store(false, Ordering::Relaxed);
    }
    let start = Instant::now();
    while setup.mac.default_routes_in_tunnel() {
        assert!(
            start.elapsed() < PATIENCE,
            "the default routes stayed in the tunnel"
        );
        setup.reaches_the_internet(b"direct?");
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(!setup.status().blocking);
    setup.nodes[0].forwarding.store(true, Ordering::Relaxed);
    setup.until("through the first node again", RECOVERY, |s, reached| {
        reached && s.mac.default_routes_in_tunnel()
    });
    setup.engine.stop();
}

/// Row 13's window (ADR 0013): with both nodes down under `block`, the user's window sends traffic directly, and
/// `block` comes back when it ends, here because the Mac goes to sleep. Without the request there is none.
#[test]
fn a_window_to_sign_in_goes_direct_until_it_ends() {
    with_watchdog(window_goes_direct);
}

fn window_goes_direct() {
    let setup = setup("block");
    setup.until("through the first node", PATIENCE, |s, reached| {
        reached && s.carried(0) > 0
    });
    for node in &setup.nodes {
        node.forwarding.store(false, Ordering::Relaxed);
    }
    setup.until("blocking", PATIENCE, |s, reached| {
        !reached && s.status().blocking
    });
    assert_eq!(setup.status().portal_window_left, None, "no window unasked");

    assert_eq!(
        setup.ask(&Request::PortalWindow { open: true }),
        Response::Ok
    );
    let start = Instant::now();
    while setup.mac.default_routes_in_tunnel() {
        assert!(start.elapsed() < PATIENCE, "the window didn't go direct");
        std::thread::sleep(Duration::from_millis(200));
    }
    let status = setup.status();
    assert!(!status.blocking);
    let left = status.portal_window_left.unwrap();
    assert!(left > 200);
    // Asked again, it stays as it was (#38).
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        setup.ask(&Request::PortalWindow { open: true }),
        Response::Ok
    );
    let left_after = setup.status().portal_window_left.unwrap();
    assert!(
        left_after < left,
        "the window was made longer: {left} s, then {left_after} s"
    );

    setup.engine.sleep();
    let start = Instant::now();
    while !setup.mac.default_routes_in_tunnel() {
        assert!(start.elapsed() < PATIENCE, "block didn't come back");
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(setup.status().portal_window_left, None);
    // No portal was found, but the window took only seconds of the 10 min such windows may take: another opens, for
    // what is left of them at most (#44).
    assert_eq!(
        setup.ask(&Request::PortalWindow { open: true }),
        Response::Ok
    );
    let second = setup.status().portal_window_left.unwrap();
    assert!(
        second <= taillight_core::portal::WINDOW.as_secs(),
        "{second} s"
    );
    setup.engine.wake();
    setup.engine.stop();
}

/// #48 item 2: `block` comes back at a window's end even while every refresh fails, as when a library call fails or
/// hangs: the end of the window doesn't wait for one.
#[test]
fn block_comes_back_at_a_windows_end_without_a_refresh() {
    with_watchdog(block_back_without_a_refresh);
}

fn block_back_without_a_refresh() {
    let setup = setup("block");
    setup.until("through the first node", PATIENCE, |s, reached| {
        reached && s.carried(0) > 0
    });
    for node in &setup.nodes {
        node.forwarding.store(false, Ordering::Relaxed);
    }
    setup.until("blocking", PATIENCE, |s, reached| {
        !reached && s.status().blocking
    });
    assert_eq!(
        setup.ask(&Request::PortalWindow { open: true }),
        Response::Ok
    );
    let start = Instant::now();
    while setup.mac.default_routes_in_tunnel() {
        assert!(start.elapsed() < PATIENCE, "the window didn't go direct");
        std::thread::sleep(Duration::from_millis(200));
    }

    setup.engine.fail_refreshes(true);
    setup.engine.sleep();
    let start = Instant::now();
    while !setup.mac.default_routes_in_tunnel() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "block didn't come back while refreshes fail"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(setup.status().blocking, "the status says so too");
    // Once refreshes work again, the window stays ended.
    setup.engine.fail_refreshes(false);
    std::thread::sleep(Duration::from_secs(2));
    assert!(setup.mac.default_routes_in_tunnel());
    setup.engine.wake();
    setup.engine.stop();
}

/// #48, the review of 1a8a882: a window ended by a change of the Mac's networks puts `block` back at once too, while
/// every refresh fails, as at the window's other two ends.
#[test]
fn block_comes_back_when_a_change_of_networks_ends_a_window() {
    with_watchdog(block_back_after_a_change_of_networks);
}

fn block_back_after_a_change_of_networks() {
    let setup = setup("block");
    setup.until("through the first node", PATIENCE, |s, reached| {
        reached && s.carried(0) > 0
    });
    for node in &setup.nodes {
        node.forwarding.store(false, Ordering::Relaxed);
    }
    setup.until("blocking", PATIENCE, |s, reached| {
        !reached && s.status().blocking
    });
    assert_eq!(
        setup.ask(&Request::PortalWindow { open: true }),
        Response::Ok
    );
    let start = Instant::now();
    while setup.mac.default_routes_in_tunnel() {
        assert!(start.elapsed() < PATIENCE, "the window didn't go direct");
        std::thread::sleep(Duration::from_millis(200));
    }

    setup.engine.fail_refreshes(true);
    setup
        .engine
        .on_engine(|engine| crate::portal::network_changed(&engine.shared));
    let start = Instant::now();
    while !setup.mac.default_routes_in_tunnel() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "block didn't come back while refreshes fail"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(setup.status().blocking, "the status says so too");
    assert!(
        setup.status().portal_window_left.is_none(),
        "the window ended"
    );
    setup.engine.fail_refreshes(false);
    setup.engine.stop();
}

/// The network watch also fires when only a network's DNS servers change (#43). That is no change of network: with the
/// same networks and another DNS server, refreshes neither restart the time to settle nor touch the portal's state, so
/// an open window stays as it was.
#[test]
fn other_dns_servers_on_the_same_networks_are_no_change_of_network() {
    with_watchdog(other_dns_servers);
}

fn other_dns_servers() {
    let setup = setup("block");
    setup.until("through the first node", PATIENCE, |s, reached| {
        reached && s.carried(0) > 0
    });
    for node in &setup.nodes {
        node.forwarding.store(false, Ordering::Relaxed);
    }
    setup.until("blocking", PATIENCE, |s, reached| {
        !reached && s.status().blocking
    });
    assert_eq!(
        setup.ask(&Request::PortalWindow { open: true }),
        Response::Ok
    );
    let start = Instant::now();
    while setup.mac.default_routes_in_tunnel() {
        assert!(start.elapsed() < PATIENCE, "the window didn't go direct");
        std::thread::sleep(Duration::from_millis(200));
    }
    let state = |engine: &crate::Engine| {
        (
            lock(&engine.shared.rest).unsettled_at,
            lock(&engine.shared.portal).began(),
        )
    };
    let before = setup.engine.on_engine(state);
    let refreshed = setup
        .engine
        .on_engine(|engine| *engine.shared.refreshed.borrow());

    *setup.mac.other_resolver.lock().unwrap() = Some("127.0.0.1:9".parse().unwrap());
    for _ in 0..3 {
        setup
            .engine
            .on_engine(|engine| engine.shared.refresh.notify_one());
        std::thread::sleep(Duration::from_millis(300));
    }
    let start = Instant::now();
    while setup
        .engine
        .on_engine(|engine| *engine.shared.refreshed.borrow())
        < refreshed + 2
    {
        assert!(start.elapsed() < PATIENCE, "no refresh came");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(setup.engine.on_engine(state), before);
    assert!(
        setup.status().portal_window_left.is_some(),
        "the window ended"
    );
    assert!(!setup.mac.default_routes_in_tunnel());
    setup.engine.stop();
}

/// A company that forbids the window gets none, however it is asked.
#[test]
fn a_forbidden_window_is_refused() {
    with_watchdog(window_forbidden);
}

fn window_forbidden() {
    let setup = setup("block\ncaptive_portal_window: false");
    let Response::Error { message } = setup.ask(&Request::PortalWindow { open: true }) else {
        panic!("a forbidden window opened");
    };
    assert!(message.contains("turned off"), "{message}");
    assert_eq!(setup.status().portal_window_left, None);
    setup.engine.stop();
}

/// A window doesn't outlive its engine (ADR 0013): when the engine breaks, what stands in for it and the engine that
/// takes over have no window, and internet traffic is blocked throughout.
#[test]
fn a_window_ends_with_its_engine() {
    with_watchdog(window_ends_with_its_engine);
}

fn window_ends_with_its_engine() {
    let setup = setup("block");
    setup.until("through the first node", PATIENCE, |s, reached| {
        reached && s.carried(0) > 0
    });
    for node in &setup.nodes {
        node.forwarding.store(false, Ordering::Relaxed);
    }
    setup.until("blocking", PATIENCE, |s, reached| {
        !reached && s.status().blocking
    });
    assert_eq!(
        setup.ask(&Request::PortalWindow { open: true }),
        Response::Ok
    );
    let start = Instant::now();
    while setup.mac.default_routes_in_tunnel() {
        assert!(start.elapsed() < PATIENCE, "the window didn't go direct");
        std::thread::sleep(Duration::from_millis(200));
    }

    setup
        .engine
        .on_engine(|engine| engine.shared.broken("a test"));
    let start = Instant::now();
    while !setup.mac.default_routes_in_tunnel() {
        assert!(
            start.elapsed() < PATIENCE,
            "block didn't come back with the engine broken"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    // Held, then another engine: never a window, never a way around the tunnel.
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        assert!(
            setup.mac.default_routes_in_tunnel(),
            "internet traffic got out"
        );
        if let Some(status) = setup.try_status() {
            assert_eq!(status.portal_window_left, None, "{status:?}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    setup.engine.stop();
}

/// A check in a window ends with the window, however long the network takes, so `block` comes back on time (ADR 0013).
#[test]
fn a_check_ends_by_its_deadline() {
    with_watchdog(check_ends_by_its_deadline);
}

fn check_ends_by_its_deadline() {
    let setup = setup("block");
    let start = Instant::now();
    let outcome = setup.engine.on_engine(|engine| {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        engine
            .runtime
            .block_on(portal::check(&engine.shared, false, deadline))
    });
    assert_eq!(outcome, portal::Outcome::NothingToSay);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    setup.engine.stop();
}

/// A check the user asks for is started, not waited for: the answer comes at once, and a stop during it doesn't wait
/// for the network (#10).
#[test]
fn a_stop_during_a_check_returns_at_once() {
    with_watchdog(stop_during_a_check);
}

fn stop_during_a_check() {
    let setup = setup("block");
    let start = Instant::now();
    assert_eq!(setup.ask(&Request::CheckForPortal), Response::Ok);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "the answer waited for the check"
    );
    assert_eq!(
        setup.status().portal_check,
        Some(ipc::PortalCheck::Checking)
    );
    let start = Instant::now();
    setup.engine.stop();
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "the stop waited: {:?}",
        start.elapsed()
    );
}
