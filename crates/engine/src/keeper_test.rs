//! A tunnel whose engine breaks: another one takes over, or the status says what is wrong, and internet traffic that is
//! blocked stays so throughout.

use std::{
    sync::{Mutex, atomic::AtomicBool, mpsc},
    time::Instant,
};

use taillight_core::udp;

use super::{
    full_path_test::{MAC, Net, PATIENCE, PORT_TRIES},
    *,
};

const PORT: u16 = 4343;

/// macOS, as far as the engine sees it: what it was given, and whether taking packets panics.
struct Mac {
    settings: Mutex<Vec<TunnelSettings>>,
    packets: Mutex<mpsc::Sender<Vec<u8>>>,
    panics: AtomicBool,
}

impl Os for Mac {
    fn set_settings(&self, settings: &TunnelSettings) -> Result<(), String> {
        lock(&self.settings).push(settings.clone());
        Ok(())
    }

    fn write_packets(&self, packets: Vec<PacketMut>) -> Result<(), String> {
        if self.panics.load(Ordering::Relaxed) {
            panic!("a fault in the engine");
        }
        for packet in packets {
            lock(&self.packets)
                .send(packet.to_vec())
                .map_err(|e| e.to_string())?;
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
        None
    }
}

fn mac() -> (Arc<Mac>, mpsc::Receiver<Vec<u8>>) {
    let (packets, from_tailnet) = mpsc::channel();
    let mac = Mac {
        settings: Mutex::default(),
        packets: Mutex::new(packets),
        panics: AtomicBool::new(false),
    };
    (Arc::new(mac), from_tailnet)
}

fn status(keeper: &Keeper) -> Option<Status> {
    match ipc::decode(&keeper.message(&ipc::encode(&Request::Status))).unwrap() {
        Response::Status(status) => Some(*status),
        // Between two engines.
        _ => None,
    }
}

/// Waits until the status is as `wanted`, doing `meanwhile` again and again.
fn wait_for(
    keeper: &Keeper,
    what: &str,
    mut meanwhile: impl FnMut(),
    wanted: impl Fn(&Status) -> bool,
) -> Status {
    let start = Instant::now();
    loop {
        meanwhile();
        let status = status(keeper);
        if let Some(status) = status.clone().filter(&wanted) {
            return status;
        }
        assert!(start.elapsed() < PATIENCE, "{what}: {status:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn another_engine_takes_over_from_one_that_keeps_panicking() {
    let (mac, from_tailnet) = mac();
    let keeper = Keeper::default();
    // No exit node is there, so internet traffic is blocked, before and after.
    let settings = "exit_nodes: [gone]\n";
    // The first engine starts again with a new UDP port if another program took its own (#37). The next ones bind it
    // again after the one before: one taken then fails with the reason.
    let net = (1..=PORT_TRIES)
        .find_map(|attempt| {
            let net = Net::start();
            keeper
                .start_with(
                    mac.clone(),
                    Some(settings),
                    net.state_dir.path(),
                    net.config(),
                )
                .unwrap();
            if net.try_send_netmaps(1) {
                return Some(net);
            }
            eprintln!("the engine didn't say it has its UDP port: try {attempt} of {PORT_TRIES}");
            keeper.stop();
            None
        })
        .expect("the engine's UDP port was taken every time");
    let socket = net.runtime.block_on(net.peer.bind(PORT));
    let to_mac = SocketAddr::new(MAC.into(), PORT);
    let send = || {
        let sent = net.runtime.block_on(socket.send_to(to_mac, b"word"));
        sent.unwrap();
    };
    let arrives = || {
        let start = Instant::now();
        while start.elapsed() < PATIENCE {
            send();
            if let Ok(packet) = from_tailnet.recv_timeout(Duration::from_millis(500))
                && udp::parse(&packet).is_some_and(|it| it.payload == b"word")
            {
                return;
            }
        }
        panic!("no packet from the peer reached macOS");
    };
    let running = |s: &Status| s.state == State::Running && s.blocking && !s.peers.is_empty();

    wait_for(&keeper, "the first engine", || {}, running);
    arrives();

    // Nothing gets to macOS any more: the engine is broken, and another one starts at once.
    mac.panics.store(true, Ordering::Relaxed);
    let start = Instant::now();
    while net.control.requests().streams < 2 {
        assert!(start.elapsed() < PATIENCE, "no other engine");
        send();
        std::thread::sleep(Duration::from_millis(100));
    }
    mac.panics.store(false, Ordering::Relaxed);
    net.send_netmaps(2);
    wait_for(&keeper, "the second engine", || {}, running);
    arrives();

    // It breaks as well. The third waits, and until then the status says so.
    mac.panics.store(true, Ordering::Relaxed);
    let held = wait_for(&keeper, "no engine", send, |s| s.state == State::Stopped);
    assert!(held.blocking);
    assert!(held.problem.contains("packets for macOS"), "{held:?}");

    // Whatever macOS was given, internet traffic never had a way around the tunnel.
    let everything: IpNet = "0.0.0.0/0".parse().unwrap();
    let everything6: IpNet = "::/0".parse().unwrap();
    for given in lock(&mac.settings).iter() {
        let into_tunnel = &given.routes.included;
        assert!(into_tunnel.contains(&everything) && into_tunnel.contains(&everything6));
    }

    // Stopping does not wait for the pause to end, and nothing starts after it.
    let start = Instant::now();
    keeper.stop();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(status(&keeper).is_none());
}

/// An engine whose control server never answers.
fn alone(settings: &str) -> (Keeper, Arc<Mac>, tempfile::TempDir) {
    let (mac, _) = mac();
    let folder = tempfile::tempdir().unwrap();
    let keeper = Keeper::default();
    let config = |config: &mut Config| {
        // The discard port: nobody is there.
        config.control_server_url = "http://127.0.0.1:9".parse().unwrap();
        config.udp_port = 0;
    };
    keeper
        .start_with(mac.clone(), Some(settings), folder.path(), config)
        .unwrap();
    (keeper, mac, folder)
}

#[test]
fn settings_changed_since_the_start_outlast_the_engine() {
    let (keeper, mac, _folder) = alone("exit_nodes: []\n");
    let settings_yaml = "exit_nodes: [gone]\n".into();
    let answer = keeper.message(&ipc::encode(&Request::Apply { settings_yaml }));
    assert!(matches!(ipc::decode(&answer).unwrap(), Response::Ok));
    keeper.on_engine(|engine| engine.shared.broken("a test"));
    wait_for(
        &keeper,
        "blocked",
        || {},
        |s| s.state == State::Starting && s.blocking,
    );
    keeper.on_engine(|engine| assert_eq!(engine.settings().exit_nodes, ["gone"]));

    // The other way round: with `direct`, a broken engine does not keep internet traffic in.
    let settings_yaml = "exit_nodes: [gone]\nwhen_no_exit_node: direct\n".into();
    keeper.message(&ipc::encode(&Request::Apply { settings_yaml }));
    keeper.on_engine(|engine| engine.shared.broken("a test"));
    wait_for(
        &keeper,
        "stopped",
        || {},
        |s| s.state == State::Stopped && !s.blocking,
    );
    let everything: IpNet = "0.0.0.0/0".parse().unwrap();
    let last = lock(&mac.settings).last().unwrap().clone();
    assert!(!last.routes.included.contains(&everything));
    keeper.stop();
}

#[test]
fn packets_that_find_no_space_neither_wait_for_good_nor_hold_up_a_stop() {
    let (keeper, _mac, _folder) = alone("exit_nodes: []\n");
    // The tailnet's side is full, and stays so while others get their packets through.
    let full = |keeper: &Keeper| {
        keeper.on_engine(|engine| {
            let others = async {
                loop {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    engine.shared.bounded(async {}).await.unwrap();
                }
            };
            let waiting = engine.shared.bounded(std::future::pending::<()>());
            engine.runtime.block_on(async {
                tokio::select! {
                    waited = waiting => waited.unwrap_err(),
                    () = others => unreachable!(),
                }
            })
        })
    };
    let start = Instant::now();
    assert!(full(&keeper).contains("stayed full"));
    assert!(start.elapsed() >= SEND_WAIT);

    let (ready, waits) = mpsc::channel();
    let waiting = std::thread::spawn({
        let keeper = keeper.clone();
        move || {
            keeper.on_engine(|engine| {
                ready.send(()).unwrap();
                engine
                    .runtime
                    .block_on(engine.shared.bounded(std::future::pending::<()>()))
                    .unwrap_err()
            })
        }
    });
    waits.recv().unwrap();
    keeper.stop();
    assert_eq!(waiting.join().unwrap(), "the engine stops");
}

/// The app's wait for a change (no asking every 2 s): it ends when the status changes, and a stop during it is neither
/// held up by it nor leaves it waiting.
#[test]
fn a_wait_for_a_change_ends_with_the_change_and_never_holds_up_a_stop() {
    let (keeper, _mac, _folder) = alone("exit_nodes: []\n");
    let wait =
        |seen| match ipc::decode(&keeper.message(&ipc::encode(&Request::WaitForChange { seen })))
            .unwrap()
        {
            Response::Changed { count } => count,
            other => panic!("{other:?}"),
        };
    let now = wait(None);
    std::thread::scope(|threads| {
        let waiting = threads.spawn(|| {
            let start = Instant::now();
            (wait(Some(now)), start.elapsed())
        });
        std::thread::sleep(Duration::from_millis(300));
        // The status says this in every phase; this engine never reaches Running.
        let settings_yaml = "exit_nodes: []\ncaptive_portal_window: false\n".into();
        let answer = keeper.message(&ipc::encode(&Request::Apply { settings_yaml }));
        assert!(matches!(ipc::decode(&answer).unwrap(), Response::Ok));
        let (count, took) = waiting.join().unwrap();
        assert_ne!(count, now);
        assert!(took < Duration::from_secs(10), "{took:?}");

        let seen = wait(None);
        let waiting = threads.spawn(move || wait(Some(seen)));
        std::thread::sleep(Duration::from_millis(300));
        let start = Instant::now();
        keeper.stop();
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        assert_ne!(waiting.join().unwrap(), seen);
    });
}

/// While no app waits, a change is not looked at, so the status is neither made nor encoded for nobody; the next wait
/// looks first and ends at once with it.
#[test]
fn a_change_while_nobody_waits_ends_the_next_wait_at_once() {
    let (keeper, _mac, _folder) = alone("exit_nodes: []\n");
    let wait =
        |seen| match ipc::decode(&keeper.message(&ipc::encode(&Request::WaitForChange { seen })))
            .unwrap()
        {
            Response::Changed { count } => count,
            other => panic!("{other:?}"),
        };
    let settled = wait(None);
    // The status says this in every phase; this engine never reaches Running.
    let settings_yaml = "exit_nodes: []\ncaptive_portal_window: false\n".into();
    let answer = keeper.message(&ipc::encode(&Request::Apply { settings_yaml }));
    assert!(matches!(ipc::decode(&answer).unwrap(), Response::Ok));
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        keeper.changes().peek(),
        settled,
        "looked at while nobody waited"
    );

    let start = Instant::now();
    let count = wait(Some(settled));
    assert_ne!(count, settled);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    keeper.stop();
}

/// Settings applied while no engine runs end a wait for a change at once, as an engine's do (#38).
#[test]
fn settings_applied_while_held_end_a_wait_at_once() {
    let (mac, _) = mac();
    let folder = tempfile::tempdir().unwrap();
    let keeper = Keeper::default();
    keeper
        .start_with(mac, Some("exit_nodes: [mini]\n"), folder.path(), |_| {
            panic!("no engine starts in this test")
        })
        .unwrap();
    assert_eq!(status(&keeper).unwrap().state, State::Stopped);
    let seen = keeper.changes().wait(None, Duration::ZERO);
    let settings_yaml = "exit_nodes: [other]\n".into();
    let answer = keeper.message(&ipc::encode(&Request::Apply { settings_yaml }));
    assert_eq!(ipc::decode::<Response>(&answer).unwrap(), Response::Ok);
    let start = Instant::now();
    let count = keeper.changes().wait(Some(seen), Duration::from_secs(5));
    assert_ne!(count, seen, "no change was told");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    keeper.stop();
}

/// With an engine, too: only the folder changed, and the next wait ends at once.
#[test]
fn settings_the_status_does_not_show_end_an_engines_wait_at_once() {
    let (keeper, _mac, _folder) = alone("taildrop_folder: ~/Downloads\n");
    let wait =
        |seen| match ipc::decode(&keeper.message(&ipc::encode(&Request::WaitForChange { seen })))
            .unwrap()
        {
            Response::Changed { count } => count,
            other => panic!("{other:?}"),
        };
    // Until the engine starting changes nothing more for a second.
    let mut settled = wait(None);
    loop {
        let now = keeper.changes().wait(Some(settled), Duration::from_secs(1));
        if now == settled {
            break;
        }
        settled = wait(None);
    }
    let settings_yaml = "taildrop_folder: ~/Desktop\n".into();
    let answer = keeper.message(&ipc::encode(&Request::Apply { settings_yaml }));
    assert!(matches!(ipc::decode(&answer).unwrap(), Response::Ok));
    let start = Instant::now();
    let count = wait(Some(settled));
    assert_ne!(count, settled);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    keeper.stop();
}

/// Held, as an exit node is wanted, with a folder for received files.
const HELD_WITH_DOWNLOADS: &str = "exit_nodes: [mini]\ntaildrop_folder: ~/Downloads\n";

/// Settings that the status doesn't show, such as only the folder for received files, still end a wait at once: the
/// app reads its settings again after each change, and would otherwise take up to the whole wait to see them (#29).
#[test]
fn settings_the_status_does_not_show_end_a_wait_at_once() {
    let (mac, _) = mac();
    let folder = tempfile::tempdir().unwrap();
    let keeper = Keeper::default();
    keeper
        .start_with(mac, Some(HELD_WITH_DOWNLOADS), folder.path(), |_| {
            panic!("no engine starts in this test")
        })
        .unwrap();
    let before = status(&keeper).unwrap();
    let seen = keeper.changes().wait(None, Duration::ZERO);
    let settings_yaml = HELD_WITH_DOWNLOADS.replace("Downloads", "Desktop");
    let answer = keeper.message(&ipc::encode(&Request::Apply { settings_yaml }));
    assert_eq!(ipc::decode::<Response>(&answer).unwrap(), Response::Ok);
    assert_eq!(
        status(&keeper).unwrap(),
        before,
        "the status shows the folder after all"
    );
    let count = keeper.changes().wait(Some(seen), Duration::from_secs(2));
    assert_ne!(count, seen, "no change was told");
    keeper.stop();
}

/// Only a few waits for a change at a time: one more is answered at once, and the others still end with a change.
#[test]
fn one_wait_too_many_is_answered_at_once() {
    let keeper = Arc::new(Keeper::default());
    let seen = keeper.changes().wait(None, Duration::ZERO);
    let wait = move |keeper: &Keeper| {
        keeper.message(&ipc::encode(&Request::WaitForChange { seen: Some(seen) }))
    };
    let waiting: Vec<_> = (0..crate::keeper::MOST_WAITING)
        .map(|_| {
            let keeper = keeper.clone();
            std::thread::spawn(move || wait(&keeper))
        })
        .collect();
    let start = Instant::now();
    while keeper.changes().waiters() < crate::keeper::MOST_WAITING {
        assert!(start.elapsed() < PATIENCE, "the waits didn't begin");
        std::thread::sleep(Duration::from_millis(20));
    }
    let start = Instant::now();
    let answer = ipc::decode::<Response>(&wait(&keeper)).unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    assert!(matches!(answer, Response::Error { .. }), "{answer:?}");
    keeper.changes().bump();
    for waited in waiting {
        let answer = ipc::decode::<Response>(&waited.join().unwrap()).unwrap();
        assert_eq!(
            answer,
            Response::Changed {
                count: seen.wrapping_add(1)
            }
        );
    }
}
