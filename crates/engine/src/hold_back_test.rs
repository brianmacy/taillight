//! Internet traffic before the tunnel has connected: `when_no_exit_node` holds from the start.

use std::time::Instant;

use super::*;

/// macOS, as far as the engine sees it: keeps the settings it was given, unless told to refuse them, and has a Keychain
/// that works or, with the third field, one that can't be read or written.
#[derive(Default)]
struct Mac(Mutex<Vec<TunnelSettings>>, AtomicBool, bool);

/// A Keychain that can't be used.
struct Locked;

impl Secrets for Locked {
    fn read(&self) -> Result<Option<Vec<u8>>, String> {
        Err("locked".into())
    }
    fn write(&self, _: &[u8]) -> Result<(), String> {
        Err("locked".into())
    }
    fn delete(&self) -> Result<(), String> {
        Err("locked".into())
    }
}

impl Mac {
    /// Whether internet traffic last went into the tunnel; `None` without any settings.
    fn holds_back(&self) -> Option<bool> {
        let everything: IpNet = "0.0.0.0/0".parse().unwrap();
        let given = lock(&self.0);
        given
            .last()
            .map(|it| it.routes.included.contains(&everything))
    }

    fn becomes(&self, held_back: bool) {
        let start = Instant::now();
        while self.holds_back() != Some(held_back) {
            assert!(start.elapsed() < Duration::from_secs(10), "{held_back}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Os for Mac {
    fn set_settings(&self, settings: &TunnelSettings) -> Result<(), String> {
        if self.1.load(Ordering::Relaxed) {
            return Err("the settings were refused".into());
        }
        lock(&self.0).push(settings.clone());
        Ok(())
    }

    fn write_packets(&self, _: &[Vec<u8>]) -> Result<(), String> {
        Ok(())
    }

    fn local_networks(&self) -> Result<Vec<IpNet>, String> {
        Ok(vec!["192.168.1.0/24".parse().unwrap()])
    }

    fn counters(&self) -> Result<taillight_core::traffic::Counters, String> {
        Ok(Default::default())
    }

    fn host_name(&self) -> Option<String> {
        None
    }

    fn secrets(&self) -> Option<Box<dyn Secrets>> {
        self.2.then(|| Box::new(Locked) as Box<dyn Secrets>)
    }
}

/// [`Engine::start_with`] for a control server that never answers.
fn try_start(mac: &Arc<Mac>, settings: &str, folder: &Path) -> Result<Engine, String> {
    Engine::start_with(mac.clone(), Some(settings), folder, |config| {
        // The discard port: nobody is there.
        config.control_server_url = "http://127.0.0.1:9".parse().unwrap();
        config.udp_port = 0;
    })
}

/// An engine whose control server never answers, signed in before or not.
fn start(settings: &str, signed_in_before: bool) -> (Engine, Arc<Mac>, tempfile::TempDir) {
    let folder = tempfile::tempdir().unwrap();
    if signed_in_before {
        let addresses = (Ipv4Addr::new(100, 64, 0, 1), "fd7a::1".parse().unwrap());
        let text = addresses::to_yaml(addresses).unwrap();
        std::fs::write(folder.path().join(addresses::FILE), text).unwrap();
    }
    let mac = Arc::new(Mac::default());
    let engine = Engine::start_with(mac.clone(), Some(settings), folder.path(), |config| {
        // The discard port: nobody is there.
        config.control_server_url = "http://127.0.0.1:9".parse().unwrap();
        config.udp_port = 0;
    })
    .unwrap();
    (engine, mac, folder)
}

#[test]
fn blocked_from_the_start_until_the_exit_node_is_turned_off() {
    let (engine, mac, _folder) = start("exit_nodes: [mini]\n", true);
    // Already when the start returns.
    assert_eq!(mac.holds_back(), Some(true));
    let first = lock(&mac.0)[0].clone();
    assert_eq!(first.dns.unwrap().match_domains, [""]);
    let lan = "192.168.1.0/24".parse().unwrap();
    assert!(first.routes.excluded.contains(&lan));
    assert!(engine.status().blocking);

    // Signing in takes a browser.
    let needs_login = Phase::NeedsLogin("https://login.example/a".into());
    engine.shared.phase.send_replace(needs_login);
    mac.becomes(false);
    assert!(!engine.status().blocking);
    engine
        .shared
        .phase
        .send_replace(Phase::Failed("refused".into()));
    mac.becomes(true);

    let settings_yaml = "exit_nodes: []\n".into();
    let answer = engine.answer(Request::Apply { settings_yaml });
    assert_eq!(answer, Response::Ok);
    mac.becomes(false);
    assert!(!engine.status().blocking);
    engine.stop();
}

/// Waits until the status says `blocking`.
fn says_blocking(engine: &Engine, blocking: bool) {
    let start = Instant::now();
    while engine.status().blocking != blocking {
        assert!(start.elapsed() < Duration::from_secs(10), "{blocking}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_status_says_blocked_while_the_settings_macos_took_block() {
    let (engine, mac, _folder) = start("exit_nodes: [mini]\n", true);
    assert!(engine.status().blocking);
    // Signing in should let traffic out directly, but macOS keeps the blocking settings.
    mac.1.store(true, Ordering::Relaxed);
    let needs_login = Phase::NeedsLogin("https://login.example/a".into());
    engine.shared.phase.send_replace(needs_login);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(mac.holds_back(), Some(true));
    assert!(engine.status().blocking);
    assert_eq!(engine.status().exit_node_id, None);
    // Once macOS takes them, it says so.
    mac.1.store(false, Ordering::Relaxed);
    engine.shared.refresh.notify_one();
    mac.becomes(false);
    says_blocking(&engine, false);
    engine.stop();
}

#[test]
fn nothing_is_held_back_unless_it_was_asked_for() {
    for (settings, signed_in_before) in [
        ("exit_nodes: []\n", true),
        ("exit_nodes: [mini]\nwhen_no_exit_node: direct\n", true),
    ] {
        let (engine, mac, _folder) = start(settings, signed_in_before);
        assert_eq!(mac.holds_back(), None, "{settings}");
        assert!(!engine.status().blocking);
        engine.stop();
    }
}

#[test]
fn the_addresses_are_kept_until_signing_out() {
    let (engine, _mac, folder) = start("exit_nodes: []\n", false);
    let now = (Ipv4Addr::new(100, 64, 0, 7), "fd7a::7".parse().unwrap());
    save_addresses(&engine.shared, now);
    assert_eq!(saved_addresses(folder.path()), Some(now));
    forget_addresses(&engine.shared);
    assert_eq!(saved_addresses(folder.path()), None);
    engine.stop();
}

#[test]
fn blocked_from_the_start_also_before_this_macs_addresses_are_known() {
    // The first start after an update of a Mac that was signed in, or before the first sign-in.
    let (engine, mac, _folder) = start("exit_nodes: [mini]\n", false);
    assert_eq!(mac.holds_back(), Some(true));
    let first = lock(&mac.0)[0].clone();
    assert_eq!((first.ipv4, first.ipv6), held::UNKNOWN_ADDRESSES);
    assert!(engine.status().blocking);
    engine.stop();
}

fn ask(held: &Held, request: &Request) -> Response {
    ipc::decode(&held.message(&ipc::encode(request))).unwrap()
}

#[test]
fn a_failed_start_still_blocks_and_the_exit_node_can_be_turned_off() {
    let folder = tempfile::tempdir().unwrap();
    // The keys are in the Keychain, which can't be read: no engine, and no new keys.
    let mac = Arc::new(Mac(Mutex::default(), AtomicBool::new(false), true));
    let settings = "exit_nodes: [mini]\n";
    let problem = try_start(&mac, settings, folder.path()).err().unwrap();
    assert!(problem.contains("Keychain"), "{problem}");
    assert!(!folder.path().join(keys::KEY_FILE).exists());

    let held =
        Held::after_failure(mac.clone(), Some(settings), folder.path(), problem.clone()).unwrap();
    assert_eq!(mac.holds_back(), Some(true));
    let Response::Status(status) = ask(&held, &Request::Status) else {
        panic!("no status");
    };
    assert_eq!((status.state, status.blocking), (State::Stopped, true));
    assert_eq!(status.problem, problem);
    let Response::Error { message } = ask(&held, &Request::Login) else {
        panic!("signed in without an engine");
    };
    assert!(message.contains(&problem), "{message}");
    let off = Request::Apply {
        settings_yaml: "exit_nodes: []\n".into(),
    };
    assert_eq!(ask(&held, &off), Response::Ok);
    assert_eq!(mac.holds_back(), Some(false));
    assert!(!held.status().blocking);

    // Without `block`, nothing is held: the tunnel fails to start, as before.
    let direct = "exit_nodes: [mini]\nwhen_no_exit_node: direct\n";
    let again = Held::after_failure(mac, Some(direct), folder.path(), problem.clone());
    assert_eq!(again.err(), Some(problem));
}

#[test]
fn keys_are_never_made_anew_after_the_keychain_failed() {
    let folder = tempfile::tempdir().unwrap();
    let mac = Arc::new(Mac(Mutex::default(), AtomicBool::new(false), true));
    // With `encrypt_state: false`, the keys can't move out of the Keychain, and there is no file.
    let problem = try_start(&mac, "encrypt_state: false\n", folder.path())
        .err()
        .unwrap();
    assert!(problem.contains("out of the Keychain"), "{problem}");
    assert!(!folder.path().join(keys::KEY_FILE).exists());
}

#[test]
fn keys_left_in_their_file_are_said_in_the_status() {
    let folder = tempfile::tempdir().unwrap();
    let mac = Arc::new(Mac(Mutex::default(), AtomicBool::new(false), true));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let keys = runtime.block_on(keys::Keys::new(folder.path(), None).load());
    keys.unwrap();
    drop(runtime);
    let engine = try_start(&mac, "exit_nodes: []\n", folder.path()).unwrap();
    assert!(engine.status().keys_not_in_keychain);
    assert!(folder.path().join(keys::KEY_FILE).exists());
    engine.stop();
}
