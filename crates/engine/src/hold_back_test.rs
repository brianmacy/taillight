//! Internet traffic before the tunnel has connected: `when_no_exit_node` holds from the start.

use std::time::Instant;

use super::*;

/// macOS, as far as the engine sees it: keeps the settings it was given.
#[derive(Default)]
struct Mac(Mutex<Vec<TunnelSettings>>);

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

#[test]
fn nothing_is_held_back_unless_it_was_asked_for() {
    for (settings, signed_in_before) in [
        ("exit_nodes: []\n", true),
        ("exit_nodes: [mini]\nwhen_no_exit_node: direct\n", true),
        // The first sign-in is still to come.
        ("exit_nodes: [mini]\n", false),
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
