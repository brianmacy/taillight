//! `status --json` and `whois --json` in the shape of Go's `tailscale` command (`ipnstate.Status` and
//! `apitype.WhoIsResponse`), for programs written for it, such as Porthole's viewer.

use std::net::IpAddr;

use serde_json::{Map, Value, json};
use taillight_core::ipc::{Device, State, Status, User};

/// Go's `ipn.State` names.
fn backend_state(state: State) -> &'static str {
    match state {
        State::NoState => "NoState",
        State::NeedsLogin => "NeedsLogin",
        State::NeedsMachineAuth => "NeedsMachineAuth",
        State::Starting => "Starting",
        State::Running => "Running",
        State::Stopped => "Stopped",
    }
}

/// A DNS name as Go writes it: fully qualified, with the trailing dot.
fn fqdn(name: &str) -> String {
    if name.is_empty() || name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.")
    }
}

/// Go's `ipnstate.PeerStatus`, with the fields Taillight knows.
fn peer_status(device: &Device, exit_node: Option<&str>) -> Value {
    json!({
        "ID": device.id,
        "PublicKey": device.key,
        "HostName": device.name,
        "DNSName": fqdn(&device.dns_name),
        "OS": device.os,
        "UserID": device.user_id,
        "TailscaleIPs": [device.ipv4.to_string(), device.ipv6.to_string()],
        "Online": device.online,
        "ExitNode": exit_node == Some(device.name.as_str()),
        "ExitNodeOption": device.exit_node_option,
        "CurAddr": device.cur_addr,
        "Relay": device.relay,
    })
}

/// Go's `tailcfg.UserProfile`.
fn user_profile(user: &User) -> Value {
    json!({
        "ID": user.id,
        "LoginName": user.login_name,
        "DisplayName": user.display_name,
    })
}

/// The status as `tailscale status --json` prints it: peers keyed by node key, users by id.
pub fn status_json(status: &Status) -> Value {
    let exit_node = status.exit_node.as_deref();
    let peers: Map<String, Value> = status
        .peers
        .iter()
        .map(|device| (device.key.clone(), peer_status(device, exit_node)))
        .collect();
    let users: Map<String, Value> = status
        .users
        .iter()
        .map(|user| (user.id.to_string(), user_profile(user)))
        .collect();
    json!({
        "Version": env!("CARGO_PKG_VERSION"),
        "BackendState": backend_state(status.state),
        "Self": status.this_device.as_ref().map(|device| peer_status(device, None)),
        "MagicDNSSuffix": status.magic_dns_suffix,
        "Peer": peers,
        "User": users,
    })
}

/// The device with `address`, as `tailscale whois --json` prints it; `None` if no device has it.
pub fn whois_json(status: &Status, address: IpAddr) -> Option<Value> {
    let device = status
        .this_device
        .iter()
        .chain(&status.peers)
        .find(|device| address == device.ipv4 || address == device.ipv6)?;
    let user = status.users.iter().find(|user| user.id == device.user_id);
    let profile = user.map_or_else(
        || json!({ "ID": device.user_id, "LoginName": "", "DisplayName": "" }),
        user_profile,
    );
    Some(json!({
        "Node": {
            "StableID": device.id,
            "Name": fqdn(&device.dns_name),
            "Key": device.key,
            "User": device.user_id,
            "Addresses": [format!("{}/32", device.ipv4), format!("{}/128", device.ipv6)],
            "Online": device.online,
            "Hostinfo": {
                "OS": device.os,
                "Hostname": device.name,
                "App": device.app,
            },
        },
        "UserProfile": profile,
    }))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn device(name: &str, last: u8, os: &str, app: &str, user_id: i64) -> Device {
        Device {
            id: format!("n{last}CNTRL"),
            name: name.into(),
            dns_name: format!("{name}.example.ts.net"),
            ipv4: std::net::Ipv4Addr::new(100, 64, 0, last),
            ipv6: format!("fd7a:115c:a1e0::{last}").parse().unwrap(),
            online: true,
            exit_node_option: false,
            subnet_routes: vec![],
            key: format!("nodekey:{last:064x}"),
            os: os.into(),
            app: app.into(),
            user_id,
            cur_addr: String::new(),
            relay: String::new(),
        }
    }

    /// A made-up tailnet: this Mac, a Mac running Porthole, someone else's Mac running it, a phone.
    pub(crate) fn tailnet() -> Status {
        Status {
            state: State::Running,
            this_device: Some(device("macbook", 1, "macOS", "tailscale-rs (Taillight)", 7)),
            peers: vec![
                Device {
                    cur_addr: "192.0.2.2:41641".into(),
                    ..device(
                        "mini",
                        2,
                        "macOS",
                        "tailscale-rs (porthole/0.1.3 port/4500)",
                        7,
                    )
                },
                Device {
                    relay: "nyc".into(),
                    ..device(
                        "studio",
                        3,
                        "",
                        "tailscale-rs (porthole/0.1.3 port/4500)",
                        8,
                    )
                },
                Device {
                    online: false,
                    ..device("phone", 4, "iOS", "", 7)
                },
            ],
            exit_node: None,
            users: vec![
                User {
                    id: 7,
                    login_name: "me@example.com".into(),
                    display_name: "Me".into(),
                },
                User {
                    id: 8,
                    login_name: "friend@example.com".into(),
                    display_name: "Friend".into(),
                },
            ],
            magic_dns_suffix: "example.ts.net".into(),
            problem: String::new(),
        }
    }

    fn golden(name: &str) -> Value {
        let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        serde_json::from_str(&text).unwrap()
    }

    // The files are what Porthole's viewer is tested with: a change here must go there too.
    #[test]
    fn status_matches_the_golden_file() {
        let mut status = status_json(&tailnet());
        status["Version"] = json!("test");
        assert_eq!(status, golden("status.json"));
    }

    #[test]
    fn whois_matches_the_golden_file() {
        let whois = whois_json(&tailnet(), "100.64.0.2".parse().unwrap()).unwrap();
        assert_eq!(whois, golden("whois-100.64.0.2.json"));
        let other = whois_json(&tailnet(), "100.64.0.3".parse().unwrap());
        assert_eq!(other, Some(golden("whois-100.64.0.3.json")));
        let by_v6 = whois_json(&tailnet(), "fd7a:115c:a1e0::2".parse().unwrap());
        assert_eq!(by_v6, Some(whois));
        assert_eq!(whois_json(&tailnet(), "100.64.0.99".parse().unwrap()), None);
    }

    #[test]
    fn whois_as_text() {
        let whois = whois_json(&tailnet(), "100.64.0.2".parse().unwrap()).unwrap();
        assert_eq!(
            crate::cli::format_whois(&whois),
            "mini.example.ts.net\n  owner me@example.com\n  os    macOS\n  app   tailscale-rs (porthole/0.1.3 port/4500)\n"
        );
    }

    #[test]
    fn states_have_go_names() {
        let mut status = tailnet();
        status.state = State::NeedsMachineAuth;
        assert_eq!(status_json(&status)["BackendState"], "NeedsMachineAuth");
        status.this_device = None;
        assert_eq!(status_json(&status)["Self"], Value::Null);
    }

    /// Writes the golden files from the code: `TAILLIGHT_WRITE_GOLDEN=1 cargo test -p taillight-app golden`.
    #[test]
    fn write_golden_files_when_asked() {
        if std::env::var_os("TAILLIGHT_WRITE_GOLDEN").is_none() {
            return;
        }
        let dir = format!("{}/tests/data", env!("CARGO_MANIFEST_DIR"));
        std::fs::create_dir_all(&dir).unwrap();
        let mut status = status_json(&tailnet());
        status["Version"] = json!("test");
        let whois = |address: &str| whois_json(&tailnet(), address.parse().unwrap()).unwrap();
        for (name, value) in [
            ("status.json", status),
            ("whois-100.64.0.2.json", whois("100.64.0.2")),
            ("whois-100.64.0.3.json", whois("100.64.0.3")),
        ] {
            let text = serde_json::to_string_pretty(&value).unwrap() + "\n";
            std::fs::write(format!("{dir}/{name}"), text).unwrap();
        }
    }
}
