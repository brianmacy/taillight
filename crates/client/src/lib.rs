//! Asks a running Taillight about its tailnet: the status, the devices, who has an address. For other apps
//! signed by the same team, such as Porthole. It reads only; signing in, out and the settings stay with the
//! Taillight app.
//!
//! The question goes to the extension's Mach service over XPC, in the same messages the Taillight app uses.
//! XPC checks both ends: the extension answers only the team's apps, and this crate talks only to the team's
//! extension. Without Taillight, or with its extension stopped, the answer is [`Error::Unavailable`] at once.

use std::{net::IpAddr, time::Duration};

use taillight_core::ipc::{self, IpcError, Request, Response};
pub use taillight_core::ipc::{Device, State, Status, User};
use taillight_mac_sys::xpc::{self, Endpoint, XpcError};

/// Why there is no status.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Taillight is not installed, its extension is not running, or it is not the team's.
    #[error("Taillight is not running")]
    Unavailable,
    /// Taillight did not answer in time.
    #[error("Taillight did not answer in time")]
    Timeout,
    /// Taillight answered in a way this build does not read, such as another version of the messages.
    #[error("Taillight's answer can't be read: {0}")]
    Unreadable(String),
    /// Taillight answered that it can't say, and why.
    #[error("Taillight: {0}")]
    Refused(String),
}

impl From<XpcError> for Error {
    fn from(e: XpcError) -> Error {
        match e {
            XpcError::Unavailable => Error::Unavailable,
            XpcError::Timeout => Error::Timeout,
            XpcError::Malformed => Error::Unreadable(e.to_string()),
        }
    }
}

impl From<IpcError> for Error {
    fn from(e: IpcError) -> Error {
        Error::Unreadable(e.to_string())
    }
}

enum Target {
    Service { name: String, requirement: String },
    Endpoint(Endpoint),
}

/// Asks Taillight.
pub struct Client {
    target: Target,
    timeout: Duration,
}

impl Client {
    /// Asks the Taillight extension signed by the team `team_id`, waiting up to `timeout` for each answer.
    pub fn new(team_id: &str, timeout: Duration) -> Client {
        Client {
            target: Target::Service {
                name: ipc::service_name(team_id),
                requirement: xpc::same_team(team_id),
            },
            timeout,
        }
    }

    /// Asks the service at `endpoint` in this process instead: for tests.
    pub fn at(endpoint: Endpoint, timeout: Duration) -> Client {
        Client {
            target: Target::Endpoint(endpoint),
            timeout,
        }
    }

    /// Taillight's status: its state, this Mac, the other devices and their users.
    pub fn status(&self) -> Result<Status, Error> {
        let request = ipc::encode(&Request::Status);
        let answer = match &self.target {
            Target::Service { name, requirement } => {
                xpc::ask(name, requirement, &request, self.timeout)
            }
            Target::Endpoint(endpoint) => endpoint.ask(&request, self.timeout),
        }?;
        match ipc::decode(&answer)? {
            Response::Status(status) => Ok(*status),
            Response::Error { message } => Err(Error::Refused(message)),
            other => Err(Error::Unreadable(format!("not a status: {other:?}"))),
        }
    }
}

/// Whether Taillight is connected to the tailnet.
pub fn is_connected(status: &Status) -> bool {
    status.state == State::Running
}

/// The device with the tailnet `address`, this Mac included, and its owner if known.
pub fn whois(status: &Status, address: IpAddr) -> Option<(&Device, Option<&User>)> {
    let device = status
        .this_device
        .iter()
        .chain(&status.peers)
        .find(|device| match address {
            IpAddr::V4(v4) => device.ipv4 == v4,
            IpAddr::V6(v6) => device.ipv6 == v6,
        })?;
    Some((device, owner(status, device)))
}

/// Who owns `device`, if the status says.
pub fn owner<'a>(status: &'a Status, device: &Device) -> Option<&'a User> {
    status.users.iter().find(|user| user.id == device.user_id)
}

/// A Taillight in this process that answers as the extension does, over XPC: for the tests of apps that use
/// this crate.
pub mod testing {
    use std::time::Duration;

    use taillight_core::ipc::{self, Request, Response};
    use taillight_mac_sys::xpc::Anonymous;

    use crate::{Client, Status};

    /// Answers until dropped.
    pub struct Taillight(Anonymous);

    impl Taillight {
        /// Answers the status with `answer`: a status, or why there is none (as a stopped tunnel says).
        pub fn serve(
            answer: impl Fn() -> Result<Status, String> + Send + Sync + 'static,
        ) -> Taillight {
            Taillight(Anonymous::serve(move |message| {
                let response = match ipc::decode::<Request>(message) {
                    Ok(Request::Status) => match answer() {
                        Ok(status) => Response::Status(Box::new(status)),
                        Err(message) => Response::Error { message },
                    },
                    Ok(request) => Response::Error {
                        message: format!("`{}` is for the Taillight app only", request.name()),
                    },
                    Err(e) => Response::Error {
                        message: e.to_string(),
                    },
                };
                ipc::encode(&response)
            }))
        }

        /// A client that asks this Taillight.
        pub fn client(&self, timeout: Duration) -> Client {
            Client::at(self.0.endpoint().clone(), timeout)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use taillight_mac_sys::xpc::Anonymous;

    use super::{testing::Taillight, *};

    const PATIENCE: Duration = Duration::from_secs(5);

    fn device(name: &str, last: u8, user_id: i64) -> Device {
        Device {
            id: format!("n{last}CNTRL"),
            name: name.into(),
            dns_name: format!("{name}.example.ts.net"),
            ipv4: Ipv4Addr::new(100, 64, 0, last),
            ipv6: Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, last.into()),
            online: true,
            exit_node_option: false,
            subnet_routes: vec![],
            key: format!("nodekey:{last:064x}"),
            os: "macOS".into(),
            app: String::new(),
            user_id,
            cur_addr: String::new(),
            relay: String::new(),
            post_quantum: true,
            ..Default::default()
        }
    }

    fn status() -> Status {
        Status {
            state: State::Running,
            this_device: Some(device("macbook", 1, 7)),
            peers: vec![device("mini", 2, 7), device("studio", 3, 8)],
            users: vec![
                User {
                    id: 7,
                    login_name: "me@example.com".into(),
                    display_name: "Me".into(),
                },
                User {
                    id: 8,
                    login_name: "friend@example.com".into(),
                    display_name: String::new(),
                },
            ],
            magic_dns_suffix: "example.ts.net".into(),
            ..Status::default()
        }
    }

    #[test]
    fn the_status_comes_over_xpc() {
        let taillight = Taillight::serve(|| Ok(status()));
        let answer = taillight.client(PATIENCE).status().unwrap();
        assert_eq!(answer, status());
        assert!(is_connected(&answer));
    }

    #[test]
    fn a_stopped_taillight_says_so() {
        let taillight = Taillight::serve(|| Err("the tunnel has no engine".into()));
        assert_eq!(
            taillight.client(PATIENCE).status(),
            Err(Error::Refused("the tunnel has no engine".into()))
        );
        let taillight = Taillight::serve(|| {
            Ok(Status {
                state: State::Stopped,
                ..Status::default()
            })
        });
        assert!(!is_connected(&taillight.client(PATIENCE).status().unwrap()));
    }

    #[test]
    fn another_version_is_unreadable() {
        let service = Anonymous::serve(|_| br#"{"version": 99, "response": "ok"}"#.to_vec());
        let client = Client::at(service.endpoint().clone(), PATIENCE);
        assert!(matches!(client.status(), Err(Error::Unreadable(e)) if e.contains("99")));
    }

    #[test]
    fn without_taillight_the_answer_is_quick() {
        let start = std::time::Instant::now();
        // No extension of this team exists.
        let client = Client::new("0000000000", PATIENCE);
        assert_eq!(client.status(), Err(Error::Unavailable));
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn whois_finds_peers_this_mac_and_owners() {
        let status = status();
        let (mini, owner) = whois(&status, "100.64.0.2".parse().unwrap()).unwrap();
        assert_eq!(
            (mini.name.as_str(), owner.map(|u| u.login_name.as_str())),
            ("mini", Some("me@example.com"))
        );
        let (studio, owner) = whois(&status, "fd7a:115c:a1e0::3".parse().unwrap()).unwrap();
        assert_eq!(
            (studio.name.as_str(), owner.map(|u| u.login_name.as_str())),
            ("studio", Some("friend@example.com"))
        );
        assert_eq!(
            whois(&status, "100.64.0.1".parse().unwrap())
                .unwrap()
                .0
                .name,
            "macbook"
        );
        assert!(whois(&status, "100.64.0.9".parse().unwrap()).is_none());
    }

    /// Needs Taillight installed and connected, signed by the team in `TAILLIGHT_TEAM_ID`, and this test
    /// signed by the same team: `cargo test -p taillight-client -- --ignored`.
    #[test]
    #[ignore = "needs Taillight running and a test binary signed by its team"]
    fn asks_the_real_taillight() {
        let team = std::env::var("TAILLIGHT_TEAM_ID").expect("TAILLIGHT_TEAM_ID");
        let status = Client::new(&team, PATIENCE).status().unwrap();
        println!("{:?}: {} peers", status.state, status.peers.len());
        assert!(is_connected(&status));
    }
}
