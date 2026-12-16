//! The messages between the app (menu or CLI) and the tunnel, sent through the Network
//! Extension's `sendProviderMessage`. See docs/adr/0001-packet-tunnel-system-extension.md.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// The version of these messages. A side refuses a message of another version, so an app and a
/// tunnel of different builds fail clearly instead of misreading each other.
pub const VERSION: u32 = 1;

/// The largest message either side reads.
pub const MAX_MESSAGE: usize = 1 << 20;

/// What the app asks of the tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case")]
pub enum Request {
    /// The node's state, this device and its peers.
    Status,
    /// Sign in: the reply is the URL to open, or `Ok` if already signed in.
    Login,
    /// Sign out: forget this device's keys.
    Logout,
    /// Use these settings, as the text of `settings.yaml`. The tunnel checks them itself.
    Apply {
        /// The settings file's text.
        settings_yaml: String,
    },
}

/// The tunnel's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case")]
pub enum Response {
    /// Done.
    Ok,
    /// The answer to [`Request::Status`].
    Status(Status),
    /// Sign in at this URL in a browser.
    NeedsLogin {
        /// The URL to open.
        url: String,
    },
    /// The request failed; the text says why, for people.
    Error {
        /// Why.
        message: String,
    },
}

/// Where the node is, as Go's `ipn.State` names it, so that `status --json` can say the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    /// Not started yet.
    NoState,
    /// Needs a sign-in in the browser.
    NeedsLogin,
    /// Signed in, waiting for the tailnet's admin to approve the device.
    NeedsMachineAuth,
    /// Connecting.
    Starting,
    /// Connected.
    Running,
    /// Turned off.
    Stopped,
}

/// The answer to [`Request::Status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The node's state.
    pub state: State,
    /// This device, once it has addresses.
    pub this_device: Option<Device>,
    /// The other devices, sorted by name.
    pub peers: Vec<Device>,
    /// The exit node in use: a peer's name, if any.
    pub exit_node: Option<String>,
}

/// A device of the tailnet, as the menu and the CLI show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// The control server's stable id.
    pub id: String,
    /// The short name.
    pub name: String,
    /// The full MagicDNS name, without the final dot.
    pub dns_name: String,
    /// Its IPv4 tailnet address.
    pub ipv4: Ipv4Addr,
    /// Its IPv6 tailnet address.
    pub ipv6: Ipv6Addr,
    /// Whether control says it is connected.
    pub online: bool,
    /// Whether it offers itself as an exit node.
    pub exit_node_option: bool,
    /// Its subnet routes, as text.
    pub subnet_routes: Vec<String>,
}

/// A message as sent: the version, then the body.
#[derive(Serialize, Deserialize)]
struct Envelope<T> {
    version: u32,
    #[serde(flatten)]
    body: T,
}

/// Why a message could not be read.
#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    /// Larger than [`MAX_MESSAGE`].
    #[error("the message has {0} bytes; at most {MAX_MESSAGE} are read")]
    TooLarge(usize),
    /// From a build that speaks another version.
    #[error("the message is of version {0}, this build speaks {VERSION}; update the app")]
    Version(u32),
    /// Not a message of the expected shape.
    #[error("the message can't be read: {0}")]
    Malformed(String),
}

/// Writes a message.
pub fn encode<T: Serialize>(body: &T) -> Vec<u8> {
    let envelope = Envelope {
        version: VERSION,
        body,
    };
    match serde_json::to_vec(&envelope) {
        Ok(bytes) => bytes,
        // Our types have string keys and no maps of other keys, so this does not happen.
        Err(e) => unreachable!("encoding an IPC message: {e}"),
    }
}

/// Reads a message, checking its size and version first.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, IpcError> {
    if bytes.len() > MAX_MESSAGE {
        return Err(IpcError::TooLarge(bytes.len()));
    }
    #[derive(Deserialize)]
    struct VersionOnly {
        version: u32,
    }
    let VersionOnly { version } =
        serde_json::from_slice(bytes).map_err(|e| IpcError::Malformed(e.to_string()))?;
    if version != VERSION {
        return Err(IpcError::Version(version));
    }
    let envelope: Envelope<T> =
        serde_json::from_slice(bytes).map_err(|e| IpcError::Malformed(e.to_string()))?;
    Ok(envelope.body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(name: &str) -> Device {
        Device {
            id: format!("n{name}"),
            name: name.into(),
            dns_name: format!("{name}.example.ts.net"),
            ipv4: Ipv4Addr::new(100, 64, 0, 1),
            ipv6: "fd7a:115c:a1e0::1".parse().unwrap(),
            online: true,
            exit_node_option: false,
            subnet_routes: vec!["192.168.50.0/24".into()],
        }
    }

    #[test]
    fn requests_round_trip() {
        for request in [
            Request::Status,
            Request::Login,
            Request::Logout,
            Request::Apply {
                settings_yaml: "exit_node: \"\"\n".into(),
            },
        ] {
            assert_eq!(decode::<Request>(&encode(&request)).unwrap(), request);
        }
    }

    #[test]
    fn responses_round_trip() {
        for response in [
            Response::Ok,
            Response::NeedsLogin {
                url: "https://login.example/a".into(),
            },
            Response::Error {
                message: "no".into(),
            },
            Response::Status(Status {
                state: State::Running,
                this_device: Some(device("this")),
                peers: vec![device("mini")],
                exit_node: None,
            }),
        ] {
            assert_eq!(decode::<Response>(&encode(&response)).unwrap(), response);
        }
    }

    #[test]
    fn another_version_is_refused() {
        let bytes = br#"{"version": 2, "request": "status"}"#;
        assert!(matches!(
            decode::<Request>(bytes),
            Err(IpcError::Version(2))
        ));
    }

    #[test]
    fn too_large_or_malformed_is_refused() {
        let big = vec![b' '; MAX_MESSAGE + 1];
        assert!(matches!(
            decode::<Request>(&big),
            Err(IpcError::TooLarge(n)) if n == MAX_MESSAGE + 1
        ));
        assert!(matches!(
            decode::<Request>(b"{\"version\": 1, \"request\": \"explode\"}"),
            Err(IpcError::Malformed(_))
        ));
        assert!(matches!(
            decode::<Request>(b"junk"),
            Err(IpcError::Malformed(_))
        ));
    }
}
