//! The messages between the app (menu or CLI) and the tunnel, sent through the Network
//! Extension's `sendProviderMessage`. See docs/adr/0001-packet-tunnel-system-extension.md.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// The version of these messages. The tunnel and the apps that ask it, such as Porthole, are updated at different
/// times, so each side also reads the version before, [`OLDEST`], and an answer has the version of its question.
///
/// When something changes (ADR 0011):
/// - Only a change that the version before can't read raises this: a request taken out, a field taken out or with
///   another meaning, a new value of [`State`]. Then `answer` has to say it in the old way to an old question.
/// - A new field does not: it gets `#[serde(default)]`, and old readers skip it.
/// - The tests talk to the real code of the version before.
pub const VERSION: u32 = 3;

/// The oldest version that is still read and answered.
pub const OLDEST: u32 = VERSION - 1;

/// The extension's Mach service, after the team id and a dot: other apps of the team ask it for the status.
pub const SERVICE: &str = "com.brianmacy.taillight.tunnel";

/// The bundle identifier of Taillight's app, which is also its command line.
pub const APP: &str = "com.brianmacy.taillight";

/// The team's apps that may ask the service, by bundle identifier: Taillight itself and Porthole.
pub const READERS: [&str; 2] = [APP, "io.github.brianmacy.porthole"];

/// The name of the extension's Mach service for the team `team_id`.
pub fn service_name(team_id: &str) -> String {
    format!("{team_id}.{SERVICE}")
}

/// The largest message either side reads.
pub const MAX_MESSAGE: usize = 1 << 20;

/// What is known of a captive portal while the exit node can't be reached (ADR 0013).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptivePortal {
    /// The check found one.
    Found,
    /// The check may not run by itself, as the bypass list doesn't let it out: the user may ask for it.
    Maybe,
}

/// How the last check for a captive portal that the user asked for went (ADR 0013).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortalCheck {
    /// It runs.
    Checking,
    /// The network wants a sign-in.
    Portal,
    /// The network lets this Mac out.
    Open,
    /// The network didn't answer.
    NoAnswer,
}

/// How often the app says again, with [`Request::AllowsUpdate`], whether it installs updates by itself.
pub const ALLOWS_UPDATE_EVERY: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// How long the tunnel takes the app's word that it installs updates by itself: a bit more than two of the app's
/// rounds of [`ALLOWS_UPDATE_EVERY`]. After that, as when the app crashed or was forced to quit, control is told it
/// doesn't, since access rules may rest on it.
pub const ALLOWS_UPDATE_LAPSES: std::time::Duration =
    std::time::Duration::from_secs(2 * ALLOWS_UPDATE_EVERY.as_secs() + 5 * 60);

/// The longest a [`Request::WaitForChange`] waits.
pub const WAIT_FOR_CHANGE: std::time::Duration = std::time::Duration::from_secs(25);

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
    /// The traffic's samples after `since`, in seconds since the epoch.
    Traffic {
        /// Seconds since the epoch; 0 for all that are kept.
        since: u64,
    },
    /// Take files from peers (Taildrop) or stop: the tunnel runs the PeerAPI and advertises it. The
    /// app asks again and again while it wants files: the tunnel stops when it no longer does.
    Taildrop {
        /// Whether to take them.
        on: bool,
    },
    /// Part of a file that arrived and waits in the tunnel, from `offset`: the menu bar app moves it
    /// to the user's folder. The answer is [`Response::FileChunk`].
    TakeFile {
        /// Its name, as in [`Status::inbox`].
        name: String,
        /// How much of it the app has already.
        offset: u64,
    },
    /// The app has the whole file: the tunnel deletes its copy.
    FileTaken {
        /// Its name, as in [`Status::inbox`].
        name: String,
    },
    /// Ping a device of the tailnet once, through the tunnel. The answer is [`Response::Ping`].
    Ping {
        /// Its tailnet address.
        address: Ipv4Addr,
    },
    /// What the tunnel knows about the network that this Mac is in. The answer is [`Response::Network`].
    Network,
    /// The menu, which says how each exit node is doing, is open: ping the exit nodes for a while, also with none
    /// wanted. Otherwise they are pinged only while one is wanted. A tunnel of the version before answers an error.
    MeasureExitNodes,
    /// Check once whether this network has a captive portal, as the user asked (ADR 0013): also when the check may
    /// not run by itself. A tunnel of the version before answers an error.
    CheckForPortal,
    /// Open a window of [`portal::WINDOW`](crate::portal::WINDOW) to sign in to a captive portal, or end it (ADR 0013).
    /// Only on the user's click, after they confirmed. A tunnel of the version before answers an error.
    PortalWindow {
        /// Whether to open it.
        open: bool,
    },
    /// Answer once what the status says may have changed since `seen`, a count of [`Response::Changed`], or after
    /// [`WAIT_FOR_CHANGE`] at the most: the app asks this instead of asking for the status again and again. At once
    /// if `seen` is `None` or not the count now. A tunnel of the version before answers an error.
    WaitForChange {
        /// The count the app last had.
        seen: Option<u64>,
    },
    /// Whether this copy of the app installs Taillight's updates by itself now, for control
    /// (`HostInfo.AllowsUpdate`): the app says so after each change of the settings, every [`ALLOWS_UPDATE_EVERY`]
    /// while it runs, and says it doesn't when it quits. Until it says so, and once [`ALLOWS_UPDATE_LAPSES`] passed
    /// since it last did, the tunnel tells control it doesn't. A tunnel of the version before answers an error.
    AllowsUpdate {
        /// Whether it does.
        allows_update: bool,
    },
}

impl Request {
    /// Whether other apps may ask it through the Mach service: only what reads.
    pub fn reads_only(&self) -> bool {
        matches!(self, Request::Status | Request::Traffic { .. })
    }

    /// The request's name, as sent, for logs: without the settings it may carry.
    pub fn name(&self) -> &'static str {
        match self {
            Request::Status => "status",
            Request::Login => "login",
            Request::Logout => "logout",
            Request::Apply { .. } => "apply",
            Request::Traffic { .. } => "traffic",
            Request::Taildrop { .. } => "taildrop",
            Request::TakeFile { .. } => "take-file",
            Request::FileTaken { .. } => "file-taken",
            Request::Ping { .. } => "ping",
            Request::Network => "network",
            Request::MeasureExitNodes => "measure-exit-nodes",
            Request::CheckForPortal => "check-for-portal",
            Request::PortalWindow { .. } => "portal-window",
            Request::WaitForChange { .. } => "wait-for-change",
            Request::AllowsUpdate { .. } => "allows-update",
        }
    }
}

/// How often the app asks with [`Request::MeasureExitNodes`] while its menu is open.
pub const MEASURE_ASK_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// The tunnel's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case")]
pub enum Response {
    /// Done.
    Ok,
    /// The answer to [`Request::Status`].
    Status(Box<Status>),
    /// The answer to [`Request::Traffic`].
    Traffic {
        /// Oldest first.
        samples: Vec<crate::traffic::Sample>,
    },
    /// The answer to [`Request::WaitForChange`]: the count of changes now.
    Changed {
        /// Counts up at each change; the same while nothing changed.
        count: u64,
    },
    /// The tunnel has a new node key for a sign-in and must start again to use it; then ask again.
    Restart,
    /// Sign in at this URL in a browser.
    NeedsLogin {
        /// The URL to open.
        url: String,
    },
    /// The answer to [`Request::TakeFile`].
    FileChunk {
        /// The bytes from the offset asked for, in standard base64; empty at the end.
        data: String,
        /// Whether these are the file's last bytes.
        end: bool,
    },
    /// The answer to [`Request::Ping`].
    Ping {
        /// The round trip in microseconds; `None` if no answer came in time.
        round_trip_us: Option<u64>,
        /// How the device is reached after it, as [`Device::cur_addr`].
        cur_addr: String,
        /// As [`Device::relay`].
        relay: String,
        /// As [`Device::peer_relay`]. A field with a default: a reader of the version before skips it.
        #[serde(default)]
        peer_relay: String,
    },
    /// The answer to [`Request::Network`].
    Network(NetworkReport),
    /// The request failed; the text says why, for people.
    Error {
        /// Why.
        message: String,
    },
}

/// Where the node is, as Go's `ipn.State` names it, so that `status --json` can say the same.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    /// Not started yet.
    #[default]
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// The node's state.
    pub state: State,
    /// This device, once it has addresses.
    pub this_device: Option<Device>,
    /// The other devices, sorted by name.
    pub peers: Vec<Device>,
    /// The exit node in use and why, such as `mini (nas failed: no reply through it)`, or that none is
    /// healthy; `None` when no exit node is wanted.
    pub exit_node: Option<String>,
    /// The stable id of the exit node in use, if any.
    #[serde(default)]
    pub exit_node_id: Option<String>,
    /// The exit nodes wanted, as in the settings: names, addresses and `auto`.
    #[serde(default)]
    pub exit_nodes: Vec<String>,
    /// The peers that offer themselves as exit nodes, in the order they are tried, with their scores.
    #[serde(default)]
    pub exit_candidates: Vec<ExitCandidate>,
    /// The users who own this device and the peers.
    pub users: Vec<User>,
    /// The tailnet's MagicDNS domain, such as `example.ts.net`; empty if unknown.
    pub magic_dns_suffix: String,
    /// Why the tunnel stopped, when it stopped on its own; empty otherwise.
    pub problem: String,
    /// When this device's node key expires, in seconds since the epoch; `None` if it does not or is
    /// not known. Past means expired: sign in again.
    #[serde(default)]
    pub key_expiry: Option<u64>,
    /// No exit node is healthy and `when_no_exit_node` is `block`: nothing reaches the internet
    /// until one is, or the exit node is turned off.
    #[serde(default)]
    pub blocking: bool,
    /// Whether the tailnet's DNS is wanted but none of its resolvers can be used, so other ones are asked.
    #[serde(default)]
    pub dns_unusable: bool,
    /// `exit_node_resolvers` is empty while an exit node is wanted, so Taillight's own defaults are asked through it.
    /// A field with a default: a reader of the version before skips it.
    #[serde(default)]
    pub exit_node_resolvers_defaulted: bool,
    /// Whether this network may have a captive portal, while the exit node can't be reached (ADR 0013). A field with a
    /// default: a reader of the version before skips it.
    #[serde(default)]
    pub captive_portal: Option<CaptivePortal>,
    /// The seconds left of an open window to sign in to a captive portal (ADR 0013). A field with a default: a reader
    /// of the version before skips it.
    #[serde(default)]
    pub portal_window_left: Option<u64>,
    /// Whether a company forbids the window (`captive_portal_window: false`), so the menu doesn't offer it. A field
    /// with a default: a reader of the version before skips it.
    #[serde(default)]
    pub portal_window_forbidden: bool,
    /// How the last check for a captive portal that the user asked for went. A field with a default: a reader of the
    /// version before skips it.
    #[serde(default)]
    pub portal_check: Option<PortalCheck>,
    /// The node's keys should be in the Keychain, but the Keychain could not take them, so they are still in their
    /// file (ADR 0012). A field with a default: a reader of the version before skips it.
    #[serde(default)]
    pub keys_not_in_keychain: bool,
    /// Whether this tunnel has taken the app's word on whether updates install by themselves
    /// ([`Request::AllowsUpdate`]) since it started, so that the app can tell a tunnel that started since. `None` from a
    /// tunnel of the version before, which doesn't know the request. A field with a default: a reader of the version
    /// before skips it.
    #[serde(default)]
    pub allows_update_heard: Option<bool>,
    /// Whether the tailnet lets this device send and take files (Taildrop).
    #[serde(default)]
    pub taildrop: bool,
    /// The PeerAPI port this device advertises while it takes files; `None` while it does not.
    #[serde(default)]
    pub peerapi_port: Option<u16>,
    /// Files that arrived and wait in the tunnel for the menu bar app, oldest first.
    #[serde(default)]
    pub inbox: Vec<InboxFile>,
    /// What Tailnet Lock does on this Mac; `None` when the tailnet doesn't use it, or before it is known.
    #[serde(default)]
    pub tailnet_lock: Option<TailnetLock>,
    /// What control says is wrong with this device, to show the user, such as that it was sent without addresses
    /// because its system changed since it last connected. A field with a default: a reader of the version before
    /// skips it.
    #[serde(default)]
    pub control_messages: Vec<ControlMessage>,
}

/// Something control says is wrong with this device, and what the user can do about it. Fields are only ever added,
/// each with a default, so that a reader of the version before skips what it doesn't know.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlMessage {
    /// A short summary.
    pub title: String,
    /// What it is about, in full.
    pub text: String,
    /// How much it matters: `high`, `medium` or `low`.
    pub severity: String,
    /// Whether it affects this device's connections.
    pub impacts_connectivity: bool,
    /// A page for what the user can do about it; empty if there is none.
    pub action_url: String,
    /// The link's text, such as `Reauthenticate`; empty if there is none.
    pub action_label: String,
}

impl ControlMessage {
    /// It as one line: its title, and its text if that says more.
    pub fn line(&self) -> String {
        match (self.title.trim(), self.text.trim()) {
            (title, "") => title.to_string(),
            ("", text) => text.to_string(),
            (title, text) if text.starts_with(title) => text.to_string(),
            (title, text) => format!("{title}: {text}"),
        }
    }
}

/// What Tailnet Lock does on this Mac, while the tailnet uses it (ADR 0004). Fields are only ever added, each with a
/// default, so that a reader of the version before skips what it doesn't know.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TailnetLock {
    /// This Mac's key is not signed, so the devices that check leave it out: someone has to sign it from a device
    /// that can.
    pub locked_out: bool,
    /// Why the chain of the lock's updates that the tunnel kept can't be used; empty if it can. Until that is put
    /// right, every device that needs a signature is left out.
    pub problem: String,
    /// How many devices control sent that are left out, for a missing or bad signature.
    pub left_out: u32,
}

impl TailnetLock {
    /// Whether something keeps this Mac from reaching devices of the tailnet.
    pub fn needs_attention(&self) -> bool {
        self.locked_out || !self.problem.is_empty()
    }
}

/// The one of `devices` that `name` means: its MagicDNS name or one of its addresses, else its short name. A short
/// name that several have, as one that another tailnet shares may, means none of them, and the error says so.
pub fn find_device<'a>(
    devices: impl Iterator<Item = &'a Device> + Clone,
    name: &str,
) -> Result<Option<&'a Device>, String> {
    if let Some(device) = devices.clone().find(|device| device.is_exactly(name)) {
        return Ok(Some(device));
    }
    let name = name.trim_end_matches('.');
    let mut short = devices.filter(|device| device.name.eq_ignore_ascii_case(name));
    match (short.next(), short.next()) {
        (Some(_), Some(_)) => Err(format!(
            "{name} is the name of several devices: use the full name"
        )),
        (found, _) => Ok(found),
    }
}

impl Status {
    /// The device called `name`, this Mac included, as [`find_device`].
    pub fn find_device(&self, name: &str) -> Result<&Device, String> {
        find_device(self.this_device.iter().chain(&self.peers), name)
            .and_then(|found| found.ok_or_else(|| format!("no device of the tailnet is {name}")))
    }

    /// How the settings name `device` as the exit node: by its short name, or the full one if another has the same.
    pub fn exit_node_name(&self, device: &Device) -> String {
        let same = |other: &&Device| other.name.eq_ignore_ascii_case(&device.name);
        if self.peers.iter().filter(same).count() > 1 {
            device.dns_name.clone()
        } else {
            device.name.clone()
        }
    }

    /// Who owns `device`, if known.
    pub fn owner(&self, device: &Device) -> Option<&User> {
        self.users.iter().find(|user| user.id == device.user_id)
    }
}

/// What the tunnel last found out about the network that this Mac is in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkReport {
    /// Whether UDP gets out: a STUN server answered.
    pub udp: bool,
    /// This Mac's outside addresses (`ip:port`), as the servers see them.
    pub addresses: Vec<String>,
    /// Whether the router uses another outside port for each destination, which makes direct paths hard to
    /// find; `None` if not known.
    pub mapping_varies_by_dest_ip: Option<bool>,
    /// The router's outside address and port that it maps to this Mac, if it does.
    pub port_mapping: Option<String>,
    /// The protocols for port mappings that the router speaks, such as `NAT-PMP`.
    pub port_mapping_protocols: Vec<String>,
    /// The relays (DERP regions) that answered, nearest first.
    pub relays: Vec<RelayLatency>,
}

/// A relay (DERP region) and how far away it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayLatency {
    /// Its short name, such as `nyc`.
    pub code: String,
    /// Its name, such as `New York City`.
    pub name: String,
    /// The round trip in microseconds.
    pub latency_us: u64,
    /// Whether other devices reach this Mac through it.
    pub is_home: bool,
}

/// A file that arrived through Taildrop and waits in the tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxFile {
    /// Its name.
    pub name: String,
    /// The device that sent it; empty if not known, as for a file kept from before a restart.
    pub sender: String,
    /// Its size.
    pub bytes: u64,
}

/// An exit node as `auto` sees it (ADR 0007), as status shows it: kept in `taillight-exitnodes`.
pub use taillight_exitnodes::Candidate as ExitCandidate;

/// A user of the tailnet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    /// The user's id, as [`Device::user_id`].
    pub id: i64,
    /// The login name, such as an email address.
    pub login_name: String,
    /// The name to show; empty if control gave none.
    pub display_name: String,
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
    /// Its IPv4 tailnet address; unspecified (`0.0.0.0`) if control gave it none. Read it with
    /// [`Device::known_ipv4`].
    pub ipv4: Ipv4Addr,
    /// Its IPv6 tailnet address; unspecified (`::`) if control gave it none. Read it with [`Device::known_ipv6`].
    pub ipv6: Ipv6Addr,
    /// Whether control says it is connected.
    pub online: bool,
    /// Whether it offers itself as an exit node.
    pub exit_node_option: bool,
    /// Its subnet routes, as text.
    pub subnet_routes: Vec<String>,
    /// Its node key, such as `nodekey:…`.
    pub key: String,
    /// The system it says it runs, such as `macOS`; empty if it does not say.
    pub os: String,
    /// The app it says it is (any device can claim anything here); empty for Tailscale's own.
    pub app: String,
    /// The user who owns it.
    pub user_id: i64,
    /// The address it is reached at directly (`ip:port`), as Go's `CurAddr`; empty if not.
    pub cur_addr: String,
    /// The DERP region it is reached through, as Go's `Relay`; empty when direct or idle.
    pub relay: String,
    /// The peer relay it is reached through, as Go's `PeerRelay`, such as `192.0.2.1:7777:vni:7`; empty if not. A
    /// field with a default: a reader of the version before skips it.
    #[serde(default)]
    pub peer_relay: String,
    /// Whether its WireGuard handshake is the hybrid post-quantum one. Taillight has no other, so a peer
    /// without it can't connect.
    #[serde(default)]
    pub post_quantum: bool,
    /// Whether it has tags, so it acts as them and not as its user.
    #[serde(default)]
    pub tagged: bool,
    /// The port of its PeerAPI, through which it takes files (Taildrop), if it runs one.
    #[serde(default)]
    pub peerapi_port: Option<u16>,
    /// Whether it may only reach this device's PeerAPI unsigned, as a device shared in from another
    /// tailnet does: it may not send files.
    #[serde(default)]
    pub unsigned_peer_api_only: bool,
    /// Whether its direct path, `cur_addr`, takes small packets only, so that what goes to it is kept small
    /// (tailscale-rs fork #69). Absent, as from an older tunnel, it means full size; an older app ignores it.
    #[serde(default)]
    pub small_packets: bool,
}

impl Device {
    /// Whether it may be offered and used as an exit node: it says it is one, and it is not a peer that
    /// Tailnet Lock lets reach only this device's PeerAPI. Such a peer's own routes are not signed, so
    /// sending this Mac's internet traffic to it would hand that traffic to a node the lock keeps out.
    pub fn offers_exit_node(&self) -> bool {
        self.exit_node_option && !self.unsigned_peer_api_only
    }

    /// Its IPv4 tailnet address, if control gave it one: a node may have none (fork #59).
    pub fn known_ipv4(&self) -> Option<Ipv4Addr> {
        Some(self.ipv4).filter(|a| !a.is_unspecified())
    }

    /// Its IPv6 tailnet address, if control gave it one.
    pub fn known_ipv6(&self) -> Option<Ipv6Addr> {
        Some(self.ipv6).filter(|a| !a.is_unspecified())
    }

    /// Its tailnet addresses that control gave it: IPv4 first.
    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> {
        let v4 = self.known_ipv4().map(IpAddr::V4);
        v4.into_iter().chain(self.known_ipv6().map(IpAddr::V6))
    }

    /// Its address to reach it at, IPv4 if it has one.
    pub fn address(&self) -> Option<IpAddr> {
        self.addresses().next()
    }

    /// Its address as a list shows it: IPv4 if it has one, else IPv6, else `-`.
    pub fn address_text(&self) -> String {
        self.address().map_or_else(|| "-".into(), |a| a.to_string())
    }

    /// Whether `name` is its MagicDNS name or one of its addresses, which no other device has.
    fn is_exactly(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.');
        self.dns_name.eq_ignore_ascii_case(name)
            || name
                .parse::<IpAddr>()
                .is_ok_and(|a| self.addresses().any(|ours| ours == a))
    }
}

impl Default for Device {
    fn default() -> Self {
        Device {
            id: String::new(),
            name: String::new(),
            dns_name: String::new(),
            ipv4: Ipv4Addr::UNSPECIFIED,
            ipv6: Ipv6Addr::UNSPECIFIED,
            online: false,
            exit_node_option: false,
            subnet_routes: Vec::new(),
            key: String::new(),
            os: String::new(),
            app: String::new(),
            user_id: 0,
            cur_addr: String::new(),
            relay: String::new(),
            peer_relay: String::new(),
            post_quantum: false,
            tagged: false,
            peerapi_port: None,
            unsigned_peer_api_only: false,
            small_packets: false,
        }
    }
}

/// A message as sent: the version, then the body.
#[derive(Serialize, Deserialize)]
struct Envelope<T> {
    version: u32,
    #[serde(flatten)]
    body: T,
}

/// The answer to `question` that says why there is no other.
pub fn refuse(question: &[u8], why: String) -> Vec<u8> {
    answer(question, &Response::Error { message: why })
}

/// Why a message could not be read.
#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    /// Larger than [`MAX_MESSAGE`].
    #[error("the message has {0} bytes; at most {MAX_MESSAGE} are read")]
    TooLarge(usize),
    /// From a build that speaks a version this one does not.
    #[error(
        "the message is of version {0}, this build reads {OLDEST} to {VERSION}; update the older app"
    )]
    Version(u32),
    /// Not a message of the expected shape.
    #[error("the message can't be read: {0}")]
    Malformed(String),
}

impl From<IpcError> for String {
    fn from(e: IpcError) -> String {
        e.to_string()
    }
}

/// Writes a message in the newest version.
pub fn encode<T: Serialize>(body: &T) -> Vec<u8> {
    encode_as(VERSION, body)
}

/// Writes the answer to the message `question`, in its version if this build speaks it.
pub fn answer(question: &[u8], response: &Response) -> Vec<u8> {
    let version = version(question).ok().filter(|v| is_read(*v));
    encode_as(version.unwrap_or(VERSION), response)
}

/// Sends `request` with `send` and reads the answer. A side that refuses it because it only speaks the version before
/// is asked again in that.
pub fn ask<E: From<IpcError>>(
    request: &Request,
    mut send: impl FnMut(&[u8]) -> Result<Vec<u8>, E>,
) -> Result<Response, E> {
    let first = send(&encode(request))?;
    let theirs = version(&first)?;
    let answer = if theirs < VERSION && is_read(theirs) {
        send(&encode_as(theirs, request))?
    } else {
        first
    };
    Ok(decode(&answer)?)
}

fn is_read(version: u32) -> bool {
    (OLDEST..=VERSION).contains(&version)
}

fn encode_as<T: Serialize>(version: u32, body: &T) -> Vec<u8> {
    let envelope = Envelope { version, body };
    match serde_json::to_vec(&envelope) {
        Ok(bytes) => bytes,
        // Our types have string keys and no maps of other keys, so this does not happen.
        Err(e) => unreachable!("encoding an IPC message: {e}"),
    }
}

/// The version of a message, after checking its size.
fn version(bytes: &[u8]) -> Result<u32, IpcError> {
    if bytes.len() > MAX_MESSAGE {
        return Err(IpcError::TooLarge(bytes.len()));
    }
    #[derive(Deserialize)]
    struct VersionOnly {
        version: u32,
    }
    let VersionOnly { version } =
        serde_json::from_slice(bytes).map_err(|e| IpcError::Malformed(e.to_string()))?;
    Ok(version)
}

/// Reads a message, checking its size and version first.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, IpcError> {
    read(bytes).body
}

/// A message from the other side, read once: what it says, and the version to answer it in.
#[derive(Debug)]
pub struct Question<T> {
    /// The message's own version if this build reads it, else this build's.
    version: u32,
    /// What it says, or why it can't be read.
    pub body: Result<T, IpcError>,
}

impl<T> Question<T> {
    /// The answer to it, in its version.
    pub fn answer(&self, response: &Response) -> Vec<u8> {
        encode_as(self.version, response)
    }
}

/// Reads a message once, checking its size and version first.
pub fn read<T: DeserializeOwned>(bytes: &[u8]) -> Question<T> {
    let malformed = |e: serde_json::Error| IpcError::Malformed(e.to_string());
    let unread = |e| Question {
        version: VERSION,
        body: Err(e),
    };
    if bytes.len() > MAX_MESSAGE {
        return unread(IpcError::TooLarge(bytes.len()));
    }
    #[derive(Deserialize)]
    struct VersionOnly {
        version: u32,
    }
    let value: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(e) => return unread(malformed(e)),
    };
    let version = match VersionOnly::deserialize(&value) {
        Ok(VersionOnly { version }) => version,
        Err(e) => return unread(malformed(e)),
    };
    if !is_read(version) {
        return unread(IpcError::Version(version));
    }
    Question {
        version,
        body: Envelope::<T>::deserialize(value)
            .map(|envelope| envelope.body)
            .map_err(malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message is read once and answered in its own version; one of a version this build doesn't read is answered
    /// in this build's, with why.
    #[test]
    fn a_question_is_read_once_and_answered_in_its_version() {
        let question = read::<Request>(&encode_as(OLDEST, &Request::Status));
        assert_eq!(question.body.as_ref().unwrap(), &Request::Status);
        assert_eq!(version(&question.answer(&Response::Ok)).unwrap(), OLDEST);

        let newer = read::<Request>(&encode_as(VERSION + 1, &Request::Status));
        assert!(matches!(newer.body, Err(IpcError::Version(v)) if v == VERSION + 1));
        assert_eq!(version(&newer.answer(&Response::Ok)).unwrap(), VERSION);

        let junk = read::<Request>(b"junk");
        assert!(matches!(junk.body, Err(IpcError::Malformed(_))));
        let large = read::<Request>(&vec![b' '; MAX_MESSAGE + 1]);
        assert!(matches!(large.body, Err(IpcError::TooLarge(_))));
    }

    #[test]
    fn a_short_name_of_several_devices_means_none_of_them() {
        let device = |name: &str, dns_name: &str, last: u8| Device {
            name: name.into(),
            dns_name: dns_name.into(),
            ipv4: Ipv4Addr::new(100, 64, 0, last),
            ..Device::default()
        };
        let status = Status {
            peers: vec![
                // Shared by another tailnet, and first in the list.
                device("mini", "mini.other.ts.net", 7),
                device("mini", "mini.example.ts.net", 2),
                device("nas", "nas.example.ts.net", 3),
            ],
            ..Status::default()
        };
        let error = status.find_device("Mini").unwrap_err();
        assert!(error.contains("several devices"), "{error}");
        for (name, last) in [
            ("mini.example.ts.net.", 2),
            ("100.64.0.2", 2),
            ("mini.other.ts.net", 7),
            ("NAS", 3),
        ] {
            let found = status.find_device(name).unwrap();
            assert_eq!(found.ipv4.octets()[3], last, "{name}");
        }
        let error = status.find_device("pi").unwrap_err();
        assert_eq!(error, "no device of the tailnet is pi");
    }

    #[test]
    fn a_peer_that_may_reach_only_the_peerapi_offers_no_exit_node() {
        let offering = Device {
            exit_node_option: true,
            ..Device::default()
        };
        assert!(offering.offers_exit_node());
        let unsigned = Device {
            unsigned_peer_api_only: true,
            ..offering
        };
        assert!(!unsigned.offers_exit_node());
    }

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
            key: String::new(),
            os: String::new(),
            app: String::new(),
            user_id: 0,
            cur_addr: String::new(),
            relay: String::new(),
            peer_relay: String::new(),
            post_quantum: true,
            tagged: false,
            peerapi_port: Some(41000),
            unsigned_peer_api_only: false,
            small_packets: false,
        }
    }

    #[test]
    fn requests_round_trip() {
        for request in [
            Request::Status,
            Request::Login,
            Request::Logout,
            Request::Taildrop { on: true },
            Request::TakeFile {
                name: "a.txt".into(),
                offset: 3,
            },
            Request::FileTaken {
                name: "a.txt".into(),
            },
            Request::Apply {
                settings_yaml: "exit_node: \"\"\n".into(),
            },
            Request::Traffic {
                since: 1_800_000_000,
            },
            Request::Ping {
                address: Ipv4Addr::new(100, 64, 0, 2),
            },
            Request::Network,
            Request::MeasureExitNodes,
            Request::CheckForPortal,
            Request::PortalWindow { open: true },
            Request::WaitForChange { seen: Some(7) },
            Request::AllowsUpdate {
                allows_update: true,
            },
        ] {
            assert_eq!(decode::<Request>(&encode(&request)).unwrap(), request);
        }
        // Other apps may read the traffic, as the status, and change nothing.
        assert!(Request::Traffic { since: 0 }.reads_only());
        assert!(!Request::Logout.reads_only());
    }

    #[test]
    fn an_hour_of_traffic_fits_in_a_message() {
        let big = crate::traffic::Sample {
            at: 1_800_000_000,
            sent_bytes: u64::MAX,
            received_bytes: u64::MAX,
            sent_packets: u64::MAX,
            received_packets: u64::MAX,
            exit_node_bytes: u64::MAX,
        };
        let answer = Response::Traffic {
            samples: vec![big; crate::traffic::KEPT],
        };
        assert!(decode::<Response>(&encode(&answer)).is_ok());
    }

    #[test]
    fn responses_round_trip() {
        for response in [
            Response::Ok,
            Response::NeedsLogin {
                url: "https://login.example/a".into(),
            },
            Response::Restart,
            Response::Error {
                message: "no".into(),
            },
            Response::FileChunk {
                data: "aGk=".into(),
                end: true,
            },
            Response::Ping {
                round_trip_us: Some(1234),
                cur_addr: String::new(),
                relay: "nyc".into(),
                peer_relay: "192.0.2.9:7777:vni:7".into(),
            },
            Response::Network(NetworkReport {
                udp: true,
                addresses: vec!["192.0.2.1:41641".into()],
                mapping_varies_by_dest_ip: Some(false),
                port_mapping: None,
                port_mapping_protocols: vec!["UPnP".into()],
                relays: vec![RelayLatency::default()],
            }),
            Response::Traffic {
                samples: vec![crate::traffic::Sample {
                    at: 1_800_000_000,
                    sent_bytes: 1500,
                    received_bytes: 90_000,
                    sent_packets: 3,
                    received_packets: 60,
                    exit_node_bytes: 20_000,
                }],
            },
            Response::Changed { count: 12 },
            Response::Status(Box::new(Status {
                state: State::Running,
                this_device: Some(device("this")),
                peers: vec![device("mini")],
                exit_node: Some("mini (first choice)".into()),
                exit_node_id: Some("id-mini".into()),
                exit_nodes: vec!["mini".into(), "auto".into()],
                exit_candidates: vec![ExitCandidate {
                    id: "id-mini".into(),
                    name: "mini".into(),
                    score_ms: Some(35),
                    round_trip_ms: Some(10),
                    loss_percent: 0,
                    direct: false,
                    failed_recently: false,
                    automatic: true,
                }],
                users: vec![User {
                    id: 7,
                    login_name: "someone@example.com".into(),
                    display_name: "Someone".into(),
                }],
                magic_dns_suffix: "example.ts.net".into(),
                problem: String::new(),
                key_expiry: None,
                blocking: true,
                exit_node_resolvers_defaulted: true,
                captive_portal: Some(CaptivePortal::Found),
                portal_window_left: Some(299),
                portal_window_forbidden: true,
                portal_check: Some(PortalCheck::NoAnswer),
                allows_update_heard: Some(false),
                taildrop: true,
                peerapi_port: Some(41000),
                dns_unusable: false,
                keys_not_in_keychain: true,
                inbox: vec![InboxFile {
                    name: "a.txt".into(),
                    sender: "phone".into(),
                    bytes: 3,
                }],
                tailnet_lock: Some(TailnetLock {
                    left_out: 1,
                    ..TailnetLock::default()
                }),
                control_messages: vec![ControlMessage {
                    title: "Reauthentication needed".into(),
                    action_url: "https://login.example.com/a/1".into(),
                    ..ControlMessage::default()
                }],
            })),
        ] {
            assert_eq!(decode::<Response>(&encode(&response)).unwrap(), response);
        }
    }

    #[test]
    fn devices_are_found_by_name_and_address() {
        let mini = Device {
            ipv4: Ipv4Addr::new(100, 64, 0, 2),
            ipv6: "fd7a:115c:a1e0::2".parse().unwrap(),
            user_id: 7,
            ..device("mini")
        };
        let status = Status {
            peers: vec![mini],
            ..full_status()
        };
        for name in [
            "mini",
            "MINI",
            "mini.example.ts.net.",
            "100.64.0.2",
            "fd7a:115c:a1e0:0::2",
        ] {
            assert_eq!(status.find_device(name).unwrap().name, "mini", "{name}");
        }
        assert_eq!(status.find_device("100.64.0.1").unwrap().name, "macbook");
        assert!(status.find_device("min").is_err());
        let owner = |name| status.owner(status.find_device(name).unwrap());
        assert_eq!(owner("mini").unwrap().login_name, "me@example.com");
        assert_eq!(owner("macbook"), None);
    }

    #[test]
    fn versions_that_are_not_read_are_refused() {
        for other in [OLDEST - 1, VERSION + 1] {
            let bytes = format!(r#"{{"version": {other}, "request": "status"}}"#);
            assert!(matches!(
                decode::<Request>(bytes.as_bytes()),
                Err(IpcError::Version(v)) if v == other
            ));
            // The refusal is in a version that this build speaks.
            let refusal = answer(bytes.as_bytes(), &Response::Ok);
            assert_eq!(version(&refusal).unwrap(), VERSION);
        }
    }

    /// A status with everything in it that this version can say.
    fn full_status() -> Status {
        Status {
            state: State::Running,
            this_device: Some(device("macbook")),
            peers: vec![device("mini")],
            exit_node: Some("mini".into()),
            exit_node_id: Some("nmini".into()),
            exit_candidates: vec![ExitCandidate {
                id: "nmini".into(),
                automatic: true,
                ..Default::default()
            }],
            users: vec![User {
                id: 7,
                login_name: "me@example.com".into(),
                display_name: "Me".into(),
            }],
            magic_dns_suffix: "example.ts.net".into(),
            inbox: vec![InboxFile {
                name: "a.txt".into(),
                sender: "phone".into(),
                bytes: 3,
            }],
            dns_unusable: true,
            tailnet_lock: Some(TailnetLock {
                locked_out: true,
                problem: "the stored chain can't be read".into(),
                left_out: 2,
            }),
            ..Status::default()
        }
    }

    #[test]
    fn tailnet_lock_is_read_both_ways() {
        // The version before skips it.
        use previous::ipc as old;
        let question = old::encode(&old::Request::Status);
        let bytes = answer(&question, &Response::Status(Box::new(full_status())));
        let Ok(old::Response::Status(read)) = old::decode(&bytes) else {
            panic!("{:?}", old::decode::<old::Response>(&bytes))
        };
        assert_eq!(read.peers[0].name, "mini");
        // A tunnel that doesn't send it: no lock.
        let status = old::Response::Status(Box::new(old::Status {
            state: old::State::Running,
            ..Default::default()
        }));
        let Response::Status(read) = decode::<Response>(&old::encode(&status)).unwrap() else {
            panic!("no status")
        };
        assert_eq!(read.tailnet_lock, None);
        // A newer tunnel that says more about it, or leaves a field out.
        let newer = format!(
            r#"{{"version": {VERSION}, "response": "status", "state": "Running", "this_device": null,
            "peers": [], "exit_node": null, "users": [], "magic_dns_suffix": "", "problem": "",
            "tailnet_lock": {{"locked_out": true, "signing_keys": 3}}}}"#
        );
        let Response::Status(read) = decode::<Response>(newer.as_bytes()).unwrap() else {
            panic!("no status")
        };
        let lock = read.tailnet_lock.unwrap();
        assert!(lock.locked_out && lock.problem.is_empty() && lock.left_out == 0);
        assert!(lock.needs_attention());
        assert!(!TailnetLock::default().needs_attention());
    }

    #[test]
    fn the_previous_version_is_what_the_tests_talk_to() {
        assert_eq!(previous::ipc::VERSION, OLDEST);
    }

    #[test]
    fn an_app_of_the_previous_version_reads_our_answers() {
        use previous::ipc as old;
        let question = old::encode(&old::Request::Status);
        assert_eq!(decode::<Request>(&question).unwrap(), Request::Status);
        let bytes = answer(&question, &Response::Status(Box::new(full_status())));
        let Ok(old::Response::Status(read)) = old::decode(&bytes) else {
            panic!("{:?}", old::decode::<old::Response>(&bytes))
        };
        assert_eq!(read.state, old::State::Running);
        assert_eq!(read.peers[0].name, "mini");
        assert_eq!(read.this_device.unwrap().name, "macbook");
        assert_eq!(read.users[0].login_name, "me@example.com");
        // Also why there is none.
        let why = Response::Error {
            message: "no engine".into(),
        };
        assert!(matches!(
            old::decode(&answer(&question, &why)).unwrap(),
            old::Response::Error { message } if message == "no engine"
        ));
        // Every state.
        for state in [
            State::NoState,
            State::NeedsLogin,
            State::NeedsMachineAuth,
            State::Starting,
            State::Running,
            State::Stopped,
        ] {
            let status = Status {
                state,
                ..full_status()
            };
            let bytes = answer(&question, &Response::Status(Box::new(status)));
            assert!(old::decode::<old::Response>(&bytes).is_ok(), "{state:?}");
        }
    }

    /// A peer whose direct path takes small packets only (fork #69): the previous version's app reads the answer and
    /// leaves the new field, and what a tunnel of the previous version sends, without it, reads as full size.
    #[test]
    fn small_packets_is_new_and_optional() {
        use previous::ipc as old;
        let question = old::encode(&old::Request::Status);
        let mut status = full_status();
        status.peers[0].cur_addr = "198.51.100.7:41641".into();
        status.peers[0].small_packets = true;
        let bytes = answer(&question, &Response::Status(Box::new(status)));
        assert!(String::from_utf8_lossy(&bytes).contains("\"small_packets\":true"));
        let Ok(old::Response::Status(read)) = old::decode(&bytes) else {
            panic!("{:?}", old::decode::<old::Response>(&bytes))
        };
        assert_eq!(read.peers[0].name, "mini");
        assert_eq!(read.peers[0].cur_addr, "198.51.100.7:41641");

        let from_old = old::Response::Status(Box::new(old::Status {
            state: old::State::Running,
            peers: vec![old::Device {
                name: "mini".into(),
                cur_addr: "198.51.100.7:41641".into(),
                ..Default::default()
            }],
            ..Default::default()
        }));
        let Response::Status(read) = decode::<Response>(&old::encode(&from_old)).unwrap() else {
            panic!("no status")
        };
        assert_eq!(read.peers[0].cur_addr, "198.51.100.7:41641");
        assert!(!read.peers[0].small_packets);
    }

    #[test]
    fn we_read_a_tunnel_of_the_previous_version() {
        use previous::ipc as old;
        let mut asked = 0;
        let response = ask::<IpcError>(&Request::Status, |question| {
            asked += 1;
            // As that version's tunnel does it.
            let response = match old::decode::<old::Request>(question) {
                Ok(old::Request::Status) => old::Response::Status(Box::new(old::Status {
                    state: old::State::Running,
                    peers: vec![old::Device {
                        name: "mini".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                })),
                Ok(other) => panic!("{other:?}"),
                Err(e) => old::Response::Error {
                    message: e.to_string(),
                },
            };
            Ok(old::encode(&response))
        });
        let Response::Status(status) = response.unwrap() else {
            panic!("no status")
        };
        assert_eq!((status.state, asked), (State::Running, 2));
        assert_eq!(status.peers[0].name, "mini");
    }

    #[test]
    fn our_own_version_is_asked_once() {
        let mut asked = 0;
        let response = ask::<IpcError>(&Request::Login, |question| {
            asked += 1;
            Ok(answer(question, &Response::Ok))
        });
        assert_eq!((response.unwrap(), asked), (Response::Ok, 1));
    }

    #[test]
    fn too_large_or_malformed_is_refused() {
        let big = vec![b' '; MAX_MESSAGE + 1];
        assert!(matches!(
            decode::<Request>(&big),
            Err(IpcError::TooLarge(n)) if n == MAX_MESSAGE + 1
        ));
        assert!(matches!(
            decode::<Request>(
                format!(r#"{{"version": {VERSION}, "request": "explode"}}"#).as_bytes()
            ),
            Err(IpcError::Malformed(_))
        ));
        assert!(matches!(
            decode::<Request>(b"junk"),
            Err(IpcError::Malformed(_))
        ));
    }
}
