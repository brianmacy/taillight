//! Asks a running Taillight about its tailnet: the status, the devices, who has an address. For other apps
//! signed by the same team, such as Porthole. It reads only; signing in, out and the settings stay with the
//! Taillight app.
//!
//! The question goes to the extension's Mach service over XPC, in the same messages the Taillight app uses.
//! XPC checks both ends: the extension answers only the team's apps, and this crate talks only to the team's
//! extension. Without Taillight, or with its extension stopped, the answer is [`Error::Unavailable`] at once.
//!
//! macOS loses that Mach service when an update replaces the extension without a restart: launchd keeps the
//! name with the old extension's job, which is gone a moment later, and gives the new one none (ADR 0009).
//! So when the service is missing, the client asks Taillight's command line, `status --json`, once
//! `codesign` has checked that it is the team's.

use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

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

/// Where Taillight's command line is when it is installed as usual.
pub const DEFAULT_CLI: &str = "/Applications/Taillight.app/Contents/MacOS/Taillight";

enum Target {
    Service {
        name: String,
        requirement: String,
        /// Taillight's command line, asked when the Mach service is missing.
        cli: PathBuf,
        cli_requirement: String,
    },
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
                requirement: xpc::one_of(team_id, &[ipc::SERVICE]),
                cli: PathBuf::from(DEFAULT_CLI),
                cli_requirement: xpc::one_of(team_id, &[ipc::APP]),
            },
            timeout,
        }
    }

    /// Asks the command line at `cli` when the Mach service is missing, instead of [`DEFAULT_CLI`].
    pub fn with_cli(mut self, path: impl Into<PathBuf>) -> Client {
        if let Target::Service { cli, .. } = &mut self.target {
            *cli = path.into();
        }
        self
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
        let answer = ipc::ask(&Request::Status, |message| match &self.target {
            Target::Service {
                name, requirement, ..
            } => Ok(xpc::ask(name, requirement, message, self.timeout)?),
            Target::Endpoint(endpoint) => Ok(endpoint.ask(message, self.timeout)?),
        });
        if let (
            Err(Error::Unavailable),
            Target::Service {
                cli,
                cli_requirement,
                ..
            },
        ) = (&answer, &self.target)
        {
            return ask_cli(cli, cli_requirement, self.timeout);
        }
        match answer? {
            Response::Status(status) => Ok(*status),
            Response::Error { message } => Err(Error::Refused(message)),
            other => Err(Error::Unreadable(format!("not a status: {other:?}"))),
        }
    }
}

/// The status from Taillight's command line at `cli`, if `codesign` finds it meets `requirement`.
fn ask_cli(cli: &Path, requirement: &str, timeout: Duration) -> Result<Status, Error> {
    if !cli.exists() {
        return Err(Error::Unavailable);
    }
    let signed = run(
        Command::new("/usr/bin/codesign")
            .arg("--verify")
            .arg("--strict")
            .arg(format!("-R={requirement}"))
            .arg(cli),
        timeout,
    )?;
    if !signed.status.success() {
        return Err(Error::Unavailable);
    }
    let answer = run(Command::new(cli).args(["status", "--json"]), timeout)?;
    if !answer.status.success() {
        let why = String::from_utf8_lossy(&answer.stderr).trim().to_owned();
        return Err(Error::Refused(why));
    }
    serde_json::from_slice(&answer.stdout).map_err(|e| Error::Unreadable(e.to_string()))
}

/// Runs `command`, killing it after `timeout`. Its output is read as it comes, so a long one can't stall it.
fn run(command: &mut Command, timeout: Duration) -> Result<std::process::Output, Error> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Error::Unavailable)?;
    let read = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut out = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut out);
            }
            out
        })
    };
    let stdout = read(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = read(child.stderr.take().map(|p| Box::new(p) as _));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|_| Error::Unavailable)? {
            break status;
        }
        if started.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Timeout);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Ok(std::process::Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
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
    status.owner(device)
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
                ipc::answer(message, &response)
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
        assert!(start.elapsed() < PATIENCE / 2, "{:?}", start.elapsed());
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

    /// A command line that prints `status`, signed ad hoc as `identifier` (none if `None`).
    fn fake_cli(dir: &Path, status: &Status, identifier: Option<&str>) -> PathBuf {
        let path = dir.join("Taillight");
        let json = serde_json::to_string(status).unwrap();
        std::fs::write(&path, format!("#!/bin/sh\ncat <<'EOF'\n{json}\nEOF\n")).unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
        std::fs::set_permissions(&path, permissions).unwrap();
        if let Some(identifier) = identifier {
            let signed = Command::new("/usr/bin/codesign")
                .args(["--sign", "-", "--identifier", identifier])
                .arg(&path)
                .status()
                .unwrap();
            assert!(signed.success());
        }
        path
    }

    #[test]
    fn the_command_line_answers_if_it_meets_the_requirement() {
        let dir = tempfile::tempdir().unwrap();
        let cli = fake_cli(dir.path(), &status(), Some("com.example.cli"));
        let wanted = "identifier \"com.example.cli\"";
        assert_eq!(ask_cli(&cli, wanted, PATIENCE), Ok(status()));
        // Another signer's, or nobody's, is not asked.
        assert_eq!(
            ask_cli(&cli, "identifier \"com.example.other\"", PATIENCE),
            Err(Error::Unavailable)
        );
        let unsigned = tempfile::tempdir().unwrap();
        let cli = fake_cli(unsigned.path(), &status(), None);
        assert_eq!(ask_cli(&cli, wanted, PATIENCE), Err(Error::Unavailable));
        assert_eq!(
            ask_cli(&dir.path().join("none"), wanted, PATIENCE),
            Err(Error::Unavailable)
        );
    }

    #[test]
    fn a_slow_command_is_stopped_and_a_long_answer_read() {
        let slow = run(
            Command::new("/bin/sleep").arg("5"),
            Duration::from_millis(200),
        );
        assert_eq!(slow.unwrap_err(), Error::Timeout);
        let long = run(
            Command::new("/bin/sh").args(["-c", "head -c 300000 /dev/zero"]),
            PATIENCE,
        )
        .unwrap();
        assert_eq!(long.stdout.len(), 300_000);
    }

    /// The command line of the Taillight installed in Applications, signed by the team in `TAILLIGHT_TEAM_ID`:
    /// `TAILLIGHT_TEAM_ID=… cargo test -p taillight-client -- --ignored`.
    #[test]
    #[ignore = "needs Taillight installed in Applications and connected"]
    fn the_installed_command_line_answers() {
        let team = std::env::var("TAILLIGHT_TEAM_ID").expect("TAILLIGHT_TEAM_ID");
        let status = ask_cli(
            Path::new(DEFAULT_CLI),
            &xpc::one_of(&team, &[ipc::APP]),
            PATIENCE,
        )
        .unwrap();
        println!("{:?}: {} peers", status.state, status.peers.len());
        assert!(is_connected(&status));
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
