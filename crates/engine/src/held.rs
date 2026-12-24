//! Internet traffic held back while the engine has not connected, could not start at all, or broke: with an exit node wanted
//! and `when_no_exit_node: block`, it goes nowhere rather than directly (ADR 0007, brianmacy/taillight#13).

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use taillight_core::{
    Settings,
    dns::TailnetDns,
    ipc::{self, Request, Response, State, Status},
    settings::WhenNoExitNode,
    tunnel_settings::TunnelSettings,
};

use crate::{Os, failover::Choice, lock, plan, saved_addresses};

/// The tunnel's own addresses while this Mac's are not known yet, as before the first sign-in or before the first
/// connection after an update: a documentation address (RFC 5737) and one of the discard prefix (RFC 6666). Nothing
/// answers them; the real ones replace them once the engine has connected.
pub(crate) const UNKNOWN_ADDRESSES: (Ipv4Addr, Ipv6Addr) = (
    Ipv4Addr::new(192, 0, 2, 1),
    Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 1),
);

/// Whether the settings say to block internet traffic while no exit node works.
pub(crate) fn blocks(settings: &Settings) -> bool {
    settings.wants_exit_node() && settings.when_no_exit_node == WhenNoExitNode::Block
}

/// The tunnel's settings while nothing goes through an exit node: the default routes in the tunnel, where nothing
/// answers, if `blocking`; only the tailnet's otherwise.
pub(crate) fn tunnel(
    os: &dyn Os,
    settings: &Settings,
    addresses: Option<(Ipv4Addr, Ipv6Addr)>,
    blocking: bool,
) -> TunnelSettings {
    // As in `refresh`: without them, traffic stays in.
    let local_networks = os.local_networks().unwrap_or_else(|message| {
        tracing::warn!(%message, "the Mac's own networks are unknown");
        Vec::new()
    });
    let choice = Choice {
        node: None,
        default_routes: blocking,
        label: None,
    };
    let addresses = addresses.unwrap_or(UNKNOWN_ADDRESSES);
    let dns = TailnetDns::default();
    plan::plan(settings, &choice, addresses, &[], &local_networks, &dns).tunnel
}

/// The tunnel without an engine: it did not start while the settings ask to block, or it broke. It keeps internet traffic in the
/// tunnel, where it is dropped, if the settings ask to block, and answers the status and new settings, so that turning the exit node off is still
/// the way out.
pub struct Held {
    os: Arc<dyn Os>,
    state_dir: PathBuf,
    /// Why no engine runs.
    problem: String,
    settings: Mutex<Settings>,
    blocking: Mutex<bool>,
}

impl Held {
    /// Holds internet traffic back after the engine failed to start with `problem`, if the settings ask for that. Gives
    /// `problem` back otherwise, and if it can't: then the tunnel does not start, as before.
    pub fn after_failure(
        os: Arc<dyn Os>,
        settings_yaml: Option<&str>,
        state_dir: &Path,
        problem: String,
    ) -> Result<Held, String> {
        let settings = match settings_yaml {
            Some(text) => Settings::from_yaml(text).map_err(|_| problem.clone())?.0,
            None => Settings::defaults(),
        };
        if !blocks(&settings) {
            return Err(problem);
        }
        let held = Held {
            os,
            state_dir: state_dir.to_owned(),
            problem,
            settings: Mutex::new(settings.clone()),
            blocking: Mutex::new(false),
        };
        held.apply(&settings).map_err(|e| {
            format!(
                "{}; and internet traffic could not be blocked: {e}",
                held.problem
            )
        })?;
        tracing::error!(problem = %held.problem, "the engine did not start: internet traffic is blocked");
        Ok(held)
    }

    /// Holds the place of an engine that broke with `problem`, until another runs. If macOS does not take the settings,
    /// it keeps those it had, which kept internet traffic in the tunnel if `blocked`.
    pub(crate) fn in_place_of(
        os: Arc<dyn Os>,
        settings: Settings,
        state_dir: &Path,
        problem: String,
        blocked: bool,
    ) -> Held {
        let held = Held {
            os,
            state_dir: state_dir.to_owned(),
            problem,
            settings: Mutex::new(settings.clone()),
            blocking: Mutex::new(blocked),
        };
        if let Err(error) = held.apply(&settings) {
            tracing::error!(%error, blocked, "macOS keeps the tunnel's settings of before");
        }
        let blocking = *lock(&held.blocking);
        tracing::error!(problem = %held.problem, blocking, "the tunnel has no engine for now");
        held
    }

    /// The settings as they are now.
    pub(crate) fn settings(&self) -> Settings {
        lock(&self.settings).clone()
    }

    fn apply(&self, settings: &Settings) -> Result<(), String> {
        let blocking = blocks(settings);
        let addresses = saved_addresses(&self.state_dir);
        self.os
            .set_settings(&tunnel(self.os.as_ref(), settings, addresses, blocking))?;
        *lock(&self.settings) = settings.clone();
        *lock(&self.blocking) = blocking;
        Ok(())
    }

    /// The status: stopped, with why, and whether internet traffic is blocked.
    pub fn status(&self) -> Status {
        let blocking = *lock(&self.blocking);
        let exit_nodes = lock(&self.settings).exit_nodes.clone();
        Status {
            state: State::Stopped,
            problem: self.problem.clone(),
            blocking,
            exit_nodes,
            exit_node: blocking.then(|| "none healthy, blocking: Taillight is not running".into()),
            ..Status::default()
        }
    }

    /// Answers a message from the app: the status, and new settings, which can let internet traffic out.
    #[cfg(test)]
    pub fn message(&self, message: &[u8]) -> Vec<u8> {
        let question = ipc::read(message);
        question.answer(&self.respond(&question.body))
    }

    /// Answers a request from the app, read once by the caller.
    pub fn respond(&self, request: &Result<Request, ipc::IpcError>) -> Response {
        match request {
            Ok(Request::Status) => Response::Status(Box::new(self.status())),
            Ok(Request::Apply { settings_yaml }) => match Settings::from_yaml(settings_yaml) {
                Ok((settings, _)) => match self.apply(&settings) {
                    Ok(()) => Response::Ok,
                    Err(message) => Response::Error { message },
                },
                Err(e) => Response::Error {
                    message: format!("the settings can't be used: {e}"),
                },
            },
            Ok(_) => Response::Error {
                message: format!("Taillight is not running: {}", self.problem),
            },
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }
}
