//! Taillight's system extension: the packet tunnel macOS starts when the VPN connects.

// deny.toml leaves out RUSTSEC-2026-0620, which is only about Intel's AVX-512: no Intel build may exist (#8).
#[cfg(not(target_arch = "aarch64"))]
compile_error!("Taillight is for Apple silicon only: see deny.toml");

mod log;

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock, PoisonError, RwLock},
};

use ipnet::IpNet;
use taillight_core::{
    ipc::{self, Request, Response},
    traffic::Counters,
    tunnel_settings::TunnelSettings,
};
use taillight_engine::{Engine, Held, Os, Secrets};
use taillight_mac_sys::{
    backups, host, interfaces, keychain,
    tunnel::{self, StartOptions, Tunnel, TunnelHandler},
    xpc,
};

/// Where the node's state is kept, under the sandbox container's home: its keys too, where the Keychain is not used.
const STATE_DIR: &str = "Library/Application Support/Taillight";
/// The node's keys in the Keychain.
const KEYCHAIN_SERVICE: &str = "com.brianmacy.taillight.tunnel";
const KEYCHAIN_ACCOUNT: &str = "node-keys";

/// The node's keys in the Keychain.
struct Keychain(keychain::Item);

impl Secrets for Keychain {
    fn read(&self) -> Result<Option<Vec<u8>>, String> {
        let read = self.0.read().map_err(|e| e.to_string())?;
        Ok(read.map(|(secret, _)| secret))
    }

    fn write(&self, secret: &[u8]) -> Result<(), String> {
        let kept = self.0.write(secret).map_err(|e| e.to_string())?;
        tracing::info!(?kept, "the node's keys are in the Keychain");
        Ok(())
    }

    fn delete(&self) -> Result<(), String> {
        self.0.delete().map_err(|e| e.to_string())
    }
}

/// The tunnel, as the engine sees macOS.
struct MacOs(Tunnel);

impl Os for MacOs {
    fn set_settings(&self, settings: &TunnelSettings) -> Result<(), String> {
        self.0.set_settings(settings)
    }

    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<(), String> {
        self.0.write_packets(packets)
    }

    fn local_networks(&self) -> Result<Vec<IpNet>, String> {
        interfaces::local_networks().map_err(|e| e.to_string())
    }

    fn counters(&self) -> Result<Counters, String> {
        interfaces::counters().map_err(|e| e.to_string())
    }

    fn host_name(&self) -> Option<String> {
        host::host_name()
    }

    fn secrets(&self) -> Option<Box<dyn Secrets>> {
        let item = keychain::Item::new(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT);
        Some(Box::new(Keychain(item)))
    }
}

/// What runs in the tunnel: the engine, or, when it could not start and the settings ask to block, what holds
/// internet traffic back.
enum Running {
    Engine(Engine),
    Held(Held),
}

impl Running {
    fn engine(&self) -> Option<&Engine> {
        match self {
            Running::Engine(engine) => Some(engine),
            Running::Held(_) => None,
        }
    }
}

/// The engine while the tunnel runs. Messages and packets read it; only start and stop write it. The app's
/// messages and those of the Mach service share it.
#[derive(Default, Clone)]
struct Handler {
    engine: Arc<RwLock<Option<Running>>>,
}

impl Handler {
    fn engine(&self) -> std::sync::RwLockReadGuard<'_, Option<Running>> {
        self.engine.read().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Handler {
    /// Answers another app of the team, through the Mach service: only what reads.
    fn read_only(&self, message: &[u8]) -> Vec<u8> {
        match ipc::decode::<Request>(message) {
            Ok(request) if request.reads_only() => self.message(message.to_vec()),
            Ok(request) => refuse(
                message,
                format!("`{}` is for the Taillight app only", request.name()),
            ),
            Err(e) => refuse(message, e.to_string()),
        }
    }
}

/// The answer to `question` that says why there is no other.
fn refuse(question: &[u8], why: String) -> Vec<u8> {
    ipc::answer(question, &Response::Error { message: why })
}

/// The Mach service, for the life of the process.
static SERVICE: OnceLock<xpc::Listener> = OnceLock::new();

/// Answers other apps of the team that ask for the status, as Porthole does. The team is the service name's
/// first label, as macOS requires of a sandboxed extension's services (its app group).
fn serve(handler: Handler) {
    let Some(name) = tunnel::mach_service_name() else {
        tracing::warn!("no Mach service in the Info.plist: other apps can't ask for the status");
        return;
    };
    let team = name.split('.').next().unwrap_or_default();
    let requirement = xpc::one_of(team, &ipc::READERS);
    let listener = xpc::listen(&name, &requirement, move |message| {
        handler.read_only(message)
    });
    let Some(listener) = listener else {
        tracing::error!(
            service = name,
            "macOS gave no listener: other apps can't ask for the status"
        );
        return;
    };
    SERVICE.get_or_init(|| listener);
    tracing::info!(service = name, "serving the status to the team's apps");
}

fn state_dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(PathBuf::from(home).join(STATE_DIR))
}

/// Whoever has a copy of the node's keys is this device for the tailnet. Without this the tunnel works all the same.
fn keep_out_of_backups(folder: &Path) {
    let kept = std::fs::create_dir_all(folder)
        .map_err(|e| format!("{}: {e}", folder.display()))
        .and_then(|()| backups::exclude(folder));
    if let Err(e) = kept {
        tracing::warn!("the keys may be in Time Machine's backups: {e}");
    }
}

impl TunnelHandler for Handler {
    fn start(&self, tunnel: Tunnel, options: StartOptions) -> Result<(), String> {
        // An old one first: two would share the keys and the UDP port.
        self.stop();
        let folder = state_dir()?;
        keep_out_of_backups(&folder);
        let os: Arc<dyn Os> = Arc::new(MacOs(tunnel));
        let yaml = options.settings_yaml.as_deref();
        // With `block`, a failure to start keeps internet traffic in the tunnel rather than letting it out directly.
        let running = match Engine::start(os.clone(), yaml, &folder) {
            Ok(engine) => Running::Engine(engine),
            Err(problem) => Running::Held(Held::after_failure(os, yaml, &folder, problem)?),
        };
        *self.engine.write().unwrap_or_else(PoisonError::into_inner) = Some(running);
        Ok(())
    }

    fn stop(&self) {
        let engine = self
            .engine
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(Running::Engine(engine)) = engine {
            engine.stop();
        }
    }

    fn message(&self, message: Vec<u8>) -> Vec<u8> {
        // A panic is in the system log (see log::init); the app still gets an answer.
        let answer = catch_unwind(AssertUnwindSafe(|| match &*self.engine() {
            Some(Running::Engine(engine)) => engine.message(&message),
            Some(Running::Held(held)) => held.message(&message),
            None => refuse(
                &message,
                "the tunnel has no engine: it was stopped or did not start".into(),
            ),
        }));
        answer.unwrap_or_else(|_| {
            refuse(
                &message,
                "the tunnel failed while answering; see the system log".into(),
            )
        })
    }

    fn sleep(&self) {
        if let Some(engine) = self.engine().as_ref().and_then(Running::engine) {
            engine.sleep();
        }
    }

    fn wake(&self) {
        if let Some(engine) = self.engine().as_ref().and_then(Running::engine) {
            engine.wake();
        }
    }

    fn packets_from_os(&self, packets: Vec<Vec<u8>>) {
        // Without this a panic would end the extension, and what was blocked would leave directly until macOS
        // starts it again. This way only these packets are lost; the panic is in the system log.
        let passed = catch_unwind(AssertUnwindSafe(|| {
            if let Some(engine) = self.engine().as_ref().and_then(Running::engine) {
                engine.packets_from_os(packets);
            }
        }));
        if passed.is_err() {
            tracing::error!("packets from macOS were dropped after a panic");
        }
    }
}

fn main() {
    log::init();
    let handler = Handler::default();
    let service = handler.clone();
    tunnel::run(handler, move || serve(service))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(handler: &Handler, request: &Request) -> Response {
        ipc::decode(&handler.read_only(&ipc::encode(request))).unwrap()
    }

    #[test]
    fn other_apps_may_only_read() {
        let handler = Handler::default();
        // Status reaches the engine: here there is none.
        let Response::Error { message } = answer(&handler, &Request::Status) else {
            panic!("no engine, no status")
        };
        assert!(message.contains("no engine"), "{message}");
        for request in [
            Request::Login,
            Request::Logout,
            Request::Apply {
                settings_yaml: String::new(),
            },
            Request::Taildrop { on: true },
            Request::TakeFile {
                name: "a.txt".into(),
                offset: 0,
            },
            Request::FileTaken {
                name: "a.txt".into(),
            },
            Request::MeasureExitNodes,
        ] {
            let Response::Error { message } = answer(&handler, &request) else {
                panic!("{} answered", request.name())
            };
            assert_eq!(
                message,
                format!("`{}` is for the Taillight app only", request.name())
            );
        }
        let Response::Error { message } =
            ipc::decode(&handler.read_only(b"{\"version\": 1, \"request\": \"status\"}")).unwrap()
        else {
            panic!("an old message answered")
        };
        assert!(message.contains("version 1"), "{message}");
    }
}
