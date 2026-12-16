//! Taillight's system extension: the packet tunnel macOS starts when the VPN connects.

mod log;

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    sync::{Arc, PoisonError, RwLock},
};

use ipnet::IpNet;
use taillight_core::{
    ipc::{self, Response},
    tunnel_settings::TunnelSettings,
};
use taillight_engine::{Engine, Os};
use taillight_mac_sys::{
    host, interfaces,
    tunnel::{self, StartOptions, Tunnel, TunnelHandler},
};

/// Where the node's keys are kept, under the sandbox container's home.
const STATE_DIR: &str = "Library/Application Support/Taillight";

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

    fn host_name(&self) -> Option<String> {
        host::host_name()
    }
}

/// The engine while the tunnel runs. Messages and packets read it; only start and stop write it.
#[derive(Default)]
struct Handler {
    engine: RwLock<Option<Engine>>,
}

fn state_dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    Ok(PathBuf::from(home).join(STATE_DIR))
}

impl TunnelHandler for Handler {
    fn start(
        &self,
        tunnel: Tunnel,
        options: StartOptions,
    ) -> Result<Option<TunnelSettings>, String> {
        let engine = Engine::start(
            Arc::new(MacOs(tunnel)),
            options.settings_yaml.as_deref(),
            &state_dir()?,
        )?;
        let old = self
            .engine
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(engine);
        if let Some(old) = old {
            old.stop();
        }
        // The engine sets the real settings once the device is signed in.
        Ok(None)
    }

    fn stop(&self) {
        let engine = self
            .engine
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(engine) = engine {
            engine.stop();
        }
    }

    fn message(&self, message: Vec<u8>) -> Vec<u8> {
        // A panic is in the system log (see log::init); the app still gets an answer.
        let answer = catch_unwind(AssertUnwindSafe(|| {
            match &*self.engine.read().unwrap_or_else(PoisonError::into_inner) {
                Some(engine) => engine.message(&message),
                None => ipc::encode(&Response::Error {
                    message: "the tunnel has no engine: it was stopped or did not start".into(),
                }),
            }
        }));
        answer.unwrap_or_else(|_| {
            ipc::encode(&Response::Error {
                message: "the tunnel failed while answering; see the system log".into(),
            })
        })
    }

    // Sleep and wake come with plan phase 6.
    fn sleep(&self) {}

    fn wake(&self) {}

    fn packets_from_os(&self, packets: Vec<Vec<u8>>) {
        if let Some(engine) = &*self.engine.read().unwrap_or_else(PoisonError::into_inner) {
            engine.packets_from_os(packets);
        }
    }
}

fn main() {
    log::init();
    tunnel::run(Handler::default())
}
