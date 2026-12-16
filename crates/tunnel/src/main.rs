//! Taillight's system extension: the packet tunnel macOS starts when the VPN connects.

use taillight_core::{
    ipc::{self, Response},
    tunnel_settings::TunnelSettings,
};
use taillight_mac_sys::tunnel::{self, StartOptions, Tunnel, TunnelHandler};

/// The tunnel before the engine is wired in (plan phase 3): it refuses to start and says why.
struct NoEngine;

const NO_ENGINE: &str = "this build of Taillight has no engine yet";

impl TunnelHandler for NoEngine {
    fn start(&self, _: Tunnel, _: StartOptions) -> Result<TunnelSettings, String> {
        Err(NO_ENGINE.into())
    }

    fn stop(&self) {}

    fn message(&self, _: Vec<u8>) -> Vec<u8> {
        ipc::encode(&Response::Error {
            message: NO_ENGINE.into(),
        })
    }

    fn sleep(&self) {}

    fn wake(&self) {}

    fn packets_from_os(&self, _: Vec<Vec<u8>>) {}
}

fn main() {
    tunnel::run(NoEngine)
}
