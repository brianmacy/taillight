//! Taillight's system extension: the packet tunnel macOS starts when the VPN connects.

// deny.toml leaves out RUSTSEC-2026-0620, which is only about Intel's AVX-512: no Intel build may exist (#8).
#[cfg(not(target_arch = "aarch64"))]
compile_error!("Taillight is for Apple silicon only: see deny.toml");

mod log;

use std::{
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

use ipnet::IpNet;
use taillight_core::{
    ipc::{self, Request},
    traffic::Counters,
    tunnel_settings::TunnelSettings,
};
use taillight_engine::{Keeper, Kept, Os, Secrets};
use taillight_mac_sys::{
    backups, host, interfaces, keychain, network_dns,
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
    fn read(&self) -> Result<Option<(Vec<u8>, Kept)>, String> {
        let read = self.0.read().map_err(|e| e.to_string())?;
        Ok(read.map(|(secret, keychain)| (secret, kept(keychain))))
    }

    fn write(&self, secret: &[u8]) -> Result<Kept, String> {
        let keychain = self.0.write(secret).map_err(|e| e.to_string())?;
        tracing::info!(?keychain, "the node's keys are in the Keychain");
        Ok(kept(keychain))
    }

    fn delete(&self) -> Result<(), String> {
        self.0.delete().map_err(|e| e.to_string())
    }
}

/// What the engine is told of `keychain`: only the data protection keychain is tied to this Mac.
fn kept(keychain: keychain::Keychain) -> Kept {
    match keychain {
        keychain::Keychain::DataProtection => Kept::Protected,
        keychain::Keychain::File => Kept::FileBased,
    }
}

/// DNS servers, on DNS's port.
fn with_port(servers: Vec<std::net::IpAddr>) -> Vec<std::net::SocketAddr> {
    let dns = 53;
    servers
        .into_iter()
        .map(|ip| std::net::SocketAddr::new(ip, dns))
        .collect()
}

/// The tunnel, as the engine sees macOS.
struct MacOs(Tunnel);

impl Os for MacOs {
    fn set_settings(&self, settings: &TunnelSettings) -> Result<(), String> {
        self.0.set_settings(settings)
    }

    fn write_packets(&self, packets: Vec<taillight_engine::PacketMut>) -> Result<(), String> {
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

    fn app_version(&self) -> Option<String> {
        taillight_mac_sys::program::version()
    }

    fn network_resolvers(&self) -> Vec<std::net::SocketAddr> {
        with_port(network_dns::network_resolvers())
    }

    fn default_resolvers(&self) -> taillight_engine::DefaultResolvers {
        match network_dns::default_resolvers() {
            Ok(default) => taillight_engine::DefaultResolvers {
                at: with_port(default.resolvers),
                interface: default.interface,
            },
            // None: names under ts.net are then left to control's routes, rather than asked unbound.
            Err(e) => {
                tracing::error!("the Mac's default DNS servers can't be asked: {e}");
                taillight_engine::DefaultResolvers::default()
            }
        }
    }

    fn encrypted_dns(&self) -> bool {
        network_dns::encrypted_dns().unwrap_or_else(|e| {
            // Taken as encrypted: names under ts.net that MagicDNS doesn't know are then answered as unknown, rather
            // than asked in the clear.
            tracing::error!("can't tell whether the Mac's DNS is encrypted: {e}");
            true
        })
    }

    fn watch_networks(
        &self,
        changed: Box<dyn Fn() + Send + Sync>,
    ) -> Option<taillight_engine::NetworkWatch> {
        let watch = network_dns::watch(changed)?;
        Some(Box::new(watch))
    }

    fn secrets(&self) -> Option<Box<dyn Secrets>> {
        let item = keychain::Item::new(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT);
        Some(Box::new(Keychain(item)))
    }
}

/// The engine while the tunnel runs. The app's messages and those of the Mach service share it.
#[derive(Default, Clone)]
struct Handler(Keeper);

impl Handler {
    /// Answers another app of the team, through the Mach service: only what reads.
    fn read_only(&self, message: &[u8]) -> Vec<u8> {
        let question = ipc::read::<Request>(message);
        let refused = match &question.body {
            Ok(request) if request.reads_only() => return self.0.answer(question),
            Ok(request) => format!("`{}` is for the Taillight app only", request.name()),
            Err(e) => e.to_string(),
        };
        question.answer(&ipc::Response::Error { message: refused })
    }
}

/// What a program that asks for the status must be: one of [`ipc::READERS`] of the team, and in a `release` build
/// only one signed with its Developer ID (#38). A development build also lets in the readers' own development builds,
/// signed with the team's development certificates.
fn readers(team: &str, release: bool) -> String {
    if release {
        xpc::developer_id_one_of(team, &ipc::READERS)
    } else {
        xpc::one_of(team, &ipc::READERS)
    }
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
    let requirement = readers(team, !cfg!(debug_assertions));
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
        // Before anything that can fail, as an old one would go on with other settings.
        self.0.stop();
        let folder = state_dir()?;
        keep_out_of_backups(&folder);
        let yaml = options.settings_yaml.as_deref();
        self.0.start(Arc::new(MacOs(tunnel)), yaml, &folder)
    }

    fn stop(&self) {
        self.0.stop();
    }

    fn message(&self, message: Vec<u8>) -> Vec<u8> {
        self.0.message(&message)
    }

    fn sleep(&self) {
        self.0.sleep();
    }

    fn wake(&self) {
        self.0.wake();
    }

    fn packets_from_os(&self, packets: &[&[u8]]) {
        self.0.packets_from_os(packets);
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
    use taillight_core::ipc::Response;

    use super::*;

    /// A release build lets in only Developer ID signatures of the readers; a development build those of the team.
    #[test]
    fn only_a_release_build_asks_readers_for_developer_id() {
        let release = readers("0000000000", true);
        assert!(
            release.contains("1.2.840.113635.100.6.1.13")
                && release.contains("1.2.840.113635.100.6.2.6"),
            "{release}"
        );
        assert_eq!(
            readers("0000000000", false),
            xpc::one_of("0000000000", &ipc::READERS)
        );
    }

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
            Request::CheckForPortal,
            Request::PortalWindow { open: true },
            // It holds a thread for a while.
            Request::WaitForChange { seen: None },
            Request::AllowsUpdate {
                allows_update: true,
            },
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
