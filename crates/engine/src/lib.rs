//! The engine: the fork's `Device` in packet mode, behind the tunnel. It signs in, keeps the routes and the tunnel's
//! settings current, carries packets between macOS and the tailnet, and answers the app's messages.

pub mod plan;

use std::{
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use ipnet::IpNet;
use taillight_core::{
    Settings,
    ipc::{self, Request, Response, State, Status},
    tunnel_settings::TunnelSettings,
};
use tailscale::{
    AuthState, Config, Device, NodeInfo, PacketSender, PacketTunnel, RoutePrefs, StableNodeId,
};
use tokio::{
    runtime::Runtime,
    sync::{Notify, watch},
};

use crate::plan::Peer;

/// What the engine reports to control as the client's name.
const CLIENT_NAME: &str = "Taillight";
/// The node's keys, in the state folder.
const KEY_FILE: &str = "keys.json";
/// How often the peers are read again; the fork has no netmap watch yet.
const REFRESH: Duration = Duration::from_secs(5);
/// How long a login request waits for the engine to reach control.
const LOGIN_WAIT: Duration = Duration::from_secs(15);
/// How long stopping may take before the engine's tasks are dropped.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// What the engine needs from macOS.
pub trait Os: Send + Sync + 'static {
    /// Applies the tunnel's network settings; may block until macOS has.
    fn set_settings(&self, settings: &TunnelSettings) -> Result<(), String>;
    /// Hands packets from the tailnet to macOS.
    fn write_packets(&self, packets: &[Vec<u8>]) -> Result<(), String>;
    /// The Mac's own networks, for `local` in the bypass list.
    fn local_networks(&self) -> Result<Vec<IpNet>, String>;
}

/// Where the engine is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Starting,
    NeedsLogin(String),
    Running,
    Failed(String),
}

/// What was last applied, so a refresh changes only what differs.
#[derive(Default)]
struct Applied {
    prefs: Option<(Option<String>, bool)>,
    tunnel: Option<TunnelSettings>,
}

struct Shared {
    os: Arc<dyn Os>,
    device: Device,
    settings: Mutex<Settings>,
    phase: watch::Sender<Phase>,
    sender: Mutex<Option<PacketSender>>,
    status: Mutex<Status>,
    applied: Mutex<Applied>,
    refresh: Notify,
}

/// The running engine.
pub struct Engine {
    runtime: Runtime,
    shared: Arc<Shared>,
}

impl Engine {
    /// Starts the device and returns at once; it signs in and sets the tunnel's settings in the background.
    /// `settings_yaml` is the settings file's text (the defaults without it); `state_dir` keeps the node's keys.
    pub fn start(
        os: Arc<dyn Os>,
        settings_yaml: Option<&str>,
        state_dir: &Path,
    ) -> Result<Engine, String> {
        let settings = match settings_yaml {
            Some(text) => {
                Settings::from_yaml(text)
                    .map_err(|e| format!("the settings can't be used: {e}"))?
                    .0
            }
            None => Settings::defaults(),
        };
        std::fs::create_dir_all(state_dir)
            .map_err(|e| format!("can't make {}: {e}", state_dir.display()))?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("taillight-engine")
            .build()
            .map_err(|e| format!("can't start the engine's threads: {e}"))?;
        let key_file = state_dir.join(KEY_FILE);
        let device = runtime
            .block_on(async {
                let mut config = Config::default_with_key_file(&key_file).await?;
                config.client_name = Some(CLIENT_NAME.into());
                Device::new(&config, None).await
            })
            .map_err(|e| format!("the engine did not start: {e}"))?;
        let shared = Arc::new(Shared {
            os,
            device,
            settings: Mutex::new(settings),
            phase: watch::Sender::new(Phase::Starting),
            sender: Mutex::new(None),
            status: Mutex::new(plan::status(State::Starting, None, &[], None)),
            applied: Mutex::new(Applied::default()),
            refresh: Notify::new(),
        });
        runtime.spawn(bring_up(shared.clone()));
        Ok(Engine { runtime, shared })
    }

    /// Answers a message from the app.
    pub fn message(&self, message: &[u8]) -> Vec<u8> {
        let response = match ipc::decode::<Request>(message) {
            Ok(request) => self.answer(request),
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        };
        ipc::encode(&response)
    }

    fn answer(&self, request: Request) -> Response {
        match request {
            Request::Status => Response::Status(self.status()),
            Request::Login => {
                let mut phases = self.shared.phase.subscribe();
                // Waits until control has said whether a login is needed; a timeout leaves Starting, answered below.
                self.runtime
                    .block_on(tokio::time::timeout(
                        LOGIN_WAIT,
                        phases.wait_for(|phase| *phase != Phase::Starting),
                    ))
                    .ok();
                match self.shared.phase.borrow().clone() {
                    Phase::NeedsLogin(url) => Response::NeedsLogin { url },
                    Phase::Running => Response::Ok,
                    Phase::Failed(message) => Response::Error { message },
                    Phase::Starting => Response::Error {
                        message: "control has not answered yet; try again".into(),
                    },
                }
            }
            Request::Logout => Response::Error {
                message: "signing out comes with a later version".into(),
            },
            Request::Apply { settings_yaml } => match Settings::from_yaml(&settings_yaml) {
                Ok((settings, _)) => {
                    *lock(&self.shared.settings) = settings;
                    self.shared.refresh.notify_one();
                    Response::Ok
                }
                Err(e) => Response::Error {
                    message: format!("the settings can't be used: {e}"),
                },
            },
        }
    }

    /// The status, with the current state.
    pub fn status(&self) -> Status {
        let mut status = lock(&self.shared.status).clone();
        status.state = match &*self.shared.phase.borrow() {
            Phase::Starting => State::Starting,
            Phase::NeedsLogin(_) => State::NeedsLogin,
            Phase::Running => State::Running,
            Phase::Failed(_) => State::Stopped,
        };
        status
    }

    /// Packets from macOS for the tailnet. Dropped until the device is signed in.
    pub fn packets_from_os(&self, packets: Vec<Vec<u8>>) {
        if let Some(sender) = &*lock(&self.shared.sender)
            && let Err(e) = sender.send(packets)
        {
            tracing::warn!(error = %e, "packets from macOS were not taken");
        }
    }

    /// Stops the device and its tasks.
    pub fn stop(self) {
        self.runtime.shutdown_timeout(STOP_TIMEOUT);
    }
}

/// A lock whose holder panicked still guards consistent data here: every critical section is a single assignment.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn bring_up(shared: Arc<Shared>) {
    if let Err(message) = connect(&shared).await {
        tracing::error!(%message, "the engine stopped");
        shared.phase.send_replace(Phase::Failed(message));
    }
}

async fn connect(shared: &Arc<Shared>) -> Result<(), String> {
    let text = |e: tailscale::Error| e.to_string();
    if let AuthState::NotAuthorized(url) = shared.device.is_authorized().await.map_err(text)? {
        shared
            .phase
            .send_replace(Phase::NeedsLogin(url.to_string()));
    }
    // Returns once the device is signed in and the first netmap has come.
    shared.device.self_node().await.map_err(text)?;
    let PacketTunnel {
        sender,
        mut receiver,
    } = shared.device.packet_tunnel().await.map_err(text)?;
    *lock(&shared.sender) = Some(sender);
    let os = shared.os.clone();
    tokio::spawn(async move {
        while let Some(packets) = receiver.recv().await {
            if let Err(message) = os.write_packets(&packets) {
                tracing::warn!(%message, "packets for macOS were not taken");
            }
        }
    });
    refresh(shared).await?;
    shared.phase.send_replace(Phase::Running);
    tokio::spawn(keep_current(shared.clone()));
    Ok(())
}

/// Refreshes every few seconds and after each change of the settings.
async fn keep_current(shared: Arc<Shared>) {
    loop {
        tokio::select! {
            () = shared.refresh.notified() => {}
            () = tokio::time::sleep(REFRESH) => {}
        }
        if let Err(message) = refresh(&shared).await {
            tracing::warn!(%message, "the routes and the status were not refreshed");
        }
    }
}

/// Reads the peers again, applies what changed, and updates the status.
async fn refresh(shared: &Shared) -> Result<(), String> {
    let text = |e: tailscale::Error| e.to_string();
    let me = shared.device.self_node().await.map_err(text)?;
    let peers: Vec<Peer> = shared
        .device
        .peers()
        .await
        .map_err(text)?
        .iter()
        .map(peer)
        .collect();
    let settings = lock(&shared.settings).clone();
    // Without them, `local` keeps nothing out of the tunnel: traffic stays in rather than leaking.
    let local_networks = shared.os.local_networks().unwrap_or_else(|message| {
        tracing::warn!(%message, "the Mac's own networks are unknown");
        Vec::new()
    });
    let addresses = (
        me.tailnet_address.ipv4.addr(),
        me.tailnet_address.ipv6.addr(),
    );
    let plan = plan::plan(&settings, addresses, &peers, &local_networks);

    let prefs = (plan.exit_node_id.clone(), plan.accept_subnet_routes);
    if lock(&shared.applied).prefs.as_ref() != Some(&prefs) {
        let route_prefs = RoutePrefs {
            exit_node: prefs.0.clone().map(StableNodeId),
            accept_subnet_routes: prefs.1,
        };
        shared
            .device
            .set_route_prefs(route_prefs)
            .await
            .map_err(text)?;
        lock(&shared.applied).prefs = Some(prefs);
    }
    if lock(&shared.applied).tunnel.as_ref() != Some(&plan.tunnel) {
        let (os, tunnel) = (shared.os.clone(), plan.tunnel.clone());
        tokio::task::spawn_blocking(move || os.set_settings(&tunnel))
            .await
            .map_err(|e| e.to_string())??;
        lock(&shared.applied).tunnel = Some(plan.tunnel);
    }
    let this_device = Some(peer(&me).device);
    *lock(&shared.status) = plan::status(State::Running, this_device, &peers, plan.exit_node_label);
    Ok(())
}

/// A node of the netmap, as the engine plans with it.
fn peer(node: &NodeInfo) -> Peer {
    let dns_name = match &node.tailnet {
        Some(tailnet) => format!("{}.{tailnet}", node.hostname),
        None => node.hostname.clone(),
    };
    let subnet_routes: Vec<IpNet> = node.subnet_routes().copied().collect();
    Peer {
        device: ipc::Device {
            id: node.stable_id.0.clone(),
            name: node.hostname.clone(),
            dns_name,
            ipv4: node.tailnet_address.ipv4.addr(),
            ipv6: node.tailnet_address.ipv6.addr(),
            online: matches!(node.status, tailscale::NodeStatus::Online),
            exit_node_option: node.offers_exit_node(),
            subnet_routes: subnet_routes.iter().map(ToString::to_string).collect(),
        },
        subnet_routes,
    }
}
