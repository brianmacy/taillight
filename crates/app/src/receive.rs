//! Taildrop's receiving side in the menu bar app (plan, task 9.2): while connected, it runs the
//! PeerAPI on this Mac's tailnet address and tells the tunnel its port, which the tunnel advertises.
//! Files land in the `taildrop_folder` setting's folder, owned by the user, and Notification Center
//! says who sent what. Without the app running, nothing is advertised and no one can send.

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use taillight_core::{
    ipc::{Request, Response, State, Status},
    taildrop,
};
use taillight_mac_sys::notification;
use taillight_taildrop::{OnReceived, Received, Senders};
use tokio::{net::TcpListener, task::JoinHandle};

use crate::run;

/// How often the status is read again: after a reconnect the tunnel has forgotten the port.
const LOOK_AGAIN: Duration = Duration::from_secs(5);

/// What is served now.
struct Serving {
    address: IpAddr,
    folder: PathBuf,
    port: u16,
    task: JoinHandle<()>,
}

/// Runs the receiving side on its own thread, for as long as the app runs.
pub fn start() {
    std::thread::spawn(|| {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(e) => {
                eprintln!("Taildrop does not run: {e}");
                return;
            }
        };
        runtime.block_on(watch());
    });
}

async fn watch() {
    let latest = Arc::new(Mutex::new(Status::default()));
    let mut serving: Option<Serving> = None;
    loop {
        if let Err(message) = step(&latest, &mut serving).await {
            eprintln!("Taildrop: {message}");
        }
        tokio::time::sleep(LOOK_AGAIN).await;
    }
}

/// Starts, moves or stops the server to match the status and settings, and tells the tunnel.
async fn step(latest: &Arc<Mutex<Status>>, serving: &mut Option<Serving>) -> Result<(), String> {
    let manager = run::installed()?;
    let status = run::ask_status(&manager)?;
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    let folder = taildrop::folder(&run::load_settings()?.taildrop_folder, home.as_ref());
    let wanted = match (&status.this_device, folder) {
        (Some(me), Some(folder)) if status.state == State::Running && status.taildrop => {
            Some((IpAddr::V4(me.ipv4), folder))
        }
        _ => None,
    };
    *latest.lock().unwrap_or_else(PoisonError::into_inner) = status.clone();

    let same = match (&*serving, &wanted) {
        (Some(now), Some((address, folder))) => now.address == *address && now.folder == *folder,
        (None, None) => true,
        _ => false,
    };
    if !same {
        if let Some(old) = serving.take() {
            old.task.abort();
        }
        if let Some((address, folder)) = wanted {
            *serving = Some(serve(address, folder, latest.clone()).await?);
        }
    }

    let port = serving.as_ref().map(|now| now.port);
    if status.state == State::Running && status.peerapi_port != port {
        match run::ask(&manager, &Request::PeerApi { port })? {
            Response::Ok => {}
            Response::Error { message } => return Err(message),
            other => return Err(format!("unexpected answer: {other:?}")),
        }
    }
    Ok(())
}

async fn serve(
    address: IpAddr,
    folder: PathBuf,
    latest: Arc<Mutex<Status>>,
) -> Result<Serving, String> {
    let listener = TcpListener::bind(SocketAddr::new(address, 0))
        .await
        .map_err(|e| format!("listening on {address}: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let senders: Arc<Senders> = Arc::new(move |from| sender(&latest, from));
    let received: Arc<OnReceived> = Arc::new(announce);
    let task = tokio::spawn({
        let folder = folder.clone();
        async move {
            if let Err(e) = taillight_taildrop::serve(listener, folder, senders, received).await {
                eprintln!("Taildrop stopped: {e}");
            }
        }
    });
    Ok(Serving {
        address,
        folder,
        port,
        task,
    })
}

/// The name of the device at `from`, if it may send files to this Mac.
fn sender(latest: &Mutex<Status>, from: IpAddr) -> Option<String> {
    let status = latest.lock().unwrap_or_else(PoisonError::into_inner);
    let me = status.this_device.as_ref()?;
    let peer = status
        .peers
        .iter()
        .find(|peer| IpAddr::V4(peer.ipv4) == from || IpAddr::V6(peer.ipv6) == from)?;
    taildrop::may_send(peer, me).then(|| peer.name.clone())
}

fn announce(file: Received) {
    let name = file
        .path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    notification::post(
        &format!("taildrop-{}", file.path.display()),
        &format!("Received {name}"),
        &format!("From {}, in {}", file.sender, parent(&file.path)),
    );
}

fn parent(path: &std::path::Path) -> String {
    path.parent()
        .map(|dir| dir.display().to_string())
        .unwrap_or_default()
}
