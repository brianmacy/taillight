//! Taildrop's PeerAPI inside the tunnel (plan, phase 9). A userspace TCP/IP stack, the fork's
//! smoltcp one, takes the PeerAPI's packets before they reach macOS, so no socket of macOS listens:
//! the Mac's firewall, even when it blocks all incoming connections, is not in the way. Files that
//! arrive wait in the tunnel's own folder until the menu bar app takes them over the tunnel's
//! messages and moves them to the user's folder.

use std::{
    io::{Read, Seek, SeekFrom},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
};

use taillight_core::{ipc::InboxFile, taildrop};
use taillight_taildrop::{OnReceived, Received, Senders};
use tokio::task::JoinHandle;
use ts_netstack_smoltcp::{
    WakingPipeSender,
    netcore::{self, HasChannel, NetstackControl},
    netsock::CreateSocket,
};

/// How much of a file one [`PeerApi::chunk`] gives: its base64 must fit in a message.
pub const CHUNK: usize = 256 * 1024;
/// The stack's buffer per TCP connection: a window large enough for a file to come quickly.
const TCP_BUFFER: usize = 512 * 1024;

/// The PeerAPI while it runs; dropping it stops it.
pub struct PeerApi {
    port: u16,
    ips: Vec<IpAddr>,
    to_stack: WakingPipeSender,
    folder: PathBuf,
    inbox: Arc<Mutex<Vec<InboxFile>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl PeerApi {
    /// Starts the stack on `ips` and `port`, taking files into `folder` from those `senders`
    /// allows. The stack's packets for the tailnet go to `out`. Files already in `folder` wait to be
    /// taken, from a sender not known. Call within a Tokio runtime.
    pub async fn start(
        ips: Vec<IpAddr>,
        port: u16,
        folder: PathBuf,
        senders: Arc<Senders>,
        out: impl Fn(Vec<u8>) + Send + Sync + 'static,
    ) -> Result<PeerApi, String> {
        std::fs::create_dir_all(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
        let inbox = Arc::new(Mutex::new(waiting(&folder)));
        let (mut stack, pipe) = ts_netstack_smoltcp::piped(netcore::Config {
            tcp_buffer_size: TCP_BUFFER,
            ..netcore::Config::default()
        });
        let channel = stack.command_channel();
        let mut tasks = vec![tokio::spawn(async move { stack.run_tokio().await })];
        let ts_netstack_smoltcp::WakingPipe {
            rx: mut from_stack,
            tx: to_stack,
        } = pipe;
        tasks.push(tokio::spawn(async move {
            while let Some(packet) = from_stack.recv_async().await {
                out(packet.to_vec());
            }
        }));
        let stop = |tasks: Vec<JoinHandle<()>>| tasks.iter().for_each(JoinHandle::abort);
        if let Err(e) = channel.set_ips(ips.iter().copied()).await {
            stop(tasks);
            return Err(format!("the PeerAPI's addresses: {e}"));
        }
        for ip in &ips {
            let listener = match channel.tcp_listen(SocketAddr::new(*ip, port)).await {
                Ok(listener) => Arc::new(listener),
                Err(e) => {
                    stop(tasks);
                    return Err(format!("the PeerAPI on {ip} port {port}: {e}"));
                }
            };
            let accept = move || {
                let listener = listener.clone();
                async move {
                    let stream = listener.accept().await.map_err(|e| e.to_string())?;
                    let peer = stream.remote_addr();
                    Ok((stream, peer))
                }
            };
            let received: Arc<OnReceived> = Arc::new({
                let inbox = inbox.clone();
                move |file: Received| arrived(&inbox, file)
            });
            let (folder, senders) = (folder.clone(), senders.clone());
            tasks.push(tokio::spawn(async move {
                if let Err(e) =
                    taillight_taildrop::serve_from(accept, folder, senders, received).await
                {
                    tracing::warn!(error = %e, "the PeerAPI stopped");
                }
            }));
        }
        Ok(PeerApi {
            port,
            ips,
            to_stack,
            folder,
            inbox,
            tasks,
        })
    }

    /// The port it is on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Takes `packet` into the stack if it is TCP for the PeerAPI; otherwise it is left for macOS.
    pub fn take(&self, packet: &[u8]) -> bool {
        let ours = tcp_destination(packet)
            .is_some_and(|(ip, port)| port == self.port && self.ips.contains(&ip));
        // A full stack drops it, as the network would: TCP sends it again.
        ours && {
            let _ = self.to_stack.try_send(packet);
            true
        }
    }

    /// The files that wait, oldest first.
    pub fn inbox(&self) -> Vec<InboxFile> {
        lock(&self.inbox).clone()
    }

    /// Up to [`CHUNK`] bytes of a waiting file from `offset`, and whether they are its last.
    pub fn chunk(&self, name: &str, offset: u64) -> Result<(Vec<u8>, bool), String> {
        let path = self.waiting_path(name)?;
        let mut file = std::fs::File::open(&path).map_err(|e| format!("{name}: {e}"))?;
        let size = file.metadata().map_err(|e| format!("{name}: {e}"))?.len();
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| format!("{name}: {e}"))?;
        let mut data = Vec::with_capacity(CHUNK);
        file.take(CHUNK as u64)
            .read_to_end(&mut data)
            .map_err(|e| format!("{name}: {e}"))?;
        let end = offset + data.len() as u64 >= size;
        Ok((data, end))
    }

    /// The app has the whole file: delete it here.
    pub fn taken(&self, name: &str) -> Result<(), String> {
        let path = self.waiting_path(name)?;
        std::fs::remove_file(&path).map_err(|e| format!("{name}: {e}"))?;
        lock(&self.inbox).retain(|file| file.name != name);
        Ok(())
    }

    /// Where a waiting file is: only a name in the inbox, so nothing else in the folder is read.
    fn waiting_path(&self, name: &str) -> Result<PathBuf, String> {
        if lock(&self.inbox).iter().any(|file| file.name == name) {
            Ok(self.folder.join(name))
        } else {
            Err(format!("no file {name} waits"))
        }
    }
}

impl Drop for PeerApi {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Notes a file that arrived whole.
fn arrived(inbox: &Mutex<Vec<InboxFile>>, file: Received) {
    let name = file
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    tracing::info!(%name, sender = %file.sender, bytes = file.bytes, "a file arrived");
    lock(inbox).push(InboxFile {
        name,
        sender: file.sender,
        bytes: file.bytes,
    });
}

/// The whole files in `folder`, as from before a restart: not partial ones, nor hidden ones.
fn waiting(folder: &Path) -> Vec<InboxFile> {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let mut files: Vec<(std::time::SystemTime, InboxFile)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let meta = entry.metadata().ok()?;
            let whole = meta.is_file()
                && !name.starts_with('.')
                && !name.ends_with(taildrop::PARTIAL)
                && taildrop::valid_name(&name).is_ok();
            whole.then(|| {
                let at = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                (
                    at,
                    InboxFile {
                        name,
                        sender: String::new(),
                        bytes: meta.len(),
                    },
                )
            })
        })
        .collect();
    files.sort_by_key(|(at, _)| *at);
    files.into_iter().map(|(_, file)| file).collect()
}

/// The destination of a TCP packet: its address and port. IPv6 with extension headers is not
/// read: the PeerAPI's peers send none.
fn tcp_destination(packet: &[u8]) -> Option<(IpAddr, u16)> {
    const TCP: u8 = 6;
    match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet.first()? & 0x0f) * 4;
            if header < 20 || *packet.get(9)? != TCP {
                return None;
            }
            let ip: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
            let port = packet.get(header + 2..header + 4)?;
            Some((IpAddr::from(ip), u16::from_be_bytes([port[0], port[1]])))
        }
        6 => {
            if *packet.get(6)? != TCP {
                return None;
            }
            let ip: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            let port = packet.get(42..44)?;
            Some((IpAddr::from(ip), u16::from_be_bytes([port[0], port[1]])))
        }
        _ => None,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use ts_netstack_smoltcp::netsock::TcpStream;

    use super::*;

    const ME: [u8; 4] = [100, 64, 0, 1];
    const PHONE: [u8; 4] = [100, 64, 0, 2];
    const PORT: u16 = 51000;

    /// A phone on a second stack whose packets go only to the PeerAPI's `take`, and back: nothing of
    /// macOS is in between.
    async fn phone_and_peerapi(folder: &Path) -> (Arc<PeerApi>, TcpStream, Vec<JoinHandle<()>>) {
        let (mut phone, pipe) = ts_netstack_smoltcp::piped(netcore::Config::default());
        let channel = phone.command_channel();
        let ts_netstack_smoltcp::WakingPipe {
            rx: mut from_phone,
            tx: to_phone,
        } = pipe;
        let mut tasks = vec![tokio::spawn(async move { phone.run_tokio().await })];
        channel.set_ips([IpAddr::from(PHONE)]).await.unwrap();
        let senders: Arc<Senders> =
            Arc::new(|from: IpAddr| (from == IpAddr::from(PHONE)).then(|| "phone".to_string()));
        let out = move |packet: Vec<u8>| to_phone.send(&packet);
        let api = Arc::new(
            PeerApi::start(
                vec![IpAddr::from(ME)],
                PORT,
                folder.to_path_buf(),
                senders,
                out,
            )
            .await
            .unwrap(),
        );
        // What the phone sends reaches the PeerAPI as the tunnel hands it packets: through `take`.
        let taker = api.clone();
        tasks.push(tokio::spawn(async move {
            while let Some(packet) = from_phone.recv_async().await {
                assert!(taker.take(&packet), "the phone sent only to the PeerAPI");
            }
        }));
        let stream = channel
            .tcp_connect(
                SocketAddr::from((PHONE, 40000)),
                SocketAddr::from((ME, PORT)),
            )
            .await
            .unwrap();
        (api, stream, tasks)
    }

    async fn put(stream: &mut TcpStream, name: &str, body: &[u8]) -> String {
        let head = format!(
            "PUT /v0/put/{name} HTTP/1.1\r\nHost: peer\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        let mut answer = vec![0; 1024];
        let n = tokio::time::timeout(
            Duration::from_secs(10),
            AsyncReadExt::read(stream, &mut answer),
        )
        .await
        .expect("no answer")
        .unwrap();
        String::from_utf8_lossy(&answer[..n]).into_owned()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_arrives_through_the_stack_and_is_taken_in_chunks() {
        let folder = tempfile::tempdir().unwrap();
        let (api, mut stream, tasks) = phone_and_peerapi(folder.path()).await;
        let body: Vec<u8> = (0..CHUNK + 1000).map(|i| (i % 251) as u8).collect();

        let answer = put(&mut stream, "photo.jpg", &body).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert_eq!(
            api.inbox(),
            [InboxFile {
                name: "photo.jpg".into(),
                sender: "phone".into(),
                bytes: body.len() as u64,
            }]
        );

        let (first, end) = api.chunk("photo.jpg", 0).unwrap();
        assert_eq!((first.len(), end), (CHUNK, false));
        let (rest, end) = api.chunk("photo.jpg", CHUNK as u64).unwrap();
        assert!(end);
        assert_eq!([first, rest].concat(), body);

        api.taken("photo.jpg").unwrap();
        assert!(api.inbox().is_empty());
        assert!(!folder.path().join("photo.jpg").exists());
        tasks.iter().for_each(JoinHandle::abort);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_waiting_files_are_read() {
        let folder = tempfile::tempdir().unwrap();
        std::fs::write(folder.path().join("left.txt"), b"kept").unwrap();
        std::fs::write(folder.path().join(".hidden.partial"), b"no").unwrap();
        let api = PeerApi::start(
            vec![IpAddr::from(ME)],
            PORT,
            folder.path().to_path_buf(),
            Arc::new(|_| None),
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(
            api.inbox(),
            [InboxFile {
                name: "left.txt".into(),
                sender: String::new(),
                bytes: 4,
            }]
        );
        assert!(api.chunk("../secret", 0).is_err());
        assert!(api.chunk(".hidden.partial", 0).is_err());
        assert_eq!(api.chunk("left.txt", 0).unwrap(), (b"kept".to_vec(), true));
    }

    #[test]
    fn only_tcp_for_the_peerapi_is_taken() {
        let mut v4 = vec![0u8; 40];
        v4[0] = 0x45;
        v4[9] = 6;
        v4[16..20].copy_from_slice(&ME);
        v4[22..24].copy_from_slice(&PORT.to_be_bytes());
        assert_eq!(tcp_destination(&v4), Some((IpAddr::from(ME), PORT)));
        v4[9] = 17;
        assert_eq!(tcp_destination(&v4), None, "UDP");

        let mut v6 = vec![0u8; 60];
        v6[0] = 0x60;
        v6[6] = 6;
        let me6: std::net::Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        v6[24..40].copy_from_slice(&me6.octets());
        v6[42..44].copy_from_slice(&PORT.to_be_bytes());
        assert_eq!(tcp_destination(&v6), Some((IpAddr::V6(me6), PORT)));
        assert_eq!(tcp_destination(&[0x45, 0]), None, "too short");
    }
}
