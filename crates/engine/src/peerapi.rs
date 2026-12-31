//! Taildrop's PeerAPI inside the tunnel (plan, phase 9). A userspace TCP/IP stack, the fork's
//! smoltcp one, takes the PeerAPI's packets before they reach macOS, so no socket of macOS listens:
//! the Mac's firewall, even when it blocks all incoming connections, is not in the way. Files that
//! arrive wait in the tunnel's own folder until the menu bar app takes them over the tunnel's
//! messages and moves them to the user's folder.

use std::{
    io::{Read, Seek, SeekFrom},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use taillight_core::{ipc::InboxFile, taildrop};
use taillight_taildrop::{OnReceived, Received, Room, Senders};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
    task::JoinHandle,
};
use ts_netstack_smoltcp::netsock::{CreateSocket, TcpStream};

use crate::stack::{EndsWith, FIN, RST, SYN_ACK, Stack, is_reset, tcp_ends, tcp_flags};

/// How much of a file one [`PeerApi::chunk`] gives: its base64 must fit in a message.
pub const CHUNK: usize = 256 * 1024;
/// The size each TCP connection's buffers start at: the netstack's own, from which they grow with need, up to 4 MiB
/// (a window that carries 670 Mbit/s at a round trip of 50 ms), and back when the inbox reads nothing (#36). In tests,
/// `TAILLIGHT_TEST_TCP_BUFFER` if set, to measure what another start costs.
fn tcp_buffer() -> usize {
    #[cfg(test)]
    if let Some(size) = std::env::var("TAILLIGHT_TEST_TCP_BUFFER")
        .ok()
        .and_then(|size| size.parse().ok())
    {
        return size;
    }
    ts_netstack_smoltcp::netcore::Config::default().tcp_buffer_size
}

/// How many files may wait: the status names them all, and must fit in a message.
const MOST_WAITING: usize = 500;
/// How large all files that wait, and those still coming, may be together.
const MOST_BYTES: u64 = 100 << 30;
/// How much of the disk stays free: macOS itself gets into trouble on a full one.
const KEEP_FREE: u64 = 10 << 30;
/// On a disk with less free than that, small files still come: this much may wait together, and this much stays free.
const SMALL_BYTES: u64 = 256 << 20;
const KEEP_FREE_OF_SMALL: u64 = 2 << 30;
/// How long [`PeerApi::stop`] waits for the stack to send the resets of the connections it ends.
const RESETS_WAIT: Duration = Duration::from_secs(1);
/// The most connections whose end [`PeerApi::stop`] waits for: more than the PeerAPI takes at once from all senders,
/// and a bound on what a peer can make it keep by connecting without end.
const MOST_TRACKED: usize = 256;
/// How long files are taken after the app last asked for them: it asks every few seconds.
const WANTED_FOR: Duration = Duration::from_secs(30);

/// The PeerAPI while it runs; dropping it stops it.
pub struct PeerApi {
    port: u16,
    ips: Vec<IpAddr>,
    stack: Stack,
    folder: PathBuf,
    inbox: Arc<Mutex<Vec<InboxFile>>>,
    tasks: Vec<JoinHandle<()>>,
    /// When the app last asked for files.
    wanted_at: Mutex<Instant>,
    /// Called when a file has arrived.
    on_arrival: Arc<Mutex<Option<OnArrival>>>,
    /// Set when it stops: its connections end ([`Connection`]).
    stopping: watch::Sender<bool>,
    /// The senders of the connections that the stack has answered and not ended ([`track`]).
    live: Arc<watch::Sender<Live>>,
    /// True once the server of files ended, as it does when its listeners fail with the stack.
    served: watch::Receiver<bool>,
}

/// The senders' ends of connections to the PeerAPI, as its stack's packets tell them: one that the stack has taken
/// counts until its reset or its end. Counted from the packets, it also has those that wait to be taken, or are still
/// being opened, which [`PeerApi::stop`] can't reach but the stack resets when it closes its listeners.
type Live = std::collections::HashSet<SocketAddr>;

/// Notes in `live` what a packet that the stack sends to `to` with `flags` says of the connection.
fn track(live: &watch::Sender<Live>, to: SocketAddr, flags: u8) {
    live.send_if_modified(|live| {
        if flags & (RST | FIN) != 0 {
            live.remove(&to)
        } else if flags & SYN_ACK == SYN_ACK && live.len() < MOST_TRACKED {
            live.insert(to)
        } else {
            false
        }
    });
}

/// A connection to the PeerAPI. When the PeerAPI stops, it fails at once and is ended with a reset, so that a sender
/// hears at once that its file won't be taken. Without, the stack would go with the connection still open, and a
/// sender would wait for TCP's own timeout wherever nothing else answers for this Mac, as behind a firewall that drops
/// what comes in.
struct Connection {
    /// Until it is dropped.
    stream: Option<TcpStream>,
    stopping: watch::Receiver<bool>,
    /// Ready once the PeerAPI stops; none once it was.
    stopped: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl Connection {
    fn new(stream: TcpStream, stopping: &watch::Receiver<bool>) -> Self {
        let mut waiting = stopping.clone();
        Self {
            stream: Some(stream),
            stopping: stopping.clone(),
            // Also once the PeerAPI is gone.
            stopped: Some(Box::pin(async move {
                let _ = waiting.wait_for(|stopping| *stopping).await;
            })),
        }
    }

    /// The stream, or why it can no longer be used.
    fn poll_stream(&mut self, cx: &mut Context<'_>) -> std::io::Result<Pin<&mut TcpStream>> {
        if let Some(stopped) = &mut self.stopped
            && stopped.as_mut().poll(cx).is_ready()
        {
            self.stopped = None;
        }
        if self.stopped.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "files are no longer taken",
            ));
        }
        Ok(Pin::new(
            self.stream
                .as_mut()
                .expect("the stream is kept until the end"),
        ))
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut().poll_stream(cx) {
            Ok(stream) => stream.poll_read(cx, buf),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut().poll_stream(cx) {
            Ok(stream) => stream.poll_write(cx, buf),
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut().poll_stream(cx) {
            Ok(stream) => stream.poll_flush(cx),
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut().poll_stream(cx) {
            Ok(stream) => stream.poll_shutdown(cx),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take().filter(|_| *self.stopping.borrow()) {
            // `abort` marks the stream before its future runs: dropped unrun, the stream asks the stack for a reset.
            drop(stream.abort());
        }
    }
}

/// What a file's arrival calls.
type OnArrival = Box<dyn Fn() + Send + Sync>;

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
        let inbox = Arc::new(Mutex::new(waiting(&folder)?));
        let on_arrival: Arc<Mutex<Option<OnArrival>>> = Arc::default();
        let live = Arc::new(watch::Sender::new(Live::new()));
        let out = {
            let live = live.clone();
            move |packet: Vec<u8>| {
                if let (Some((_, to)), Some(flags)) = (tcp_ends(&packet), tcp_flags(&packet)) {
                    track(&live, to, flags);
                }
                out(packet);
            }
        };
        let stack = Stack::start(&ips, tcp_buffer(), out)
            .await
            .map_err(|e| format!("the PeerAPI's addresses: {e}"))?;
        let (stopping, stop_watch) = watch::channel(false);
        let channel = &stack.channel;
        let mut tasks = Vec::new();
        let stop = |tasks: Vec<JoinHandle<()>>| tasks.iter().for_each(JoinHandle::abort);
        // One server for every address, so that its limits count a sender's connections to all of them (#38).
        let (connected, connections) = tokio::sync::mpsc::channel(1);
        for ip in &ips {
            let listener = match channel.tcp_listen(SocketAddr::new(*ip, port)).await {
                Ok(listener) => listener,
                Err(e) => {
                    stop(tasks);
                    return Err(format!("the PeerAPI on {ip} port {port}: {e}"));
                }
            };
            let connected = connected.clone();
            let stop_watch = stop_watch.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let accepted =
                        listener
                            .accept()
                            .await
                            .map_err(|e| e.to_string())
                            .map(|stream| {
                                let peer = stream.remote_addr();
                                (Connection::new(stream, &stop_watch), peer)
                            });
                    let failed = accepted.is_err();
                    if connected.send(accepted).await.is_err() || failed {
                        return;
                    }
                }
            }));
        }
        let connections = Arc::new(tokio::sync::Mutex::new(connections));
        let accept = move || {
            let connections = connections.clone();
            async move {
                let next = connections.lock().await.recv().await;
                next.unwrap_or_else(|| Err("the PeerAPI's listeners stopped".into()))
            }
        };
        let received: Arc<OnReceived> = Arc::new({
            let (inbox, on_arrival) = (inbox.clone(), on_arrival.clone());
            move |file: Received| {
                arrived(&inbox, file);
                if let Some(on_arrival) = &*lock(&on_arrival) {
                    on_arrival();
                }
            }
        });
        let room: Arc<Room> = Arc::new({
            let (inbox, folder) = (inbox.clone(), folder.clone());
            move || {
                if lock(&inbox).len() >= MOST_WAITING {
                    return Err("too many files wait to be taken".into());
                }
                let sizes = sizes(&folder).map_err(|e| format!("the folder's size: {e}"))?;
                Ok(room(sizes))
            }
        });
        let (serves, served) = watch::channel(false);
        let serves = EndsWith(Arc::new(serves));
        tasks.push(tokio::spawn({
            let folder = folder.clone();
            async move {
                let _serves = serves;
                if let Err(e) =
                    taillight_taildrop::serve_from(accept, folder, senders, received, room).await
                {
                    tracing::warn!(error = %e, "the PeerAPI stopped");
                }
            }
        }));
        Ok(PeerApi {
            port,
            ips,
            stack,
            folder,
            inbox,
            tasks,
            wanted_at: Mutex::new(Instant::now()),
            on_arrival,
            stopping,
            live,
            served,
        })
    }

    /// Ready once it no longer takes files by itself: its stack or its server of files ended, as when a fault ended the
    /// stack's task (#45), or it was stopped. It doesn't hold the PeerAPI.
    pub fn ended(&self) -> impl Future<Output = ()> + Send + 'static {
        let stack = self.stack.ended();
        let mut served = self.served.clone();
        async move {
            tokio::select! {
                () = stack => {}
                _ = served.wait_for(|served| *served) => {}
            }
        }
    }

    /// Ends its stack's task as a fault would.
    #[cfg(test)]
    pub(crate) fn end_stack_for_test(&self) {
        self.stack.end_for_test();
    }

    /// Stops taking files: each connection is ended with a reset, also one that waits to be taken or is still being
    /// opened, and this waits for the stack to send them ([`Live`]), for [`RESETS_WAIT`] at most. The stack keeps
    /// running until the PeerAPI is dropped.
    pub async fn stop(&self) {
        self.stopping.send_replace(true);
        for task in &self.tasks {
            task.abort();
        }
        // Also those that the listeners hadn't taken yet: dropped as their tasks end, the listeners have the stack
        // reset them. It must be there to send them, so this waits for it.
        let mut live = self.live.subscribe();
        let ended = tokio::time::timeout(RESETS_WAIT, live.wait_for(Live::is_empty))
            .await
            .is_ok_and(|ended| ended.is_ok());
        if !ended {
            let left = live.borrow().len();
            tracing::warn!(
                left,
                "not all connections to the PeerAPI were reset in time"
            );
        }
    }

    /// As if the app last asked for files longer ago than [`WANTED_FOR`].
    #[cfg(test)]
    pub(crate) fn wanted_long_ago(&self) {
        *lock(&self.wanted_at) = Instant::now() - WANTED_FOR - Duration::from_secs(1);
    }

    /// Calls `on_arrival` whenever a file has arrived.
    pub fn on_arrival(&self, on_arrival: impl Fn() + Send + Sync + 'static) {
        *lock(&self.on_arrival) = Some(Box::new(on_arrival));
    }

    /// The port it is on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The app wants files now.
    pub fn wanted(&self) {
        *lock(&self.wanted_at) = Instant::now();
    }

    /// Whether the app has not asked for files for a while, as after it quit.
    pub fn is_unwanted(&self) -> bool {
        lock(&self.wanted_at).elapsed() > WANTED_FOR
    }

    /// Takes `packet` into the stack if it is TCP for the PeerAPI; otherwise it is left for macOS.
    pub fn take(&self, packet: &[u8]) -> bool {
        let ours = tcp_ends(packet)
            .is_some_and(|(_, to)| to.port() == self.port && self.ips.contains(&to.ip()));
        if ours {
            // A sender that resets its connection ends it without a packet from the stack that says so.
            if let Some((from, _)) = tcp_ends(packet).filter(|_| is_reset(packet)) {
                self.live.send_if_modified(|live| live.remove(&from));
            }
            self.stack.give(packet);
        }
        ours
    }

    /// The files that wait, oldest first.
    pub fn inbox(&self) -> Vec<InboxFile> {
        lock(&self.inbox).clone()
    }

    /// Up to [`CHUNK`] bytes of a waiting file from `offset`, and whether they are its last. As with all that the app
    /// asks here, an error does not name the file: it goes to the system log too.
    pub fn chunk(&self, name: &str, offset: u64) -> Result<(Vec<u8>, bool), String> {
        let path = self.waiting_path(name)?;
        let mut file = std::fs::File::open(&path).map_err(|e| e.to_string())?;
        let size = file.metadata().map_err(|e| e.to_string())?.len();
        if offset > size {
            return Err(format!("the file has {size} bytes, not {offset}"));
        }
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| e.to_string())?;
        let mut data = Vec::with_capacity(CHUNK);
        file.take(CHUNK as u64)
            .read_to_end(&mut data)
            .map_err(|e| e.to_string())?;
        let end = offset.saturating_add(data.len() as u64) >= size;
        Ok((data, end))
    }

    /// The app has the whole file: delete it here.
    pub fn taken(&self, name: &str) -> Result<(), String> {
        let path = self.waiting_path(name)?;
        std::fs::remove_file(&path).map_err(|e| e.to_string())?;
        lock(&self.inbox).retain(|file| file.name != name);
        Ok(())
    }

    /// Where a waiting file is: only a name in the inbox, so nothing else in the folder is read.
    fn waiting_path(&self, name: &str) -> Result<PathBuf, String> {
        if lock(&self.inbox).iter().any(|file| file.name == name) {
            Ok(self.folder.join(name))
        } else {
            Err("no file of that name waits".into())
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

/// The bytes in `folder`, with those of files still coming, and the bytes free on its disk.
fn sizes(folder: &Path) -> std::io::Result<(u64, u64)> {
    let mut used = 0;
    for entry in std::fs::read_dir(folder)? {
        match entry?.metadata() {
            Ok(meta) => used += meta.len(),
            // Taken or given up meanwhile.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let disk = rustix::fs::statvfs(folder)?;
    Ok((used, disk.f_bavail.saturating_mul(disk.f_frsize)))
}

/// How many more bytes may be stored.
fn room((used, free): (u64, u64)) -> u64 {
    let below = |most: u64, keep: u64| most.saturating_sub(used).min(free.saturating_sub(keep));
    below(MOST_BYTES, KEEP_FREE).max(below(SMALL_BYTES, KEEP_FREE_OF_SMALL))
}

/// Notes a file that arrived whole.
fn arrived(inbox: &Mutex<Vec<InboxFile>>, file: Received) {
    let name = file
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Not its name nor who sent it: programs and support files can read the log.
    tracing::info!(bytes = file.bytes, "a file arrived");
    lock(inbox).push(InboxFile {
        name,
        sender: file.sender,
        bytes: file.bytes,
    });
}

/// The whole files in `folder`, as from before a restart: not hidden ones. Partial ones of before are
/// removed, as nothing finishes them.
fn waiting(folder: &Path) -> Result<Vec<InboxFile>, String> {
    let entries = std::fs::read_dir(folder)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| format!("{}: {e}", folder.display()))?;
    let mut files: Vec<(std::time::SystemTime, InboxFile)> = entries
        .into_iter()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            if name.starts_with('.') && name.ends_with(taildrop::PARTIAL) {
                if let Err(error) = std::fs::remove_file(entry.path()) {
                    tracing::warn!(%error, "a partial file was not removed");
                }
                return None;
            }
            let meta = entry
                .metadata()
                .inspect_err(|error| tracing::warn!(%error, "a file can't be read"))
                .ok()?;
            let whole = meta.is_file() && taildrop::valid_name(&name).is_ok();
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
    Ok(files.into_iter().map(|(_, file)| file).collect())
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The first pause before the PeerAPI starts again by itself; each later one in [`RESTART_SPAN`] is twice the last,
/// up to [`RESTART_PAUSE_MOST`] (#45).
pub(crate) const RESTART_PAUSE: Duration = Duration::from_secs(1);
/// The longest pause between two restarts.
const RESTART_PAUSE_MOST: Duration = Duration::from_secs(60);
/// The most restarts in any [`RESTART_SPAN`]: past them, the next waits until the first has aged out.
pub(crate) const RESTARTS_MOST: usize = 6;
/// The span over which restarts count.
const RESTART_SPAN: Duration = Duration::from_secs(10 * 60);

/// When the PeerAPI was started again by itself, or will be, in the last [`RESTART_SPAN`]: so that a fault that ends it
/// again and again, or a start that keeps failing, doesn't have it started again and again at once (#45).
#[derive(Debug, Default)]
pub(crate) struct Restarts(Vec<Instant>);

impl Restarts {
    /// The pause before a restart asked for at `now`, which is then counted.
    pub(crate) fn next(&mut self, now: Instant) -> Duration {
        self.0.retain(|&at| at + RESTART_SPAN > now);
        let mut pause = RESTART_PAUSE
            .saturating_mul(1 << self.0.len().min(16))
            .min(RESTART_PAUSE_MOST);
        if self.0.len() >= RESTARTS_MOST {
            let first = self.0[self.0.len() - RESTARTS_MOST];
            pause = pause.max((first + RESTART_SPAN).saturating_duration_since(now));
        }
        // Not before the last one that is still to come.
        let at = self
            .0
            .last()
            .map_or(now + pause, |&last| (now + pause).max(last));
        self.0.push(at);
        at.duration_since(now)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use ts_netstack_smoltcp::{
        netcore::{self, HasChannel, NetstackControl},
        netsock::TcpStream,
    };

    use taillight_taildrop::Sender;

    use super::*;

    /// #45: the pause before each restart doubles, and no more than [`RESTARTS_MOST`] come in any [`RESTART_SPAN`].
    #[test]
    fn restarts_pause_longer_each_time_and_are_limited() {
        let start = Instant::now();
        let mut restarts = Restarts::default();
        let mut now = start;
        let mut pauses = Vec::new();
        for _ in 0..8 {
            let pause = restarts.next(now);
            pauses.push(pause.as_secs());
            now += pause;
        }
        assert_eq!(&pauses[..6], [1, 2, 4, 8, 16, 32]);
        let seventh = start + RESTART_SPAN + Duration::from_secs(1);
        assert_eq!(now - Duration::from_secs(pauses[7]), seventh, "{pauses:?}");
        let in_span = restarts
            .0
            .iter()
            .filter(|&&at| at + RESTART_SPAN > now)
            .count();
        assert!(in_span <= RESTARTS_MOST, "{pauses:?}");
        // After a quiet span, the first pause again.
        assert_eq!(restarts.next(now + RESTART_SPAN * 2), RESTART_PAUSE);
    }

    const ME: [u8; 4] = [100, 64, 0, 1];
    const PHONE: [u8; 4] = [100, 64, 0, 2];
    const ME_V6: [u16; 8] = [0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1];
    const PHONE_V6: [u16; 8] = [0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2];
    const PORT: u16 = 51000;

    /// A phone on a second stack whose packets go only to the PeerAPI's `take`, and back: nothing of
    /// macOS is in between.
    async fn phone_and_peerapi(folder: &Path) -> (Arc<PeerApi>, TcpStream, Vec<JoinHandle<()>>) {
        let (api, channel, tasks) = phone_on_both(folder).await;
        let stream = channel
            .tcp_connect(
                SocketAddr::from((PHONE, 40000)),
                SocketAddr::from((ME, PORT)),
            )
            .await
            .unwrap();
        (api, stream, tasks)
    }

    /// The phone, on IPv4 and IPv6, and the PeerAPI on both: the phone's stack, to connect from.
    async fn phone_on_both(folder: &Path) -> (Arc<PeerApi>, netcore::Channel, Vec<JoinHandle<()>>) {
        let (mut phone, pipe) = ts_netstack_smoltcp::piped(netcore::Config::default());
        let channel = phone.command_channel();
        let ts_netstack_smoltcp::WakingPipe {
            rx: mut from_phone,
            tx: to_phone,
        } = pipe;
        let mut tasks = vec![tokio::spawn(async move { phone.run_tokio().await })];
        channel
            .set_ips([IpAddr::from(PHONE), IpAddr::from(PHONE_V6)])
            .await
            .unwrap();
        let senders: Arc<Senders> = Arc::new(|from: IpAddr| {
            [IpAddr::from(PHONE), IpAddr::from(PHONE_V6)]
                .contains(&from)
                .then(|| Sender {
                    key: "phone's key".into(),
                    name: "phone".into(),
                })
        });
        let out = move |packet: Vec<u8>| to_phone.send(&packet);
        let api = Arc::new(
            PeerApi::start(
                vec![IpAddr::from(ME), IpAddr::from(ME_V6)],
                PORT,
                folder.to_path_buf(),
                senders,
                out,
            )
            .await
            .unwrap(),
        );
        // What the phone sends reaches the PeerAPI as the tunnel hands it packets: through `take`. Once the PeerAPI is
        // gone, nothing answers, as behind a firewall that drops what comes in.
        let taker = Arc::downgrade(&api);
        tasks.push(tokio::spawn(async move {
            while let Some(packet) = from_phone.recv_async().await {
                if let Some(api) = taker.upgrade() {
                    assert!(api.take(&packet), "the phone sent only to the PeerAPI");
                }
            }
        }));
        (api, channel, tasks)
    }

    /// A device's connections to both of the PeerAPI's addresses count together.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_sender_has_one_share_of_connections_on_both_addresses() {
        let folder = tempfile::tempdir().unwrap();
        let (_api, channel, tasks) = phone_on_both(folder.path()).await;
        let ask = async |from: SocketAddr, to: SocketAddr| {
            let mut stream = channel.tcp_connect(from, to).await.ok()?;
            stream
                .write_all(b"GET /v0/put/a.txt HTTP/1.1\r\nHost: x\r\n\r\n")
                .await
                .ok()?;
            let mut answer = vec![0; 512];
            let read = tokio::time::timeout(
                Duration::from_secs(5),
                AsyncReadExt::read(&mut stream, &mut answer),
            );
            let n = read.await.ok()?.ok()?;
            (n > 0).then_some(stream)
        };
        let mut open = Vec::new();
        for i in 0..taillight_taildrop::PER_SENDER as u16 {
            let place = ask(
                SocketAddr::from((PHONE, 40000 + i)),
                SocketAddr::from((ME, PORT)),
            );
            open.push(place.await.expect("a place"));
        }
        let over_v6 = ask(
            SocketAddr::from((PHONE_V6, 41000)),
            SocketAddr::from((ME_V6, PORT)),
        );
        assert!(
            over_v6.await.is_none(),
            "one more than its share, over IPv6"
        );
        drop(open);
        tasks.iter().for_each(JoinHandle::abort);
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
        assert!(!folder.path().join(".hidden.partial").exists());
        assert_eq!(api.chunk("left.txt", 0).unwrap(), (b"kept".to_vec(), true));
        assert_eq!(api.chunk("left.txt", 4).unwrap(), (Vec::new(), true));
        for offset in [5, u64::MAX] {
            assert!(api.chunk("left.txt", offset).is_err(), "{offset}");
        }
        // The errors reach the system log, which other programs can read.
        std::fs::remove_file(folder.path().join("left.txt")).unwrap();
        for error in [
            api.chunk("left.txt", 0).unwrap_err(),
            api.taken("left.txt").unwrap_err(),
            api.taken("other.txt").unwrap_err(),
        ] {
            assert!(!error.contains(".txt"), "{error}");
        }
    }

    /// What a 1 GB file costs on its way from the inbox to the app, both ends in this process: each chunk read, put in
    /// base64 and encoded as an answer, as the engine does, then decoded and taken out of base64, as the app does.
    /// The system's own carrying of the messages between them is not in it.
    #[tokio::test]
    #[ignore = "a measurement: run alone, in the build being measured"]
    async fn taking_a_large_file() {
        use base64::Engine;
        use taillight_core::ipc::{self, Response};

        const SIZE: usize = 1 << 30;
        let folder = tempfile::tempdir().unwrap();
        let block = vec![0x5a_u8; 1 << 20];
        let mut file = std::fs::File::create(folder.path().join("big.bin")).unwrap();
        for _ in 0..SIZE / block.len() {
            std::io::Write::write_all(&mut file, &block).unwrap();
        }
        drop(file);
        let api = PeerApi::start(
            vec![IpAddr::from(ME)],
            PORT,
            folder.path().to_path_buf(),
            Arc::new(|_| None),
            |_| {},
        )
        .await
        .unwrap();
        let base64 = base64::engine::general_purpose::STANDARD;
        let (start, mut offset, mut messages) = (Instant::now(), 0u64, 0);
        loop {
            let (data, end) = api.chunk("big.bin", offset).unwrap();
            let answer = ipc::encode(&Response::FileChunk {
                data: base64.encode(data),
                end,
            });
            let Response::FileChunk { data, end } = ipc::decode(&answer).unwrap() else {
                unreachable!()
            };
            offset += base64.decode(data).unwrap().len() as u64;
            messages += 1;
            if end {
                break;
            }
        }
        let took = start.elapsed();
        assert_eq!(offset, SIZE as u64);
        eprintln!(
            "TAKE {} MiB in {messages} messages, {:.2} s: {:.0} MB/s",
            SIZE >> 20,
            took.as_secs_f64(),
            SIZE as f64 / took.as_secs_f64() / 1e6
        );
    }

    /// When the PeerAPI stops while a file comes, the sender hears it within a second, even when nothing answers what it
    /// sends after, as behind a firewall that drops what comes in: else it would wait for TCP's own timeout.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_sender_hears_at_once_that_files_are_no_longer_taken() {
        let folder = tempfile::tempdir().unwrap();
        let (api, mut stream, tasks) = phone_and_peerapi(folder.path()).await;
        let head =
            "PUT /v0/put/big.bin HTTP/1.1\r\nHost: peer\r\nContent-Length: 1073741824\r\n\r\n";
        stream.write_all(head.as_bytes()).await.unwrap();
        let chunk = vec![0x5a; 64 << 10];
        for _ in 0..4 {
            stream.write_all(&chunk).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let stopped = Instant::now();
        api.stop().await;
        // From now on, what the phone sends reaches nothing.
        drop(api);
        let heard = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Err(e) = stream.write_all(&chunk).await {
                    return e;
                }
            }
        })
        .await
        .expect("the sender heard nothing for 2 s");
        eprintln!("the sender heard \"{heard}\" after {:?}", stopped.elapsed());
        tasks.iter().for_each(JoinHandle::abort);
    }

    /// As [`a_sender_hears_at_once_that_files_are_no_longer_taken`], when the PeerAPI stops at once after the
    /// connection is open, before its listener may have taken it: the stack resets it then, and is still there to.
    /// Under load, the listener's task often hadn't run by then (#37's runs).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_sender_hears_at_once_also_before_its_connection_is_taken() {
        for round in 0..20 {
            let folder = tempfile::tempdir().unwrap();
            let (api, mut stream, tasks) = phone_and_peerapi(folder.path()).await;
            api.stop().await;
            drop(api);
            let chunk = vec![0x5a; 64 << 10];
            let heard = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if let Err(e) = stream.write_all(&chunk).await {
                        return e;
                    }
                }
            })
            .await;
            assert!(
                heard.is_ok(),
                "round {round}: the sender heard nothing for 2 s"
            );
            tasks.iter().for_each(JoinHandle::abort);
        }
    }

    /// What the stack sends tells which connections are live: from its answer to the first packet until its reset or
    /// its end, and no more than [`MOST_TRACKED`].
    #[test]
    fn the_live_connections_are_told_by_the_packets() {
        let live = watch::Sender::new(Live::new());
        let at = |port| SocketAddr::from((PHONE, port));
        track(&live, at(1), SYN_ACK);
        track(&live, at(2), SYN_ACK);
        // Data and its acknowledgement change nothing.
        track(&live, at(1), 0x18);
        assert_eq!(live.borrow().len(), 2);
        track(&live, at(1), RST);
        track(&live, at(2), FIN | 0x10);
        assert!(live.borrow().is_empty());
        for port in 0..=u16::try_from(MOST_TRACKED).unwrap() {
            track(&live, at(port), SYN_ACK);
        }
        assert_eq!(live.borrow().len(), MOST_TRACKED);
    }

    #[tokio::test]
    async fn files_are_unwanted_once_the_app_stops_asking() {
        let folder = tempfile::tempdir().unwrap();
        let ips = vec![IpAddr::from(ME)];
        let api = PeerApi::start(ips, PORT, folder.path().into(), Arc::new(|_| None), |_| {})
            .await
            .unwrap();
        assert!(!api.is_unwanted());
        api.wanted_long_ago();
        assert!(api.is_unwanted());
        api.wanted();
        assert!(!api.is_unwanted());
    }

    /// The app looks for files again after a wait for the tunnel's next change: that wait, and a little more for the
    /// look, must end before the tunnel stops taking files for want of the app.
    #[test]
    fn the_app_asks_again_before_files_are_no_longer_taken() {
        assert!(taillight_core::ipc::WAIT_FOR_CHANGE + Duration::from_secs(3) < WANTED_FOR);
    }

    #[test]
    fn only_tcp_for_the_peerapi_is_taken() {
        let mut v4 = vec![0u8; 40];
        v4[0] = 0x45;
        v4[9] = 6;
        v4[16..20].copy_from_slice(&ME);
        v4[22..24].copy_from_slice(&PORT.to_be_bytes());
        assert_eq!(tcp_ends(&v4).unwrap().1, SocketAddr::from((ME, PORT)));
        v4[9] = 17;
        assert_eq!(tcp_ends(&v4), None, "UDP");

        let mut v6 = vec![0u8; 60];
        v6[0] = 0x60;
        v6[6] = 6;
        let me6: std::net::Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        v6[24..40].copy_from_slice(&me6.octets());
        v6[42..44].copy_from_slice(&PORT.to_be_bytes());
        assert_eq!(tcp_ends(&v6).unwrap().1, SocketAddr::from((me6, PORT)));
        assert_eq!(tcp_ends(&[0x45, 0]), None, "too short");
    }

    #[test]
    fn files_never_fill_the_disk() {
        const GB: u64 = 1 << 30;
        assert_eq!(room((0, 500 * GB)), MOST_BYTES);
        assert_eq!(room((MOST_BYTES - GB, 500 * GB)), GB);
        assert_eq!(room((0, KEEP_FREE + GB)), GB);
        // A disk that is rather full still takes small files, but is never filled.
        assert_eq!(room((0, KEEP_FREE)), SMALL_BYTES);
        assert_eq!(room((SMALL_BYTES - 1024, 5 * GB)), 1024);
        assert_eq!(room((SMALL_BYTES, 5 * GB)), 0);
        assert_eq!(room((0, KEEP_FREE_OF_SMALL + 1024)), 1024);
        assert_eq!(room((0, KEEP_FREE_OF_SMALL)), 0);
        assert_eq!(room((MOST_BYTES + GB, 500 * GB)), 0);
        let folder = tempfile::tempdir().unwrap();
        std::fs::write(folder.path().join(".a.partial"), [0; 5]).unwrap();
        std::fs::write(folder.path().join("b"), [0; 7]).unwrap();
        let (used, free) = sizes(folder.path()).unwrap();
        assert_eq!(used, 12);
        assert!(free > 0);
    }
}
