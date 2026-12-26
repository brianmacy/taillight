//! Taildrop for Taillight (plan, phase 9): the PeerAPI server through which peers send files to this
//! Mac, and the client that sends files to a peer's PeerAPI, as Go's `feature/taildrop`. A file is
//! `PUT /v0/put/<path-escaped name>` with its bytes as the body. Partial files are not kept, so a
//! failed send starts again: `GET` on the same path answers that there is nothing to resume.

use std::{
    collections::HashMap,
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Frame, Incoming},
    header,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use taillight_core::taildrop;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::Instant,
};

/// The path every file is put under.
const PUT_PATH: &str = "/v0/put/";
/// How much of a file is read at a time when sending it.
const CHUNK: usize = 256 * 1024;

/// How many connections there may be at once from devices that may send, and from all others, who only
/// get to hear that they may not.
const CONNECTIONS: usize = 32;
const STRANGERS: usize = 4;
/// How many of the connections from devices that may send one device may have at once, so that none keeps
/// the others out.
pub const PER_SENDER: usize = 8;
/// How long a sender may take over a request's head.
const HEAD_WAIT: Duration = Duration::from_secs(15);
/// The slowest a file may come: this much in each stretch of this long, except the last. A sender that sends a byte
/// now and then would otherwise hold its connection for [`FILE_WAIT`].
const PACE_WAIT: Duration = Duration::from_secs(60);
const PACE_BYTES: u64 = 256 * 1024;
/// How much of a file is gathered before it is written.
const WRITE_BATCH: usize = 1 << 20;
/// How long a whole file may take.
const FILE_WAIT: Duration = Duration::from_secs(24 * 60 * 60);
/// How much is stored before the room is looked at again: other files and programs fill the disk meanwhile.
const ROOM_FOR: u64 = 64 << 20;
/// How much of what was written may not be in the file yet: what Tokio's file is still writing.
const IN_WRITING: u64 = 2 << 20;

/// A file that arrived whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// Where it is now.
    pub path: PathBuf,
    /// Who sent it.
    pub sender: String,
    /// Its size.
    pub bytes: u64,
}

/// The name of the device at an address, if it may send files to this Mac.
pub type Senders = dyn Fn(IpAddr) -> Option<Sender> + Send + Sync;

/// A device that may send files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sender {
    /// What tells it apart from every other device, such as its node key: its places are counted by it.
    pub key: String,
    /// Its name, for the user.
    pub name: String,
}
/// Told of each file that arrived.
pub type OnReceived = dyn Fn(Received) + Send + Sync;
/// How many more bytes may be stored now, or why no file may come at all.
pub type Room = dyn Fn() -> Result<u64, String> + Send + Sync;

/// What the server needs for each request.
struct Server {
    folder: PathBuf,
    senders: Arc<Senders>,
    received: Arc<OnReceived>,
    room: Arc<Room>,
    /// The room given to files still coming that isn't in their partial files yet: [`Room`] doesn't see it.
    reserved: Mutex<u64>,
}

/// The room a file holds, as part of [`Server::reserved`]; given back when it is dropped.
struct Held<'a> {
    reserved: &'a Mutex<u64>,
    holds: u64,
}

impl Held<'_> {
    /// Holds `holds` bytes from now on.
    fn set(&mut self, holds: u64) {
        let mut reserved = self
            .reserved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *reserved = (*reserved - self.holds) + holds;
        self.holds = holds;
    }

    /// Holds up to `most` bytes more, of what `room` says is free and no other file holds; returns how many. One step
    /// under the lock, so that files coming at once never get the same room.
    fn grow(&mut self, room: &Room, most: u64) -> Result<u64, String> {
        let mut reserved = self
            .reserved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let more = room()?.saturating_sub(*reserved).min(most);
        *reserved += more;
        self.holds += more;
        Ok(more)
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.set(0);
    }
}

/// Takes files on `listener` into `folder` until the task is dropped.
pub async fn serve(
    listener: TcpListener,
    folder: PathBuf,
    senders: Arc<Senders>,
    received: Arc<OnReceived>,
) -> std::io::Result<()> {
    let listener = Arc::new(listener);
    let accept = move || {
        let listener = listener.clone();
        async move { listener.accept().await.map_err(|e| e.to_string()) }
    };
    serve_from(accept, folder, senders, received, Arc::new(|| Ok(u64::MAX)))
        .await
        .map_err(std::io::Error::other)
}

/// Takes files into `folder` on the connections that `accept` gives, with each peer's address,
/// until it fails or the task is dropped: from a listener of a userspace network stack, so that no
/// socket of the OS listens.
pub async fn serve_from<S, F, A>(
    mut accept: F,
    folder: PathBuf,
    senders: Arc<Senders>,
    received: Arc<OnReceived>,
    room: Arc<Room>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnMut() -> A,
    A: Future<Output = Result<(S, SocketAddr), String>>,
{
    let server = Arc::new(Server {
        folder,
        senders,
        received,
        room,
        reserved: Mutex::new(0),
    });
    let (known, strangers) = (
        Arc::new(Semaphore::new(CONNECTIONS)),
        Arc::new(Semaphore::new(STRANGERS)),
    );
    // The places of each device that has a connection.
    let mut each: HashMap<String, Arc<Semaphore>> = HashMap::new();
    loop {
        let (stream, peer) = accept().await?;
        let (places, own) = match (server.senders)(peer.ip()) {
            Some(sender) => {
                each.retain(|_, places| places.available_permits() < PER_SENDER);
                let own = each
                    .entry(sender.key)
                    .or_insert_with(|| Arc::new(Semaphore::new(PER_SENDER)));
                (&known, Some(own.clone()))
            }
            None => (&strangers, None),
        };
        let own = own.map(Semaphore::try_acquire_owned).transpose();
        // Dropping the stream closes the connection.
        let (Ok(own), Ok(place)) = (own, places.clone().try_acquire_owned()) else {
            continue;
        };
        let server = server.clone();
        tokio::spawn(async move {
            let _places = (own, place);
            let service = service_fn(move |request| {
                let server = server.clone();
                async move { Ok::<_, Infallible>(server.handle(peer.ip(), request).await) }
            });
            // A sender that goes away mid-file ends the connection; the file is then not kept.
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEAD_WAIT)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

impl Server {
    async fn handle(&self, from: IpAddr, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let Some(escaped) = request.uri().path().strip_prefix(PUT_PATH) else {
            return answer(StatusCode::NOT_FOUND, "not found");
        };
        let Some(sender) = (self.senders)(from) else {
            return answer(StatusCode::FORBIDDEN, "Taildrop access denied");
        };
        let name = match unescape(escaped) {
            Some(name) => name,
            None => return answer(StatusCode::BAD_REQUEST, "the name is not valid UTF-8"),
        };
        if let Err(why) = taildrop::valid_name(&name) {
            return answer(StatusCode::BAD_REQUEST, why);
        }
        match *request.method() {
            // Nothing to resume: no partial file is kept.
            Method::GET => answer(StatusCode::OK, "[]"),
            Method::PUT => match self.take(&name, request.into_body()).await {
                Ok((path, bytes)) => {
                    (self.received)(Received {
                        path,
                        sender: sender.name,
                        bytes,
                    });
                    answer(StatusCode::OK, "{}")
                }
                Err(Refused::NoRoom(why)) => answer(StatusCode::INSUFFICIENT_STORAGE, &why),
                Err(Refused::Failed(e)) => answer(StatusCode::INTERNAL_SERVER_ERROR, &e),
            },
            _ => answer(StatusCode::METHOD_NOT_ALLOWED, "only PUT"),
        }
    }

    /// Writes the body to a partial file and gives it its name once it is whole. A body that ends
    /// early drops the partial file.
    async fn take(&self, name: &str, body: Incoming) -> Result<(PathBuf, u64), Refused> {
        // Before anything is stored, if the sender says how much it is.
        let announced = hyper::body::Body::size_hint(&body).lower();
        let free = {
            let reserved = self
                .reserved
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (self.room)()
                .map_err(Refused::NoRoom)?
                .saturating_sub(*reserved)
        };
        if announced > free {
            return Err(Refused::no_room());
        }
        tokio::time::timeout(FILE_WAIT, self.store(name, body))
            .await
            .map_err(|_| "the file took too long".to_string())?
    }

    async fn store(&self, name: &str, mut body: Incoming) -> Result<(PathBuf, u64), Refused> {
        let partial = tempfile::Builder::new()
            .prefix(&format!(".{name}."))
            .suffix(taildrop::PARTIAL)
            .tempfile_in(&self.folder)
            .map_err(|e| format!("{}: {e}", self.folder.display()))?;
        // Frames are a few KiB each: gathered into large writes, so that the disk is written once per WRITE_BATCH.
        let mut file = tokio::io::BufWriter::with_capacity(
            WRITE_BATCH,
            tokio::fs::File::from_std(partial.reopen().map_err(|e| e.to_string())?),
        );
        // Room is asked for as the file comes; what reached the file is in the room's count and is given back.
        let mut held = Held {
            reserved: &self.reserved,
            holds: 0,
        };
        let (mut bytes, mut granted) = (0u64, 0u64);
        let (mut pace_until, mut came) = (Instant::now() + PACE_WAIT, 0);
        loop {
            let Ok(frame) = tokio::time::timeout_at(pace_until, body.frame()).await else {
                if came < PACE_BYTES {
                    return Err("the sender is too slow".to_string().into());
                }
                (pace_until, came) = (Instant::now() + PACE_WAIT, 0);
                continue;
            };
            let Some(frame) = frame else { break };
            let frame = frame.map_err(|e| format!("the sender stopped: {e}"))?;
            if let Ok(data) = frame.into_data() {
                let length = data.len() as u64;
                if bytes + length > granted {
                    granted += held
                        .grow(self.room.as_ref(), ROOM_FOR)
                        .map_err(Refused::NoRoom)?;
                    if bytes + length > granted {
                        return Err(Refused::no_room());
                    }
                }
                let writing = Instant::now();
                file.write_all(&data).await.map_err(|e| e.to_string())?;
                // A slow disk here is not the sender's fault.
                pace_until += writing.elapsed();
                bytes += length;
                came += length;
                let in_file = (bytes - file.buffer().len() as u64).saturating_sub(IN_WRITING);
                held.set(granted - in_file);
            }
        }
        file.flush().await.map_err(|e| e.to_string())?;
        file.get_mut().sync_all().await.map_err(|e| e.to_string())?;
        // Another file may take the name meanwhile; then the next free one is tried.
        let mut partial = partial;
        loop {
            let path = taildrop::free_name(&self.folder, name);
            match partial.persist_noclobber(&path) {
                Ok(_) => return Ok((path, bytes)),
                Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => partial = e.file,
                Err(e) => return Err(format!("{}: {}", path.display(), e.error).into()),
            }
        }
    }
}

/// Why a file was not kept.
enum Refused {
    NoRoom(String),
    Failed(String),
}

impl Refused {
    fn no_room() -> Self {
        Self::NoRoom("there is not enough room for the file".into())
    }
}

impl From<String> for Refused {
    fn from(why: String) -> Self {
        Self::Failed(why)
    }
}

fn answer(status: StatusCode, text: &str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(text.to_owned())));
    *response.status_mut() = status;
    response
}

/// Sends `file` to the PeerAPI at `peer`, under its own name, and returns its size.
pub async fn send(peer: SocketAddr, file: &Path) -> Result<u64, String> {
    let name = file
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("{}: no name to send it under", file.display()))?;
    let opened = tokio::fs::File::open(file)
        .await
        .map_err(|e| format!("{}: {e}", file.display()))?;
    let size = opened
        .metadata()
        .await
        .map_err(|e| format!("{}: {e}", file.display()))?
        .len();

    let chunks = futures_util::stream::unfold(Some(opened), |opened| async move {
        let mut opened = opened?;
        let mut buffer = vec![0; CHUNK];
        match opened.read(&mut buffer).await {
            Ok(0) => None,
            Ok(n) => {
                buffer.truncate(n);
                Some((Ok(Frame::data(Bytes::from(buffer))), Some(opened)))
            }
            Err(e) => Some((Err(e), None)),
        }
    });
    let body = StreamBody::new(chunks);
    let request = Request::put(format!("{PUT_PATH}{}", escape(name)))
        .header(header::HOST, peer.to_string())
        .header(header::CONTENT_LENGTH, size)
        .body(body)
        .map_err(|e| e.to_string())?;

    let stream = TcpStream::connect(peer)
        .await
        .map_err(|e| format!("connecting to {peer}: {e}"))?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| format!("{peer}: {e}"))?;
    tokio::spawn(connection);
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| format!("sending to {peer}: {e}"))?;
    let status = response.status();
    if status.is_success() {
        return Ok(size);
    }
    let text = response
        .into_body()
        .collect()
        .await
        .map(|body| String::from_utf8_lossy(&body.to_bytes()).trim().to_owned())
        .unwrap_or_default();
    Err(format!("{peer} refused it: {status} {text}"))
}

/// A name with every byte but letters, digits and `-._~` percent-escaped.
fn escape(name: &str) -> String {
    name.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A percent-escaped name, if it is valid UTF-8 once unescaped.
fn unescape(escaped: &str) -> Option<String> {
    let bytes = escaped.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let digit = |at: usize| (*bytes.get(at)? as char).to_digit(16);
            out.push((digit(i + 1)? << 4 | digit(i + 2)?) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {

    use super::*;

    /// A server on 127.0.0.1 that lets `allowed` send, and what it received.
    async fn start(allowed: bool) -> (SocketAddr, tempfile::TempDir, Arc<Mutex<Vec<Received>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let senders: Arc<Senders> = Arc::new(move |_| allowed.then(|| phone("phone")));
        let received: Arc<OnReceived> = {
            let got = got.clone();
            Arc::new(move |file| got.lock().unwrap().push(file))
        };
        tokio::spawn(serve(listener, folder.path().to_owned(), senders, received));
        (address, folder, got)
    }

    #[tokio::test]
    async fn strangers_get_only_a_few_connections() {
        let (address, _folder, _) = start(false).await;
        let mut open = Vec::new();
        for _ in 0..STRANGERS {
            open.push(TcpStream::connect(address).await.unwrap());
        }
        // Once those are taken, the next is closed without a word.
        let mut one_more = TcpStream::connect(address).await.unwrap();
        let mut byte = [0];
        let read = tokio::time::timeout(Duration::from_secs(5), one_more.read(&mut byte)).await;
        assert_eq!(read.expect("it was closed").unwrap(), 0);
    }

    /// A server whose connections come from a channel, each with its sender's address, in a folder of its own.
    fn serve_streams() -> (
        tokio::sync::mpsc::UnboundedSender<(tokio::io::DuplexStream, SocketAddr)>,
        tempfile::TempDir,
    ) {
        let (connect, connections) = tokio::sync::mpsc::unbounded_channel();
        let connections = Arc::new(tokio::sync::Mutex::new(connections));
        let accept = move || {
            let connections = connections.clone();
            async move { connections.lock().await.recv().await.ok_or(String::new()) }
        };
        let folder = tempfile::tempdir().unwrap();
        tokio::spawn(serve_from(
            accept,
            folder.path().to_owned(),
            // Two devices of the same name, one on each kind of address: several addresses can be one sender, and
            // the key, not the name, tells them apart.
            Arc::new(|from| {
                Some(Sender {
                    key: if from.is_ipv6() { "key-a" } else { "key-b" }.into(),
                    name: "phone".into(),
                })
            }),
            Arc::new(|_| {}),
            Arc::new(|| Ok(u64::MAX)),
        ));
        (connect, folder)
    }

    /// Sends a file of `parts`, one every `gap`, and gives the answer and how long it took to come.
    async fn trickle(parts: usize, part: usize, gap: Duration) -> (String, Duration) {
        let (connect, _folder) = serve_streams();
        let (mut stream, theirs) = tokio::io::duplex(1 << 20);
        connect
            .send((theirs, "127.0.0.1:1".parse().unwrap()))
            .unwrap();
        let started = Instant::now();
        let head = format!(
            "PUT /v0/put/a.txt HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            parts * part
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let (mut read, mut write) = tokio::io::split(stream);
        let sending = async {
            for _ in 0..parts {
                tokio::time::sleep(gap).await;
                // It fails once the server has given up.
                if write.write_all(&vec![0; part]).await.is_err() {
                    break;
                }
            }
            std::future::pending::<()>().await;
        };
        let mut answer = vec![0; 512];
        let n = tokio::select! {
            n = read.read(&mut answer) => n.unwrap(),
            () = sending => unreachable!(),
        };
        let answer = String::from_utf8_lossy(&answer[..n]).into_owned();
        (answer, started.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn a_sender_that_trickles_loses_its_connection() {
        let (answer, took) = trickle(10_000, 1, Duration::from_secs(59)).await;
        assert!(answer.contains("too slow"), "{answer}");
        assert!(took <= PACE_WAIT + Duration::from_secs(1), "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_sender_that_keeps_the_pace_is_taken() {
        // Seven minutes, with the least there may be in each, in one part.
        let (answer, took) = trickle(8, PACE_BYTES as usize, Duration::from_secs(50)).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(took >= Duration::from_secs(400), "{took:?}");
    }

    #[tokio::test]
    async fn one_device_can_not_take_every_connection() {
        let (connect, _folder) = serve_streams();
        let ask = async |from: &str| {
            let (mut stream, theirs) = tokio::io::duplex(1024);
            connect.send((theirs, from.parse().unwrap())).unwrap();
            // The server may have closed it already.
            let _ = stream
                .write_all(b"GET /v0/put/a.txt HTTP/1.1\r\nHost: x\r\n\r\n")
                .await;
            let mut answer = vec![0; 512];
            let n = stream.read(&mut answer).await.unwrap();
            (n > 0).then_some(stream)
        };
        let mut open = Vec::new();
        for _ in 0..PER_SENDER {
            open.push(ask("127.0.0.1:1").await.expect("a place"));
        }
        assert!(
            ask("127.0.0.2:1").await.is_none(),
            "one more than its share"
        );
        assert!(ask("[::1]:1").await.is_some(), "another device");
        // A place is free again soon after a connection ends.
        open.pop();
        let again = async {
            while ask("127.0.0.1:1").await.is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), again)
            .await
            .expect("the place is free");
    }

    /// A sender that does not say how much it sends is stopped where the room ends, and nothing is kept.
    #[tokio::test]
    async fn a_file_larger_than_the_room_is_stopped() {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let accept = move || {
            let listener = listener.clone();
            async move { listener.accept().await.map_err(|e| e.to_string()) }
        };
        // From the last to the first: what is left when a file is announced, and as it is stored.
        let left = Mutex::new(vec![3, 1, 3, 3]);
        tokio::spawn(serve_from(
            accept,
            folder.path().to_owned(),
            Arc::new(|_| Some(phone("phone"))),
            Arc::new(|_| panic!("nothing may arrive")),
            Arc::new(move || Ok(left.lock().unwrap().pop().unwrap())),
        ));
        for request in [
            "Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n",
            "Content-Length: 4\r\n\r\nabcd",
        ] {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let request = format!("PUT /v0/put/a.txt HTTP/1.1\r\nHost: x\r\n{request}");
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut answer = vec![0; 512];
            let n = stream.read(&mut answer).await.unwrap();
            assert!(answer[..n].starts_with(b"HTTP/1.1 507"), "{request}");
            assert!(files(folder.path()).is_empty());
        }
    }

    #[tokio::test]
    async fn a_file_without_room_is_refused() {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let accept = move || {
            let listener = listener.clone();
            async move { listener.accept().await.map_err(|e| e.to_string()) }
        };
        tokio::spawn(serve_from(
            accept,
            folder.path().to_owned(),
            Arc::new(|_| Some(phone("phone"))),
            Arc::new(|_| panic!("nothing may arrive")),
            Arc::new(|| Err("too many files wait to be taken".into())),
        ));
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"PUT /v0/put/a.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\na")
            .await
            .unwrap();
        let mut answer = vec![0; 512];
        let n = stream.read(&mut answer).await.unwrap();
        assert!(answer[..n].starts_with(b"HTTP/1.1 507"));
        assert!(files(folder.path()).is_empty());
    }

    /// A sender whose key is its name.
    fn phone(name: &str) -> Sender {
        Sender {
            key: name.into(),
            name: name.into(),
        }
    }

    /// Two files that come at once can't both have the same room: the second gets only what the first left.
    #[tokio::test]
    async fn files_that_come_at_once_share_the_room() {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let accept = move || {
            let listener = listener.clone();
            async move { listener.accept().await.map_err(|e| e.to_string()) }
        };
        // 100 bytes of room, as nothing has reached the disk yet.
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = asked.clone();
        tokio::spawn(serve_from(
            accept,
            folder.path().to_owned(),
            Arc::new(|_| Some(phone("phone"))),
            Arc::new(|_| {}),
            Arc::new(move || {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(100)
            }),
        ));
        let start = |name: &'static str| async move {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let head = format!(
                "PUT /v0/put/{name} HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3c\r\n{}\r\n",
                "a".repeat(60)
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream
        };
        let answer = async |stream: &mut TcpStream| {
            let mut answer = vec![0; 512];
            let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut answer));
            let n = read.await.expect("no answer").unwrap();
            String::from_utf8_lossy(&answer[..n]).into_owned()
        };
        // The first file is under way once its 60 bytes were given room: it asked when it began and when they came.
        let mut first = start("first.txt").await;
        while asked.load(std::sync::atomic::Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut second = start("second.txt").await;
        let refused = answer(&mut second).await;
        assert!(refused.starts_with("HTTP/1.1 507"), "{refused}");
        // One that says it is 60 bytes is refused before it sends them.
        let mut announced = TcpStream::connect(address).await.unwrap();
        announced
            .write_all(b"PUT /v0/put/third.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 60\r\n\r\n")
            .await
            .unwrap();
        let refused = answer(&mut announced).await;
        assert!(refused.starts_with("HTTP/1.1 507"), "{refused}");
        first.write_all(b"0\r\n\r\n").await.unwrap();
        let taken = answer(&mut first).await;
        assert!(taken.starts_with("HTTP/1.1 200"), "{taken}");
    }

    /// Files that come at once on several threads, each asking for room while the others do, still get only the room
    /// there is: one of them, and the others are refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn files_that_ask_for_room_together_never_get_the_same() {
        const FILES: usize = 4;
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let accept = move || {
            let listener = listener.clone();
            async move { listener.accept().await.map_err(|e| e.to_string()) }
        };
        // Slow to say, so that the files would all be inside it together.
        let room = || {
            std::thread::sleep(Duration::from_millis(200));
            Ok(100)
        };
        tokio::spawn(serve_from(
            accept,
            folder.path().to_owned(),
            Arc::new(|_| Some(phone("phone"))),
            Arc::new(|_| {}),
            Arc::new(room),
        ));
        async fn one(address: SocketAddr, i: usize) -> Option<String> {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let head = format!(
                "PUT /v0/put/{i}.txt HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3c\r\n{}\r\n",
                "a".repeat(60)
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            let mut answer = vec![0; 512];
            let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut answer)).await;
            // The one that has room waits for the rest of its file.
            read.ok()
                .map(|n| String::from_utf8_lossy(&answer[..n.unwrap()]).into_owned())
        }
        let tasks: Vec<_> = (0..FILES).map(|i| tokio::spawn(one(address, i))).collect();
        let mut answers = Vec::new();
        for task in tasks {
            answers.push(task.await.unwrap());
        }
        let refused = answers
            .iter()
            .flatten()
            .filter(|a| a.starts_with("HTTP/1.1 507"))
            .count();
        assert_eq!(refused, FILES - 1, "{answers:?}");
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn names_are_escaped_and_back() {
        for name in ["a b (1).txt", "Grüße.pdf", "100%.txt"] {
            assert_eq!(unescape(&escape(name)).as_deref(), Some(name));
        }
        assert_eq!(escape("a b"), "a%20b");
        assert_eq!(unescape("%FF"), None);
        assert_eq!(unescape("%4"), None);
        assert_eq!(unescape("%+F"), None);
    }

    #[tokio::test]
    async fn a_file_arrives_whole_under_a_free_name() {
        let (address, folder, got) = start(true).await;
        let source = tempfile::tempdir().unwrap();
        let file = source.path().join("photo one.jpg");
        let content: Vec<u8> = (0..CHUNK * 3 + 17).map(|i| i as u8).collect();
        std::fs::write(&file, &content).unwrap();

        for _ in 0..2 {
            assert_eq!(send(address, &file).await, Ok(content.len() as u64));
        }
        assert_eq!(files(folder.path()), ["photo one (1).jpg", "photo one.jpg"]);
        assert_eq!(
            std::fs::read(folder.path().join("photo one.jpg")).unwrap(),
            content
        );
        let got = got.lock().unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].sender, "phone");
        assert_eq!(got[0].bytes, content.len() as u64);
    }

    #[tokio::test]
    async fn a_refused_sender_gets_403() {
        let (address, folder, got) = start(false).await;
        let source = tempfile::tempdir().unwrap();
        let file = source.path().join("a.txt");
        std::fs::write(&file, "hello").unwrap();
        let error = send(address, &file).await.unwrap_err();
        assert!(error.contains("403"), "{error}");
        assert!(files(folder.path()).is_empty());
        assert!(got.lock().unwrap().is_empty());
    }

    /// Requests as a peer writes them, which `send` would not.
    async fn raw(address: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = vec![0; 1024];
        let n = stream.read(&mut answer).await.unwrap();
        String::from_utf8_lossy(&answer[..n]).into_owned()
    }

    #[tokio::test]
    async fn bad_names_get_400_and_resume_finds_nothing() {
        let (address, folder, _) = start(true).await;
        for path in [
            "/v0/put/.hidden",
            "/v0/put/a%2Fb",
            "/v0/put/x.partial",
            "/v0/put/%FF",
        ] {
            let answer = raw(
                address,
                &format!("PUT {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"),
            )
            .await;
            assert!(answer.starts_with("HTTP/1.1 400"), "{path}: {answer}");
        }
        let answer = raw(address, "GET /v0/put/a.txt HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(
            answer.starts_with("HTTP/1.1 200") && answer.ends_with("[]"),
            "{answer}"
        );
        let answer = raw(address, "GET /v0/other HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
        assert!(files(folder.path()).is_empty());
    }

    #[tokio::test]
    async fn a_sender_that_drops_mid_file_leaves_no_file() {
        let (address, folder, got) = start(true).await;
        {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let head = "PUT /v0/put/big.bin HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\n";
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&[7; 1000]).await.unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            files(folder.path()).is_empty(),
            "{:?}",
            files(folder.path())
        );
        assert!(got.lock().unwrap().is_empty());
    }
}
