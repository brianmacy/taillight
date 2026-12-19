//! Taildrop for Taillight (plan, phase 9): the PeerAPI server through which peers send files to this
//! Mac, and the client that sends files to a peer's PeerAPI, as Go's `feature/taildrop`. A file is
//! `PUT /v0/put/<path-escaped name>` with its bytes as the body. Partial files are not kept, so a
//! failed send starts again: `GET` on the same path answers that there is nothing to resume.

use std::{
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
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
};

/// The path every file is put under.
const PUT_PATH: &str = "/v0/put/";
/// How much of a file is read at a time when sending it.
const CHUNK: usize = 256 * 1024;

/// How many connections there may be at once from devices that may send, and from all others, who only
/// get to hear that they may not.
const CONNECTIONS: usize = 32;
const STRANGERS: usize = 4;
/// How long a sender may take over a request's head, and between two parts of a file.
const HEAD_WAIT: Duration = Duration::from_secs(15);
const BODY_WAIT: Duration = Duration::from_secs(60);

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
pub type Senders = dyn Fn(IpAddr) -> Option<String> + Send + Sync;
/// Told of each file that arrived.
pub type OnReceived = dyn Fn(Received) + Send + Sync;
/// Whether there is room for one more file.
pub type HasRoom = dyn Fn() -> bool + Send + Sync;

/// What the server needs for each request.
struct Server {
    folder: PathBuf,
    senders: Arc<Senders>,
    received: Arc<OnReceived>,
    has_room: Arc<HasRoom>,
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
    serve_from(accept, folder, senders, received, Arc::new(|| true))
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
    has_room: Arc<HasRoom>,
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
        has_room,
    });
    let (known, strangers) = (
        Arc::new(Semaphore::new(CONNECTIONS)),
        Arc::new(Semaphore::new(STRANGERS)),
    );
    loop {
        let (stream, peer) = accept().await?;
        let places = match (server.senders)(peer.ip()) {
            Some(_) => &known,
            None => &strangers,
        };
        // Dropping the stream closes the connection.
        let Ok(place) = places.clone().try_acquire_owned() else {
            continue;
        };
        let server = server.clone();
        tokio::spawn(async move {
            let _place = place;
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
            Method::PUT if !(self.has_room)() => answer(
                StatusCode::INSUFFICIENT_STORAGE,
                "too many files wait to be taken",
            ),
            Method::PUT => match self.take(&name, request.into_body()).await {
                Ok((path, bytes)) => {
                    (self.received)(Received {
                        path,
                        sender,
                        bytes,
                    });
                    answer(StatusCode::OK, "{}")
                }
                Err(e) => answer(StatusCode::INTERNAL_SERVER_ERROR, &e),
            },
            _ => answer(StatusCode::METHOD_NOT_ALLOWED, "only PUT"),
        }
    }

    /// Writes the body to a partial file and gives it its name once it is whole. A body that ends
    /// early drops the partial file.
    async fn take(&self, name: &str, mut body: Incoming) -> Result<(PathBuf, u64), String> {
        let partial = tempfile::Builder::new()
            .prefix(&format!(".{name}."))
            .suffix(taildrop::PARTIAL)
            .tempfile_in(&self.folder)
            .map_err(|e| format!("{}: {e}", self.folder.display()))?;
        let mut file = tokio::fs::File::from_std(partial.reopen().map_err(|e| e.to_string())?);
        let mut bytes = 0;
        loop {
            let frame = tokio::time::timeout(BODY_WAIT, body.frame())
                .await
                .map_err(|_| "the sender went quiet".to_string())?;
            let Some(frame) = frame else { break };
            let frame = frame.map_err(|e| format!("the sender stopped: {e}"))?;
            if let Ok(data) = frame.into_data() {
                file.write_all(&data).await.map_err(|e| e.to_string())?;
                bytes += data.len() as u64;
            }
        }
        file.sync_all().await.map_err(|e| e.to_string())?;
        // Another file may take the name meanwhile; then the next free one is tried.
        let mut partial = partial;
        loop {
            let path = taildrop::free_name(&self.folder, name);
            match partial.persist_noclobber(&path) {
                Ok(_) => return Ok((path, bytes)),
                Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => partial = e.file,
                Err(e) => return Err(format!("{}: {}", path.display(), e.error)),
            }
        }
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
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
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
    use std::sync::Mutex;

    use super::*;

    /// A server on 127.0.0.1 that lets `allowed` send, and what it received.
    async fn start(allowed: bool) -> (SocketAddr, tempfile::TempDir, Arc<Mutex<Vec<Received>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let senders: Arc<Senders> = Arc::new(move |_| allowed.then(|| "phone".to_string()));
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
            Arc::new(|_| Some("phone".to_string())),
            Arc::new(|_| panic!("nothing may arrive")),
            Arc::new(|| false),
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
