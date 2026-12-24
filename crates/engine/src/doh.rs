//! DNS over HTTPS (RFC 8484), for the tailnet's resolvers that are given as `https://` addresses.
//!
//! Queries go over one HTTP/2 connection per resolver, kept while it works. A resolver the tunnel's
//! routes carry, as all do while an exit node is on, is reached over a TCP/IP stack inside the tunnel;
//! any other from an ordinary socket, which macOS keeps out of the tunnel.

use crate::watched::Watched;
use std::{
    collections::{HashMap, HashSet},
    hash::{BuildHasher, RandomState},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU16, AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{
    Request, StatusCode, Uri,
    client::conn::http2::{self, SendRequest},
    header::{ACCEPT, CONTENT_TYPE},
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use taillight_core::dns::HttpsResolver;
use tokio::io::{AsyncRead, AsyncWrite};
use ts_netstack_smoltcp::netsock::{CreateSocket, TcpStream};

use crate::{
    dns::{MAX_MESSAGE, PORTS},
    lock,
    stack::{Stack, tcp_ends},
};

/// What both sides say a DNS message over HTTPS is.
const MEDIA_TYPE: &str = "application/dns-message";
/// The stack's buffer per connection.
const TCP_BUFFER: usize = 64 * 1024;
/// How long nothing at all may come over a kept connection while a query waits on it, before it is taken
/// for dead, as after the network went away under it.
const SILENCE: Duration = Duration::from_millis(1500);
/// How long one address of a resolver may take to connect before the next is tried.
const CONNECT_WAIT: Duration = Duration::from_secs(3);

/// How long the packets of a connection that ended are still taken: the stack gives up on closing it
/// after this time.
const CLOSING: Duration = Duration::from_secs(60);

type Client = SendRequest<Full<Bytes>>;

/// Why a query has no answer.
#[derive(Debug)]
enum Problem {
    /// The connection does not work: another one may.
    Connection(String),
    /// The resolver refused, or its answer is of no use: it would be on another connection too.
    Answer(String),
}

impl From<Problem> for String {
    fn from(problem: Problem) -> Self {
        match problem {
            Problem::Connection(message) | Problem::Answer(message) => message,
        }
    }
}

/// A connection to a resolver.
#[derive(Clone)]
struct Open {
    client: Client,
    /// The address it goes to, and how.
    ip: IpAddr,
    via: Via,
    /// How many answers came over it.
    answers: Arc<AtomicU64>,
}

impl Open {
    fn new(client: Client, ip: IpAddr, via: Via) -> Self {
        Self {
            client,
            ip,
            via,
            answers: Arc::default(),
        }
    }

    /// Whether it is open and goes the way it should now: not past an exit node that was turned on.
    fn is_good(&self, reach: &impl Fn(IpAddr) -> Via) -> bool {
        !self.client.is_closed() && reach(self.ip) == self.via
    }

    /// Whether both are the same connection.
    fn is(&self, other: &Open) -> bool {
        Arc::ptr_eq(&self.answers, &other.answers)
    }

    async fn ask(&self, resolver: &HttpsResolver, query: &[u8]) -> Result<Vec<u8>, Problem> {
        let reply = post(self.client.clone(), resolver, query).await;
        if !matches!(reply, Err(Problem::Connection(_))) {
            self.answers.fetch_add(1, Ordering::Relaxed);
        }
        reply
    }

    /// Asks, but waits no longer than `silence` if nothing comes over the connection meanwhile.
    async fn ask_unless_dead(
        &self,
        resolver: &HttpsResolver,
        query: &[u8],
        silence: Duration,
    ) -> Result<Vec<u8>, Problem> {
        let answers = self.answers.load(Ordering::Relaxed);
        let mut asked = pin!(self.ask(resolver, query));
        match tokio::time::timeout(silence, &mut asked).await {
            Ok(asked) => asked,
            Err(_) if self.answers.load(Ordering::Relaxed) == answers => {
                Err(Problem::Connection("nothing comes over it".into()))
            }
            // Others were answered: only this name takes long.
            Err(_) => asked.await,
        }
    }
}

/// A packet's way into the tunnel.
pub type Out = Arc<dyn Fn(Vec<u8>) + Send + Sync>;
/// The stack's connections, as `(resolver, this device)`.
type Flows = Arc<Watched<HashSet<(SocketAddr, SocketAddr)>>>;
/// The connection to one resolver; locked while connecting, so that queries share it.
type Slot = Arc<tokio::sync::Mutex<Option<Open>>>;

/// The addresses of a resolver, and how each is reached.
type Ways = Vec<(IpAddr, Via)>;

/// How a resolver is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Via {
    /// From an ordinary socket.
    Outside,
    /// Through the tunnel, from these addresses of this device.
    Tunnel(Ipv4Addr, Ipv6Addr),
}

/// The HTTPS connections to resolvers.
#[derive(Default)]
pub struct Doh {
    open: Mutex<HashMap<HttpsResolver, Slot>>,
    tunnel: Arc<Tunnel>,
}

impl Doh {
    /// A TCP connection to `to` through the tunnel, on the same stack as DNS over HTTPS, from one of this device's
    /// addresses `ours`: for a plain resolver asked over TCP. Its packets are the connection's while `Flow` lives.
    pub(crate) async fn connect_through_tunnel(
        &self,
        to: SocketAddr,
        ours: (Ipv4Addr, Ipv6Addr),
    ) -> Result<(TcpStream, Flow), String> {
        self.tunnel.connect(to, ours).await
    }
}

/// The resolver at an `https://` address; `None` if it is no such address.
pub fn resolver(url: &str, bootstrap: &[IpAddr]) -> Option<HttpsResolver> {
    let uri: Uri = url.parse().ok()?;
    if uri.scheme_str() != Some("https") {
        return None;
    }
    Some(HttpsResolver {
        host: uri.host()?.trim_matches(['[', ']']).to_ascii_lowercase(),
        port: uri.port_u16().unwrap_or(443),
        path: uri.path_and_query()?.to_string(),
        bootstrap: bootstrap.to_vec(),
    })
}

impl Doh {
    /// Sets the way into the tunnel. Only the first one counts.
    pub fn set_out(&self, out: Out) {
        let _ = self.tunnel.out.set(out);
    }

    /// Takes a packet of one of the stack's connections out of the packets for macOS. Returns whether
    /// it was one.
    pub fn take(&self, packet: &[u8]) -> bool {
        self.tunnel.take(packet)
    }

    /// Forgets every connection: what was under them changed, such as the exit node or the Mac's
    /// network, so that no query waits to find out.
    pub fn forget(&self) {
        lock(&self.open).clear();
    }

    /// Asks `resolver`, over the connection that is open, or else a new one to one of the addresses
    /// `find` gives. `reach` says how an address is reached now.
    pub async fn ask(
        &self,
        resolver: &HttpsResolver,
        query: &[u8],
        wait: Duration,
        reach: impl Fn(IpAddr) -> Via,
        find: impl Future<Output = Vec<IpAddr>>,
    ) -> Result<Vec<u8>, String> {
        let find = async {
            let mut ways: Ways = find.await.into_iter().map(|ip| (ip, reach(ip))).collect();
            // IPv6 may lead nowhere, on this network or past the exit node.
            ways.sort_by_key(|(ip, _)| ip.is_ipv6());
            ways
        };
        let connect = |ways| connect(self.tunnel.clone(), resolver.clone(), ways);
        self.ask_over(resolver, query, wait, &reach, find, connect)
            .await
    }

    /// [`Self::ask`], with `connect` to make a new connection by the ways `find` gives.
    async fn ask_over<C>(
        &self,
        resolver: &HttpsResolver,
        query: &[u8],
        wait: Duration,
        reach: &impl Fn(IpAddr) -> Via,
        find: impl Future<Output = Ways>,
        connect: impl FnOnce(Ways) -> C,
    ) -> Result<Vec<u8>, String>
    where
        C: Future<Output = Result<Open, String>> + Send + 'static,
    {
        let slot = lock(&self.open)
            .entry(resolver.clone())
            .or_default()
            .clone();
        let asked = tokio::time::timeout(wait, async {
            let kept = slot.lock().await.clone().filter(|o| o.is_good(reach));
            if let Some(kept) = kept {
                let silence = SILENCE.min(wait / 2);
                match kept.ask_unless_dead(resolver, query, silence).await {
                    Err(Problem::Connection(message)) => {
                        tracing::debug!(%message, "a DNS connection is given up");
                    }
                    asked => return Ok(asked?),
                }
                // Another query may have put a new one there.
                let mut slot = slot.lock().await;
                if slot.as_ref().is_some_and(|open| open.is(&kept)) {
                    *slot = None;
                }
            }
            let open = open(slot, reach, find, connect).await?;
            Ok(open.ask(resolver, query).await?)
        })
        .await;
        asked.unwrap_or_else(|_| Err("no answer in time".into()))
    }
}

/// The connection in `slot`, or a new one. Connecting goes on when the query gives up, so that on a slow
/// network the next one finds the connection.
async fn open<C>(
    slot: Slot,
    reach: &impl Fn(IpAddr) -> Via,
    find: impl Future<Output = Ways>,
    connect: impl FnOnce(Ways) -> C,
) -> Result<Open, String>
where
    C: Future<Output = Result<Open, String>> + Send + 'static,
{
    let mut slot = slot.lock_owned().await;
    if let Some(open) = slot.clone().filter(|o| o.is_good(reach)) {
        return Ok(open);
    }
    let connecting = connect(find.await);
    tokio::spawn(async move {
        let open = connecting.await?;
        *slot = Some(open.clone());
        Ok(open)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Connects to `resolver` at the first of its addresses that takes it, each reached as given.
async fn connect(tunnel: Arc<Tunnel>, resolver: HttpsResolver, ways: Ways) -> Result<Open, String> {
    let mut problem = "its address is not known".to_string();
    for (ip, via) in ways {
        let to = SocketAddr::new(ip, resolver.port);
        let connecting = async {
            match via {
                Via::Outside => {
                    let stream = tokio::net::TcpStream::connect(to)
                        .await
                        .map_err(|e| e.to_string())?;
                    secure(&resolver, stream, None).await
                }
                Via::Tunnel(v4, v6) => {
                    let (stream, flow) = tunnel.connect(to, (v4, v6)).await?;
                    secure(&resolver, stream, Some(flow)).await
                }
            }
        };
        match tokio::time::timeout(CONNECT_WAIT, connecting).await {
            Ok(Ok(client)) => return Ok(Open::new(client, ip, via)),
            Ok(Err(message)) => problem = message,
            Err(_) => problem = format!("{to} does not answer"),
        }
        tracing::debug!(%to, %problem, "a resolver did not connect");
    }
    Err(problem)
}

/// This device's addresses.
type Ours = (Ipv4Addr, Ipv6Addr);

/// TCP connections through the tunnel.
struct Tunnel {
    out: OnceLock<Out>,
    /// This device's addresses, and the stack on them.
    stack: tokio::sync::Mutex<Option<(Ours, Arc<Stack>)>>,
    /// The running stack, for the packets that arrive.
    running: Mutex<Option<Arc<Stack>>>,
    flows: Flows,
    next_port: AtomicU16,
    /// How long a flow's packets are still taken once its connection is dropped: [`CLOSING`], shorter in tests.
    closing: Duration,
}

impl Default for Tunnel {
    fn default() -> Self {
        Self {
            out: OnceLock::new(),
            stack: tokio::sync::Mutex::default(),
            running: Mutex::default(),
            flows: Flows::default(),
            // Not the same at each start: the exit node may still know the last one's connections.
            next_port: AtomicU16::new(RandomState::new().hash_one(0) as u16),
            closing: CLOSING,
        }
    }
}

/// A connection of the stack. Its packets are taken until a closing time after it is dropped, however it ends: the
/// stack can't close the connection without the other end's last packets.
pub(crate) struct Flow {
    flows: Flows,
    ends: (SocketAddr, SocketAddr),
    closing: Duration,
}

impl Drop for Flow {
    fn drop(&mut self) {
        let (flows, ends, closing) = (self.flows.clone(), self.ends, self.closing);
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(async move {
                    tokio::time::sleep(closing).await;
                    flows.with(|flows| flows.remove(&ends));
                });
            }
            // No runtime, so no stack left to close it.
            Err(_) => {
                flows.with(|flows| flows.remove(&ends));
            }
        }
    }
}

impl Tunnel {
    fn take(&self, packet: &[u8]) -> bool {
        if !self.flows.any() {
            return false;
        }
        let ours =
            tcp_ends(packet).is_some_and(|ends| self.flows.with(|flows| flows.contains(&ends)));
        if ours && let Some(stack) = lock(&self.running).as_ref() {
            stack.give(packet);
        }
        ours
    }

    /// Connects to `to` from one of this device's addresses `ours`.
    async fn connect(
        &self,
        to: SocketAddr,
        ours: (Ipv4Addr, Ipv6Addr),
    ) -> Result<(TcpStream, Flow), String> {
        let stack = self.stack(ours).await?;
        let span = PORTS.end() - PORTS.start() + 1;
        // A port whose last connection to `to` is still closing is passed over.
        let ends = self.flows.with(|flows| {
            (0..span).find_map(|_| {
                let port = PORTS.start() + self.next_port.fetch_add(1, Ordering::Relaxed) % span;
                let from = match to {
                    SocketAddr::V4(_) => SocketAddr::from((ours.0, port)),
                    SocketAddr::V6(_) => SocketAddr::from((ours.1, port)),
                };
                flows.insert((to, from)).then_some((to, from))
            })
        });
        let Some(ends) = ends else {
            return Err("every port to it is still closing".into());
        };
        let from = ends.1;
        let flow = Flow {
            flows: self.flows.clone(),
            ends,
            closing: self.closing,
        };
        let stream = stack
            .channel
            .tcp_connect(from, to)
            .await
            .map_err(|e| e.to_string())?;
        Ok((stream, flow))
    }

    /// The stack on this device's addresses `ours`, started if it is not running.
    async fn stack(&self, ours: (Ipv4Addr, Ipv6Addr)) -> Result<Arc<Stack>, String> {
        let mut current = self.stack.lock().await;
        if let Some((ips, stack)) = current.as_ref()
            && *ips == ours
            && stack.runs()
        {
            return Ok(stack.clone());
        }
        let out = self.out.get().ok_or("not connected yet")?.clone();
        let ips = [ours.0.into(), ours.1.into()];
        let stack = Arc::new(Stack::start(&ips, TCP_BUFFER, move |packet| out(packet)).await?);
        *lock(&self.running) = Some(stack.clone());
        *current = Some((ours, stack.clone()));
        Ok(stack)
    }
}

/// Makes `stream` an HTTP/2 connection over TLS, checked against the resolver's name.
async fn secure(
    resolver: &HttpsResolver,
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    flow: Option<Flow>,
) -> Result<Client, String> {
    let name = ts_tls_util::ServerName::try_from(resolver.host.clone())
        .map_err(|_| "its name is not valid")?;
    let stream = ts_tls_util::connect_alpn(name, stream, [b"h2".to_vec()])
        .await
        .map_err(|e| e.to_string())?;
    http2_over(stream, flow).await
}

async fn http2_over(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    flow: Option<Flow>,
) -> Result<Client, String> {
    let (client, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        if let Err(message) = connection.await {
            tracing::debug!(%message, "a DNS connection ended");
        }
        // The flow keeps taking the resolver's last packets for a while once dropped.
        drop(flow);
    });
    Ok(client)
}

/// Posts one query and gives its answer, with the query's id.
async fn post(
    mut client: Client,
    resolver: &HttpsResolver,
    query: &[u8],
) -> Result<Vec<u8>, Problem> {
    let connection = |e: hyper::Error| Problem::Connection(e.to_string());
    let answer = |message: String| Problem::Answer(message);
    let id = query
        .get(..2)
        .ok_or_else(|| answer("the query is too short".into()))?;
    // Over HTTPS the id is 0, so that answers can be cached; the connection tells queries apart.
    let mut body = query.to_vec();
    body[..2].fill(0);
    let host = if resolver.host.contains(':') {
        format!("[{}]", resolver.host)
    } else {
        resolver.host.clone()
    };
    let request = Request::post(format!("https://{host}:{}{}", resolver.port, resolver.path))
        .header(CONTENT_TYPE, MEDIA_TYPE)
        .header(ACCEPT, MEDIA_TYPE)
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| answer(e.to_string()))?;
    client.ready().await.map_err(connection)?;
    let response = client.send_request(request).await.map_err(connection)?;
    if response.status() != StatusCode::OK {
        return Err(answer(format!(
            "the resolver answered {}",
            response.status()
        )));
    }
    let mut reply = Limited::new(response.into_body(), MAX_MESSAGE)
        .collect()
        .await
        .map_err(|e| {
            if e.is::<LengthLimitError>() {
                answer(e.to_string())
            } else {
                Problem::Connection(e.to_string())
            }
        })?
        .to_bytes()
        .to_vec();
    if reply.len() < 12 {
        return Err(answer("the answer is too short".into()));
    }
    reply[..2].copy_from_slice(id);
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use hyper::{Response, body::Incoming, service::service_fn};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const QUERY: &[u8] = &[
        0x42, 0x43, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1,
    ];

    #[test]
    fn addresses_of_resolvers() {
        let named = resolver("https://DNS.example/abc123", &[]).unwrap();
        assert_eq!(
            (named.host.as_str(), named.port, named.path.as_str()),
            ("dns.example", 443, "/abc123")
        );
        let v6 = resolver("https://[2001:db8::1]:8443/dns-query", &[]).unwrap();
        assert_eq!((v6.host.as_str(), v6.port), ("2001:db8::1", 8443));
        assert_eq!(resolver("http://100.64.0.2:80/dns-query", &[]), None);
        assert_eq!(resolver("tls://dns.example", &[]), None);
    }

    /// A resolver over HTTP/2 that echoes the query as its answer, or refuses `/no`. An answer to
    /// `/slow` takes three seconds.
    async fn echo(request: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::http::Error> {
        let refused =
            request.uri().path() == "/no" || request.headers()[CONTENT_TYPE] != MEDIA_TYPE;
        if request.uri().path() == "/slow" {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        let body = request.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body[..2], [0, 0], "the id is 0 over HTTPS");
        Response::builder()
            .status(if refused { 403 } else { 200 })
            .body(Full::new(body))
    }

    /// A connection to a resolver that answers, or to one that went away and says nothing.
    async fn connection(answers: bool) -> Open {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            if answers {
                hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(theirs), service_fn(echo))
                    .await
            } else {
                std::future::pending().await
            }
        });
        let client = http2_over(ours, None).await.unwrap();
        Open::new(client, [192, 0, 2, 53].into(), Via::Outside)
    }

    fn at(path: &str) -> HttpsResolver {
        resolver(&format!("https://dns.example{path}"), &[]).unwrap()
    }

    /// The connections a test keeps, and how many more were made, each after `delay`.
    #[derive(Default)]
    struct Kept {
        doh: Doh,
        made: Arc<AtomicU64>,
        delay: Duration,
    }

    impl Kept {
        fn with(resolver: &HttpsResolver, open: Open) -> Self {
            let kept = Self::default();
            let slot = Arc::new(tokio::sync::Mutex::new(Some(open)));
            lock(&kept.doh.open).insert(resolver.clone(), slot);
            kept
        }

        async fn ask(&self, resolver: &HttpsResolver) -> Result<Vec<u8>, String> {
            let (made, delay) = (self.made.clone(), self.delay);
            let find = async { Ways::new() };
            let connect = |_| async move {
                made.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(delay).await;
                Ok(connection(true).await)
            };
            let wait = Duration::from_secs(5);
            self.doh
                .ask_over(resolver, QUERY, wait, &|_| Via::Outside, find, connect)
                .await
        }

        fn made(&self) -> u64 {
            self.made.load(Ordering::Relaxed)
        }
    }

    #[tokio::test]
    async fn a_query_is_posted_and_its_answer_has_its_id() {
        let open = connection(true).await;
        assert_eq!(open.ask(&at("/dns-query"), QUERY).await.unwrap(), QUERY);
        assert!(open.ask(&at("/no"), QUERY).await.is_err());
    }

    /// Queries that find the connection dead at the same time share one new connection.
    #[tokio::test(start_paused = true)]
    async fn a_dead_connection_is_replaced_once() {
        let resolver = at("/dns-query");
        let kept = Kept::with(&resolver, connection(false).await);
        let start = tokio::time::Instant::now();
        let asked = tokio::join!(
            kept.ask(&resolver),
            kept.ask(&resolver),
            kept.ask(&resolver)
        );
        assert_eq!(
            asked,
            (Ok(QUERY.into()), Ok(QUERY.into()), Ok(QUERY.into()))
        );
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(kept.made(), 1);
    }

    /// On a slow network the first query gives up, but the next finds the connection it began.
    #[tokio::test(start_paused = true)]
    async fn connecting_outlives_the_query() {
        let resolver = at("/dns-query");
        let kept = Kept {
            delay: Duration::from_secs(7),
            ..Kept::default()
        };
        assert!(kept.ask(&resolver).await.is_err());
        assert_eq!(kept.ask(&resolver).await, Ok(QUERY.into()));
        assert_eq!(kept.made(), 1);
    }

    /// A name that takes long, or a refusal, is not the connection's fault.
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_works_is_kept() {
        let resolver = at("/slow");
        let kept = Kept::with(&resolver, connection(true).await);
        let other = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let slot = lock(&kept.doh.open)[&resolver].clone();
            let open = slot.lock().await.clone().unwrap();
            open.ask(&at("/dns-query"), QUERY).await.unwrap()
        };
        assert_eq!(
            tokio::join!(kept.ask(&resolver), other),
            (Ok(QUERY.into()), QUERY.into())
        );
        assert_eq!(kept.made(), 0);

        let refusing = at("/no");
        let kept = Kept::with(&refusing, connection(true).await);
        assert!(kept.ask(&refusing).await.is_err());
        assert_eq!(kept.made(), 0);
    }

    /// After the exit node or the network changed no query waits on the old connection.
    #[tokio::test(start_paused = true)]
    async fn a_forgotten_connection_is_not_waited_on() {
        let resolver = at("/dns-query");
        let kept = Kept::with(&resolver, connection(false).await);
        kept.doh.forget();
        let start = tokio::time::Instant::now();
        assert_eq!(kept.ask(&resolver).await, Ok(QUERY.into()));
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    /// Two stacks, one of them the resolver behind the tunnel: the packets of the connections, over IPv4
    /// and IPv6 at once, and no others, are taken.
    #[tokio::test(flavor = "multi_thread")]
    async fn connections_through_the_tunnel_take_their_packets_only() {
        let ours = ("100.64.0.1".parse().unwrap(), "fd7a::1".parse().unwrap());
        let servers: [SocketAddr; 2] = [
            "192.0.2.53:443".parse().unwrap(),
            "[2001:db8::53]:443".parse().unwrap(),
        ];
        let tunnel = Arc::new(Tunnel {
            closing: Duration::from_millis(200),
            ..Tunnel::default()
        });
        assert!(
            tunnel.connect(servers[0], ours).await.is_err(),
            "there is no tunnel yet"
        );

        let back = tunnel.clone();
        let far = Arc::new(
            Stack::start(&servers.map(|s| s.ip()), TCP_BUFFER, move |packet| {
                assert!(back.take(&packet));
            })
            .await
            .unwrap(),
        );
        let to_far = far.clone();
        let out: Out = Arc::new(move |packet| to_far.give(&packet));
        assert!(tunnel.out.set(out).is_ok());
        for server in servers {
            let listener = far.channel.tcp_listen(server).await.unwrap();
            tokio::spawn(async move {
                let mut stream = listener.accept().await.unwrap();
                let mut word = [0; 5];
                while AsyncReadExt::read_exact(&mut stream, &mut word)
                    .await
                    .is_ok()
                {
                    AsyncWriteExt::write_all(&mut stream, &word).await.unwrap();
                }
            });
        }

        let connect = |to| tokio::time::timeout(Duration::from_secs(5), tunnel.connect(to, ours));
        let (mut v4, flow) = connect(servers[0]).await.unwrap().unwrap();
        let (mut v6, _flow) = connect(servers[1]).await.unwrap().unwrap();
        for stream in [&mut v6, &mut v4] {
            AsyncWriteExt::write_all(stream, b"hello").await.unwrap();
            let mut word = [0; 5];
            let read = AsyncReadExt::read_exact(stream, &mut word);
            let read = tokio::time::timeout(Duration::from_secs(5), read).await;
            assert!(read.is_ok_and(|read| read.is_ok()));
            assert_eq!(&word, b"hello");
        }

        // The same resolver's packets to another port are macOS's.
        let mut other = vec![0u8; 40];
        other[0] = 0x45;
        other[9] = 6;
        other[12..16].copy_from_slice(&[192, 0, 2, 53]);
        other[16..20].copy_from_slice(&[100, 64, 0, 1]);
        other[20..22].copy_from_slice(&443u16.to_be_bytes());
        other[22..24].copy_from_slice(&1u16.to_be_bytes());
        assert!(!tunnel.take(&other));
        other[22..24].copy_from_slice(&flow.ends.1.port().to_be_bytes());
        assert!(tunnel.take(&other));
        drop(flow);
        assert!(tunnel.take(&other), "still closing");
        tokio::time::sleep(tunnel.closing * 2).await;
        assert!(!tunnel.take(&other), "its connection is over");
    }
}
