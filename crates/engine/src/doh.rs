//! DNS over HTTPS (RFC 8484), for the tailnet's resolvers that are given as `https://` addresses.
//!
//! Queries go over one HTTP/2 connection per resolver, kept while it works. A resolver the tunnel's
//! routes carry, as all do while an exit node is on, is reached over a TCP/IP stack inside the tunnel;
//! any other from an ordinary socket, which macOS keeps out of the tunnel.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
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

type Client = SendRequest<Full<Bytes>>;

/// A connection to a resolver.
#[derive(Clone)]
struct Open {
    client: Client,
    /// The address it goes to, and how.
    ip: IpAddr,
    via: Via,
}

impl Open {
    /// Whether it is open and goes the way it should now: not past an exit node that was turned on.
    fn is_good(&self, reach: &impl Fn(IpAddr) -> Via) -> bool {
        !self.client.is_closed() && reach(self.ip) == self.via
    }
}

/// A packet's way into the tunnel.
pub type Out = Arc<dyn Fn(Vec<u8>) + Send + Sync>;
/// The stack's connections, as `(resolver, this device)`.
type Flows = Arc<Mutex<HashSet<(SocketAddr, SocketAddr)>>>;

/// How a resolver is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Via {
    /// From an ordinary socket.
    Outside,
    /// Through the tunnel, from this address of this device.
    Tunnel(IpAddr),
}

/// The HTTPS connections to resolvers.
#[derive(Default)]
pub struct Doh {
    /// One per resolver; its lock is held while connecting, so that queries share a connection.
    open: Mutex<HashMap<HttpsResolver, Arc<tokio::sync::Mutex<Option<Open>>>>>,
    out: OnceLock<Out>,
    stack: tokio::sync::Mutex<Option<(IpAddr, Arc<Stack>)>>,
    /// The running stack, for the packets that arrive.
    running: Mutex<Option<Arc<Stack>>>,
    flows: Flows,
    next_port: AtomicU16,
}

/// A connection of the stack; its packets are taken until it is dropped.
struct Flow {
    flows: Flows,
    ends: (SocketAddr, SocketAddr),
}

impl Drop for Flow {
    fn drop(&mut self) {
        lock(&self.flows).remove(&self.ends);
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
        let _ = self.out.set(out);
    }

    /// Takes a packet of one of the stack's connections out of the packets for macOS. Returns whether
    /// it was one.
    pub fn take(&self, packet: &[u8]) -> bool {
        if lock(&self.flows).is_empty() {
            return false;
        }
        let ours = tcp_ends(packet).is_some_and(|ends| lock(&self.flows).contains(&ends));
        if ours && let Some(stack) = lock(&self.running).as_ref() {
            stack.give(packet);
        }
        ours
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
        let slot = lock(&self.open)
            .entry(resolver.clone())
            .or_default()
            .clone();
        let asked = tokio::time::timeout(wait, async {
            let open = slot.lock().await.clone().filter(|o| o.is_good(&reach));
            if let Some(Open { client, .. }) = open {
                // The network may have changed under it: leave time for a new one.
                match tokio::time::timeout(wait / 2, post(client, resolver, query)).await {
                    Ok(Ok(reply)) => return Ok(reply),
                    Ok(Err(message)) => {
                        tracing::debug!(%message, "a DNS connection is given up");
                    }
                    Err(_) => tracing::debug!("a DNS connection that does not answer is given up"),
                }
                *slot.lock().await = None;
            }
            let client = {
                let mut slot = slot.lock().await;
                match slot.clone().filter(|o| o.is_good(&reach)) {
                    Some(open) => open.client,
                    None => {
                        let open = self.connect(resolver, find.await, &reach).await?;
                        slot.insert(open).client.clone()
                    }
                }
            };
            post(client, resolver, query).await
        })
        .await;
        asked.unwrap_or_else(|_| Err("no answer in time".into()))
    }

    /// Connects to the first of `addresses` that takes it.
    async fn connect(
        &self,
        resolver: &HttpsResolver,
        addresses: Vec<IpAddr>,
        reach: &impl Fn(IpAddr) -> Via,
    ) -> Result<Open, String> {
        let mut problem = "its address is not known".to_string();
        for ip in addresses {
            let via = reach(ip);
            let to = SocketAddr::new(ip, resolver.port);
            let connected = match via {
                Via::Outside => match tokio::net::TcpStream::connect(to).await {
                    Ok(stream) => secure(resolver, stream, None).await,
                    Err(e) => Err(e.to_string()),
                },
                Via::Tunnel(ours) => self.connect_through_tunnel(resolver, to, ours).await,
            };
            match connected {
                Ok(client) => return Ok(Open { client, ip, via }),
                Err(message) => problem = message,
            }
        }
        Err(problem)
    }

    async fn connect_through_tunnel(
        &self,
        resolver: &HttpsResolver,
        to: SocketAddr,
        ours: IpAddr,
    ) -> Result<Client, String> {
        let (stream, flow) = self.flow(to, ours).await?;
        secure(resolver, stream, Some(flow)).await
    }

    /// A TCP connection through the tunnel.
    async fn flow(&self, to: SocketAddr, ours: IpAddr) -> Result<(TcpStream, Flow), String> {
        let stack = self.stack(ours).await?;
        let span = PORTS.end() - PORTS.start() + 1;
        let port = PORTS.start() + self.next_port.fetch_add(1, Ordering::Relaxed) % span;
        let from = SocketAddr::new(ours, port);
        let flow = Flow {
            flows: self.flows.clone(),
            ends: (to, from),
        };
        lock(&self.flows).insert(flow.ends);
        let stream = stack
            .channel
            .tcp_connect(from, to)
            .await
            .map_err(|e| e.to_string())?;
        Ok((stream, flow))
    }

    /// The stack on this device's address `ours`, started if it is not running.
    async fn stack(&self, ours: IpAddr) -> Result<Arc<Stack>, String> {
        let mut current = self.stack.lock().await;
        if let Some((ip, stack)) = current.as_ref()
            && *ip == ours
        {
            return Ok(stack.clone());
        }
        let out = self.out.get().ok_or("not connected yet")?.clone();
        let stack = Arc::new(Stack::start(&[ours], TCP_BUFFER, move |packet| out(packet)).await?);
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
        drop(flow);
    });
    Ok(client)
}

/// Posts one query and gives its answer, with the query's id.
async fn post(
    mut client: Client,
    resolver: &HttpsResolver,
    query: &[u8],
) -> Result<Vec<u8>, String> {
    let id = query.get(..2).ok_or("the query is too short")?;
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
        .map_err(|e| e.to_string())?;
    client.ready().await.map_err(|e| e.to_string())?;
    let answer = client
        .send_request(request)
        .await
        .map_err(|e| e.to_string())?;
    if answer.status() != StatusCode::OK {
        return Err(format!("the resolver answered {}", answer.status()));
    }
    let mut reply = Limited::new(answer.into_body(), MAX_MESSAGE)
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes()
        .to_vec();
    if reply.len() < 12 {
        return Err("the answer is too short".into());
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

    /// A resolver over HTTP/2 that echoes the query as its answer, or refuses `/no`.
    async fn echo(request: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::http::Error> {
        let refused =
            request.uri().path() == "/no" || request.headers()[CONTENT_TYPE] != MEDIA_TYPE;
        let body = request.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body[..2], [0, 0], "the id is 0 over HTTPS");
        Response::builder()
            .status(if refused { 403 } else { 200 })
            .body(Full::new(body))
    }

    #[tokio::test]
    async fn a_query_is_posted_and_its_answer_has_its_id() {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        tokio::spawn(
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(theirs), service_fn(echo)),
        );
        let client = http2_over(ours, None).await.unwrap();
        let good = resolver("https://dns.example/dns-query", &[]).unwrap();
        assert_eq!(post(client.clone(), &good, QUERY).await.unwrap(), QUERY);
        let refusing = resolver("https://dns.example/no", &[]).unwrap();
        assert!(post(client, &refusing, QUERY).await.is_err());
    }

    /// Two stacks, one of them the resolver behind the tunnel: the packets of the connection, and no
    /// others, are taken.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_through_the_tunnel_takes_its_packets_only() {
        let ours: IpAddr = "100.64.0.1".parse().unwrap();
        let server: SocketAddr = "192.0.2.53:443".parse().unwrap();
        let doh = Arc::new(Doh::default());
        assert!(
            doh.flow(server, ours).await.is_err(),
            "there is no tunnel yet"
        );

        let back = doh.clone();
        let far = Arc::new(
            Stack::start(&[server.ip()], TCP_BUFFER, move |packet| {
                assert!(back.take(&packet));
            })
            .await
            .unwrap(),
        );
        let listener = far.channel.tcp_listen(server).await.unwrap();
        let to_far = far.clone();
        doh.set_out(Arc::new(move |packet| to_far.give(&packet)));
        tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            let mut word = [0; 5];
            AsyncReadExt::read_exact(&mut stream, &mut word)
                .await
                .unwrap();
            AsyncWriteExt::write_all(&mut stream, &word).await.unwrap();
            std::future::pending::<()>().await;
        });

        let (mut stream, flow) =
            tokio::time::timeout(Duration::from_secs(5), doh.flow(server, ours))
                .await
                .unwrap()
                .unwrap();
        AsyncWriteExt::write_all(&mut stream, b"hello")
            .await
            .unwrap();
        let mut word = [0; 5];
        AsyncReadExt::read_exact(&mut stream, &mut word)
            .await
            .unwrap();
        assert_eq!(&word, b"hello");

        // The same resolver's packets to another port are macOS's.
        let mut other = vec![0u8; 40];
        other[0] = 0x45;
        other[9] = 6;
        other[12..16].copy_from_slice(&[192, 0, 2, 53]);
        other[16..20].copy_from_slice(&[100, 64, 0, 1]);
        other[20..22].copy_from_slice(&443u16.to_be_bytes());
        other[22..24].copy_from_slice(&(flow.ends.1.port() + 1).to_be_bytes());
        assert!(!doh.take(&other));
        other[22..24].copy_from_slice(&flow.ends.1.port().to_be_bytes());
        assert!(doh.take(&other));
        drop(flow);
        assert!(!doh.take(&other), "its connection is over");
    }
}
