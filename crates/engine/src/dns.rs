//! DNS in the engine: queries macOS sends to MagicDNS's addresses are answered here, and those for
//! other names are forwarded. See docs/plan.md, phase 5.
//!
//! A resolver the tunnel's routes carry (a tailnet or subnet address, or anything while an exit
//! node is on) is asked with packets from this device's tailnet address, sent into the fork; its
//! answer is taken out of the packets for macOS by port. Any other resolver is asked from an
//! ordinary socket, which macOS keeps out of the tunnel. Resolvers over HTTPS: see `doh`.

use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    ops::RangeInclusive,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering},
    },
    time::{Duration, Instant},
};

use futures_util::{StreamExt, stream::FuturesUnordered};

use taillight_core::{
    dns::{HttpsResolver, MAGIC_DNS_V4, MAGIC_DNS_V6, PORT, Resolver, TailnetDns, Upstream},
    magic_dns::{self, Answer, Records},
    routes::Routes,
    udp,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UdpSocket,
    sync::{Semaphore, oneshot},
};

use crate::{
    doh::{Doh, Via},
    lock,
    watched::Watched,
};

/// How long a forwarded query may take in all, across its resolvers.
const TIMEOUT: Duration = Duration::from_secs(5);
/// The least time each resolver is given, when one is asked on its own.
const MIN_PER_RESOLVER: Duration = Duration::from_secs(1);
/// How long a resolver has before the next of the same route is asked as well; the first answer is taken.
const STAGGER: Duration = Duration::from_millis(200);
/// A query through the tunnel is sent again this often while no answer comes: a lost packet costs a second, not the
/// whole [`TIMEOUT`], when a route has a single resolver.
const RESEND: Duration = Duration::from_secs(1);
/// How long a resolver that didn't answer is asked after the others of its route.
const FAILING_FOR: Duration = Duration::from_secs(60);
/// The most forwarded queries at once; more are answered SERVFAIL at once.
const MAX_IN_FLIGHT: usize = 256;
/// The most of them that may wait on one route's resolvers: one that never answers leaves room for the others (#38).
/// Apps whose queries go the same route as a flood still wait behind it, and that is accepted (#40): the queries all
/// come from this Mac's own processes, from its own address, so nothing tells the flood from the others on its route.
const MAX_PER_ROUTE: usize = MAX_IN_FLIGHT / 2;
/// The source ports of queries sent through the tunnel: below macOS's ephemeral ports, so they
/// never meet a flow of its own.
pub(crate) const PORTS: RangeInclusive<u16> = 40000..=49151;
/// The largest DNS message over UDP.
pub(crate) const MAX_MESSAGE: usize = 65535;

/// What DNS answers with; the engine replaces it at each refresh.
#[derive(Debug, Clone, Default)]
pub struct View {
    /// MagicDNS's names.
    pub records: Records,
    /// The tailnet's DNS settings.
    pub tailnet: TailnetDns,
    /// Whether an exit node is set.
    pub exit_node: bool,
    /// Where names go while an exit node is on and the tailnet names no resolvers.
    pub exit_node_resolvers: Vec<Resolver>,
    /// The tunnel's routes: which resolvers are asked through it.
    pub routes: Routes,
    /// This device's tailnet addresses, once signed in.
    pub addresses: Option<(Ipv4Addr, Ipv6Addr)>,
    /// The addresses of peers that Tailnet Lock lets reach only the PeerAPI: no resolver there is asked, as none of
    /// them is an exit node.
    pub peerapi_only: Vec<IpAddr>,
    /// The Mac's default resolvers, as [`crate::Os::default_resolvers`] gave them, and their service's interface: they
    /// are asked from a socket bound to it (#48).
    pub bound: Option<Bound>,
}

impl View {
    /// The interface `resolver` is asked on, if it is one of [`Self::bound`]'s.
    fn interface_of(&self, resolver: SocketAddr) -> Option<NonZeroU32> {
        self.bound
            .as_ref()
            .filter(|bound| bound.resolvers.contains(&resolver))
            .map(|bound| bound.interface)
    }
}

/// Resolvers asked only on one interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    /// The interface's index.
    pub interface: NonZeroU32,
    /// The resolvers.
    pub resolvers: Vec<SocketAddr>,
}

/// The resolvers of `route` that aren't on a peer in `peerapi_only`; a DoH resolver keeps only its other bootstrap
/// addresses, and is left out if the tailnet gave only such ones.
fn usable(route: &[Resolver], peerapi_only: &[IpAddr]) -> Vec<Resolver> {
    let shut_out = |ip: &IpAddr| peerapi_only.contains(ip);
    route
        .iter()
        .filter_map(|resolver| match resolver {
            Resolver::Plain(at) => (!shut_out(&at.ip())).then(|| resolver.clone()),
            Resolver::Https(https) => {
                if https.host.parse::<IpAddr>().is_ok_and(|ip| shut_out(&ip)) {
                    return None;
                }
                let bootstrap: Vec<IpAddr> = https
                    .bootstrap
                    .iter()
                    .copied()
                    .filter(|ip| !shut_out(ip))
                    .collect();
                if bootstrap.is_empty() && !https.bootstrap.is_empty() {
                    return None;
                }
                Some(Resolver::Https(HttpsResolver {
                    bootstrap,
                    ..https.clone()
                }))
            }
        })
        .collect()
}

type Waiting = HashMap<u16, (SocketAddr, oneshot::Sender<Vec<u8>>)>;

/// A query's place among those in flight, given back when it is dropped.
struct Waits<'a> {
    dns: &'a Dns,
    route: Vec<Resolver>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        let mut per_route = lock(&self.dns.per_route);
        if let Some(at) = per_route.iter().position(|(r, _)| *r == self.route) {
            per_route[at].1 -= 1;
            if per_route[at].1 == 0 {
                per_route.swap_remove(at);
            }
        }
    }
}

/// The engine's DNS.
pub struct Dns {
    view: Mutex<Arc<View>>,
    waiting: Watched<Waiting>,
    next_port: AtomicU16,
    in_flight: Arc<Semaphore>,
    /// How many queries wait on each route's resolvers.
    per_route: Mutex<Vec<(Vec<Resolver>, usize)>>,
    /// Resolvers that didn't answer, and when: they are asked last for [`FAILING_FOR`].
    failing: Mutex<Vec<(Resolver, Instant)>>,
    /// The resolvers asked over HTTPS.
    pub(crate) doh: Doh,
}

/// Whether a datagram is a query to MagicDNS.
pub fn is_query(datagram: &udp::Datagram) -> bool {
    datagram.dst.port() == PORT && is_magic_dns(datagram.dst.ip())
}

/// Whether `address` is one of MagicDNS's.
pub fn is_magic_dns(address: IpAddr) -> bool {
    address == IpAddr::V4(MAGIC_DNS_V4) || address == IpAddr::V6(MAGIC_DNS_V6)
}

/// A port waited on; given back when dropped, also when the query is given up.
struct Claim<'a> {
    waiting: &'a Watched<Waiting>,
    port: u16,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.waiting.with(|waiting| waiting.remove(&self.port));
    }
}

fn reply_bytes(answer: Answer) -> Option<Vec<u8>> {
    match answer {
        Answer::Reply(bytes) => Some(bytes),
        Answer::Forward(_) | Answer::Drop => None,
    }
}

/// Whether `reply` answers `query`: the same id.
fn answers(reply: &[u8], query: &[u8]) -> bool {
    reply.len() >= 12 && query.len() >= 2 && reply[..2] == query[..2]
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            view: Mutex::default(),
            waiting: Watched::default(),
            next_port: AtomicU16::new(*PORTS.start()),
            in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            per_route: Mutex::default(),
            failing: Mutex::default(),
            doh: Doh::default(),
        }
    }
}

impl Dns {
    /// Replaces what DNS answers with.
    pub fn set_view(&self, view: View) {
        *lock(&self.view) = Arc::new(view);
    }

    /// Answers with `tailnet` from now on, the rest of the view as it is: before macOS is given an exit node's
    /// default routes, so that the `ts.net` route to the Mac's resolvers is gone first (#46).
    pub fn set_tailnet(&self, tailnet: TailnetDns) {
        let mut view = lock(&self.view);
        let mut next = View::clone(&view);
        next.tailnet = tailnet;
        *view = Arc::new(next);
    }

    /// Takes a resolver's answer to a query sent through the tunnel out of the packets for macOS.
    /// Returns whether it was one.
    pub fn take_reply(&self, packet: &[u8]) -> bool {
        if !self.waiting.any() {
            return false;
        }
        let Some(datagram) = udp::parse(packet) else {
            return false;
        };
        let port = datagram.dst.port();
        self.waiting.with(|waiting| {
            if !matches!(waiting.get(&port), Some((resolver, _)) if *resolver == datagram.src) {
                return false;
            }
            if let Some((_, reply)) = waiting.remove(&port) {
                let _ = reply.send(datagram.payload.to_vec());
            }
            true
        })
    }

    /// Answers a query macOS sent from `client` to `server` (one of MagicDNS's addresses). Returns
    /// the reply packet, if there is one. `send` puts a packet into the tunnel.
    pub async fn query(
        &self,
        send: &(dyn Fn(Vec<u8>) -> Result<(), String> + Sync),
        client: SocketAddr,
        server: SocketAddr,
        query: &[u8],
    ) -> Option<Vec<u8>> {
        let reply = self.answer(send, query, false).await?;
        let reply = magic_dns::fit_for_udp(reply, query, client.is_ipv6());
        udp::build(server, client, &reply)
    }

    /// Answers a query to MagicDNS, over UDP or, if `over_tcp`, TCP: the reply's bytes, if there is one. A query asked
    /// over TCP is forwarded over TCP to a plain resolver, as one that had its answer cut off is.
    pub async fn answer(
        &self,
        send: &(dyn Fn(Vec<u8>) -> Result<(), String> + Sync),
        query: &[u8],
        over_tcp: bool,
    ) -> Option<Vec<u8>> {
        let view = lock(&self.view).clone();
        let reply = match magic_dns::answer(&view.records, query) {
            Answer::Reply(bytes) => bytes,
            Answer::Drop => return None,
            Answer::Forward(name) => {
                let upstream = if view.tailnet.is_resolvers_name(&name) {
                    Upstream::Resolvers(&view.exit_node_resolvers)
                } else {
                    view.tailnet
                        .upstream(&name, view.exit_node, &view.exit_node_resolvers)
                };
                let forwarded = match upstream {
                    Upstream::Resolvers(route) => {
                        let resolvers = &usable(route, &view.peerapi_only)[..];
                        if resolvers.is_empty() {
                            return reply_bytes(magic_dns::failure(query));
                        }
                        // Only forwarded queries wait on resolvers, so only they count: the tailnet's own names are
                        // answered while a resolver that doesn't is asked too often, and so are other routes'.
                        let Some(_waits) = self.wait_on(resolvers) else {
                            tracing::warn!(
                                "too many DNS queries at once; one was answered SERVFAIL"
                            );
                            return reply_bytes(magic_dns::failure(query));
                        };
                        self.forward(&view, resolvers, query, send, over_tcp).await
                    }
                    Upstream::Nowhere => None,
                };
                match forwarded {
                    Some(bytes) => bytes,
                    None => reply_bytes(magic_dns::failure(query))?,
                }
            }
        };
        Some(reply)
    }

    /// A place among the queries in flight for one to `route`, if there is room for it in all and in that route's share.
    fn wait_on(&self, route: &[Resolver]) -> Option<Waits<'_>> {
        let permit = self.in_flight.clone().try_acquire_owned().ok()?;
        let mut per_route = lock(&self.per_route);
        match per_route.iter_mut().find(|(r, _)| r == route) {
            Some((_, count)) if *count >= MAX_PER_ROUTE => return None,
            Some((_, count)) => *count += 1,
            None => per_route.push((route.to_vec(), 1)),
        }
        Some(Waits {
            dns: self,
            route: route.to_vec(),
            _permit: permit,
        })
    }

    /// Asks `resolver`, through the tunnel, for the root's name servers: the probe through the exit node
    /// (ADR 0007). Returns `None` if the probe can't be sent through the tunnel, such as when the
    /// resolver is on the bypass list, so it says nothing about the exit node.
    pub async fn probe(
        &self,
        send: &(dyn Fn(Vec<u8>) -> Result<(), String> + Sync),
        resolver: SocketAddr,
        wait: Duration,
    ) -> Option<bool> {
        let view = lock(&self.view).clone();
        if view.addresses.is_none() || !view.routes.carries(resolver.ip()) {
            return None;
        }
        let query = root_query(self.next_port.load(Ordering::Relaxed));
        let asked = self
            .ask_through_tunnel(&view, resolver, &query, send, wait)
            .await;
        Some(matches!(asked, Ok(reply) if answers(&reply, &query)))
    }

    /// Asks the resolvers of one route, the same route's only, so that a name never goes where it isn't meant to:
    /// the first, then the next after [`STAGGER`] or as soon as one fails, without giving up on those asked before;
    /// the first answer is taken. Those that recently didn't answer are asked last. All within [`TIMEOUT`].
    async fn forward(
        &self,
        view: &View,
        resolvers: &[Resolver],
        query: &[u8],
        send: &(dyn Fn(Vec<u8>) -> Result<(), String> + Sync),
        over_tcp: bool,
    ) -> Option<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + TIMEOUT;
        let order = self.in_order(resolvers);
        let mut waiting_for = vec![false; order.len()];
        let mut asking = FuturesUnordered::new();
        let mut next = 0;
        loop {
            if let Some(&resolver) = order.get(next) {
                waiting_for[next] = true;
                let i = next;
                asking.push(
                    async move { (i, self.ask(view, resolver, query, send, over_tcp).await) },
                );
                next += 1;
            }
            let until = if next < order.len() {
                deadline.min(tokio::time::Instant::now() + STAGGER)
            } else {
                deadline
            };
            let finished = match tokio::time::timeout_at(until, asking.next()).await {
                Ok(Some(finished)) => finished,
                // Nothing in flight, and nothing left to ask.
                Ok(None) if next >= order.len() => return None,
                Ok(None) => continue,
                Err(_) if until < deadline => continue,
                Err(_) => {
                    for (i, waiting) in waiting_for.iter().enumerate() {
                        if *waiting {
                            self.failed(order[i]);
                        }
                    }
                    return None;
                }
            };
            let (i, asked) = finished;
            waiting_for[i] = false;
            match asked {
                Ok(reply) if answers(&reply, query) => {
                    self.answered(order[i]);
                    // Those asked before it and still silent are slower than it: asked last for a while.
                    for (earlier, waiting) in waiting_for[..i].iter().enumerate() {
                        if *waiting {
                            self.failed(order[earlier]);
                        }
                    }
                    return Some(reply);
                }
                Ok(_) => {
                    tracing::debug!(resolver = ?order[i], "a DNS reply did not match its query");
                    self.failed(order[i]);
                }
                Err(message) => {
                    tracing::debug!(resolver = ?order[i], %message, "a resolver did not answer");
                    self.failed(order[i]);
                }
            }
        }
    }

    /// Asks one resolver, giving it all of [`TIMEOUT`]: [`Dns::forward`] stops waiting for it when another answers.
    async fn ask(
        &self,
        view: &View,
        resolver: &Resolver,
        query: &[u8],
        send: &(dyn Fn(Vec<u8>) -> Result<(), String> + Sync),
        over_tcp: bool,
    ) -> Result<Vec<u8>, String> {
        match resolver {
            Resolver::Plain(at) => {
                self.ask_plain(view, *at, query, send, TIMEOUT, over_tcp)
                    .await
            }
            Resolver::Https(https) => {
                let reach = |ip| match view.addresses {
                    Some((v4, v6)) if view.routes.carries(ip) => Via::Tunnel(v4, v6),
                    _ => Via::Outside,
                };
                let find = self.addresses(view, https, send);
                self.doh.ask(https, query, TIMEOUT, reach, find).await
            }
        }
    }

    /// The route's resolvers in their order, those that recently didn't answer last.
    fn in_order<'a>(&self, resolvers: &'a [Resolver]) -> Vec<&'a Resolver> {
        let now = Instant::now();
        let mut failing = lock(&self.failing);
        failing.retain(|(_, since)| now.duration_since(*since) < FAILING_FOR);
        let (late, first): (Vec<_>, Vec<_>) = resolvers
            .iter()
            .partition(|resolver| failing.iter().any(|(it, _)| it == *resolver));
        first.into_iter().chain(late).collect()
    }

    fn failed(&self, resolver: &Resolver) {
        let mut failing = lock(&self.failing);
        failing.retain(|(it, _)| it != resolver);
        failing.push((resolver.clone(), Instant::now()));
    }

    fn answered(&self, resolver: &Resolver) {
        lock(&self.failing).retain(|(it, _)| it != resolver);
    }

    /// Asks a plain resolver, through the tunnel if the routes carry it: over UDP, or over TCP if `over_tcp`, then over
    /// UDP if TCP fails, as some home routers have no DNS over TCP. An answer cut off over UDP is given as it is: the
    /// client asks again over TCP, which goes over TCP here too.
    async fn ask_plain(
        &self,
        view: &View,
        resolver: SocketAddr,
        query: &[u8],
        send: &(dyn Fn(Vec<u8>) -> Result<(), String> + Sync),
        wait: Duration,
        over_tcp: bool,
    ) -> Result<Vec<u8>, String> {
        let deadline = tokio::time::Instant::now() + wait;
        if over_tcp {
            match tokio::time::timeout_at(deadline, self.ask_over_tcp(view, resolver, query)).await
            {
                Ok(Ok(reply)) => return Ok(reply),
                Ok(Err(message)) => {
                    tracing::debug!(%message, "a resolver didn't answer over TCP; asking over UDP");
                }
                Err(_) => return Err("no answer in time".into()),
            }
        }
        let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
        if view.routes.carries(resolver.ip()) {
            self.ask_through_tunnel(view, resolver, query, send, wait)
                .await
        } else {
            ask_directly(resolver, view.interface_of(resolver), query, wait).await
        }
    }

    /// Asks the DNS service of an exit node's PeerAPI at `node` whether the node reaches the internet, through the
    /// tunnel on the DNS over HTTPS stack (brianmacy/taillight#34).
    pub(crate) async fn ask_way_out(&self, node: SocketAddr) -> crate::way_out::Answer {
        let Some(ours) = lock(&self.view).addresses else {
            return crate::way_out::Answer::Nothing;
        };
        let mut flow = None;
        let connect = async {
            let (stream, taken) = self.doh.connect_through_tunnel(node, ours).await?;
            flow = Some(taken);
            Ok(stream)
        };
        let answer = crate::way_out::ask(connect, &node.to_string()).await;
        // Keeps taking the node's last packets for a while.
        drop(flow);
        answer
    }

    /// Asks a plain resolver over TCP: through the tunnel on the DNS over HTTPS stack if the routes carry it, else from
    /// an ordinary socket.
    async fn ask_over_tcp(
        &self,
        view: &View,
        resolver: SocketAddr,
        query: &[u8],
    ) -> Result<Vec<u8>, String> {
        if view.routes.carries(resolver.ip()) {
            let ours = view.addresses.ok_or("not signed in yet")?;
            let (stream, flow) = self.doh.connect_through_tunnel(resolver, ours).await?;
            let reply = exchange_over_tcp(stream, query).await;
            // Keeps taking the resolver's last packets for a while.
            drop(flow);
            reply
        } else {
            let text = |e: std::io::Error| e.to_string();
            let socket =
                direct_socket(resolver, view.interface_of(resolver), socket2::Type::STREAM)
                    .map_err(text)?;
            let stream = tokio::net::TcpSocket::from_std_stream(socket.into())
                .connect(resolver)
                .await
                .map_err(text)?;
            exchange_over_tcp(stream, query).await
        }
    }

    /// The addresses of a resolver over HTTPS: its own, those the tailnet gives, or what
    /// the exit node's resolvers say. Those are asked because the resolver can't give its own address.
    async fn addresses(
        &self,
        view: &View,
        resolver: &HttpsResolver,
        send: &(dyn Fn(Vec<u8>) -> Result<(), String> + Sync),
    ) -> Vec<IpAddr> {
        if let Ok(ip) = resolver.host.parse() {
            return vec![ip];
        }
        if !resolver.bootstrap.is_empty() {
            return resolver.bootstrap.clone();
        }
        for at in &view.exit_node_resolvers {
            let Resolver::Plain(at) = at else { continue };
            // Not a number to guess from the last one.
            let id = RandomState::new().hash_one(0) as u16;
            let Some(query) = magic_dns::address_query(id, &resolver.host) else {
                return Vec::new();
            };
            let asked = self
                .ask_plain(view, *at, &query, send, MIN_PER_RESOLVER, false)
                .await;
            match asked {
                Ok(reply) if answers(&reply, &query) => {
                    let found = magic_dns::addresses_in(&reply);
                    if !found.is_empty() {
                        return found;
                    }
                }
                Ok(_) => tracing::debug!(%at, "a DNS reply did not match its query"),
                Err(message) => tracing::debug!(%at, %message, "a resolver did not answer"),
            }
        }
        // With an exit node on, the Mac's own resolvers would show what the exit node hides.
        if view.exit_node {
            return Vec::new();
        }
        match tokio::net::lookup_host((resolver.host.as_str(), resolver.port)).await {
            Ok(found) => found.map(|a| a.ip()).collect(),
            Err(message) => {
                tracing::debug!(%message, "a resolver's address was not found");
                Vec::new()
            }
        }
    }

    fn claim(&self, resolver: SocketAddr) -> Option<(Claim<'_>, oneshot::Receiver<Vec<u8>>)> {
        let span = PORTS.end() - PORTS.start() + 1;
        let (port, receiver) = self.waiting.with(|waiting| {
            for _ in 0..span {
                let offset = self.next_port.fetch_add(1, Ordering::Relaxed) % span;
                let port = PORTS.start() + offset;
                if let std::collections::hash_map::Entry::Vacant(entry) = waiting.entry(port) {
                    let (sender, receiver) = oneshot::channel();
                    entry.insert((resolver, sender));
                    return Some((port, receiver));
                }
            }
            None
        })?;
        let claim = Claim {
            waiting: &self.waiting,
            port,
        };
        Some((claim, receiver))
    }

    async fn ask_through_tunnel(
        &self,
        view: &View,
        resolver: SocketAddr,
        query: &[u8],
        send: &(dyn Fn(Vec<u8>) -> Result<(), String> + Sync),
        wait: Duration,
    ) -> Result<Vec<u8>, String> {
        let (v4, v6) = view.addresses.ok_or("not signed in yet")?;
        let ours: IpAddr = match resolver {
            SocketAddr::V4(_) => v4.into(),
            SocketAddr::V6(_) => v6.into(),
        };
        let (claim, reply) = self.claim(resolver).ok_or("no port free")?;
        let packet = udp::build(SocketAddr::new(ours, claim.port), resolver, query)
            .ok_or("the query does not fit in a packet")?;
        send(packet.clone())?;
        let deadline = tokio::time::Instant::now() + wait;
        let mut reply = reply;
        let reply = loop {
            let next = deadline.min(tokio::time::Instant::now() + RESEND);
            match tokio::time::timeout_at(next, &mut reply).await {
                Ok(reply) => break reply.map_err(|_| "the engine stopped")?,
                Err(_) if next < deadline => {
                    // A full queue drops only this copy: the first may still be answered.
                    if let Err(message) = send(packet.clone()) {
                        tracing::debug!(%message, "a DNS query through the tunnel was not sent again");
                    }
                }
                Err(_) => return Err("no answer in time".into()),
            }
        };
        drop(claim);
        Ok(reply)
    }
}

/// A query for the root's name servers, with this id: a header asking for recursion with one question,
/// the root name, type NS, class IN.
pub(crate) fn root_query(id: u16) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(&[0, 0, 2, 0, 1]);
    query
}

/// Sends `query` over a TCP connection, framed with its length, and reads one reply.
async fn exchange_over_tcp(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    query: &[u8],
) -> Result<Vec<u8>, String> {
    let text = |e: std::io::Error| e.to_string();
    let length = u16::try_from(query.len()).map_err(|_| "the query is too long")?;
    let mut message = Vec::with_capacity(2 + query.len());
    message.extend_from_slice(&length.to_be_bytes());
    message.extend_from_slice(query);
    stream.write_all(&message).await.map_err(text)?;
    let mut length = [0; 2];
    stream.read_exact(&mut length).await.map_err(text)?;
    let mut reply = vec![0; u16::from_be_bytes(length).into()];
    stream.read_exact(&mut reply).await.map_err(text)?;
    if let Err(message) = stream.shutdown().await {
        tracing::debug!(%message, "a DNS connection over TCP didn't close cleanly");
    }
    Ok(reply)
}

/// An ordinary socket for `resolver`, which macOS keeps out of the tunnel, bound to `interface` if there is one, as Go
/// binds its forwarder's to the default route's interface (`netns_darwin.go`): a query for another VPN's resolver then
/// goes into that VPN, or nowhere, never out on the network beneath it (#48). A resolver on loopback, a local stub such
/// as 127.0.0.1, is asked unbound: on another interface it can't be reached.
fn direct_socket(
    resolver: SocketAddr,
    interface: Option<NonZeroU32>,
    kind: socket2::Type,
) -> std::io::Result<socket2::Socket> {
    let socket = socket2::Socket::new(socket2::Domain::for_address(resolver), kind, None)?;
    if interface.is_some() && !resolver.ip().is_loopback() {
        match resolver {
            SocketAddr::V4(_) => socket.bind_device_by_index_v4(interface)?,
            SocketAddr::V6(_) => socket.bind_device_by_index_v6(interface)?,
        }
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Asks a resolver from an ordinary socket, bound to `interface` if there is one ([`direct_socket`]).
async fn ask_directly(
    resolver: SocketAddr,
    interface: Option<NonZeroU32>,
    query: &[u8],
    wait: Duration,
) -> Result<Vec<u8>, String> {
    let local: SocketAddr = match resolver {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let text = |e: std::io::Error| e.to_string();
    let socket = direct_socket(resolver, interface, socket2::Type::DGRAM).map_err(text)?;
    socket.bind(&local.into()).map_err(text)?;
    let socket = UdpSocket::from_std(socket.into()).map_err(text)?;
    socket.connect(resolver).await.map_err(text)?;
    socket.send(query).await.map_err(text)?;
    let mut buffer = vec![0; MAX_MESSAGE];
    let length = tokio::time::timeout(wait, socket.recv(&mut buffer))
        .await
        .map_err(|_| "no answer in time".to_string())?
        .map_err(text)?;
    buffer.truncate(length);
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use simple_dns::{CLASS, Name, Packet, PacketFlag, QCLASS, QTYPE, Question, RCODE, TYPE};

    use super::*;

    const CLIENT: &str = "100.64.0.1:53001";
    const SERVER: &str = "100.100.100.100:53";

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn query(name: &str) -> Vec<u8> {
        let mut packet = Packet::new_query(0x4242);
        packet.set_flags(PacketFlag::RECURSION_DESIRED);
        packet.questions.push(Question::new(
            Name::new_unchecked(name),
            QTYPE::TYPE(TYPE::A),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        packet.build_bytes_vec().unwrap()
    }

    /// The reply packet's addresses, and its DNS answer's code and first address.
    fn read(packet: &[u8]) -> (SocketAddr, SocketAddr, RCODE, Option<Ipv4Addr>) {
        let datagram = udp::parse(packet).expect("a UDP packet");
        let reply = Packet::parse(datagram.payload).unwrap();
        assert_eq!(reply.id(), 0x4242);
        let address = reply.answers.first().and_then(|rr| match &rr.rdata {
            simple_dns::rdata::RData::A(a) => Some(Ipv4Addr::from(a.address)),
            _ => None,
        });
        (datagram.src, datagram.dst, reply.rcode(), address)
    }

    fn no_tunnel(_: Vec<u8>) -> Result<(), String> {
        Err("no tunnel in this test".into())
    }

    fn view(tailnet: TailnetDns, routes: Routes) -> View {
        let mut records = Records::new(&tailnet.magic_domains());
        records.add("mini.example.ts.net", "100.64.0.2".parse().unwrap());
        View {
            records,
            tailnet,
            routes,
            addresses: Some((
                "100.64.0.1".parse().unwrap(),
                "fd7a:115c:a1e0::1".parse().unwrap(),
            )),
            ..View::default()
        }
    }

    fn magic() -> TailnetDns {
        TailnetDns {
            magic_dns: true,
            search_domains: vec!["example.ts.net".into()],
            ..TailnetDns::default()
        }
    }

    #[tokio::test]
    async fn magic_dns_answers_with_the_addresses_swapped() {
        let dns = Dns::default();
        dns.set_view(view(magic(), Routes::default()));
        let packet = dns
            .query(
                &no_tunnel,
                addr(CLIENT),
                addr(SERVER),
                &query("mini.example.ts.net"),
            )
            .await
            .unwrap();
        assert_eq!(
            read(&packet),
            (
                addr(SERVER),
                addr(CLIENT),
                RCODE::NoError,
                Some("100.64.0.2".parse().unwrap())
            )
        );
    }

    #[tokio::test]
    async fn names_with_nowhere_to_go_fail() {
        let dns = Dns::default();
        dns.set_view(view(magic(), Routes::default()));
        let packet = dns
            .query(
                &no_tunnel,
                addr(CLIENT),
                addr(SERVER),
                &query("www.apple.com"),
            )
            .await
            .unwrap();
        assert_eq!(read(&packet).2, RCODE::ServerFailure);
    }

    /// A resolver on 127.0.0.1, outside the tunnel's routes, is asked from a real socket.
    #[tokio::test]
    async fn forwards_directly_to_a_resolver_outside_the_tunnel() {
        let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver_addr = resolver.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = vec![0; 512];
            let (length, from) = resolver.recv_from(&mut buffer).await.unwrap();
            let query = Packet::parse(&buffer[..length]).unwrap();
            let mut reply = Packet::new_reply(query.id());
            reply.questions = query.questions.clone();
            *reply.rcode_mut() = RCODE::NameError;
            resolver
                .send_to(&reply.build_bytes_vec().unwrap(), from)
                .await
                .unwrap();
        });
        let tailnet = TailnetDns {
            routes: BTreeMap::from([("corp.example".into(), vec![Resolver::Plain(resolver_addr)])]),
            ..magic()
        };
        let dns = Dns::default();
        dns.set_view(view(tailnet, Routes::default()));
        let packet = dns
            .query(
                &no_tunnel,
                addr(CLIENT),
                addr(SERVER),
                &query("host.corp.example"),
            )
            .await
            .unwrap();
        assert_eq!(read(&packet).2, RCODE::NameError);
    }

    /// A resolver on this machine that answers every query with NXDOMAIN; returns its address and how many it got.
    async fn answering() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = resolver.local_addr().unwrap();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = count.clone();
        tokio::spawn(async move {
            let mut buffer = vec![0; 512];
            loop {
                let (length, from) = resolver.recv_from(&mut buffer).await.unwrap();
                counted.fetch_add(1, Ordering::Relaxed);
                let query = Packet::parse(&buffer[..length]).unwrap();
                let mut reply = Packet::new_reply(query.id());
                reply.questions = query.questions.clone();
                *reply.rcode_mut() = RCODE::NameError;
                let reply = reply.build_bytes_vec().unwrap();
                resolver.send_to(&reply, from).await.unwrap();
            }
        });
        (at, count)
    }

    /// A first resolver that is down costs a lookup [`STAGGER`], not seconds, and is asked last afterwards.
    #[tokio::test]
    async fn a_dead_first_resolver_is_raced_and_then_asked_last() {
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        dead.set_nonblocking(true).unwrap();
        let (alive, asked) = answering().await;
        let route = vec![
            Resolver::Plain(dead.local_addr().unwrap()),
            Resolver::Plain(alive),
        ];
        let tailnet = TailnetDns {
            routes: BTreeMap::from([("corp.example".into(), route)]),
            ..magic()
        };
        let dns = Dns::default();
        dns.set_view(view(tailnet, Routes::default()));
        let asking = query("host.corp.example");
        let lookup = || dns.query(&no_tunnel, addr(CLIENT), addr(SERVER), &asking);

        let start = Instant::now();
        assert_eq!(read(&lookup().await.unwrap()).2, RCODE::NameError);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
        let mut buffer = [0; 512];
        assert!(
            dead.recv(&mut buffer).is_ok(),
            "the dead one was asked first"
        );

        // Now the live one is asked first, and answers before the dead one's turn.
        let start = Instant::now();
        assert_eq!(read(&lookup().await.unwrap()).2, RCODE::NameError);
        assert!(start.elapsed() < STAGGER, "{:?}", start.elapsed());
        assert_eq!(asked.load(Ordering::Relaxed), 2);
        assert!(
            dead.recv(&mut buffer).is_err(),
            "the dead one was asked again"
        );
    }

    /// The race stays within a route: a name under a split-DNS route whose only resolver is dead fails, and never
    /// reaches the tailnet's other resolvers, even once that one is marked as failing.
    #[tokio::test]
    async fn a_split_route_is_never_raced_with_other_resolvers() {
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        dead.set_nonblocking(true).unwrap();
        let (elsewhere, asked) = answering().await;
        let tailnet = TailnetDns {
            routes: BTreeMap::from([(
                "corp.example".into(),
                vec![Resolver::Plain(dead.local_addr().unwrap())],
            )]),
            resolvers: vec![Resolver::Plain(elsewhere)],
            ..magic()
        };
        let dns = Dns::default();
        dns.set_view(view(tailnet, Routes::default()));
        let asking = query("host.corp.example");
        for _ in 0..2 {
            let answer = dns
                .query(&no_tunnel, addr(CLIENT), addr(SERVER), &asking)
                .await
                .unwrap();
            assert_eq!(read(&answer).2, RCODE::ServerFailure);
        }
        let mut buffer = [0; 512];
        assert!(
            dead.recv(&mut buffer).is_ok(),
            "the route's resolver was asked"
        );
        assert_eq!(asked.load(Ordering::Relaxed), 0, "asked outside the route");
    }

    /// A resolver the tunnel carries is asked with a packet from this device's tailnet address,
    /// and its answer is taken out of what the tunnel gives back.
    #[tokio::test]
    async fn the_probe_goes_through_the_exit_node() {
        let resolver = addr("9.9.9.9:53");
        let through_exit = Routes {
            included: vec!["0.0.0.0/0".parse().unwrap()],
            excluded: vec![],
        };
        let dns = Arc::new(Dns::default());
        dns.set_view(view(magic(), through_exit));
        let (into_tunnel, mut sent) = tokio::sync::mpsc::unbounded_channel();
        let send = move |packet: Vec<u8>| into_tunnel.send(packet).map_err(|e| e.to_string());
        let wait = Duration::from_millis(500);

        let probing = {
            let (dns, send) = (dns.clone(), send.clone());
            tokio::spawn(async move { dns.probe(&send, resolver, wait).await })
        };
        let packet = sent.recv().await.unwrap();
        let out = udp::parse(&packet).unwrap();
        assert_eq!(out.dst, resolver);
        let mut reply = out.payload.to_vec();
        reply[2] |= 0x80;
        assert!(dns.take_reply(&udp::build(resolver, out.src, &reply).unwrap()));
        assert_eq!(probing.await.unwrap(), Some(true));

        // No answer is a failed probe, and the port is free again.
        assert_eq!(dns.probe(&send, resolver, wait).await, Some(false));
        assert!(!dns.waiting.any());

        // A resolver on the bypass list is not reached through the exit node: no verdict.
        let bypassed = Routes {
            included: vec!["0.0.0.0/0".parse().unwrap()],
            excluded: vec!["9.9.9.0/24".parse().unwrap()],
        };
        dns.set_view(view(magic(), bypassed));
        assert_eq!(dns.probe(&send, resolver, wait).await, None);
    }

    /// A tailnet whose override is DNS over HTTPS, as NextDNS and Cloudflare are: needs the internet.
    /// `cargo test -p taillight-engine -- --ignored over_https`
    #[tokio::test]
    #[ignore = "asks public resolvers on the internet"]
    async fn an_override_over_https_is_asked() {
        for url in [
            "https://dns.nextdns.io/",
            "https://cloudflare-dns.com/dns-query",
            "https://1.1.1.1/dns-query",
        ] {
            let https = crate::doh::resolver(url, &[]).unwrap();
            let dns = Dns::default();
            dns.set_view(View {
                exit_node_resolvers: vec![Resolver::Plain(addr("9.9.9.9:53"))],
                ..view(
                    TailnetDns {
                        resolvers: vec![Resolver::Https(https)],
                        ..magic()
                    },
                    Routes::default(),
                )
            });
            // The second goes over the connection the first one made.
            for name in ["www.apple.com", "one.one.one.one"] {
                let started = std::time::Instant::now();
                let packet = dns
                    .query(&no_tunnel, addr(CLIENT), addr(SERVER), &query(name))
                    .await
                    .unwrap();
                println!("{url} {name}: {:?}", started.elapsed());
                assert_eq!(read(&packet).2, RCODE::NoError, "{url} {name}");
            }
        }
    }

    #[test]
    fn the_probe_asks_for_the_roots_name_servers() {
        let query = root_query(0x1234);
        let packet = Packet::parse(&query).unwrap();
        assert_eq!(packet.id(), 0x1234);
        assert!(packet.has_flags(PacketFlag::RECURSION_DESIRED));
        let [question] = &packet.questions[..] else {
            panic!("one question")
        };
        assert_eq!(question.qname.to_string(), "");
        assert_eq!(question.qtype, QTYPE::TYPE(TYPE::NS));
        assert_eq!(question.qclass, QCLASS::CLASS(CLASS::IN));
    }

    #[tokio::test]
    async fn forwards_through_the_tunnel() {
        let resolver = addr("100.64.0.53:53");
        let tailnet = TailnetDns {
            routes: BTreeMap::from([("corp.example".into(), vec![Resolver::Plain(resolver)])]),
            ..magic()
        };
        let routes = Routes {
            included: vec!["100.64.0.0/10".parse().unwrap()],
            excluded: vec![],
        };
        let dns = Arc::new(Dns::default());
        dns.set_view(view(tailnet, routes));

        let (into_tunnel, mut sent) = tokio::sync::mpsc::unbounded_channel();
        let send = move |packet: Vec<u8>| into_tunnel.send(packet).map_err(|e| e.to_string());
        let asking = {
            let dns = dns.clone();
            tokio::spawn(async move {
                dns.query(
                    &send,
                    addr(CLIENT),
                    addr(SERVER),
                    &query("host.corp.example"),
                )
                .await
            })
        };

        let packet = sent.recv().await.unwrap();
        let out = udp::parse(&packet).unwrap();
        assert_eq!(out.src.ip(), "100.64.0.1".parse::<IpAddr>().unwrap());
        assert!(PORTS.contains(&out.src.port()));
        assert_eq!(out.dst, resolver);

        // A packet to the same port from another address is left for macOS; the answer is taken.
        let other = udp::build(addr("100.64.0.9:53"), out.src, b"x").unwrap();
        let query = Packet::parse(out.payload).unwrap();
        let mut reply = Packet::new_reply(query.id());
        reply.questions = query.questions.clone();
        *reply.rcode_mut() = RCODE::Refused;
        let back = udp::build(resolver, out.src, &reply.build_bytes_vec().unwrap()).unwrap();
        assert!(!dns.take_reply(&other));
        assert!(dns.take_reply(&back));

        let answer = asking.await.unwrap().unwrap();
        assert_eq!(read(&answer).2, RCODE::Refused);
        // The port is free again.
        assert!(!dns.waiting.any());
    }

    /// Whether a DNS reply says it was cut off to fit (its TC bit).
    fn cut_off(reply: &[u8]) -> bool {
        reply.get(2).is_some_and(|flags| flags & 0x02 != 0)
    }

    /// How many ports [`tcp_and_udp`] tries.
    const PORT_TRIES: usize = 20;

    /// A TCP listener and a UDP socket on the same port of 127.0.0.1. The system chooses the TCP port, and another
    /// program may already have that number for UDP: then another port is taken, up to [`PORT_TRIES`] times (#47).
    async fn tcp_and_udp() -> (tokio::net::TcpListener, UdpSocket) {
        tcp_and_udp_from(std::iter::repeat_n(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            PORT_TRIES,
        ))
        .await
    }

    /// [`tcp_and_udp`], trying the TCP addresses `tries` in turn.
    async fn tcp_and_udp_from(
        tries: impl IntoIterator<Item = SocketAddr>,
    ) -> (tokio::net::TcpListener, UdpSocket) {
        for at in tries {
            let tcp = tokio::net::TcpListener::bind(at).await.unwrap();
            match UdpSocket::bind(tcp.local_addr().unwrap()).await {
                Ok(udp) => return (tcp, udp),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => panic!("the resolver's UDP socket: {e}"),
            }
        }
        panic!("no port of 127.0.0.1 was free for both TCP and UDP");
    }

    /// #47: a port whose number another program has for UDP is given up for another.
    #[tokio::test]
    async fn a_port_taken_for_udp_is_given_up_for_another() {
        let taken = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = taken.local_addr().unwrap();
        let (tcp, udp) = tcp_and_udp_from([at, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))]).await;
        let port = tcp.local_addr().unwrap().port();
        assert_ne!(port, at.port());
        assert_eq!(udp.local_addr().unwrap().port(), port);
    }

    /// A resolver on 127.0.0.1 that answers with `addresses` addresses in 192.0.2.0/24: over UDP cut off with TC if
    /// `cuts`, and over TCP in full if `over_tcp`. Returns its address and how many queries came over UDP.
    async fn resolver(
        addresses: u8,
        cuts: bool,
        over_tcp: bool,
    ) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let (tcp, udp) = tcp_and_udp().await;
        let at = tcp.local_addr().unwrap();
        // Without `over_tcp` nothing listens on TCP: a connection is refused.
        let tcp = over_tcp.then_some(tcp);
        let over_udp = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = over_udp.clone();
        let reply = move |query: &[u8], cut: bool| {
            let query = Packet::parse(query).unwrap();
            let mut reply = Packet::new_reply(query.id());
            reply.questions = query.questions.clone();
            if cut {
                reply.set_flags(PacketFlag::TRUNCATION);
            } else {
                for i in 0..addresses {
                    reply.answers.push(simple_dns::ResourceRecord::new(
                        query.questions[0].qname.clone(),
                        CLASS::IN,
                        60,
                        simple_dns::rdata::RData::A(simple_dns::rdata::A {
                            address: Ipv4Addr::new(192, 0, 2, i).into(),
                        }),
                    ));
                }
            }
            reply.build_bytes_vec_compressed().unwrap()
        };
        tokio::spawn(async move {
            let mut buffer = vec![0; 512];
            while let Ok((length, from)) = udp.recv_from(&mut buffer).await {
                counted.fetch_add(1, Ordering::Relaxed);
                let _ = udp.send_to(&reply(&buffer[..length], cuts), from).await;
            }
        });
        if let Some(tcp) = tcp {
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = tcp.accept().await {
                    let mut length = [0; 2];
                    stream.read_exact(&mut length).await.unwrap();
                    let mut query = vec![0; u16::from_be_bytes(length).into()];
                    stream.read_exact(&mut query).await.unwrap();
                    let reply = reply(&query, false);
                    let length = u16::try_from(reply.len()).unwrap().to_be_bytes();
                    stream
                        .write_all(&[&length[..], &reply].concat())
                        .await
                        .unwrap();
                }
            });
        }
        (at, over_udp)
    }

    fn corp(resolver: SocketAddr) -> TailnetDns {
        TailnetDns {
            routes: BTreeMap::from([("corp.example".into(), vec![Resolver::Plain(resolver)])]),
            ..magic()
        }
    }

    /// An answer cut off over UDP goes to a UDP client as it is, without TCP upstream; the client's query over TCP
    /// then goes over TCP and gets it all.
    #[tokio::test]
    async fn an_answer_cut_off_is_given_as_it_is_and_asked_over_tcp_when_the_client_does() {
        let (resolver, over_udp) = resolver(1, true, true).await;
        let dns = Dns::default();
        dns.set_view(view(corp(resolver), Routes::default()));
        let packet = dns
            .query(
                &no_tunnel,
                addr(CLIENT),
                addr(SERVER),
                &query("big.corp.example"),
            )
            .await
            .unwrap();
        assert!(cut_off(udp::parse(&packet).unwrap().payload));
        assert_eq!(over_udp.load(Ordering::Relaxed), 1);

        let reply = dns
            .answer(&no_tunnel, &query("big.corp.example"), true)
            .await
            .unwrap();
        assert!(!cut_off(&reply));
        assert_eq!(Packet::parse(&reply).unwrap().answers.len(), 1);
        assert_eq!(
            over_udp.load(Ordering::Relaxed),
            1,
            "not asked over UDP first"
        );
    }

    /// An answer of about 3000 bytes reaches a UDP client cut to its question with TC, without EDNS, with EDNS 1232
    /// and with EDNS 4096 (more than the tunnel carries); the same question over TCP gets all of it.
    #[tokio::test]
    async fn a_large_answer_is_cut_to_fit_a_udp_client() {
        let (resolver, _) = resolver(180, false, true).await;
        let dns = Dns::default();
        dns.set_view(view(corp(resolver), Routes::default()));
        for edns in [None, Some(1232), Some(4096)] {
            let bytes = query("big.corp.example");
            let mut asked = Packet::parse(&bytes).unwrap();
            if let Some(size) = edns {
                *asked.opt_mut() = Some(simple_dns::rdata::OPT {
                    opt_codes: vec![],
                    udp_packet_size: size,
                    version: 0,
                });
            }
            let asked = asked.build_bytes_vec().unwrap();
            let packet = dns
                .query(&no_tunnel, addr(CLIENT), addr(SERVER), &asked)
                .await
                .unwrap();
            let reply = udp::parse(&packet).unwrap().payload;
            assert!(reply.len() <= 512, "{edns:?}: {}", reply.len());
            assert!(cut_off(reply), "{edns:?}");
            assert!(Packet::parse(reply).unwrap().answers.is_empty());

            let full = dns.answer(&no_tunnel, &asked, true).await.unwrap();
            assert!(full.len() > 2900, "{}", full.len());
            assert_eq!(Packet::parse(&full).unwrap().answers.len(), 180);
        }
    }

    /// A query over TCP to a resolver without DNS over TCP, as some home routers are, is asked over UDP.
    #[tokio::test]
    async fn a_query_over_tcp_falls_back_to_udp() {
        let (resolver, over_udp) = resolver(1, false, false).await;
        let dns = Dns::default();
        dns.set_view(view(corp(resolver), Routes::default()));
        let reply = dns
            .answer(&no_tunnel, &query("host.corp.example"), true)
            .await
            .unwrap();
        assert_eq!(Packet::parse(&reply).unwrap().answers.len(), 1);
        assert_eq!(over_udp.load(Ordering::Relaxed), 1);
    }

    /// A resolver on a peer that Tailnet Lock lets reach only the PeerAPI is never asked: with no other, the answer
    /// is SERVFAIL at once.
    #[tokio::test]
    async fn a_resolver_on_a_peerapi_only_peer_is_never_asked() {
        let (resolver, asked) = resolver(1, false, false).await;
        let dns = Dns::default();
        dns.set_view(View {
            peerapi_only: vec![resolver.ip()],
            ..view(corp(resolver), Routes::default())
        });
        let start = Instant::now();
        let reply = dns
            .answer(&no_tunnel, &query("host.corp.example"), false)
            .await
            .map(|reply| Packet::parse(&reply).unwrap().rcode());
        assert_eq!(reply, Some(simple_dns::RCODE::ServerFailure));
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(asked.load(Ordering::Relaxed), 0, "the resolver was asked");
    }

    /// Only a DoH resolver's bootstrap addresses on such peers are left out, and it is left out if those were all.
    #[test]
    fn a_doh_resolver_keeps_only_its_other_addresses() {
        let shut: IpAddr = "100.64.0.7".parse().unwrap();
        let other: IpAddr = "100.64.0.8".parse().unwrap();
        let https = |host: &str, bootstrap: Vec<IpAddr>| {
            Resolver::Https(HttpsResolver {
                host: host.into(),
                port: 443,
                path: "/dns-query".into(),
                bootstrap,
            })
        };
        let route = [
            https("doh.example", vec![shut, other]),
            https("only.example", vec![shut]),
            https("100.64.0.7", vec![]),
            https("named.example", vec![]),
        ];
        assert_eq!(
            usable(&route, &[shut]),
            [
                https("doh.example", vec![other]),
                https("named.example", vec![])
            ]
        );
    }

    /// While every permit waits on a resolver that never answers, the tailnet's own names are still answered.
    #[tokio::test]
    async fn local_names_are_answered_while_forwarded_queries_wait() {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dns = Arc::new(Dns::default());
        dns.set_view(view(corp(silent.local_addr().unwrap()), Routes::default()));
        let waiting: Vec<_> = (0..MAX_PER_ROUTE)
            .map(|_| {
                let dns = dns.clone();
                tokio::spawn(async move {
                    dns.answer(&no_tunnel, &query("host.corp.example"), false)
                        .await
                })
            })
            .collect();
        while dns.in_flight.available_permits() > MAX_IN_FLIGHT - MAX_PER_ROUTE {
            tokio::task::yield_now().await;
        }
        let local = dns
            .query(
                &no_tunnel,
                addr(CLIENT),
                addr(SERVER),
                &query("mini.example.ts.net"),
            )
            .await
            .unwrap();
        assert_eq!(read(&local).3, Some(Ipv4Addr::new(100, 64, 0, 2)));
        waiting.iter().for_each(|task| task.abort());
    }

    /// While a resolver that never answers has all the queries one program sends it, another route's resolver still
    /// gets its queries, and one query too many for the silent one is answered SERVFAIL at once.
    #[tokio::test]
    async fn a_silent_resolver_leaves_room_for_one_that_answers() {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (answering, _) = resolver(1, false, false).await;
        let mut tailnet = corp(silent.local_addr().unwrap());
        tailnet
            .routes
            .insert("other.example".into(), vec![Resolver::Plain(answering)]);
        let dns = Arc::new(Dns::default());
        dns.set_view(view(tailnet, Routes::default()));
        let waiting: Vec<_> = (0..MAX_IN_FLIGHT)
            .map(|_| {
                let dns = dns.clone();
                tokio::spawn(async move {
                    dns.answer(&no_tunnel, &query("host.corp.example"), false)
                        .await
                })
            })
            .collect();
        // On this one thread, each query runs until it waits before the test goes on.
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        let at_once = tokio::time::timeout(
            Duration::from_secs(1),
            dns.answer(&no_tunnel, &query("more.corp.example"), false),
        )
        .await;
        let failed = at_once
            .ok()
            .flatten()
            .map(|reply| Packet::parse(&reply).unwrap().rcode());
        assert_eq!(failed, Some(simple_dns::RCODE::ServerFailure));
        let other = dns
            .answer(&no_tunnel, &query("host.other.example"), false)
            .await;
        let answered = other.map(|reply| Packet::parse(&reply).unwrap().answers.len());
        assert_eq!(
            answered,
            Some(1),
            "the other route's resolver was not asked"
        );
        waiting.iter().for_each(|task| task.abort());
    }

    /// A full queue when a query is sent again doesn't end the wait for the answer to the first.
    #[tokio::test]
    async fn a_full_queue_on_a_resend_still_takes_the_first_answer() {
        let resolver = addr("100.64.0.53:53");
        let routes = Routes {
            included: vec!["100.64.0.0/10".parse().unwrap()],
            excluded: vec![],
        };
        let dns = Arc::new(Dns::default());
        dns.set_view(view(corp(resolver), routes));
        let (into_tunnel, mut sent) = tokio::sync::mpsc::unbounded_channel();
        let first = std::sync::atomic::AtomicBool::new(true);
        let send = move |packet: Vec<u8>| {
            if first.swap(false, Ordering::Relaxed) {
                into_tunnel.send(packet).map_err(|e| e.to_string())
            } else {
                Err("the tailnet's side is full".into())
            }
        };
        let asking = {
            let dns = dns.clone();
            tokio::spawn(async move {
                dns.query(
                    &send,
                    addr(CLIENT),
                    addr(SERVER),
                    &query("host.corp.example"),
                )
                .await
            })
        };
        let first = sent.recv().await.unwrap();
        // Past the first resend, which fails.
        tokio::time::sleep(RESEND + Duration::from_millis(300)).await;
        let out = udp::parse(&first).unwrap();
        let query = Packet::parse(out.payload).unwrap();
        let mut reply = Packet::new_reply(query.id());
        reply.questions = query.questions.clone();
        *reply.rcode_mut() = RCODE::NameError;
        assert!(dns.take_reply(
            &udp::build(resolver, out.src, &reply.build_bytes_vec().unwrap()).unwrap()
        ));
        assert_eq!(read(&asking.await.unwrap().unwrap()).2, RCODE::NameError);
    }

    /// A query through the tunnel whose packet is lost is sent again after [`RESEND`], from the same port.
    #[tokio::test]
    async fn a_query_through_the_tunnel_is_sent_again() {
        let resolver = addr("100.64.0.53:53");
        let routes = Routes {
            included: vec!["100.64.0.0/10".parse().unwrap()],
            excluded: vec![],
        };
        let dns = Arc::new(Dns::default());
        dns.set_view(view(corp(resolver), routes));
        let (into_tunnel, mut sent) = tokio::sync::mpsc::unbounded_channel();
        let send = move |packet: Vec<u8>| into_tunnel.send(packet).map_err(|e| e.to_string());
        let asking = {
            let dns = dns.clone();
            tokio::spawn(async move {
                dns.query(
                    &send,
                    addr(CLIENT),
                    addr(SERVER),
                    &query("host.corp.example"),
                )
                .await
            })
        };
        let first = sent.recv().await.unwrap();
        let started = Instant::now();
        let again = sent.recv().await.unwrap();
        let waited = started.elapsed();
        assert!(waited >= RESEND - Duration::from_millis(50), "{waited:?}");
        assert!(waited < RESEND * 2, "{waited:?}");
        assert_eq!(again, first, "the same query from the same port");

        let out = udp::parse(&again).unwrap();
        let query = Packet::parse(out.payload).unwrap();
        let mut reply = Packet::new_reply(query.id());
        reply.questions = query.questions.clone();
        *reply.rcode_mut() = RCODE::NameError;
        assert!(dns.take_reply(
            &udp::build(resolver, out.src, &reply.build_bytes_vec().unwrap()).unwrap()
        ));
        assert_eq!(read(&asking.await.unwrap().unwrap()).2, RCODE::NameError);
    }

    /// A resolver of the network on this machine for `ts.net` (#43): `found.ts.net` gets two addresses, any other
    /// name NXDOMAIN. Returns its address, and the replies it sent, in order.
    async fn network_resolver() -> (SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>) {
        let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = resolver.local_addr().unwrap();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let replies = sent.clone();
        tokio::spawn(async move {
            let mut buffer = vec![0; 512];
            loop {
                let (length, from) = resolver.recv_from(&mut buffer).await.unwrap();
                let query = Packet::parse(&buffer[..length]).unwrap();
                let mut reply = Packet::new_reply(query.id());
                reply.set_flags(PacketFlag::RECURSION_AVAILABLE);
                reply.questions = query.questions.clone();
                let qname = query.questions[0].qname.clone();
                if qname.to_string() == "found.ts.net" {
                    for address in [[192, 0, 2, 7], [192, 0, 2, 8]] {
                        reply.answers.push(simple_dns::ResourceRecord::new(
                            qname.clone(),
                            CLASS::IN,
                            60,
                            simple_dns::rdata::RData::A(Ipv4Addr::from(address).into()),
                        ));
                    }
                } else {
                    *reply.rcode_mut() = RCODE::NameError;
                }
                let reply = reply.build_bytes_vec().unwrap();
                lock(&replies).push(reply.clone());
                resolver.send_to(&reply, from).await.unwrap();
            }
        });
        (at, sent)
    }

    /// With `ts.net` routed to the network's resolver: a shared device's name is MagicDNS's, the tailnet's own
    /// unknown names stay NXDOMAIN without being forwarded, and any other name under `ts.net` gets the resolver's
    /// answer whole, NXDOMAIN too.
    #[tokio::test]
    async fn names_under_ts_net_that_magic_dns_does_not_know_go_to_the_network() {
        let (at, sent) = network_resolver().await;
        let tailnet = magic().with_ts_net_route(&[at]);
        let mut view = view(tailnet, Routes::default());
        view.records
            .add("device.other.ts.net", "100.64.0.9".parse().unwrap());
        let dns = Dns::default();
        dns.set_view(view);
        let ask = |name: &str| {
            let query = query(name);
            let dns = &dns;
            async move { dns.answer(&no_tunnel, &query, false).await.unwrap() }
        };

        let shared = ask("device.other.ts.net").await;
        assert_eq!(Packet::parse(&shared).unwrap().answers.len(), 1);
        let own = ask("nobody.example.ts.net").await;
        assert_eq!(Packet::parse(&own).unwrap().rcode(), RCODE::NameError);
        assert!(lock(&sent).is_empty(), "MagicDNS answered both itself");

        let found = ask("found.ts.net").await;
        let missing = ask("missing.other.ts.net").await;
        let sent = lock(&sent).clone();
        assert_eq!(
            sent,
            [found.clone(), missing.clone()],
            "the answers come back whole"
        );
        assert_eq!(Packet::parse(&found).unwrap().answers.len(), 2);
        assert_eq!(Packet::parse(&missing).unwrap().rcode(), RCODE::NameError);
    }

    /// #48 item 1: the Mac's default resolvers are asked from a socket bound to their service's interface, as Go binds
    /// its forwarder's to the default route's: for one that isn't on loopback, a socket for an interface that isn't
    /// there can't be made, so the query goes nowhere rather than out whichever way the routes would send it. On
    /// loopback, the interface is left alone ([`a_default_resolver_on_loopback_is_asked_without_the_bind`]).
    #[test]
    fn the_default_resolvers_are_asked_on_their_interface() {
        let missing = NonZeroU32::new(0xfff0);
        for resolver in ["192.0.2.1:53", "[2001:db8::1]:53"] {
            for kind in [socket2::Type::DGRAM, socket2::Type::STREAM] {
                let made = |interface| direct_socket(addr(resolver), interface, kind).is_ok();
                assert!(made(NonZeroU32::new(1)), "{resolver} {kind:?} on loopback");
                assert!(!made(missing), "{resolver} {kind:?} on no such interface");
                assert!(made(None), "{resolver} {kind:?} unbound");
            }
        }
        for resolver in ["127.0.0.1:53", "[::1]:53"] {
            assert!(
                direct_socket(addr(resolver), missing, socket2::Type::STREAM).is_ok(),
                "{resolver} isn't bound"
            );
        }
    }

    /// An interface of this Mac other than loopback: the first index a socket can be bound to.
    fn an_interface_other_than_loopback() -> NonZeroU32 {
        (2..=256)
            .filter_map(NonZeroU32::new)
            .find(|&index| {
                direct_socket(addr("192.0.2.1:53"), Some(index), socket2::Type::DGRAM).is_ok()
            })
            .expect("an interface other than loopback")
    }

    /// #48, the review of 1a8a882: a default resolver on loopback, a local stub such as 127.0.0.1, is asked without the
    /// bind to its service's interface. Bound to another interface, as `en0`, a connection to 127.0.0.1 can't be made
    /// ("Can't assign requested address"), so the answer cut off over UDP couldn't be had whole over TCP.
    #[tokio::test]
    async fn a_default_resolver_on_loopback_is_asked_without_the_bind() {
        let (resolver, over_udp) = resolver(1, true, true).await;
        let mut view = view(corp(resolver), Routes::default());
        view.bound = Some(Bound {
            interface: an_interface_other_than_loopback(),
            resolvers: vec![resolver],
        });
        let dns = Dns::default();
        dns.set_view(view);
        let reply = dns
            .answer(&no_tunnel, &query("big.corp.example"), true)
            .await
            .unwrap();
        assert!(!cut_off(&reply), "asked over TCP");
        assert_eq!(Packet::parse(&reply).unwrap().answers.len(), 1);
        assert_eq!(over_udp.load(Ordering::Relaxed), 0, "not over UDP");
    }

    /// #46: with only a shared device's name under `ts.net` given to macOS, as where the Mac's resolving is
    /// encrypted, that name is MagicDNS's, and a name under it, which macOS sends here too, is unknown without being
    /// asked of anyone.
    #[tokio::test]
    async fn a_shared_devices_name_is_answered_here_alone() {
        let (_, sent) = network_resolver().await;
        let (tailnet, _) = magic().with_names_under_ts_net(["device.other.ts.net"]);
        let mut view = view(tailnet, Routes::default());
        view.records
            .add("device.other.ts.net", "100.64.0.9".parse().unwrap());
        let dns = Dns::default();
        dns.set_view(view);
        let ask = |name: &str| {
            let query = query(name);
            let dns = &dns;
            async move { dns.answer(&no_tunnel, &query, false).await.unwrap() }
        };
        let shared = ask("device.other.ts.net").await;
        assert_eq!(Packet::parse(&shared).unwrap().answers.len(), 1);
        for unknown in ["www.device.other.ts.net", "nobody.example.ts.net"] {
            let reply = ask(unknown).await;
            assert_eq!(
                Packet::parse(&reply).unwrap().rcode(),
                RCODE::NameError,
                "{unknown}"
            );
        }
        assert!(lock(&sent).is_empty());
    }

    /// Once the tailnet's DNS without the `ts.net` route is set, as before an exit node's default routes are applied, a
    /// name under `ts.net` that MagicDNS doesn't know no longer goes to the Mac's resolver; the rest still answers (#46).
    #[tokio::test]
    async fn without_its_route_ts_net_no_longer_goes_to_the_network() {
        let (at, sent) = network_resolver().await;
        let mut view = view(magic().with_ts_net_route(&[at]), Routes::default());
        view.records
            .add("device.other.ts.net", "100.64.0.9".parse().unwrap());
        let dns = Dns::default();
        dns.set_view(view);
        dns.set_tailnet(magic());
        let ask = |name: &str| {
            let query = query(name);
            let dns = &dns;
            async move { dns.answer(&no_tunnel, &query, false).await.unwrap() }
        };
        let missing = ask("missing.other.ts.net").await;
        assert!(lock(&sent).is_empty(), "the name went to the network");
        assert_ne!(Packet::parse(&missing).unwrap().rcode(), RCODE::NoError);
        let shared = ask("device.other.ts.net").await;
        assert_eq!(Packet::parse(&shared).unwrap().answers.len(), 1);
    }

    /// A network resolver for `ts.net` that doesn't answer gives SERVFAIL, in the time any other route's resolver
    /// that doesn't answer takes.
    #[tokio::test]
    async fn a_network_resolver_that_does_not_answer_gives_servfail_in_the_usual_time() {
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = dead.local_addr().unwrap();
        let tailnet = TailnetDns {
            routes: BTreeMap::from([("corp.example".into(), vec![Resolver::Plain(at)])]),
            ..magic()
        }
        .with_ts_net_route(&[at]);
        let dns = Dns::default();
        dns.set_view(view(tailnet, Routes::default()));
        let timed = |name: &str| {
            let query = query(name);
            let dns = &dns;
            async move {
                let start = Instant::now();
                let reply = dns.answer(&no_tunnel, &query, false).await.unwrap();
                (Packet::parse(&reply).unwrap().rcode(), start.elapsed())
            }
        };
        let ((ts_net, ts_net_took), (corp, corp_took)) =
            tokio::join!(timed("unknown.ts.net"), timed("host.corp.example"));
        assert_eq!((ts_net, corp), (RCODE::ServerFailure, RCODE::ServerFailure));
        for took in [ts_net_took, corp_took] {
            assert!(
                took >= TIMEOUT && took < TIMEOUT + Duration::from_secs(1),
                "{took:?}"
            );
        }
    }
}
