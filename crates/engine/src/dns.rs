//! DNS in the engine: queries macOS sends to MagicDNS's addresses are answered here, and those for
//! other names are forwarded. See docs/plan.md, phase 5.
//!
//! A resolver the tunnel's routes carry (a tailnet or subnet address, or anything while an exit
//! node is on) is asked with packets from this device's tailnet address, sent into the fork; its
//! answer is taken out of the packets for macOS by port. Any other resolver is asked from an
//! ordinary socket, which macOS keeps out of the tunnel. Resolvers over HTTPS: see [`crate::doh`].

use crate::watched::Watched;
use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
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
    net::UdpSocket,
    sync::{Semaphore, oneshot},
};

use crate::{
    doh::{Doh, Via},
    lock,
};

/// How long a forwarded query may take in all, across its resolvers.
const TIMEOUT: Duration = Duration::from_secs(5);
/// The least time each resolver is given, when one is asked on its own.
const MIN_PER_RESOLVER: Duration = Duration::from_secs(1);
/// How long a resolver has before the next of the same route is asked as well; the first answer is taken.
const STAGGER: Duration = Duration::from_millis(200);
/// How long a resolver that didn't answer is asked after the others of its route.
const FAILING_FOR: Duration = Duration::from_secs(60);
/// The most queries answered at once; more are dropped, and macOS asks again.
const MAX_IN_FLIGHT: usize = 256;
/// The source ports of queries sent through the tunnel: below macOS's ephemeral ports, so they
/// never meet a flow of its own.
pub(crate) const PORTS: RangeInclusive<u16> = 40000..=49151;
/// The largest DNS message over UDP.
pub(crate) const MAX_MESSAGE: usize = 65535;

/// What DNS answers with; the engine replaces it at each refresh.
#[derive(Debug, Default)]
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
}

type Waiting = HashMap<u16, (SocketAddr, oneshot::Sender<Vec<u8>>)>;

/// The engine's DNS.
pub struct Dns {
    view: Mutex<Arc<View>>,
    waiting: Watched<Waiting>,
    next_port: AtomicU16,
    in_flight: Arc<Semaphore>,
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
        let reply = self.answer(send, query).await?;
        udp::build(server, client, &reply)
    }

    /// Answers a query to MagicDNS, over UDP or TCP: the reply's bytes, if there is one.
    pub async fn answer(
        &self,
        send: &(dyn Fn(Vec<u8>) -> Result<(), String> + Sync),
        query: &[u8],
    ) -> Option<Vec<u8>> {
        let Ok(_permit) = self.in_flight.clone().try_acquire_owned() else {
            tracing::warn!("too many DNS queries at once; one was dropped");
            return None;
        };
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
                    Upstream::Resolvers(resolvers) => {
                        self.forward(&view, resolvers, query, send).await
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
                asking.push(async move { (i, self.ask(view, resolver, query, send).await) });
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
    ) -> Result<Vec<u8>, String> {
        match resolver {
            Resolver::Plain(at) => self.ask_plain(view, *at, query, send, TIMEOUT).await,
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

    async fn ask_plain(
        &self,
        view: &View,
        resolver: SocketAddr,
        query: &[u8],
        send: &(dyn Fn(Vec<u8>) -> Result<(), String> + Sync),
        wait: Duration,
    ) -> Result<Vec<u8>, String> {
        if view.routes.carries(resolver.ip()) {
            self.ask_through_tunnel(view, resolver, query, send, wait)
                .await
        } else {
            ask_directly(resolver, query, wait).await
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
                .ask_plain(view, *at, &query, send, MIN_PER_RESOLVER)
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
        send(packet)?;
        let reply = tokio::time::timeout(wait, reply)
            .await
            .map_err(|_| "no answer in time")?
            .map_err(|_| "the engine stopped")?;
        drop(claim);
        Ok(reply)
    }
}

/// A query for the root's name servers, with this id: a header asking for recursion with one question,
/// the root name, type NS, class IN.
fn root_query(id: u16) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend_from_slice(&[0, 0, 2, 0, 1]);
    query
}

/// Asks a resolver from an ordinary socket, which macOS keeps out of the tunnel.
async fn ask_directly(
    resolver: SocketAddr,
    query: &[u8],
    wait: Duration,
) -> Result<Vec<u8>, String> {
    let local: SocketAddr = match resolver {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let text = |e: std::io::Error| e.to_string();
    let socket = UdpSocket::bind(local).await.map_err(text)?;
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
}
