//! DNS in the engine: queries macOS sends to MagicDNS's addresses are answered here, and those for
//! other names are forwarded. See docs/plan.md, phase 5.
//!
//! A resolver the tunnel's routes carry (a tailnet or subnet address, or anything while an exit
//! node is on) is asked with packets from this device's tailnet address, sent into the fork; its
//! answer is taken out of the packets for macOS by port. Any other resolver is asked from an
//! ordinary socket, which macOS keeps out of the tunnel. Resolvers over HTTPS: see [`crate::doh`].

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::RangeInclusive,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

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
/// The least time each resolver is given.
const MIN_PER_RESOLVER: Duration = Duration::from_secs(1);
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
    waiting: Mutex<Waiting>,
    next_port: AtomicU16,
    in_flight: Arc<Semaphore>,
    /// The resolvers asked over HTTPS.
    pub(crate) doh: Doh,
}

/// Whether a datagram is a query to MagicDNS.
pub fn is_query(datagram: &udp::Datagram) -> bool {
    let to = datagram.dst.ip();
    datagram.dst.port() == PORT
        && (to == IpAddr::V4(MAGIC_DNS_V4) || to == IpAddr::V6(MAGIC_DNS_V6))
}

/// A port waited on; given back when dropped, also when the query is given up.
struct Claim<'a> {
    waiting: &'a Mutex<Waiting>,
    port: u16,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        lock(self.waiting).remove(&self.port);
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
            waiting: Mutex::default(),
            next_port: AtomicU16::new(*PORTS.start()),
            in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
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
        let mut waiting = lock(&self.waiting);
        if waiting.is_empty() {
            return false;
        }
        let Some(datagram) = udp::parse(packet) else {
            return false;
        };
        let port = datagram.dst.port();
        if !matches!(waiting.get(&port), Some((resolver, _)) if *resolver == datagram.src) {
            return false;
        }
        if let Some((_, reply)) = waiting.remove(&port) {
            let _ = reply.send(datagram.payload.to_vec());
        }
        true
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
                        tokio::time::timeout(TIMEOUT, self.forward(&view, resolvers, query, send))
                            .await
                            .ok()
                            .flatten()
                    }
                    Upstream::Nowhere => None,
                };
                match forwarded {
                    Some(bytes) => bytes,
                    None => reply_bytes(magic_dns::failure(query))?,
                }
            }
        };
        udp::build(server, client, &reply)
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

    /// Asks each resolver in turn until one answers.
    async fn forward(
        &self,
        view: &View,
        resolvers: &[Resolver],
        query: &[u8],
        send: &(dyn Fn(Vec<u8>) -> Result<(), String> + Sync),
    ) -> Option<Vec<u8>> {
        let count = u32::try_from(resolvers.len()).unwrap_or(u32::MAX).max(1);
        let each = (TIMEOUT / count).max(MIN_PER_RESOLVER);
        for resolver in resolvers {
            let asked = match resolver {
                Resolver::Plain(at) => self.ask_plain(view, *at, query, send, each).await,
                Resolver::Https(https) => {
                    let reach = |ip| match view.addresses {
                        Some((v4, v6)) if view.routes.carries(ip) => Via::Tunnel(match ip {
                            IpAddr::V4(_) => v4.into(),
                            IpAddr::V6(_) => v6.into(),
                        }),
                        _ => Via::Outside,
                    };
                    let find = self.addresses(view, https, send);
                    self.doh.ask(https, query, each, reach, find).await
                }
            };
            match asked {
                Ok(reply) if answers(&reply, query) => return Some(reply),
                Ok(_) => tracing::debug!(?resolver, "a DNS reply did not match its query"),
                Err(message) => tracing::debug!(?resolver, %message, "a resolver did not answer"),
            }
        }
        None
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
            let id = self.next_port.load(Ordering::Relaxed);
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
        let mut waiting = lock(&self.waiting);
        let span = PORTS.end() - PORTS.start() + 1;
        for _ in 0..span {
            let offset = self.next_port.fetch_add(1, Ordering::Relaxed) % span;
            let port = PORTS.start() + offset;
            if let std::collections::hash_map::Entry::Vacant(entry) = waiting.entry(port) {
                let (sender, receiver) = oneshot::channel();
                entry.insert((resolver, sender));
                let claim = Claim {
                    waiting: &self.waiting,
                    port,
                };
                return Some((claim, receiver));
            }
        }
        None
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
        assert!(lock(&dns.waiting).is_empty());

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
        assert!(lock(&dns.waiting).is_empty());
    }
}
