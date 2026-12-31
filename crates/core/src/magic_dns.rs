//! MagicDNS: the answers for the tailnet's own names, given at `100.100.100.100`.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use ipnet::IpNet;
use simple_dns::{
    CLASS, Name, OPCODE, Packet, PacketFlag, QCLASS, QTYPE, Question, RCODE, ResourceRecord, TYPE,
    rdata::{A, AAAA, PTR, RData},
};

/// How long answers may be cached, in seconds: as Go's MagicDNS.
pub const TTL: u32 = 600;

/// The tailnet's IPv4 range, whose reverse names MagicDNS answers.
pub const TAILNET_V4: IpNet =
    IpNet::V4(ipnet::Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10));

/// The tailnet's IPv6 range, whose reverse names MagicDNS answers.
pub const TAILNET_V6: IpNet = IpNet::V6(ipnet::Ipv6Net::new_assert(
    Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0),
    48,
));

/// The names MagicDNS knows, and the domains it answers for alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Records {
    names: BTreeMap<String, Vec<IpAddr>>,
    reverse: BTreeMap<IpAddr, String>,
    domains: Vec<String>,
}

/// What to do with a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Send this reply.
    Reply(Vec<u8>),
    /// Not a name of the tailnet: ask another resolver. The name, lower-cased, without the final dot.
    Forward(String),
    /// Not a query at all: send nothing.
    Drop,
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn in_domain(name: &str, domain: &str) -> bool {
    name == domain
        || name
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.'))
}

impl Records {
    /// No names yet; names under `domains` (such as the tailnet's `example.ts.net`) are answered
    /// here alone, so unknown ones get NXDOMAIN instead of being forwarded.
    pub fn new<S: AsRef<str>>(domains: &[S]) -> Self {
        Self {
            domains: domains.iter().map(|d| normalize(d.as_ref())).collect(),
            ..Self::default()
        }
    }

    /// Answers names under `domains` here alone from now on, in place of those it was made with.
    pub fn set_domains<S: AsRef<str>>(&mut self, domains: &[S]) {
        self.domains = domains.iter().map(|d| normalize(d.as_ref())).collect();
    }

    /// The names it has.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.names.keys().map(String::as_str)
    }

    /// Adds an address for a name. The first name given for an address is the one its reverse
    /// lookup answers.
    pub fn add(&mut self, name: &str, address: IpAddr) {
        let name = normalize(name);
        if name.is_empty() {
            return;
        }
        self.reverse.entry(address).or_insert_with(|| name.clone());
        let addresses = self.names.entry(name).or_default();
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }

    /// The addresses of a name, if MagicDNS knows it.
    pub fn lookup(&self, name: &str) -> Option<&[IpAddr]> {
        self.names.get(&normalize(name)).map(Vec::as_slice)
    }

    fn authoritative(&self, name: &str) -> bool {
        self.domains.iter().any(|d| in_domain(name, d))
    }
}

/// The address a reverse name (`4.3.2.1.in-addr.arpa`, or 32 nibbles and `ip6.arpa`) stands for.
fn reverse_address(name: &str) -> Option<IpAddr> {
    if let Some(rest) = name.strip_suffix(".in-addr.arpa") {
        let octets: Vec<u8> = rest
            .split('.')
            .map(|p| p.parse().ok())
            .collect::<Option<_>>()?;
        let [d, c, b, a] = octets.try_into().ok()?;
        return Some(Ipv4Addr::new(a, b, c, d).into());
    }
    let rest = name.strip_suffix(".ip6.arpa")?;
    let nibbles: Vec<u8> = rest
        .split('.')
        .map(|p| u8::from_str_radix(p, 16).ok().filter(|_| p.len() == 1))
        .collect::<Option<_>>()?;
    if nibbles.len() != 32 {
        return None;
    }
    let bits = nibbles
        .iter()
        .rev()
        .fold(0u128, |acc, n| (acc << 4) | u128::from(*n));
    Some(Ipv6Addr::from(bits).into())
}

/// A query for the IPv4 addresses of `name`; `None` if it is not a valid name.
pub fn address_query(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut packet = Packet::new_query(id);
    packet.set_flags(PacketFlag::RECURSION_DESIRED);
    packet.questions.push(Question::new(
        Name::new(name).ok()?,
        QTYPE::TYPE(TYPE::A),
        QCLASS::CLASS(CLASS::IN),
        false,
    ));
    packet.build_bytes_vec().ok()
}

/// The IPv4 addresses in a reply.
pub fn addresses_in(reply: &[u8]) -> Vec<IpAddr> {
    let Ok(packet) = Packet::parse(reply) else {
        return Vec::new();
    };
    packet
        .answers
        .iter()
        .filter_map(|rr| match &rr.rdata {
            RData::A(a) => Some(Ipv4Addr::from(a.address).into()),
            _ => None,
        })
        .collect()
}

/// A reply with only a header: for queries that can't be answered as asked.
fn error_reply(query: &[u8], rcode: RCODE) -> Answer {
    let Some(header) = query.get(..12) else {
        return Answer::Drop;
    };
    let opcode = header[2] & 0b0111_1000;
    let rd = header[2] & 0b0000_0001;
    let mut reply = vec![0; 12];
    reply[..2].copy_from_slice(&header[..2]);
    reply[2] = 0b1000_0000 | opcode | rd;
    reply[3] = 0b1000_0000 | rcode as u8;
    Answer::Reply(reply)
}

/// SERVFAIL for a query: for one no resolver answered.
pub fn failure(query: &[u8]) -> Answer {
    error_reply(query, RCODE::ServerFailure)
}

/// Answers one DNS query (the payload of a UDP packet) from `records`.
pub fn answer(records: &Records, query: &[u8]) -> Answer {
    let Ok(packet) = Packet::parse(query) else {
        return error_reply(query, RCODE::FormatError);
    };
    if packet.has_flags(PacketFlag::RESPONSE) {
        return Answer::Drop;
    }
    if packet.opcode() != OPCODE::StandardQuery {
        return error_reply(query, RCODE::NotImplemented);
    }
    let [question] = packet.questions.as_slice() else {
        return error_reply(query, RCODE::FormatError);
    };
    let name = normalize(&question.qname.to_string());
    if !matches!(question.qclass, QCLASS::CLASS(CLASS::IN) | QCLASS::ANY) {
        return Answer::Forward(name);
    }

    let mut reply = Packet::new_reply(packet.id());
    reply.set_flags(PacketFlag::AUTHORITATIVE_ANSWER | PacketFlag::RECURSION_AVAILABLE);
    if packet.has_flags(PacketFlag::RECURSION_DESIRED) {
        reply.set_flags(PacketFlag::RECURSION_DESIRED);
    }
    reply.questions.push(question.clone());

    let qname = question.qname.clone();
    let record = |rdata| ResourceRecord::new(qname.clone(), CLASS::IN, TTL, rdata);

    if let Some(addresses) = records.lookup(&name) {
        for address in addresses {
            let rdata = match (question.qtype, address) {
                (QTYPE::TYPE(TYPE::A) | QTYPE::ANY, IpAddr::V4(v4)) => RData::A(A::from(*v4)),
                (QTYPE::TYPE(TYPE::AAAA) | QTYPE::ANY, IpAddr::V6(v6)) => {
                    RData::AAAA(AAAA::from(*v6))
                }
                _ => continue,
            };
            reply.answers.push(record(rdata));
        }
    } else if let Some(address) = reverse_address(&name) {
        if let Some(target) = records.reverse.get(&address) {
            if matches!(question.qtype, QTYPE::TYPE(TYPE::PTR) | QTYPE::ANY) {
                let target = Name::new_unchecked(target).into_owned();
                reply.answers.push(record(RData::PTR(PTR(target))));
            }
        } else if TAILNET_V4.contains(&address) || TAILNET_V6.contains(&address) {
            *reply.rcode_mut() = RCODE::NameError;
        } else {
            return Answer::Forward(name);
        }
    } else if records.authoritative(&name) {
        *reply.rcode_mut() = RCODE::NameError;
    } else {
        return Answer::Forward(name);
    }

    match reply.build_bytes_vec_compressed() {
        Ok(bytes) => Answer::Reply(bytes),
        Err(_) => error_reply(query, RCODE::ServerFailure),
    }
}

/// The most bytes one DNS message to macOS may have over UDP through the tunnel: its MTU of 1280, less the IP and UDP
/// headers, for IPv4 and IPv6.
const TUNNEL_MTU: usize = 1280;

/// `reply` as it may go back over UDP to the client that sent `query`, over IPv6 if `v6`: as it is if it fits the
/// client's limit (512 bytes, or its EDNS size if larger, RFC 6891 6.2.3) and one packet of the tunnel, else a minimal
/// reply with TC set, so that the client asks again over TCP. The minimal reply is the header, the question and the
/// reply's OPT record if the query had EDNS and it fits (RFC 6891 7), as Go's forwarder does; just the header if the
/// reply can't be read.
pub fn fit_for_udp(reply: Vec<u8>, query: &[u8], v6: bool) -> Vec<u8> {
    let edns = Packet::parse(query)
        .ok()
        .and_then(|query| query.opt().map(|opt| opt.udp_packet_size));
    let room = TUNNEL_MTU - if v6 { 40 } else { 20 } - 8;
    let limit = edns
        .map_or(512, |size| usize::from(size).max(512))
        .min(room);
    if reply.len() <= limit || reply.len() < 12 {
        return reply;
    }
    let header_only = || {
        let mut out = reply[..12].to_vec();
        out[2] |= 0x02;
        out[4..12].fill(0);
        out
    };
    let Ok(parsed) = Packet::parse(&reply) else {
        return header_only();
    };
    let minimal = |with_opt: bool| {
        let mut out = Packet::new_reply(parsed.id());
        out.questions = parsed.questions.clone();
        *out.rcode_mut() = parsed.rcode();
        if with_opt {
            *out.opt_mut() = parsed.opt().cloned();
        }
        out.build_bytes_vec()
            .ok()
            .filter(|bytes| bytes.len() <= limit)
    };
    let Some(mut out) = minimal(edns.is_some()).or_else(|| minimal(false)) else {
        return header_only();
    };
    // The reply's own flags and code, with TC.
    out[2..4].copy_from_slice(&reply[2..4]);
    out[2] |= 0x02;
    out
}

#[cfg(test)]
mod tests {
    use simple_dns::Question;

    use super::*;

    #[test]
    fn a_resolvers_addresses_are_asked_for_and_read() {
        let query = address_query(7, "dns.example.com").unwrap();
        let asked = Packet::parse(&query).unwrap();
        assert_eq!(asked.id(), 7);
        assert_eq!(asked.questions[0].qname.to_string(), "dns.example.com");
        assert!(addresses_in(&query).is_empty());

        let mut reply = Packet::new_reply(7);
        let name = Name::new("dns.example.com").unwrap();
        let address = Ipv4Addr::new(192, 0, 2, 53);
        reply.answers.push(ResourceRecord::new(
            name,
            CLASS::IN,
            60,
            RData::A(address.into()),
        ));
        assert_eq!(
            addresses_in(&reply.build_bytes_vec().unwrap()),
            [IpAddr::from(address)]
        );
        assert!(addresses_in(b"no reply").is_empty());
    }

    fn records() -> Records {
        let mut records = Records::new(&["example.ts.net."]);
        records.add("mini.example.ts.net.", "100.64.0.2".parse().unwrap());
        records.add("mini.example.ts.net", "fd7a:115c:a1e0::2".parse().unwrap());
        records.add("printer.example.ts.net", "100.64.0.9".parse().unwrap());
        records
    }

    fn query(name: &str, qtype: TYPE) -> Vec<u8> {
        let mut packet = Packet::new_query(0x1234);
        packet.set_flags(PacketFlag::RECURSION_DESIRED);
        packet.questions.push(Question::new(
            Name::new_unchecked(name),
            QTYPE::TYPE(qtype),
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        packet.build_bytes_vec().unwrap()
    }

    /// The reply's code and its answers' data, as text.
    fn reply(answer: Answer) -> (RCODE, Vec<String>) {
        let Answer::Reply(bytes) = answer else {
            panic!("no reply: {answer:?}");
        };
        let packet = Packet::parse(&bytes).unwrap();
        assert_eq!(packet.id(), 0x1234);
        assert!(packet.has_flags(PacketFlag::RESPONSE | PacketFlag::RECURSION_DESIRED));
        let answers = packet
            .answers
            .iter()
            .map(|rr| match &rr.rdata {
                RData::A(a) => Ipv4Addr::from(a.address).to_string(),
                RData::AAAA(a) => Ipv6Addr::from(a.address).to_string(),
                RData::PTR(p) => p.0.to_string(),
                other => format!("{other:?}"),
            })
            .collect();
        (packet.rcode(), answers)
    }

    #[test]
    fn addresses_of_a_device() {
        let records = records();
        assert_eq!(
            reply(answer(&records, &query("mini.example.ts.net", TYPE::A))),
            (RCODE::NoError, vec!["100.64.0.2".into()])
        );
        assert_eq!(
            reply(answer(&records, &query("mini.example.ts.net", TYPE::AAAA))),
            (RCODE::NoError, vec!["fd7a:115c:a1e0::2".into()])
        );
        // A known name with no address of the asked kind: no answers, but no error.
        assert_eq!(
            reply(answer(
                &records,
                &query("printer.example.ts.net", TYPE::AAAA)
            )),
            (RCODE::NoError, vec![])
        );
    }

    #[test]
    fn case_and_the_final_dot_do_not_matter() {
        let records = records();
        assert_eq!(
            reply(answer(&records, &query("MINI.Example.TS.net.", TYPE::A))),
            (RCODE::NoError, vec!["100.64.0.2".into()])
        );
    }

    #[test]
    fn reverse_names() {
        let records = records();
        assert_eq!(
            reply(answer(
                &records,
                &query("2.0.64.100.in-addr.arpa", TYPE::PTR)
            )),
            (RCODE::NoError, vec!["mini.example.ts.net".into()])
        );
        let v6 = "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa";
        assert_eq!(
            reply(answer(&records, &query(v6, TYPE::PTR))),
            (RCODE::NoError, vec!["mini.example.ts.net".into()])
        );
        // An unused tailnet address is ours to deny; another network's is not.
        assert_eq!(
            reply(answer(
                &records,
                &query("7.0.64.100.in-addr.arpa", TYPE::PTR)
            ))
            .0,
            RCODE::NameError
        );
        assert_eq!(
            answer(&records, &query("1.1.168.192.in-addr.arpa", TYPE::PTR)),
            Answer::Forward("1.1.168.192.in-addr.arpa".into())
        );
    }

    #[test]
    fn unknown_names() {
        let records = records();
        assert_eq!(
            reply(answer(&records, &query("gone.example.ts.net", TYPE::A))),
            (RCODE::NameError, vec![])
        );
        assert_eq!(
            answer(&records, &query("WWW.apple.com.", TYPE::A)),
            Answer::Forward("www.apple.com".into())
        );
        // Only whole labels count: this is not under example.ts.net.
        assert_eq!(
            answer(&records, &query("notexample.ts.net", TYPE::A)),
            Answer::Forward("notexample.ts.net".into())
        );
    }

    #[test]
    fn malformed_queries() {
        let records = records();
        let mut bad = query("mini.example.ts.net", TYPE::A);
        bad.truncate(16);
        assert_eq!(reply(answer(&records, &bad)), (RCODE::FormatError, vec![]));
        assert_eq!(answer(&records, &[0x12, 0x34, 0x01]), Answer::Drop);
        assert_eq!(
            reply(failure(&query("a.b", TYPE::A))).0,
            RCODE::ServerFailure
        );

        let mut response = Packet::new_reply(0x1234);
        response.set_flags(PacketFlag::RECURSION_DESIRED);
        let response = response.build_bytes_vec().unwrap();
        assert_eq!(answer(&records, &response), Answer::Drop);
    }

    /// A reply with `n` addresses for the question of `query`.
    fn many(query: &[u8], n: usize) -> Vec<u8> {
        let query = Packet::parse(query).unwrap();
        let mut reply = Packet::new_reply(query.id());
        reply.set_flags(PacketFlag::RECURSION_AVAILABLE);
        reply.questions = query.questions.clone();
        *reply.opt_mut() = query.opt().cloned();
        for i in 0..n {
            reply.answers.push(ResourceRecord::new(
                query.questions[0].qname.clone(),
                CLASS::IN,
                60,
                RData::A(A {
                    address: Ipv4Addr::new(192, 0, 2, i as u8).into(),
                }),
            ));
        }
        reply.build_bytes_vec_compressed().unwrap()
    }

    fn with_edns(size: Option<u16>) -> Vec<u8> {
        let asked = address_query(9, "big.example.com").unwrap();
        let mut query = Packet::parse(&asked).unwrap();
        if let Some(size) = size {
            *query.opt_mut() = Some(simple_dns::rdata::OPT {
                opt_codes: vec![],
                udp_packet_size: size,
                version: 0,
            });
        }
        query.build_bytes_vec().unwrap()
    }

    /// A reply too large for the client or the tunnel becomes header and question with TC, keeping the OPT record
    /// for a client with EDNS; one that fits is left as it is.
    #[test]
    fn a_reply_too_large_for_udp_is_cut_to_its_question() {
        for (edns, v6) in [
            (None, false),
            (Some(1232), false),
            (Some(4096), false),
            (Some(4096), true),
        ] {
            let query = with_edns(edns);
            let large = many(&query, 180);
            assert!(large.len() > 2900, "{}", large.len());
            let fitted = fit_for_udp(large.clone(), &query, v6);
            assert!(fitted.len() <= 512, "{edns:?}: {}", fitted.len());
            let fitted = Packet::parse(&fitted).unwrap();
            assert!(fitted.has_flags(
                PacketFlag::TRUNCATION | PacketFlag::RESPONSE | PacketFlag::RECURSION_AVAILABLE
            ));
            assert_eq!(fitted.id(), 9);
            assert_eq!(
                fitted.questions[0].qname.to_string(),
                "big.example.com",
                "the question, and only it"
            );
            assert_eq!(fitted.questions.len(), 1);
            assert!(fitted.answers.is_empty());
            assert_eq!(fitted.opt().map(|opt| opt.udp_packet_size), edns);
        }
        // About 1000 bytes: too large without EDNS, fine with 1232.
        let middle = |edns| {
            let query = with_edns(edns);
            let reply = many(&query, 60);
            (reply.clone(), fit_for_udp(reply, &query, false))
        };
        let (reply, fitted) = middle(Some(1232));
        assert_eq!(fitted, reply);
        let (_, fitted) = middle(None);
        assert!(
            Packet::parse(&fitted)
                .unwrap()
                .has_flags(PacketFlag::TRUNCATION)
        );
        // 4096 is more than the tunnel carries in one packet.
        let query = with_edns(Some(4096));
        let reply = many(&query, 80);
        assert!(reply.len() > 1252);
        assert!(
            Packet::parse(&fit_for_udp(reply, &query, false))
                .unwrap()
                .has_flags(PacketFlag::TRUNCATION)
        );
    }

    #[test]
    fn a_reply_that_cant_be_read_keeps_only_its_header() {
        let query = with_edns(None);
        let mut junk = many(&query, 100);
        junk.truncate(600);
        let fitted = fit_for_udp(junk.clone(), &query, false);
        assert_eq!(fitted.len(), 12);
        assert_eq!(fitted[2], junk[2] | 0x02);
        assert_eq!(&fitted[4..12], &[0; 8]);
    }
}
