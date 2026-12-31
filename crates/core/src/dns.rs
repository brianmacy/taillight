//! The tailnet's DNS: what macOS is told to ask the tunnel, and where names MagicDNS does not know
//! are sent. See docs/plan.md, phase 5.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use crate::tunnel_settings::DnsSettings;

/// MagicDNS's IPv4 address.
pub const MAGIC_DNS_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
/// MagicDNS's IPv6 address.
pub const MAGIC_DNS_V6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);
/// The DNS port.
pub const PORT: u16 = 53;

/// The domain of the tailnets on Tailscale's own control server. Control may stop sending a route for it to a node
/// of capability version 154 or later (#43), and then Taillight routes it itself: [`TailnetDns::with_ts_net_route`].
pub const TS_NET: &str = "ts.net";

/// The most names under `ts.net` that [`TailnetDns::with_names_under_ts_net`] gives macOS as match domains of their own.
/// macOS documents no limit, but Tailscale routes all of `ts.net` rather than each peer's name to avoid such limits
/// (af91a8820); a tailnet's own domains and routes never count against it.
pub const MOST_TS_NET_NAMES: usize = 64;

/// A DNS resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolver {
    /// Plain DNS at this address.
    Plain(SocketAddr),
    /// DNS over HTTPS.
    Https(HttpsResolver),
}

/// A resolver asked over HTTPS (RFC 8484).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HttpsResolver {
    /// Its name or address, without brackets.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// The path to post queries to.
    pub path: String,
    /// Its addresses, if the tailnet gives them.
    pub bootstrap: Vec<IpAddr>,
}

/// The tailnet's DNS settings, as the netmap gives them, with only the resolvers Taillight can use:
/// plain DNS and DNS over HTTPS.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TailnetDns {
    /// Whether MagicDNS is on.
    pub magic_dns: bool,
    /// Domains to try for short names, the tailnet's own first.
    pub search_domains: Vec<String>,
    /// Split DNS: a domain and its resolvers. No resolvers: MagicDNS alone answers for it.
    pub routes: BTreeMap<String, Vec<Resolver>>,
    /// Resolvers for every other name, when the tailnet overrides the Mac's own DNS.
    pub resolvers: Vec<Resolver>,
    /// Whether the tailnet overrides the Mac's DNS with resolvers none of which Taillight can use.
    pub unusable: bool,
}

/// Where a name that MagicDNS does not know goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upstream<'a> {
    /// To these resolvers, the first that answers.
    Resolvers(&'a [Resolver]),
    /// Nowhere: the answer is SERVFAIL.
    Nowhere,
}

/// The reverse zones of the tailnet's addresses: `64.100.in-addr.arpa` to `127.100.in-addr.arpa`,
/// and its IPv6 range.
pub fn reverse_zones() -> Vec<String> {
    let mut zones: Vec<String> = (64..=127)
        .map(|n| format!("{n}.100.in-addr.arpa"))
        .collect();
    zones.push("0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa".into());
    zones
}

/// Whether `address` is one of MagicDNS's own.
pub fn is_magic_dns_address(address: IpAddr) -> bool {
    address == IpAddr::V4(MAGIC_DNS_V4) || address == IpAddr::V6(MAGIC_DNS_V6)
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

impl TailnetDns {
    /// The domains MagicDNS answers for alone: those without resolvers and, with MagicDNS on, the
    /// search domains and the reverse zones.
    pub fn magic_domains(&self) -> Vec<String> {
        let mut domains: Vec<String> = self
            .routes
            .iter()
            .filter(|(_, resolvers)| resolvers.is_empty())
            .map(|(domain, _)| normalize(domain))
            .collect();
        if self.magic_dns {
            domains.extend(self.search_domains.iter().map(|d| normalize(d)));
            domains.extend(reverse_zones());
        }
        domains.sort();
        domains.dedup();
        domains
    }

    /// Whether every name is to be asked here: the tailnet overrides the Mac's DNS, or an exit
    /// node is on and there are resolvers to ask through it.
    pub fn takes_all_names(&self, exit_node: bool, exit_node_resolvers: &[IpAddr]) -> bool {
        !self.resolvers.is_empty() || (exit_node && !exit_node_resolvers.is_empty())
    }

    /// What macOS is told: ask MagicDNS's addresses for the tailnet's domains, or for every name.
    /// `None` if there is nothing for the tunnel to answer.
    pub fn settings(&self, exit_node: bool, exit_node_resolvers: &[IpAddr]) -> Option<DnsSettings> {
        let search_domains: Vec<String> =
            self.search_domains.iter().map(|d| normalize(d)).collect();
        let match_domains = if self.takes_all_names(exit_node, exit_node_resolvers) {
            // macOS searches the tunnel's search domains only for queries bound to its interface. Match
            // domains it searches for all, so that short names resolve, but `""` names none.
            let mut domains = vec![String::new()];
            domains.extend(search_domains.iter().cloned());
            domains
        } else {
            let mut domains: Vec<String> = self.routes.keys().map(|d| normalize(d)).collect();
            domains.extend(self.magic_domains());
            domains.sort();
            domains.dedup();
            domains
        };
        if match_domains.is_empty() {
            return None;
        }
        Some(DnsSettings {
            servers: vec![MAGIC_DNS_V4.into(), MAGIC_DNS_V6.into()],
            match_domains,
            search_domains,
        })
    }

    /// Whether `ts.net` is to be asked here, with the network's own resolvers for the names MagicDNS doesn't know,
    /// as Go's `needsTSNetSplitRoute` decides (tailscale/tailscale af91a8820): MagicDNS is on, the tailnet doesn't
    /// take every name, control sent no route for `ts.net` itself, and a domain that MagicDNS answers for alone lies
    /// under `ts.net` without being it. So names of devices shared from other tailnets, `device.other.ts.net`, come
    /// to MagicDNS without a route for each tailnet. A tailnet of another control server, whose domain is elsewhere,
    /// leaves `ts.net` alone.
    pub fn needs_ts_net_route(&self) -> bool {
        self.magic_dns
            && self.resolvers.is_empty()
            && !self.unusable
            && !self.routes.keys().any(|domain| normalize(domain) == TS_NET)
            && self
                .magic_domains()
                .iter()
                .any(|domain| domain != TS_NET && in_domain(domain, TS_NET))
    }

    /// With `ts.net` routed to `network`, the resolvers of the network the Mac is on, where
    /// [`Self::needs_ts_net_route`]. MagicDNS's own addresses among them are left out, so that a query never comes
    /// back to it. Without any other, `ts.net` is left out too, as Go does.
    pub fn with_ts_net_route(mut self, network: &[SocketAddr]) -> Self {
        if !self.needs_ts_net_route() {
            return self;
        }
        let resolvers: Vec<Resolver> = network
            .iter()
            .filter(|at| !is_magic_dns_address(at.ip()))
            .map(|at| Resolver::Plain(*at))
            .collect();
        if !resolvers.is_empty() {
            self.routes.insert(TS_NET.into(), resolvers);
        }
        self
    }

    /// With `names` that MagicDNS knows under `ts.net`, but outside the tailnet's routes and domains, such as shared
    /// devices', as domains it answers for alone, where [`Self::needs_ts_net_route`], and without `ts.net` itself: for a
    /// Mac whose own resolving is encrypted, where the network's resolvers would be asked in the clear (#46). Every other
    /// name under `ts.net`, such as a Funnel's, stays with that resolving. At most [`MOST_TS_NET_NAMES`] are added, in
    /// their order; returns how many were left out.
    pub fn with_names_under_ts_net<'a>(
        mut self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> (Self, usize) {
        if !self.needs_ts_net_route() {
            return (self, 0);
        }
        let covered: Vec<String> = self
            .routes
            .keys()
            .map(|domain| normalize(domain))
            .chain(self.magic_domains())
            .collect();
        let mut wanted: Vec<String> = names
            .into_iter()
            .map(normalize)
            .filter(|name| {
                name != TS_NET
                    && in_domain(name, TS_NET)
                    && !covered.iter().any(|domain| in_domain(name, domain))
            })
            .collect();
        wanted.sort();
        wanted.dedup();
        let left_out = wanted.len().saturating_sub(MOST_TS_NET_NAMES);
        for name in wanted.into_iter().take(MOST_TS_NET_NAMES) {
            self.routes.insert(name, Vec::new());
        }
        (self, left_out)
    }

    /// Whether `name` is that of a resolver asked over HTTPS whose address is not known: it can't be asked
    /// for that itself.
    pub fn is_resolvers_name(&self, name: &str) -> bool {
        let name = normalize(name);
        self.routes
            .values()
            .flatten()
            .chain(&self.resolvers)
            .any(|r| matches!(r, Resolver::Https(https) if https.host == name && https.bootstrap.is_empty()))
    }

    /// Where a name MagicDNS does not answer goes: the most specific split-DNS route, else the
    /// tailnet's resolvers, else, with an exit node, `exit_node_resolvers`.
    pub fn upstream<'a>(
        &'a self,
        name: &str,
        exit_node: bool,
        exit_node_resolvers: &'a [Resolver],
    ) -> Upstream<'a> {
        let name = normalize(name);
        let route = self
            .routes
            .iter()
            .filter(|(domain, _)| in_domain(&name, &normalize(domain)))
            .max_by_key(|(domain, _)| normalize(domain).len());
        let resolvers = match route {
            Some((_, resolvers)) => resolvers.as_slice(),
            None if !self.resolvers.is_empty() => &self.resolvers,
            None if exit_node => exit_node_resolvers,
            None => &[],
        };
        if resolvers.is_empty() {
            Upstream::Nowhere
        } else {
            Upstream::Resolvers(resolvers)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolver(text: &str) -> Resolver {
        Resolver::Plain(text.parse().unwrap())
    }

    fn tailnet() -> TailnetDns {
        TailnetDns {
            magic_dns: true,
            search_domains: vec!["example.ts.net.".into()],
            routes: BTreeMap::from([
                ("corp.example".into(), vec![resolver("10.0.0.53:53")]),
                ("lab.corp.example".into(), vec![resolver("10.9.0.53:53")]),
                ("example.ts.net".into(), vec![]),
            ]),
            resolvers: vec![],
            unusable: false,
        }
    }

    const QUAD9: [IpAddr; 1] = [IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))];

    #[test]
    fn without_an_exit_node_only_the_tailnets_names_come_here() {
        let settings = tailnet().settings(false, &QUAD9).unwrap();
        assert_eq!(
            settings.servers,
            [IpAddr::from(MAGIC_DNS_V4), IpAddr::from(MAGIC_DNS_V6)]
        );
        assert!(settings.match_domains.contains(&"example.ts.net".into()));
        assert!(settings.match_domains.contains(&"corp.example".into()));
        assert!(
            settings
                .match_domains
                .contains(&"64.100.in-addr.arpa".into())
        );
        assert!(
            settings
                .match_domains
                .contains(&"127.100.in-addr.arpa".into())
        );
        assert!(!settings.match_domains.contains(&String::new()));
        assert_eq!(settings.search_domains, ["example.ts.net"]);
    }

    #[test]
    fn an_exit_node_takes_every_name() {
        let settings = tailnet().settings(true, &QUAD9).unwrap();
        assert_eq!(settings.match_domains, ["", "example.ts.net"]);
        // With nowhere to send them, they stay with the Mac's own resolvers.
        let settings = tailnet().settings(true, &[]).unwrap();
        assert!(!settings.match_domains.contains(&String::new()));
    }

    #[test]
    fn global_resolvers_take_every_name() {
        let dns = TailnetDns {
            resolvers: vec![resolver("1.1.1.1:53")],
            ..tailnet()
        };
        assert_eq!(
            dns.settings(false, &[]).unwrap().match_domains,
            ["", "example.ts.net"]
        );
    }

    #[test]
    fn a_resolver_over_https_takes_every_name_but_its_own() {
        let https = Resolver::Https(HttpsResolver {
            host: "dns.example".into(),
            port: 443,
            path: "/dns-query".into(),
            bootstrap: vec![],
        });
        let dns = TailnetDns {
            resolvers: vec![https.clone()],
            ..tailnet()
        };
        assert_eq!(
            dns.settings(false, &[]).unwrap().match_domains,
            ["", "example.ts.net"]
        );
        assert_eq!(
            dns.upstream("www.apple.com", false, &[]),
            Upstream::Resolvers(&[https])
        );
        assert!(dns.is_resolvers_name("DNS.example."));
        assert!(!dns.is_resolvers_name("www.dns.example"));

        // One whose address is known is asked for its own name like for any other.
        let known = TailnetDns {
            resolvers: vec![Resolver::Https(HttpsResolver {
                host: "dns.example".into(),
                port: 443,
                path: "/dns-query".into(),
                bootstrap: vec!["192.0.2.1".parse().unwrap()],
            })],
            ..tailnet()
        };
        assert!(!known.is_resolvers_name("dns.example"));
    }

    #[test]
    fn nothing_to_answer() {
        assert_eq!(TailnetDns::default().settings(false, &QUAD9), None);
    }

    #[test]
    fn where_names_go() {
        let dns = tailnet();
        let exit = [resolver("9.9.9.9:53")];
        assert_eq!(
            dns.upstream("host.corp.example.", false, &exit),
            Upstream::Resolvers(&[resolver("10.0.0.53:53")])
        );
        // The most specific route wins.
        assert_eq!(
            dns.upstream("a.lab.corp.example", false, &exit),
            Upstream::Resolvers(&[resolver("10.9.0.53:53")])
        );
        assert_eq!(
            dns.upstream("www.apple.com", true, &exit),
            Upstream::Resolvers(&exit)
        );
        assert_eq!(
            dns.upstream("www.apple.com", false, &exit),
            Upstream::Nowhere
        );
        let global = TailnetDns {
            resolvers: vec![resolver("1.1.1.1:53")],
            ..tailnet()
        };
        assert_eq!(
            global.upstream("www.apple.com", true, &exit),
            Upstream::Resolvers(&[resolver("1.1.1.1:53")])
        );
    }

    #[test]
    fn magic_domains() {
        let domains = tailnet().magic_domains();
        assert!(domains.contains(&"example.ts.net".into()));
        assert!(domains.contains(&"0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa".into()));
        assert!(!domains.contains(&"corp.example".into()));
        let off = TailnetDns {
            magic_dns: false,
            ..tailnet()
        };
        assert_eq!(off.magic_domains(), ["example.ts.net"]);
    }

    /// #46: shared devices' names, outside the tailnet's domains and routes, become domains of their own, at most
    /// [`MOST_TS_NET_NAMES`]; the tailnet's own domains stay whatever their number.
    #[test]
    fn names_under_ts_net_are_added_up_to_their_most() {
        let names: Vec<String> = (0..MOST_TS_NET_NAMES + 3)
            .map(|i| format!("device{i:03}.other.ts.net"))
            .chain([
                "mac.example.ts.net".into(),
                "host.lab.corp.example".into(),
                TS_NET.into(),
            ])
            .collect();
        let (dns, left_out) = tailnet().with_names_under_ts_net(names.iter().map(String::as_str));
        assert_eq!(left_out, 3);
        let added: Vec<&String> = dns
            .routes
            .keys()
            .filter(|d| d.ends_with("other.ts.net"))
            .collect();
        assert_eq!(added.len(), MOST_TS_NET_NAMES);
        assert_eq!(added[0], "device000.other.ts.net");
        assert!(!dns.routes.contains_key(TS_NET));
        for kept in tailnet().routes.keys() {
            assert_eq!(dns.routes.get(kept), tailnet().routes.get(kept), "{kept}");
        }
        assert!(dns.magic_domains().contains(&"example.ts.net".into()));
        // Not where control routes ts.net itself.
        let mut routed = tailnet();
        routed.routes.insert("ts.net".into(), vec![]);
        assert_eq!(
            routed
                .clone()
                .with_names_under_ts_net(["device.other.ts.net"]),
            (routed, 0)
        );
    }

    fn lan() -> [SocketAddr; 2] {
        [
            "192.168.1.1:53".parse().unwrap(),
            "[fd00::1]:53".parse().unwrap(),
        ]
    }

    fn routed_to_lan(dns: &TailnetDns) -> bool {
        dns.routes
            .get(TS_NET)
            .is_some_and(|resolvers| *resolvers == lan().map(Resolver::Plain).to_vec())
    }

    #[test]
    fn ts_net_goes_to_the_networks_resolvers_where_control_sends_no_route_for_it() {
        let dns = tailnet().with_ts_net_route(&lan());
        assert!(routed_to_lan(&dns));
        let settings = dns.settings(false, &QUAD9).unwrap();
        assert!(settings.match_domains.contains(&TS_NET.into()));
        // A shared device's name comes to MagicDNS, which knows it; an unknown one goes to the network; the
        // tailnet's own names stay MagicDNS's.
        assert_eq!(
            dns.upstream("unknown.ts.net", false, &[]),
            Upstream::Resolvers(&lan().map(Resolver::Plain))
        );
        assert_eq!(
            dns.upstream("device.other.ts.net.", false, &[]),
            Upstream::Resolvers(&lan().map(Resolver::Plain))
        );
        assert!(dns.magic_domains().contains(&"example.ts.net".into()));
        assert!(!dns.magic_domains().contains(&TS_NET.into()));
        // Everything else is as it was.
        assert_eq!(
            dns.upstream("host.lab.corp.example", false, &[]),
            Upstream::Resolvers(&[resolver("10.9.0.53:53")])
        );
    }

    #[test]
    fn controls_routes_win_over_ours() {
        for (domain, resolvers) in [
            ("ts.net.", vec![resolver("199.247.155.53:53")]),
            ("TS.NET", vec![]),
        ] {
            let mut dns = tailnet();
            dns.routes.insert(domain.into(), resolvers.clone());
            assert!(!dns.needs_ts_net_route());
            assert_eq!(dns.clone().with_ts_net_route(&lan()), dns);
        }
        // A more specific route keeps its own resolvers beside ours.
        let mut dns = tailnet();
        dns.routes
            .insert("other.ts.net".into(), vec![resolver("10.0.0.53:53")]);
        let dns = dns.with_ts_net_route(&lan());
        assert!(routed_to_lan(&dns));
        assert_eq!(
            dns.upstream("device.other.ts.net", false, &[]),
            Upstream::Resolvers(&[resolver("10.0.0.53:53")])
        );
    }

    #[test]
    fn ts_net_is_left_alone_unless_a_domain_of_magic_dns_lies_under_it() {
        for domains in [
            vec!["tailnet.example.com"],
            vec!["notts.net"],
            vec!["ts.net"],
            vec!["example.ts.net.org"],
        ] {
            let dns = TailnetDns {
                magic_dns: true,
                search_domains: domains.iter().map(|d| d.to_string()).collect(),
                ..TailnetDns::default()
            };
            assert!(!dns.needs_ts_net_route(), "{domains:?}");
            assert_eq!(dns.clone().with_ts_net_route(&lan()), dns, "{domains:?}");
        }
        let dns = TailnetDns {
            magic_dns: true,
            search_domains: vec!["Example.TS.NET.".into()],
            ..TailnetDns::default()
        };
        assert!(dns.needs_ts_net_route());
    }

    #[test]
    fn ts_net_is_left_alone_without_magic_dns_or_where_the_tailnet_takes_every_name() {
        let off = TailnetDns {
            magic_dns: false,
            ..tailnet()
        };
        let all = TailnetDns {
            resolvers: vec![resolver("10.0.0.53:53")],
            ..tailnet()
        };
        let unusable = TailnetDns {
            unusable: true,
            ..tailnet()
        };
        for dns in [off, all, unusable] {
            assert_eq!(dns.clone().with_ts_net_route(&lan()), dns);
        }
    }

    #[test]
    fn without_resolvers_of_the_network_ts_net_is_left_out() {
        let magic: Vec<SocketAddr> = vec![
            SocketAddr::new(MAGIC_DNS_V4.into(), PORT),
            SocketAddr::new(MAGIC_DNS_V6.into(), PORT),
        ];
        for network in [vec![], magic.clone()] {
            let dns = tailnet().with_ts_net_route(&network);
            assert_eq!(dns, tailnet());
            let settings = dns.settings(false, &QUAD9).unwrap();
            assert!(!settings.match_domains.contains(&TS_NET.into()));
        }
        // MagicDNS's own address is never asked, beside another.
        let mut network = magic;
        network.push(lan()[0]);
        let dns = tailnet().with_ts_net_route(&network);
        assert_eq!(dns.routes[TS_NET], [Resolver::Plain(lan()[0])]);
    }
}
