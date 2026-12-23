//! The routes that enter the tunnel, and those that don't: see docs/adr/0003-bypass-list.md.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// The tailnet's IPv4 addresses, `100.64.0.0/10`.
pub const TAILNET_V4: Ipv4Net = match Ipv4Net::new(Ipv4Addr::new(100, 64, 0, 0), 10) {
    Ok(net) => net,
    Err(_) => panic!("valid prefix"),
};

/// The tailnet's IPv6 addresses, `fd7a:115c:a1e0::/48`.
pub const TAILNET_V6: Ipv6Net =
    match Ipv6Net::new(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48) {
        Ok(net) => net,
        Err(_) => panic!("valid prefix"),
    };

/// The IP protocol numbers the engine looks at.
pub const ICMP: u8 = 1;
/// TCP.
pub const TCP: u8 = 6;
/// UDP.
pub const UDP: u8 = 17;

/// What the engine's filters read of an IP packet, read once: its protocol (IPv6's next header, without following
/// extension headers) and its addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The protocol number: [`ICMP`], [`TCP`], [`UDP`] or another.
    pub protocol: u8,
    /// Where it comes from.
    pub source: IpAddr,
    /// Where it goes.
    pub destination: IpAddr,
}

impl Header {
    /// The header of an IPv4 or IPv6 packet; `None` for anything shorter than its fixed header, or another version.
    pub fn parse(packet: &[u8]) -> Option<Header> {
        match packet.first()? >> 4 {
            4 if packet.len() >= 20 => Some(Header {
                protocol: packet[9],
                source: Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?).into(),
                destination: Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?).into(),
            }),
            6 if packet.len() >= 40 => Some(Header {
                protocol: packet[6],
                source: Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?).into(),
                destination: Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?).into(),
            }),
            _ => None,
        }
    }
}

/// Whether `address` is beyond the tailnet and its subnet routes, as [`from_beyond`] and [`to_beyond`] ask.
pub fn is_beyond(address: IpAddr, subnet_routes: &[IpNet]) -> bool {
    beyond(address, subnet_routes)
}

/// Whether `address` is only ever this Mac's own, as [`from_host_scoped`] asks.
pub fn is_host_scoped(address: IpAddr) -> bool {
    HOST_SCOPED.iter().any(|net| net.contains(&address))
}

/// Whether an IP packet came from beyond the tailnet and its subnet routes: while an exit node is
/// in use, only the exit node can have sent it, so it shows the node forwards (ADR 0007).
pub fn from_beyond(packet: &[u8], subnet_routes: &[IpNet]) -> bool {
    address(packet, 12, 8).is_some_and(|source| beyond(source, subnet_routes))
}

/// Whether an IP packet goes beyond the tailnet and its subnet routes: through the exit node.
pub fn to_beyond(packet: &[u8], subnet_routes: &[IpNet]) -> bool {
    address(packet, 16, 24).is_some_and(|destination| beyond(destination, subnet_routes))
}

/// Whether an IP packet claims to come from an address that is only ever this Mac's own (see [`HOST_SCOPED`]). No
/// device on the tailnet sends from one, so such a packet out of the tunnel is not let in.
pub fn from_host_scoped(packet: &[u8]) -> bool {
    address(packet, 12, 8).is_some_and(is_host_scoped)
}

/// Whether another device's subnet route may carry this Mac's traffic: not one inside [`HOST_SCOPED`]. macOS would
/// otherwise send this Mac's own traffic for those addresses, the cloud metadata service at 169.254.169.254
/// among them, to that device. Tailscale refuses the same destinations behind 4via6 routers (TS-2026-011).
/// A wider route that only contains them is used: this Mac's own routes for them are more specific and win.
pub fn usable_subnet_route(net: &IpNet) -> bool {
    !HOST_SCOPED.iter().any(|scoped| scoped.contains(net))
}

/// Whether an IP packet goes to one of `destinations`.
pub fn to_one_of(packet: &[u8], destinations: &[IpAddr]) -> bool {
    address(packet, 16, 24).is_some_and(|destination| destinations.contains(&destination))
}

/// Whether an IP packet was sent from one of `sources`.
pub fn from_one_of(packet: &[u8], sources: &[IpAddr]) -> bool {
    address(packet, 12, 8).is_some_and(|source| sources.contains(&source))
}

/// The address at `v4` in an IPv4 header or at `v6` in an IPv6 one; `None` for anything else.
fn address(packet: &[u8], v4: usize, v6: usize) -> Option<IpAddr> {
    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            Some(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[v4..v4 + 4]).ok()?).into())
        }
        Some(6) if packet.len() >= 40 => {
            Some(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[v6..v6 + 16]).ok()?).into())
        }
        _ => None,
    }
}

/// Neither in the tailnet nor in one of its subnet routes.
fn beyond(address: IpAddr, subnet_routes: &[IpNet]) -> bool {
    let tailnet = match address {
        IpAddr::V4(v4) => TAILNET_V4.contains(&v4),
        IpAddr::V6(v6) => TAILNET_V6.contains(&v6),
    };
    !tailnet && !subnet_routes.iter().any(|net| net.contains(&address))
}

/// Whether two networks share any address.
pub fn overlaps(a: IpNet, b: IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// The link-local ranges, `169.254.0.0/16` and `fe80::/10`, part of `local`.
pub const LINK_LOCAL: [IpNet; 2] = [
    IpNet::V4(match Ipv4Net::new(Ipv4Addr::new(169, 254, 0, 0), 16) {
        Ok(net) => net,
        Err(_) => panic!("valid prefix"),
    }),
    IpNet::V6(
        match Ipv6Net::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10) {
            Ok(net) => net,
            Err(_) => panic!("valid prefix"),
        },
    ),
];

/// Where the networks of a home or an office are: the private ranges, the one for tests that containers use
/// (OrbStack), and link-local.
const LOCAL: [IpNet; 7] = [
    v4(10, 0, 0, 0, 8),
    v4(172, 16, 0, 0, 12),
    v4(192, 168, 0, 0, 16),
    v4(198, 18, 0, 0, 15),
    LINK_LOCAL[0],
    LINK_LOCAL[1],
    IpNet::V6(
        match Ipv6Net::new(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7) {
            Ok(net) => net,
            Err(_) => panic!("valid prefix"),
        },
    ),
];

/// Addresses that only ever mean this Mac itself or its own link: "this network", loopback, link-local, multicast and
/// broadcast, in IPv4 and IPv6, and IPv4 addresses written as IPv6 ones, which no packet carries.
pub const HOST_SCOPED: [IpNet; 10] = [
    v4(0, 0, 0, 0, 8),
    v4(127, 0, 0, 0, 8),
    LINK_LOCAL[0],
    v4(224, 0, 0, 0, 4),
    v4(255, 255, 255, 255, 32),
    v6(0, 128),
    v6(1, 128),
    LINK_LOCAL[1],
    v6(0xff00 << 112, 8),
    v6(0xffff << 32, 96),
];

const fn v6(address: u128, prefix: u8) -> IpNet {
    IpNet::V6(match Ipv6Net::new(Ipv6Addr::from_bits(address), prefix) {
        Ok(net) => net,
        Err(_) => panic!("valid prefix"),
    })
}

const fn v4(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> IpNet {
    IpNet::V4(match Ipv4Net::new(Ipv4Addr::new(a, b, c, d), prefix) {
        Ok(net) => net,
        Err(_) => panic!("valid prefix"),
    })
}

/// The parts of an interface's network that `local` lets go directly. The network says itself how large it is, so one
/// that claims addresses of the internet would otherwise draw their traffic out of the exit node.
fn local_parts(net: IpNet) -> impl Iterator<Item = IpNet> {
    LOCAL.into_iter().filter_map(move |range| {
        if range.contains(&net) {
            Some(net)
        } else {
            net.contains(&range).then_some(range)
        }
    })
}

/// `net` without the addresses of `holes`, as the fewest networks, sorted.
pub fn subtract(net: IpNet, holes: &[IpNet]) -> Vec<IpNet> {
    let mut out = Vec::new();
    subtract_into(net, holes, &mut out);
    out
}

fn subtract_into(net: IpNet, holes: &[IpNet], out: &mut Vec<IpNet>) {
    let mut touched = holes.iter().filter(|hole| overlaps(net, **hole)).peekable();
    if touched.peek().is_none() {
        out.push(net);
        return;
    }
    if touched.any(|hole| hole.contains(&net)) {
        return;
    }
    // A hole lies strictly inside: look at each half. A /32 or /128 is always handled above.
    if let Ok(halves) = net.subnets(net.prefix_len() + 1) {
        for half in halves {
            subtract_into(half, holes, out);
        }
    }
}

/// What the tunnel's routes depend on.
#[derive(Debug, Clone, Copy)]
pub struct RouteInputs<'a> {
    /// Whether an exit node is on.
    pub exit_node: bool,
    /// Other devices' subnet routes that are used.
    pub subnet_routes: &'a [IpNet],
    /// The bypass list.
    pub bypass: &'a [crate::BypassEntry],
    /// The networks of this Mac's interfaces, other than the tunnel.
    pub local_networks: &'a [IpNet],
}

/// The routes that enter the tunnel, and those kept out of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Routes {
    /// Routes into the tunnel, sorted, each as given.
    pub included: Vec<IpNet>,
    /// Routes kept out of the tunnel, sorted and merged.
    pub excluded: Vec<IpNet>,
}

impl Routes {
    /// Whether macOS sends traffic for `addr` into the tunnel: the most specific route wins, and an
    /// excluded route wins a tie.
    pub fn carries(&self, addr: IpAddr) -> bool {
        let best = |nets: &[IpNet]| {
            nets.iter()
                .filter(|n| n.contains(&addr))
                .map(IpNet::prefix_len)
                .max()
        };
        match (best(&self.included), best(&self.excluded)) {
            (Some(included), Some(excluded)) => included > excluded,
            (included, _) => included.is_some(),
        }
    }
}

/// Works out the tunnel's routes. The tailnet and the subnet routes always win over the bypass
/// list, so the excluded routes never overlap an included one other than the default routes.
pub fn tunnel_routes(inputs: &RouteInputs) -> Routes {
    let tailnet = [IpNet::V4(TAILNET_V4), IpNet::V6(TAILNET_V6)];
    let mut included: Vec<IpNet> = tailnet.to_vec();
    included.extend(inputs.subnet_routes.iter().map(IpNet::trunc));
    let mut excluded = Vec::new();
    if inputs.exit_node {
        included.push(IpNet::V4(Ipv4Net::default()));
        included.push(IpNet::V6(Ipv6Net::default()));
        let mut holes = tailnet.to_vec();
        holes.extend(inputs.subnet_routes.iter().copied());
        for entry in inputs.bypass {
            let nets = match entry {
                crate::BypassEntry::Local => {
                    let networks = inputs.local_networks.iter();
                    let mut nets: Vec<IpNet> = networks.flat_map(|net| local_parts(*net)).collect();
                    nets.extend(LINK_LOCAL);
                    nets
                }
                crate::BypassEntry::Net(net) => vec![*net],
            };
            for net in nets {
                excluded.extend(subtract(net.trunc(), &holes));
            }
        }
    }
    included.sort();
    included.dedup();
    Routes {
        included,
        excluded: IpNet::aggregate(&excluded),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn packets_from_beyond_the_tailnet_and_its_subnets() {
        let v4 = |src: [u8; 4]| {
            let mut packet = vec![0x45; 20];
            packet[12..16].copy_from_slice(&src);
            packet
        };
        let v6 = |src: Ipv6Addr| {
            let mut packet = vec![0x60; 40];
            packet[8..24].copy_from_slice(&src.octets());
            packet
        };
        let subnets = [net("192.168.50.0/24")];
        assert!(from_beyond(&v4([9, 9, 9, 9]), &subnets));
        assert!(!from_beyond(&v4([100, 101, 2, 3]), &subnets));
        assert!(!from_beyond(&v4([192, 168, 50, 7]), &subnets));
        assert!(from_beyond(&v6("2620:fe::fe".parse().unwrap()), &subnets));
        assert!(!from_beyond(
            &v6("fd7a:115c:a1e0::1".parse().unwrap()),
            &subnets
        ));
        assert!(!from_beyond(&[0x45, 0, 0], &subnets));
        assert!(!from_beyond(&[], &subnets));
    }

    #[test]
    fn a_header_is_read_once_with_what_the_packet_says() {
        let from = "100.64.0.2:4242".parse().unwrap();
        let to = "100.64.0.1:5353".parse().unwrap();
        let udp = crate::udp::build(from, to, b"x").unwrap();
        assert_eq!(
            Header::parse(&udp),
            Some(Header {
                protocol: UDP,
                source: from.ip(),
                destination: to.ip(),
            })
        );
        let mut v6 = vec![0x60; 40];
        v6[6] = TCP;
        v6[8..24].copy_from_slice(&"fd7a:115c:a1e0::2".parse::<Ipv6Addr>().unwrap().octets());
        v6[24..40].copy_from_slice(&"2620:fe::fe".parse::<Ipv6Addr>().unwrap().octets());
        let header = Header::parse(&v6).unwrap();
        assert_eq!(header.protocol, TCP);
        assert!(!is_beyond(header.source, &[]));
        assert!(is_beyond(header.destination, &[]));
        // The same answers as the packet's own checks, which need the same length.
        assert_eq!(Header::parse(&[0x45, 0, 0]), None);
        assert_eq!(Header::parse(&[0x75; 40]), None);
        assert_eq!(Header::parse(&[]), None);
    }

    #[test]
    fn no_subnet_route_inside_this_macs_own_addresses() {
        for own in [
            "127.0.0.1/32",
            "169.254.169.254/32",
            "169.254.0.0/16",
            "224.0.0.251/32",
            "255.255.255.255/32",
            "0.0.0.0/8",
            "::1/128",
            "fe80::/64",
            "ff02::fb/128",
            "::ffff:127.0.0.1/128",
        ] {
            assert!(!usable_subnet_route(&net(own)), "{own}");
        }
        for other in [
            "192.168.50.0/24",
            "10.0.0.0/8",
            "2001:db8::/32",
            "128.0.0.0/1",
            "0.0.0.0/0",
        ] {
            assert!(usable_subnet_route(&net(other)), "{other}");
        }
    }

    #[test]
    fn packets_from_this_macs_own_addresses() {
        let v4 = |src: [u8; 4]| {
            let mut packet = vec![0x45; 20];
            packet[12..16].copy_from_slice(&src);
            packet
        };
        let v6 = |src: &str| {
            let mut packet = vec![0x60; 40];
            packet[8..24].copy_from_slice(&src.parse::<Ipv6Addr>().unwrap().octets());
            packet
        };
        assert!(from_host_scoped(&v4([127, 0, 0, 1])));
        assert!(from_host_scoped(&v4([169, 254, 169, 254])));
        assert!(from_host_scoped(&v4([224, 0, 0, 251])));
        assert!(from_host_scoped(&v6("::1")));
        assert!(from_host_scoped(&v6("fe80::1")));
        assert!(from_host_scoped(&v6("::ffff:127.0.0.1")));
        assert!(!from_host_scoped(&v4([100, 101, 2, 3])));
        assert!(!from_host_scoped(&v4([192, 168, 50, 7])));
        assert!(!from_host_scoped(&v6("fd7a:115c:a1e0::1")));
        assert!(!from_host_scoped(&[]));
    }

    #[test]
    fn packets_to_one_of_some_peers() {
        let v4 = |dst: [u8; 4]| {
            let mut packet = vec![0x45; 20];
            packet[16..20].copy_from_slice(&dst);
            packet
        };
        let v6 = |dst: &str| {
            let mut packet = vec![0x60; 40];
            packet[24..40].copy_from_slice(&dst.parse::<Ipv6Addr>().unwrap().octets());
            packet
        };
        let cut: [IpAddr; 2] = [
            "100.64.0.9".parse().unwrap(),
            "fd7a:115c:a1e0::9".parse().unwrap(),
        ];
        assert!(to_one_of(&v4([100, 64, 0, 9]), &cut));
        assert!(to_one_of(&v6("fd7a:115c:a1e0::9"), &cut));
        assert!(!to_one_of(&v4([100, 64, 0, 2]), &cut));
        assert!(!to_one_of(&v6("fd7a:115c:a1e0::2"), &cut));
        assert!(!to_one_of(&[0x45], &cut));
    }

    #[test]
    fn packets_from_one_of_some_peers() {
        let v4 = |src: [u8; 4]| {
            let mut packet = vec![0x45; 20];
            packet[12..16].copy_from_slice(&src);
            packet
        };
        let v6 = |src: Ipv6Addr| {
            let mut packet = vec![0x60; 40];
            packet[8..24].copy_from_slice(&src.octets());
            packet
        };
        let shared_in: Ipv6Addr = "fd7a:115c:a1e0::9".parse().unwrap();
        let peers = [
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)),
            IpAddr::V6(shared_in),
        ];
        assert!(from_one_of(&v4([100, 64, 0, 9]), &peers));
        assert!(from_one_of(&v6(shared_in), &peers));
        assert!(!from_one_of(&v4([100, 64, 0, 2]), &peers));
        assert!(!from_one_of(&[0x45, 0, 0], &peers));
        assert!(!from_one_of(&v4([100, 64, 0, 9]), &[]));
    }

    #[test]
    fn packets_to_beyond_the_tailnet_and_its_subnets() {
        // From the tailnet in both: only the destination counts.
        let v4 = |dst: [u8; 4]| {
            let mut packet = vec![0x45; 20];
            packet[12..16].copy_from_slice(&[100, 64, 0, 1]);
            packet[16..20].copy_from_slice(&dst);
            packet
        };
        let v6 = |dst: Ipv6Addr| {
            let mut packet = vec![0x60; 40];
            packet[8..24].copy_from_slice(&TAILNET_V6.network().octets());
            packet[24..40].copy_from_slice(&dst.octets());
            packet
        };
        let subnets = [net("192.168.50.0/24")];
        assert!(to_beyond(&v4([9, 9, 9, 9]), &subnets));
        assert!(!to_beyond(&v4([100, 101, 2, 3]), &subnets));
        assert!(!to_beyond(&v4([192, 168, 50, 7]), &subnets));
        assert!(to_beyond(&v6("2620:fe::fe".parse().unwrap()), &subnets));
        assert!(!to_beyond(
            &v6("fd7a:115c:a1e0::1".parse().unwrap()),
            &subnets
        ));
        assert!(!to_beyond(&[0x60, 0, 0], &subnets));
    }

    use super::*;
    use crate::BypassEntry;

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    fn nets(texts: &[&str]) -> Vec<IpNet> {
        texts.iter().map(|text| net(text)).collect()
    }

    #[test]
    fn subtract_one_hole() {
        assert_eq!(
            subtract(net("10.0.0.0/8"), &[net("10.1.0.0/16")]),
            nets(&[
                "10.0.0.0/16",
                "10.2.0.0/15",
                "10.4.0.0/14",
                "10.8.0.0/13",
                "10.16.0.0/12",
                "10.32.0.0/11",
                "10.64.0.0/10",
                "10.128.0.0/9",
            ])
        );
    }

    #[test]
    fn subtract_edges() {
        let x = net("17.0.0.0/8");
        assert_eq!(subtract(x, &[x]), vec![]);
        assert_eq!(subtract(x, &[]), vec![x]);
        assert_eq!(subtract(x, &[net("18.0.0.0/8")]), vec![x]);
        assert_eq!(subtract(x, &[net("16.0.0.0/7")]), vec![]);
        assert_eq!(subtract(net("::/0"), &[net("::/0")]), vec![]);
        assert_eq!(
            subtract(net("1.2.3.4/32"), &[net("1.2.3.5/32")]),
            nets(&["1.2.3.4/32"])
        );
    }

    /// The pieces and the holes inside the network cover it exactly, without overlapping.
    #[test]
    fn subtract_covers_exactly() {
        let mut state: u64 = 0x5eed;
        let mut next = move || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) as u32
        };
        for _ in 0..200 {
            let base = Ipv4Net::new(Ipv4Addr::from(next()), 8 + (next() % 8) as u8)
                .unwrap()
                .trunc();
            let holes: Vec<IpNet> = (0..1 + next() % 4)
                .map(|_| {
                    let inside = u32::from(base.network()) | (next() & !u32::from(base.netmask()));
                    IpNet::V4(
                        Ipv4Net::new(
                            Ipv4Addr::from(inside),
                            base.prefix_len() + 1 + (next() % 12) as u8,
                        )
                        .unwrap()
                        .trunc(),
                    )
                })
                .collect();
            let pieces = subtract(IpNet::V4(base), &holes);
            for piece in &pieces {
                assert!(IpNet::V4(base).contains(&piece.network()));
                assert!(holes.iter().all(|hole| !overlaps(*piece, *hole)));
            }
            let size = |n: &IpNet| 1u64 << (32 - n.prefix_len());
            let mut all = pieces.clone();
            all.extend(holes.iter().copied());
            let covered: u64 = IpNet::aggregate(&all).iter().map(size).sum();
            assert_eq!(covered, size(&IpNet::V4(base)), "{base} {holes:?}");
            let mut sorted = pieces.clone();
            sorted.sort();
            assert_eq!(sorted, pieces);
        }
    }

    fn apple() -> Vec<BypassEntry> {
        vec![BypassEntry::Local, BypassEntry::Net(net("17.0.0.0/8"))]
    }

    #[test]
    fn no_exit_node_no_exclusions() {
        let routes = tunnel_routes(&RouteInputs {
            exit_node: false,
            subnet_routes: &nets(&["192.168.50.0/24"]),
            bypass: &apple(),
            local_networks: &nets(&["192.168.1.0/24"]),
        });
        assert_eq!(
            routes,
            Routes {
                included: nets(&["100.64.0.0/10", "192.168.50.0/24", "fd7a:115c:a1e0::/48"]),
                excluded: vec![],
            }
        );
    }

    #[test]
    fn exit_node_with_local_and_apple() {
        let routes = tunnel_routes(&RouteInputs {
            exit_node: true,
            subnet_routes: &[],
            bypass: &apple(),
            local_networks: &nets(&["192.168.1.0/24"]),
        });
        assert_eq!(
            routes.included,
            nets(&["0.0.0.0/0", "100.64.0.0/10", "::/0", "fd7a:115c:a1e0::/48"])
        );
        assert_eq!(
            routes.excluded,
            nets(&[
                "17.0.0.0/8",
                "169.254.0.0/16",
                "192.168.1.0/24",
                "fe80::/10"
            ])
        );
    }

    #[test]
    fn subnet_routes_win_over_the_bypass_list() {
        let routes = tunnel_routes(&RouteInputs {
            exit_node: true,
            subnet_routes: &nets(&["17.5.0.0/16"]),
            bypass: &[BypassEntry::Net(net("17.0.0.0/8"))],
            local_networks: &[],
        });
        assert!(routes.included.contains(&net("17.5.0.0/16")));
        assert_eq!(
            routes.excluded,
            subtract(net("17.0.0.0/8"), &[net("17.5.0.0/16")])
        );
        assert_eq!(routes.excluded.len(), 8);
    }

    #[test]
    fn the_tailnet_wins_over_a_local_network() {
        let routes = tunnel_routes(&RouteInputs {
            exit_node: true,
            subnet_routes: &[],
            bypass: &[
                BypassEntry::Local,
                BypassEntry::Net(net("100.101.0.0/16")),
                BypassEntry::Net(net("100.0.0.0/8")),
            ],
            local_networks: &nets(&["100.101.0.0/16"]),
        });
        for excluded in &routes.excluded {
            assert!(!overlaps(*excluded, IpNet::V4(TAILNET_V4)), "{excluded}");
        }
        assert!(routes.excluded.contains(&net("100.0.0.0/10")));
    }

    /// A network that hands out a netmask of its choice gets no traffic for the internet with it.
    #[test]
    fn a_local_network_that_claims_the_internet_gets_only_private_ranges() {
        let excluded = |networks: &[&str]| {
            tunnel_routes(&RouteInputs {
                exit_node: true,
                subnet_routes: &[],
                bypass: &[BypassEntry::Local],
                local_networks: &nets(networks),
            })
            .excluded
        };
        let link_local = nets(&["169.254.0.0/16", "fe80::/10"]);
        for claimed in ["8.8.8.0/24", "0.0.0.0/2", "9.9.9.9/32", "2001:db8:1::/64"] {
            let private = excluded(&[claimed]);
            let beyond = |n: &&IpNet| !LOCAL.iter().any(|range| range.contains(*n));
            assert_eq!(private.iter().find(beyond), None, "{claimed}");
        }
        assert_eq!(excluded(&["8.8.8.0/24", "2001:db8:1::/64"]), link_local);
        assert_eq!(
            excluded(&["128.0.0.0/1"]),
            nets(&[
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "198.18.0.0/15",
                "fe80::/10"
            ])
        );
        assert_eq!(
            excluded(&["10.1.2.0/24", "fd12:3456:789a:1::/64", "198.19.249.0/24"]),
            nets(&[
                "10.1.2.0/24",
                "169.254.0.0/16",
                "198.19.249.0/24",
                "fd12:3456:789a:1::/64",
                "fe80::/10"
            ])
        );
    }

    #[test]
    fn without_local_nothing_local_is_excluded() {
        let routes = tunnel_routes(&RouteInputs {
            exit_node: true,
            subnet_routes: &[],
            bypass: &[BypassEntry::Net(net("17.0.0.0/8"))],
            local_networks: &nets(&["192.168.1.0/24"]),
        });
        assert_eq!(routes.excluded, nets(&["17.0.0.0/8"]));
    }

    #[test]
    fn ipv6_default_route_enters_the_tunnel_with_any_exit_node() {
        let routes = tunnel_routes(&RouteInputs {
            exit_node: true,
            subnet_routes: &[],
            bypass: &[],
            local_networks: &[],
        });
        assert!(routes.included.contains(&net("::/0")));
        assert!(routes.excluded.is_empty());
    }

    #[test]
    fn covered_exclusions_are_merged() {
        let routes = tunnel_routes(&RouteInputs {
            exit_node: true,
            subnet_routes: &[],
            bypass: &[BypassEntry::Local, BypassEntry::Net(net("192.168.0.0/16"))],
            local_networks: &nets(&["192.168.1.0/24", "192.168.1.0/24"]),
        });
        assert_eq!(
            routes.excluded,
            nets(&["169.254.0.0/16", "192.168.0.0/16", "fe80::/10"])
        );
    }

    #[test]
    fn which_addresses_the_tunnel_carries() {
        let routes = Routes {
            included: nets(&["0.0.0.0/0", "100.64.0.0/10", "10.1.0.0/16"]),
            excluded: nets(&["9.9.9.9/32", "10.0.0.0/8", "17.0.0.0/8"]),
        };
        let carries = |text: &str| routes.carries(text.parse().unwrap());
        assert!(carries("100.100.100.100"));
        assert!(carries("149.112.112.112"));
        assert!(!carries("9.9.9.9"));
        assert!(!carries("17.253.144.10"));
        // A subnet route inside an excluded network is more specific, so it wins.
        assert!(carries("10.1.2.3"));
        assert!(!carries("10.2.0.1"));
        assert!(!carries("2001:db8::1"));
    }
}
