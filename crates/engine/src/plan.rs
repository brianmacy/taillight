//! What the engine should do, worked out from the peers, the settings and the Mac's networks. No I/O.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::failover::Choice;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use taillight_core::{
    Settings,
    dns::TailnetDns,
    ipc::{Device, State, Status},
    magic_dns::Records,
    tunnel_settings::{TunnelFacts, TunnelSettings, tunnel_settings},
};

/// A peer, as the engine plans with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// How the menu and the CLI show it.
    pub device: Device,
    /// Its subnet routes.
    pub subnet_routes: Vec<IpNet>,
    /// Its home DERP region's number, as in the DERP map: where it is, roughly.
    pub home_region: Option<u32>,
    /// Whether it is shared in from another tailnet: see [`mark_shared_in`].
    pub shared_in: bool,
    /// Whether control marked it as a suggested exit node (`suggest-exit-node`).
    pub suggested: bool,
}

/// Marks the peers shared in from another tailnet: those whose MagicDNS name isn't in `ours`, this Mac's tailnet's
/// domain, as a shared-in node keeps its own tailnet's name. Without `ours`, all are: `auto` then takes none unchosen.
/// The fork doesn't give Go's `Sharer` (#48).
pub fn mark_shared_in(peers: &mut [Peer], ours: Option<&str>) {
    for p in peers {
        let own = ours.is_some_and(|tailnet| {
            p.device
                .dns_name
                .strip_suffix(tailnet)
                .and_then(|rest| rest.strip_suffix('.'))
                == Some(p.device.name.as_str())
        });
        p.shared_in = !own;
    }
}

/// What the engine applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The exit node's stable id, for the fork's route preferences.
    pub exit_node_id: Option<String>,
    /// Whether the fork uses the peers' subnet routes.
    pub accept_subnet_routes: bool,
    /// The tunnel's settings.
    pub tunnel: TunnelSettings,
    /// The exit node as status shows it: its name, or the setting with "(not found)".
    pub exit_node_label: Option<String>,
    /// An exit node is wanted, none is healthy, and the internet is blocked until one is.
    pub blocking: bool,
}

/// The peers as the choice of exit node sees them.
pub fn exit_peers(peers: &[Peer]) -> Vec<taillight_exitnodes::Peer> {
    peers.iter().map(exit_peer).collect()
}

fn exit_peer(peer: &Peer) -> taillight_exitnodes::Peer {
    let d = &peer.device;
    taillight_exitnodes::Peer {
        id: d.id.clone(),
        name: d.name.clone(),
        dns_name: d.dns_name.clone(),
        addresses: d.addresses().collect(),
        // Not one that Tailnet Lock lets reach only the PeerAPI: see `Device::offers_exit_node`.
        offers_exit_node: d.offers_exit_node(),
        online: d.online,
        direct: !d.cur_addr.is_empty(),
        home_region: peer.home_region,
        shared_in: peer.shared_in,
        suggested: peer.suggested,
    }
}

/// The peer that `wanted` names, by tailnet address, MagicDNS name or short name, if it offers itself as an exit node:
/// see [`taillight_exitnodes::find`].
pub fn find_exit_node<'a>(peers: &'a [Peer], wanted: &str) -> Option<&'a Peer> {
    let found = taillight_exitnodes::find(&exit_peers(peers), wanted)
        .ok()?
        .id
        .clone();
    peers.iter().find(|peer| peer.device.id == found)
}

/// The peers' subnet routes that carry this Mac's traffic. A peer that Tailnet Lock lets reach only the PeerAPI
/// routes none, and no route inside this Mac's own loopback, link-local, multicast or broadcast addresses is used
/// (TS-2026-011): the status still shows them as the peer offers them.
pub fn used_subnet_routes(peers: &[Peer]) -> Vec<IpNet> {
    peers
        .iter()
        .filter(|p| !p.device.unsigned_peer_api_only)
        .flat_map(|p| p.subnet_routes.iter().copied())
        .filter(taillight_core::routes::usable_subnet_route)
        .collect()
}

/// MagicDNS's names: this Mac's and the peers'. A peer that Tailnet Lock lets reach only the PeerAPI gets no name
/// (#23): control may give it one of a real device, and apps would then connect to it.
pub fn magic_dns_records(tailnet_dns: &TailnetDns, me: &Device, peers: &[Peer]) -> Records {
    let mut records = Records::new(&tailnet_dns.magic_domains());
    if tailnet_dns.magic_dns {
        let named = peers
            .iter()
            .map(|p| &p.device)
            .filter(|d| !d.unsigned_peer_api_only);
        for device in std::iter::once(me).chain(named) {
            // Only the addresses it has: none is made up for one that control gave it none of (fork #59).
            for address in device.addresses() {
                records.add(&device.dns_name, address);
            }
        }
    }
    records
}

/// The tailnet's DNS as Taillight uses it: with `ts.net` routed to the Mac's default resolvers where control sends no
/// route for it (#43, [`TailnetDns::with_ts_net_route`]), but only while Taillight's DNS is in use and no exit node takes
/// the default routes. Through an exit node every name goes to its resolvers, `*.ts.net` too, and none to the
/// network's outside the tunnel. `default_resolvers`, another VPN's where it has the Mac's default (#46), is read only
/// when it is needed; `None` where the Mac's own resolving is encrypted, and then only the `names` MagicDNS knows under
/// `ts.net`, such as shared devices', come here, and the rest of it stays with that resolving
/// ([`TailnetDns::with_names_under_ts_net`]).
pub fn tailnet_dns_in_use<'a>(
    tailnet_dns: TailnetDns,
    settings: &Settings,
    choice: &Choice,
    default_resolvers: impl FnOnce() -> Option<Vec<SocketAddr>>,
    names: impl IntoIterator<Item = &'a str>,
) -> TailnetDns {
    if !settings.accept_dns || choice.default_routes || !tailnet_dns.needs_ts_net_route() {
        return tailnet_dns;
    }
    match default_resolvers() {
        Some(resolvers) => tailnet_dns.with_ts_net_route(&resolvers),
        None => {
            let (tailnet_dns, left_out) = tailnet_dns.with_names_under_ts_net(names);
            if left_out > 0 {
                tracing::warn!(
                    left_out,
                    most = taillight_core::dns::MOST_TS_NET_NAMES,
                    "more names under ts.net than macOS is told: those left out don't resolve"
                );
            }
            tailnet_dns
        }
    }
}

/// Works out the route preferences and the tunnel's settings.
pub fn plan(
    settings: &Settings,
    choice: &Choice,
    addresses: (Ipv4Addr, Ipv6Addr),
    peers: &[Peer],
    local_networks: &[IpNet],
    tailnet_dns: &TailnetDns,
) -> Plan {
    let subnet_routes = used_subnet_routes(peers);
    // Wanted but none healthy, with `block`, still sends everything into the tunnel, where nothing
    // answers: no leak.
    let exit_node = choice.default_routes;
    let dns = tailnet_dns.settings(exit_node, &settings.exit_node_resolvers_in_use());
    let facts = TunnelFacts {
        addresses,
        exit_node,
        subnet_routes: &subnet_routes,
        local_networks,
        dns: dns.as_ref(),
    };
    let tunnel = tunnel_settings(settings, &facts);
    Plan {
        exit_node_id: choice.node.clone(),
        accept_subnet_routes: settings.accept_routes,
        tunnel,
        exit_node_label: choice.label.clone(),
        blocking: choice.node.is_none() && choice.default_routes,
    }
}

/// How internet traffic leaves this Mac, as the status says it to the menu bar icon, the menu and VoiceOver.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Leaving {
    /// The exit node it goes through, if it does.
    pub exit_node_id: Option<String>,
    /// It goes nowhere: into the tunnel with no exit node there.
    pub blocking: bool,
}

/// How internet traffic leaves with the exit node the fork was given (`exit_node`) and the tunnel settings macOS
/// took (`tunnel`): what was applied, not what was planned, since applying either can fail. Without default routes in
/// the tunnel it leaves directly, whatever the fork was told; with them, through the fork's exit node, or nowhere.
pub fn leaving(exit_node: Option<&str>, tunnel: Option<&TunnelSettings>) -> Leaving {
    let default_routes = tunnel.is_some_and(|tunnel| {
        let included = &tunnel.routes.included;
        included.contains(&IpNet::V4(Ipv4Net::default()))
            || included.contains(&IpNet::V6(Ipv6Net::default()))
    });
    match exit_node {
        _ if !default_routes => Leaving::default(),
        Some(id) => Leaving {
            exit_node_id: Some(id.to_owned()),
            blocking: false,
        },
        None => Leaving {
            exit_node_id: None,
            blocking: true,
        },
    }
}

/// The status the menu and the CLI show, with the peers sorted by name.
pub fn status(
    state: State,
    this_device: Option<Device>,
    peers: &[Peer],
    exit_node: Option<String>,
) -> Status {
    let mut peers: Vec<Device> = peers.iter().map(|p| p.device.clone()).collect();
    peers.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.id.cmp(&b.id))
    });
    Status {
        state,
        this_device,
        peers,
        exit_node,
        ..Status::default()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::IpAddr;

    use taillight_core::{routes::Routes, settings::WhenNoExitNode};

    use super::*;
    use crate::failover::Failover;

    pub(crate) fn peer(name: &str, last: u8, exit: bool, routes: &[&str]) -> Peer {
        Peer {
            device: Device {
                id: format!("id-{name}"),
                name: name.into(),
                dns_name: format!("{name}.example.ts.net"),
                ipv4: Ipv4Addr::new(100, 64, 0, last),
                ipv6: format!("fd7a:115c:a1e0::{last}").parse().unwrap(),
                online: true,
                exit_node_option: exit,
                subnet_routes: routes.iter().map(|r| r.to_string()).collect(),
                key: String::new(),
                os: String::new(),
                app: String::new(),
                user_id: 0,
                cur_addr: String::new(),
                relay: String::new(),
                peer_relay: String::new(),
                post_quantum: true,
                ..Default::default()
            },
            subnet_routes: routes.iter().map(|r| r.parse().unwrap()).collect(),
            home_region: None,
            shared_in: false,
            suggested: false,
        }
    }

    /// #48: a peer whose MagicDNS name is in another tailnet's domain is shared in, and `auto` takes it only with
    /// control's `suggest-exit-node`; this tailnet's own peers need no mark.
    #[test]
    fn peers_of_another_tailnet_are_shared_in_for_auto() {
        let mut friend = peer("friend", 3, true, &[]);
        friend.device.dns_name = "friend.other.ts.net".into();
        let mut suggested = peer("suggested", 4, true, &[]);
        suggested.device.dns_name = "suggested.other.ts.net".into();
        suggested.suggested = true;
        let mut peers = vec![peer("nas", 2, true, &[]), friend, suggested];
        mark_shared_in(&mut peers, Some("example.ts.net"));
        let auto: Vec<(String, bool)> = exit_peers(&peers)
            .into_iter()
            .map(|p| (p.name.clone(), p.for_auto()))
            .collect();
        assert_eq!(
            auto,
            [
                ("nas".into(), true),
                ("friend".into(), false),
                ("suggested".into(), true)
            ]
        );
        // Without this Mac's own domain, every peer counts as shared in: none is taken unchosen.
        mark_shared_in(&mut peers, None);
        assert!(peers.iter().all(|p| p.shared_in));
    }

    #[test]
    fn a_peer_that_may_reach_only_the_peerapi_is_not_the_configured_exit_node() {
        // A locked tailnet, and control adds an unsigned peer with the configured exit node's name and address.
        let mut impostor = peer("mini", 2, true, &["192.168.50.0/24"]);
        impostor.device.unsigned_peer_api_only = true;
        let peers = [impostor];
        for wanted in ["mini", "mini.example.ts.net", "100.64.0.2"] {
            assert!(find_exit_node(&peers, wanted).is_none(), "{wanted}");
        }
        let mut failover = Failover::default();
        let settings = settings("mini", true);
        let choice = failover.choose(
            &settings.wanted_exit_nodes(),
            &exit_peers(&peers),
            true,
            std::time::Instant::now(),
        );
        assert_eq!(choice.node, None);
        assert!(choice.default_routes, "blocked, as no exit node is healthy");
        let addresses = (
            Ipv4Addr::new(100, 64, 0, 1),
            "fd7a:115c:a1e0::1".parse().unwrap(),
        );
        let plan = super::plan(
            &settings,
            &choice,
            addresses,
            &peers,
            &[],
            &TailnetDns::default(),
        );
        let lan: IpNet = "192.168.50.0/24".parse().unwrap();
        assert!(!plan.tunnel.routes.included.contains(&lan));
    }

    #[test]
    fn leaving_follows_what_was_applied_not_what_was_planned() {
        let tunnel = |exit_node| {
            let facts = TunnelFacts {
                addresses: (
                    Ipv4Addr::new(100, 64, 0, 1),
                    "fd7a:115c:a1e0::1".parse().unwrap(),
                ),
                exit_node,
                subnet_routes: &[],
                local_networks: &[],
                dns: None,
            };
            tunnel_settings(&Settings::defaults(), &facts)
        };
        let (into, around) = (tunnel(true), tunnel(false));
        let through = |id: &str| Leaving {
            exit_node_id: Some(id.into()),
            blocking: false,
        };
        let blocked = Leaving {
            exit_node_id: None,
            blocking: true,
        };
        assert_eq!(leaving(Some("id-mini"), Some(&into)), through("id-mini"));
        assert_eq!(leaving(None, Some(&into)), blocked);
        // The fork has an exit node, but macOS did not take the default routes: directly.
        assert_eq!(leaving(Some("id-mini"), Some(&around)), Leaving::default());
        assert_eq!(leaving(None, Some(&around)), Leaving::default());
        // Before any settings, nothing enters the tunnel.
        assert_eq!(leaving(Some("id-mini"), None), Leaving::default());
    }

    fn peers() -> Vec<Peer> {
        vec![
            peer("mini", 2, true, &["192.168.50.0/24"]),
            peer("phone", 3, false, &[]),
            peer("Pi", 4, true, &[]),
        ]
    }

    fn settings(exit_node: &str, accept_routes: bool) -> Settings {
        Settings {
            exit_nodes: [exit_node]
                .into_iter()
                .filter(|n| !n.is_empty())
                .map(Into::into)
                .collect(),
            accept_routes,
            ..Settings::defaults()
        }
    }

    /// The plan with the exit node that a fresh fail-over state chooses.
    fn plan(
        settings: &Settings,
        addresses: (Ipv4Addr, Ipv6Addr),
        peers: &[Peer],
        local_networks: &[IpNet],
        tailnet_dns: &TailnetDns,
    ) -> Plan {
        let choice = Failover::default().choose(
            &settings.wanted_exit_nodes(),
            &exit_peers(peers),
            true,
            std::time::Instant::now(),
        );
        super::plan(
            settings,
            &choice,
            addresses,
            peers,
            local_networks,
            tailnet_dns,
        )
    }

    const ME: (Ipv4Addr, Ipv6Addr) = (
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1),
    );

    fn has_default(routes: &Routes) -> bool {
        routes.included.contains(&"0.0.0.0/0".parse().unwrap())
            && routes.included.contains(&"::/0".parse().unwrap())
    }

    #[test]
    fn found_exit_node_routes_everything_and_names_it() {
        let plan = plan(
            &settings("mini", true),
            ME,
            &peers(),
            &[],
            &TailnetDns::default(),
        );
        assert_eq!(plan.exit_node_id.as_deref(), Some("id-mini"));
        assert_eq!(plan.exit_node_label.as_deref(), Some("mini (first choice)"));
        assert!(!plan.blocking);
        assert!(has_default(&plan.tunnel.routes));
        // Apple's network goes direct, per the defaults.
        assert!(
            plan.tunnel
                .routes
                .excluded
                .contains(&"17.0.0.0/8".parse().unwrap())
        );
        // Every name is asked through the exit node.
        let dns = plan.tunnel.dns.expect("DNS settings");
        assert_eq!(dns.match_domains, [""]);
    }

    #[test]
    fn a_peer_that_may_reach_only_the_peerapi_gets_no_magic_dns_name() {
        let tailnet = TailnetDns {
            magic_dns: true,
            search_domains: vec!["example.ts.net".into()],
            ..TailnetDns::default()
        };
        // Control adds an unsigned peer with a real device's name.
        let mut impostor = peer("mini", 9, false, &[]);
        impostor.device.unsigned_peer_api_only = true;
        let real = peer("mini", 2, false, &[]);
        let me = peer("mac", 1, false, &[]).device;
        let records = magic_dns_records(&tailnet, &me, &[real, impostor]);
        let answer = records.lookup("mini.example.ts.net").unwrap();
        assert_eq!(
            answer,
            [
                "100.64.0.2".parse::<IpAddr>().unwrap(),
                "fd7a:115c:a1e0::2".parse().unwrap()
            ]
        );
        assert!(records.lookup("mac.example.ts.net").is_some());
    }

    /// A peer that control gave no IPv4 address (fork #59) has a MagicDNS name for its IPv6 address only, and isn't
    /// found as an exit node by the address it lacks.
    #[test]
    fn a_peer_without_an_address_gets_none_made_up() {
        let tailnet = TailnetDns {
            magic_dns: true,
            search_domains: vec!["example.ts.net".into()],
            ..TailnetDns::default()
        };
        let mut only_v6 = peer("mini", 2, true, &[]);
        only_v6.device.ipv4 = Ipv4Addr::UNSPECIFIED;
        let me = peer("mac", 1, false, &[]).device;
        let peers = [only_v6];
        let records = magic_dns_records(&tailnet, &me, &peers);
        let answer = records.lookup("mini.example.ts.net").unwrap();
        assert_eq!(answer, ["fd7a:115c:a1e0::2".parse::<IpAddr>().unwrap()]);
        assert!(find_exit_node(&peers, "0.0.0.0").is_none());
        assert!(find_exit_node(&peers, "fd7a:115c:a1e0::2").is_some());
    }

    #[test]
    fn no_dns_settings_when_not_accepted() {
        let tailnet = TailnetDns {
            magic_dns: true,
            search_domains: vec!["example.ts.net".into()],
            ..TailnetDns::default()
        };
        let with = plan(&settings("", true), ME, &peers(), &[], &tailnet);
        assert!(
            with.tunnel
                .dns
                .is_some_and(|d| d.match_domains.contains(&"example.ts.net".into()))
        );
        let off = Settings {
            accept_dns: false,
            ..settings("mini", true)
        };
        assert_eq!(plan(&off, ME, &peers(), &[], &tailnet).tunnel.dns, None);
    }

    #[test]
    fn missing_exit_node_still_keeps_traffic_in_the_tunnel() {
        let plan = plan(
            &settings("gone", true),
            ME,
            &peers(),
            &[],
            &TailnetDns::default(),
        );
        assert_eq!(plan.exit_node_id, None);
        assert_eq!(
            plan.exit_node_label.as_deref(),
            Some("none healthy, blocking: gone not found")
        );
        assert!(plan.blocking);
        assert!(has_default(&plan.tunnel.routes));
    }

    /// While an exit node is wanted with `block`, in use or not, nothing goes outside the tunnel: both default routes
    /// (so no IPv6 leak) and every DNS name (so no DNS leak) go into it. With `direct` and none healthy, neither does,
    /// as asked.
    #[test]
    fn nothing_leaks_while_an_exit_node_is_wanted() {
        let tailnet = TailnetDns {
            magic_dns: true,
            search_domains: vec!["example.ts.net".into()],
            ..TailnetDns::default()
        };
        assert!(!Settings::defaults().exit_node_resolvers.is_empty());
        for (wanted, blocking) in [("mini", false), ("gone", true)] {
            let plan = plan(&settings(wanted, true), ME, &peers(), &[], &tailnet);
            assert_eq!(plan.blocking, blocking, "{wanted}");
            assert!(has_default(&plan.tunnel.routes), "{wanted}");
            let dns = plan.tunnel.dns.expect("DNS settings");
            assert_eq!(
                dns.match_domains[0], "",
                "{wanted}: every name comes to the tunnel"
            );
        }
        // An emptied exit_node_resolvers doesn't let names out: the defaults stand in.
        let emptied = Settings {
            exit_node_resolvers: Vec::new(),
            ..settings("mini", true)
        };
        let plan_emptied = plan(&emptied, ME, &peers(), &[], &tailnet);
        assert_eq!(
            plan_emptied.tunnel.dns.expect("DNS settings").match_domains[0],
            ""
        );
        let direct = Settings {
            when_no_exit_node: WhenNoExitNode::Direct,
            ..settings("gone", true)
        };
        let plan = plan(&direct, ME, &peers(), &[], &tailnet);
        assert!(!plan.blocking && !has_default(&plan.tunnel.routes));
        assert!(
            !plan
                .tunnel
                .dns
                .expect("DNS settings")
                .match_domains
                .contains(&String::new())
        );
    }

    #[test]
    fn no_exit_node_no_default_route() {
        let plan = plan(
            &settings("", true),
            ME,
            &peers(),
            &[],
            &TailnetDns::default(),
        );
        assert_eq!((plan.exit_node_id, plan.exit_node_label), (None, None));
        assert!(!plan.blocking);
        assert!(
            !plan
                .tunnel
                .routes
                .included
                .contains(&"0.0.0.0/0".parse().unwrap())
        );
        assert!(plan.tunnel.routes.excluded.is_empty());
    }

    #[test]
    fn subnet_routes_only_when_accepted() {
        let subnet: IpNet = "192.168.50.0/24".parse().unwrap();
        let with = plan(
            &settings("", true),
            ME,
            &peers(),
            &[],
            &TailnetDns::default(),
        );
        assert!(with.accept_subnet_routes && with.tunnel.routes.included.contains(&subnet));
        let without = plan(
            &settings("", false),
            ME,
            &peers(),
            &[],
            &TailnetDns::default(),
        );
        assert!(!without.accept_subnet_routes && !without.tunnel.routes.included.contains(&subnet));
    }

    #[test]
    fn no_peer_carries_this_macs_own_addresses() {
        // An approved route of a peer over the cloud metadata service, loopback and multicast DNS.
        let peers = [peer(
            "router",
            9,
            false,
            &[
                "169.254.169.254/32",
                "127.0.0.1/32",
                "224.0.0.251/32",
                "fe80::/64",
                "192.168.60.0/24",
            ],
        )];
        assert_eq!(
            used_subnet_routes(&peers),
            ["192.168.60.0/24".parse::<IpNet>().unwrap()]
        );
        let planned = plan(&settings("", true), ME, &peers, &[], &TailnetDns::default());
        let routes = &planned.tunnel.routes;
        for own in ["169.254.169.254", "127.0.0.1", "224.0.0.251", "fe80::1"] {
            assert!(!routes.carries(own.parse().unwrap()), "{own}");
        }
        assert!(routes.carries("192.168.60.7".parse().unwrap()));
    }

    #[test]
    fn status_sorts_peers_by_name() {
        let status = status(State::Running, None, &peers(), None);
        let names: Vec<_> = status.peers.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["mini", "phone", "Pi"]);
    }

    /// What a refresh does with `ts.net` (#43): the tailnet's DNS as it is used, and the match domains macOS is told.
    fn ts_net(settings: &Settings, network: &[SocketAddr]) -> (TailnetDns, Option<Vec<String>>) {
        ts_net_with(settings, Some(network.to_vec()), &peers())
    }

    /// [`ts_net`], with `peers` and the Mac's resolvers as [`tailnet_dns_in_use`] is given them: `None` where its
    /// resolving is encrypted.
    fn ts_net_with(
        settings: &Settings,
        resolvers: Option<Vec<SocketAddr>>,
        peers: &[Peer],
    ) -> (TailnetDns, Option<Vec<String>>) {
        let tailnet = TailnetDns {
            magic_dns: true,
            search_domains: vec!["example.ts.net".into()],
            ..TailnetDns::default()
        };
        let choice = Failover::default().choose(
            &settings.wanted_exit_nodes(),
            &exit_peers(peers),
            true,
            std::time::Instant::now(),
        );
        let me = peer("mac", 1, false, &[]).device;
        let records = magic_dns_records(&tailnet, &me, peers);
        let dns = tailnet_dns_in_use(tailnet, settings, &choice, || resolvers, records.names());
        let plan = super::plan(settings, &choice, ME, peers, &[], &dns);
        (dns, plan.tunnel.dns.map(|d| d.match_domains))
    }

    /// The peers, with a device shared from another tailnet and an unsigned peer under Tailnet Lock that claims a
    /// name there too.
    fn with_shared() -> Vec<Peer> {
        let mut shared = peer("device", 7, false, &[]);
        shared.device.dns_name = "device.other.ts.net".into();
        let mut impostor = peer("printer", 8, false, &[]);
        impostor.device.dns_name = "printer.other.ts.net".into();
        impostor.device.unsigned_peer_api_only = true;
        let mut peers = peers();
        peers.extend([shared, impostor]);
        peers
    }

    /// #46: where the Mac asks over HTTPS or TLS, `ts.net` is left to it, and only the shared device's exact name comes
    /// to MagicDNS: not the impostor's, nor the tailnet's own names again.
    #[test]
    fn with_encrypted_dns_only_shared_devices_names_come_here() {
        let (dns, domains) = ts_net_with(&settings("", true), None, &with_shared());
        let domains = domains.unwrap();
        assert!(
            domains.contains(&"device.other.ts.net".into()),
            "{domains:?}"
        );
        assert!(domains.contains(&"example.ts.net".into()));
        assert!(!domains.contains(&"ts.net".into()));
        assert!(!domains.contains(&"printer.other.ts.net".into()));
        assert!(!domains.contains(&"mini.example.ts.net".into()));
        assert_eq!(dns.routes.get("device.other.ts.net"), Some(&vec![]));
        // Without encryption, all of ts.net, as before.
        let (_, plain) = ts_net_with(&settings("", true), Some(lan()), &with_shared());
        let plain = plain.unwrap();
        assert!(plain.contains(&"ts.net".into()));
        assert!(!plain.contains(&"device.other.ts.net".into()));
    }

    /// The names follow the netmap: a shared device that is gone is no longer a match domain.
    #[test]
    fn with_encrypted_dns_shared_devices_names_follow_the_peers() {
        let (dns, domains) = ts_net_with(&settings("", true), None, &peers());
        assert!(!domains.unwrap().iter().any(|d| d.ends_with("other.ts.net")));
        assert!(!dns.routes.keys().any(|d| d.ends_with("other.ts.net")));
    }

    fn lan() -> Vec<SocketAddr> {
        vec!["192.168.1.1:53".parse().unwrap()]
    }

    #[test]
    fn ts_net_is_routed_to_the_network_only_without_an_exit_node() {
        let (dns, domains) = ts_net(&settings("", true), &lan());
        assert!(dns.routes.contains_key("ts.net"));
        assert!(domains.unwrap().contains(&"ts.net".into()));
        // An exit node in use, or wanted and none healthy under `block`: every name goes into the tunnel.
        for wanted in ["mini", "gone"] {
            let (dns, domains) = ts_net(&settings(wanted, true), &lan());
            assert!(!dns.routes.contains_key("ts.net"), "{wanted}");
            assert_eq!(domains.unwrap()[0], "", "{wanted}");
        }
        // Wanted, none healthy, and `direct`: traffic leaves directly, and so may this.
        let direct = Settings {
            when_no_exit_node: WhenNoExitNode::Direct,
            ..settings("gone", true)
        };
        assert!(ts_net(&direct, &lan()).0.routes.contains_key("ts.net"));
    }

    #[test]
    fn ts_net_is_left_alone_without_taillights_dns() {
        let off = Settings {
            accept_dns: false,
            ..settings("", true)
        };
        let (dns, domains) = ts_net(&off, &lan());
        assert!(!dns.routes.contains_key("ts.net"));
        assert_eq!(domains, None);
    }

    #[test]
    fn ts_net_follows_the_networks_resolvers() {
        let has = |network: &[SocketAddr]| {
            let (dns, domains) = ts_net(&settings("", true), network);
            let domains = domains.unwrap();
            assert_eq!(
                dns.routes.contains_key("ts.net"),
                domains.contains(&"ts.net".into())
            );
            assert!(domains.contains(&"example.ts.net".into()));
            domains.contains(&"ts.net".into())
        };
        assert!(has(&lan()));
        assert!(!has(&[]), "a network without DNS servers leaves ts.net out");
        assert!(has(&lan()), "and one with them puts it back");
    }
}
