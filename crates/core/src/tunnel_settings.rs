//! What the tunnel tells macOS: its addresses, routes, DNS and MTU.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

use crate::{
    Settings,
    routes::{RouteInputs, Routes, tunnel_routes},
};

/// The MTU of the tunnel: Tailscale's default, which fits WireGuard's overhead in any path that
/// carries 1,360 bytes or more.
pub const MTU: u16 = 1280;

/// DNS for the tunnel: which servers, for which domains.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsSettings {
    /// The servers to ask, normally only MagicDNS at `100.100.100.100`.
    pub servers: Vec<IpAddr>,
    /// The domains whose names go to these servers. One empty string means all names.
    pub match_domains: Vec<String>,
    /// Domains to try for short names.
    pub search_domains: Vec<String>,
}

/// Everything the tunnel's network settings are made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSettings {
    /// This device's IPv4 tailnet address.
    pub ipv4: Ipv4Addr,
    /// This device's IPv6 tailnet address.
    pub ipv6: Ipv6Addr,
    /// The routes into the tunnel and those kept out.
    pub routes: Routes,
    /// DNS, if the tailnet's DNS settings are used.
    pub dns: Option<DnsSettings>,
    /// The tunnel's MTU.
    pub mtu: u16,
}

/// What the tunnel's settings depend on, besides the user's settings.
#[derive(Debug, Clone, Copy)]
pub struct TunnelFacts<'a> {
    /// This device's tailnet addresses.
    pub addresses: (Ipv4Addr, Ipv6Addr),
    /// Whether an exit node is in use.
    pub exit_node: bool,
    /// Other devices' subnet routes, before `accept_routes` is applied.
    pub subnet_routes: &'a [IpNet],
    /// This Mac's networks, other than the tunnel.
    pub local_networks: &'a [IpNet],
    /// DNS as the tailnet's settings say; `None` if there is nothing for the tunnel to answer.
    pub dns: Option<&'a DnsSettings>,
}

/// Works out the tunnel's settings.
pub fn tunnel_settings(settings: &Settings, facts: &TunnelFacts) -> TunnelSettings {
    let subnet_routes: &[IpNet] = if settings.accept_routes {
        facts.subnet_routes
    } else {
        &[]
    };
    TunnelSettings {
        ipv4: facts.addresses.0,
        ipv6: facts.addresses.1,
        routes: tunnel_routes(&RouteInputs {
            exit_node: facts.exit_node,
            subnet_routes,
            bypass: &settings.bypass,
            local_networks: facts.local_networks,
        }),
        dns: facts.dns.filter(|_| settings.accept_dns).cloned(),
        mtu: MTU,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts<'a>(subnets: &'a [IpNet], dns: &'a DnsSettings) -> TunnelFacts<'a> {
        TunnelFacts {
            addresses: (
                Ipv4Addr::new(100, 64, 0, 7),
                "fd7a:115c:a1e0::7".parse().unwrap(),
            ),
            exit_node: true,
            subnet_routes: subnets,
            local_networks: &[],
            dns: Some(dns),
        }
    }

    #[test]
    fn addresses_routes_dns_and_mtu() {
        let dns = DnsSettings {
            servers: vec!["100.100.100.100".parse().unwrap()],
            match_domains: vec![String::new()],
            search_domains: vec!["example.ts.net".into()],
        };
        let subnets = ["192.168.50.0/24".parse().unwrap()];
        let settings = Settings::defaults();
        let out = tunnel_settings(&settings, &facts(&subnets, &dns));
        assert_eq!(out.ipv4, Ipv4Addr::new(100, 64, 0, 7));
        assert_eq!(out.mtu, 1280);
        assert_eq!(out.dns, Some(dns.clone()));
        assert!(out.routes.included.contains(&subnets[0]));
        assert!(out.routes.excluded.contains(&"17.0.0.0/8".parse().unwrap()));
    }

    #[test]
    fn switches_off_dns_and_subnet_routes() {
        let dns = DnsSettings::default();
        let subnets = ["192.168.50.0/24".parse().unwrap()];
        let mut settings = Settings::defaults();
        settings.accept_dns = false;
        settings.accept_routes = false;
        let out = tunnel_settings(&settings, &facts(&subnets, &dns));
        assert_eq!(out.dns, None);
        assert!(!out.routes.included.contains(&subnets[0]));
    }
}
