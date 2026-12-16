//! Turns the tunnel's settings into the objects Network Extension takes.

use ipnet::IpNet;
use objc2::{AnyThread, rc::Retained};
use objc2_foundation::{NSArray, NSNumber, NSString};
use objc2_network_extension::{
    NEDNSSettings, NEIPv4Route, NEIPv4Settings, NEIPv6Route, NEIPv6Settings,
    NEPacketTunnelNetworkSettings,
};
use taillight_core::tunnel_settings::{DnsSettings, TunnelSettings};

/// What the VPN's details in System Settings show as the server: MagicDNS's address.
const REMOTE_ADDRESS: &str = "100.100.100.100";

/// Settings that carry nothing: no addresses, routes or DNS, while the device is not signed in yet.
pub(crate) fn bare_settings() -> Retained<NEPacketTunnelNetworkSettings> {
    // SAFETY: a fresh object, given a valid address string.
    unsafe {
        NEPacketTunnelNetworkSettings::initWithTunnelRemoteAddress(
            NEPacketTunnelNetworkSettings::alloc(),
            &NSString::from_str(REMOTE_ADDRESS),
        )
    }
}

/// The settings to hand to `setTunnelNetworkSettings`.
pub(crate) fn network_settings(
    settings: &TunnelSettings,
) -> Retained<NEPacketTunnelNetworkSettings> {
    let ns = bare_settings();
    let v4 = ipv4_settings(settings);
    let v6 = ipv6_settings(settings);
    let mtu = NSNumber::new_u16(settings.mtu);
    // SAFETY: each setter takes a valid object of the type it names.
    unsafe {
        ns.setIPv4Settings(Some(&v4));
        ns.setIPv6Settings(Some(&v6));
        ns.setMTU(Some(&mtu));
    }
    if let Some(dns) = &settings.dns {
        let dns = dns_settings(dns);
        // SAFETY: as above.
        unsafe { ns.setDNSSettings(Some(&dns)) };
    }
    ns
}

fn ipv4_settings(settings: &TunnelSettings) -> Retained<NEIPv4Settings> {
    let route = |net: &IpNet| match net {
        // SAFETY: a fresh object, given valid address and mask strings.
        IpNet::V4(net) => Some(unsafe {
            NEIPv4Route::initWithDestinationAddress_subnetMask(
                NEIPv4Route::alloc(),
                &NSString::from_str(&net.network().to_string()),
                &NSString::from_str(&net.netmask().to_string()),
            )
        }),
        IpNet::V6(_) => None,
    };
    let included: Vec<_> = settings.routes.included.iter().filter_map(route).collect();
    let excluded: Vec<_> = settings.routes.excluded.iter().filter_map(route).collect();
    // SAFETY: a fresh object, given one address and its mask; the setters take arrays of routes.
    unsafe {
        let v4 = NEIPv4Settings::initWithAddresses_subnetMasks(
            NEIPv4Settings::alloc(),
            &NSArray::from_retained_slice(&[NSString::from_str(&settings.ipv4.to_string())]),
            &NSArray::from_retained_slice(&[NSString::from_str("255.255.255.255")]),
        );
        v4.setIncludedRoutes(Some(&NSArray::from_retained_slice(&included)));
        v4.setExcludedRoutes(Some(&NSArray::from_retained_slice(&excluded)));
        v4
    }
}

fn ipv6_settings(settings: &TunnelSettings) -> Retained<NEIPv6Settings> {
    let route = |net: &IpNet| match net {
        IpNet::V4(_) => None,
        // SAFETY: a fresh object, given a valid address string and a prefix length.
        IpNet::V6(net) => Some(unsafe {
            NEIPv6Route::initWithDestinationAddress_networkPrefixLength(
                NEIPv6Route::alloc(),
                &NSString::from_str(&net.network().to_string()),
                &NSNumber::new_u8(net.prefix_len()),
            )
        }),
    };
    let included: Vec<_> = settings.routes.included.iter().filter_map(route).collect();
    let excluded: Vec<_> = settings.routes.excluded.iter().filter_map(route).collect();
    // SAFETY: a fresh object, given one address and its prefix length; the setters take arrays of routes.
    unsafe {
        let v6 = NEIPv6Settings::initWithAddresses_networkPrefixLengths(
            NEIPv6Settings::alloc(),
            &NSArray::from_retained_slice(&[NSString::from_str(&settings.ipv6.to_string())]),
            &NSArray::from_retained_slice(&[NSNumber::new_u8(128)]),
        );
        v6.setIncludedRoutes(Some(&NSArray::from_retained_slice(&included)));
        v6.setExcludedRoutes(Some(&NSArray::from_retained_slice(&excluded)));
        v6
    }
}

fn dns_settings(dns: &DnsSettings) -> Retained<NEDNSSettings> {
    let strings = |items: &mut dyn Iterator<Item = String>| {
        NSArray::from_retained_slice(&items.map(|s| NSString::from_str(&s)).collect::<Vec<_>>())
    };
    let servers = strings(&mut dns.servers.iter().map(ToString::to_string));
    let match_domains = strings(&mut dns.match_domains.iter().cloned());
    let search_domains = strings(&mut dns.search_domains.iter().cloned());
    // SAFETY: a fresh object, given an array of address strings; the setters take arrays of strings.
    unsafe {
        let ns = NEDNSSettings::initWithServers(NEDNSSettings::alloc(), &servers);
        ns.setMatchDomains(Some(&match_domains));
        ns.setSearchDomains(Some(&search_domains));
        ns
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use taillight_core::routes::Routes;

    use super::*;

    fn strings(array: Option<Retained<NSArray<NSString>>>) -> Vec<String> {
        array
            .map(|a| a.iter().map(|s| s.to_string()).collect())
            .unwrap_or_default()
    }

    /// Reads the settings back out of the objects, the way macOS sees them.
    fn read_back(ns: &NEPacketTunnelNetworkSettings) -> TunnelSettings {
        // SAFETY: getters on objects made above; every one was set.
        unsafe {
            let v4 = ns.IPv4Settings().unwrap();
            let v6 = ns.IPv6Settings().unwrap();
            let v4_routes = |routes: Option<Retained<NSArray<NEIPv4Route>>>| -> Vec<IpNet> {
                routes
                    .unwrap()
                    .iter()
                    .map(|r| {
                        let mask: Ipv4Addr = r.destinationSubnetMask().to_string().parse().unwrap();
                        let prefix = ipnet::ipv4_mask_to_prefix(mask).unwrap();
                        format!("{}/{prefix}", r.destinationAddress())
                            .parse()
                            .unwrap()
                    })
                    .collect()
            };
            let v6_routes = |routes: Option<Retained<NSArray<NEIPv6Route>>>| -> Vec<IpNet> {
                routes
                    .unwrap()
                    .iter()
                    .map(|r| {
                        let prefix = r.destinationNetworkPrefixLength().as_u8();
                        format!("{}/{prefix}", r.destinationAddress())
                            .parse()
                            .unwrap()
                    })
                    .collect()
            };
            let mut included = v4_routes(v4.includedRoutes());
            included.extend(v6_routes(v6.includedRoutes()));
            let mut excluded = v4_routes(v4.excludedRoutes());
            excluded.extend(v6_routes(v6.excludedRoutes()));
            assert_eq!(strings(Some(v4.subnetMasks())), ["255.255.255.255"]);
            assert_eq!(
                v6.networkPrefixLengths()
                    .iter()
                    .map(|n| n.as_u8())
                    .collect::<Vec<_>>(),
                [128]
            );
            let dns = ns.DNSSettings().map(|d| DnsSettings {
                servers: strings(Some(d.servers()))
                    .iter()
                    .map(|s| s.parse().unwrap())
                    .collect(),
                match_domains: strings(d.matchDomains()),
                search_domains: strings(d.searchDomains()),
            });
            TunnelSettings {
                ipv4: strings(Some(v4.addresses()))[0].parse().unwrap(),
                ipv6: strings(Some(v6.addresses()))[0].parse().unwrap(),
                routes: Routes { included, excluded },
                dns,
                mtu: ns.MTU().unwrap().as_u16(),
            }
        }
    }

    fn sample(dns: bool) -> TunnelSettings {
        let nets = |list: &[&str]| {
            list.iter()
                .map(|n| n.parse().unwrap())
                .collect::<Vec<IpNet>>()
        };
        TunnelSettings {
            ipv4: Ipv4Addr::new(100, 101, 102, 103),
            ipv6: "fd7a:115c:a1e0::1234".parse::<Ipv6Addr>().unwrap(),
            routes: Routes {
                // v4 first, then v6, as read_back puts them.
                included: nets(&["0.0.0.0/0", "100.64.0.0/10", "::/0", "fd7a:115c:a1e0::/48"]),
                excluded: nets(&["17.0.0.0/8", "192.168.1.0/24", "2620:149::/32"]),
            },
            dns: dns.then(|| DnsSettings {
                servers: vec!["100.100.100.100".parse().unwrap()],
                match_domains: vec![String::new()],
                search_domains: vec!["example.ts.net".into()],
            }),
            mtu: 1280,
        }
    }

    #[test]
    fn settings_reach_network_extension_unchanged() {
        for dns in [true, false] {
            let settings = sample(dns);
            assert_eq!(read_back(&network_settings(&settings)), settings);
        }
    }

    #[test]
    fn bare_settings_carry_nothing() {
        let ns = bare_settings();
        // SAFETY: getters on an object made above.
        unsafe {
            assert!(ns.IPv4Settings().is_none());
            assert!(ns.IPv6Settings().is_none());
            assert!(ns.DNSSettings().is_none());
        }
    }

    #[test]
    fn remote_address_is_magic_dns() {
        let ns = network_settings(&sample(true));
        // SAFETY: a getter on an object made above.
        let remote = unsafe { ns.tunnelRemoteAddress() };
        assert_eq!(remote.to_string(), REMOTE_ADDRESS);
    }
}
