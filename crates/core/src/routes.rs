//! The routes that enter the tunnel, and those that don't: see docs/adr/0003-bypass-list.md.

use std::net::{Ipv4Addr, Ipv6Addr};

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

/// Whether two networks share any address.
pub fn overlaps(a: IpNet, b: IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}
