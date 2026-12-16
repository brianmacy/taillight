//! The Mac's own networks: what `local` in the bypass list keeps out of the tunnel.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// The networks of the interfaces that are up, other than loopback and point-to-point links (VPNs, this tunnel
/// included). IPv6 link-local networks are left out: `local` covers all of `fe80::/10` anyway.
pub fn local_networks() -> io::Result<Vec<IpNet>> {
    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list that is freed below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut networks = Vec::new();
    let mut entry = head;
    while !entry.is_null() {
        // SAFETY: a node of the list getifaddrs made, not yet freed.
        let ifa = unsafe { &*entry };
        entry = ifa.ifa_next;
        let flags = ifa.ifa_flags as libc::c_int;
        let wanted =
            flags & libc::IFF_UP != 0 && flags & (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) == 0;
        if !wanted {
            continue;
        }
        // SAFETY: the address and mask are null or sockaddrs of the list, alive until it is freed.
        let pair = unsafe { (address(ifa.ifa_addr), address(ifa.ifa_netmask)) };
        if let (Some(address), Some(mask)) = pair
            && let Some(network) = network(address, mask)
        {
            networks.push(network);
        }
    }
    // SAFETY: the list from getifaddrs, freed once.
    unsafe { libc::freeifaddrs(head) };
    networks.sort();
    networks.dedup();
    Ok(networks)
}

/// The address in a sockaddr, if it is IPv4 or IPv6.
///
/// # Safety
/// `sa` is null or points to a sockaddr as long as its `sa_len` says.
unsafe fn address(sa: *const libc::sockaddr) -> Option<IpAddr> {
    // SAFETY: the caller's promise.
    let family = unsafe { sa.as_ref()?.sa_family } as libc::c_int;
    match family {
        libc::AF_INET => {
            // SAFETY: an AF_INET sockaddr is a sockaddr_in; read_unaligned because the list need not align it.
            let sin = unsafe { ptr::read_unaligned(sa.cast::<libc::sockaddr_in>()) };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                sin.sin_addr.s_addr,
            ))))
        }
        libc::AF_INET6 => {
            // SAFETY: an AF_INET6 sockaddr is a sockaddr_in6; as above.
            let sin6 = unsafe { ptr::read_unaligned(sa.cast::<libc::sockaddr_in6>()) };
            Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

/// The network of an address and its mask, unless it is link-local IPv6 or the mask is not a prefix.
fn network(address: IpAddr, mask: IpAddr) -> Option<IpNet> {
    let net = match (address, mask) {
        (IpAddr::V4(address), IpAddr::V4(mask)) => {
            Ipv4Net::with_netmask(address, mask).ok()?.into()
        }
        (IpAddr::V6(address), IpAddr::V6(mask)) if !address.is_unicast_link_local() => {
            Ipv6Net::with_netmask(address, mask).ok()?.into()
        }
        _ => return None,
    };
    Some(IpNet::trunc(&net))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_from_address_and_mask() {
        let net = |a: &str, m: &str| network(a.parse().unwrap(), m.parse().unwrap());
        assert_eq!(
            net("192.168.1.23", "255.255.255.0"),
            Some("192.168.1.0/24".parse().unwrap())
        );
        assert_eq!(
            net("2001:db8::5", "ffff:ffff:ffff:ffff::"),
            Some("2001:db8::/64".parse().unwrap())
        );
        assert_eq!(net("fe80::1", "ffff:ffff:ffff:ffff::"), None);
        assert_eq!(net("10.0.0.1", "255.0.255.0"), None);
        assert_eq!(net("10.0.0.1", "ffff::"), None);
    }

    #[test]
    fn this_macs_networks_leave_out_loopback() {
        let networks = local_networks().unwrap();
        assert!(
            networks.iter().all(|n| !n.addr().is_loopback()),
            "{networks:?}"
        );
        assert!(networks.iter().all(|n| *n == n.trunc()), "{networks:?}");
    }
}
