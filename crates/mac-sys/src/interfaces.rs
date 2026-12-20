//! The Mac's own networks: what `local` in the bypass list keeps out of the tunnel, and how much they carry.

use std::{
    ffi::CStr,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use taillight_core::traffic::Counters;

/// What macOS calls Wi-Fi, Ethernet and a phone's shared connection. Tunnels, bridges and loopback have other
/// names; what they carry goes over one of these as well, or does not leave the Mac.
const HARDWARE: &str = "en";

/// The networks of the interfaces that are up, other than loopback and point-to-point links (VPNs, this tunnel
/// included). IPv6 link-local networks are left out: `local` covers all of `fe80::/10` anyway.
pub fn local_networks() -> io::Result<Vec<IpNet>> {
    let mut networks = Vec::new();
    each_entry(|ifa| {
        let flags = ifa.ifa_flags as libc::c_int;
        let wanted =
            flags & libc::IFF_UP != 0 && flags & (libc::IFF_LOOPBACK | libc::IFF_POINTOPOINT) == 0;
        if !wanted {
            return;
        }
        // SAFETY: the address and mask are null or sockaddrs of the list, alive until it is freed.
        let pair = unsafe { (address(ifa.ifa_addr), address(ifa.ifa_netmask)) };
        if let (Some(address), Some(mask)) = pair
            && let Some(network) = network(address, mask)
        {
            networks.push(network);
        }
    })?;
    networks.sort();
    networks.dedup();
    Ok(networks)
}

/// The bytes that Wi-Fi, Ethernet and the like sent and received so far.
pub fn counters() -> io::Result<Counters> {
    let mut counters = Counters::new();
    each_entry(|ifa| {
        // SAFETY: the address is null or a sockaddr of the list, alive until it is freed.
        let family = unsafe { ifa.ifa_addr.as_ref() }.map(|sa| libc::c_int::from(sa.sa_family));
        if family != Some(libc::AF_LINK) || ifa.ifa_data.is_null() {
            return;
        }
        // SAFETY: the name is a C string of the list.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        if name.starts_with(HARDWARE) {
            // SAFETY: the data of an AF_LINK entry is an if_data; read_unaligned because the list need not
            // align it.
            let data = unsafe { ptr::read_unaligned(ifa.ifa_data.cast::<libc::if_data>()) };
            counters.insert(name.into_owned(), (data.ifi_obytes, data.ifi_ibytes));
        }
    })?;
    Ok(counters)
}

/// Calls `look` with each entry of the system's list of interfaces and their addresses. What the entry points
/// to lives as long as the call.
fn each_entry(mut look: impl FnMut(&libc::ifaddrs)) -> io::Result<()> {
    /// Frees the list, also if `look` panics.
    struct List(*mut libc::ifaddrs);
    impl Drop for List {
        fn drop(&mut self) {
            // SAFETY: the list from getifaddrs, freed once.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs fills `head` with a list that `List` frees.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = List(head);
    let mut entry = list.0;
    // SAFETY: null, or a node of the list, which is not yet freed.
    while let Some(ifa) = unsafe { entry.as_ref() } {
        look(ifa);
        entry = ifa.ifa_next;
    }
    Ok(())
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
    fn only_hardware_is_counted() {
        let counters = counters().unwrap();
        assert!(!counters.is_empty());
        assert!(
            counters.keys().all(|name| name.starts_with("en")),
            "{counters:?}"
        );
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
