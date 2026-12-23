//! The DNS servers of the network this Mac is on, not the tunnel's: what the captive portal check asks (ADR 0013).
//!
//! SystemConfiguration keeps them per network service, under `State:/Network/Service/<id>/DNS`. The primary service,
//! named in `State:/Network/Global/IPv4` (or `IPv6`), is taken if it is a network of its own; while the tunnel has the
//! default routes macOS may name the tunnel there instead, so then the first service in the user's order
//! (`Setup:/Network/Global/IPv4`'s `ServiceOrder`) that is up on an interface other than a tunnel and has DNS servers is
//! taken.

use std::{ffi::c_void, net::IpAddr, ptr};

use objc2_core_foundation::{CFArray, CFDictionary, CFRetained, CFString, CFType};

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(
        allocator: *const c_void,
        name: &CFString,
        callout: *const c_void,
        context: *const c_void,
    ) -> *mut CFType;
    fn SCDynamicStoreCopyValue(store: &CFType, key: &CFString) -> *mut CFType;
}

/// A network service as SystemConfiguration has it now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Service {
    /// Its id.
    pub id: String,
    /// The interface it is up on, for IPv4 or IPv6; `None` while it isn't.
    pub interface: Option<String>,
    /// Its DNS servers, in its order.
    pub resolvers: Vec<IpAddr>,
}

impl Service {
    /// Whether its DNS servers are the network's: it is up on an interface that isn't a VPN's, and has some.
    fn usable(&self) -> bool {
        self.interface
            .as_deref()
            .is_some_and(|interface| !interface.is_empty() && !is_vpn(interface))
            && !self.resolvers.is_empty()
    }
}

/// Interfaces of VPNs, this tunnel's and others': network extensions (`utun`), IPsec (`ipsec`) and PPP-based ones
/// such as L2TP and PPTP (`ppp`). Their DNS servers aren't the network's.
fn is_vpn(interface: &str) -> bool {
    ["utun", "ipsec", "ppp"]
        .iter()
        .any(|prefix| interface.starts_with(prefix))
}

/// The network's DNS servers: the primary service's if it is usable, else those of the first usable service in `order`.
pub fn choose(primary: Option<&Service>, order: &[Service]) -> Vec<IpAddr> {
    primary
        .into_iter()
        .chain(order)
        .find(|service| service.usable())
        .map(|service| service.resolvers.clone())
        .unwrap_or_default()
}

/// The network's DNS servers, in its order; empty if there is no network of the Mac's own with any.
pub fn network_resolvers() -> Vec<IpAddr> {
    let Some(store) = store() else {
        return Vec::new();
    };
    let primary = ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"]
        .into_iter()
        .find_map(|key| {
            dictionary(&store, key).and_then(|global| string(&global, "PrimaryService"))
        })
        .map(|id| service(&store, &id));
    let order: Vec<Service> = dictionary(&store, "Setup:/Network/Global/IPv4")
        .and_then(|setup| strings(&setup, "ServiceOrder"))
        .unwrap_or_default()
        .iter()
        .map(|id| service(&store, id))
        .collect();
    choose(primary.as_ref(), &order)
}

/// A service's interface and DNS servers, as the store has them now.
fn service(store: &CFType, id: &str) -> Service {
    let interface = ["IPv4", "IPv6"].into_iter().find_map(|family| {
        dictionary(store, &format!("State:/Network/Service/{id}/{family}"))
            .and_then(|state| string(&state, "InterfaceName"))
    });
    let resolvers = dictionary(store, &format!("State:/Network/Service/{id}/DNS"))
        .and_then(|dns| strings(&dns, "ServerAddresses"))
        .unwrap_or_default()
        .iter()
        .filter_map(|server| server.parse().ok())
        .collect();
    Service {
        id: id.to_owned(),
        interface,
        resolvers,
    }
}

/// A session with SystemConfiguration's store.
fn store() -> Option<CFRetained<CFType>> {
    let name = CFString::from_static_str("taillight");
    // SAFETY: a valid name; no callout or context, so no changes are watched. The store is returned retained (a Create
    // function), or null.
    let store = unsafe { SCDynamicStoreCreate(ptr::null(), &name, ptr::null(), ptr::null()) };
    // SAFETY: owned, as above.
    ptr::NonNull::new(store).map(|store| unsafe { CFRetained::from_raw(store) })
}

/// The dictionary at `key` in the store, if there is one.
fn dictionary(store: &CFType, key: &str) -> Option<CFRetained<CFDictionary<CFString, CFType>>> {
    let key = CFString::from_str(key);
    // SAFETY: a live store and key. The value is returned retained (a Copy function), or null.
    let value = ptr::NonNull::new(unsafe { SCDynamicStoreCopyValue(store, &key) })?;
    // SAFETY: owned, as above.
    let value = unsafe { CFRetained::from_raw(value) };
    let value = value.downcast::<CFDictionary>().ok()?;
    // SAFETY: CFDictionary's key and value types are only markers: the same object, read with CF objects as both.
    Some(unsafe { CFRetained::cast_unchecked(value) })
}

/// The string at `key` in a dictionary of the store.
fn string(dictionary: &CFDictionary<CFString, CFType>, key: &'static str) -> Option<String> {
    let value = dictionary.get(&CFString::from_static_str(key))?;
    value.downcast_ref::<CFString>().map(ToString::to_string)
}

/// The strings in the array at `key` in a dictionary of the store; what isn't a string is left out.
fn strings(dictionary: &CFDictionary<CFString, CFType>, key: &'static str) -> Option<Vec<String>> {
    let value = dictionary.get(&CFString::from_static_str(key))?;
    let array = value.downcast_ref::<CFArray>()?;
    // SAFETY: CFArray's element type is only a marker: the same object, read as an array of CF objects.
    let array: &CFArray<CFType> = unsafe { &*ptr::from_ref(array).cast() };
    Some(
        (0..array.len())
            .filter_map(|i| array.get(i))
            .filter_map(|item| item.downcast_ref::<CFString>().map(ToString::to_string))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(id: &str, interface: Option<&str>, resolvers: &[&str]) -> Service {
        Service {
            id: id.into(),
            interface: interface.map(Into::into),
            resolvers: resolvers.iter().map(|r| r.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn the_primary_service_is_taken_when_it_is_a_network() {
        let wifi = service("wifi", Some("en0"), &["10.0.6.1"]);
        let ethernet = service("ethernet", Some("en7"), &["192.168.1.1"]);
        assert_eq!(
            choose(Some(&wifi), &[ethernet, wifi.clone()]),
            wifi.resolvers
        );
    }

    /// With the default routes in the tunnel, macOS may make the tunnel primary: then the user's order counts.
    #[test]
    fn a_tunnel_or_no_primary_falls_back_to_the_service_order() {
        let tunnel = service("vpn", Some("utun4"), &["100.100.100.100"]);
        let ipsec = service("ipsec", Some("ipsec0"), &["10.8.0.1"]);
        let l2tp = service("l2tp", Some("ppp0"), &["10.9.0.1"]);
        let off = service("ethernet", None, &["192.168.1.1"]);
        let no_dns = service("thunderbolt", Some("bridge0"), &[]);
        let wifi = service("wifi", Some("en0"), &["10.0.6.1"]);
        let order = [
            tunnel.clone(),
            ipsec.clone(),
            l2tp,
            off,
            no_dns,
            wifi.clone(),
        ];
        assert_eq!(choose(Some(&tunnel), &order), wifi.resolvers);
        assert_eq!(choose(None, &order), wifi.resolvers);
        // Another VPN as primary is passed over the same way.
        assert_eq!(choose(Some(&ipsec), &order), wifi.resolvers);
    }

    /// An IPv6-only network counts: its interface comes from its IPv6 state.
    #[test]
    fn an_ipv6_only_network_counts() {
        let v6 = service("wifi", Some("en0"), &["2001:db8::53"]);
        assert_eq!(choose(None, std::slice::from_ref(&v6)), v6.resolvers);
    }

    #[test]
    fn nothing_usable_gives_none() {
        let tunnel = service("vpn", Some("utun4"), &["100.100.100.100"]);
        assert!(choose(Some(&tunnel), std::slice::from_ref(&tunnel)).is_empty());
        assert!(choose(None, &[]).is_empty());
    }

    /// Reads this Mac's own settings: it may have no network, but what it finds are addresses.
    #[test]
    fn the_networks_resolvers_are_read_without_failing() {
        for server in network_resolvers() {
            assert!(!server.is_unspecified(), "{server}");
        }
    }
}
