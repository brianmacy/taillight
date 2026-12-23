//! The DNS servers of the network this Mac is on, not the tunnel's: what the captive portal check asks (ADR 0013).
//!
//! SystemConfiguration keeps them under the primary service, which stays Wi-Fi's or Ethernet's while the tunnel is up:
//! `State:/Network/Global/IPv4` names it, and `State:/Network/Service/<id>/DNS` holds its `ServerAddresses`.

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

/// The network's DNS servers, in its order; empty if there is no primary network, or it is a tunnel.
pub fn network_resolvers() -> Vec<IpAddr> {
    let name = CFString::from_static_str("taillight");
    // SAFETY: a valid name; no callout or context, so no changes are watched. The store is returned retained (a Create
    // function), or null.
    let store = unsafe { SCDynamicStoreCreate(ptr::null(), &name, ptr::null(), ptr::null()) };
    let Some(store) = ptr::NonNull::new(store) else {
        return Vec::new();
    };
    // SAFETY: owned, as above.
    let store = unsafe { CFRetained::from_raw(store) };
    let Some(global) = dictionary(&store, "State:/Network/Global/IPv4") else {
        return Vec::new();
    };
    let interface = string(&global, "PrimaryInterface").unwrap_or_default();
    if interface.starts_with("utun") {
        return Vec::new();
    }
    let Some(service) = string(&global, "PrimaryService") else {
        return Vec::new();
    };
    let Some(dns) = dictionary(&store, &format!("State:/Network/Service/{service}/DNS")) else {
        return Vec::new();
    };
    let Some(servers) = dns.get(&CFString::from_static_str("ServerAddresses")) else {
        return Vec::new();
    };
    let Some(servers) = servers.downcast_ref::<CFArray>() else {
        return Vec::new();
    };
    // SAFETY: CFArray's element type is only a marker: the same object, read as an array of CF objects.
    let servers: &CFArray<CFType> = unsafe { &*ptr::from_ref(servers).cast() };
    (0..servers.len())
        .filter_map(|i| servers.get(i))
        .filter_map(|server| server.downcast_ref::<CFString>().map(ToString::to_string))
        .filter_map(|server| server.parse().ok())
        .collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads this Mac's own settings: it may have no network, but what it finds are addresses.
    #[test]
    fn the_networks_resolvers_are_read_without_failing() {
        for server in network_resolvers() {
            assert!(!server.is_unspecified(), "{server}");
        }
    }
}
