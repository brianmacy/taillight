//! The DNS servers of the network this Mac is on, not the tunnel's: what the captive portal check asks (ADR 0013).
//!
//! SystemConfiguration keeps them per network service, under `State:/Network/Service/<id>/DNS`. The primary service,
//! named in `State:/Network/Global/IPv4` (or `IPv6`), is taken if it is a network of its own; while the tunnel has the
//! default routes macOS may name the tunnel there instead, so then the first service in the user's order
//! (`Setup:/Network/Global/IPv4`'s `ServiceOrder`) that is up on an interface other than a tunnel and has DNS servers is
//! taken.
//!
//! Names that leave MagicDNS, those under `ts.net` that it doesn't know (#43), go instead where the Mac's own resolving
//! sends them: [`default_resolvers`], the primary service's, also another VPN's, but never this tunnel's (#46). A
//! profile or app may have the Mac ask over HTTPS or TLS instead; those settings aren't in the store, only in the Network
//! Extension framework's preferences, and [`encrypted_dns`] looks for them there.
//!
//! [`watch`] tells of changes to the Mac's networks as SystemConfiguration has them, so that nothing has to look
//! again and again.

use std::{ffi::c_void, net::IpAddr, num::NonZeroU32, ptr};

use dispatch2::{DispatchQueue, DispatchRetained};
use objc2_core_foundation::{CFArray, CFDictionary, CFRetained, CFString, CFType};

/// What SystemConfiguration calls when watched keys change: the store, the keys, and the context's `info`.
type Callout =
    unsafe extern "C" fn(store: *const c_void, changed: *const c_void, info: *mut c_void);

/// `SCDynamicStoreContext`.
#[repr(C)]
struct Context {
    version: isize,
    info: *mut c_void,
    retain: *const c_void,
    release: Option<unsafe extern "C" fn(info: *const c_void)>,
    copy_description: *const c_void,
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(
        allocator: *const c_void,
        name: &CFString,
        callout: Option<Callout>,
        context: *mut Context,
    ) -> *mut CFType;
    fn SCDynamicStoreCopyValue(store: &CFType, key: &CFString) -> *mut CFType;
    fn SCDynamicStoreSetNotificationKeys(
        store: &CFType,
        keys: *const CFArray,
        patterns: *const CFArray,
    ) -> u8;
    fn SCDynamicStoreSetDispatchQueue(store: &CFType, queue: *const DispatchQueue) -> u8;
}

/// What a change calls.
type OnChange = Box<dyn Fn() + Send + Sync>;

/// Watches the Mac's networks while it lives.
pub struct NetworkWatch {
    store: CFRetained<CFType>,
    _queue: DispatchRetained<DispatchQueue>,
}

// SAFETY: the store is only told to stop, from whichever thread drops the watch; SystemConfiguration's stores may be
// used from any thread, and the callout runs on the watch's own queue.
unsafe impl Send for NetworkWatch {}
// SAFETY: as for Send: nothing is done through a shared reference.
unsafe impl Sync for NetworkWatch {}

impl Drop for NetworkWatch {
    fn drop(&mut self) {
        // SAFETY: a live store; a null queue stops its callouts. Its `info` is freed by `release` when the store goes.
        unsafe { SCDynamicStoreSetDispatchQueue(&self.store, ptr::null()) };
    }
}

/// Calls `changed` on a queue of its own whenever an interface's addresses or link, the primary network, or a network's
/// DNS servers change.
/// Several changes at once may call it several times. `None` if SystemConfiguration refuses.
pub fn watch(changed: impl Fn() + Send + Sync + 'static) -> Option<NetworkWatch> {
    unsafe extern "C" fn callout(_: *const c_void, _: *const c_void, info: *mut c_void) {
        // SAFETY: `info` is the `OnChange` boxed below, alive until `release`.
        let changed = unsafe { &*info.cast::<OnChange>() };
        changed();
    }
    unsafe extern "C" fn release(info: *const c_void) {
        // SAFETY: the box made below, given back once, when the store goes.
        drop(unsafe { Box::from_raw(info.cast_mut().cast::<OnChange>()) });
    }
    let info: Box<OnChange> = Box::new(Box::new(changed));
    let mut context = Context {
        version: 0,
        info: Box::into_raw(info).cast(),
        retain: ptr::null(),
        release: Some(release),
        copy_description: ptr::null(),
    };
    let name = CFString::from_static_str("taillight-networks");
    // SAFETY: a valid name, callout and context; the context is copied, and its `info` owned by the store from now on.
    let store = unsafe { SCDynamicStoreCreate(ptr::null(), &name, Some(callout), &mut context) };
    let Some(store) = ptr::NonNull::new(store) else {
        // SAFETY: not taken by a store, so still ours.
        drop(unsafe { Box::from_raw(context.info.cast::<OnChange>()) });
        return None;
    };
    // SAFETY: returned retained (a Create function).
    let store = unsafe { CFRetained::from_raw(store) };
    let keys = [
        "State:/Network/Global/IPv4",
        "State:/Network/Global/IPv6",
        "State:/Network/Global/DNS",
    ]
    .map(CFString::from_static_str);
    let patterns = [
        "State:/Network/Service/[^/]+/DNS",
        "State:/Network/Interface/[^/]+/IPv4",
        "State:/Network/Interface/[^/]+/IPv6",
        "State:/Network/Interface/[^/]+/Link",
    ]
    .map(CFString::from_static_str);
    let keys = CFArray::from_retained_objects(&keys);
    let patterns = CFArray::from_retained_objects(&patterns);
    let queue = DispatchQueue::new("com.brianmacy.taillight.networks", None);
    // SAFETY: a live store, arrays of strings, and a live serial queue that the watch keeps.
    let watching = unsafe {
        SCDynamicStoreSetNotificationKeys(
            &store,
            ptr::from_ref(&*keys).cast(),
            ptr::from_ref(&*patterns).cast(),
        ) != 0
            && SCDynamicStoreSetDispatchQueue(&store, ptr::from_ref(&*queue)) != 0
    };
    watching.then_some(NetworkWatch {
        store,
        _queue: queue,
    })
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

impl Service {
    /// Whether it is this tunnel's own: its DNS servers are MagicDNS's.
    fn is_ours(&self) -> bool {
        self.resolvers
            .iter()
            .any(|ip| taillight_core::dns::is_magic_dns_address(*ip))
    }
}

/// The DNS servers that the Mac's own resolving asks: the primary service's, also when it is another VPN's, whose
/// tunnel would carry the query, rather than the network's beneath it (#46). While the primary is this tunnel, or
/// there is none, the network's, as [`choose`] finds them. Another VPN that is primary with none gives none: `ts.net`
/// is then left out rather than sent past it.
pub fn choose_default(primary: Option<&Service>, order: &[Service]) -> Vec<IpAddr> {
    default_service(primary, order)
        .map(|service| service.resolvers.clone())
        .unwrap_or_default()
}

/// The service whose DNS servers [`choose_default`] gives.
pub fn default_service<'a>(
    primary: Option<&'a Service>,
    order: &'a [Service],
) -> Option<&'a Service> {
    match primary {
        Some(primary)
            if !primary.is_ours()
                && primary
                    .interface
                    .as_deref()
                    .is_some_and(|interface| !interface.is_empty()) =>
        {
            Some(primary)
        }
        _ => network_service(primary, order),
    }
}

/// The network's DNS servers: the primary service's if it is usable, else those of the first usable service in `order`.
pub fn choose(primary: Option<&Service>, order: &[Service]) -> Vec<IpAddr> {
    network_service(primary, order)
        .map(|service| service.resolvers.clone())
        .unwrap_or_default()
}

/// The service whose DNS servers [`choose`] gives.
fn network_service<'a>(primary: Option<&'a Service>, order: &'a [Service]) -> Option<&'a Service> {
    primary
        .into_iter()
        .chain(order)
        .find(|service| service.usable())
}

/// The network's DNS servers, in its order; empty if there is no network of the Mac's own with any.
pub fn network_resolvers() -> Vec<IpAddr> {
    services().map_or_else(Vec::new, |(primary, order)| {
        choose(primary.as_ref(), &order)
    })
}

/// DNS servers and the interface of their service.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefaultResolvers {
    /// The servers, in their order.
    pub resolvers: Vec<IpAddr>,
    /// The index of their service's interface.
    pub interface: Option<NonZeroU32>,
}

/// The DNS servers that the Mac's own resolving asks, in their order, as [`choose_default`] finds them, and the index of
/// their service's interface, which a query to them is to be bound to (#48); none if there are none. An error if the
/// service's interface has no index, as when it went away meanwhile.
pub fn default_resolvers() -> Result<DefaultResolvers, String> {
    let Some((primary, order)) = services() else {
        return Ok(DefaultResolvers::default());
    };
    let Some(service) = default_service(primary.as_ref(), &order) else {
        return Ok(DefaultResolvers::default());
    };
    let name = service.interface.as_deref().unwrap_or_default();
    let interface =
        interface_index(name).ok_or_else(|| format!("the interface {name:?} has no index"))?;
    Ok(DefaultResolvers {
        resolvers: service.resolvers.clone(),
        interface: Some(interface),
    })
}

/// The index of the interface `name`, as `if_nametoindex(3)` gives it; `None` if there is none.
pub fn interface_index(name: &str) -> Option<NonZeroU32> {
    let name = std::ffi::CString::new(name).ok()?;
    // SAFETY: `name` is a valid C string that outlives the call, which only reads it.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    NonZeroU32::new(index)
}

/// Where the Network Extension framework keeps its configurations, those that profiles install among them. A keyed
/// archive that anyone may read.
const EXTENSION_PREFERENCES: &str = "/Library/Preferences/com.apple.networkextension.plist";

/// The classes of DNS settings over HTTPS and over TLS, as their archives name them, and that of a DNS proxy's
/// configuration (`NEDNSProxyProviderProtocol`): a proxy takes every query of the Mac and may send it encrypted, so
/// it counts as encrypted DNS (#48).
const ENCRYPTED_DNS_CLASSES: [&[u8]; 3] = [
    b"NEDNSOverHTTPSSettings",
    b"NEDNSOverTLSSettings",
    b"NEDNSProxyProviderProtocol",
];

/// Whether a configuration of the Mac's has its DNS asked over HTTPS or TLS, as a profile or an app sets it up (#46),
/// or through a DNS proxy (#48).
/// Such a configuration counts whether or not it is turned on. Without the framework's preferences there is none; an
/// error if they can't be read.
pub fn encrypted_dns() -> Result<bool, String> {
    match std::fs::read(EXTENSION_PREFERENCES) {
        Ok(preferences) => Ok(names_encrypted_dns(&preferences)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{EXTENSION_PREFERENCES}: {e}")),
    }
}

/// Whether an archive of the framework's names one of [`ENCRYPTED_DNS_CLASSES`]. A binary property list keeps an ASCII
/// string as its bytes, so the names are looked for as they are, also in archives within the archive.
fn names_encrypted_dns(archive: &[u8]) -> bool {
    ENCRYPTED_DNS_CLASSES
        .iter()
        .any(|class| archive.windows(class.len()).any(|bytes| bytes == *class))
}

/// The primary service and the services in the user's order, as the store has them now; `None` without a store.
fn services() -> Option<(Option<Service>, Vec<Service>)> {
    let store = store()?;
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
    Some((primary, order))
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
    let store = unsafe { SCDynamicStoreCreate(ptr::null(), &name, None, ptr::null_mut()) };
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

    /// Settings archived by the Network Extension framework, made by `testdata/encrypted-dns.swift`.
    #[test]
    fn dns_settings_over_https_or_tls_are_told_from_plain_ones() {
        assert!(names_encrypted_dns(include_bytes!(
            "../testdata/encrypted-dns-https.plist"
        )));
        assert!(names_encrypted_dns(include_bytes!(
            "../testdata/encrypted-dns-tls.plist"
        )));
        assert!(!names_encrypted_dns(include_bytes!(
            "../testdata/encrypted-dns-plain.plist"
        )));
    }

    /// #48: a DNS proxy takes every query of the Mac, and may send them encrypted: it counts as encrypted DNS, so that
    /// names under `ts.net` aren't asked past it in the clear.
    #[test]
    fn a_dns_proxy_counts_as_encrypted_dns() {
        assert!(names_encrypted_dns(include_bytes!(
            "../testdata/encrypted-dns-proxy.plist"
        )));
    }

    /// Reads this Mac's preferences as they are, without telling what they hold.
    #[test]
    fn the_extension_preferences_can_be_read() {
        encrypted_dns().unwrap();
    }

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

    /// For names that leave MagicDNS, another VPN that is primary keeps its resolvers, as the Mac would ask them: the
    /// network's beneath it would see the name (#46). This tunnel as primary gives the network's; another VPN with none
    /// gives none.
    #[test]
    fn the_default_resolvers_are_another_vpns_but_never_ours() {
        let ours = service(
            "taillight",
            Some("utun4"),
            &["100.100.100.100", "fd7a:115c:a1e0::53"],
        );
        let other = service("other-vpn", Some("utun7"), &["10.66.0.1"]);
        let silent = service("silent-vpn", Some("ipsec0"), &[]);
        let wifi = service("wifi", Some("en0"), &["10.0.6.1"]);
        let order = [ours.clone(), other.clone(), wifi.clone()];
        assert_eq!(choose_default(Some(&other), &order), other.resolvers);
        assert_eq!(choose_default(Some(&ours), &order), wifi.resolvers);
        assert_eq!(choose_default(None, &order), wifi.resolvers);
        assert_eq!(choose_default(Some(&wifi), &order), wifi.resolvers);
        assert!(choose_default(Some(&silent), &order).is_empty());
        // A query to them is bound to their service's interface (#48).
        let interface =
            |primary| default_service(primary, &order).and_then(|s| s.interface.as_deref());
        assert_eq!(interface(Some(&other)), Some("utun7"));
        assert_eq!(interface(Some(&ours)), Some("en0"));
        assert_eq!(interface(None), Some("en0"));
        // The captive portal check still asks the network itself.
        assert_eq!(choose(Some(&other), &order), wifi.resolvers);
    }

    /// The watch starts on this Mac and stops when dropped. A change can't be made here, so none is waited for.
    #[test]
    fn the_networks_can_be_watched() {
        let watch = watch(|| {}).expect("SystemConfiguration refused the watch");
        drop(watch);
    }

    /// Reads this Mac's own settings: it may have no network, but what it finds are addresses.
    #[test]
    fn the_networks_resolvers_are_read_without_failing() {
        let default = default_resolvers().unwrap();
        for server in network_resolvers()
            .into_iter()
            .chain(default.resolvers.clone())
        {
            assert!(!server.is_unspecified(), "{server}");
        }
        assert!(
            default.resolvers.is_empty() || default.interface.is_some(),
            "{default:?}"
        );
    }

    #[test]
    fn interfaces_have_their_index() {
        assert_eq!(interface_index("lo0"), NonZeroU32::new(1));
        assert_eq!(interface_index("nothing-here9"), None);
        assert_eq!(interface_index("a\0b"), None);
    }
}
