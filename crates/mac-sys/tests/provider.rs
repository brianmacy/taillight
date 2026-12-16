//! The provider class is what the extension's `Info.plist` names, and macOS can treat it as a packet tunnel provider.

use objc2_foundation::{NSClassFromString, NSString};
use taillight_mac_sys::tunnel::{CLASS_NAME, register};

#[test]
fn provider_class_is_a_packet_tunnel_provider() {
    let registered = register();
    let found = NSClassFromString(&NSString::from_str(CLASS_NAME))
        .expect("the class is registered by its name");
    assert_eq!(found, registered);

    let mut ancestors = Vec::new();
    let mut class = found.superclass();
    while let Some(c) = class {
        ancestors.push(c.name().to_str().unwrap().to_owned());
        class = c.superclass();
    }
    assert_eq!(
        ancestors,
        [
            "NEPacketTunnelProvider",
            "NETunnelProvider",
            "NEProvider",
            "NSObject"
        ]
    );
}
