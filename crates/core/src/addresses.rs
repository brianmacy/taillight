//! This device's tailnet addresses, kept beside the keys while it is signed in: with them the tunnel can hold back
//! internet traffic from its start, before control has answered (ADR 0007).

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// The file's name, in the extension's state folder.
pub const FILE: &str = "addresses.yaml";

#[derive(Serialize, Deserialize)]
struct Addresses {
    ipv4: Ipv4Addr,
    ipv6: Ipv6Addr,
}

/// The file's text.
pub fn to_yaml((ipv4, ipv6): (Ipv4Addr, Ipv6Addr)) -> Result<String, String> {
    serde_saphyr::to_string(&Addresses { ipv4, ipv6 }).map_err(|e| format!("{FILE}: {e}"))
}

/// The addresses in the file's text.
pub fn from_yaml(text: &str) -> Result<(Ipv4Addr, Ipv6Addr), String> {
    serde_saphyr::from_str::<Addresses>(text)
        .map(|it| (it.ipv4, it.ipv6))
        .map_err(|e| format!("{FILE} can't be read: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let addresses = (
            Ipv4Addr::new(100, 64, 0, 1),
            "fd7a:115c:a1e0::1".parse().unwrap(),
        );
        assert_eq!(from_yaml(&to_yaml(addresses).unwrap()), Ok(addresses));
        assert!(from_yaml("ipv4: 100.64.0.1\n").is_err());
    }
}
