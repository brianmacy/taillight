//! A peer as the choice of exit node sees it, and finding the one a setting names.

use std::{fmt, net::IpAddr};

/// A peer of the tailnet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Its stable id.
    pub id: String,
    /// Its short name.
    pub name: String,
    /// Its MagicDNS name.
    pub dns_name: String,
    /// Its tailnet addresses: only those control gave it.
    pub addresses: Vec<IpAddr>,
    /// Whether it offers itself as an exit node, and may be used as one.
    pub offers_exit_node: bool,
    /// Whether the netmap says it is online.
    pub online: bool,
    /// Whether the path to it is direct, not through DERP.
    pub direct: bool,
    /// Its home DERP region's number, as in the DERP map: where it is, roughly.
    pub home_region: Option<u32>,
    /// Whether it is shared in from another tailnet.
    pub shared_in: bool,
    /// Whether control marked it as a suggested exit node (`suggest-exit-node`).
    pub suggested: bool,
}

impl Peer {
    /// Whether `auto` may take it: one of the tailnet's own, or shared in and marked by control as a suggested exit node.
    /// All traffic would go through it, and a device of somebody else's that the user never chose is not for that
    /// (#48); named in the settings, it is used.
    pub fn for_auto(&self) -> bool {
        !self.shared_in || self.suggested
    }
}

/// Why [`find`] found no exit node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotFound {
    wanted: String,
    several: bool,
}

impl fmt::Display for NotFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let wanted = &self.wanted;
        if self.several {
            write!(
                f,
                "{wanted} is the name of several devices: use the full name"
            )
        } else {
            write!(f, "{wanted} not found")
        }
    }
}

impl std::error::Error for NotFound {}

/// The peer that `wanted` names, by tailnet address, MagicDNS name or short name, if it offers itself as an exit node.
/// A short name that several peers have, as one that another tailnet shares may, names none of them.
pub fn find<'p>(peers: &'p [Peer], wanted: &str) -> Result<&'p Peer, NotFound> {
    let name = wanted.trim().trim_end_matches('.');
    let address: Option<IpAddr> = name.parse().ok();
    let exact = peers.iter().find(|peer| {
        peer.dns_name.eq_ignore_ascii_case(name)
            || address.is_some_and(|a| peer.addresses.contains(&a))
    });
    let mut short = with_short_name(peers, name);
    exact
        .or_else(|| short.next().filter(|_| short.next().is_none()))
        .filter(|peer| peer.offers_exit_node)
        .ok_or_else(|| NotFound {
            wanted: wanted.to_owned(),
            several: with_short_name(peers, wanted.trim()).count() > 1,
        })
}

fn with_short_name<'a>(peers: &'a [Peer], name: &str) -> impl Iterator<Item = &'a Peer> {
    (peers.iter()).filter(move |peer| peer.name.eq_ignore_ascii_case(name))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Peer `name`, `100.64.0.<last>`, online, with a path through DERP.
    pub(crate) fn peer(name: &str, last: u8, exit: bool) -> Peer {
        Peer {
            id: format!("id-{name}"),
            name: name.into(),
            dns_name: format!("{name}.example.ts.net"),
            addresses: vec![
                IpAddr::from([100, 64, 0, last]),
                format!("fd7a:115c:a1e0::{last}").parse().unwrap(),
            ],
            offers_exit_node: exit,
            online: true,
            direct: false,
            home_region: None,
            shared_in: false,
            suggested: false,
        }
    }

    fn peers() -> Vec<Peer> {
        vec![
            peer("mini", 2, true),
            peer("phone", 3, false),
            peer("Pi", 4, true),
        ]
    }

    #[test]
    fn exit_node_by_name_dns_name_or_address() {
        let peers = peers();
        for wanted in [
            "mini",
            "MINI",
            "mini.example.ts.net.",
            "100.64.0.2",
            "fd7a:115c:a1e0::2",
            " mini ",
        ] {
            assert_eq!(
                find(&peers, wanted).ok().map(|p| p.name.as_str()),
                Some("mini"),
                "{wanted}"
            );
        }
        assert_eq!(find(&peers, "pi").ok().map(|p| p.name.as_str()), Some("Pi"));
        // Not offering, or nobody.
        assert!(find(&peers, "phone").is_err());
        assert!(find(&peers, "100.64.0.9").is_err());
    }

    /// Such as a device that another tailnet shares.
    #[test]
    fn a_short_name_of_several_devices_names_none() {
        let mut peers = peers();
        let mut other = peer("mini", 9, true);
        other.id = "id-other".into();
        other.dns_name = "mini.other.ts.net".into();
        peers.insert(0, other);
        let found = |wanted| find(&peers, wanted).ok().map(|p| p.id.as_str());
        assert_eq!(found("mini"), None);
        assert!(
            find(&peers, "mini")
                .unwrap_err()
                .to_string()
                .contains("several devices")
        );
        assert_eq!(found("mini.example.ts.net"), Some("id-mini"));
        assert_eq!(found("mini.other.ts.net"), Some("id-other"));
        assert_eq!(found("100.64.0.2"), Some("id-mini"));
        assert_eq!(
            find(&peers, "gone").unwrap_err().to_string(),
            "gone not found"
        );
    }
}
