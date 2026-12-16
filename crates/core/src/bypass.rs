//! One entry of the bypass list: see docs/adr/0003-bypass-list.md.

use std::{fmt, net::IpAddr};

use ipnet::IpNet;

use crate::routes::{TAILNET_V4, TAILNET_V6, overlaps};

/// The word for this Mac's own networks.
pub const LOCAL: &str = "local";

/// What goes directly while an exit node is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BypassEntry {
    /// The networks of this Mac's interfaces, and the link-local ranges.
    Local,
    /// One network, IPv4 or IPv6, with its host bits cleared.
    Net(IpNet),
}

impl fmt::Display for BypassEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local => f.write_str(LOCAL),
            Self::Net(net) => net.fmt(f),
        }
    }
}

/// Something about an entry that was accepted, but not as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// The address had bits set beyond its prefix; they were cleared.
    HostBitsCleared {
        /// The entry as written.
        written: String,
        /// The network that is used.
        used: IpNet,
    },
}

impl fmt::Display for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HostBitsCleared { written, used } => {
                write!(f, "{written} is used as {used}")
            }
        }
    }
}

/// Why an entry was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EntryError {
    /// Neither `local`, an address, nor a network in CIDR notation.
    #[error("{0:?} is not a network such as 17.0.0.0/8 or 2620:149::/32, nor \"local\"")]
    NotANetwork(String),
    /// All of IPv4 or IPv6: that would turn the exit node off.
    #[error("{0} would bypass the exit node for everything; turn the exit node off instead")]
    WholeFamily(IpNet),
    /// Overlaps the tailnet's own addresses, which can't be bypassed.
    #[error("{0} overlaps the tailnet's addresses, which can't be bypassed")]
    InsideTailnet(IpNet),
}

/// Reads one entry, as written in the settings or typed in the app.
pub fn parse_entry(text: &str) -> Result<(BypassEntry, Option<Notice>), EntryError> {
    let text = text.trim();
    if text == LOCAL {
        return Ok((BypassEntry::Local, None));
    }
    let written: IpNet = match text.parse::<IpNet>() {
        Ok(net) => net,
        Err(_) => match text.parse::<IpAddr>() {
            Ok(addr) => IpNet::from(addr),
            Err(_) => return Err(EntryError::NotANetwork(text.to_owned())),
        },
    };
    let net = written.trunc();
    if net.prefix_len() == 0 {
        return Err(EntryError::WholeFamily(net));
    }
    if overlaps(net, IpNet::V4(TAILNET_V4)) || overlaps(net, IpNet::V6(TAILNET_V6)) {
        return Err(EntryError::InsideTailnet(net));
    }
    let notice = (net != written).then(|| Notice::HostBitsCleared {
        written: text.to_owned(),
        used: net,
    });
    Ok((BypassEntry::Net(net), notice))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    #[test]
    fn networks() {
        assert_eq!(
            parse_entry("17.0.0.0/8"),
            Ok((BypassEntry::Net(net("17.0.0.0/8")), None))
        );
        assert_eq!(
            parse_entry(" 17.0.0.0/8 "),
            Ok((BypassEntry::Net(net("17.0.0.0/8")), None))
        );
        assert_eq!(
            parse_entry("2620:149::/32"),
            Ok((BypassEntry::Net(net("2620:149::/32")), None))
        );
    }

    #[test]
    fn host_bits_are_cleared_with_a_notice() {
        assert_eq!(
            parse_entry("17.1.2.3/8"),
            Ok((
                BypassEntry::Net(net("17.0.0.0/8")),
                Some(Notice::HostBitsCleared {
                    written: "17.1.2.3/8".into(),
                    used: net("17.0.0.0/8"),
                })
            ))
        );
    }

    #[test]
    fn single_addresses() {
        assert_eq!(
            parse_entry("1.2.3.4"),
            Ok((BypassEntry::Net(net("1.2.3.4/32")), None))
        );
        assert_eq!(
            parse_entry("2620:149::1"),
            Ok((BypassEntry::Net(net("2620:149::1/128")), None))
        );
    }

    #[test]
    fn local() {
        assert_eq!(parse_entry("local"), Ok((BypassEntry::Local, None)));
        assert_eq!(
            parse_entry("LOCAL"),
            Err(EntryError::NotANetwork("LOCAL".into()))
        );
    }

    #[test]
    fn refused() {
        assert_eq!(
            parse_entry("0.0.0.0/0"),
            Err(EntryError::WholeFamily(net("0.0.0.0/0")))
        );
        assert_eq!(
            parse_entry("::/0"),
            Err(EntryError::WholeFamily(net("::/0")))
        );
        for inside in ["100.100.0.0/16", "fd7a:115c:a1e0::/64", "100.0.0.0/8"] {
            assert_eq!(
                parse_entry(inside),
                Err(EntryError::InsideTailnet(net(inside))),
                "{inside}"
            );
        }
        for junk in ["17/8", "apple", "", "17.0.0.0/33"] {
            assert_eq!(
                parse_entry(junk),
                Err(EntryError::NotANetwork(junk.into())),
                "{junk}"
            );
        }
    }

    #[test]
    fn display_round_trips() {
        for text in ["local", "17.0.0.0/8", "2620:149::/32"] {
            let (entry, _) = parse_entry(text).unwrap();
            assert_eq!(entry.to_string(), text);
        }
    }
}
