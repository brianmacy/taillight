//! ICMP echo in raw IPv4 packets: the probe that measures the round trip to an exit node (ADR 0007).

use std::net::Ipv4Addr;

use crate::udp::{fold, ipv4_header, sum};

const ICMP: u8 = 1;
const ECHO_REPLY: u8 = 0;
const ECHO_REQUEST: u8 = 8;
const IPV4_HEADER: usize = 20;
const ICMP_HEADER: usize = 8;
/// What the requests carry, so a reply can be told from others' pings.
const PAYLOAD: &[u8] = b"taillight probe";

/// Who an echo is between, and which one it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Echo {
    /// The device that is pinged.
    pub peer: Ipv4Addr,
    /// The identifier.
    pub id: u16,
    /// The sequence number.
    pub seq: u16,
}

/// An echo request from `ours` to `echo.peer`.
pub fn request(ours: Ipv4Addr, echo: Echo) -> Vec<u8> {
    let mut icmp = vec![ECHO_REQUEST, 0, 0, 0];
    icmp.extend_from_slice(&echo.id.to_be_bytes());
    icmp.extend_from_slice(&echo.seq.to_be_bytes());
    icmp.extend_from_slice(PAYLOAD);
    let checksum = fold(sum(0, &icmp));
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    let mut packet = ipv4_header(ours, echo.peer, ICMP, icmp.len())
        .unwrap_or_else(|| unreachable!("the probe is a few bytes"));
    packet.extend_from_slice(&icmp);
    packet
}

/// The echo a packet answers, if it is an echo reply to one of our requests.
pub fn reply(packet: &[u8]) -> Option<Echo> {
    if packet.len() < IPV4_HEADER + ICMP_HEADER || packet[0] != 0x45 || packet[9] != ICMP {
        return None;
    }
    // The IP header's length, not the slice's: anything after it is padding.
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let icmp = packet.get(IPV4_HEADER..total)?;
    if icmp.len() < ICMP_HEADER {
        return None;
    }
    if icmp[0] != ECHO_REPLY || &icmp[ICMP_HEADER..] != PAYLOAD || fold(sum(0, icmp)) != 0 {
        return None;
    }
    let peer = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    Some(Echo { peer, id, seq })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OURS: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
    const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);

    /// The reply a peer sends: addresses swapped, type 0, checksum adjusted.
    fn answer(request: &[u8]) -> Vec<u8> {
        let mut reply = request.to_vec();
        reply[12..16].copy_from_slice(&request[16..20]);
        reply[16..20].copy_from_slice(&request[12..16]);
        reply[IPV4_HEADER] = ECHO_REPLY;
        reply[IPV4_HEADER + 2..IPV4_HEADER + 4].copy_from_slice(&[0, 0]);
        let checksum = fold(sum(0, &reply[IPV4_HEADER..]));
        reply[IPV4_HEADER + 2..IPV4_HEADER + 4].copy_from_slice(&checksum.to_be_bytes());
        reply
    }

    #[test]
    fn a_request_is_valid_and_its_reply_is_known() {
        let echo = Echo {
            peer: PEER,
            id: 0x5441,
            seq: 7,
        };
        let packet = request(OURS, echo);
        assert_eq!(fold(sum(0, &packet[..IPV4_HEADER])), 0, "IPv4 checksum");
        assert_eq!(fold(sum(0, &packet[IPV4_HEADER..])), 0, "ICMP checksum");
        assert_eq!(packet[9], ICMP);
        assert_eq!(&packet[16..20], &PEER.octets());
        // The request itself is not a reply; the answer is, and names the peer.
        assert_eq!(reply(&packet), None);
        assert_eq!(reply(&answer(&packet)), Some(echo));
    }

    #[test]
    fn others_replies_are_left_alone() {
        let packet = request(
            OURS,
            Echo {
                peer: PEER,
                id: 1,
                seq: 1,
            },
        );
        let mut other = answer(&packet);
        let last = other.len() - 1;
        other[last] ^= 1;
        assert_eq!(reply(&other), None, "another payload or a bad checksum");
        assert_eq!(reply(&[0x45; 10]), None);
        // Padding after the packet is not part of it.
        let echo = Echo {
            peer: PEER,
            id: 2,
            seq: 9,
        };
        let mut padded = answer(&request(OURS, echo));
        padded.extend_from_slice(&[0; 6]);
        assert_eq!(reply(&padded), Some(echo));
    }
}
