//! UDP in raw IP packets: reading the ones DNS is asked with, and building the answers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const UDP: u8 = 17;
const UDP_HEADER: usize = 8;
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
/// The hop limit of packets built here, as macOS's default.
const HOP_LIMIT: u8 = 64;

/// A UDP datagram in an IP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Datagram<'a> {
    /// Where it comes from.
    pub src: SocketAddr,
    /// Where it goes.
    pub dst: SocketAddr,
    /// What it carries.
    pub payload: &'a [u8],
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

/// Reads a UDP datagram from an IPv4 or IPv6 packet. Fragments, IPv6 extension headers and other
/// protocols give `None`; so does a length that does not fit the packet.
pub fn parse(packet: &[u8]) -> Option<Datagram<'_>> {
    let (src, dst, udp) = match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet[0] & 0x0f) * 4;
            let total = usize::from(u16_at(packet, 2)?);
            let fragment = u16_at(packet, 6)? & 0x3fff;
            if header < IPV4_HEADER || total < header || total > packet.len() || fragment != 0 {
                return None;
            }
            if packet[9] != UDP {
                return None;
            }
            let src: [u8; 4] = packet[12..16].try_into().ok()?;
            let dst: [u8; 4] = packet[16..20].try_into().ok()?;
            (IpAddr::from(src), IpAddr::from(dst), &packet[header..total])
        }
        6 => {
            let payload = usize::from(u16_at(packet, 4)?);
            if packet.len() < IPV6_HEADER + payload || packet[6] != UDP {
                return None;
            }
            let src: [u8; 16] = packet[8..24].try_into().ok()?;
            let dst: [u8; 16] = packet[24..40].try_into().ok()?;
            (
                IpAddr::from(src),
                IpAddr::from(dst),
                &packet[IPV6_HEADER..IPV6_HEADER + payload],
            )
        }
        _ => return None,
    };
    let length = usize::from(u16_at(udp, 4)?);
    if length < UDP_HEADER || length > udp.len() {
        return None;
    }
    Some(Datagram {
        src: SocketAddr::new(src, u16_at(udp, 0)?),
        dst: SocketAddr::new(dst, u16_at(udp, 2)?),
        payload: &udp[UDP_HEADER..length],
    })
}

/// The ones' complement sum of 16-bit words, as IP checksums use.
pub(crate) fn sum(mut acc: u32, bytes: &[u8]) -> u32 {
    let (words, remainder) = bytes.as_chunks::<2>();
    for word in words {
        acc += u32::from(u16::from_be_bytes(*word));
    }
    if let [last] = remainder {
        acc += u32::from(*last) << 8;
    }
    acc
}

pub(crate) fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

fn pseudo_header_sum(src: IpAddr, dst: IpAddr, length: usize) -> u32 {
    let length = length as u32;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            sum(sum(0, &s.octets()), &d.octets()) + u32::from(UDP) + length
        }
        (s, d) => {
            let s = to_v6(s).octets();
            let d = to_v6(d).octets();
            sum(sum(0, &s), &d) + (length >> 16) + (length & 0xffff) + u32::from(UDP)
        }
    }
}

fn to_v6(addr: IpAddr) -> Ipv6Addr {
    match addr {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

/// Builds an IP packet carrying one UDP datagram. `None` if the addresses are of different
/// families or the payload does not fit.
pub fn build(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_length = UDP_HEADER + payload.len();
    let mut udp = Vec::with_capacity(udp_length);
    udp.extend_from_slice(&src.port().to_be_bytes());
    udp.extend_from_slice(&dst.port().to_be_bytes());
    udp.extend_from_slice(&u16::try_from(udp_length).ok()?.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let checksum = match fold(sum(pseudo_header_sum(src.ip(), dst.ip(), udp_length), &udp)) {
        // A computed zero is sent as all ones: zero means "no checksum".
        0 => 0xffff,
        c => c,
    };
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());

    let mut packet = match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => ipv4_header(s, d, UDP, udp_length)?,
        (IpAddr::V6(s), IpAddr::V6(d)) => ipv6_header(s, d, udp_length)?,
        _ => return None,
    };
    packet.extend_from_slice(&udp);
    Some(packet)
}

/// An IPv4 header for a packet of `protocol` with `length` bytes after the header.
pub(crate) fn ipv4_header(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    length: usize,
) -> Option<Vec<u8>> {
    let total = u16::try_from(IPV4_HEADER + length).ok()?;
    let mut header = vec![0x45, 0];
    header.extend_from_slice(&total.to_be_bytes());
    // Identification 0 and "don't fragment", as for packets that are never split.
    header.extend_from_slice(&[0, 0, 0x40, 0, HOP_LIMIT, protocol, 0, 0]);
    header.extend_from_slice(&src.octets());
    header.extend_from_slice(&dst.octets());
    let checksum = fold(sum(0, &header));
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    Some(header)
}

fn ipv6_header(src: Ipv6Addr, dst: Ipv6Addr, udp_length: usize) -> Option<Vec<u8>> {
    let mut header = vec![0x60, 0, 0, 0];
    header.extend_from_slice(&u16::try_from(udp_length).ok()?.to_be_bytes());
    header.extend_from_slice(&[UDP, HOP_LIMIT]);
    header.extend_from_slice(&src.octets());
    header.extend_from_slice(&dst.octets());
    Some(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// Whether a packet's checksums add up: the sums over the covered bytes come to zero.
    fn checksums_hold(packet: &[u8]) -> bool {
        let datagram = parse(packet).unwrap();
        let (ip_ok, udp) = match packet[0] >> 4 {
            4 => (
                fold(sum(0, &packet[..IPV4_HEADER])) == 0,
                &packet[IPV4_HEADER..],
            ),
            _ => (true, &packet[IPV6_HEADER..]),
        };
        let pseudo = pseudo_header_sum(datagram.src.ip(), datagram.dst.ip(), udp.len());
        ip_ok && fold(sum(pseudo, udp)) == 0
    }

    #[test]
    fn ipv4_round_trip() {
        let packet = build(
            addr("100.64.0.1:53000"),
            addr("100.100.100.100:53"),
            b"query",
        )
        .unwrap();
        assert_eq!(packet.len(), IPV4_HEADER + UDP_HEADER + 5);
        assert_eq!(
            parse(&packet),
            Some(Datagram {
                src: addr("100.64.0.1:53000"),
                dst: addr("100.100.100.100:53"),
                payload: b"query"
            })
        );
        assert!(checksums_hold(&packet));
    }

    #[test]
    fn ipv6_round_trip() {
        let (src, dst) = (
            addr("[fd7a:115c:a1e0::1]:53000"),
            addr("[fd7a:115c:a1e0::53]:53"),
        );
        // An odd length checks the padding of the checksum.
        let packet = build(src, dst, b"odd").unwrap();
        assert_eq!(
            parse(&packet),
            Some(Datagram {
                src,
                dst,
                payload: b"odd"
            })
        );
        assert!(checksums_hold(&packet));
    }

    /// A DNS query to 100.100.100.100 whose checksums were worked out apart from this code, with
    /// Python's `struct` and the RFC 768 / RFC 791 sums.
    #[test]
    fn checksum_matches_one_worked_out_elsewhere() {
        let packet: Vec<u8> = [
            "450000321c8f0000401131236440000164646464", // IPv4 header
            "d45a0035001e7360",                         // UDP header
            "abcd0100000100000000000004746573740000010001", // a query for "test" A
        ]
        .concat()
        .as_bytes()
        .chunks(2)
        .map(|h| u8::from_str_radix(std::str::from_utf8(h).unwrap(), 16).unwrap())
        .collect();
        let datagram = parse(&packet).unwrap();
        assert_eq!(datagram.dst, addr("100.100.100.100:53"));
        let rebuilt = build(datagram.src, datagram.dst, datagram.payload).unwrap();
        assert_eq!(rebuilt[IPV4_HEADER..], packet[IPV4_HEADER..]);
        assert!(checksums_hold(&packet));
    }

    #[test]
    fn other_packets_are_not_read() {
        let mut packet = build(addr("100.64.0.1:1"), addr("100.64.0.2:2"), b"x").unwrap();
        assert!(parse(&packet[..10]).is_none());
        packet[9] = 6; // TCP
        assert!(parse(&packet).is_none());
        packet[9] = UDP;
        packet[6] = 0x20; // more fragments
        assert!(parse(&packet).is_none());
        assert!(build(addr("100.64.0.1:1"), addr("[::1]:2"), b"x").is_none());
    }
}
