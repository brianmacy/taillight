//! Taillight is built post-quantum only: the classical WireGuard handshake is not in the program, so a peer that offers only
//! that one can't connect, and peers with the hybrid handshake can.

use std::time::Instant;

use ts_keys::{NodeKeyPair, NodePrivateKey};
use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, PeerConfig, PeerId, Source};

/// A test key from one repeated byte.
fn key(byte: &str) -> NodeKeyPair {
    let private: NodePrivateKey = format!("privkey:{}", byte.repeat(32)).parse().unwrap();
    NodeKeyPair::from(private)
}

fn endpoint(me: &NodeKeyPair, peer: &NodeKeyPair) -> Endpoint {
    let mut endpoint = Endpoint::new(me.clone());
    let mut config = PeerConfig::new(PeerId(1), peer.public, [0; 32]);
    config.hybrid = true;
    endpoint.upsert_peer(config);
    endpoint
}

fn packet(bytes: &[u8]) -> PacketMut {
    let mut packet = PacketMut::with_capacity(bytes.len());
    packet.extend_from_slice(bytes);
    packet
}

const FROM: Source = Source::Udp(std::net::SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    41641,
));

/// Checked when the tests are built: without the feature, they don't build.
#[test]
fn the_classical_handshake_is_not_built_in() {
    const {
        assert!(
            tailscale::POST_QUANTUM_ONLY,
            "built with the classical handshake"
        )
    };
}

/// A classical handshake initiation, made by the fork built with the classical handshake (`Endpoint::send` from key 0x11 to
/// key 0x22, to a peer with `hybrid = false`), gets no answer.
#[test]
fn a_classical_initiation_is_refused() {
    let hex = include_str!("data/classical-initiation.hex").trim();
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!((bytes.len(), bytes[0]), (148, 1), "a classical initiation");

    let mut responder = endpoint(&key("22"), &key("11"));
    let answer = responder.recv(Instant::now(), FROM, [packet(&bytes)]);
    assert!(
        answer.to_source.is_empty() && answer.to_peers.is_empty() && answer.to_local.is_empty()
    );
}

/// Two endpoints of this build complete the hybrid handshake, and a packet gets through.
#[test]
fn a_hybrid_handshake_completes() {
    let (a_key, b_key) = (key("11"), key("22"));
    let (mut a, mut b) = (endpoint(&a_key, &b_key), endpoint(&b_key, &a_key));
    let now = Instant::now();
    let payload = [0x45, 0, 0, 4];

    let mut to_b = a.send(now, [(PeerId(1), vec![packet(&payload)])]).to_peers;
    let mut arrived = Vec::new();
    for _ in 0..4 {
        let at_b = b.recv(now, FROM, to_b.remove(&PeerId(1)).unwrap_or_default());
        arrived.extend(at_b.to_local.into_values().flatten());
        let replies: Vec<_> = at_b
            .to_peers
            .into_values()
            .flatten()
            .chain(at_b.to_source)
            .collect();
        let at_a = a.recv(now, FROM, replies);
        to_b = at_a.to_peers;
        if !arrived.is_empty() {
            break;
        }
    }
    let [got] = arrived.as_slice() else {
        panic!("{} packets arrived", arrived.len())
    };
    assert_eq!(got.as_ref(), payload);
}
