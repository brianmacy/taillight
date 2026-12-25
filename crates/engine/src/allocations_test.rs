//! The packet path's budget of allocations (docs/adr/0002 and the budget in #31), held by counting them on the thread
//! that does the work: each direction, through the whole engine and a real peer, with no mock.

use std::net::SocketAddr;

use taillight_core::udp;
use taillight_mac_sys::counting_alloc::counted;

use super::{
    PacketMut,
    full_path_test::{MAC, MAC_PORT, PEER_PORT, Tailnet, tailnet},
    pass_to_os,
};

/// Batches of two sizes, so that what is per batch drops out: what the larger costs more, per packet more.
const SMALL: usize = 16;
const LARGE: usize = 256;
/// Each size is counted this often, and the fewest is taken: a rare allocation per batch elsewhere is not the path's.
const ROUNDS: usize = 5;

fn per_packet(mut allocations: impl FnMut(usize) -> u64) -> f64 {
    let fewest = |n: usize, allocations: &mut dyn FnMut(usize) -> u64| {
        (0..ROUNDS).map(|_| allocations(n)).min().unwrap_or(0)
    };
    let small = fewest(SMALL, &mut allocations);
    let large = fewest(LARGE, &mut allocations);
    large.saturating_sub(small) as f64 / (LARGE - SMALL) as f64
}

/// To macOS: no allocation per packet: the fork's own buffers are handed over. From macOS: next to none, the one copy
/// going into a buffer the fork cuts from a reused slab (one new slab per a few hundred packets at most).
#[test]
fn the_packet_path_keeps_to_its_allocations() {
    let Tailnet {
        engine,
        net,
        from_tailnet: _from_tailnet,
    } = tailnet();
    let mac = SocketAddr::new(MAC.into(), MAC_PORT);
    let peer = SocketAddr::new(net.peer.address().into(), PEER_PORT);

    let for_mac = udp::build(peer, mac, &[0x5a; 1200]).unwrap();
    let down = per_packet(|n| {
        let packets = (0..n).map(|_| PacketMut::from(&for_mac[..])).collect();
        counted(|| pass_to_os(&engine.shared, packets)).1
    });
    assert!(down == 0.0, "{down} allocations per packet to macOS");

    let from_mac = udp::build(mac, peer, &[0x5a; 1200]).unwrap();
    let up = per_packet(|n| {
        let packets = vec![&from_mac[..]; n];
        counted(|| engine.packets_from_os(&packets)).1
    });
    assert!(up < 0.05, "{up} allocations per packet from macOS");
    eprintln!("ALLOCATIONS per packet: to macOS {down}, from macOS {up}");
    engine.stop();
}
