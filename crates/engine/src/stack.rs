//! A userspace TCP/IP stack inside the tunnel, the fork's smoltcp one, for the engine's own
//! connections: their packets never reach macOS.

use std::net::{IpAddr, SocketAddr};

use tokio::task::JoinHandle;
use ts_netstack_smoltcp::{
    WakingPipe, WakingPipeSender,
    netcore::{self, Channel, HasChannel, NetstackControl},
};

/// The stack while it runs; dropping it stops it.
pub struct Stack {
    /// Makes sockets on it.
    pub channel: Channel,
    to_stack: WakingPipeSender,
    tasks: [JoinHandle<()>; 2],
}

impl Stack {
    /// Starts a stack with the addresses `ips` and `tcp_buffer` bytes per connection. Its packets for
    /// the tailnet go to `out`. Call within a Tokio runtime.
    pub async fn start(
        ips: &[IpAddr],
        tcp_buffer: usize,
        out: impl Fn(Vec<u8>) + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let (mut stack, pipe) = ts_netstack_smoltcp::piped(netcore::Config {
            tcp_buffer_size: tcp_buffer,
            ..netcore::Config::default()
        });
        let channel = stack.command_channel();
        let WakingPipe {
            rx: mut from_stack,
            tx: to_stack,
        } = pipe;
        let tasks = [
            tokio::spawn(async move { stack.run_tokio().await }),
            tokio::spawn(async move {
                while let Some(packet) = from_stack.recv_async().await {
                    out(packet.to_vec());
                }
            }),
        ];
        let stack = Self {
            channel,
            to_stack,
            tasks,
        };
        stack
            .channel
            .set_ips(ips.iter().copied())
            .await
            .map_err(|e| e.to_string())?;
        Ok(stack)
    }

    /// Whether it still runs: its tasks end only if they fail.
    pub fn runs(&self) -> bool {
        self.tasks.iter().all(|task| !task.is_finished())
    }

    /// Gives the stack a packet. A full stack drops it, as the network would: TCP sends it again.
    pub fn give(&self, packet: &[u8]) {
        let _ = self.to_stack.try_send(packet);
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// The source and destination of a TCP packet. IPv6 with extension headers is not read: the peers of
/// the engine's connections send none.
pub fn tcp_ends(packet: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let (from, to, header) = tcp_header(packet)?;
    let ports = packet.get(header..header + 4)?;
    Some((
        SocketAddr::new(from, u16::from_be_bytes([ports[0], ports[1]])),
        SocketAddr::new(to, u16::from_be_bytes([ports[2], ports[3]])),
    ))
}

/// TCP's flag for the end of a connection.
pub const FIN: u8 = 0x01;
/// TCP's flag for a reset.
pub const RST: u8 = 0x04;
/// TCP's flags of the answer to a connection's first packet.
pub const SYN_ACK: u8 = 0x12;

/// The flags of a TCP packet, read as [`tcp_ends`].
pub fn tcp_flags(packet: &[u8]) -> Option<u8> {
    tcp_header(packet).and_then(|(_, _, header)| packet.get(header + 13).copied())
}

/// Whether a packet is a TCP reset, read as [`tcp_ends`].
pub fn is_reset(packet: &[u8]) -> bool {
    tcp_flags(packet).is_some_and(|flags| flags & RST != 0)
}

/// The source and destination addresses of a TCP packet, and where its TCP header begins.
fn tcp_header(packet: &[u8]) -> Option<(IpAddr, IpAddr, usize)> {
    const TCP: u8 = 6;
    let ends = |from: IpAddr, to: IpAddr, header: usize| Some((from, to, header));
    match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet.first()? & 0x0f) * 4;
            if header < 20 || *packet.get(9)? != TCP {
                return None;
            }
            let from: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
            let to: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
            ends(from.into(), to.into(), header)
        }
        6 => {
            if *packet.get(6)? != TCP {
                return None;
            }
            let from: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
            let to: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            ends(from.into(), to.into(), 40)
        }
        _ => None,
    }
}
