//! Pings peers through the tunnel and times the answers: the probe that scores exit nodes (ADR 0007).

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{
        Mutex,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

use taillight_core::icmp::{self, Echo};
use tokio::{sync::oneshot, time::Instant};

use crate::lock;

/// The identifier of Taillight's echo requests.
const ID: u16 = 0x544c;

/// The pings waiting for their answers.
#[derive(Debug, Default)]
pub struct Pinger {
    waiting: Mutex<HashMap<Echo, oneshot::Sender<Instant>>>,
    next_seq: AtomicU16,
}

impl Pinger {
    /// Pings `peer` from `ours`, through `send`, and returns the round trip, or `None` if no answer came
    /// within `wait`.
    pub async fn ping(
        &self,
        send: &(dyn Fn(Vec<u8>) -> Result<(), String> + Sync),
        ours: Ipv4Addr,
        peer: Ipv4Addr,
        wait: Duration,
    ) -> Option<Duration> {
        let echo = Echo {
            peer,
            id: ID,
            seq: self.next_seq.fetch_add(1, Ordering::Relaxed),
        };
        let (answered, answer) = oneshot::channel();
        lock(&self.waiting).insert(echo, answered);
        let sent = Instant::now();
        let round_trip = match send(icmp::request(ours, echo)) {
            Ok(()) => tokio::time::timeout(wait, answer)
                .await
                .ok()
                .and_then(Result::ok)
                .map(|at| at.duration_since(sent)),
            Err(_) => None,
        };
        lock(&self.waiting).remove(&echo);
        round_trip
    }

    /// Takes an answer to one of our pings out of the packets for macOS. Returns whether it was one.
    pub fn take_reply(&self, packet: &[u8]) -> bool {
        let mut waiting = lock(&self.waiting);
        if waiting.is_empty() {
            return false;
        }
        let Some(echo) = icmp::reply(packet).filter(|e| e.id == ID) else {
            return false;
        };
        match waiting.remove(&echo) {
            Some(answered) => {
                let _ = answered.send(Instant::now());
                true
            }
            // A late answer is ours too: macOS did not ask.
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    const OURS: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
    const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);

    /// What the peer sends back for a request: addresses swapped, type 0, checksum adjusted by the
    /// difference in type (RFC 1624).
    fn answer(request: &[u8]) -> Vec<u8> {
        let mut reply = request.to_vec();
        reply[12..16].copy_from_slice(&request[16..20]);
        reply[16..20].copy_from_slice(&request[12..16]);
        reply[20] = 0;
        let checksum = u16::from_be_bytes([reply[22], reply[23]]);
        let (sum, carry) = checksum.overflowing_add(0x0800);
        reply[22..24].copy_from_slice(&(sum + u16::from(carry)).to_be_bytes());
        reply
    }

    #[tokio::test(start_paused = true)]
    async fn times_the_answer_and_gives_up_without_one() {
        let pinger = Arc::new(Pinger::default());
        let (into_tunnel, mut sent) = tokio::sync::mpsc::unbounded_channel();
        let send = move |packet: Vec<u8>| into_tunnel.send(packet).map_err(|e| e.to_string());
        let wait = Duration::from_secs(1);

        let pinging = {
            let (pinger, send) = (pinger.clone(), send.clone());
            tokio::spawn(async move { pinger.ping(&send, OURS, PEER, wait).await })
        };
        let request = sent.recv().await.unwrap();
        tokio::time::sleep(Duration::from_millis(23)).await;
        assert!(pinger.take_reply(&answer(&request)));
        assert_eq!(pinging.await.unwrap(), Some(Duration::from_millis(23)));

        // macOS's own pings, and other packets, are left for macOS.
        assert!(!pinger.take_reply(&answer(&request)), "nothing is waiting");
        assert_eq!(pinger.ping(&send, OURS, PEER, wait).await, None);
        assert!(lock(&pinger.waiting).is_empty());
    }
}
