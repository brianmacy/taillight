//! Counts the packets between macOS and the tailnet, to see where a slow transfer waits: how the packets come
//! in batches, how long macOS takes to take them, and what is refused.

use std::{
    fmt,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};

/// One direction's counts since they were last taken.
#[derive(Debug, Default)]
pub struct Direction {
    batches: AtomicU64,
    packets: AtomicU64,
    bytes: AtomicU64,
    /// Of those bytes, to or from beyond the tailnet and its subnet routes: through the exit node.
    exit_node_bytes: AtomicU64,
    largest: AtomicU64,
    /// Time spent handing the batches on, in microseconds.
    busy_us: AtomicU64,
    longest_us: AtomicU64,
    /// Batches that were refused, with their packets.
    refused: AtomicU64,
    /// Packets since the engine started, never taken.
    total: AtomicU64,
}

/// What a [`Direction`] counted, as taken.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub batches: u64,
    pub packets: u64,
    pub bytes: u64,
    pub exit_node_bytes: u64,
    pub largest: u64,
    pub busy_us: u64,
    pub longest_us: u64,
    pub refused: u64,
}

impl Direction {
    /// A batch of `packets` packets and `bytes` bytes, `exit_node_bytes` of them through the exit node, handed
    /// on in `took`; `refused` if it was not taken.
    pub fn record(
        &self,
        packets: usize,
        bytes: usize,
        exit_node_bytes: usize,
        took: Duration,
        refused: bool,
    ) {
        let us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        self.batches.fetch_add(1, Relaxed);
        self.packets.fetch_add(packets as u64, Relaxed);
        self.total.fetch_add(packets as u64, Relaxed);
        self.bytes.fetch_add(bytes as u64, Relaxed);
        self.exit_node_bytes
            .fetch_add(exit_node_bytes as u64, Relaxed);
        self.largest.fetch_max(packets as u64, Relaxed);
        self.busy_us.fetch_add(us, Relaxed);
        self.longest_us.fetch_max(us, Relaxed);
        if refused {
            self.refused.fetch_add(packets as u64, Relaxed);
        }
    }

    /// The packets since the engine started.
    pub fn total(&self) -> u64 {
        self.total.load(Relaxed)
    }

    /// The counts since the last time, which start again from zero.
    pub fn take(&self) -> Counts {
        Counts {
            batches: self.batches.swap(0, Relaxed),
            packets: self.packets.swap(0, Relaxed),
            bytes: self.bytes.swap(0, Relaxed),
            exit_node_bytes: self.exit_node_bytes.swap(0, Relaxed),
            largest: self.largest.swap(0, Relaxed),
            busy_us: self.busy_us.swap(0, Relaxed),
            longest_us: self.longest_us.swap(0, Relaxed),
            refused: self.refused.swap(0, Relaxed),
        }
    }
}

impl fmt::Display for Counts {
    /// Such as `120 packets (180 kB) in 40 batches of at most 8, 1.2 ms handing on (longest 0.3 ms), 0 refused`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} packets ({} kB) in {} batches of at most {}, {:.1} ms handing on (longest {:.1} ms), {} refused",
            self.packets,
            self.bytes / 1000,
            self.batches,
            self.largest,
            self.busy_us as f64 / 1000.0,
            self.longest_us as f64 / 1000.0,
            self.refused
        )
    }
}

/// Both directions.
#[derive(Debug, Default)]
pub struct Traffic {
    /// From the tailnet to macOS.
    pub to_mac: Direction,
    /// From macOS to the tailnet.
    pub from_mac: Direction,
    /// Whether the counts are read only now and then, for want of traffic: then [`Traffic::moved`] wakes them.
    pub idle: std::sync::atomic::AtomicBool,
    /// Wakes the reading of the counts.
    pub wake: tokio::sync::Notify,
    /// When the app last asked for the traffic: while it shows it, the counts are read each second.
    pub watched_at: std::sync::Mutex<Option<std::time::Instant>>,
}

impl Traffic {
    /// Packets went through: the counts are read each second again.
    pub fn moved(&self) {
        if self.idle.swap(false, Relaxed) {
            self.wake.notify_one();
        }
    }

    /// The app asked for the traffic.
    pub fn watched(&self) {
        *self
            .watched_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::time::Instant::now());
        self.moved();
    }

    /// Whether the app asked for the traffic within `within`.
    pub fn is_watched(&self, within: Duration) -> bool {
        self.watched_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|at| at.elapsed() < within)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_add_up_and_start_again() {
        let direction = Direction::default();
        direction.record(3, 4200, 0, Duration::from_micros(300), false);
        direction.record(8, 11000, 9000, Duration::from_micros(1200), false);
        direction.record(2, 100, 40, Duration::from_micros(50), true);
        let counts = direction.take();
        assert_eq!(
            counts,
            Counts {
                batches: 3,
                packets: 13,
                bytes: 15300,
                exit_node_bytes: 9040,
                largest: 8,
                busy_us: 1550,
                longest_us: 1200,
                refused: 2,
            }
        );
        assert_eq!(
            counts.to_string(),
            "13 packets (15 kB) in 3 batches of at most 8, 1.6 ms handing on (longest 1.2 ms), 2 refused"
        );
        assert_eq!(direction.take(), Counts::default());
    }
}
