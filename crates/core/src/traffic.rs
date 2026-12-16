//! The traffic of the last hour, one sample a second, for the traffic window and `taillight traffic`
//! (plan, task 6.1).

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// The samples kept: one hour.
pub const KEPT: usize = 3600;

/// One second's traffic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    /// The end of the second, in seconds since the epoch.
    pub at: u64,
    /// Bytes this Mac sent into the tunnel.
    pub sent_bytes: u64,
    /// Bytes the tunnel gave this Mac.
    pub received_bytes: u64,
    /// Packets this Mac sent into the tunnel.
    pub sent_packets: u64,
    /// Packets the tunnel gave this Mac.
    pub received_packets: u64,
}

/// The last [`KEPT`] samples, oldest first.
#[derive(Debug, Default)]
pub struct History {
    samples: VecDeque<Sample>,
}

impl History {
    /// Adds a second's sample, dropping the oldest once [`KEPT`] are held.
    pub fn push(&mut self, sample: Sample) {
        if self.samples.len() == KEPT {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    /// The samples after `since` (seconds since the epoch), oldest first.
    pub fn since(&self, since: u64) -> Vec<Sample> {
        let start = self.samples.partition_point(|s| s.at <= since);
        self.samples.range(start..).copied().collect()
    }
}

/// One of the graph's lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line {
    /// What this Mac sent.
    Sent,
    /// What this Mac received.
    Received,
    /// Both.
    Total,
}

impl Line {
    /// All three, in the legend's order.
    pub const ALL: [Line; 3] = [Line::Sent, Line::Received, Line::Total];

    /// Its name in the legend.
    pub fn name(self) -> &'static str {
        match self {
            Line::Sent => "sent",
            Line::Received => "received",
            Line::Total => "total",
        }
    }
}

impl Sample {
    /// The rate of a line in this second, in Mbit/s.
    pub fn mbits(&self, line: Line) -> f64 {
        let bytes = match line {
            Line::Sent => self.sent_bytes,
            Line::Received => self.received_bytes,
            Line::Total => self.sent_bytes.saturating_add(self.received_bytes),
        };
        bytes as f64 * 8.0 / 1e6
    }
}

/// A line's current, average and peak rate over some samples, in Mbit/s.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Stats {
    /// The newest second.
    pub current: f64,
    /// Over the seconds that have samples.
    pub average: f64,
    /// The highest second.
    pub peak: f64,
}

/// The statistics of a line; all zero without samples.
pub fn stats(samples: &[Sample], line: Line) -> Stats {
    let Some(last) = samples.last() else {
        return Stats::default();
    };
    let rates = samples.iter().map(|s| s.mbits(line));
    Stats {
        current: last.mbits(line),
        average: rates.clone().sum::<f64>() / samples.len() as f64,
        peak: rates.fold(0.0, f64::max),
    }
}

/// The samples of the last `seconds` before `now` (seconds since the epoch).
pub fn window(samples: &[Sample], now: u64, seconds: u64) -> &[Sample] {
    let start = samples.partition_point(|s| s.at + seconds <= now);
    &samples[start..]
}

/// The top of the graph's axis for a peak: the next 1, 2 or 5 times a power of ten, at least 0.1 Mbit/s.
pub fn axis_top(peak: f64) -> f64 {
    let mut top = 0.1;
    for _ in 0..12 {
        for step in [1.0, 2.0, 5.0] {
            if top * step >= peak {
                return top * step;
            }
        }
        top *= 10.0;
    }
    top
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(at: u64) -> Sample {
        Sample {
            at,
            sent_bytes: at * 10,
            ..Sample::default()
        }
    }

    fn mbit(at: u64, sent: f64, received: f64) -> Sample {
        Sample {
            at,
            sent_bytes: (sent * 1e6 / 8.0) as u64,
            received_bytes: (received * 1e6 / 8.0) as u64,
            ..Sample::default()
        }
    }

    #[test]
    fn statistics_of_a_fixed_series() {
        let series = [
            mbit(100, 1.0, 10.0),
            mbit(101, 3.0, 50.0),
            mbit(102, 2.0, 30.0),
        ];
        assert_eq!(
            stats(&series, Line::Sent),
            Stats {
                current: 2.0,
                average: 2.0,
                peak: 3.0
            }
        );
        assert_eq!(
            stats(&series, Line::Total),
            Stats {
                current: 32.0,
                average: 32.0,
                peak: 53.0
            }
        );
        assert_eq!(stats(&[], Line::Received), Stats::default());
        // The last two seconds up to 102: 101 and 102.
        assert_eq!(window(&series, 102, 2), &series[1..]);
        assert_eq!(window(&series, 102, 60).len(), 3);
        assert!(window(&series, 500, 60).is_empty());
    }

    #[test]
    fn the_axis_ends_at_a_round_number() {
        for (peak, top) in [
            (0.0, 0.1),
            (0.07, 0.1),
            (0.15, 0.2),
            (3.2, 5.0),
            (53.0, 100.0),
            (111.3, 200.0),
            (940.0, 1000.0),
        ] {
            assert_eq!(axis_top(peak), top, "{peak}");
        }
    }

    #[test]
    fn keeps_the_last_hour_and_answers_since() {
        let mut history = History::default();
        assert!(history.since(0).is_empty());
        for second in 1..=KEPT as u64 + 5 {
            history.push(at(second));
        }
        let all = history.since(0);
        assert_eq!(all.len(), KEPT);
        assert_eq!((all[0].at, all[KEPT - 1].at), (6, KEPT as u64 + 5));
        // After a time in the middle: only what is newer.
        let last = history.since(KEPT as u64 + 2);
        assert_eq!(
            last.iter().map(|s| s.at).collect::<Vec<_>>(),
            [3603, 3604, 3605]
        );
        assert!(history.since(u64::MAX).is_empty());
    }
}
