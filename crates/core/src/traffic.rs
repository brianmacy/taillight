//! The traffic of the last hour, one sample a second, for the traffic window and `taillight traffic`
//! (plan, task 6.1).
//!
//! It counts everything this Mac sends and receives over its network, the tunnel's packets among it, so that
//! figures with and without an exit node compare.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};

/// The samples kept: one hour.
pub const KEPT: usize = 3600;

/// One second's traffic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    /// The end of the second, in seconds since the epoch.
    pub at: u64,
    /// Bytes this Mac sent over its network; into the tunnel, if macOS did not say.
    pub sent_bytes: u64,
    /// Bytes this Mac received over its network; from the tunnel, if macOS did not say.
    pub received_bytes: u64,
    /// Packets this Mac sent into the tunnel.
    pub sent_packets: u64,
    /// Packets the tunnel gave this Mac.
    pub received_packets: u64,
    /// Of the bytes either way, those to or from beyond the tailnet and its subnet routes: through the
    /// exit node. Absent from an older extension's answer.
    #[serde(default)]
    pub exit_node_bytes: u64,
}

/// The bytes that each of the Mac's network interfaces sent and received, by its name. macOS counts in 32 bits
/// and starts again at zero.
pub type Counters = HashMap<String, (u32, u32)>;

/// The bytes sent and received between two readings. An interface that is in only one of them counts as idle.
pub fn between(before: &Counters, after: &Counters) -> (u64, u64) {
    // More than half the range is no second's traffic: the interface was made anew.
    let grown = |before: u32, after: u32| match after.wrapping_sub(before) {
        bytes if bytes > u32::MAX / 2 => 0,
        bytes => u64::from(bytes),
    };
    after
        .iter()
        .filter_map(|(name, after)| Some((before.get(name)?, after)))
        .fold((0, 0), |(sent, received), (before, after)| {
            (
                sent + grown(before.0, after.0),
                received + grown(before.1, after.1),
            )
        })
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
    /// Both, through the exit node.
    ExitNode,
}

impl Line {
    /// All of them, in the legend's order.
    pub const ALL: [Line; 4] = [Line::Sent, Line::Received, Line::Total, Line::ExitNode];

    /// Its name in the legend.
    pub fn name(self) -> &'static str {
        match self {
            Line::Sent => "sent",
            Line::Received => "received",
            Line::Total => "total",
            Line::ExitNode => "exit node",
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
            Line::ExitNode => self.exit_node_bytes,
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

/// The graph's scale: received traffic goes up from zero and sent traffic down, in the same steps.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Axis {
    /// Between two grid lines, in Mbit/s.
    pub step: f64,
    /// The steps above zero, for received traffic; at least one.
    pub up: u32,
    /// The steps below zero, for sent traffic; at least one.
    pub down: u32,
}

/// The scale for these peaks in Mbit/s: steps of 1, 2 or 5 times a power of ten, at least 0.05, and at
/// most two steps either way.
pub fn axis(received: f64, sent: f64) -> Axis {
    let wanted = received.max(sent) / 2.0;
    let step = (-2..10)
        .flat_map(|power| [1.0, 2.0, 5.0].map(|n| n * 10_f64.powi(power)))
        .find(|step| *step >= wanted.max(0.05))
        .unwrap_or(wanted);
    let steps = |peak: f64| if peak > step { 2 } else { 1 };
    Axis {
        step,
        up: steps(received),
        down: steps(sent),
    }
}

/// The share of these samples' traffic that went through the exit node, in percent; `None` if none did.
pub fn exit_share(samples: &[Sample]) -> Option<u32> {
    let total = stats(samples, Line::Total).average;
    let exit = stats(samples, Line::ExitNode).average;
    (exit > 0.0 && total > 0.0).then(|| ((exit / total * 100.0).round() as u32).clamp(1, 100))
}

/// Where a line's samples go in a graph `width` × `height` points, the origin bottom left: `now` at the
/// right edge, `span` seconds before it at the left, `top` Mbit/s at the top.
pub fn points(
    samples: &[Sample],
    line: Line,
    now: u64,
    span: u64,
    size: (f64, f64),
    top: f64,
) -> Vec<(f64, f64)> {
    let (width, height) = size;
    window(samples, now, span)
        .iter()
        .map(|s| {
            let age = now.saturating_sub(s.at) as f64;
            let x = width * (1.0 - age / span as f64);
            let y = (height * s.mbits(line) / top).min(height);
            (x, y)
        })
        .collect()
}

/// The sample nearest to `x` points from the left of a graph `width` points wide that shows `span`
/// seconds up to `now`, if one is within a second of it.
pub fn sample_at(samples: &[Sample], now: u64, span: u64, width: f64, x: f64) -> Option<Sample> {
    if width <= 0.0 {
        return None;
    }
    let age = (1.0 - x / width) * span as f64;
    let wanted = now as f64 - age;
    window(samples, now, span)
        .iter()
        .min_by(|a, b| {
            (a.at as f64 - wanted)
                .abs()
                .total_cmp(&(b.at as f64 - wanted).abs())
        })
        .filter(|s| (s.at as f64 - wanted).abs() <= 1.0)
        .copied()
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
    fn counters_are_compared_by_interface() {
        let reading = |list: &[(&str, u32, u32)]| -> Counters {
            let entry =
                |(name, sent, received): &(&str, u32, u32)| (name.to_string(), (*sent, *received));
            list.iter().map(entry).collect()
        };
        let before = reading(&[("en0", 100, 1000), ("en5", 7, 7)]);
        // One more appeared, and one went.
        let after = reading(&[("en0", 150, 3000), ("en8", 900, 900)]);
        assert_eq!(between(&before, &after), (50, 2000));
        // Past the end of 32 bits, and started again from zero.
        let before = reading(&[("en0", u32::MAX - 9, 1_000_000)]);
        assert_eq!(between(&before, &reading(&[("en0", 10, 0)])), (20, 0));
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
        let through = Sample {
            exit_node_bytes: 1_000_000,
            ..mbit(103, 2.0, 30.0)
        };
        assert_eq!(through.mbits(Line::ExitNode), 8.0);
        // An older extension's sample has no exit-node count.
        let old: Sample = serde_json::from_str(
            r#"{"at":1,"sent_bytes":2,"received_bytes":3,"sent_packets":1,"received_packets":1}"#,
        )
        .unwrap();
        assert_eq!(old.exit_node_bytes, 0);
        // The last two seconds up to 102: 101 and 102.
        assert_eq!(window(&series, 102, 2), &series[1..]);
        assert_eq!(window(&series, 102, 60).len(), 3);
        assert!(window(&series, 500, 60).is_empty());
    }

    #[test]
    fn points_of_a_graph_and_the_sample_under_the_pointer() {
        let series = [
            mbit(100, 1.0, 10.0),
            mbit(150, 3.0, 50.0),
            mbit(160, 2.0, 30.0),
        ];
        // 60 s up to 160 in 600 × 100 points, 100 Mbit/s at the top: 100 is out of the window.
        let total = points(&series, Line::Total, 160, 60, (600.0, 100.0), 100.0);
        assert_eq!(total, [(500.0, 53.0), (600.0, 32.0)]);
        // Above the top is drawn at the top.
        let clipped = points(&series, Line::Received, 160, 60, (600.0, 100.0), 20.0);
        assert_eq!(clipped, [(500.0, 100.0), (600.0, 100.0)]);
        assert_eq!(sample_at(&series, 160, 60, 600.0, 505.0), Some(series[1]));
        assert_eq!(sample_at(&series, 160, 60, 600.0, 599.0), Some(series[2]));
        // Nothing within a second of the pointer: a gap.
        assert_eq!(sample_at(&series, 160, 60, 600.0, 300.0), None);
        assert_eq!(sample_at(&series, 160, 60, 0.0, 0.0), None);
    }

    #[test]
    fn the_axis_has_round_steps_and_room_for_both_peaks() {
        let axis_of = |received, sent| {
            let Axis { step, up, down } = axis(received, sent);
            (step, up, down)
        };
        assert_eq!(axis_of(0.0, 0.0), (0.05, 1, 1));
        assert_eq!(axis_of(17.4, 6.8), (10.0, 2, 1));
        assert_eq!(axis_of(6.8, 17.4), (10.0, 1, 2));
        assert_eq!(axis_of(3.2, 0.0), (2.0, 2, 1));
        assert_eq!(axis_of(940.0, 900.0), (500.0, 2, 2));
        for peak in [0.01, 0.07, 0.15, 3.2, 53.0, 111.3, 940.0] {
            let Axis { step, up, .. } = axis(peak, 0.0);
            assert!(step * f64::from(up) >= peak, "{peak}");
        }
    }

    #[test]
    fn the_exit_nodes_share_is_of_all_traffic() {
        let sample = |received_bytes, exit_node_bytes| Sample {
            received_bytes,
            exit_node_bytes,
            ..Sample::default()
        };
        assert_eq!(exit_share(&[]), None);
        assert_eq!(exit_share(&[sample(100, 0)]), None);
        assert_eq!(exit_share(&[sample(100, 100), sample(100, 24)]), Some(62));
        // A little is not none.
        assert_eq!(exit_share(&[sample(100_000, 1)]), Some(1));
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
