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
    /// Of the bytes either way, those to or from beyond the tailnet and its subnet routes: through the
    /// exit node. Absent from an older extension's answer.
    #[serde(default)]
    pub exit_node_bytes: u64,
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
