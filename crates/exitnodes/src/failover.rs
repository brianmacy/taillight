//! Which exit node is used, from the user's ordered list, and when to change it: ADR 0007.
//!
//! Pure: it is told the peers, the results of the probes, whether this Mac's traffic is quiet, and the
//! time.

use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use crate::{AUTO, Answer, AutoSwitch, Peer, Wanted, WhenNone, find};

/// Missed probes in a row after which the node in use has failed.
pub const FAILED_AFTER: u32 = 2;
/// How long data may go to the node in use with nothing back before that counts: WireGuard answers one-way traffic
/// only with a keepalive after 10 s, so up to that is normal (brianmacy/taillight#34).
pub const UNANSWERED_COUNTS: Duration = Duration::from_secs(13);
/// How long a handshake with the node in use may wait for its answer before that counts: one is repeated about every
/// 5 s, so this is one repeat unanswered.
pub const HANDSHAKE_COUNTS: Duration = Duration::from_secs(5);
/// How long the first handshake with a node just taken may wait, until it has answered in use, before its rounds or
/// the tunnel's word count: three of WireGuard's tries, 5 s apart, as the first two can be lost while the path is still
/// being found, such as at a start (brianmacy/taillight#37).
pub const FIRST_HANDSHAKE: Duration = Duration::from_secs(15);
/// How long a failed node is left alone the first time; it doubles each time it fails again.
pub const FIRST_BACKOFF: Duration = Duration::from_secs(30);
/// The longest a failed node is left alone.
pub const LONGEST_BACKOFF: Duration = Duration::from_secs(300);
/// How long a node earlier in the list must have been online before it is used again.
pub const FAIL_BACK: Duration = Duration::from_secs(60);
/// How long a node must work in use before its backoff starts again from [`FIRST_BACKOFF`].
pub const FORGIVEN_AFTER: Duration = Duration::from_secs(300);

/// The pings a score is made from: the most recent ones.
pub const SAMPLES: usize = 5;
/// The answered pings a node needs before it has a score.
pub const MIN_ANSWERS: usize = 2;
/// Added to the score of a node reached through DERP, so a direct path wins a close race.
pub const DERP_PENALTY: Duration = Duration::from_millis(25);
/// Added to the score for all pings lost; a share of it for some.
pub const LOSS_PENALTY: Duration = Duration::from_millis(200);
/// Added to the score of a node that failed within [`RECENT_FAILURE`].
pub const FAILURE_PENALTY: Duration = Duration::from_millis(300);
/// Added to the score of a node that is not in use whose DNS service says it can't reach the internet
/// (brianmacy/taillight#34): a failure (SERVFAIL, or Go's HTTP 500) as its first answer, or, after it answered,
/// [`FAILED_AFTER`] failures in a row. Checks that say nothing don't count, either way.
pub const NO_WAY_OUT_PENALTY: Duration = Duration::from_millis(300);
/// How often each exit node that is not in use is asked about its way out, at most (brianmacy/taillight#34).
pub const ASK_WAY_OUT_EVERY: Duration = Duration::from_secs(300);
/// How long a failure counts against a node's score; it doubles with each failure in a row, so a node
/// that pings well but does not forward (such as broken NAT) is not taken again and again.
pub const RECENT_FAILURE: Duration = Duration::from_secs(600);
/// The longest a failure counts against a node's score.
pub const LONGEST_RECENT_FAILURE: Duration = Duration::from_secs(24 * 3600);
/// A node is clearly better when its score is lower by this share of the one in use's, in percent...
pub const SWITCH_SHARE: u32 = 30;
/// ...and by at least this much.
pub const SWITCH_GAIN: Duration = Duration::from_millis(20);
/// How long it must stay clearly better before `auto` moves to it.
pub const SWITCH_SUSTAINED: Duration = Duration::from_secs(180);
/// How long `auto` keeps a node before it may move for a better score.
pub const SWITCH_HOLD: Duration = Duration::from_secs(600);

/// The exit node to use, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// The stable id of the node to use; `None` for none.
    pub node: Option<String>,
    /// Whether the default routes go into the tunnel: an exit node is used, or none is healthy and
    /// `when_no_exit_node` is `block`.
    pub default_routes: bool,
    /// What status shows, such as `nas (first choice)`; `None` when no exit node is wanted.
    pub label: Option<String>,
}

/// An exit node as `auto` sees it, for status (ADR 0007). With the `serde` feature its field names are part of
/// Taillight's IPC and taillightd's status JSON: they stay as they are, and a new field takes `serde(default)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Candidate {
    /// The device's stable id, as [`Peer::id`].
    pub id: String,
    /// Its name.
    pub name: String,
    /// Its score in milliseconds, lower is better: the round trip with penalties for DERP, loss and a
    /// recent failure. `None` until it has answered enough pings.
    pub score_ms: Option<u32>,
    /// The middle round trip of its recent pings, in milliseconds.
    pub round_trip_ms: Option<u32>,
    /// The share of its recent pings that got no answer, in percent.
    pub loss_percent: u8,
    /// Whether the path to it is direct, not through DERP.
    pub direct: bool,
    /// Whether it failed recently: it is left alone or carries the failure's penalty.
    pub failed_recently: bool,
    /// Whether it may be used because of `auto`, not because the settings name it.
    #[cfg_attr(feature = "serde", serde(default))]
    pub automatic: bool,
}

/// A node's score and what it is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Score {
    /// Lower is better.
    pub total: Duration,
    /// The middle round trip of the answered pings.
    pub round_trip: Duration,
    /// The share of pings lost, in percent.
    pub loss_percent: u8,
}

#[derive(Debug, Default)]
struct Node {
    /// Its name, for status.
    name: String,
    /// Since when the netmap has said it is online, without a break.
    online_since: Option<Instant>,
    /// Whether the path to it is direct.
    direct: bool,
    /// Probes missed in a row while it was in use.
    missed: u32,
    /// Whether a round of probes through it was answered since it last came into use.
    answered_in_use: bool,
    /// Until when it is left alone after failing.
    failed_until: Option<Instant>,
    /// When it failed last.
    failed_at: Option<Instant>,
    /// Why it failed last, for status.
    failure: Option<String>,
    /// How long it is left alone the next time it fails.
    backoff: Option<Duration>,
    /// Failures in a row: since it last worked in use for [`FORGIVEN_AFTER`].
    failures: u32,
    /// Its most recent pings: the round trip, or `None` for no answer.
    pings: VecDeque<Option<Duration>>,
    /// When a ping last got an answer.
    answered_at: Option<Instant>,
    /// What its DNS service says of its way out, while it is not in use.
    way_out: WayOut,
}

/// What a node's DNS service has said of its way out, since the node was last in use.
#[derive(Debug, Default)]
struct WayOut {
    /// Its last answer, so that a change is logged.
    last: Option<Answer>,
    /// Whether it has answered with the root's name servers.
    answered: bool,
    /// Failures in a row, since it did.
    missed: u32,
    /// Whether it says it can't reach the internet.
    none: bool,
    /// When it was last asked.
    asked_at: Option<Instant>,
}

impl WayOut {
    /// Notes an answer; returns whether it differs from the last.
    fn note(&mut self, answer: Answer) -> bool {
        match answer {
            Answer::Answered => {
                self.answered = true;
                self.missed = 0;
                self.none = false;
            }
            // After an answer, one failure (as every node may have after a network change) doesn't count; two in a
            // row do. Before any, the first does.
            Answer::Failed if self.answered => {
                self.missed += 1;
                self.none = self.missed >= FAILED_AFTER;
            }
            Answer::Failed => self.none = true,
            // A check that can't be made never makes a node look bad, nor breaks a row of failures.
            Answer::Nothing => {}
        }
        self.last.replace(answer) != Some(answer)
    }
}

impl Node {
    /// Whether it has answered a ping since it last failed, if it ever did: the netmap's "online"
    /// alone may be stale, and failing back to a dead node cuts the traffic until it fails again.
    fn answered_since_failing(&self) -> bool {
        self.failed_at
            .is_none_or(|failed| self.answered_at.is_some_and(|at| at > failed))
    }
}

impl Node {
    fn score(&self, now: Instant) -> Option<Score> {
        let mut answered: Vec<Duration> = self.pings.iter().flatten().copied().collect();
        if answered.len() < MIN_ANSWERS {
            return None;
        }
        answered.sort_unstable();
        let round_trip = answered[answered.len() / 2];
        let lost = self.pings.len() - answered.len();
        let loss_percent = u8::try_from(lost * 100 / self.pings.len()).unwrap_or(100);
        let mut total = round_trip + LOSS_PENALTY * u32::from(loss_percent) / 100;
        if !self.direct {
            total += DERP_PENALTY;
        }
        if self.failed_recently(now) {
            total += FAILURE_PENALTY;
        }
        if self.way_out.none {
            total += NO_WAY_OUT_PENALTY;
        }
        Some(Score {
            total,
            round_trip,
            loss_percent,
        })
    }

    fn failed_recently(&self, now: Instant) -> bool {
        let doublings = self.failures.saturating_sub(1).min(16);
        let window = (RECENT_FAILURE * 2u32.pow(doublings)).min(LONGEST_RECENT_FAILURE);
        self.failed_at
            .is_some_and(|at| now.duration_since(at) < window)
    }
}

/// Scores of `auto`'s nodes this close to the best of them count as equal: [`TIE_SHARE`] percent of it, or
/// [`TIE_GAIN`], whichever is more. Among equals the node in use keeps its place, then the nearer region goes first
/// (brianmacy/taillight#34).
pub const TIE_SHARE: u32 = 10;
/// The least that counts as equal: see [`TIE_SHARE`].
pub const TIE_GAIN: Duration = Duration::from_millis(5);

/// The DERP regions as this Mac measured them: its round trip to each, by number, and which is its home.
#[derive(Debug, Clone, Default)]
pub struct Regions {
    /// Each region's code, such as `nyc`, and this Mac's round trip to it.
    pub latency: HashMap<u32, (String, Duration)>,
    /// This Mac's home region.
    pub home: Option<u32>,
}

/// What the tunnel says of the node in use, from the fork's peer health (brianmacy/taillight#34).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tunnel {
    /// When the last packet came from it: data or a keepalive.
    pub last_received: Option<Instant>,
    /// Since when data has gone to it with nothing coming back.
    pub unanswered_since: Option<Instant>,
    /// Since when a handshake has waited for its answer.
    pub handshake_pending_since: Option<Instant>,
    /// When a handshake with it was last given up, if none has completed since.
    pub handshake_failed: Option<Instant>,
}

impl Tunnel {
    /// Why the node is gone, if the tunnel says so beyond doubt.
    fn gone(&self, now: Instant) -> Option<&'static str> {
        let lasted = |since: Option<Instant>, counts| {
            since.is_some_and(|since| now.saturating_duration_since(since) >= counts)
        };
        if self.handshake_failed.is_some() {
            Some("the handshake through it gave up")
        } else if lasted(self.handshake_pending_since, HANDSHAKE_COUNTS) {
            Some("no handshake answer through it")
        } else if lasted(self.unanswered_since, UNANSWERED_COUNTS) {
            Some("nothing back while sending")
        } else {
            None
        }
    }

    /// Whether the tunnel still waits for an answer to a handshake that has had less than [`FIRST_HANDSHAKE`], and
    /// hasn't given up.
    fn first_handshake_waits(&self, now: Instant) -> bool {
        self.handshake_failed.is_none()
            && self
                .handshake_pending_since
                .is_some_and(|since| now.saturating_duration_since(since) < FIRST_HANDSHAKE)
    }

    /// Whether anything came from the node since `at`.
    fn heard_since(&self, at: Instant) -> bool {
        self.last_received.is_some_and(|last| last >= at)
    }
}

/// The state of the choice between exit nodes.
#[derive(Debug, Default)]
pub struct Failover {
    nodes: HashMap<String, Node>,
    /// The node in use, and since when.
    current: Option<(String, Instant)>,
    /// Why the node in use was chosen.
    reason: String,
    /// Whether the node in use was taken by `auto` before any node of `auto` had a score: then it
    /// moves to the best one as soon as that is known, without waiting for [`SWITCH_SUSTAINED`].
    settling: bool,
    /// A node of `auto` that is clearly better than the one in use, and since when.
    better: Option<(String, Instant)>,
    /// The DERP regions, for the tie-breaker.
    regions: Regions,
}

/// A peer that offers itself, in the order it is tried, and whether the user named it (rather than `auto`).
struct Ranked<'a> {
    peer: &'a Peer,
    named: bool,
}

impl Failover {
    /// Notes the DERP regions as this Mac measured them last.
    pub fn note_regions(&mut self, regions: Regions) {
        self.regions = regions;
    }

    /// How a peer's home region ranks from this Mac: its round trip there, whether it is this Mac's home too, and its
    /// code. Peers without a known region come after those with one.
    fn region_of(&self, peer: &Peer) -> (Option<Duration>, bool, Option<&str>) {
        let region = peer.home_region;
        let known = region.and_then(|r| self.regions.latency.get(&r));
        (
            known.map(|(_, latency)| *latency),
            region.is_some() && region == self.regions.home,
            known.map(|(code, _)| code.as_str()),
        )
    }

    /// The node in use, if any.
    pub fn current(&self) -> Option<&str> {
        self.current.as_ref().map(|(id, _)| id.as_str())
    }

    /// Notes a round of probes of the node in use. Returns whether that node has now failed, so the
    /// choice must be made again: after [`FAILED_AFTER`] rounds in a row without an answer. [`Self::probed_with`] says
    /// more, when what the tunnel says of the node is known.
    pub fn probed(&mut self, node: &str, answered: bool, now: Instant) -> bool {
        self.probed_with(node, answered, None, now, now)
    }

    /// Notes a round of probes of the node in use that began at `began`, with what the tunnel says of the node, if known.
    /// Returns whether that node has now failed, so the choice must be made again: after [`FAILED_AFTER`] rounds in a
    /// row without an answer, or at once if the tunnel says it is gone and nothing came from it in the round. Until the
    /// node has answered or been heard from since it came into use, rounds while its first handshake waits (see
    /// [`FIRST_HANDSHAKE`]) don't count.
    pub fn probed_with(
        &mut self,
        node: &str,
        answered: bool,
        tunnel: Option<Tunnel>,
        began: Instant,
        now: Instant,
    ) -> bool {
        let Some(since) = self.current_since(node) else {
            return false;
        };
        let state = self.nodes.entry(node.to_owned()).or_default();
        if answered {
            state.missed = 0;
            state.answered_in_use = true;
            if now.duration_since(since) >= FORGIVEN_AFTER {
                state.backoff = None;
                state.failures = 0;
            }
            return false;
        }
        // A node just taken whose first handshake still waits, and from which nothing has come since: its rounds can't
        // be answered yet. A handshake can still show as waiting once another has gone through, so anything heard ends
        // this.
        if !state.answered_in_use
            && tunnel.is_some_and(|tunnel| {
                tunnel.first_handshake_waits(now) && !tunnel.heard_since(since)
            })
        {
            return false;
        }
        state.missed += 1;
        if let Some(why) = tunnel
            .filter(|tunnel| !tunnel.heard_since(began))
            .and_then(|tunnel| tunnel.gone(now))
        {
            return self.fail(node, why, now);
        }
        state.missed >= FAILED_AFTER && self.fail(node, "no reply through it", now)
    }

    /// Notes a ping of a candidate: its round trip, or `None` for no answer.
    pub fn pinged(&mut self, node: &str, round_trip: Option<Duration>, now: Instant) {
        let state = self.nodes.entry(node.to_owned()).or_default();
        if round_trip.is_some() {
            state.answered_at = Some(now);
        }
        let pings = &mut state.pings;
        if pings.len() == SAMPLES {
            pings.pop_front();
        }
        pings.push_back(round_trip);
    }

    /// Notes how a node's DNS service answered whether it reaches the internet, and returns whether that differs from
    /// its last answer. Not for the node in use, even if it came into use while it was asked: the probes through it
    /// say more.
    pub fn way_out(&mut self, node: &str, answer: Answer) -> bool {
        if self.current() == Some(node) {
            return false;
        }
        self.nodes
            .entry(node.to_owned())
            .or_default()
            .way_out
            .note(answer)
    }

    /// Whether a node is due to be asked about its way out, at most every [`ASK_WAY_OUT_EVERY`]; if it is, it counts as
    /// asked now.
    pub fn way_out_due(&mut self, node: &str, now: Instant) -> bool {
        let way_out = &mut self.nodes.entry(node.to_owned()).or_default().way_out;
        let due = way_out
            .asked_at
            .is_none_or(|at| now.duration_since(at) >= ASK_WAY_OUT_EVERY);
        if due {
            way_out.asked_at = Some(now);
        }
        due
    }

    /// Whether a node has not been pinged yet, so it should be soon.
    pub fn unpinged(&self, node: &str) -> bool {
        self.nodes.get(node).is_none_or(|n| n.pings.is_empty())
    }

    /// Fails the node in use at once, such as when its path is lost. Returns whether it was in use.
    pub fn fail(&mut self, node: &str, why: &str, now: Instant) -> bool {
        if self.current_since(node).is_none() {
            return false;
        }
        let state = self.nodes.entry(node.to_owned()).or_default();
        let backoff = state.backoff.unwrap_or(FIRST_BACKOFF);
        state.failed_until = Some(now + backoff);
        state.failed_at = Some(now);
        state.failures += 1;
        state.backoff = Some((backoff * 2).min(LONGEST_BACKOFF));
        state.missed = 0;
        state.failure = Some(why.to_owned());
        tracing::warn!(node = %state.name, why, retry_in = ?backoff, "the exit node failed");
        self.current = None;
        true
    }

    fn current_since(&self, node: &str) -> Option<Instant> {
        self.current
            .as_ref()
            .filter(|(id, _)| id == node)
            .map(|(_, since)| *since)
    }

    /// A node's score now, if it has one.
    pub fn score(&self, node: &str, now: Instant) -> Option<Score> {
        self.nodes.get(node)?.score(now)
    }

    /// Chooses the exit node for these settings and peers. `quiet` says whether this Mac's traffic is
    /// quiet enough to move flows to another node without hurting them.
    pub fn choose(&mut self, wanted: &Wanted, peers: &[Peer], quiet: bool, now: Instant) -> Choice {
        self.note_peers(peers, now);
        if wanted.list.is_empty() {
            self.current = None;
            self.better = None;
            return Choice {
                node: None,
                default_routes: false,
                label: None,
            };
        }
        let candidates = self.candidates(wanted, peers, now);
        let usable = |c: &Ranked| self.usable(&c.peer.id, c.peer.online, now);

        // The node in use stays until its probes fail, even if the netmap says it is offline: the
        // netmap can be stale while control or DERP is down and the node still forwards.
        let current = self
            .current
            .as_ref()
            .and_then(|(id, _)| candidates.iter().position(|c| &c.peer.id == id));
        let earlier_ready = |end: usize| {
            candidates[..end].iter().position(|c| {
                c.named
                    && usable(c)
                    && self.nodes.get(&c.peer.id).is_some_and(|n| {
                        n.answered_since_failing()
                            && n.online_since
                                .is_some_and(|since| now.duration_since(since) >= FAIL_BACK)
                    })
            })
        };
        let pick = match current {
            Some(i) => match earlier_ready(i) {
                Some(back) => Some((back, self.reason_for(&candidates, back, now))),
                None => match self.better_auto(wanted, &candidates, i, quiet, now) {
                    Some(better) => {
                        let reason = self.switch_reason(&candidates, better, i, now);
                        Some((better, reason))
                    }
                    None => Some((i, self.reason.clone())),
                },
            },
            None => candidates
                .iter()
                .position(usable)
                .map(|i| (i, self.reason_for(&candidates, i, now))),
        };

        match pick {
            Some((i, reason)) => {
                let id = candidates[i].peer.id.clone();
                if self.current.as_ref().map(|(c, _)| c) != Some(&id) {
                    if let Some(state) = self.nodes.get_mut(&id) {
                        state.missed = 0;
                        state.answered_in_use = false;
                        // What its DNS service said before is outweighed by the probes through it from now on.
                        state.way_out = WayOut::default();
                    }
                    tracing::info!(node = %candidates[i].peer.name, %reason, "exit node");
                    self.settling = !candidates[i].named
                        && candidates
                            .iter()
                            .all(|c| c.named || self.score(&c.peer.id, now).is_none());
                    self.current = Some((id.clone(), now));
                    self.reason = reason;
                    self.better = None;
                }
                Choice {
                    node: Some(id),
                    default_routes: true,
                    label: Some(label(&candidates[i].peer.name, &self.reason)),
                }
            }
            None => {
                if self.current.take().is_some() {
                    tracing::warn!("no exit node is healthy");
                }
                let blocking = wanted.when_none == WhenNone::Block;
                let what = if blocking { "blocking" } else { "going direct" };
                let missing = wanted
                    .list
                    .iter()
                    .filter(|n| n.as_str() != AUTO && find(peers, n).is_err())
                    .map(|n| find(peers, n).unwrap_err().to_string());
                let failures = self.failures(now);
                let not_for_auto = wanted.list.iter().any(|n| n == AUTO).then(|| {
                    peers
                        .iter()
                        .filter(|p| p.offers_exit_node && !p.for_auto())
                        .filter(|p| !candidates.iter().any(|c| c.peer.id == p.id))
                        .map(|p| {
                            format!(
                                "{} is shared from another tailnet, which auto doesn't take: name it to use it",
                                p.name
                            )
                        })
                });
                let reasons: Vec<String> = missing
                    .chain((!failures.is_empty()).then_some(failures))
                    .chain(not_for_auto.into_iter().flatten())
                    .collect();
                let why = if reasons.is_empty() {
                    String::new()
                } else {
                    format!(": {}", reasons.join("; "))
                };
                Choice {
                    node: None,
                    default_routes: blocking,
                    label: Some(format!("none healthy, {what}{why}")),
                }
            }
        }
    }

    /// The node of `auto` to move to from the one in use (at `current`), if one is clearly better
    /// and the settings and the traffic allow it.
    fn better_auto(
        &mut self,
        wanted: &Wanted,
        candidates: &[Ranked],
        current: usize,
        quiet: bool,
        now: Instant,
    ) -> Option<usize> {
        if candidates[current].named || wanted.auto_switch == AutoSwitch::Never {
            self.better = None;
            return None;
        }
        // The best other node of `auto`: those with a score come first, best first.
        let current_id = &candidates[current].peer.id;
        let best = candidates.iter().position(|c| {
            !c.named && &c.peer.id != current_id && self.usable(&c.peer.id, c.peer.online, now)
        });
        let theirs = best.and_then(|b| self.score(&candidates[b].peer.id, now));
        let (Some(best), Some(theirs)) = (best, theirs) else {
            self.better = None;
            return None;
        };
        let best_id = candidates[best].peer.id.clone();
        let ours = self.score(current_id, now);
        if self.settling {
            // Taken before anything was measured: move to the best as soon as it is known.
            let better = ours.is_none_or(|ours| theirs.total < ours.total);
            if !better {
                self.settling = false;
            }
            return (better && quiet).then_some(best);
        }
        let clearly = ours.is_some_and(|ours| {
            theirs.total + SWITCH_GAIN <= ours.total
                && theirs.total * 100 <= ours.total * (100 - SWITCH_SHARE)
        });
        if !clearly {
            self.better = None;
            return None;
        }
        let since = match &self.better {
            Some((id, since)) if *id == best_id => *since,
            _ => {
                self.better = Some((best_id, now));
                now
            }
        };
        let held = self
            .current
            .as_ref()
            .is_some_and(|(_, at)| now.duration_since(*at) >= SWITCH_HOLD);
        (quiet && held && now.duration_since(since) >= SWITCH_SUSTAINED).then_some(best)
    }

    fn reason_for(&self, candidates: &[Ranked], i: usize, now: Instant) -> String {
        let failures = self.failures(now);
        if !failures.is_empty() {
            failures
        } else if !candidates[i].named {
            match self.score(&candidates[i].peer.id, now) {
                Some(score) => match self.tied_with(candidates, i, score.total, now) {
                    Some((other, code)) => format!(
                        "auto, {}, tied with {other}; nearer region {code}",
                        ms(score.total)
                    ),
                    None => format!("auto, best: {}", ms(score.total)),
                },
                None => "auto, not measured yet".to_owned(),
            }
        } else if i == 0 {
            "first choice".to_owned()
        } else {
            format!("choice {}", i + 1)
        }
    }

    /// The name of another node of `auto` whose score ties with `total`, and the code of candidate `i`'s home region,
    /// if that is what put `i` first.
    fn tied_with<'a>(
        &'a self,
        candidates: &'a [Ranked],
        i: usize,
        total: Duration,
        now: Instant,
    ) -> Option<(&'a str, &'a str)> {
        let (latency, _, code) = self.region_of(candidates[i].peer);
        let (latency, code) = (latency?, code?);
        candidates.iter().enumerate().find_map(|(j, c)| {
            let theirs = self.score(&c.peer.id, now)?.total;
            let tied = j != i && !c.named && theirs.abs_diff(total) <= tie_band(total.min(theirs));
            let farther = self.region_of(c.peer).0.is_none_or(|l| l > latency);
            (tied && farther).then_some((c.peer.name.as_str(), code))
        })
    }

    fn switch_reason(&self, candidates: &[Ranked], to: usize, from: usize, now: Instant) -> String {
        let score = |i: usize| {
            self.score(&candidates[i].peer.id, now)
                .map_or_else(|| "not measured".to_owned(), |s| ms(s.total))
        };
        format!(
            "auto, {} against {}'s {}",
            score(to),
            candidates[from].peer.name,
            score(from)
        )
    }

    /// Whether a node may be used now: online, and not being left alone after failing.
    fn usable(&self, id: &str, online: bool, now: Instant) -> bool {
        let failed = self
            .nodes
            .get(id)
            .and_then(|n| n.failed_until)
            .is_some_and(|until| now < until);
        online && !failed
    }

    fn note_peers(&mut self, peers: &[Peer], now: Instant) {
        for peer in peers.iter().filter(|p| p.offers_exit_node) {
            let state = self.nodes.entry(peer.id.clone()).or_default();
            state.name.clone_from(&peer.name);
            state.direct = peer.direct;
            if !peer.online {
                state.online_since = None;
            } else if state.online_since.is_none() {
                state.online_since = Some(now);
            }
        }
    }

    /// The nodes that failed and are still left alone, for status.
    fn failures(&self, now: Instant) -> String {
        let mut failed: Vec<String> = self
            .nodes
            .values()
            .filter(|n| n.failed_until.is_some_and(|until| now < until))
            .filter_map(|n| Some(format!("{} failed: {}", n.name, n.failure.as_deref()?)))
            .collect();
        failed.sort();
        failed.join("; ")
    }

    /// The candidates in the order they are tried: the named ones as listed (those not found are
    /// left out), and for `auto` the other peers that offer themselves, best score first; those
    /// without a score after, direct paths first, then by name.
    fn candidates<'a>(&self, wanted: &Wanted, peers: &'a [Peer], now: Instant) -> Vec<Ranked<'a>> {
        let named: Vec<&Peer> = wanted
            .list
            .iter()
            .filter(|entry| entry.as_str() != AUTO)
            .filter_map(|entry| find(peers, entry).ok())
            .collect();
        let mut out = Vec::new();
        for entry in wanted.list {
            if entry == AUTO {
                let mut rest: Vec<&Peer> = peers
                    .iter()
                    .filter(|p| p.offers_exit_node && p.for_auto())
                    .filter(|p| !named.iter().any(|n| n.id == p.id))
                    .collect();
                self.order_auto(&mut rest, now);
                out.extend(rest.into_iter().map(|peer| Ranked { peer, named: false }));
            } else if let Some(peer) = find(peers, entry).ok()
                && !out.iter().any(|c: &Ranked| c.peer.id == peer.id)
            {
                out.push(Ranked { peer, named: true });
            }
        }
        out
    }

    /// Orders `auto`'s nodes: those with a score first, best first, where scores within the tie band of the best of a
    /// group count as equal. Among equals, and among the unmeasured after those with a direct path, the node in use
    /// keeps its place, then the nearer home region goes first, then one in this Mac's own home region, then by name.
    fn order_auto(&self, rest: &mut Vec<&Peer>, now: Instant) {
        let current = self.current();
        let tie_break = |p: &Peer| {
            let (latency, home, _) = self.region_of(p);
            (
                current != Some(p.id.as_str()),
                latency.is_none(),
                latency,
                !home,
                p.name.to_lowercase(),
            )
        };
        let score = |p: &Peer| self.score(&p.id, now).map(|s| s.total);
        rest.sort_by_key(|p| (score(p).is_none(), score(p), p.name.to_lowercase()));
        let (measured, unmeasured): (Vec<&Peer>, Vec<&Peer>) =
            rest.drain(..).partition(|p| score(p).is_some());
        let mut groups: Vec<Vec<&Peer>> = Vec::new();
        for peer in measured {
            let total = score(peer).unwrap_or_default();
            match groups.last_mut() {
                Some(group)
                    if total <= {
                        let best = score(group[0]).unwrap_or_default();
                        best + tie_band(best)
                    } =>
                {
                    group.push(peer)
                }
                _ => groups.push(vec![peer]),
            }
        }
        for mut group in groups {
            group.sort_by_key(|p| tie_break(p));
            rest.extend(group);
        }
        let mut unmeasured = unmeasured;
        unmeasured.sort_by_key(|p| (!p.direct, tie_break(p)));
        rest.extend(unmeasured);
    }

    /// The peers that offer themselves as exit nodes, for status: the candidates in order, then the
    /// others, each with its score.
    pub fn status(&self, wanted: &Wanted, peers: &[Peer], now: Instant) -> Vec<Candidate> {
        let mut ordered: Vec<(&Peer, bool)> = self
            .candidates(wanted, peers, now)
            .into_iter()
            .map(|c| (c.peer, !c.named))
            .collect();
        for peer in peers.iter().filter(|p| p.offers_exit_node) {
            if !ordered.iter().any(|(p, _)| p.id == peer.id) {
                ordered.push((peer, false));
            }
        }
        ordered
            .into_iter()
            .map(|(peer, automatic)| {
                let node = self.nodes.get(&peer.id);
                let score = node.and_then(|n| n.score(now));
                Candidate {
                    id: peer.id.clone(),
                    name: peer.name.clone(),
                    score_ms: score.map(|s| millis(s.total)),
                    round_trip_ms: score.map(|s| millis(s.round_trip)),
                    loss_percent: score.map_or(0, |s| s.loss_percent),
                    direct: peer.direct,
                    failed_recently: node.is_some_and(|n| n.failed_recently(now)),
                    automatic,
                }
            })
            .collect()
    }
}

fn millis(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

/// How far above `best` a score still counts as equal to it: [`TIE_SHARE`] percent, or [`TIE_GAIN`] if more.
fn tie_band(best: Duration) -> Duration {
    (best * TIE_SHARE / 100).max(TIE_GAIN)
}

fn ms(d: Duration) -> String {
    format!("{} ms", millis(d))
}

fn label(name: &str, reason: &str) -> String {
    if reason.is_empty() {
        name.to_owned()
    } else {
        format!("{name} ({reason})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The field names that Taillight's IPC and taillightd's status JSON show.
    #[cfg(feature = "serde")]
    #[test]
    fn a_candidate_keeps_its_field_names() {
        let candidate = Candidate {
            id: "id-nas".into(),
            name: "nas".into(),
            score_ms: Some(12),
            round_trip_ms: Some(10),
            loss_percent: 20,
            direct: true,
            failed_recently: false,
            automatic: true,
        };
        assert_eq!(
            serde_json::to_value(&candidate).unwrap(),
            serde_json::json!({
                "id": "id-nas",
                "name": "nas",
                "score_ms": 12,
                "round_trip_ms": 10,
                "loss_percent": 20,
                "direct": true,
                "failed_recently": false,
                "automatic": true,
            })
        );
        // From a sender before `automatic`.
        let older: Candidate = serde_json::from_str(
            r#"{"id":"a","name":"a","score_ms":null,"round_trip_ms":null,"loss_percent":0,"direct":false,"failed_recently":false}"#,
        )
        .unwrap();
        assert!(!older.automatic);
    }
    use crate::peer::tests::peer;

    /// The settings' list, kept for the whole test run.
    fn settings(list: &[&str], when: WhenNone) -> Wanted<'static> {
        Wanted {
            list: Vec::leak(list.iter().map(|s| s.to_string()).collect()),
            when_none: when,
            auto_switch: AutoSwitch::default(),
        }
    }

    fn exit(name: &str, last: u8, online: bool) -> Peer {
        let mut p = peer(name, last, true);
        p.online = online;
        p
    }

    fn fail(f: &mut Failover, id: &str, now: Instant) {
        for _ in 0..FAILED_AFTER {
            f.probed(id, false, now);
        }
    }

    #[test]
    fn a_peer_that_tailnet_lock_lets_reach_only_the_peerapi_is_never_the_exit_node() {
        let mut unsigned = exit("shared", 2, true);
        // Taillight's settings say it offers none: see `Device::offers_exit_node`.
        unsigned.offers_exit_node = false;
        let t0 = Instant::now();
        // Named, chosen by `auto`, or the only one: never used, and blocking holds.
        for list in [&["shared"][..], &["auto"], &["shared", "auto"]] {
            let mut f = Failover::default();
            let s = settings(list, WhenNone::Block);
            let choice = f.choose(&s, std::slice::from_ref(&unsigned), true, t0);
            assert_eq!(
                (choice.node, choice.default_routes),
                (None, true),
                "{list:?}"
            );
            assert!(f.status(&s, std::slice::from_ref(&unsigned), t0).is_empty());
        }
        let mut f = Failover::default();
        let peers = [unsigned, exit("nas", 3, true)];
        let s = settings(&["shared", "auto"], WhenNone::Block);
        assert_eq!(
            f.choose(&s, &peers, true, t0).node.as_deref(),
            Some("id-nas")
        );
    }

    #[test]
    fn the_first_healthy_node_in_order() {
        let mut f = Failover::default();
        let peers = [exit("nas", 2, true), exit("mini", 3, true)];
        let s = settings(&["mini", "nas"], WhenNone::Block);
        let choice = f.choose(&s, &peers, true, Instant::now());
        assert_eq!(choice.node.as_deref(), Some("id-mini"));
        assert_eq!(choice.label.as_deref(), Some("mini (first choice)"));
        assert!(choice.default_routes);
    }

    #[test]
    fn fail_over_in_place_then_fail_back() {
        let mut f = Failover::default();
        let peers = [exit("nas", 2, true), exit("mini", 3, true)];
        let s = settings(&["nas", "mini"], WhenNone::Block);
        let t0 = Instant::now();
        assert_eq!(
            f.choose(&s, &peers, true, t0).node.as_deref(),
            Some("id-nas")
        );

        // One lost probe is not a failure.
        assert!(!f.probed("id-nas", false, t0));
        assert!(!f.probed("id-nas", true, t0));
        assert_eq!(
            f.choose(&s, &peers, true, t0).node.as_deref(),
            Some("id-nas")
        );

        fail(&mut f, "id-nas", t0);
        let choice = f.choose(&s, &peers, true, t0);
        assert_eq!(choice.node.as_deref(), Some("id-mini"));
        assert_eq!(
            choice.label.as_deref(),
            Some("mini (nas failed: no reply through it)")
        );

        // Left alone during its backoff, then used again once it has been online long enough.
        let t1 = t0 + FIRST_BACKOFF - Duration::from_secs(1);
        assert_eq!(
            f.choose(&s, &peers, true, t1).node.as_deref(),
            Some("id-mini")
        );
        let t2 = t0 + FIRST_BACKOFF.max(FAIL_BACK);
        // Not before it has answered a ping since it failed: the netmap's "online" may be stale.
        assert_eq!(
            f.choose(&s, &peers, true, t2).node.as_deref(),
            Some("id-mini")
        );
        f.pinged("id-nas", None, t2);
        assert_eq!(
            f.choose(&s, &peers, true, t2).node.as_deref(),
            Some("id-mini")
        );
        f.pinged("id-nas", Some(Duration::from_millis(10)), t2);
        let choice = f.choose(&s, &peers, true, t2);
        assert_eq!(choice.node.as_deref(), Some("id-nas"));
        assert_eq!(choice.label.as_deref(), Some("nas (first choice)"));
    }

    #[test]
    fn a_node_that_fails_again_waits_longer() {
        let mut f = Failover::default();
        let peers = [exit("nas", 2, true), exit("mini", 3, true)];
        let s = settings(&["nas", "mini"], WhenNone::Block);
        let mut now = Instant::now();
        let mut waits = Vec::new();
        for _ in 0..5 {
            assert_eq!(
                f.choose(&s, &peers, true, now).node.as_deref(),
                Some("id-nas")
            );
            fail(&mut f, "id-nas", now);
            let failed = now;
            while f.choose(&s, &peers, true, now).node.as_deref() != Some("id-nas") {
                now += Duration::from_secs(1);
                f.pinged("id-nas", Some(Duration::from_millis(10)), now);
            }
            waits.push(now.duration_since(failed).as_secs());
        }
        assert_eq!(
            waits,
            [60, 60, 120, 240, 300],
            "fail-back after 60 s, backoff 30 s doubling to 5 min"
        );
    }

    #[test]
    fn a_stale_netmap_does_not_fail_a_working_node() {
        let mut f = Failover::default();
        let s = settings(&["nas", "mini"], WhenNone::Block);
        let now = Instant::now();
        f.choose(
            &s,
            &[exit("nas", 2, true), exit("mini", 3, true)],
            true,
            now,
        );
        // Control says nas went offline, but its probes still answer.
        let stale = [exit("nas", 2, false), exit("mini", 3, true)];
        f.probed("id-nas", true, now);
        assert_eq!(
            f.choose(&s, &stale, true, now).node.as_deref(),
            Some("id-nas")
        );
        // An offline node is not chosen when it is not in use.
        let mut fresh = Failover::default();
        assert_eq!(
            fresh.choose(&s, &stale, true, now).node.as_deref(),
            Some("id-mini")
        );
    }

    #[test]
    fn a_lost_path_fails_at_once() {
        let mut f = Failover::default();
        let peers = [exit("nas", 2, true), exit("mini", 3, true)];
        let s = settings(&["nas", "mini"], WhenNone::Block);
        let now = Instant::now();
        f.choose(&s, &peers, true, now);
        assert!(
            !f.fail("id-mini", "no path", now),
            "only the node in use fails"
        );
        assert!(f.fail("id-nas", "no path", now));
        assert_eq!(
            f.choose(&s, &peers, true, now).label.as_deref(),
            Some("mini (nas failed: no path)")
        );
    }

    /// #48: `auto` would send all traffic through a device of somebody else that the user never chose: it never takes
    /// one shared in from another tailnet, unless control marked it with `suggest-exit-node`. The tailnet's own devices
    /// need no such mark, and a shared-in device the user names is used. With only such a device, the status says why
    /// none is used.
    #[test]
    fn auto_takes_a_shared_in_device_only_where_control_suggests_it() {
        let mut shared = exit("friend", 3, true);
        shared.shared_in = true;
        let now = Instant::now();
        let auto = settings(&[AUTO], WhenNone::Block);

        let mut f = Failover::default();
        let none = f.choose(&auto, std::slice::from_ref(&shared), true, now);
        assert_eq!((none.node.as_deref(), none.default_routes), (None, true));
        let label = none.label.unwrap();
        assert!(
            label.starts_with("none healthy, blocking")
                && label.contains("friend is shared from another tailnet"),
            "{label}"
        );
        let status = f.status(&auto, std::slice::from_ref(&shared), now);
        assert!(!status[0].automatic, "listed, but not auto's: {status:?}");

        let named = Failover::default().choose(
            &settings(&["friend"], WhenNone::Block),
            std::slice::from_ref(&shared),
            true,
            now,
        );
        assert_eq!(
            named.node.as_deref(),
            Some("id-friend"),
            "named, it is used"
        );

        let mut suggested = shared.clone();
        suggested.suggested = true;
        let taken = Failover::default().choose(&auto, &[suggested], true, now);
        assert_eq!(
            taken.node.as_deref(),
            Some("id-friend"),
            "control suggests it"
        );

        let own = exit("nas", 2, true);
        let taken = Failover::default().choose(&auto, &[shared, own], true, now);
        assert_eq!(
            taken.node.as_deref(),
            Some("id-nas"),
            "the tailnet's own, unmarked"
        );
    }

    #[test]
    fn none_healthy_blocks_or_goes_direct() {
        let peers = [exit("nas", 2, false)];
        let now = Instant::now();
        let block =
            Failover::default().choose(&settings(&["nas"], WhenNone::Block), &peers, true, now);
        assert_eq!((block.node, block.default_routes), (None, true));
        assert!(block.label.unwrap().starts_with("none healthy, blocking"));
        let direct =
            Failover::default().choose(&settings(&["nas"], WhenNone::Direct), &peers, true, now);
        assert_eq!((direct.node, direct.default_routes), (None, false));
        // It recovers by itself.
        let mut f = Failover::default();
        let s = settings(&["nas"], WhenNone::Block);
        assert_eq!(f.choose(&s, &peers, true, now).node, None);
        assert_eq!(
            f.choose(&s, &[exit("nas", 2, true)], true, now)
                .node
                .as_deref(),
            Some("id-nas")
        );
    }

    /// Both named nodes fail while in use: `block` keeps the default routes in the tunnel and `direct` takes them out,
    /// and the first node to answer again is used without anyone doing anything.
    #[test]
    fn both_nodes_fail_in_use_then_it_blocks_or_goes_direct_and_recovers() {
        for when in [WhenNone::Block, WhenNone::Direct] {
            let mut f = Failover::default();
            let peers = [exit("alpha", 2, true), exit("beta", 3, true)];
            let s = settings(&["alpha", "beta"], when);
            let t0 = Instant::now();
            assert_eq!(
                f.choose(&s, &peers, true, t0).node.as_deref(),
                Some("id-alpha")
            );
            fail(&mut f, "id-alpha", t0);
            assert_eq!(
                f.choose(&s, &peers, true, t0).node.as_deref(),
                Some("id-beta")
            );
            fail(&mut f, "id-beta", t0);
            let none = f.choose(&s, &peers, true, t0);
            assert_eq!(none.node, None);
            assert_eq!(none.default_routes, when == WhenNone::Block, "{when:?}");
            let label = none.label.unwrap();
            assert!(label.contains("alpha") && label.contains("beta"), "{label}");

            // Nothing is used until a backoff ends; then the first in order is tried again at once (no ping needed
            // while there is none in use), and is failed again if it still doesn't answer.
            let t1 = t0 + FIRST_BACKOFF - Duration::from_secs(1);
            assert_eq!(f.choose(&s, &peers, true, t1).node, None);
            let t2 = t0 + FIRST_BACKOFF;
            assert_eq!(
                f.choose(&s, &peers, true, t2).node.as_deref(),
                Some("id-alpha")
            );
            fail(&mut f, "id-alpha", t2);
            assert_eq!(
                f.choose(&s, &peers, true, t2).node.as_deref(),
                Some("id-beta")
            );
            assert!(!f.probed("id-beta", true, t2));
            assert_eq!(
                f.choose(&s, &peers, true, t2).node.as_deref(),
                Some("id-beta")
            );
        }
    }

    /// A node that is up for 20 s and down for 20 s, over half an hour, while the netmap calls it online throughout,
    /// as with a crashing container or a flaky uplink. The other node works. Probes every 2 s, pings once a minute,
    /// as the engine does. This Mac is never left without an exit node, the flapping one is noticed within two probe
    /// rounds each time, and it is taken back ever more rarely, so it can't cut traffic every 40 s.
    #[test]
    fn a_flapping_node_is_taken_back_ever_more_rarely() {
        let mut f = Failover::default();
        let peers = [exit("alpha", 2, true), exit("beta", 3, true)];
        let s = settings(&["alpha", "beta"], WhenNone::Block);
        let t0 = Instant::now();
        let (mut down_in_use, mut longest_down_in_use) = (0, 0);
        let mut fail_backs = Vec::new();
        let mut current = None;
        for second in 0..1800_u64 {
            let now = t0 + Duration::from_secs(second);
            let alpha_up = (second / 20) % 2 == 0;
            if second % 2 == 0 {
                match current.as_deref() {
                    Some("id-alpha") => f.probed("id-alpha", alpha_up, now),
                    Some(other) => f.probed(other, true, now),
                    None => false,
                };
            }
            if second % 60 == 0 {
                f.pinged(
                    "id-alpha",
                    alpha_up.then_some(Duration::from_millis(10)),
                    now,
                );
                f.pinged("id-beta", Some(Duration::from_millis(20)), now);
            }
            let chosen = f.choose(&s, &peers, false, now).node;
            assert!(chosen.is_some(), "no exit node at {second} s");
            if chosen.as_deref() == Some("id-alpha") && current.as_deref() == Some("id-beta") {
                fail_backs.push(second);
            }
            if chosen.as_deref() == Some("id-alpha") && !alpha_up {
                down_in_use += 1;
                longest_down_in_use = longest_down_in_use.max(down_in_use);
            } else {
                down_in_use = 0;
            }
            current = chosen;
        }
        // Two missed rounds 2 s apart, after the one that may have just passed.
        assert!(
            longest_down_in_use <= 4,
            "alpha was used while down for {longest_down_in_use} s"
        );
        // Each fail-back waits for the backoff (30 s doubling to 5 min) and a ping answered since the failure.
        let gaps: Vec<u64> = fail_backs.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(fail_backs.len() <= 8, "fail-backs at {fail_backs:?}");
        assert!(
            gaps.iter().all(|&g| g >= FAIL_BACK.as_secs()),
            "gaps {gaps:?}"
        );
        assert!(
            gaps.iter()
                .rev()
                .take(3)
                .all(|&g| g >= LONGEST_BACKOFF.as_secs()),
            "once the backoff is at its longest: gaps {gaps:?}"
        );
    }

    /// As above, with the tunnel's word, as the fork gives it while this Mac sends all the time: while alpha is dark,
    /// data goes unanswered from the start, and a new handshake waits from 15 s; while it is up, something comes from it
    /// every second. One round in 7 goes unanswered while alpha is up, as with a slow resolver. alpha is never failed
    /// while up, and never used while down for longer than two rounds.
    #[test]
    fn a_flapping_node_with_the_tunnels_word_fails_only_while_down() {
        let mut f = Failover::default();
        let peers = [exit("alpha", 2, true), exit("beta", 3, true)];
        let s = settings(&["alpha", "beta"], WhenNone::Block);
        let t0 = Instant::now();
        let (mut down_in_use, mut longest_down_in_use) = (0, 0);
        let (mut current, mut rounds, mut failed_while_up) = (None, 0_u32, Vec::new());
        for second in 0..1800_u64 {
            let now = t0 + Duration::from_secs(second);
            let alpha_up = (second / 20) % 2 == 0;
            let dark_since = t0 + Duration::from_secs(second / 20 * 20);
            let tunnel = if alpha_up {
                Tunnel {
                    last_received: Some(now),
                    ..Tunnel::default()
                }
            } else {
                Tunnel {
                    last_received: Some(dark_since - Duration::from_secs(1)),
                    unanswered_since: Some(dark_since),
                    handshake_pending_since: Some(dark_since + Duration::from_secs(15))
                        .filter(|&at| at <= now),
                    handshake_failed: None,
                }
            };
            if second % 2 == 0 {
                rounds += 1;
                let began = now - Duration::from_millis(1500);
                let failed = match current.as_deref() {
                    Some("id-alpha") => {
                        let answered = alpha_up && rounds % 7 != 0;
                        f.probed_with("id-alpha", answered, Some(tunnel), began, now)
                    }
                    Some(other) => f.probed_with(other, true, None, began, now),
                    None => false,
                };
                if failed && alpha_up {
                    failed_while_up.push(second);
                }
            }
            if second % 60 == 0 {
                f.pinged(
                    "id-alpha",
                    alpha_up.then_some(Duration::from_millis(10)),
                    now,
                );
                f.pinged("id-beta", Some(Duration::from_millis(20)), now);
            }
            let chosen = f.choose(&s, &peers, false, now).node;
            assert!(chosen.is_some(), "no exit node at {second} s");
            if chosen.as_deref() == Some("id-alpha") && !alpha_up {
                down_in_use += 1;
                longest_down_in_use = longest_down_in_use.max(down_in_use);
            } else {
                down_in_use = 0;
            }
            current = chosen;
        }
        assert!(
            failed_while_up.is_empty(),
            "failed while up at {failed_while_up:?}"
        );
        assert!(
            longest_down_in_use <= 4,
            "alpha was used while down for {longest_down_in_use} s"
        );
    }

    #[test]
    fn auto_prefers_direct_paths_and_does_not_flap() {
        let relayed = exit("alpha", 2, true);
        let mut direct = exit("beta", 3, true);
        direct.direct = true;
        let s = settings(&[AUTO], WhenNone::Block);
        let mut f = Failover::default();
        let now = Instant::now();
        let choice = f.choose(&s, &[relayed.clone(), direct.clone()], true, now);
        assert_eq!(
            choice.label.as_deref(),
            Some("beta (auto, not measured yet)")
        );
        // beta's path goes through DERP for a while: no switch while it works.
        direct.direct = false;
        let mut alpha = relayed.clone();
        alpha.direct = true;
        let later = now + Duration::from_secs(600);
        assert_eq!(
            f.choose(&s, &[alpha, direct], true, later).node.as_deref(),
            Some("id-beta")
        );
    }

    #[test]
    fn named_nodes_then_auto_for_the_rest() {
        let peers = [
            exit("nas", 2, false),
            exit("mini", 3, true),
            exit("pi", 4, true),
        ];
        let s = settings(&["nas", AUTO], WhenNone::Block);
        let choice = Failover::default().choose(&s, &peers, true, Instant::now());
        assert_eq!(choice.node.as_deref(), Some("id-mini"));
        // Not found entries are skipped; an empty list wants none.
        let s = settings(&["gone", "pi"], WhenNone::Block);
        assert_eq!(
            Failover::default()
                .choose(&s, &peers, true, Instant::now())
                .node
                .as_deref(),
            Some("id-pi")
        );
        let none = Failover::default().choose(
            &settings(&[], WhenNone::Block),
            &peers,
            true,
            Instant::now(),
        );
        assert_eq!(
            none,
            Choice {
                node: None,
                default_routes: false,
                label: None
            }
        );
    }

    /// Records pings of `node`, in milliseconds; 0 for one without an answer.
    fn pings(f: &mut Failover, node: &str, ms: &[u64]) {
        for &m in ms {
            f.pinged(
                node,
                (m > 0).then(|| Duration::from_millis(m)),
                Instant::now(),
            );
        }
    }

    fn direct(mut p: Peer) -> Peer {
        p.direct = true;
        p
    }

    #[test]
    fn scores_from_the_middle_round_trip_and_penalties() {
        let now = Instant::now();
        let mut f = Failover::default();
        let peers = [direct(exit("near", 2, true)), exit("relayed", 3, true)];
        f.choose(&settings(&[AUTO], WhenNone::Block), &peers, true, now);
        pings(&mut f, "id-near", &[30, 10, 20]);
        let score = f.score("id-near", now).unwrap();
        assert_eq!(score.round_trip, Duration::from_millis(20));
        assert_eq!(
            (score.total, score.loss_percent),
            (Duration::from_millis(20), 0)
        );
        // Through DERP, and two of five lost: 20 + 25 + 40% of 200.
        pings(&mut f, "id-relayed", &[20, 0, 20, 0, 20]);
        let score = f.score("id-relayed", now).unwrap();
        assert_eq!(
            (score.total, score.loss_percent),
            (Duration::from_millis(125), 40)
        );
        // Only the last five count; one answer is not enough.
        pings(&mut f, "id-relayed", &[0, 0, 0, 0, 90]);
        assert_eq!(f.score("id-relayed", now), None);
    }

    /// A node's DNS service through its PeerAPI (#34): one that never answered at all doesn't lose for it; one that
    /// answered before loses only after two checks in a row without the name servers; an answer takes it off again.
    #[test]
    fn a_way_out_that_was_never_known_costs_nothing() {
        let now = Instant::now();
        let mut f = Failover::default();
        let peers = [direct(exit("node", 2, true))];
        f.choose(&settings(&["other"], WhenNone::Block), &peers, true, now);
        pings(&mut f, "id-node", &[20, 20]);
        let base = f.score("id-node", now).unwrap().total;
        // The fork's own nodes, older versions, a tailnet that doesn't let this Mac ask: always nothing.
        for _ in 0..3 {
            f.way_out("id-node", Answer::Nothing);
            assert_eq!(f.score("id-node", now).unwrap().total, base);
        }
    }

    #[test]
    fn a_way_out_lost_after_an_answer_costs_the_penalty_the_second_time() {
        let now = Instant::now();
        let mut f = Failover::default();
        let peers = [direct(exit("node", 2, true))];
        f.choose(&settings(&["other"], WhenNone::Block), &peers, true, now);
        pings(&mut f, "id-node", &[20, 20]);
        let base = f.score("id-node", now).unwrap().total;
        let total = |f: &Failover| f.score("id-node", now).unwrap().total;
        f.way_out("id-node", Answer::Answered);
        assert_eq!(total(&f), base);
        // One failure, as after a network change: nothing yet.
        f.way_out("id-node", Answer::Failed);
        assert_eq!(total(&f), base, "once");
        // A check that says nothing doesn't break the row.
        f.way_out("id-node", Answer::Nothing);
        f.way_out("id-node", Answer::Failed);
        assert_eq!(total(&f), base + NO_WAY_OUT_PENALTY, "twice");
        f.way_out("id-node", Answer::Answered);
        assert_eq!(total(&f), base);
        // One failure between answers never adds up.
        for _ in 0..3 {
            f.way_out("id-node", Answer::Failed);
            f.way_out("id-node", Answer::Answered);
        }
        assert_eq!(total(&f), base);
    }

    /// A check that can't be made (no answer in time, 403, REFUSED) never counts against a node, even one that
    /// answered before.
    #[test]
    fn a_check_that_says_nothing_never_costs() {
        let now = Instant::now();
        let mut f = Failover::default();
        let peers = [direct(exit("node", 2, true))];
        f.choose(&settings(&["other"], WhenNone::Block), &peers, true, now);
        pings(&mut f, "id-node", &[20, 20]);
        let base = f.score("id-node", now).unwrap().total;
        f.way_out("id-node", Answer::Answered);
        for _ in 0..5 {
            f.way_out("id-node", Answer::Nothing);
            assert_eq!(f.score("id-node", now).unwrap().total, base);
        }
    }

    /// Each node is asked at most every [`ASK_WAY_OUT_EVERY`], not at every round of pings.
    #[test]
    fn a_way_out_is_asked_rarely() {
        // How often the pings run.
        const PING_ROUND: Duration = Duration::from_secs(60);
        let now = Instant::now();
        let mut f = Failover::default();
        assert!(f.way_out_due("id-node", now));
        assert!(!f.way_out_due("id-node", now + PING_ROUND));
        assert!(f.way_out_due("id-other", now + PING_ROUND));
        assert!(!f.way_out_due("id-node", now + ASK_WAY_OUT_EVERY - PING_ROUND));
        assert!(f.way_out_due("id-node", now + ASK_WAY_OUT_EVERY));
    }

    #[test]
    fn only_a_changed_way_out_answer_is_news() {
        let mut f = Failover::default();
        assert!(f.way_out("id-node", Answer::Nothing));
        assert!(!f.way_out("id-node", Answer::Nothing));
        assert!(f.way_out("id-node", Answer::Answered));
        assert!(!f.way_out("id-node", Answer::Answered));
        assert!(f.way_out("id-node", Answer::Failed));
    }

    /// A node penalised for its way out, then taken anyway (the only one online), works well through itself: it
    /// keeps its own score, so `auto` doesn't leave it for a worse node after the hold. An answer that arrives for it
    /// once it is in use (asked before) is dropped.
    #[test]
    fn the_node_in_use_is_judged_by_its_probes_not_its_old_way_out() {
        let s = settings(&[AUTO], WhenNone::Block);
        let t0 = Instant::now();
        let mut peers = [
            direct(exit("alpha", 2, true)),
            direct(exit("beta", 3, false)),
        ];
        let mut f = Failover::default();
        pings(&mut f, "id-alpha", &[60; SAMPLES]);
        let before = f.score("id-alpha", t0).unwrap().total;
        f.way_out("id-alpha", Answer::Failed);
        assert_eq!(
            f.score("id-alpha", t0).unwrap().total,
            before + NO_WAY_OUT_PENALTY
        );
        f.choose(&s, &peers, true, t0);
        assert_eq!(f.current(), Some("id-alpha"));
        assert_eq!(
            f.score("id-alpha", t0).unwrap().total,
            Duration::from_millis(60)
        );
        // Asked while it was not in use, answered now.
        f.way_out("id-alpha", Answer::Failed);
        f.way_out("id-alpha", Answer::Failed);
        assert_eq!(
            f.score("id-alpha", t0).unwrap().total,
            Duration::from_millis(60)
        );
        // beta comes online, worse than alpha: alpha stays for an hour.
        peers[1].online = true;
        pings(&mut f, "id-beta", &[90; SAMPLES]);
        let changes = run(&mut f, &s, &peers, |_| true, t0, Duration::from_secs(3600));
        assert!(changes.is_empty(), "{changes:?}");
    }

    #[test]
    fn a_first_servfail_costs_the_penalty_at_once() {
        let now = Instant::now();
        let mut f = Failover::default();
        let peers = [direct(exit("node", 2, true))];
        f.choose(&settings(&["other"], WhenNone::Block), &peers, true, now);
        pings(&mut f, "id-node", &[20, 20]);
        let base = f.score("id-node", now).unwrap().total;
        // Even as its first answer.
        f.way_out("id-node", Answer::Failed);
        assert_eq!(
            f.score("id-node", now).unwrap().total,
            base + NO_WAY_OUT_PENALTY
        );
    }

    /// The node in use answered a round of probes, at `at`.
    fn worked(f: &mut Failover, at: Instant) {
        assert!(!f.probed_with("id-nas", true, None, at, at));
    }

    /// nas in use, named first; mini named second.
    fn nas_in_use() -> (Failover, Wanted<'static>, [Peer; 2], Instant) {
        let mut f = Failover::default();
        let peers = [exit("nas", 2, true), exit("mini", 3, true)];
        let s = settings(&["nas", "mini"], WhenNone::Block);
        let t0 = Instant::now();
        f.choose(&s, &peers, true, t0);
        assert_eq!(f.current(), Some("id-nas"));
        (f, s, peers, t0)
    }

    /// A node just taken whose first handshake isn't answered yet, as at a start while the path is still found: it is
    /// not failed, by the tunnel's word or by rounds, until that handshake has waited [`FIRST_HANDSHAKE`], or the
    /// handshake gave up.
    #[test]
    fn a_first_handshake_gets_its_time_before_a_node_just_taken_fails() {
        let (mut f, s, peers, t0) = nas_in_use();
        let waits = Tunnel {
            handshake_pending_since: Some(t0),
            ..Tunnel::default()
        };
        let mut now = t0 + Duration::from_millis(2500);
        while now < t0 + FIRST_HANDSHAKE {
            let began = now - Duration::from_millis(1500);
            assert!(
                !f.probed_with("id-nas", false, Some(waits), began, now),
                "failed {:?} in",
                now - t0
            );
            now += Duration::from_secs(1);
        }
        // Past it, the tunnel's word fails it at the next round.
        let now = t0 + FIRST_HANDSHAKE;
        assert!(f.probed_with(
            "id-nas",
            false,
            Some(waits),
            now - Duration::from_secs(2),
            now
        ));
        assert_eq!(
            f.choose(&s, &peers, true, now).node.as_deref(),
            Some("id-mini")
        );

        // A handshake that gave up fails it at once.
        let (mut f, _, _, t0) = nas_in_use();
        let gave_up = Tunnel {
            handshake_failed: Some(t0),
            ..waits
        };
        let now = t0 + Duration::from_secs(3);
        assert!(f.probed_with("id-nas", false, Some(gave_up), t0, now));

        // Heard from since it was taken, though a handshake still shows as waiting: the rounds count again.
        let (mut f, _, _, t0) = nas_in_use();
        let heard = Tunnel {
            last_received: Some(t0 + Duration::from_secs(1)),
            ..waits
        };
        let now = t0 + Duration::from_secs(6);
        assert!(f.probed_with(
            "id-nas",
            false,
            Some(heard),
            now - Duration::from_secs(2),
            now
        ));

        // Once it has answered in use, a waiting handshake counts after HANDSHAKE_COUNTS again.
        let (mut f, _, _, t0) = nas_in_use();
        assert!(!f.probed_with("id-nas", true, Some(Tunnel::default()), t0, t0));
        let now = t0 + Duration::from_secs(30);
        let later = Tunnel {
            handshake_pending_since: Some(now - HANDSHAKE_COUNTS),
            ..Tunnel::default()
        };
        assert!(f.probed_with(
            "id-nas",
            false,
            Some(later),
            now - Duration::from_secs(2),
            now
        ));
    }

    #[test]
    fn the_tunnel_saying_the_node_is_gone_fails_it_at_the_first_unanswered_round() {
        let t = Instant::now() + Duration::from_secs(60);
        let cases = [
            (
                Tunnel {
                    handshake_failed: Some(t),
                    ..Tunnel::default()
                },
                t,
                "the handshake through it gave up",
            ),
            (
                Tunnel {
                    handshake_pending_since: Some(t),
                    ..Tunnel::default()
                },
                t + HANDSHAKE_COUNTS,
                "no handshake answer through it",
            ),
            (
                Tunnel {
                    unanswered_since: Some(t),
                    ..Tunnel::default()
                },
                t + UNANSWERED_COUNTS,
                "nothing back while sending",
            ),
        ];
        for (tunnel, now, why) in cases {
            let (mut f, s, peers, t0) = nas_in_use();
            worked(&mut f, t0);
            let began = now - Duration::from_secs(2);
            assert!(
                f.probed_with("id-nas", false, Some(tunnel), began, now),
                "{why}"
            );
            let choice = f.choose(&s, &peers, true, now);
            assert_eq!(choice.node.as_deref(), Some("id-mini"), "{why}");
            assert_eq!(choice.label.unwrap(), format!("mini (nas failed: {why})"));
        }
    }

    #[test]
    fn a_tunnel_that_waits_less_than_it_counts_leaves_it_to_the_second_round() {
        let t = Instant::now() + Duration::from_secs(60);
        let soon = Duration::from_secs(1);
        let cases = [
            (
                Tunnel {
                    handshake_pending_since: Some(t),
                    ..Tunnel::default()
                },
                t + HANDSHAKE_COUNTS - soon,
            ),
            // WireGuard's keepalive comes after 10 s of one-way traffic: 12 s says nothing yet.
            (
                Tunnel {
                    unanswered_since: Some(t),
                    ..Tunnel::default()
                },
                t + UNANSWERED_COUNTS - soon,
            ),
        ];
        for (tunnel, now) in cases {
            let (mut f, _, _, t0) = nas_in_use();
            worked(&mut f, t0);
            let began = now - Duration::from_secs(2);
            assert!(!f.probed_with("id-nas", false, Some(tunnel), began, now));
            assert!(f.probed_with("id-nas", false, Some(tunnel), began, now));
        }
    }

    /// Something came from the node during the round: the tunnel's word doesn't fail it at once, even when it waits for
    /// a handshake; the second round decides, as without it. Heard only before the round says nothing of it.
    #[test]
    fn a_node_heard_from_in_the_round_is_left_to_the_second_round() {
        let now = Instant::now() + Duration::from_secs(60);
        let began = now - Duration::from_secs(2);
        for last in [
            began + Duration::from_millis(500),
            began - Duration::from_millis(1),
        ] {
            let (mut f, _, _, t0) = nas_in_use();
            worked(&mut f, t0);
            let tunnel = Tunnel {
                last_received: Some(last),
                handshake_pending_since: Some(now - HANDSHAKE_COUNTS * 2),
                ..Tunnel::default()
            };
            let heard = last >= began;
            assert_eq!(
                f.probed_with("id-nas", false, Some(tunnel), began, now),
                !heard
            );
            if heard {
                assert!(f.probed_with("id-nas", false, Some(tunnel), began, now));
            }
        }
    }

    /// alpha and beta, direct, of `auto`, with homes in regions 1 and 2, which this Mac reaches in 40 and 10 ms.
    fn two_regions() -> (Failover, Wanted<'static>, [Peer; 2]) {
        let mut alpha = direct(exit("alpha", 2, true));
        alpha.home_region = Some(1);
        let mut beta = direct(exit("beta", 3, true));
        beta.home_region = Some(2);
        let mut f = Failover::default();
        f.note_regions(regions(&[(1, "far", 40), (2, "near", 10)], None));
        (f, settings(&[AUTO], WhenNone::Block), [alpha, beta])
    }

    fn regions(list: &[(u32, &str, u64)], home: Option<u32>) -> Regions {
        Regions {
            latency: list
                .iter()
                .map(|&(id, code, ms)| (id, (code.to_owned(), Duration::from_millis(ms))))
                .collect(),
            home,
        }
    }

    #[test]
    fn among_equal_scores_the_nearer_region_is_chosen_and_said() {
        let (mut f, s, peers) = two_regions();
        // 50 and 54 ms: within 5 ms.
        pings(&mut f, "id-alpha", &[50; SAMPLES]);
        pings(&mut f, "id-beta", &[54; SAMPLES]);
        let choice = f.choose(&s, &peers, true, Instant::now());
        assert_eq!(choice.node.as_deref(), Some("id-beta"));
        assert_eq!(
            choice.label.as_deref(),
            Some("beta (auto, 54 ms, tied with alpha; nearer region near)")
        );
        // Outside the band, the score decides: 50 against 56.
        let (mut f, s, peers) = two_regions();
        pings(&mut f, "id-alpha", &[50; SAMPLES]);
        pings(&mut f, "id-beta", &[56; SAMPLES]);
        let choice = f.choose(&s, &peers, true, Instant::now());
        assert_eq!(choice.node.as_deref(), Some("id-alpha"));
        assert_eq!(choice.label.as_deref(), Some("alpha (auto, best: 50 ms)"));
    }

    /// alpha is in use, in the farther region. beta's score swaps places with alpha's inside the band, for 30 min with
    /// quiet traffic: alpha stays. A tie never counts as a gain.
    #[test]
    fn the_node_in_use_keeps_its_place_among_equals() {
        let (mut f, s, peers) = two_regions();
        // The regions aren't known yet when alpha is chosen.
        f.note_regions(Regions::default());
        pings(&mut f, "id-alpha", &[50; SAMPLES]);
        pings(&mut f, "id-beta", &[53; SAMPLES]);
        let t0 = Instant::now();
        f.choose(&s, &peers, true, t0);
        assert_eq!(f.current(), Some("id-alpha"));
        f.note_regions(regions(&[(1, "far", 40), (2, "near", 10)], None));
        let mut changes = Vec::new();
        for round in 0..6 {
            let (a, b) = if round % 2 == 0 { (53, 50) } else { (50, 53) };
            pings(&mut f, "id-alpha", &[a; SAMPLES]);
            pings(&mut f, "id-beta", &[b; SAMPLES]);
            let from = t0 + Duration::from_secs(300 * round);
            changes.extend(run(
                &mut f,
                &s,
                &peers,
                |_| true,
                from,
                Duration::from_secs(295),
            ));
        }
        assert!(changes.is_empty(), "{changes:?}");
    }

    /// The node in use, in the nearer region, becomes clearly worse for long enough: auto moves as it always did.
    #[test]
    fn a_node_in_use_clearly_worse_is_left_whatever_its_region() {
        let (mut f, s, peers) = two_regions();
        f.note_regions(regions(&[(1, "near", 10), (2, "far", 40)], None));
        pings(&mut f, "id-alpha", &[50; SAMPLES]);
        pings(&mut f, "id-beta", &[52; SAMPLES]);
        let t0 = Instant::now();
        f.choose(&s, &peers, true, t0);
        assert_eq!(f.current(), Some("id-alpha"));
        pings(&mut f, "id-alpha", &[120; SAMPLES]);
        let changes = run(&mut f, &s, &peers, |_| true, t0, Duration::from_secs(3600));
        assert_eq!(changes, [(SWITCH_HOLD.as_secs(), "id-beta".to_owned())]);
    }

    /// Among equals a node without a known region (none in the netmap, or one missing from the report) comes after
    /// those with one, and is still a candidate; with equal regions this Mac's home region goes first.
    #[test]
    fn a_node_without_a_region_comes_last_among_equals_and_home_breaks_a_tie() {
        let (mut f, s, mut peers) = two_regions();
        peers[1].home_region = Some(9);
        pings(&mut f, "id-alpha", &[50; SAMPLES]);
        pings(&mut f, "id-beta", &[50; SAMPLES]);
        let now = Instant::now();
        assert_eq!(
            f.choose(&s, &peers, true, now).node.as_deref(),
            Some("id-alpha")
        );
        assert_eq!(f.status(&s, &peers, now).len(), 2);
        // The same latency to both regions: this Mac's home region goes first, whatever the names.
        let (mut f, s, peers) = two_regions();
        f.note_regions(regions(&[(1, "one", 20), (2, "two", 20)], Some(2)));
        pings(&mut f, "id-alpha", &[50; SAMPLES]);
        pings(&mut f, "id-beta", &[50; SAMPLES]);
        assert_eq!(
            f.choose(&s, &peers, true, now).node.as_deref(),
            Some("id-beta")
        );
    }

    /// The unmeasured: those with a direct path first, then the nearer region, then by name.
    #[test]
    fn the_unmeasured_go_direct_first_then_by_region_then_by_name() {
        let (mut f, s, [alpha, beta]) = two_regions();
        let mut relayed = exit("aardvark", 4, true);
        relayed.home_region = Some(2);
        let mut zulu = direct(exit("zulu", 5, true));
        zulu.home_region = Some(2);
        let peers = [alpha, beta, relayed, zulu];
        let now = Instant::now();
        f.choose(&s, &peers, true, now);
        let order: Vec<String> = f
            .status(&s, &peers, now)
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(order, ["beta", "zulu", "alpha", "aardvark"]);
    }

    #[test]
    fn auto_takes_the_best_score_and_names_keep_their_order() {
        let now = Instant::now();
        let peers = [
            direct(exit("alpha", 2, true)),
            direct(exit("beta", 3, true)),
            direct(exit("gamma", 4, true)),
        ];
        let mut f = Failover::default();
        f.choose(&settings(&[AUTO], WhenNone::Block), &peers, true, now);
        pings(&mut f, "id-alpha", &[80, 80]);
        pings(&mut f, "id-beta", &[15, 15]);
        pings(&mut f, "id-gamma", &[40, 40]);
        let mut fresh = Failover {
            nodes: std::mem::take(&mut f.nodes),
            ..Failover::default()
        };
        let choice = fresh.choose(&settings(&[AUTO], WhenNone::Block), &peers, true, now);
        assert_eq!(choice.label.as_deref(), Some("beta (auto, best: 15 ms)"));
        // A named node is first however it scores; auto is the best of the rest.
        let s = settings(&["alpha", AUTO], WhenNone::Block);
        let order: Vec<(String, bool)> = fresh
            .status(&s, &peers, now)
            .into_iter()
            .map(|c| (c.name, c.automatic))
            .collect();
        assert_eq!(
            order,
            [
                ("alpha".to_owned(), false),
                ("beta".to_owned(), true),
                ("gamma".to_owned(), true)
            ]
        );
        let mut named = Failover {
            nodes: std::mem::take(&mut fresh.nodes),
            ..Failover::default()
        };
        assert_eq!(
            named.choose(&s, &peers, true, now).node.as_deref(),
            Some("id-alpha")
        );
    }

    #[test]
    fn auto_settles_on_the_best_once_measured() {
        let t0 = Instant::now();
        let peers = [
            direct(exit("alpha", 2, true)),
            direct(exit("beta", 3, true)),
        ];
        let s = settings(&[AUTO], WhenNone::Block);
        let mut f = Failover::default();
        let first = f.choose(&s, &peers, true, t0);
        assert_eq!(
            first.label.as_deref(),
            Some("alpha (auto, not measured yet)")
        );
        pings(&mut f, "id-alpha", &[50, 50]);
        pings(&mut f, "id-beta", &[45, 45]);
        // Not while traffic is busy...
        assert_eq!(
            f.choose(&s, &peers, false, t0).node.as_deref(),
            Some("id-alpha")
        );
        // ...then at once, even for a small gain.
        let choice = f.choose(&s, &peers, true, t0 + Duration::from_secs(5));
        assert_eq!(
            choice.label.as_deref(),
            Some("beta (auto, 45 ms against alpha's 50 ms)")
        );
        // Settled: alpha is now only a little better, which is not enough.
        pings(&mut f, "id-alpha", &[40, 40, 40]);
        let later = t0 + SWITCH_HOLD + SWITCH_SUSTAINED * 2;
        assert_eq!(
            f.choose(&s, &peers, true, later).node.as_deref(),
            Some("id-beta")
        );
    }

    /// Runs `choose` every 5 s from `from` for `span`, and returns when the node in use changed.
    fn run(
        f: &mut Failover,
        s: &Wanted,
        peers: &[Peer],
        quiet: impl Fn(Duration) -> bool,
        from: Instant,
        span: Duration,
    ) -> Vec<(u64, String)> {
        let mut changes = Vec::new();
        let mut last = f.current().map(str::to_owned);
        let mut t = Duration::ZERO;
        while t <= span {
            let node = f.choose(s, peers, quiet(t), from + t).node;
            if node != last {
                changes.push((t.as_secs(), node.clone().unwrap_or_default()));
                last = node;
            }
            t += Duration::from_secs(5);
        }
        changes
    }

    /// alpha at 60 ms in use, measured; beta then measures `beta` ms.
    fn settled(beta: u64) -> (Failover, Instant, [Peer; 2]) {
        let t0 = Instant::now();
        let peers = [
            direct(exit("alpha", 2, true)),
            direct(exit("beta", 3, true)),
        ];
        let mut f = Failover::default();
        pings(&mut f, "id-alpha", &[60, 60, 60, 60, 60]);
        pings(&mut f, "id-beta", &[90, 90]);
        f.choose(&settings(&[AUTO], WhenNone::Block), &peers, true, t0);
        assert_eq!(f.current(), Some("id-alpha"));
        pings(&mut f, "id-beta", &[beta; SAMPLES]);
        (f, t0, peers)
    }

    #[test]
    fn auto_moves_only_when_clearly_better_for_long_enough_and_quiet() {
        let s = settings(&[AUTO], WhenNone::Block);
        let hour = Duration::from_secs(3600);
        // 50 against 60 ms: 10 ms and 17% better, not clearly.
        let (mut f, t0, peers) = settled(50);
        assert!(run(&mut f, &s, &peers, |_| true, t0, hour).is_empty());
        // 45 against 60 ms: 25% better, where 30% is needed.
        let (mut f, t0, peers) = settled(45);
        assert!(run(&mut f, &s, &peers, |_| true, t0, hour).is_empty());
        // 30 against 60 ms: clearly. Moves after the hold of 10 min, as beta was better from the start.
        let (mut f, t0, peers) = settled(30);
        let changes = run(&mut f, &s, &peers, |_| true, t0, hour);
        assert_eq!(changes, [(SWITCH_HOLD.as_secs(), "id-beta".to_owned())]);
        // Busy until 20 min: waits for quiet.
        let (mut f, t0, peers) = settled(30);
        let changes = run(
            &mut f,
            &s,
            &peers,
            |t| t >= Duration::from_secs(1200),
            t0,
            hour,
        );
        assert_eq!(changes, [(1200, "id-beta".to_owned())]);
        // Never: stays.
        let never = Wanted {
            auto_switch: AutoSwitch::Never,
            ..s
        };
        let (mut f, t0, peers) = settled(30);
        assert!(run(&mut f, &never, &peers, |_| true, t0, hour).is_empty());
    }

    #[test]
    fn a_brief_better_score_does_not_move_auto() {
        let s = settings(&[AUTO], WhenNone::Block);
        let (mut f, t0, peers) = settled(90);
        // beta is clearly better for 2 min at a time, then worse again, over and over: never 3 min.
        let mut t = SWITCH_HOLD;
        let mut changes = Vec::new();
        for round in 0..10 {
            let beta = if round % 2 == 0 { 30 } else { 90 };
            pings(&mut f, "id-beta", &[beta; SAMPLES]);
            changes.extend(run(
                &mut f,
                &s,
                &peers,
                |_| true,
                t0 + t,
                Duration::from_secs(120),
            ));
            t += Duration::from_secs(125);
        }
        assert!(changes.is_empty(), "{changes:?}");
    }

    #[test]
    fn status_lists_each_candidate_with_its_score() {
        let now = Instant::now();
        let peers = [direct(exit("alpha", 2, true)), exit("beta", 3, true)];
        let s = settings(&[AUTO], WhenNone::Block);
        let mut f = Failover::default();
        f.choose(&s, &peers, true, now);
        pings(&mut f, "id-beta", &[10, 10, 0, 10]);
        let status = f.status(&s, &peers, now);
        assert_eq!(status[0].name, "beta");
        assert_eq!(status[0].score_ms, Some(10 + 25 + 50));
        assert_eq!(
            (
                status[0].round_trip_ms,
                status[0].loss_percent,
                status[0].direct
            ),
            (Some(10), 25, false)
        );
        assert_eq!(
            (status[1].name.as_str(), status[1].score_ms),
            ("alpha", None)
        );
    }

    #[test]
    fn a_node_that_pings_well_but_does_not_forward_is_not_taken_again_and_again() {
        let s = settings(&[AUTO], WhenNone::Block);
        let peers = [direct(exit("kvm", 2, true)), direct(exit("nas", 3, true))];
        let mut f = Failover::default();
        pings(&mut f, "id-kvm", &[5; SAMPLES]);
        pings(&mut f, "id-nas", &[40; SAMPLES]);
        let t0 = Instant::now();
        // kvm pings best, so auto takes it, and each time the probes through it fail at once.
        let mut taken = Vec::new();
        let mut t = Duration::ZERO;
        while t <= Duration::from_secs(4 * 3600) {
            let now = t0 + t;
            if f.choose(&s, &peers, true, now).node.as_deref() == Some("id-kvm") {
                taken.push(t.as_secs() / 60);
                fail(&mut f, "id-kvm", now);
            }
            t += Duration::from_secs(5);
        }
        // Taken again when its penalty of 10, 20, 40, 80 min has passed and it has been clearly
        // better for 3 min: 5 times in 4 hours, not every 13 min.
        assert_eq!(taken, [0, 13, 36, 79, 162], "minutes");
    }
}
