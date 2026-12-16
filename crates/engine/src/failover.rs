//! Which exit node is used, from the user's ordered list, and when to change it: ADR 0007.
//!
//! Pure: it is told the peers, the results of the probes through the node in use, and the time.

use std::{collections::HashMap, time::Duration};

use taillight_core::settings::{AUTO, Settings, WhenNoExitNode};
use tokio::time::Instant;

use crate::plan::{Peer, find_exit_node};

/// Missed probes in a row after which the node in use has failed.
pub const FAILED_AFTER: u32 = 2;
/// How long a failed node is left alone the first time; it doubles each time it fails again.
pub const FIRST_BACKOFF: Duration = Duration::from_secs(30);
/// The longest a failed node is left alone.
pub const LONGEST_BACKOFF: Duration = Duration::from_secs(300);
/// How long a node earlier in the list must have been online before it is used again.
pub const FAIL_BACK: Duration = Duration::from_secs(60);
/// How long a node must work in use before its backoff starts again from [`FIRST_BACKOFF`].
pub const FORGIVEN_AFTER: Duration = Duration::from_secs(300);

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

#[derive(Debug, Default)]
struct Node {
    /// Its name, for status.
    name: String,
    /// Since when the netmap has said it is online, without a break.
    online_since: Option<Instant>,
    /// Probes missed in a row while it was in use.
    missed: u32,
    /// Until when it is left alone after failing.
    failed_until: Option<Instant>,
    /// Why it failed last, for status.
    failure: Option<String>,
    /// How long it is left alone the next time it fails.
    backoff: Option<Duration>,
}

/// The state of the choice between exit nodes.
#[derive(Debug, Default)]
pub struct Failover {
    nodes: HashMap<String, Node>,
    /// The node in use, and since when.
    current: Option<(String, Instant)>,
    /// Why the node in use was chosen.
    reason: String,
}

/// A candidate: a peer that offers itself, and whether the user named it (rather than `auto`).
struct Candidate<'a> {
    peer: &'a Peer,
    named: bool,
}

impl Failover {
    /// The node in use, if any.
    pub fn current(&self) -> Option<&str> {
        self.current.as_ref().map(|(id, _)| id.as_str())
    }

    /// Notes a round of probes of the node in use. Returns whether that node has now failed, so the
    /// choice must be made again: after [`FAILED_AFTER`] rounds in a row without an answer.
    pub fn probed(&mut self, node: &str, answered: bool, now: Instant) -> bool {
        let Some(since) = self.current_since(node) else {
            return false;
        };
        let state = self.nodes.entry(node.to_owned()).or_default();
        if answered {
            state.missed = 0;
            if now.duration_since(since) >= FORGIVEN_AFTER {
                state.backoff = None;
            }
            return false;
        }
        state.missed += 1;
        state.missed >= FAILED_AFTER && self.fail(node, "no reply through it", now)
    }

    /// Fails the node in use at once, such as when its path is lost. Returns whether it was in use.
    pub fn fail(&mut self, node: &str, why: &str, now: Instant) -> bool {
        if self.current_since(node).is_none() {
            return false;
        }
        let state = self.nodes.entry(node.to_owned()).or_default();
        let backoff = state.backoff.unwrap_or(FIRST_BACKOFF);
        state.failed_until = Some(now + backoff);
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

    /// Chooses the exit node for these settings and peers.
    pub fn choose(&mut self, settings: &Settings, peers: &[Peer], now: Instant) -> Choice {
        self.note_online(peers, now);
        if !settings.wants_exit_node() {
            self.current = None;
            return Choice {
                node: None,
                default_routes: false,
                label: None,
            };
        }
        let candidates = candidates(settings, peers);
        let usable = |c: &Candidate| self.usable(&c.peer.device.id, c.peer.device.online, now);

        // The node in use stays until its probes fail, even if the netmap says it is offline: the
        // netmap can be stale while control or DERP is down and the node still forwards.
        let current = self
            .current
            .as_ref()
            .and_then(|(id, _)| candidates.iter().position(|c| &c.peer.device.id == id));
        let earlier_ready = |end: usize| {
            candidates[..end].iter().position(|c| {
                c.named
                    && usable(c)
                    && self
                        .nodes
                        .get(&c.peer.device.id)
                        .and_then(|n| n.online_since)
                        .is_some_and(|since| now.duration_since(since) >= FAIL_BACK)
            })
        };
        let reason = |i: usize| {
            let failures = self.failures(now);
            if !failures.is_empty() {
                failures
            } else if !candidates[i].named {
                "auto".to_owned()
            } else if i == 0 {
                "first choice".to_owned()
            } else {
                format!("choice {}", i + 1)
            }
        };
        let pick = match current {
            Some(i) => match earlier_ready(i) {
                Some(better) => Some((better, reason(better))),
                None => Some((i, self.reason.clone())),
            },
            None => candidates.iter().position(usable).map(|i| (i, reason(i))),
        };

        match pick {
            Some((i, reason)) => {
                let id = candidates[i].peer.device.id.clone();
                if self.current.as_ref().map(|(c, _)| c) != Some(&id) {
                    if let Some(state) = self.nodes.get_mut(&id) {
                        state.missed = 0;
                    }
                    tracing::info!(node = %candidates[i].peer.device.name, %reason, "exit node");
                    self.current = Some((id.clone(), now));
                    self.reason = reason.clone();
                }
                Choice {
                    node: Some(id),
                    default_routes: true,
                    label: Some(label(&candidates[i].peer.device.name, &self.reason)),
                }
            }
            None => {
                if self.current.take().is_some() {
                    tracing::warn!("no exit node is healthy");
                }
                let blocking = settings.when_no_exit_node == WhenNoExitNode::Block;
                let what = if blocking { "blocking" } else { "going direct" };
                let missing = settings
                    .exit_nodes
                    .iter()
                    .filter(|n| n.as_str() != AUTO && find_exit_node(peers, n).is_none())
                    .map(|n| format!("{n} not found"));
                let failures = self.failures(now);
                let reasons: Vec<String> = missing
                    .chain((!failures.is_empty()).then_some(failures))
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

    /// Whether a node may be used now: online, and not being left alone after failing.
    fn usable(&self, id: &str, online: bool, now: Instant) -> bool {
        let failed = self
            .nodes
            .get(id)
            .and_then(|n| n.failed_until)
            .is_some_and(|until| now < until);
        online && !failed
    }

    fn note_online(&mut self, peers: &[Peer], now: Instant) {
        for peer in peers.iter().filter(|p| p.device.exit_node_option) {
            let state = self.nodes.entry(peer.device.id.clone()).or_default();
            state.name.clone_from(&peer.device.name);
            if !peer.device.online {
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
}

/// The candidates in the order they are tried: the named ones as listed (those not found are left
/// out), and for `auto` the other peers that offer themselves, direct paths first, then by name.
fn candidates<'a>(settings: &Settings, peers: &'a [Peer]) -> Vec<Candidate<'a>> {
    let named: Vec<&Peer> = settings
        .exit_nodes
        .iter()
        .filter(|entry| entry.as_str() != AUTO)
        .filter_map(|entry| find_exit_node(peers, entry))
        .collect();
    let mut out = Vec::new();
    for entry in &settings.exit_nodes {
        if entry == AUTO {
            let mut rest: Vec<&Peer> = peers
                .iter()
                .filter(|p| p.device.exit_node_option)
                .filter(|p| !named.iter().any(|n| n.device.id == p.device.id))
                .collect();
            rest.sort_by_key(|p| (p.device.cur_addr.is_empty(), p.device.name.to_lowercase()));
            out.extend(
                rest.into_iter()
                    .map(|peer| Candidate { peer, named: false }),
            );
        } else if let Some(peer) = find_exit_node(peers, entry)
            && !out
                .iter()
                .any(|c: &Candidate| c.peer.device.id == peer.device.id)
        {
            out.push(Candidate { peer, named: true });
        }
    }
    out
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
    use crate::plan::tests::peer;

    fn settings(list: &[&str], when: WhenNoExitNode) -> Settings {
        Settings {
            exit_nodes: list.iter().map(|s| s.to_string()).collect(),
            when_no_exit_node: when,
            ..Settings::defaults()
        }
    }

    fn exit(name: &str, last: u8, online: bool) -> Peer {
        let mut p = peer(name, last, true, &[]);
        p.device.online = online;
        p
    }

    fn fail(f: &mut Failover, id: &str, now: Instant) {
        for _ in 0..FAILED_AFTER {
            f.probed(id, false, now);
        }
    }

    #[test]
    fn the_first_healthy_node_in_order() {
        let mut f = Failover::default();
        let peers = [exit("nas", 2, true), exit("mini", 3, true)];
        let s = settings(&["mini", "nas"], WhenNoExitNode::Block);
        let choice = f.choose(&s, &peers, Instant::now());
        assert_eq!(choice.node.as_deref(), Some("id-mini"));
        assert_eq!(choice.label.as_deref(), Some("mini (first choice)"));
        assert!(choice.default_routes);
    }

    #[test]
    fn fail_over_in_place_then_fail_back() {
        let mut f = Failover::default();
        let peers = [exit("nas", 2, true), exit("mini", 3, true)];
        let s = settings(&["nas", "mini"], WhenNoExitNode::Block);
        let t0 = Instant::now();
        assert_eq!(f.choose(&s, &peers, t0).node.as_deref(), Some("id-nas"));

        // One lost probe is not a failure.
        assert!(!f.probed("id-nas", false, t0));
        assert!(!f.probed("id-nas", true, t0));
        assert_eq!(f.choose(&s, &peers, t0).node.as_deref(), Some("id-nas"));

        fail(&mut f, "id-nas", t0);
        let choice = f.choose(&s, &peers, t0);
        assert_eq!(choice.node.as_deref(), Some("id-mini"));
        assert_eq!(
            choice.label.as_deref(),
            Some("mini (nas failed: no reply through it)")
        );

        // Left alone during its backoff, then used again once it has been online long enough.
        let t1 = t0 + FIRST_BACKOFF - Duration::from_secs(1);
        assert_eq!(f.choose(&s, &peers, t1).node.as_deref(), Some("id-mini"));
        let t2 = t0 + FIRST_BACKOFF.max(FAIL_BACK);
        let choice = f.choose(&s, &peers, t2);
        assert_eq!(choice.node.as_deref(), Some("id-nas"));
        assert_eq!(choice.label.as_deref(), Some("nas (first choice)"));
    }

    #[test]
    fn a_node_that_fails_again_waits_longer() {
        let mut f = Failover::default();
        let peers = [exit("nas", 2, true), exit("mini", 3, true)];
        let s = settings(&["nas", "mini"], WhenNoExitNode::Block);
        let mut now = Instant::now();
        let mut waits = Vec::new();
        for _ in 0..5 {
            assert_eq!(f.choose(&s, &peers, now).node.as_deref(), Some("id-nas"));
            fail(&mut f, "id-nas", now);
            let failed = now;
            while f.choose(&s, &peers, now).node.as_deref() != Some("id-nas") {
                now += Duration::from_secs(1);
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
        let s = settings(&["nas", "mini"], WhenNoExitNode::Block);
        let now = Instant::now();
        f.choose(&s, &[exit("nas", 2, true), exit("mini", 3, true)], now);
        // Control says nas went offline, but its probes still answer.
        let stale = [exit("nas", 2, false), exit("mini", 3, true)];
        f.probed("id-nas", true, now);
        assert_eq!(f.choose(&s, &stale, now).node.as_deref(), Some("id-nas"));
        // An offline node is not chosen when it is not in use.
        let mut fresh = Failover::default();
        assert_eq!(
            fresh.choose(&s, &stale, now).node.as_deref(),
            Some("id-mini")
        );
    }

    #[test]
    fn a_lost_path_fails_at_once() {
        let mut f = Failover::default();
        let peers = [exit("nas", 2, true), exit("mini", 3, true)];
        let s = settings(&["nas", "mini"], WhenNoExitNode::Block);
        let now = Instant::now();
        f.choose(&s, &peers, now);
        assert!(
            !f.fail("id-mini", "no path", now),
            "only the node in use fails"
        );
        assert!(f.fail("id-nas", "no path", now));
        assert_eq!(
            f.choose(&s, &peers, now).label.as_deref(),
            Some("mini (nas failed: no path)")
        );
    }

    #[test]
    fn none_healthy_blocks_or_goes_direct() {
        let peers = [exit("nas", 2, false)];
        let now = Instant::now();
        let block =
            Failover::default().choose(&settings(&["nas"], WhenNoExitNode::Block), &peers, now);
        assert_eq!((block.node, block.default_routes), (None, true));
        assert!(block.label.unwrap().starts_with("none healthy, blocking"));
        let direct =
            Failover::default().choose(&settings(&["nas"], WhenNoExitNode::Direct), &peers, now);
        assert_eq!((direct.node, direct.default_routes), (None, false));
        // It recovers by itself.
        let mut f = Failover::default();
        let s = settings(&["nas"], WhenNoExitNode::Block);
        assert_eq!(f.choose(&s, &peers, now).node, None);
        assert_eq!(
            f.choose(&s, &[exit("nas", 2, true)], now).node.as_deref(),
            Some("id-nas")
        );
    }

    #[test]
    fn auto_prefers_direct_paths_and_does_not_flap() {
        let mut relayed = exit("alpha", 2, true);
        relayed.device.relay = "nyc".into();
        let mut direct = exit("beta", 3, true);
        direct.device.cur_addr = "192.0.2.3:41641".into();
        let s = settings(&[AUTO], WhenNoExitNode::Block);
        let mut f = Failover::default();
        let now = Instant::now();
        let choice = f.choose(&s, &[relayed.clone(), direct.clone()], now);
        assert_eq!(choice.label.as_deref(), Some("beta (auto)"));
        // beta's path goes through DERP for a while: no switch while it works.
        direct.device.cur_addr.clear();
        let mut alpha = relayed.clone();
        alpha.device.cur_addr = "192.0.2.2:41641".into();
        let later = now + Duration::from_secs(600);
        assert_eq!(
            f.choose(&s, &[alpha, direct], later).node.as_deref(),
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
        let s = settings(&["nas", AUTO], WhenNoExitNode::Block);
        let choice = Failover::default().choose(&s, &peers, Instant::now());
        assert_eq!(choice.node.as_deref(), Some("id-mini"));
        // Not found entries are skipped; an empty list wants none.
        let s = settings(&["gone", "pi"], WhenNoExitNode::Block);
        assert_eq!(
            Failover::default()
                .choose(&s, &peers, Instant::now())
                .node
                .as_deref(),
            Some("id-pi")
        );
        let none = Failover::default().choose(
            &settings(&[], WhenNoExitNode::Block),
            &peers,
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
}
