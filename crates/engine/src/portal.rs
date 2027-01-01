//! Captive portals while an exit node is wanted (ADR 0013): noticing one, and the window the user may open to sign in.
//!
//! Nothing goes outside the tunnel by itself unless the tunnel's routes already send it there (the bypass list, with
//! `local`); anything else waits for the user's click. A window is kept only here, in memory, so a restarted tunnel
//! never has one, and it ends at the first of its time, the portal letting the Mac out, the user, sleep, a change of
//! network, or the app quitting.

use std::{
    hash::{BuildHasher, RandomState},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use taillight_core::{
    ipc::{CaptivePortal, PortalCheck},
    magic_dns,
    portal::{self, Verdict},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{Instant, timeout_at},
};

use taillight_core::Settings;

use crate::{Phase, Shared, failover::Choice, lock};

/// How much of any [`UNCONFIRMED_SPAN`] windows opened with no portal found may take together, across networks: a
/// portal the check misses still gets windows, but asking again and again doesn't keep `block` off (#38), nor does
/// changing networks in between (#44). Windows that a change of network cut short take only the time they were open,
/// so a flaky network at a portal, as on a train, still gets the next one.
pub(crate) const UNCONFIRMED_TIME: Duration = Duration::from_secs(10 * 60);
/// The span over which [`UNCONFIRMED_TIME`] counts.
pub(crate) const UNCONFIRMED_SPAN: Duration = Duration::from_secs(30 * 60);
/// How much of any [`FOUND_SPAN`] all windows may take together, on a network found to be a portal or not (#44, #48).
/// Generous, for portals that ask again after a while and sign-ins that take a few tries; but a network that only
/// answers as a portal doesn't keep `block` off for good, nor does one that stops answering as one after a change of
/// network, when windows with no portal found count against [`UNCONFIRMED_TIME`] too.
pub(crate) const FOUND_TIME: Duration = Duration::from_secs(30 * 60);
/// The span over which [`FOUND_TIME`] counts.
pub(crate) const FOUND_SPAN: Duration = Duration::from_secs(60 * 60);
/// The least a window opens for when its time is limited: less is no time to sign in.
const LEAST: Duration = Duration::from_secs(60);
/// The least time a window takes of its limit, even one ended at once: so windows opened and ended in a loop can't
/// fill the list of them (#44). With it, a limit's list holds at most [`MOST_WINDOWS`].
const LEAST_TAKEN: Duration = Duration::from_secs(30);
/// The most windows a limit's list holds: those that fit in its time less [`LEAST`], at [`LEAST_TAKEN`] each, and one
/// that began before its span. Never reached; past it a window is refused.
const MOST_WINDOWS: usize = (FOUND_TIME.as_secs() / LEAST_TAKEN.as_secs()) as usize + 2;

/// How much windows may take together.
#[derive(Debug, Clone, Copy)]
struct Limit {
    time: Duration,
    span: Duration,
}

/// Windows with no portal found.
const UNCONFIRMED: Limit = Limit {
    time: UNCONFIRMED_TIME,
    span: UNCONFIRMED_SPAN,
};
/// All windows.
const FOUND: Limit = Limit {
    time: FOUND_TIME,
    span: FOUND_SPAN,
};

/// The windows a [`Limit`] counts, of the last span: when each opened and ended, or will end if it is still open.
#[derive(Debug, Default)]
struct Windows(Vec<(Instant, Instant)>);

impl Windows {
    /// How long a window opened at `now` may last within `limit`, or how long until one can open.
    fn room(&mut self, limit: Limit, now: Instant) -> Result<Duration, Duration> {
        self.0.retain(|&(_, ended)| ended + limit.span > now);
        let left = self.left(limit, now);
        if left < LEAST || self.0.len() >= MOST_WINDOWS {
            // With the list full, not before its first window drops out of it.
            let mut next = match self.0.first() {
                Some(&(_, ended)) if self.0.len() >= MOST_WINDOWS => ended + limit.span,
                _ => now,
            };
            while self.left(limit, next) < LEAST {
                next += Duration::from_secs(10);
            }
            return Err(next.duration_since(now));
        }
        Ok(left)
    }

    /// How much more of `limit`'s time windows may take at `at`, from those opened in the span before it. Each counts
    /// whole, also what is still to come of it: a window just ended still takes its [`LEAST_TAKEN`].
    fn left(&self, limit: Limit, at: Instant) -> Duration {
        let from = at.checked_sub(limit.span);
        let taken: Duration = self
            .0
            .iter()
            .map(|&(opened, ended)| {
                let opened = from.map_or(opened, |from| opened.max(from));
                ended.saturating_duration_since(opened)
            })
            .sum();
        limit.time.saturating_sub(taken)
    }

    /// The window that was to end at `until` ended at `now`: it takes the time it was open, [`LEAST_TAKEN`] at least.
    fn ended(&mut self, until: Instant, now: Instant) {
        if let Some(last) = self.0.last_mut()
            && last.1 == until
        {
            last.1 = until.min(now.max(last.0 + LEAST_TAKEN));
        }
    }
}

/// What is known of a portal on this network, and the user's window to sign in to it.
#[derive(Debug, Default)]
pub(crate) struct Portal {
    /// What the last check found, while the exit node can't be reached.
    pub(crate) found: Option<CaptivePortal>,
    /// Until when the window is open.
    window_until: Option<Instant>,
    /// The windows opened with no portal found, for [`UNCONFIRMED`].
    unconfirmed: Windows,
    /// All windows, for [`FOUND`].
    every_window: Windows,
    /// When the check last ran by itself.
    checked_at: Option<Instant>,
    /// How the last check the user asked for went.
    pub(crate) asked: Option<PortalCheck>,
    /// Raised at each change of the Mac's networks: a check that began before says nothing of this one.
    network: u64,
}

/// What a check began on: what it finds counts only while that holds (#40).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Began {
    network: u64,
    window_until: Option<Instant>,
}

impl Portal {
    /// Whether a window is open at `now`.
    pub(crate) fn window_open(&self, now: Instant) -> bool {
        self.window_until.is_some_and(|until| now < until)
    }

    /// The seconds left of an open window.
    pub(crate) fn window_left(&self, now: Instant) -> Option<u64> {
        self.window_until
            .filter(|&until| now < until)
            .map(|until| until.duration_since(now).as_secs())
    }

    /// Opens a window at `now`, or says why not; returns whether it opened one. One already open keeps its end.
    pub(crate) fn open(&mut self, now: Instant) -> Result<bool, String> {
        if self.window_open(now) {
            return Ok(false);
        }
        let minutes = |wait: Duration| wait.as_secs().div_ceil(60);
        let mut left = self.every_window.room(FOUND, now).map_err(|wait| {
            format!(
                "windows to sign in to a captive portal took {} min of the last {} min; another can open in {} min",
                FOUND_TIME.as_secs() / 60,
                FOUND_SPAN.as_secs() / 60,
                minutes(wait)
            )
        })?;
        let found = self.found == Some(CaptivePortal::Found);
        if !found {
            let unconfirmed = self.unconfirmed.room(UNCONFIRMED, now).map_err(|wait| {
                format!(
                    "no captive portal was found on this network; another window can open in {} min",
                    minutes(wait)
                )
            })?;
            left = left.min(unconfirmed);
        }
        let until = now + portal::WINDOW.min(left);
        self.every_window.0.push((now, until));
        if !found {
            self.unconfirmed.0.push((now, until));
        }
        self.window_until = Some(until);
        Ok(true)
    }

    /// The Mac's networks changed at `now`: what was known of the last one's portal no longer counts (#40). The time
    /// windows with no portal found took still counts (#44). Returns whether a window was open.
    pub(crate) fn network_changed(&mut self, now: Instant) -> bool {
        self.network += 1;
        self.found = None;
        self.asked = None;
        self.end_window(now, "the Mac's networks changed")
    }

    /// What a check that begins now begins on.
    pub(crate) fn began(&self) -> Began {
        Began {
            network: self.network,
            window_until: self.window_until,
        }
    }

    /// Whether what a check that `began` found still counts: on the same network, in the same window or outside one.
    fn still(&self, began: Began) -> bool {
        let still = self.began() == began;
        if !still {
            tracing::info!(
                "a captive portal check outlived its network or window: what it found is dropped"
            );
        }
        still
    }

    /// Notes what a check that `began` during an open window found, and returns why the window ends, if it does: a
    /// portal seen then is recorded, so that a window after this one is never refused for want of one (#40). A check
    /// that outlived its network or window changes nothing.
    pub(crate) fn checked_in_window(
        &mut self,
        began: Began,
        outcome: Outcome,
    ) -> Option<&'static str> {
        if !self.still(began) {
            return None;
        }
        match outcome {
            Outcome::Checked(Verdict::Open) => {
                self.found = None;
                Some("the network lets this Mac out now")
            }
            Outcome::Checked(Verdict::Portal) => {
                self.found = Some(CaptivePortal::Found);
                None
            }
            Outcome::NotByItself | Outcome::NothingToSay => None,
        }
    }

    /// Notes what the check the user asked for, which `began` then, came to, and returns whether it counts: while the
    /// network is the same, whatever the window did meanwhile, as a user at a portal asks for a check and then signs in.
    /// Of another network it says nothing: a change of networks cleared the user's answer.
    pub(crate) fn answered(&mut self, began: Began, outcome: Outcome) -> bool {
        if self.network != began.network {
            tracing::info!(
                "the captive portal check the user asked for outlived its network: dropped"
            );
            return false;
        }
        (self.asked, self.found) = match outcome {
            Outcome::Checked(Verdict::Portal) => {
                (Some(PortalCheck::Portal), Some(CaptivePortal::Found))
            }
            Outcome::Checked(Verdict::Open) => (Some(PortalCheck::Open), None),
            Outcome::NotByItself | Outcome::NothingToSay => {
                (Some(PortalCheck::NoAnswer), self.found)
            }
        };
        true
    }

    /// Records what a check that `began` found, and returns what was known before, unless the check outlived its
    /// network or window.
    pub(crate) fn found_by(
        &mut self,
        began: Began,
        found: Option<CaptivePortal>,
    ) -> Option<Option<CaptivePortal>> {
        self.still(began)
            .then(|| std::mem::replace(&mut self.found, found))
    }

    /// Ends the window, if one is open; returns whether one was.
    pub(crate) fn end_window(&mut self, now: Instant, why: &str) -> bool {
        let until = self.window_until.take();
        // A window takes only the time it was open.
        if let Some(until) = until {
            self.unconfirmed.ended(until, now);
            self.every_window.ended(until, now);
        }
        let open = until.is_some();
        if open {
            tracing::warn!(
                why,
                "the window to sign in to this network ended: blocking again"
            );
        }
        open
    }
}

/// What the routes do while a window is open: as with `direct`, so that the portal can be reached.
pub(crate) fn window_choice() -> Choice {
    Choice {
        node: None,
        default_routes: false,
        label: Some("signing in to this network (captive portal)".into()),
    }
}

/// Opens a window, as the user asked, or says why not.
pub(crate) fn open_window(shared: &Shared) -> Result<(), String> {
    let settings = lock(&shared.settings).clone();
    if !settings.captive_portal_window {
        return Err("signing in to a network's portal is turned off for this Mac".into());
    }
    if !settings.wants_exit_node() {
        return Err("no exit node is wanted, so nothing keeps the portal out".into());
    }
    if *shared.phase.borrow() != Phase::Running {
        return Err("Taillight hasn't connected yet".into());
    }
    let now = Instant::now();
    let seconds = {
        let mut portal = lock(&shared.portal);
        if !portal.open(now)? {
            return Ok(());
        }
        portal.window_left(now)
    };
    tracing::warn!(
        seconds,
        "the user opened a window to sign in to this network: traffic goes directly meanwhile"
    );
    shared.refresh.notify_one();
    Ok(())
}

/// Whether `settings` allow a window to stay open: an exit node is wanted, and the window isn't forbidden.
pub(crate) fn window_allowed(settings: &Settings) -> bool {
    settings.wants_exit_node() && settings.captive_portal_window
}

/// Ends the window and puts `block` back, if one is open.
pub(crate) fn end_window(shared: &Shared, why: &str) {
    if lock(&shared.portal).end_window(Instant::now(), why) {
        window_ended(shared);
    }
}

/// A window ended: `block` comes back at once ([`block_after_windows`]), and the next refresh does the rest.
fn window_ended(shared: &Shared) {
    shared.window_ended.notify_one();
    shared.refresh.notify_one();
}

/// Puts `block` back at each window's end, without waiting for a refresh: one may fail, or wait on the library or
/// control, which have no time limit, and the window is the one direct state that is meant to end (#48). Never returns.
pub(crate) async fn block_after_windows(shared: Arc<Shared>) {
    loop {
        shared.window_ended.notified().await;
        if let Err(message) = block_after_window(&shared).await {
            tracing::error!(%message, "block was not put back at the window's end: the next refresh tries again");
        }
    }
}

/// The settings a refresh makes with `block` and no exit node healthy, from what is known without the library: the
/// tunnel's addresses and the tailnet's DNS as last applied. The next refresh adds the rest.
async fn block_after_window(shared: &Shared) -> Result<(), String> {
    let settings = lock(&shared.settings).clone();
    if !crate::held::blocks(&settings) || lock(&shared.portal).window_open(Instant::now()) {
        return Ok(());
    }
    let _changing = shared.changing_tunnel.lock().await;
    let (last, tailnet_dns) = {
        let applied = lock(&shared.applied);
        let tailnet_dns = applied.dns.as_ref().map(|(_, made)| made.clone());
        (applied.tunnel.clone(), tailnet_dns.unwrap_or_default())
    };
    // Nothing applied yet is held back by `hold_back`; default routes in the tunnel already block.
    let Some(last) = last else { return Ok(()) };
    if crate::plan::leaving(None, Some(&last)).blocking {
        return Ok(());
    }
    let local_networks = shared.os.local_networks().unwrap_or_else(|message| {
        tracing::warn!(%message, "the Mac's own networks are unknown");
        Vec::new()
    });
    let choice = Choice {
        node: None,
        default_routes: true,
        label: None,
    };
    let plan = crate::plan::plan(
        &settings,
        &choice,
        (last.ipv4, last.ipv6),
        &[],
        &local_networks,
        &tailnet_dns,
    );
    // Through the default routes, no name goes to the network's resolvers any more.
    shared.dns.set_tailnet(tailnet_dns);
    let (os, tunnel) = (shared.os.clone(), plan.tunnel.clone());
    tokio::task::spawn_blocking(move || os.set_settings(&tunnel))
        .await
        .map_err(|e| e.to_string())??;
    lock(&shared.applied).tunnel = Some(plan.tunnel);
    tracing::info!("block is back at the window's end");
    let leaving = crate::leaving(shared);
    {
        let mut status = lock(&shared.status);
        status.exit_node_id = leaving.exit_node_id;
        status.blocking = leaving.blocking;
    }
    shared.touched.notify_one();
    Ok(())
}

/// The Mac's networks changed: see [`Portal::network_changed`]; `block` comes back if a window was open.
pub(crate) fn network_changed(shared: &Shared) {
    if lock(&shared.portal).network_changed(Instant::now()) {
        window_ended(shared);
    }
}

/// What a check came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Checked(Verdict),
    /// It would have to go into the tunnel's routes: not without the user's click.
    NotByItself,
    /// No answer, or no network's resolvers known.
    NothingToSay,
}

/// Checks this network once, by `deadline` at the latest: the name through the network's own resolver, then Apple's
/// page. `by_itself` allows only what the tunnel's routes send outside anyway.
pub(crate) async fn check(shared: &Shared, by_itself: bool, deadline: Instant) -> Outcome {
    let goes_outside = |address: IpAddr| {
        !by_itself
            || lock(&shared.applied)
                .tunnel
                .as_ref()
                .is_some_and(|tunnel| !tunnel.routes.carries(address))
    };
    let resolvers = shared.os.network_resolvers();
    if resolvers.is_empty() {
        tracing::warn!(
            "no DNS server of this Mac's network is known, so it can't be checked for a captive portal"
        );
        return Outcome::NothingToSay;
    }
    let outside: Vec<_> = resolvers
        .into_iter()
        .filter(|resolver| goes_outside(resolver.ip()))
        .collect();
    if outside.is_empty() {
        return Outcome::NotByItself;
    }
    let step = |now: Instant| deadline.min(now + portal::CHECK_TIMEOUT);
    let Some(address) = resolve_with_any(&outside, deadline).await else {
        return Outcome::NothingToSay;
    };
    // Apple's host is never on a private network: an answer there is the network's own, as portals give. It is not
    // connected to, so a hostile network can't point the check at a device of its LAN.
    if !portal::public(address) {
        return Outcome::Checked(Verdict::Portal);
    }
    if !goes_outside(address) {
        return Outcome::NotByItself;
    }
    match fetch(SocketAddr::new(address, 80), step(Instant::now())).await {
        Some(verdict) => Outcome::Checked(verdict),
        None => Outcome::NothingToSay,
    }
}

/// Apple's host through each of the network's `resolvers` in turn, each given up to [`portal::CHECK_TIMEOUT`], until
/// one answers or `deadline` comes: one resolver that is down or one lost packet doesn't hide a portal.
async fn resolve_with_any(resolvers: &[SocketAddr], deadline: Instant) -> Option<IpAddr> {
    for &resolver in resolvers {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if let Some(address) = resolve(resolver, deadline.min(now + portal::CHECK_TIMEOUT)).await {
            return Some(address);
        }
    }
    None
}

/// The first IPv4 address of [`portal::HOST`], as `resolver` answers by `deadline`. Datagrams from others, or that
/// don't answer this query, are passed over. The query is sent again halfway to `deadline` if no answer came.
async fn resolve(resolver: SocketAddr, deadline: Instant) -> Option<IpAddr> {
    let query = magic_dns::address_query(rand_id(), portal::HOST)?;
    let socket = UdpSocket::bind(SocketAddr::new(unspecified(resolver.ip()), 0))
        .await
        .ok()?;
    socket.send_to(&query, resolver).await.ok()?;
    let halfway = Instant::now() + deadline.saturating_duration_since(Instant::now()) / 2;
    let answer = async {
        let mut reply = [0; 1500];
        loop {
            let (n, from) = socket.recv_from(&mut reply).await.ok()?;
            let reply = &reply[..n];
            if from == resolver && reply.len() >= 12 && reply[..2] == query[..2] {
                return magic_dns::addresses_in(reply).into_iter().next();
            }
        }
    };
    let mut answer = std::pin::pin!(answer);
    if let Ok(answer) = timeout_at(halfway, &mut answer).await {
        return answer;
    }
    socket.send_to(&query, resolver).await.ok()?;
    timeout_at(deadline, answer).await.ok().flatten()
}

/// What Apple's page at `address` came to by `deadline`, reading at most [`portal::MAX_REPLY`]. What arrived by then
/// counts, also from a portal that keeps the connection open: any bytes that aren't Apple's page are a portal, and
/// none at all are no answer.
async fn fetch(address: SocketAddr, deadline: Instant) -> Option<Verdict> {
    let mut reply = Vec::new();
    if timeout_at(deadline, read_reply(address, &mut reply))
        .await
        .is_err()
    {
        tracing::debug!(
            bytes = reply.len(),
            "the check's connection was still open at its deadline"
        );
    }
    if reply.is_empty() {
        return None;
    }
    let cut_off = reply.len() > portal::MAX_REPLY;
    reply.truncate(portal::MAX_REPLY);
    Some(portal::verdict(&reply, cut_off))
}

/// Sends the check's request to `address` and reads the reply into `reply`, until it ends or passes
/// [`portal::MAX_REPLY`]. A connection that fails leaves what came before.
async fn read_reply(address: SocketAddr, reply: &mut Vec<u8>) {
    let Ok(mut stream) = TcpStream::connect(address).await else {
        return;
    };
    if stream.write_all(&portal::request()).await.is_err() {
        return;
    }
    let mut buffer = [0; 4096];
    while reply.len() <= portal::MAX_REPLY {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(n) => reply.extend_from_slice(&buffer[..n]),
        }
    }
}

fn unspecified(like: IpAddr) -> IpAddr {
    match like {
        IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
    }
}

/// A query id that an off-path guess is unlikely to match, drawn as the DNS forwarder draws its own.
fn rand_id() -> u16 {
    RandomState::new().hash_one(0) as u16
}

/// Runs while the engine does: checks for a portal while the exit node can't be reached, and closes the window when
/// its time is up or the portal has let the Mac out.
pub(crate) async fn watch(shared: Arc<Shared>) {
    let mut refreshed = shared.refreshed.subscribe();
    loop {
        // In a window, often enough to close it soon, and at its end exactly (a check in it ends then too). Outside
        // one, after each refresh, which follows a change of the exit node or the networks, and every
        // `CHECK_EVERY`; checks are spaced by `checked_at`.
        let window_until = lock(&shared.portal).window_until;
        match window_until {
            Some(until) => {
                let tick = Instant::now() + portal::CHECK_EVERY_IN_WINDOW;
                tokio::time::sleep_until(until.min(tick)).await;
            }
            None => {
                tokio::select! {
                    () = tokio::time::sleep(portal::CHECK_EVERY) => {}
                    changed = refreshed.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                }
            }
        }
        let now = Instant::now();
        let settings = lock(&shared.settings).clone();
        if lock(&shared.portal).window_until.is_some() && !window_allowed(&settings) {
            end_window(&shared, "the settings no longer allow it");
            continue;
        }
        let window_until = lock(&shared.portal).window_until;
        if let Some(until) = window_until {
            // Bounded by the window's end: `block` comes back on time, whatever the network does.
            if !lock(&shared.portal).window_open(now) {
                end_window(&shared, "its time was up");
            } else {
                let began = lock(&shared.portal).began();
                let outcome = check(&shared, false, until).await;
                let ends = lock(&shared.portal).checked_in_window(began, outcome);
                if let Some(why) = ends {
                    end_window(&shared, why);
                }
            }
            continue;
        }
        let unreachable = settings.wants_exit_node() && lock(&shared.failover).current().is_none();
        if !unreachable || !settings.captive_portal_check {
            lock(&shared.portal).found = None;
            continue;
        }
        let unsettled = lock(&shared.rest).unsettled_at;
        let due = {
            let portal = lock(&shared.portal);
            portal.checked_at.is_none_or(|at| {
                now.duration_since(at) >= portal::CHECK_EVERY || unsettled.is_some_and(|u| u > at)
            })
        };
        if !due {
            continue;
        }
        let began = {
            let mut portal = lock(&shared.portal);
            portal.checked_at = Some(now);
            portal.began()
        };
        let deadline = now + 2 * portal::CHECK_TIMEOUT;
        let found = match check(&shared, true, deadline).await {
            Outcome::Checked(Verdict::Portal) => Some(CaptivePortal::Found),
            Outcome::Checked(Verdict::Open) => None,
            Outcome::NotByItself => Some(CaptivePortal::Maybe),
            Outcome::NothingToSay => continue,
        };
        let before = lock(&shared.portal).found_by(began, found);
        if before.is_some_and(|before| before != found) {
            tracing::warn!(?found, "captive portal");
            shared.touched.notify_one();
        }
    }
}

/// The user asked for a check: it may go outside by the click, but only if checks are allowed at all. It runs as a
/// task, so that nothing waits for the network; the status says how it went ([`PortalCheck`]).
pub(crate) fn start_check(
    shared: &Arc<Shared>,
    runtime: &tokio::runtime::Runtime,
) -> Result<(), String> {
    if !lock(&shared.settings).captive_portal_check {
        return Err("checking for a network's portal is turned off for this Mac".into());
    }
    let began = {
        let mut portal = lock(&shared.portal);
        portal.asked = Some(PortalCheck::Checking);
        portal.began()
    };
    let shared = shared.clone();
    runtime.spawn(async move {
        let deadline = Instant::now() + 2 * portal::CHECK_TIMEOUT;
        let outcome = check(&shared, false, deadline).await;
        let (counts, found) = {
            let mut portal = lock(&shared.portal);
            (portal.answered(began, outcome), portal.found)
        };
        if !counts {
            return;
        }
        match outcome {
            Outcome::Checked(_) => tracing::warn!(?found, "captive portal, as the user asked"),
            Outcome::NotByItself | Outcome::NothingToSay => tracing::warn!(
                "the network didn't answer the captive portal check the user asked for"
            ),
        }
        shared.touched.notify_one();
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows with no portal found take at most [`UNCONFIRMED_TIME`] of any [`UNCONFIRMED_SPAN`]: two whole ones, then
    /// none until the first has aged out. One with a portal found still opens, on a limit of its own; asking again while
    /// one is open never moves its end.
    #[test]
    fn windows_without_a_portal_found_take_at_most_their_time_and_none_is_extended() {
        let start = Instant::now();
        let min = |m: u64| Duration::from_secs(m * 60);
        let mut portal = Portal::default();
        assert_eq!(portal.open(start), Ok(true));
        let ends = portal.window_left(start);
        assert_eq!(ends, Some(portal::WINDOW.as_secs()));
        assert_eq!(portal.open(start + min(4)), Ok(false));
        assert_eq!(
            portal.window_left(start),
            ends,
            "asking again moved the window's end"
        );

        // The second takes the rest of the time; then there is none.
        let second = start + portal::WINDOW + Duration::from_secs(1);
        assert_eq!(portal.open(second), Ok(true));
        let third = second + portal::WINDOW + Duration::from_secs(1);
        assert!(!portal.window_open(third));
        let refused = portal.open(third).unwrap_err();
        assert!(refused.contains("no captive portal was found"), "{refused}");
        assert!(!portal.window_open(third));

        portal.found = Some(CaptivePortal::Found);
        assert_eq!(portal.open(third), Ok(true), "a portal found gets a window");
        portal.end_window(third, "signed in");
        portal.found = None;
        // The first window ages out from 30 min on: a minute of it is back a minute later.
        assert!(portal.open(start + UNCONFIRMED_SPAN).is_err());
        let back = start + UNCONFIRMED_SPAN + LEAST;
        assert_eq!(portal.open(back), Ok(true), "the first window aged out");
        assert_eq!(portal.window_left(back), Some(LEAST.as_secs()));
    }

    /// #40: a window opened with no portal found on one network doesn't hold back the next network's: once the
    /// networks change, the window opens at once. #44: what the windows took still counts there, so changing networks
    /// again and again doesn't keep `block` off.
    #[test]
    fn a_change_of_network_lets_the_next_window_open_within_the_time() {
        let start = Instant::now();
        let mut portal = Portal::default();
        assert_eq!(portal.open(start), Ok(true));
        let soon = start + Duration::from_secs(60);
        assert!(portal.network_changed(soon), "the window was open");
        assert!(!portal.window_open(soon));
        assert_eq!(portal.open(soon), Ok(true), "the next network's window");
        // A portal known on the network before doesn't count on the next one.
        portal.found = Some(CaptivePortal::Found);
        let mut now = soon;
        portal.network_changed(now);
        assert_eq!(portal.found, None);

        // Opening a window and changing networks at once, again and again: at most 10 min of any 30 go direct.
        let mut direct = Duration::from_secs(60);
        while now < start + UNCONFIRMED_SPAN {
            if portal.open(now).is_ok() {
                let open = Duration::from_secs(portal.window_left(now).unwrap());
                let ended = (now + open).min(start + UNCONFIRMED_SPAN);
                direct += ended - now;
                now = ended;
                portal.network_changed(now);
            } else {
                now += Duration::from_secs(10);
            }
        }
        assert!(direct <= UNCONFIRMED_TIME, "{direct:?}");
    }

    /// #44: on a flaky network at a portal, as on a train, the Wi-Fi drops every minute or so, which ends the window
    /// each time, twice (the networks go, then come back): each new window the user opens takes only the minute it
    /// was open, so they keep getting windows, here 11 tries in a row.
    #[test]
    fn a_flaky_network_keeps_getting_windows() {
        let start = Instant::now();
        let mut portal = Portal::default();
        let mut now = start;
        for attempt in 1..=10 {
            assert_eq!(portal.open(now), Ok(true), "try {attempt}");
            let left = UNCONFIRMED_TIME - Duration::from_secs(50) * (attempt - 1);
            assert_eq!(
                portal.window_left(now),
                Some(portal::WINDOW.min(left).as_secs())
            );
            // Signing in takes longer than the Wi-Fi stays up.
            now += Duration::from_secs(50);
            assert!(portal.network_changed(now), "the Wi-Fi went");
            now += Duration::from_secs(5);
            assert!(!portal.network_changed(now), "and came back");
            now += Duration::from_secs(5);
        }
        // The 11th gets what is left of the 10 min; then less than a minute is.
        assert_eq!(portal.open(now), Ok(true), "try 11");
        now += Duration::from_secs(50);
        portal.network_changed(now);
        assert!(portal.open(now).is_err(), "past 10 min of windows");
    }

    /// #44: windows opened and ended at once, in a loop, as a local program could, each take [`LEAST_TAKEN`]: the list
    /// of them stays short, and they still end once the time is taken.
    #[test]
    fn windows_ended_at_once_keep_their_list_short() {
        let start = Instant::now();
        let mut portal = Portal::default();
        let mut opened = 0;
        let mut now = start;
        while now < start + UNCONFIRMED_SPAN * 3 {
            if portal.open(now) == Ok(true) {
                opened += 1;
                portal.end_window(now, "ended at once");
            }
            assert!(portal.unconfirmed.0.len() < MOST_WINDOWS, "{now:?}");
            now += Duration::from_secs(1);
        }
        let per_span = ((UNCONFIRMED_TIME - LEAST).as_secs() / LEAST_TAKEN.as_secs()) as usize + 1;
        assert!(portal.unconfirmed.0.len() <= per_span + 1);
        assert!(opened <= per_span * 3 + 3, "{opened}");
    }

    /// #44: on a network found to be a portal, windows take at most [`FOUND_TIME`] of any [`FOUND_SPAN`], apart from
    /// those with no portal found.
    #[test]
    fn windows_on_a_portal_take_at_most_their_own_time() {
        let start = Instant::now();
        let mut portal = Portal {
            found: Some(CaptivePortal::Found),
            ..Portal::default()
        };
        let mut now = start;
        let whole = (FOUND_TIME.as_secs() / portal::WINDOW.as_secs()) as usize;
        for window in 1..=whole {
            assert_eq!(portal.open(now), Ok(true), "window {window}");
            now += portal::WINDOW;
        }
        let refused = portal.open(now).unwrap_err();
        assert!(
            refused.contains("captive portal took 30 min of the last 60 min"),
            "{refused}"
        );

        // As after a change of network, which clears `found`: every window counts against the same limit (#48).
        portal.found = None;
        let refused = portal.open(now).unwrap_err();
        assert!(
            refused.contains("took 30 min of the last 60 min"),
            "{refused}"
        );
        portal.found = Some(CaptivePortal::Found);
        let back = start + FOUND_SPAN + LEAST;
        assert_eq!(portal.open(back), Ok(true), "the first window aged out");
        assert_eq!(portal.window_left(back), Some(LEAST.as_secs()));
    }

    /// #48: windows with no portal found take their time of every window's limit too: with them, those on a portal
    /// get only what is left of it, and `block` is off at most [`FOUND_TIME`] of any [`FOUND_SPAN`].
    #[test]
    fn windows_with_no_portal_found_count_against_every_windows_limit() {
        let start = Instant::now();
        let mut portal = Portal::default();
        let mut now = start;
        // 20 min without a portal found, 10 of each 30.
        for _ in 0..2 {
            assert_eq!(portal.open(now), Ok(true));
            now += UNCONFIRMED_TIME;
            portal.end_window(now, "its time was up");
            now += UNCONFIRMED_SPAN - UNCONFIRMED_TIME;
        }
        // An hour after the first, 10 min of it still count: the rest of it is for a network found to be a portal.
        now = start + FOUND_SPAN - UNCONFIRMED_SPAN;
        portal.found = Some(CaptivePortal::Found);
        let mut open = Duration::ZERO;
        while portal.open(now).is_ok() {
            let left = Duration::from_secs(portal.window_left(now).unwrap());
            open += left;
            now += left;
            portal.end_window(now, "its time was up");
        }
        assert!(
            open <= FOUND_TIME - UNCONFIRMED_TIME,
            "{} min on a portal after 10 min without one",
            open.as_secs() / 60
        );
    }

    /// #40: a check that outlived its network changes nothing on the next one: an old portal isn't recorded there, and
    /// an old "open" doesn't end the window just opened there, nor the user's answer.
    #[test]
    fn a_check_that_outlived_its_network_is_dropped() {
        let start = Instant::now();
        let mut portal = Portal::default();
        assert_eq!(portal.open(start), Ok(true));
        let in_window = portal.began();
        portal.network_changed(start);
        assert_eq!(
            portal.checked_in_window(in_window, Outcome::Checked(Verdict::Portal)),
            None
        );
        assert_eq!(portal.found, None, "the old network's portal was recorded");

        assert_eq!(portal.open(start), Ok(true), "the next network's window");
        assert_eq!(
            portal.checked_in_window(in_window, Outcome::Checked(Verdict::Open)),
            None
        );
        assert!(
            portal.window_open(start),
            "an old answer ended the new window"
        );

        // Outside a window.
        portal.end_window(start, "signed in");
        let outside = portal.began();
        portal.network_changed(start);
        assert_eq!(portal.found_by(outside, Some(CaptivePortal::Found)), None);
        assert_eq!(portal.found, None);
        // A check of this network counts.
        let now = portal.began();
        assert_eq!(portal.found_by(now, Some(CaptivePortal::Found)), Some(None));
        assert_eq!(portal.found, Some(CaptivePortal::Found));
    }

    /// #40: the check the user asked for counts while the network is the same, whatever the window did meanwhile, as a
    /// user at a portal asks for a check and then signs in; of another network it says nothing.
    #[test]
    fn the_users_check_counts_on_its_network_whatever_the_window_did() {
        let start = Instant::now();
        let mut portal = Portal::default();
        let asked = |portal: &mut Portal| {
            portal.asked = Some(PortalCheck::Checking);
            portal.began()
        };

        // A window opens while it runs.
        let began = asked(&mut portal);
        assert_eq!(portal.open(start), Ok(true));
        assert!(portal.answered(began, Outcome::Checked(Verdict::Portal)));
        assert_eq!(portal.asked, Some(PortalCheck::Portal));
        assert_eq!(portal.found, Some(CaptivePortal::Found));

        // The window ends while it runs.
        let began = asked(&mut portal);
        portal.end_window(start, "signed in");
        assert!(portal.answered(began, Outcome::Checked(Verdict::Open)));
        assert_eq!(portal.asked, Some(PortalCheck::Open));
        assert_eq!(portal.found, None);

        // No answer, with a window opened meanwhile: what was found stays.
        let began = asked(&mut portal);
        portal.found = Some(CaptivePortal::Found);
        assert_eq!(portal.open(start), Ok(true));
        assert!(portal.answered(began, Outcome::NothingToSay));
        assert_eq!(portal.asked, Some(PortalCheck::NoAnswer));
        assert_eq!(portal.found, Some(CaptivePortal::Found));

        // Another network meanwhile: it says nothing there.
        let began = asked(&mut portal);
        portal.network_changed(start);
        assert_eq!(
            portal.asked, None,
            "the user's check was of the network before"
        );
        assert!(!portal.answered(began, Outcome::Checked(Verdict::Portal)));
        assert_eq!(portal.asked, None);
        assert_eq!(portal.found, None);
    }

    /// #40: the check during an open window records a portal it sees, so the next window isn't refused; one that finds
    /// the way open ends the window; one that can't tell changes nothing.
    #[test]
    fn a_portal_seen_during_a_window_is_recorded() {
        let start = Instant::now();
        let mut portal = Portal::default();
        assert_eq!(portal.open(start), Ok(true));
        let began = portal.began();
        assert_eq!(portal.checked_in_window(began, Outcome::NothingToSay), None);
        assert_eq!(portal.checked_in_window(began, Outcome::NotByItself), None);
        assert_eq!(portal.found, None);
        assert_eq!(
            portal.checked_in_window(began, Outcome::Checked(Verdict::Portal)),
            None
        );
        assert_eq!(portal.found, Some(CaptivePortal::Found));
        let after = start + portal::WINDOW + Duration::from_secs(1);
        portal.end_window(after, "its time was up");
        assert_eq!(
            portal.open(after),
            Ok(true),
            "a portal was seen: not refused"
        );
        // A check begun in the window before says nothing of this one.
        assert_eq!(
            portal.checked_in_window(began, Outcome::Checked(Verdict::Open)),
            None
        );
        assert!(
            portal
                .checked_in_window(portal.began(), Outcome::Checked(Verdict::Open))
                .is_some()
        );
        assert_eq!(portal.found, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_window_ends_by_itself() {
        let mut portal = Portal::default();
        let now = Instant::now();
        assert!(!portal.window_open(now));
        portal.window_until = Some(now + portal::WINDOW);
        assert!(portal.window_open(now));
        assert_eq!(portal.window_left(now), Some(portal::WINDOW.as_secs()));
        let later = now + portal::WINDOW;
        assert!(!portal.window_open(later));
        assert_eq!(portal.window_left(later), None);
        assert!(portal.end_window(later, "its time was up"));
        assert!(!portal.end_window(later, "again"), "only once");
    }

    /// A server on this machine that accepts, sends `reply`, and keeps the connection open.
    async fn keeps_open(reply: &'static [u8]) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(reply).await.unwrap();
            // Holds it open until the test ends.
            std::future::pending::<()>().await;
            drop(stream);
        });
        address
    }

    /// A portal that answers but never closes is told by what arrived; one that says nothing is no answer; and the
    /// deadline holds either way.
    #[tokio::test]
    async fn what_arrived_by_the_deadline_is_judged() {
        let soon = || Instant::now() + std::time::Duration::from_millis(300);
        let portal_page =
            keeps_open(b"HTTP/1.1 302 Found\r\nLocation: http://portal.example/\r\n\r\n").await;
        let start = Instant::now();
        assert_eq!(fetch(portal_page, soon()).await, Some(Verdict::Portal));
        assert!(start.elapsed() < std::time::Duration::from_secs(1));

        let apples = keeps_open(
            b"HTTP/1.1 200 OK\r\n\r\n<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>",
        )
        .await;
        assert_eq!(fetch(apples, soon()).await, Some(Verdict::Open));

        let silent = keeps_open(b"").await;
        assert_eq!(fetch(silent, soon()).await, None);
    }

    /// A resolver on 127.0.0.1 that ignores the first `ignored` queries and answers the rest with 17.253.1.1.
    async fn answering_after(ignored: usize) -> SocketAddr {
        use simple_dns::{CLASS, Packet, ResourceRecord, rdata};
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0; 512];
            let mut seen = 0;
            while let Ok((n, from)) = socket.recv_from(&mut buffer).await {
                seen += 1;
                if seen <= ignored {
                    continue;
                }
                let query = Packet::parse(&buffer[..n]).unwrap();
                let mut reply = Packet::new_reply(query.id());
                reply.questions = query.questions.clone();
                reply.answers.push(ResourceRecord::new(
                    query.questions[0].qname.clone(),
                    CLASS::IN,
                    60,
                    rdata::RData::A(rdata::A {
                        address: std::net::Ipv4Addr::new(17, 253, 1, 1).into(),
                    }),
                ));
                let _ = socket
                    .send_to(&reply.build_bytes_vec().unwrap(), from)
                    .await;
            }
        });
        at
    }

    /// A lost query is sent again before the deadline, so one lost packet doesn't hide a portal.
    #[tokio::test]
    async fn a_lost_query_is_sent_again() {
        let resolver = answering_after(1).await;
        let deadline = Instant::now() + std::time::Duration::from_millis(600);
        assert_eq!(
            resolve(resolver, deadline).await,
            Some("17.253.1.1".parse().unwrap())
        );
    }

    /// The network's next resolver is asked when the first doesn't answer.
    #[tokio::test]
    async fn the_next_resolver_is_asked_when_one_is_silent() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolvers = [silent.local_addr().unwrap(), answering_after(0).await];
        let deadline = Instant::now() + portal::CHECK_TIMEOUT * 2;
        assert_eq!(
            resolve_with_any(&resolvers, deadline).await,
            Some("17.253.1.1".parse().unwrap())
        );
    }

    /// A resolver that never answers doesn't hold the check past its deadline.
    #[tokio::test]
    async fn a_silent_resolver_is_given_up_at_the_deadline() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let start = Instant::now();
        let deadline = start + std::time::Duration::from_millis(300);
        assert_eq!(resolve(silent.local_addr().unwrap(), deadline).await, None);
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn a_window_sends_the_default_routes_out() {
        let choice = window_choice();
        assert!(!choice.default_routes);
        assert!(choice.node.is_none());
    }
}
