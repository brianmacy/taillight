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
};

use taillight_core::{
    ipc::CaptivePortal,
    magic_dns,
    portal::{self, Verdict},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{Instant, timeout},
};

use taillight_core::Settings;

use crate::{Phase, Shared, failover::Choice, lock};

/// What is known of a portal on this network, and the user's window to sign in to it.
#[derive(Debug, Default)]
pub(crate) struct Portal {
    /// What the last check found, while the exit node can't be reached.
    pub(crate) found: Option<CaptivePortal>,
    /// Until when the window is open.
    window_until: Option<Instant>,
    /// When the check last ran by itself.
    checked_at: Option<Instant>,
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

    /// Ends the window, if one is open; returns whether one was.
    pub(crate) fn end_window(&mut self, why: &str) -> bool {
        let open = self.window_until.take().is_some();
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
    lock(&shared.portal).window_until = Some(Instant::now() + portal::WINDOW);
    tracing::warn!(
        minutes = portal::WINDOW.as_secs() / 60,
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
    if lock(&shared.portal).end_window(why) {
        shared.refresh.notify_one();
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

/// Checks this network once: the name through the network's own resolver, then Apple's page. `by_itself` allows only
/// what the tunnel's routes send outside anyway.
pub(crate) async fn check(shared: &Shared, by_itself: bool) -> Outcome {
    let goes_outside = |address: IpAddr| {
        !by_itself
            || lock(&shared.applied)
                .tunnel
                .as_ref()
                .is_some_and(|tunnel| !tunnel.routes.carries(address))
    };
    let resolvers = shared.os.network_resolvers();
    let Some(&resolver) = resolvers.first() else {
        return Outcome::NothingToSay;
    };
    if !goes_outside(resolver) {
        return Outcome::NotByItself;
    }
    let Some(address) = resolve(resolver).await else {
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
    match fetch(address).await {
        Some(verdict) => Outcome::Checked(verdict),
        None => Outcome::NothingToSay,
    }
}

/// The first IPv4 address of [`portal::HOST`], as `resolver` answers.
async fn resolve(resolver: IpAddr) -> Option<IpAddr> {
    let query = magic_dns::address_query(rand_id(), portal::HOST)?;
    let socket = UdpSocket::bind(SocketAddr::new(unspecified(resolver), 0))
        .await
        .ok()?;
    socket
        .send_to(&query, SocketAddr::new(resolver, 53))
        .await
        .ok()?;
    let mut reply = [0; 1500];
    let (n, from) = timeout(portal::CHECK_TIMEOUT, socket.recv_from(&mut reply))
        .await
        .ok()?
        .ok()?;
    let reply = &reply[..n];
    (from.ip() == resolver && reply.len() >= 12 && reply[..2] == query[..2])
        .then(|| magic_dns::addresses_in(reply).into_iter().next())
        .flatten()
}

/// Apple's page at `address`, read up to [`portal::MAX_REPLY`] within [`portal::CHECK_TIMEOUT`].
async fn fetch(address: IpAddr) -> Option<Verdict> {
    let read = async {
        let mut stream = TcpStream::connect(SocketAddr::new(address, 80))
            .await
            .ok()?;
        stream.write_all(&portal::request()).await.ok()?;
        let mut reply = Vec::new();
        let mut limited = (&mut stream).take(portal::MAX_REPLY as u64 + 1);
        limited.read_to_end(&mut reply).await.ok()?;
        let cut_off = reply.len() > portal::MAX_REPLY;
        reply.truncate(portal::MAX_REPLY);
        Some(portal::verdict(&reply, cut_off))
    };
    timeout(portal::CHECK_TIMEOUT, read).await.ok().flatten()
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
    loop {
        // Often enough to close a window soon, and at its end exactly; checks outside one are spaced by `checked_at`.
        let tick = Instant::now() + portal::CHECK_EVERY_IN_WINDOW;
        let wake = lock(&shared.portal)
            .window_until
            .map_or(tick, |until| until.min(tick));
        tokio::time::sleep_until(wake).await;
        let now = Instant::now();
        let settings = lock(&shared.settings).clone();
        if lock(&shared.portal).window_until.is_some() && !window_allowed(&settings) {
            end_window(&shared, "the settings no longer allow it");
            continue;
        }
        if lock(&shared.portal).window_until.is_some() {
            if !lock(&shared.portal).window_open(now) {
                end_window(&shared, "its time was up");
            } else if check(&shared, false).await == Outcome::Checked(Verdict::Open) {
                lock(&shared.portal).found = None;
                end_window(&shared, "the network lets this Mac out now");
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
        lock(&shared.portal).checked_at = Some(now);
        let found = match check(&shared, true).await {
            Outcome::Checked(Verdict::Portal) => Some(CaptivePortal::Found),
            Outcome::Checked(Verdict::Open) => None,
            Outcome::NotByItself => Some(CaptivePortal::Maybe),
            Outcome::NothingToSay => continue,
        };
        let before = std::mem::replace(&mut lock(&shared.portal).found, found);
        if before != found {
            tracing::warn!(?found, "captive portal");
        }
    }
}

/// The user asked for a check: it may go outside by the click, but only if checks are allowed at all.
pub(crate) async fn check_as_asked(shared: &Shared) -> Result<(), String> {
    if !lock(&shared.settings).captive_portal_check {
        return Err("checking for a network's portal is turned off for this Mac".into());
    }
    let found = match check(shared, false).await {
        Outcome::Checked(Verdict::Portal) => Some(CaptivePortal::Found),
        Outcome::Checked(Verdict::Open) => None,
        Outcome::NotByItself | Outcome::NothingToSay => {
            return Err("the network didn't answer the check".into());
        }
    };
    tracing::warn!(?found, "captive portal, as the user asked");
    lock(&shared.portal).found = found;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(portal.end_window("its time was up"));
        assert!(!portal.end_window("again"), "only once");
    }

    #[test]
    fn a_window_sends_the_default_routes_out() {
        let choice = window_choice();
        assert!(!choice.default_routes);
        assert!(choice.node.is_none());
    }
}
