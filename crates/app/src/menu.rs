//! The menu bar app: the menu's contents from the tunnel's state, and its actions.

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::{
        LazyLock, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use taillight_core::{
    ipc::{self, CaptivePortal, Device, ExitCandidate, Request, State, Status},
    settings::AUTO,
    taildrop,
};
use taillight_mac_sys::{
    menu_bar::{Header, Icon, MenuAction, MenuEntry, MenuHandler, MenuItem, MenuState, Waited},
    notification,
    os_log::{Level, Logger},
    traffic_window::TrafficSource,
    vpn::{Manager, VpnStatus},
};

use crate::{cli, quit, run, updates};

/// Why something failed, in full; the menu says it in a sentence for people.
static LOG: LazyLock<Logger> = LazyLock::new(|| Logger::new("com.brianmacy.taillight", "menu"));

pub(crate) fn log_failure(what: &str, why: &str) {
    LOG.write(Level::Error, &format!("{what}: {why}"));
}

/// As [`log_failure`], where `why` may name files or folders: the log keeps it private.
pub(crate) fn log_private_failure(what: &str, why: &str) {
    LOG.write_private(Level::Error, &format!("{what}:"), why);
}

/// What the menu knows besides the tunnel.
#[derive(Default)]
pub struct AppMenu {
    /// The outcome of the last action, if it is worth showing, and what ends it.
    notice: Mutex<Option<(String, Until)>>,
    /// What was wrong in the last state, to notify once when it starts.
    trouble: Mutex<Option<Trouble>>,
    /// Why the tunnel last gave no answer, to log it once.
    silent: Mutex<Option<String>>,
    /// Why the traffic window last got no figures, to log it once.
    no_figures: Mutex<Option<String>>,
    /// Which way the switch is being turned, until that is done.
    turning: Mutex<Turning>,
    /// When the tunnel was last asked to measure the exit nodes for the open menu.
    measure_asked: Mutex<Option<Instant>>,
    /// Whether the last state had a captive portal, to notify once when one is found (ADR 0013).
    portal: Mutex<bool>,
    /// Whether the last state had a window open to sign in to it, to end the window when the app quits.
    portal_window: Mutex<bool>,
    /// Whether the user quit, which stopped the tunnel (#42): set once, as quitting starts.
    user_quit: AtomicBool,
}

/// The switch being turned. Only the last turn counts: the user may turn it back before the first is done.
#[derive(Default)]
struct Turning {
    /// Which way, until that is done.
    to: Option<bool>,
    /// How often it was turned.
    turns: u64,
}

impl Turning {
    /// Starts a turn, and gives its number.
    fn start(&mut self, on: bool) -> u64 {
        self.to = Some(on);
        self.turns += 1;
        self.turns
    }

    /// Ends a turn, unless it is no longer the last one.
    fn end(&mut self, turn: u64) -> bool {
        let last = turn == self.turns;
        if last {
            self.to = None;
        }
        last
    }
}

/// How long the menu says that Taillight disconnects, if macOS does not say sooner that it has.
const DISCONNECT_WAIT: Duration = Duration::from_secs(5);

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// When what the menu says about the last action is no longer true; the next action ends it too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Until {
    Installed,
    Connected,
    Disconnected,
    SignedIn,
    NextAction,
}

impl Until {
    fn of(action: &MenuAction) -> Self {
        match action {
            MenuAction::Install => Until::Installed,
            MenuAction::Connect => Until::Connected,
            MenuAction::Disconnect => Until::Disconnected,
            MenuAction::SignIn => Until::SignedIn,
            _ => Until::NextAction,
        }
    }

    fn is_past(self, tunnel: &Tunnel) -> bool {
        match self {
            Until::Installed => !matches!(tunnel, Tunnel::NotInstalled | Tunnel::Unknown(_)),
            Until::Connected => matches!(tunnel, Tunnel::Up(_)),
            Until::Disconnected => matches!(tunnel, Tunnel::Down),
            Until::SignedIn => {
                matches!(tunnel, Tunnel::Up(status) if matches!(status.state, State::Running | State::NeedsMachineAuth))
            }
            Until::NextAction => false,
        }
    }
}

impl AppMenu {
    /// The user's own quit (#42): stops the tunnel, as `taillight down` does, within [`quit::QUIT_LIMIT`], then ends
    /// the app, also if that failed, which is logged. A second quit meanwhile does nothing.
    fn quit(&self) {
        if self.user_quit.swap(true, Ordering::Relaxed) {
            return;
        }
        if let Err(why) = quit::stop_tunnel() {
            log_failure("quitting could not disconnect the tunnel", &why);
        }
        taillight_mac_sys::program::quit();
    }

    /// Signs in as *Sign In…* in the menu does, which then says how it went; the answer says the same,
    /// for the Settings window.
    pub(crate) fn sign_in(&self) -> Result<Option<String>, String> {
        self.act(MenuAction::SignIn, &|| {});
        let notice = lock(&self.notice)
            .as_ref()
            .map(|(notice, _)| notice.clone());
        match notice {
            Some(notice) if notice == failure(&MenuAction::SignIn) => Err(notice),
            notice => Ok(notice),
        }
    }

    pub(crate) fn set_notice(&self, notice: Option<String>, until: Until) {
        *lock(&self.notice) = notice.map(|notice| (notice, until));
    }

    /// Turns the connection on or off; until it is, the menu says so. The answer is a sentence to show;
    /// there is none if the switch was turned again meanwhile.
    fn turn(&self, on: bool, changed: &dyn Fn()) -> Option<Result<Option<String>, String>> {
        // The user's own word since the last quit has the last word.
        quit::forget();
        let turn = lock(&self.turning).start(on);
        changed();
        let result = if on {
            run::connect(|| lock(&self.turning).turns == turn)
                .and_then(|manager| self.stay_connected(turn, manager))
        } else {
            run::installed().and_then(|manager| {
                run::down(&manager)?;
                // Until then the menu would say that it is connected.
                run::wait_until(DISCONNECT_WAIT, || manager.status() != VpnStatus::Connected);
                Ok(None)
            })
        };
        lock(&self.turning).end(turn).then_some(result)
    }

    /// Keeps `manager` connected, unless the switch was turned again: the lock is held, so that turning
    /// it off comes after this and has the last word.
    fn stay_connected(
        &self,
        turn: u64,
        manager: Option<Manager>,
    ) -> Result<Option<String>, String> {
        let turning = lock(&self.turning);
        if turning.turns != turn {
            return Ok(None);
        }
        match manager {
            Some(manager) => manager.set_stays_connected(true).map(|()| None),
            None => Ok(Some(format!(
                "Connecting took longer than {} seconds. Turn Taillight on to try again.",
                run::CONNECT_WAIT.as_secs()
            ))),
        }
    }
}

impl TrafficSource for AppMenu {
    fn samples(&self, since: u64) -> Result<Vec<taillight_core::traffic::Sample>, String> {
        let samples = match run::installed() {
            Ok(manager) if manager.status() != VpnStatus::Connected => {
                return Err("Taillight is not connected.".into());
            }
            Ok(manager) => run::ask_traffic(&manager, since),
            Err(why) => Err(why),
        };
        let why = samples.as_ref().err().cloned();
        let before = std::mem::replace(&mut *lock(&self.no_figures), why.clone());
        if why != before
            && let Some(why) = why
        {
            log_failure("no traffic figures from the tunnel", &why);
        }
        samples.map_err(|_| "Taillight is not answering.".into())
    }
}

/// Whether something done at `last` is due again at `now`, every `every`; if so, `last` becomes `now`.
fn due(last: &mut Option<Instant>, now: Instant, every: Duration) -> bool {
    if last.is_some_and(|at| now.duration_since(at) < every) {
        return false;
    }
    *last = Some(now);
    true
}

/// The tunnel now.
pub(crate) fn tunnel() -> Tunnel {
    let manager = match Manager::load() {
        Ok(Some(manager)) => manager,
        Ok(None) => return Tunnel::NotInstalled,
        Err(why) => return Tunnel::Unknown(why),
    };
    match manager.status() {
        VpnStatus::Connected => match run::ask_status(&manager) {
            Ok(status) => Tunnel::Up(Box::new(status)),
            Err(why) => Tunnel::Unknown(why),
        },
        VpnStatus::Connecting | VpnStatus::Reasserting => Tunnel::Connecting,
        _ => Tunnel::Down,
    }
}

impl MenuHandler for AppMenu {
    fn state(&self) -> MenuState {
        let turning = lock(&self.turning).to;
        let tunnel = tunnel().while_turning(turning);
        let trouble = match &tunnel {
            Tunnel::Up(status) => {
                run::tell_if_not_heard(status);
                trouble(status)
            }
            _ => None,
        };
        let before = std::mem::replace(&mut *lock(&self.trouble), trouble);
        if let Some(trouble) = trouble.filter(|_| trouble != before) {
            let (title, body) = trouble.words();
            // One id: the later one replaces the earlier.
            notification::post("blocking", title, body);
        }
        let up = match &tunnel {
            Tunnel::Up(status) => Some(status.as_ref()),
            _ => None,
        };
        let portal = up.is_some_and(|s| s.captive_portal == Some(CaptivePortal::Found));
        if portal && !std::mem::replace(&mut *lock(&self.portal), portal) {
            let forbidden = up.is_some_and(|s| s.portal_window_forbidden);
            notification::post("captive-portal", PORTAL_FOUND, portal_advice(forbidden));
        }
        *lock(&self.portal) = portal;
        *lock(&self.portal_window) = up.is_some_and(|s| s.portal_window_left.is_some());
        let silent = match &tunnel {
            Tunnel::Unknown(why) => Some(why.clone()),
            _ => None,
        };
        let was_silent = std::mem::replace(&mut *lock(&self.silent), silent.clone());
        if silent != was_silent
            && let Some(why) = silent
        {
            log_failure("no answer from the tunnel", &why);
        }
        let mut notice = lock(&self.notice);
        notice.take_if(|(_, until)| until.is_past(&tunnel));
        let notice = notice.as_ref().map(|(notice, _)| notice.as_str());
        with_updates(
            menu_state(tunnel, notice),
            &updates::menu_title(&updates::state()),
        )
    }

    fn menu_open(&self) {
        if !due(
            &mut lock(&self.measure_asked),
            Instant::now(),
            ipc::MEASURE_ASK_EVERY,
        ) {
            return;
        }
        // The tunnel pings the exit nodes only while one is wanted, or for a while after this (#25). Without an
        // answer, or from a tunnel of the version before, the menu shows what it knows.
        if let Ok(Some(manager)) = Manager::load()
            && manager.status() == VpnStatus::Connected
        {
            let _ = run::ask(&manager, &Request::MeasureExitNodes);
        }
    }

    fn wait_for_change(&self, seen: Option<u64>) -> Waited {
        let Ok(manager) = run::installed() else {
            return Waited::NoTunnel;
        };
        if manager.status() != VpnStatus::Connected {
            return Waited::NoTunnel;
        }
        match run::ask(&manager, &Request::WaitForChange { seen }) {
            Ok(ipc::Response::Changed { count }) => Waited::Changed(count),
            // A tunnel of the version before, or a message macOS dropped: asked every few seconds meanwhile.
            Ok(_) | Err(_) => Waited::CantTell,
        }
    }

    fn quitting(&self) {
        // While it doesn't run, it installs no update: control is told so, not left with a yes.
        run::tell_no_updates();
        // Block always wins: a window to sign in to a portal doesn't outlive the app (ADR 0013). The user's quit
        // stopped the tunnel, and the window with it.
        if !*lock(&self.portal_window) || self.user_quit.load(Ordering::Relaxed) {
            return;
        }
        if let Err(why) = run::installed().and_then(|m| run::end_portal_window(&m)) {
            log_failure(
                "the window to sign in to this network could not be ended",
                &why,
            );
        }
    }

    fn act(&self, action: MenuAction, changed: &dyn Fn()) {
        if action == MenuAction::Quit {
            self.quit();
            return;
        }
        let until = Until::of(&action);
        let before = match &action {
            MenuAction::Install => {
                Some("Allow Taillight in System Settings when macOS asks.".into())
            }
            MenuAction::SignIn => Some("Opening the sign-in page…".into()),
            MenuAction::SendFiles { target, .. } => Some(format!("Sending to {target}…")),
            _ => None,
        };
        self.set_notice(before, until);
        changed();
        let failure = failure(&action);
        let sends_files = matches!(action, MenuAction::SendFiles { .. });
        let result = match action {
            MenuAction::Install => run::install().map(|()| None),
            MenuAction::Connect | MenuAction::Disconnect => {
                let Some(result) = self.turn(matches!(action, MenuAction::Connect), changed) else {
                    return;
                };
                result
            }
            MenuAction::ExitNode(name) => {
                let _changing = lock(&run::CHANGING);
                run::load_settings()
                    .and_then(|settings| {
                        run::apply(&taillight_core::Settings {
                            exit_nodes: name,
                            ..settings
                        })
                    })
                    .map(|()| None)
            }
            // The menu bar opens the windows and copies itself, on the main thread.
            MenuAction::Traffic
            | MenuAction::Settings
            | MenuAction::Updates
            | MenuAction::Copy(_)
            | MenuAction::ChooseFiles(_)
            | MenuAction::ConfirmPortalWindow
            | MenuAction::Quit => Ok(None),
            MenuAction::OpenLink(url) => run::open_link(&url).map(|()| None),
            MenuAction::CheckForPortal => run::installed()
                .and_then(|m| run::check_for_portal(&m))
                .map(|()| None),
            MenuAction::PortalWindow(true) => run::installed()
                .and_then(|m| run::open_portal_window(&m))
                // Known at once, not at the next state, so that quitting right away still ends it.
                .inspect(|()| *lock(&self.portal_window) = true)
                .map(|()| {
                    Some("Sign in in your browser. Taillight blocks again within 5 minutes.".into())
                }),
            MenuAction::PortalWindow(false) => run::installed()
                .and_then(|m| run::end_portal_window(&m))
                .map(|()| None),
            MenuAction::SendFiles { target, files } => run::installed()
                .and_then(|m| run::ask_status(&m))
                .and_then(|status| run::send_files(&status, &target, &files))
                .and_then(|results| sent_line(&target, &results))
                .map(|line| {
                    notification::post("taildrop-sent", &line, "");
                    None
                }),
            MenuAction::SignIn => run::installed()
                .and_then(|m| run::start_login(&m))
                .map(|url| url.map(|_| "Continue in your browser to sign in.".into())),
        };
        let after = result.unwrap_or_else(|why| {
            if sends_files {
                log_private_failure("files could not be sent", &why);
            } else {
                log_failure(&failure, &why);
            }
            Some(failure)
        });
        self.set_notice(after, until);
    }
}

/// What the menu says when `action` failed. The system log says why.
fn failure(action: &MenuAction) -> String {
    match action {
        MenuAction::Install => {
            "Taillight could not be set up. Choose Install… to try again.".into()
        }
        MenuAction::Connect => "Taillight could not connect. Turn it on to try again.".into(),
        MenuAction::Disconnect => "Taillight could not disconnect. Try again.".into(),
        MenuAction::ExitNode(_) => "The exit node could not be changed. Choose it again.".into(),
        MenuAction::SignIn => {
            "The sign-in page could not be opened. Choose Sign In… to try again.".into()
        }
        MenuAction::SendFiles { target, files } if files.len() == 1 => {
            format!(
                "The file could not be sent to {target}. Check that it is online, then try again."
            )
        }
        MenuAction::SendFiles { target, .. } => {
            format!("Not everything was sent to {target}. Check that it is online, then try again.")
        }
        MenuAction::CheckForPortal => "This network could not be checked. Try again.".into(),
        MenuAction::PortalWindow(true) => {
            "Taillight could not let you sign in to this network. Turn off the exit node instead."
                .into()
        }
        MenuAction::PortalWindow(false) => "The sign-in could not be ended. Try again.".into(),
        MenuAction::OpenLink(_) => "The page could not be opened.".into(),
        MenuAction::Traffic
        | MenuAction::Settings
        | MenuAction::Updates
        | MenuAction::Copy(_)
        | MenuAction::ChooseFiles(_)
        | MenuAction::ConfirmPortalWindow
        | MenuAction::Quit => "That did not work. Try again.".into(),
    }
}

/// The tunnel as the menu sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tunnel {
    /// No VPN configuration yet.
    NotInstalled,
    /// Disconnected.
    Down,
    /// Coming up.
    Connecting,
    /// Going down.
    Disconnecting,
    /// Connected, with the tunnel's status.
    Up(Box<Status>),
    /// It gave no answer, and why.
    Unknown(String),
}

impl Tunnel {
    /// The tunnel while the user's switch is being turned to `on`, before macOS says so too.
    fn while_turning(self, on: Option<bool>) -> Self {
        match (on, self) {
            (Some(true), Tunnel::Down) => Tunnel::Connecting,
            (Some(false), Tunnel::Up(_) | Tunnel::Connecting | Tunnel::Unknown(_)) => {
                Tunnel::Disconnecting
            }
            (_, tunnel) => tunnel,
        }
    }
}

fn item(title: &str, detail: &str, action: MenuAction) -> MenuItem {
    MenuItem {
        title: title.into(),
        detail: detail.into(),
        action,
        key: "",
        checked: false,
        enabled: true,
    }
}

/// The Exit Node submenu: Off, Automatic, then each device that offers itself, in the order they are
/// tried and with how it is doing (ADR 0007). The check mark is on Off or Automatic if that is the choice,
/// and otherwise on the device in use. Choosing a device makes it the only one wanted.
fn exit_node_menu(status: &Status) -> MenuEntry {
    let choice = |title: &str, wanted: Vec<String>| MenuItem {
        checked: status.exit_nodes == wanted,
        ..item(title, "", MenuAction::ExitNode(wanted))
    };
    let (off, automatic) = (
        choice("Off", Vec::new()),
        choice("Automatic", vec![AUTO.into()]),
    );
    let one_of_them = !off.checked && !automatic.checked;
    let mut entries = vec![MenuEntry::Item(off), MenuEntry::Item(automatic)];
    let mut offering: Vec<_> = status
        .peers
        .iter()
        .filter(|d| d.offers_exit_node())
        .collect();
    let candidate = |id: &str| status.exit_candidates.iter().position(|c| c.id == id);
    offering.sort_by_key(|d| (!d.online, candidate(&d.id).unwrap_or(usize::MAX)));
    if !offering.is_empty() {
        entries.push(MenuEntry::Separator);
    }
    for device in offering {
        let detail = match candidate(&device.id) {
            _ if !device.online => "Offline".into(),
            Some(i) => quality(&status.exit_candidates[i]),
            None => "Not measured yet".into(),
        };
        entries.push(MenuEntry::Item(MenuItem {
            checked: one_of_them && status.exit_node_id.as_deref() == Some(device.id.as_str()),
            enabled: device.online,
            ..item(
                &device.name,
                &detail,
                MenuAction::ExitNode(vec![status.exit_node_name(device)]),
            )
        }));
    }
    let detail = match exit_node_name(status) {
        Some(name) if chosen_by_auto(status) => format!("{name} (auto)"),
        Some(name) => name.into(),
        None if status.exit_node.is_some() => "None working".into(),
        None => "Off".into(),
    };
    MenuEntry::Submenu {
        title: "Exit Node".into(),
        detail,
        entries,
    }
}

/// How an exit node is doing, for its menu item: the round trip, and whether it is relayed, loses
/// packets or failed lately.
fn quality(c: &ExitCandidate) -> String {
    let Some(score) = c.score_ms else {
        return "Not measured yet".into();
    };
    let mut parts = vec![format!("{} ms", c.round_trip_ms.unwrap_or(score))];
    if !c.direct {
        parts.push("relayed".into());
    }
    if c.loss_percent > 0 {
        parts.push(format!("{}% lost", c.loss_percent));
    }
    if c.failed_recently {
        parts.push("failed recently".into());
    }
    parts.join(", ")
}

/// Whether Taillight picked the exit node in use, as `auto` lets it.
fn chosen_by_auto(status: &Status) -> bool {
    status
        .exit_candidates
        .iter()
        .any(|c| c.automatic && status.exit_node_id.as_deref() == Some(c.id.as_str()))
}

/// The name of the exit node in use, if one is.
pub(crate) fn exit_node_name(status: &Status) -> Option<&str> {
    let id = status.exit_node_id.as_deref()?;
    let peer = status.peers.iter().find(|d| d.id == id).map(|d| &d.name);
    let candidate = || {
        status
            .exit_candidates
            .iter()
            .find(|c| c.id == id)
            .map(|c| &c.name)
    };
    peer.or_else(candidate).map(String::as_str)
}

/// How internet traffic leaves this Mac. As the icon, it goes by the exit node the tunnel uses, not by its name: one
/// that has dropped out of the peers still carries the traffic.
fn route(status: &Status) -> String {
    match (&status.exit_node_id, exit_node_name(status)) {
        (Some(_), Some(name)) => format!("Internet traffic leaves through {name}"),
        (Some(_), None) => "Internet traffic leaves through an exit node".into(),
        (None, _) if status.exit_node.is_some() => {
            "No exit node is working, so internet traffic leaves directly".into()
        }
        (None, _) => "Internet traffic leaves directly".into(),
    }
}

/// `text` with a capital first letter, as a line of the menu starts.
pub(crate) fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// The switch's name for VoiceOver where on means connected, and where it does not.
const CONNECTED: &str = "Connected";
const TAILLIGHT: &str = "Taillight";

/// The header's words and switch; there is no warning.
fn header(title: &str, detail: &str, switch: Option<bool>) -> Header {
    Header {
        title: title.into(),
        detail: detail.into(),
        switch,
        switch_name: TAILLIGHT.into(),
        ..Header::default()
    }
}

/// What the user has to hear of even with the menu closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trouble {
    /// No exit node works, and internet traffic is blocked.
    Blocked,
    /// The tunnel stopped working, and internet traffic is blocked.
    StoppedAndBlocked,
    /// The tunnel stopped working, and internet traffic leaves directly.
    Stopped,
}

/// The trouble there is, if any. Blocking is no trouble while the tunnel starts, when that is how it should be.
fn trouble(status: &Status) -> Option<Trouble> {
    match status.state {
        State::Running if status.blocking => Some(Trouble::Blocked),
        State::Stopped if status.blocking => Some(Trouble::StoppedAndBlocked),
        State::Stopped => Some(Trouble::Stopped),
        _ => None,
    }
}

impl Trouble {
    /// The notification's title and text.
    fn words(self) -> (&'static str, &'static str) {
        match self {
            Trouble::Blocked => (
                "Internet blocked",
                "No exit node is working, so Taillight stopped internet traffic. To go online without \
                 one, choose Turn Off Exit Node in the Taillight menu.",
            ),
            Trouble::StoppedAndBlocked => (
                "Internet blocked",
                "Taillight stopped working, so internet traffic is blocked. Turn Taillight off and on to \
                 try again. To go online without an exit node, choose Turn Off Exit Node in its menu.",
            ),
            Trouble::Stopped => (
                "Taillight stopped",
                "Your devices can’t be reached, and internet traffic doesn’t go through an exit node. Turn \
                 Taillight off and on to try again.",
            ),
        }
    }
}

/// The note while the keys stay in their file although they should be in the Keychain.
const KEYS_NOT_IN_KEYCHAIN: &str = "This Mac’s keys couldn’t move to the Keychain";
const EXIT_NODE_RESOLVERS_DEFAULTED: &str =
    "No DNS servers set for the exit node: using Taillight’s defaults";

/// The header while the tunnel is up.
fn up_header(status: &Status) -> Header {
    let on = Some(true);
    let mut header = match status.state {
        State::Running if status.portal_window_left.is_some() => {
            let left = status.portal_window_left.unwrap_or_default();
            header(
                "Signing in to this network",
                &format!(
                    "{}:{:02} left, then Taillight blocks again",
                    left / 60,
                    left % 60
                ),
                on,
            )
        }
        State::Running if status.blocking => Header {
            alert: true,
            ..header(
                "Internet blocked",
                "No exit node is working, so Taillight stopped internet traffic",
                on,
            )
        },
        State::Running => Header {
            switch_name: CONNECTED.into(),
            graph: true,
            ..header("Connected", &route(status), on)
        },
        State::NeedsLogin => header("Signed out", "Sign in to reach your devices", on),
        State::NeedsMachineAuth => header(
            "Waiting for approval",
            "An admin of your network has to approve this Mac",
            on,
        ),
        State::Stopped if status.blocking => Header {
            alert: true,
            ..header(
                "Internet blocked",
                "Taillight stopped working. Turn it off and on to try again",
                on,
            )
        },
        State::NoState | State::Starting => header("Connecting…", "Looking for your network", on),
        State::Stopped => header("Stopped", "Turn Taillight off and on to try again", on),
    };
    header
        .notes
        .extend(cli::key_expiry_line(status, cli::now()));
    if status.keys_not_in_keychain {
        header.alert = true;
        header.notes.push(KEYS_NOT_IN_KEYCHAIN.into());
    }
    if status.dns_unusable {
        header
            .notes
            .push("Your network’s DNS servers can’t be used".into());
    }
    if status.exit_node_resolvers_defaulted {
        header.notes.push(EXIT_NODE_RESOLVERS_DEFAULTED.into());
    }
    if let Some(note) = portal_note(status) {
        header.alert = true;
        header.notes.push(note.into());
    }
    if let Some(note) = cli::tailnet_lock_note(status) {
        // Connected, but devices that check signatures don't take this Mac, or this Mac doesn't take them.
        header.alert = true;
        header.notes.push(note.into());
    }
    for message in &status.control_messages {
        header.alert |= message.impacts_connectivity || message.severity == "high";
        header.notes.push(message.line());
    }
    header
}

/// A link for each of control's messages that has one, in any state: control may say what is wrong before this Mac
/// has connected, as when it sends it without addresses (fork #59).
fn control_links(status: &Status) -> Vec<MenuEntry> {
    let mut entries: Vec<MenuEntry> = status
        .control_messages
        .iter()
        .filter(|m| m.action_url.starts_with("https://"))
        .map(|m| {
            let label = match m.action_label.trim() {
                "" => "Learn More",
                label => label,
            };
            MenuEntry::Item(item(
                &format!("{label}…"),
                "",
                MenuAction::OpenLink(m.action_url.clone()),
            ))
        })
        .collect();
    if !entries.is_empty() {
        entries.push(MenuEntry::Separator);
    }
    entries
}

/// The way to the internet while it is blocked.
fn way_out() -> MenuEntry {
    MenuEntry::Item(item(
        "Turn Off Exit Node",
        "",
        MenuAction::ExitNode(Vec::new()),
    ))
}

/// What the menu says of a captive portal, if anything (ADR 0013).
fn portal_note(status: &Status) -> Option<&'static str> {
    if status.portal_window_left.is_some() {
        return None;
    }
    match status.captive_portal? {
        CaptivePortal::Found => Some(PORTAL_FOUND),
        CaptivePortal::Maybe => Some(PORTAL_MAYBE),
    }
}

const PORTAL_FOUND: &str = "This network wants a sign-in";

/// What the notification of a portal says to do: what the menu offers, which is no window if a company forbids it.
fn portal_advice(window_forbidden: bool) -> &'static str {
    if window_forbidden {
        "Taillight keeps blocking internet traffic. To sign in, choose Turn Off Exit Node in the Taillight menu."
    } else {
        "Taillight keeps blocking internet traffic until you sign in. Choose Sign In to This Network in the Taillight \
         menu."
    }
}
const PORTAL_MAYBE: &str = "No internet through the exit node. This network may want a sign-in";

/// What can be done about a captive portal, first in the menu (ADR 0013).
fn portal_entries(status: &Status) -> Vec<MenuEntry> {
    if status.portal_window_left.is_some() {
        return vec![MenuEntry::Item(item(
            "End Sign-In",
            "",
            MenuAction::PortalWindow(false),
        ))];
    }
    match status.captive_portal {
        Some(CaptivePortal::Found) if !status.portal_window_forbidden => {
            vec![MenuEntry::Item(item(
                "Sign In to This Network…",
                "",
                MenuAction::ConfirmPortalWindow,
            ))]
        }
        Some(CaptivePortal::Maybe) => vec![MenuEntry::Item(item(
            "Check This Network",
            "",
            MenuAction::CheckForPortal,
        ))],
        _ => Vec::new(),
    }
}

/// The entries while this Mac is on the network.
fn running_entries(status: &Status) -> Vec<MenuEntry> {
    let mut entries = portal_entries(status);
    if status.blocking {
        entries.push(way_out());
    }
    if !entries.is_empty() {
        entries.push(MenuEntry::Separator);
    }
    if let Some(me) = &status.this_device {
        entries.push(MenuEntry::Submenu {
            title: "This Device".into(),
            // Its address, the thing most often looked up, as Exit Node shows its choice.
            detail: if me.ipv4 == Ipv4Addr::UNSPECIFIED {
                String::new()
            } else {
                me.ipv4.to_string()
            },
            entries: copy_entries(me),
        });
    }
    entries.push(exit_node_menu(status));
    entries.push(MenuEntry::Submenu {
        title: "Devices".into(),
        detail: String::new(),
        entries: device_entries(status),
    });
    entries.push(MenuEntry::Separator);
    entries.push(MenuEntry::Item(item(
        "Show Traffic",
        "",
        MenuAction::Traffic,
    )));
    entries
}

/// The menu's contents.
pub fn menu_state(tunnel: Tunnel, notice: Option<&str>) -> MenuState {
    let (mut header, mut entries, icon) = match tunnel {
        Tunnel::NotInstalled => (
            header(
                "Not set up",
                "Installing adds Taillight to this Mac’s network settings",
                None,
            ),
            vec![MenuEntry::Item(item("Install…", "", MenuAction::Install))],
            Icon::Off,
        ),
        Tunnel::Down => (
            Header {
                switch_name: CONNECTED.into(),
                ..header(
                    "Not connected",
                    "Your other devices can’t be reached",
                    Some(false),
                )
            },
            Vec::new(),
            Icon::Off,
        ),
        Tunnel::Connecting => (
            header("Connecting…", "Looking for your network", Some(true)),
            Vec::new(),
            Icon::Off,
        ),
        Tunnel::Disconnecting => (
            header("Disconnecting…", "", Some(false)),
            Vec::new(),
            Icon::Off,
        ),
        Tunnel::Unknown(_) => (
            Header {
                alert: true,
                ..header(
                    "Taillight is not answering",
                    "Turn it off and on to try again",
                    Some(true),
                )
            },
            Vec::new(),
            Icon::Off,
        ),
        Tunnel::Up(status) => {
            let mut entries = control_links(&status);
            entries.extend(match status.state {
                State::Running => running_entries(&status),
                State::NeedsLogin => {
                    vec![MenuEntry::Item(item("Sign In…", "", MenuAction::SignIn))]
                }
                // Before it has connected, or when it could not.
                _ if status.blocking => vec![way_out()],
                _ => Vec::new(),
            });
            // Blocked also before it has connected, or when it could not start: the tunnel holds traffic back then too.
            let icon = match status.state {
                _ if status.blocking => Icon::Blocked,
                State::Running if status.exit_node_id.is_some() => Icon::ThroughExitNode,
                State::Running => Icon::Connected,
                _ => Icon::Off,
            };
            (up_header(&status), entries, icon)
        }
    };
    header.notes.extend(notice.map(str::to_owned));
    entries.push(MenuEntry::Item(MenuItem {
        key: ",",
        ..item("Settings…", "", MenuAction::Settings)
    }));
    MenuState {
        header,
        entries,
        icon,
    }
}

/// The menu with its item about updates, above Settings….
pub(crate) fn with_updates(mut menu: MenuState, title: &str) -> MenuState {
    let before_settings = menu.entries.len().saturating_sub(1);
    let item = MenuEntry::Item(item(title, "", MenuAction::Updates));
    menu.entries.insert(before_settings, item);
    menu
}

/// The account this Mac is signed in with, as its login name.
pub(crate) fn account(status: &Status) -> Option<&str> {
    let me = status.this_device.as_ref()?;
    let user = status.users.iter().find(|u| u.id == me.user_id)?;
    Some(user.login_name.as_str()).filter(|n| !n.is_empty())
}

/// What sending said: how many files went, or the first failure.
fn sent_line(target: &str, results: &[Result<u64, String>]) -> Result<String, String> {
    if let Some(Err(message)) = results.iter().find(|result| result.is_err()) {
        return Err(message.clone());
    }
    Ok(match results.len() {
        1 => format!("Sent a file to {target}"),
        n => format!("Sent {n} files to {target}"),
    })
}

/// The groups of the Devices submenu, in its order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    /// The user's own.
    Yours,
    /// What works for others: a device with tags, or one of the user's that is an exit node or routes a
    /// subnet.
    Servers,
    /// Other people's.
    Shared,
}

impl Group {
    const ALL: [Group; 3] = [Group::Yours, Group::Servers, Group::Shared];

    fn title(self) -> &'static str {
        match self {
            Group::Yours => "Your Devices",
            Group::Servers => "Servers",
            Group::Shared => "Shared with You",
        }
    }

    fn of(device: &Device, me: Option<&Device>) -> Self {
        let mine = me.is_some_and(|me| me.user_id == device.user_id);
        // A device from another tailnet may have tags there.
        if device.unsigned_peer_api_only || !(mine || device.tagged) {
            Group::Shared
        } else if device.tagged || device.offers_exit_node() || !device.subnet_routes.is_empty() {
            Group::Servers
        } else {
            Group::Yours
        }
    }
}

/// The Devices submenu: the other devices by group, those online first. Each opens what can be done
/// with it.
fn device_entries(status: &Status) -> Vec<MenuEntry> {
    let me = status.this_device.as_ref();
    let targets = taildrop::targets(status);
    let mut entries = Vec::new();
    for group in Group::ALL {
        let mut devices: Vec<&Device> = status
            .peers
            .iter()
            .filter(|device| Group::of(device, me) == group)
            .collect();
        if devices.is_empty() {
            continue;
        }
        devices.sort_by_key(|device| !device.online);
        if !entries.is_empty() {
            entries.push(MenuEntry::Separator);
        }
        entries.push(MenuEntry::Heading(group.title().into()));
        entries.extend(devices.into_iter().map(|device| {
            device_menu(device, targets.iter().any(|target| target.id == device.id))
        }));
    }
    if entries.is_empty() {
        entries.push(MenuEntry::Item(MenuItem {
            enabled: false,
            ..item("No other devices yet", "", MenuAction::Copy(String::new()))
        }));
    }
    entries
}

/// What can be copied of a device. What it does not have is left out.
fn copy_entries(device: &Device) -> Vec<MenuEntry> {
    let address = device.known_ipv4().map(|a| a.to_string());
    let long = device.known_ipv6();
    let (name, full) = (device.name.clone(), device.dns_name.clone());
    let rows = [
        ("Copy Address", address.clone(), address),
        (
            "Copy IPv6 Address",
            long.map(|a| a.to_string()),
            long.map(shortened),
        ),
        ("Copy Name", Some(name.clone()), Some(name)),
        ("Copy Full Name", Some(full.clone()), Some(full)),
    ];
    rows.into_iter()
        .filter_map(|(title, text, detail)| {
            let text = text.filter(|text| !text.is_empty())?;
            let detail = detail.unwrap_or_default();
            Some(MenuEntry::Item(item(
                title,
                &detail,
                MenuAction::Copy(text),
            )))
        })
        .collect()
}

/// An IPv6 address by its first and last group, such as `fd7a:…:6c12`.
fn shortened(address: Ipv6Addr) -> String {
    let [first, .., last] = address.segments();
    format!("{first:x}:…:{last:x}")
}

/// One device: its name, what is worth knowing, and what can be done with it.
fn device_menu(device: &Device, takes_files: bool) -> MenuEntry {
    let address = device.address_text();
    let detail = if !device.online {
        "Offline"
    } else if device.offers_exit_node() {
        "Exit node"
    } else {
        &address
    };
    let mut entries = copy_entries(device);
    if takes_files {
        entries.push(MenuEntry::Separator);
        entries.push(MenuEntry::Item(item(
            "Send File…",
            "",
            MenuAction::ChooseFiles(device.name.clone()),
        )));
    }
    MenuEntry::Submenu {
        title: device.name.clone(),
        detail: detail.into(),
        entries,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use taillight_core::ipc::{ControlMessage, TailnetLock};

    use super::*;

    fn device(name: &str, last: u8) -> Device {
        Device {
            id: format!("id-{name}"),
            name: name.into(),
            dns_name: format!("{name}.example.ts.net"),
            ipv4: Ipv4Addr::new(100, 64, 0, last),
            ipv6: Ipv6Addr::new(
                0xfd7a,
                0x115c,
                0xa1e0,
                0,
                0,
                0,
                0x12,
                0x6c00 + u16::from(last),
            ),
            online: true,
            user_id: 7,
            ..Device::default()
        }
    }

    fn running(peers: Vec<Device>) -> Status {
        Status {
            state: State::Running,
            this_device: Some(device("macbook", 1)),
            peers,
            ..Status::default()
        }
    }

    fn up(status: Status) -> MenuState {
        menu_state(Tunnel::Up(Box::new(status)), None)
    }

    /// The titles of `entries`, with what is at their right.
    fn lines(entries: &[MenuEntry]) -> Vec<String> {
        entries
            .iter()
            .map(|entry| match entry {
                MenuEntry::Item(MenuItem { title, detail, .. })
                | MenuEntry::Submenu { title, detail, .. } => {
                    format!("{title} {detail}").trim_end().to_string()
                }
                MenuEntry::Heading(title) => format!("# {title}"),
                MenuEntry::Separator => "-".into(),
            })
            .collect()
    }

    fn submenu<'a>(entries: &'a [MenuEntry], wanted: &str) -> &'a [MenuEntry] {
        entries
            .iter()
            .find_map(|entry| match entry {
                MenuEntry::Submenu { title, entries, .. } if title == wanted => Some(entries),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no submenu {wanted}"))
    }

    fn checked(entries: &[MenuEntry]) -> Vec<&str> {
        entries
            .iter()
            .filter_map(|entry| match entry {
                MenuEntry::Item(item) if item.checked => Some(item.title.as_str()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_open_menu_asks_for_measuring_at_most_every_so_often() {
        let start = Instant::now();
        let every = ipc::MEASURE_ASK_EVERY;
        let mut last = None;
        assert!(due(&mut last, start, every));
        assert!(!due(&mut last, start + Duration::from_secs(1), every));
        assert!(due(&mut last, start + every, every));
    }

    #[test]
    fn updates_come_right_above_settings() {
        let menu = with_updates(up(running(vec![])), "Update to 0.1.1…");
        let lines = lines(&menu.entries);
        assert_eq!(lines[lines.len() - 2..], ["Update to 0.1.1…", "Settings…"]);
    }

    #[test]
    fn only_the_last_turn_of_the_switch_counts() {
        let mut turning = Turning::default();
        let on = turning.start(true);
        let off = turning.start(false);
        assert!(!turning.end(on), "it was turned back");
        assert_eq!(turning.to, Some(false), "still turning off");
        assert!(turning.end(off));
        assert_eq!(turning.to, None);
    }

    #[test]
    fn the_switch_is_called_connected_only_where_that_is_true() {
        let name = |tunnel| menu_state(tunnel, None).header.switch_name;
        assert_eq!(name(Tunnel::Down), CONNECTED);
        assert_eq!(name(Tunnel::Connecting), TAILLIGHT);
        assert_eq!(name(Tunnel::Unknown("no answer".into())), TAILLIGHT);
        let up = |state| {
            let status = Status {
                state,
                ..Status::default()
            };
            name(Tunnel::Up(Box::new(status)))
        };
        assert_eq!(up(State::Running), CONNECTED);
        assert_eq!(up(State::Starting), TAILLIGHT);
    }

    #[test]
    fn the_switch_is_there_whenever_there_is_something_to_connect() {
        let switch = |tunnel| menu_state(tunnel, None).header.switch;
        assert_eq!(switch(Tunnel::NotInstalled), None);
        assert_eq!(switch(Tunnel::Down), Some(false));
        assert_eq!(switch(Tunnel::Connecting), Some(true));
        assert_eq!(switch(Tunnel::Disconnecting), Some(false));
        assert_eq!(switch(Tunnel::Up(Box::default())), Some(true));
        assert_eq!(switch(Tunnel::Unknown("no answer".into())), Some(true));
    }

    #[test]
    fn a_turned_switch_shows_at_once() {
        let up = || Tunnel::Up(Box::default());
        assert_eq!(Tunnel::Down.while_turning(Some(true)), Tunnel::Connecting);
        assert_eq!(up().while_turning(Some(true)), up());
        assert_eq!(up().while_turning(Some(false)), Tunnel::Disconnecting);
        assert_eq!(Tunnel::Down.while_turning(Some(false)), Tunnel::Down);
        assert_eq!(up().while_turning(None), up());
    }

    #[test]
    fn every_state_ends_with_settings_and_offers_the_next_step() {
        let entries = |tunnel| lines(&menu_state(tunnel, None).entries);
        assert_eq!(entries(Tunnel::NotInstalled), ["Install…", "Settings…"]);
        assert_eq!(entries(Tunnel::Down), ["Settings…"]);
        let needs_login = Status {
            state: State::NeedsLogin,
            ..Status::default()
        };
        assert_eq!(
            entries(Tunnel::Up(Box::new(needs_login))),
            ["Sign In…", "Settings…"]
        );
    }

    #[test]
    fn connected_says_how_internet_traffic_leaves() {
        let mini = Device {
            exit_node_option: true,
            ..device("mini", 2)
        };
        let status = Status {
            exit_node: Some("mini (nas failed: no reply through it)".into()),
            exit_node_id: Some("id-mini".into()),
            exit_nodes: vec!["nas".into(), "mini".into()],
            ..running(vec![mini])
        };
        let state = up(status.clone());
        assert_eq!(state.icon, Icon::ThroughExitNode);
        assert!(!state.header.alert);
        assert_eq!(state.header.title, "Connected");
        assert_eq!(state.header.detail, "Internet traffic leaves through mini");
        assert_eq!(
            lines(&state.entries),
            [
                "This Device 100.64.0.1",
                "Exit Node mini",
                "Devices",
                "-",
                "Show Traffic",
                "Settings…"
            ]
        );
        let off = up(running(vec![]));
        assert_eq!(off.icon, Icon::Connected);
        assert_eq!(off.header.detail, "Internet traffic leaves directly");
        assert_eq!(lines(&off.entries)[1], "Exit Node Off");
        // Wanted, none healthy, and the settings say to go directly then.
        let direct = up(Status {
            exit_node_id: None,
            ..status
        });
        assert_eq!(
            direct.header.detail,
            "No exit node is working, so internet traffic leaves directly"
        );
        assert_eq!(direct.icon, Icon::Connected);
    }

    #[test]
    fn icon_header_and_voiceover_say_the_same_way_out() {
        // The exit node in use has dropped out of the peers: it still carries the traffic.
        let gone = up(Status {
            exit_node: Some("mini (first choice)".into()),
            exit_node_id: Some("id-mini".into()),
            ..running(vec![])
        });
        assert_eq!(gone.icon, Icon::ThroughExitNode);
        assert_eq!(
            gone.header.detail,
            "Internet traffic leaves through an exit node"
        );
        // Blocking wins over a stale exit node, in the icon and the header alike.
        let blocked = up(Status {
            exit_node_id: Some("id-mini".into()),
            blocking: true,
            ..running(vec![device("mini", 2)])
        });
        assert_eq!(blocked.icon, Icon::Blocked);
        assert_eq!(blocked.header.title, "Internet blocked");
        // The tunnel could not start, and holds internet traffic back.
        let stopped = up(Status {
            state: State::Stopped,
            problem: "the Keychain can't be read: locked".into(),
            blocking: true,
            ..Status::default()
        });
        assert_eq!(stopped.icon, Icon::Blocked);
        assert_eq!(stopped.header.title, "Internet blocked");
        assert!(stopped.header.alert);
        assert_eq!(lines(&stopped.entries)[0], "Turn Off Exit Node");
    }

    #[test]
    fn the_user_hears_when_the_tunnel_stops_working() {
        let of = |state, blocking| {
            trouble(&Status {
                state,
                blocking,
                ..Status::default()
            })
        };
        assert_eq!(of(State::Running, true), Some(Trouble::Blocked));
        assert_eq!(of(State::Stopped, true), Some(Trouble::StoppedAndBlocked));
        assert_eq!(of(State::Stopped, false), Some(Trouble::Stopped));
        for (state, blocking) in [
            (State::Running, false),
            (State::Starting, true),
            (State::NeedsLogin, false),
        ] {
            assert_eq!(of(state, blocking), None, "{state:?}");
        }
    }

    #[test]
    fn a_peer_that_may_reach_only_the_peerapi_is_not_offered_as_exit_node() {
        let shared = Device {
            exit_node_option: true,
            unsigned_peer_api_only: true,
            ..device("shared", 2)
        };
        let nas = Device {
            exit_node_option: true,
            ..device("nas", 3)
        };
        let state = up(running(vec![shared.clone(), nas]));
        let Some(MenuEntry::Submenu { entries, .. }) = state
            .entries
            .iter()
            .find(|e| matches!(e, MenuEntry::Submenu { title, .. } if title == "Exit Node"))
        else {
            panic!("no Exit Node submenu");
        };
        let titles: Vec<&str> = entries
            .iter()
            .filter_map(|e| match e {
                MenuEntry::Item(item) => Some(item.title.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(titles, ["Off", "Automatic", "nas"]);
        assert_eq!(Group::of(&shared, None), Group::Shared);
    }

    #[test]
    fn blocking_warns_and_has_the_way_out_first() {
        let state = up(Status {
            exit_node: Some("none healthy, blocking: gone not found".into()),
            exit_nodes: vec!["gone".into()],
            blocking: true,
            ..running(vec![])
        });
        assert_eq!(state.icon, Icon::Blocked);
        assert!(state.header.alert);
        assert_eq!(state.header.title, "Internet blocked");
        assert_eq!(
            state.entries[0],
            MenuEntry::Item(item(
                "Turn Off Exit Node",
                "",
                MenuAction::ExitNode(Vec::new())
            ))
        );
    }

    #[test]
    fn the_way_out_is_there_before_it_has_connected() {
        for state in [State::Starting, State::Stopped] {
            let menu = up(Status {
                state,
                blocking: true,
                ..Status::default()
            });
            assert_eq!(menu.entries[0], way_out(), "{state:?}");
        }
    }

    #[test]
    fn two_exit_nodes_of_one_name_are_chosen_by_their_full_names() {
        let node = |id: &str, tailnet: &str| Device {
            id: id.into(),
            name: "attic".into(),
            dns_name: format!("attic.{tailnet}.ts.net"),
            exit_node_option: true,
            online: true,
            ..Device::default()
        };
        let status = running(vec![node("1", "example"), node("2", "other")]);
        let MenuEntry::Submenu { entries, .. } = exit_node_menu(&status) else {
            panic!("a submenu")
        };
        for name in ["attic.example.ts.net", "attic.other.ts.net"] {
            let wanted = MenuAction::ExitNode(vec![name.into()]);
            let chosen =
                |entry: &MenuEntry| matches!(entry, MenuEntry::Item(it) if it.action == wanted);
            assert!(entries.iter().any(chosen), "{name}");
        }
    }

    #[test]
    fn what_a_device_does_not_have_is_left_out() {
        let new = Device {
            name: "macbook".into(),
            ..Device::default()
        };
        assert_eq!(lines(&copy_entries(&new)), ["Copy Name macbook"]);
        let this = up(running(vec![])).entries;
        assert_eq!(
            lines(submenu(&this, "This Device")),
            [
                "Copy Address 100.64.0.1",
                "Copy IPv6 Address fd7a:…:6c01",
                "Copy Name macbook",
                "Copy Full Name macbook.example.ts.net"
            ]
        );
    }

    #[test]
    fn no_answer_says_what_to_do_and_not_why() {
        let state = menu_state(Tunnel::Unknown("XPC error 4".into()), None);
        assert!(state.header.alert);
        assert_eq!(state.header.title, "Taillight is not answering");
        assert_eq!(state.header.detail, "Turn it off and on to try again");
        assert!(state.header.notes.is_empty());
    }

    #[test]
    fn devices_are_in_groups_with_those_online_first() {
        let status = Status {
            taildrop: true,
            ..running(vec![
                Device {
                    online: false,
                    ..device("old-imac", 6)
                },
                Device {
                    peerapi_port: Some(41000),
                    ..device("phone", 5)
                },
                Device {
                    exit_node_option: true,
                    ..device("home-nas", 4)
                },
                Device {
                    user_id: 99,
                    tagged: true,
                    ..device("web", 8)
                },
                Device {
                    user_id: 8,
                    peerapi_port: Some(41000),
                    ..device("printer", 9)
                },
                Device {
                    user_id: 8,
                    tagged: true,
                    unsigned_peer_api_only: true,
                    ..device("their-server", 10)
                },
            ])
        };
        let state = up(status);
        let devices = submenu(&state.entries, "Devices");
        assert_eq!(
            lines(devices),
            [
                "# Your Devices",
                "phone 100.64.0.5",
                "old-imac Offline",
                "-",
                "# Servers",
                "home-nas Exit node",
                "web 100.64.0.8",
                "-",
                "# Shared with You",
                "printer 100.64.0.9",
                "their-server 100.64.0.10",
            ]
        );
        assert_eq!(
            submenu(devices, "phone"),
            [
                MenuEntry::Item(item(
                    "Copy Address",
                    "100.64.0.5",
                    MenuAction::Copy("100.64.0.5".into())
                )),
                MenuEntry::Item(item(
                    "Copy IPv6 Address",
                    "fd7a:…:6c05",
                    MenuAction::Copy("fd7a:115c:a1e0::12:6c05".into())
                )),
                MenuEntry::Item(item("Copy Name", "phone", MenuAction::Copy("phone".into()))),
                MenuEntry::Item(item(
                    "Copy Full Name",
                    "phone.example.ts.net",
                    MenuAction::Copy("phone.example.ts.net".into())
                )),
                MenuEntry::Separator,
                MenuEntry::Item(item(
                    "Send File…",
                    "",
                    MenuAction::ChooseFiles("phone".into())
                )),
            ]
        );
        // Not online, no PeerAPI, or someone else's.
        for other in ["old-imac", "home-nas", "printer"] {
            assert_eq!(submenu(devices, other).len(), 4, "{other}");
        }
        assert_eq!(
            lines(submenu(&up(running(vec![])).entries, "Devices")),
            ["No other devices yet"]
        );
    }

    #[test]
    fn exit_nodes_show_how_they_do_in_the_order_they_are_tried() {
        let exit = |name, last, online| Device {
            exit_node_option: true,
            online,
            ..device(name, last)
        };
        let candidate = |name: &str, ms| ExitCandidate {
            id: format!("id-{name}"),
            name: name.into(),
            score_ms: ms,
            round_trip_ms: ms,
            direct: name == "pi",
            automatic: true,
            ..ExitCandidate::default()
        };
        let status = Status {
            exit_node: Some("pi (auto, best: 21 ms)".into()),
            exit_node_id: Some("id-pi".into()),
            exit_nodes: vec![AUTO.into()],
            exit_candidates: vec![
                candidate("pi", Some(21)),
                candidate("mini", Some(40)),
                candidate("vps", None),
            ],
            ..running(vec![
                exit("attic", 2, false),
                exit("mini", 3, true),
                exit("pi", 4, true),
                device("phone", 5),
                exit("vps", 6, true),
            ])
        };
        let in_use = |entries: &[MenuEntry]| {
            entries.iter().find_map(|entry| match entry {
                MenuEntry::Submenu { title, detail, .. } if title == "Exit Node" => {
                    Some(detail.clone())
                }
                _ => None,
            })
        };
        let mut chosen = Status {
            exit_nodes: vec!["pi".into()],
            ..status.clone()
        };
        for c in &mut chosen.exit_candidates {
            c.automatic = false;
        }
        let entries = up(chosen).entries;
        assert_eq!(checked(submenu(&entries, "Exit Node")), ["pi"]);
        assert_eq!(in_use(&entries).as_deref(), Some("pi"));
        let entries = up(status).entries;
        assert_eq!(in_use(&entries).as_deref(), Some("pi (auto)"));
        let nodes = submenu(&entries, "Exit Node");
        assert_eq!(
            lines(nodes),
            [
                "Off",
                "Automatic",
                "-",
                "pi 21 ms",
                "mini 40 ms, relayed",
                "vps Not measured yet",
                "attic Offline",
            ]
        );
        assert_eq!(checked(nodes), ["Automatic"]);
        let MenuEntry::Item(attic) = &nodes[6] else {
            panic!("not an item")
        };
        assert!(!attic.enabled);
        assert_eq!(attic.action, MenuAction::ExitNode(vec!["attic".into()]));
    }

    #[test]
    fn a_key_that_expires_soon_shows_and_an_expired_one_asks_to_sign_in() {
        let soon = Status {
            key_expiry: Some(cli::now() + 3 * 24 * 60 * 60),
            ..running(vec![])
        };
        assert_eq!(
            up(soon).header.notes,
            ["This Mac’s sign-in expires in 3 days"]
        );
        let expired = up(Status {
            state: State::NeedsLogin,
            problem: "this Mac's key has expired: sign in again".into(),
            key_expiry: Some(cli::now() - 60),
            ..Status::default()
        });
        assert_eq!(expired.header.title, "Signed out");
        assert_eq!(expired.header.detail, "Sign in to reach your devices");
        assert!(expired.header.notes.is_empty());
        assert_eq!(lines(&expired.entries)[0], "Sign In…");
    }

    #[test]
    fn the_last_actions_outcome_is_in_the_header() {
        let state = menu_state(Tunnel::Down, Some("Taillight could not connect."));
        assert_eq!(state.header.notes, ["Taillight could not connect."]);
    }

    #[test]
    fn dns_servers_that_cant_be_used_are_said() {
        let status = Status {
            state: State::Running,
            dns_unusable: true,
            ..Status::default()
        };
        let state = menu_state(Tunnel::Up(Box::new(status)), None);
        assert_eq!(
            state.header.notes,
            ["Your network’s DNS servers can’t be used"]
        );
    }

    /// What control says is wrong is shown before this Mac has connected too, as when control sent it without
    /// addresses (fork #59), with a link to its page; only an https one.
    #[test]
    fn what_control_says_is_shown_with_its_link() {
        let why = ControlMessage {
            title: "Reauthentication needed".into(),
            text: "This device's OS changed since it last connected".into(),
            severity: "high".into(),
            impacts_connectivity: true,
            action_url: "https://login.example.com/a/1".into(),
            action_label: "Reauthenticate".into(),
        };
        let plain = ControlMessage {
            title: "Something".into(),
            text: "Something is up".into(),
            severity: "low".into(),
            action_url: "http://example.com".into(),
            ..ControlMessage::default()
        };
        let state = up(Status {
            state: State::Starting,
            control_messages: vec![why, plain],
            ..Status::default()
        });
        assert!(state.header.alert);
        assert_eq!(
            state.header.notes,
            [
                "Reauthentication needed: This device's OS changed since it last connected",
                "Something is up",
            ]
        );
        assert_eq!(
            state.entries[0],
            MenuEntry::Item(item(
                "Reauthenticate…",
                "",
                MenuAction::OpenLink("https://login.example.com/a/1".into()),
            ))
        );
        assert_eq!(state.entries[1], MenuEntry::Separator);
        assert!(!state.entries.iter().any(|e| matches!(e,
            MenuEntry::Item(MenuItem { action: MenuAction::OpenLink(url), .. }) if url.starts_with("http:"))));
        // A low one alone is no alert.
        let low = up(Status {
            state: State::Running,
            control_messages: vec![ControlMessage {
                severity: "low".into(),
                title: "Note".into(),
                ..ControlMessage::default()
            }],
            ..Status::default()
        });
        assert!(!low.header.alert);
    }

    #[test]
    fn no_resolvers_for_the_exit_node_are_said() {
        let status = Status {
            state: State::Running,
            exit_node_resolvers_defaulted: true,
            ..Status::default()
        };
        let state = menu_state(Tunnel::Up(Box::new(status)), None);
        assert_eq!(state.header.notes, [EXIT_NODE_RESOLVERS_DEFAULTED]);
    }

    /// Row 13 (ADR 0013): a portal is said, and signing in to it comes first, unless a company forbids it; a portal
    /// that can only be guessed offers the check; an open window offers its end and says when block comes back.
    #[test]
    fn a_captive_portal_is_said_and_offered_first() {
        let blocked = |portal, forbidden| Status {
            state: State::Running,
            blocking: true,
            captive_portal: Some(portal),
            portal_window_forbidden: forbidden,
            ..Status::default()
        };
        let state = menu_state(
            Tunnel::Up(Box::new(blocked(CaptivePortal::Found, false))),
            None,
        );
        assert!(state.header.alert);
        assert_eq!(state.header.notes, [PORTAL_FOUND]);
        assert_eq!(
            lines(&state.entries)[..2],
            ["Sign In to This Network…", "Turn Off Exit Node"]
        );

        let forbidden = menu_state(
            Tunnel::Up(Box::new(blocked(CaptivePortal::Found, true))),
            None,
        );
        assert_eq!(forbidden.header.notes, [PORTAL_FOUND]);
        assert_eq!(lines(&forbidden.entries)[0], "Turn Off Exit Node");
        // The notification points at what the menu offers.
        assert!(portal_advice(false).contains("Sign In to This Network"));
        assert!(portal_advice(true).contains("Turn Off Exit Node"));
        assert!(!portal_advice(true).contains("Sign In to This Network"));

        let maybe = menu_state(
            Tunnel::Up(Box::new(blocked(CaptivePortal::Maybe, false))),
            None,
        );
        assert_eq!(maybe.header.notes, [PORTAL_MAYBE]);
        assert_eq!(
            lines(&maybe.entries)[..2],
            ["Check This Network", "Turn Off Exit Node"]
        );

        let window = Status {
            state: State::Running,
            captive_portal: Some(CaptivePortal::Found),
            portal_window_left: Some(185),
            ..Status::default()
        };
        let state = menu_state(Tunnel::Up(Box::new(window)), None);
        assert_eq!(state.header.title, "Signing in to this network");
        assert_eq!(
            state.header.detail,
            "3:05 left, then Taillight blocks again"
        );
        assert!(state.header.notes.is_empty());
        assert_eq!(lines(&state.entries)[0], "End Sign-In");
    }

    #[test]
    fn tailnet_lock_is_noted_only_when_it_keeps_this_mac_apart() {
        let with = |lock: TailnetLock| {
            let status = Status {
                state: State::Running,
                tailnet_lock: Some(lock),
                ..Status::default()
            };
            let header = menu_state(Tunnel::Up(Box::new(status)), None).header;
            assert_eq!(header.alert, !header.notes.is_empty());
            header.notes
        };
        assert!(
            with(TailnetLock {
                left_out: 3,
                ..TailnetLock::default()
            })
            .is_empty()
        );
        assert_eq!(
            with(TailnetLock {
                locked_out: true,
                ..TailnetLock::default()
            }),
            ["Tailnet Lock: sign this Mac from a trusted device"]
        );
        assert_eq!(
            with(TailnetLock {
                locked_out: true,
                problem: "the stored chain can't be read".into(),
                left_out: 0,
            }),
            ["Tailnet Lock can’t check devices: they’re left out"]
        );
    }

    #[test]
    fn what_the_menu_says_ends_once_it_is_no_longer_true() {
        let up = |state| {
            Tunnel::Up(Box::new(Status {
                state,
                ..Status::default()
            }))
        };
        let past = |action, tunnel: &Tunnel| Until::of(&action).is_past(tunnel);
        assert!(!past(MenuAction::SignIn, &up(State::NeedsLogin)));
        assert!(past(MenuAction::SignIn, &up(State::Running)));
        assert!(!past(MenuAction::Connect, &Tunnel::Down));
        assert!(!past(MenuAction::Connect, &Tunnel::Connecting));
        assert!(past(MenuAction::Connect, &up(State::Running)));
        assert!(!past(MenuAction::Disconnect, &up(State::Running)));
        assert!(past(MenuAction::Disconnect, &Tunnel::Down));
        assert!(!past(MenuAction::Install, &Tunnel::NotInstalled));
        assert!(past(MenuAction::Install, &Tunnel::Down));
        let exit_node = MenuAction::ExitNode(vec!["pi".into()]);
        assert!(!past(exit_node, &up(State::Running)));
    }

    #[test]
    fn sending_says_how_many_files_went_or_why_not() {
        assert_eq!(
            sent_line("phone", &[Ok(1), Ok(2)]),
            Ok("Sent 2 files to phone".to_string())
        );
        assert_eq!(
            sent_line("phone", &[Ok(1), Err("no".into())]),
            Err("no".into())
        );
    }
}
