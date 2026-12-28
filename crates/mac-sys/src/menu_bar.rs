//! The menu bar item: an icon with a menu that shows the state and offers what can be done next.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    path::PathBuf,
    ptr::NonNull,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, Sender, channel},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use block2::RcBlock;
use objc2::{
    AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
    rc::Retained,
    runtime::{AnyObject, ProtocolObject},
    sel,
};
use objc2_app_kit::{
    NSAccessibility, NSAlert, NSAlertFirstButtonReturn, NSApplication,
    NSApplicationActivationPolicy, NSApplicationWillTerminateNotification,
    NSAttributedStringNSStringDrawing, NSColor, NSControlStateValueOn, NSFont, NSFontAttributeName,
    NSForegroundColorAttributeName, NSMenu, NSMenuDelegate, NSMenuItem, NSModalResponseOK,
    NSMutableParagraphStyle, NSOpenPanel, NSParagraphStyleAttributeName, NSPasteboard,
    NSPasteboardTypeString, NSStatusBar, NSStatusItem, NSTextAlignment, NSTextTab,
    NSVariableStatusItemLength,
};
use objc2_foundation::{
    NSArray, NSDictionary, NSMutableAttributedString, NSNotification, NSNotificationCenter,
    NSObject, NSObjectProtocol, NSRange, NSString, ns_string,
};
use taillight_core::portal;

use crate::{
    firefly,
    menu_header::HeaderView,
    settings_window::{self, SettingsSource},
    traffic_window::{self, TrafficSource},
    views::on_main,
};
pub use crate::{firefly::Icon, menu_header::Header};

/// How often the menu asks for the state of a tunnel that can't say when it changed (one of the version before).
const REFRESH: Duration = Duration::from_secs(2);
/// How often it asks while the tunnel says when it changed: should a change go unnoticed.
const REFRESH_ANYWAY: Duration = Duration::from_secs(60);
/// How long the wait for changes pauses while there is no tunnel to ask; a change of the VPN's state ends it.
const NO_TUNNEL_PAUSE: Duration = Duration::from_secs(30);
/// And while it is open, when it also shows the traffic of each second.
const REFRESH_OPEN: Duration = Duration::from_secs(1);
/// The seconds of traffic that the menu asks for.
const TRAFFIC: u64 = 60;
/// Whether the menu is open.
static OPEN: AtomicBool = AtomicBool::new(false);

/// What the menu shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MenuState {
    /// The first item: the state and the switch.
    pub header: Header,
    /// The entries below it, in order. Quit always comes last.
    pub entries: Vec<MenuEntry>,
    /// What the menu bar icon shows.
    pub icon: Icon,
}

/// An entry of the menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuEntry {
    /// A clickable item.
    Item(MenuItem),
    /// A submenu.
    Submenu {
        /// What it says.
        title: String,
        /// Quieter, at the right, such as what is chosen in it; empty for nothing.
        detail: String,
        /// Its entries.
        entries: Vec<MenuEntry>,
    },
    /// The name of the group below it.
    Heading(String),
    /// A line between groups.
    Separator,
}

/// A clickable item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuItem {
    /// What it says.
    pub title: String,
    /// Quieter, at the right, such as an address; empty for nothing.
    pub detail: String,
    /// What a click does.
    pub action: MenuAction,
    /// The key that chooses it with Command held; empty for none.
    pub key: &'static str,
    /// Whether it has a check mark.
    pub checked: bool,
    /// Whether it can be clicked.
    pub enabled: bool,
}

/// What the user can choose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuAction {
    /// Install the extension and the VPN configuration.
    Install,
    /// Connect.
    Connect,
    /// Disconnect.
    Disconnect,
    /// Sign in in the browser.
    SignIn,
    /// Want these exit nodes, in order: names and `auto`; empty for none.
    ExitNode(Vec<String>),
    /// Open the traffic window.
    Traffic,
    /// Open the Settings window.
    Settings,
    /// Open it at what it says about updates, and look for one.
    Updates,
    /// Put this text on the clipboard, such as a device's address.
    Copy(String),
    /// Choose files in an Open panel to send to this device: the menu bar asks, then hands on
    /// [`MenuAction::SendFiles`].
    ChooseFiles(String),
    /// Send these files to this device (Taildrop).
    SendFiles {
        /// The device's name.
        target: String,
        /// The files.
        files: Vec<PathBuf>,
    },
    /// Check this network for a captive portal once, as the user asked (ADR 0013).
    CheckForPortal,
    /// Ask whether to open a window to sign in to a captive portal: the menu bar asks, then hands on
    /// [`MenuAction::PortalWindow`] with `true`.
    ConfirmPortalWindow,
    /// Open (`true`) or end (`false`) the window to sign in to a captive portal.
    PortalWindow(bool),
    /// Open this page of control's in the browser, for what it says is wrong with this Mac.
    OpenLink(String),
    /// The user's own quit, *Quit Taillight* or ⌘Q: the app stops what it runs, the tunnel included, and quits
    /// (brianmacy/taillight#42). Every other way the app ends goes through AppKit's `terminate:` instead.
    Quit,
}

/// *Quit Taillight*, at the bottom of the menu.
pub fn quit_entry() -> MenuEntry {
    MenuEntry::Item(MenuItem {
        title: "Quit Taillight".into(),
        detail: String::new(),
        action: MenuAction::Quit,
        key: "q",
        checked: false,
        enabled: true,
    })
}

/// The app's side of the menu and the windows. All are called on threads other than the main thread.
pub trait MenuHandler: TrafficSource + SettingsSource {
    /// What the menu shows now; may block for a moment.
    fn state(&self) -> MenuState;
    /// Does what the user chose, calling `changed` whenever [`MenuHandler::state`] has something new to
    /// say before it is done.
    fn act(&self, action: MenuAction, changed: &dyn Fn());
    /// The menu is open: called about every second while it is.
    fn menu_open(&self) {}
    /// The app is about to quit, by any way AppKit quits it: called on the main thread, and quitting waits for it.
    fn quitting(&self) {}
    /// Waits until what [`MenuHandler::state`] says may have changed since the count `seen`, or a while.
    fn wait_for_change(&self, seen: Option<u64>) -> Waited {
        let _ = seen;
        Waited::CantTell
    }
}

/// How a [`MenuHandler::wait_for_change`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waited {
    /// The count of changes now: new, or the same after the wait's time.
    Changed(u64),
    /// The tunnel can't say when something changes: the state is asked for every two seconds.
    CantTell,
    /// There is no tunnel to ask now.
    NoTunnel,
}

/// What the main thread keeps of the menu.
struct Ui {
    item: Retained<NSStatusItem>,
    menu: Retained<NSMenu>,
    header_item: Retained<NSMenuItem>,
    header: Retained<HeaderView>,
    target: Retained<Target>,
    /// The entries in the menu now; `None` before the first.
    entries: RefCell<Option<Vec<MenuEntry>>>,
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
}

define_class!(
    /// Receives the menu's clicks, and hears of it opening, closing and moving its highlight.
    // SAFETY: NSObject may be subclassed, and Target does not implement Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = Clicks]
    struct Target;

    impl Target {
        // SAFETY: an action method, as NSMenuItem calls it.
        #[unsafe(method(act:))]
        fn act(&self, item: &NSMenuItem) {
            // Not in the `if`, which would hold the borrow while an Open panel runs the main loop.
            let action = self.ivars().actions.borrow().action(item.tag());
            if let Some(action) = action {
                self.perform(action);
            }
        }

        // SAFETY: an action method, as NSMenuItem calls it.
        #[unsafe(method(openSettings:))]
        fn open_settings(&self, _item: &NSMenuItem) {
            self.perform(MenuAction::Settings);
        }

        // SAFETY: an action method, as NSMenuItem calls it.
        #[unsafe(method(quit:))]
        fn quit(&self, _item: &NSMenuItem) {
            self.perform(MenuAction::Quit);
        }
    }

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Target {}

    // SAFETY: the methods have the types NSMenuDelegate declares.
    unsafe impl NSMenuDelegate for Target {
        #[unsafe(method(menuWillOpen:))]
        fn menu_will_open(&self, _menu: &NSMenu) {
            self.ivars().open.set(true);
            OPEN.store(true, Ordering::Relaxed);
            // For the traffic, at once. Without a receiver the app is quitting.
            let _ = self.ivars().changed.send(());
        }

        #[unsafe(method(menuDidClose:))]
        fn menu_did_close(&self, _menu: &NSMenu) {
            self.ivars().open.set(false);
            OPEN.store(false, Ordering::Relaxed);
            self.ivars().header.fit();
            // Nothing says so otherwise, and it would open highlighted the next time.
            self.ivars().header.highlight(false);
        }

        #[unsafe(method(menu:willHighlightItem:))]
        fn menu_will_highlight_item(&self, _menu: &NSMenu, item: Option<&NSMenuItem>) {
            self.ivars().header.highlight(item.is_some_and(|item| item.tag() == HEADER_TAG));
        }
    }
);

/// The header's tag. It has no action of its own: see [`HeaderView`].
const HEADER_TAG: isize = -1;

/// The actions of the menu's items, by their tags.
#[derive(Default)]
struct Actions {
    /// Those of the menu now, and of the one before: macOS sends a click after the menu closed, when the
    /// entries may already be new ones.
    now: HashMap<isize, MenuAction>,
    before: HashMap<isize, MenuAction>,
    next: isize,
}

impl Actions {
    fn start_over(&mut self) {
        self.before = std::mem::take(&mut self.now);
    }

    /// Keeps `action` and returns its tag, which no other action has had.
    fn add(&mut self, action: MenuAction) -> isize {
        self.next += 1;
        self.now.insert(self.next, action);
        self.next
    }

    fn action(&self, tag: isize) -> Option<MenuAction> {
        self.now
            .get(&tag)
            .or_else(|| self.before.get(&tag))
            .cloned()
    }
}

struct Clicks {
    handler: Arc<dyn MenuHandler>,
    /// Asks for the state at once.
    changed: Sender<()>,
    actions: RefCell<Actions>,
    header: Retained<HeaderView>,
    open: Cell<bool>,
    /// Where Copy puts its text.
    pasteboard: Retained<NSPasteboard>,
}

impl Target {
    fn new(main: MainThreadMarker, clicks: Clicks) -> Retained<Self> {
        let this = Self::alloc(main).set_ivars(clicks);
        // SAFETY: NSObject's init, on a fresh object.
        unsafe { msg_send![super(this), init] }
    }

    fn perform(&self, action: MenuAction) {
        let handler = self.ivars().handler.clone();
        let action = match action {
            MenuAction::Traffic => return traffic_window::open(self.mtm(), handler),
            MenuAction::Settings => {
                return settings_window::open(self.mtm(), handler, self.ivars().changed.clone());
            }
            MenuAction::Updates => {
                return settings_window::open_updates(
                    self.mtm(),
                    handler,
                    self.ivars().changed.clone(),
                );
            }
            MenuAction::Copy(text) => return copy(&self.ivars().pasteboard, &text),
            MenuAction::ChooseFiles(target) => {
                let files = choose_files(self.mtm(), &target);
                if files.is_empty() {
                    return;
                }
                MenuAction::SendFiles { target, files }
            }
            MenuAction::ConfirmPortalWindow => {
                if !confirm_portal_window(self.mtm()) {
                    return;
                }
                MenuAction::PortalWindow(true)
            }
            other => other,
        };
        let changed = self.ivars().changed.clone();
        thread::spawn(move || {
            // Without a receiver the app is quitting.
            let changed = || {
                let _ = changed.send(());
            };
            handler.act(action, &changed);
            changed();
        });
    }
}

/// Shows the menu bar item and handles events until the app quits. Call from `main`, on the main thread.
pub fn run(handler: impl MenuHandler) -> ! {
    let main = MainThreadMarker::new().expect("the menu bar runs on the main thread");
    let app = NSApplication::sharedApplication(main);
    let handler: Arc<dyn MenuHandler> = Arc::new(handler);
    let (changed, changes) = start(main, handler.clone(), NSPasteboard::generalPasteboard());
    on_quit(handler.clone());
    // Quit in the Dock or the app switcher, while a window has put the app there, takes the menu's path (#42).
    let _delegate = crate::quit_event::delegate(main, || {
        with_ui(|ui| ui.target.perform(MenuAction::Quit));
    });
    let (vpn_changed, vpn_changes) = channel();
    on_vpn_status({
        let (changed, vpn_changed) = (changed.clone(), vpn_changed);
        move || {
            let _ = changed.send(());
            let _ = vpn_changed.send(());
        }
    });
    let polls = Arc::new(AtomicBool::new(true));
    thread::spawn({
        let (handler, polls) = (handler.clone(), polls.clone());
        move || wait_for_changes(&*handler, &changed, &vpn_changes, &polls)
    });
    thread::spawn(move || {
        let mut shown = None;
        loop {
            let state = handler.state();
            let running = state.header.graph;
            // Only what changed is drawn again.
            if shown.as_ref() != Some(&state) {
                shown = Some(state.clone());
                on_main(move |main| show(main, &state));
            }
            let open = OPEN.load(Ordering::Relaxed);
            if open {
                handler.menu_open();
            }
            if open && running {
                show_traffic(&*handler);
            }
            // Sooner when something changed; several changes at once are one.
            let every = if open {
                REFRESH_OPEN
            } else if polls.load(Ordering::Relaxed) {
                REFRESH
            } else {
                REFRESH_ANYWAY
            };
            let _ = changes.recv_timeout(every);
            while changes.try_recv().is_ok() {}
        }
    });
    app.run();
    std::process::exit(0)
}

/// Asks for the last minute's traffic and puts it into the menu.
pub(crate) fn show_traffic(handler: &dyn MenuHandler) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    // After a question that got lost the last answer stays; its figures go once they are old.
    let Ok(samples) = handler.samples(now.saturating_sub(TRAFFIC)) else {
        return;
    };
    on_main(move |_| with_ui(|ui| ui.header.show_traffic(samples, now)));
}

/// Puts the item into the menu bar, with an empty menu that copies to `pasteboard`. What is received says that the state changed.
pub(crate) fn start(
    main: MainThreadMarker,
    handler: Arc<dyn MenuHandler>,
    pasteboard: Retained<NSPasteboard>,
) -> (Sender<()>, Receiver<()>) {
    // No Dock icon.
    NSApplication::sharedApplication(main)
        .setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let (changed, changes) = channel();
    let changed_out = changed.clone();
    let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
    let turn = |on| {
        with_ui(|ui| {
            ui.target.perform(if on {
                MenuAction::Connect
            } else {
                MenuAction::Disconnect
            });
        });
    };
    let open_traffic = || {
        with_ui(|ui| ui.menu.cancelTracking());
        on_main(|_| with_ui(|ui| ui.target.perform(MenuAction::Traffic)));
    };
    let header = HeaderView::new(main, turn, open_traffic);
    let target = Target::new(
        main,
        Clicks {
            handler,
            changed,
            actions: RefCell::default(),
            header: header.clone(),
            open: Cell::new(false),
            pasteboard,
        },
    );
    let menu = NSMenu::new(main);
    menu.setAutoenablesItems(false);
    menu.setDelegate(Some(ProtocolObject::from_ref(&*target)));
    let header_item = NSMenuItem::new(main);
    header_item.setTag(HEADER_TAG);
    header_item.setView(Some(&header));
    // SAFETY: the arrow keys reach an item only if it has an action; `act:` ignores this one's tag, and
    // the target lives as long as the app.
    unsafe {
        header_item.setTarget(Some(&target as &AnyObject));
        header_item.setAction(Some(sel!(act:)));
    }
    menu.addItem(&header_item);
    item.setMenu(Some(&menu));
    UI.with(|ui| {
        *ui.borrow_mut() = Some(Ui {
            item,
            menu,
            header_item,
            header,
            target,
            entries: RefCell::default(),
        });
    });
    show(main, &MenuState::default());
    (changed_out, changes)
}

fn with_ui(f: impl FnOnce(&Ui)) {
    UI.with(|ui| {
        if let Some(ui) = ui.borrow().as_ref() {
            f(ui);
        }
    });
}

/// Where *Settings…* and *Quit Taillight* in the app menu send `openSettings:` and `quit:`: the menu's own target, so
/// that they do what the menu's items do.
pub(crate) fn menu_target() -> Option<Retained<AnyObject>> {
    UI.with(|ui| {
        let target = ui.borrow().as_ref()?.target.clone();
        Some(Retained::into_super(Retained::into_super(target)))
    })
}

/// The menu, to open it.
#[cfg(debug_assertions)]
pub(crate) fn menu() -> Option<Retained<NSMenu>> {
    UI.with(|ui| Some(ui.borrow().as_ref()?.menu.clone()))
}

/// The words beside the icon, and what VoiceOver reads for it: the app and its state.
fn icon_words(icon: Icon) -> (&'static str, &'static str) {
    match icon {
        Icon::Connected => ("", "Taillight, connected"),
        Icon::ThroughExitNode => ("", "Taillight, connected through an exit node"),
        Icon::Off => ("", "Taillight, not connected"),
        Icon::Blocked => (" Blocked", "Taillight, internet blocked"),
    }
}

/// Puts `state` into the icon and the menu, which may be open.
pub(crate) fn show(main: MainThreadMarker, state: &MenuState) {
    traffic_window::set_route(&state.header);
    with_ui(|ui| {
        if let Some(button) = ui.item.button(main) {
            let (title, description) = icon_words(state.icon);
            button.setImage(Some(&firefly::icon(state.icon, description)));
            button.setTitle(&NSString::from_str(title));
        }
        // An open menu measures a view again only when its item comes back, which also ends the highlight.
        let open = ui.target.ivars().open.get();
        if ui.header.show(&state.header, open) && open {
            ui.header_item.setHidden(true);
            ui.header_item.setHidden(false);
            ui.header.highlight(false);
        }
        ui.header_item.setEnabled(state.header.switch.is_some());
        let mut shown = ui.entries.borrow_mut();
        // An open menu keeps its items while it has the same ones to offer: new ones would close the
        // submenu the user is in, only to say that a round trip took a millisecond more.
        let replace = match shown.as_ref() {
            None => true,
            Some(shown) if ui.target.ivars().open.get() => titles(shown) != titles(&state.entries),
            Some(shown) => *shown != state.entries,
        };
        if replace {
            fill(main, ui, &state.entries);
            *shown = Some(state.entries.clone());
        }
    });
}

/// What the first level of the menu offers.
fn titles(entries: &[MenuEntry]) -> Vec<&str> {
    entries
        .iter()
        .map(|entry| match entry {
            MenuEntry::Item(item) => item.title.as_str(),
            MenuEntry::Submenu { title, .. } | MenuEntry::Heading(title) => title,
            MenuEntry::Separator => "",
        })
        .collect()
}

/// Replaces all below the header with `entries` and Quit.
fn fill(main: MainThreadMarker, ui: &Ui, entries: &[MenuEntry]) {
    while ui.menu.numberOfItems() > 1 {
        ui.menu.removeItemAtIndex(1);
    }
    let mut actions = ui.target.ivars().actions.borrow_mut();
    actions.start_over();
    ui.menu.addItem(&NSMenuItem::separatorItem(main));
    add_entries(main, &ui.menu, entries, &ui.target, &mut actions);
    ui.menu.addItem(&NSMenuItem::separatorItem(main));
    add_entries(main, &ui.menu, &[quit_entry()], &ui.target, &mut actions);
    // An open menu keeps the height of the items taken out until it is asked for its size.
    ui.menu.size();
}

/// Asks before a window to sign in to a captive portal opens, saying what it does and risks (ADR 0013). Return does
/// nothing, so that nobody opens one by accident; Escape cancels.
fn confirm_portal_window(main: MainThreadMarker) -> bool {
    NSApplication::sharedApplication(main).activate();
    let alert = NSAlert::new(main);
    alert.setMessageText(&NSString::from_str(portal::CONFIRM_TITLE));
    alert.setInformativeText(&NSString::from_str(portal::CONFIRM_TEXT));
    let open = alert.addButtonWithTitle(ns_string!("Sign In"));
    open.setKeyEquivalent(ns_string!(""));
    let cancel = alert.addButtonWithTitle(ns_string!("Cancel"));
    cancel.setKeyEquivalent(ns_string!("\u{1b}"));
    alert.window().setInitialFirstResponder(Some(&cancel));
    alert.runModal() == NSAlertFirstButtonReturn
}

/// Tells the menu's loop of changes as the tunnel reports them, so that it doesn't have to ask every [`REFRESH`].
/// `polls` says whether it has to, as with a tunnel of the version before.
fn wait_for_changes(
    handler: &dyn MenuHandler,
    changed: &Sender<()>,
    vpn_changes: &Receiver<()>,
    polls: &AtomicBool,
) {
    let mut seen = None;
    loop {
        match handler.wait_for_change(seen) {
            Waited::Changed(count) => {
                polls.store(false, Ordering::Relaxed);
                if seen != Some(count) {
                    seen = Some(count);
                    let _ = changed.send(());
                }
            }
            Waited::CantTell => {
                polls.store(true, Ordering::Relaxed);
                seen = None;
                let _ = vpn_changes.recv_timeout(NO_TUNNEL_PAUSE);
            }
            Waited::NoTunnel => {
                seen = None;
                // Until the VPN's state changes, or a while.
                let _ = vpn_changes.recv_timeout(NO_TUNNEL_PAUSE);
            }
        }
        while vpn_changes.try_recv().is_ok() {}
    }
}

/// Calls `changed` whenever the state of a VPN of this app changes, as Network Extension says.
fn on_vpn_status(changed: impl Fn() + 'static) {
    let block = RcBlock::new(move |_: NonNull<NSNotification>| changed());
    let name = NSString::from_str("NEVPNStatusDidChangeNotification");
    // SAFETY: Network Extension's notification, posted on the main thread, where the block may run: no queue is given.
    let observer = unsafe {
        NSNotificationCenter::defaultCenter().addObserverForName_object_queue_usingBlock(
            Some(&name),
            None,
            None,
            &block,
        )
    };
    // Observed for as long as the app runs.
    std::mem::forget(observer);
}

/// Calls the handler's [`MenuHandler::quitting`] when AppKit is about to quit the app, however it was asked to.
fn on_quit(handler: Arc<dyn MenuHandler>) {
    let block = RcBlock::new(move |_: NonNull<NSNotification>| handler.quitting());
    // SAFETY: AppKit's own notification name, posted on the main thread, where the block may run: no queue is given.
    let observer = unsafe {
        NSNotificationCenter::defaultCenter().addObserverForName_object_queue_usingBlock(
            Some(NSApplicationWillTerminateNotification),
            None,
            None,
            &block,
        )
    };
    // Observed for as long as the app runs.
    std::mem::forget(observer);
}

/// The files the user chooses in an Open panel to send to `target`; none if they cancel.
fn choose_files(main: MainThreadMarker, target: &str) -> Vec<PathBuf> {
    NSApplication::sharedApplication(main).activate();
    let panel = NSOpenPanel::openPanel(main);
    panel.setCanChooseFiles(true);
    panel.setCanChooseDirectories(false);
    panel.setAllowsMultipleSelection(true);
    panel.setPrompt(Some(&NSString::from_str("Send")));
    panel.setMessage(Some(&NSString::from_str(&format!(
        "Send files to {target}"
    ))));
    if panel.runModal() != NSModalResponseOK {
        return Vec::new();
    }
    panel
        .URLs()
        .iter()
        .filter_map(|url| url.path())
        .map(|path| PathBuf::from(path.to_string()))
        .collect()
}

/// Puts `text` on the pasteboard, as Copy does.
fn copy(pasteboard: &NSPasteboard, text: &str) {
    pasteboard.clearContents();
    // SAFETY: NSPasteboardTypeString is an immutable constant of AppKit.
    let kind = unsafe { NSPasteboardTypeString };
    pasteboard.setString_forType(&NSString::from_str(text), kind);
}

/// The least distance between a title and its detail, and the least place of the details' right edge,
/// which makes the menu as wide as its header.
const DETAIL_GAP: f64 = 28.0;
const DETAIL_EDGE: f64 = 216.0;

/// Where the details of these items end, in points from where the titles start.
fn detail_edge(entries: &[MenuEntry]) -> f64 {
    entries
        .iter()
        .filter_map(|entry| match entry {
            MenuEntry::Item(MenuItem { title, detail, .. })
            | MenuEntry::Submenu { title, detail, .. } => Some((title, detail)),
            _ => None,
        })
        .filter(|(_, detail)| !detail.is_empty())
        .map(|(title, detail)| text_width(title) + DETAIL_GAP + text_width(detail))
        .fold(DETAIL_EDGE, f64::max)
        .ceil()
}

fn text_width(text: &str) -> f64 {
    plain(text).size().width
}

/// `text` as a menu item's title is drawn.
fn plain(text: &str) -> Retained<NSMutableAttributedString> {
    let text = NSMutableAttributedString::from_nsstring(&NSString::from_str(text));
    let all = NSRange::new(0, text.length());
    // SAFETY: a font under the font's key, for the whole text.
    unsafe {
        text.addAttribute_value_range(NSFontAttributeName, &NSFont::menuFontOfSize(0.0), all)
    };
    text
}

/// A title with a quieter `detail` that ends at `edge`.
fn with_detail(title: &str, detail: &str, edge: f64) -> Retained<NSMutableAttributedString> {
    let text = plain(&format!("{title}\t{detail}"));
    let style = NSMutableParagraphStyle::new();
    // SAFETY: no options.
    let stop = unsafe {
        NSTextTab::initWithTextAlignment_location_options(
            NSTextTab::alloc(),
            NSTextAlignment::Right,
            edge,
            &NSDictionary::new(),
        )
    };
    style.setTabStops(Some(&NSArray::from_retained_slice(&[stop])));
    let all = NSRange::new(0, text.length());
    let quiet = NSRange::new(
        title.encode_utf16().count() + 1,
        detail.encode_utf16().count(),
    );
    // SAFETY: a paragraph style and a colour under their keys, within the text.
    unsafe {
        text.addAttribute_value_range(NSParagraphStyleAttributeName, &style, all);
        text.addAttribute_value_range(
            NSForegroundColorAttributeName,
            &NSColor::secondaryLabelColor(),
            quiet,
        );
    }
    text
}

/// Adds `entries` to `menu`, keeping their actions in `actions`.
fn add_entries(
    main: MainThreadMarker,
    menu: &NSMenu,
    entries: &[MenuEntry],
    target: &Target,
    actions: &mut Actions,
) {
    let edge = detail_edge(entries);
    let set_detail = |item: &NSMenuItem, title: &str, detail: &str| {
        if !detail.is_empty() {
            item.setAttributedTitle(Some(&with_detail(title, detail, edge)));
        }
    };
    for entry in entries {
        let item = match entry {
            MenuEntry::Separator => NSMenuItem::separatorItem(main),
            MenuEntry::Heading(title) => {
                NSMenuItem::sectionHeaderWithTitle(&NSString::from_str(title), main)
            }
            MenuEntry::Submenu {
                title,
                detail,
                entries,
            } => {
                let name = NSString::from_str(title);
                let submenu = NSMenu::initWithTitle(NSMenu::alloc(main), &name);
                submenu.setAutoenablesItems(false);
                add_entries(main, &submenu, entries, target, actions);
                let item = NSMenuItem::new(main);
                item.setTitle(&name);
                set_detail(&item, title, detail);
                item.setSubmenu(Some(&submenu));
                item
            }
            MenuEntry::Item(entry) => {
                // SAFETY: `act:` is a method of the target set below.
                let item = unsafe {
                    NSMenuItem::initWithTitle_action_keyEquivalent(
                        NSMenuItem::alloc(main),
                        &NSString::from_str(&entry.title),
                        Some(sel!(act:)),
                        &NSString::from_str(entry.key),
                    )
                };
                item.setTag(actions.add(entry.action.clone()));
                // SAFETY: the target lives as long as the app.
                unsafe { item.setTarget(Some(target as &AnyObject)) };
                item.setEnabled(entry.enabled);
                set_detail(&item, &entry.title, &entry.detail);
                // VoiceOver reads all of what is shortened.
                if let MenuAction::Copy(text) = &entry.action
                    && !entry.detail.is_empty()
                    && *text != entry.detail
                {
                    let words = NSString::from_str(&format!("{}, {text}", entry.title));
                    item.setAccessibilityLabel(Some(&words));
                }
                if entry.checked {
                    item.setState(NSControlStateValueOn);
                }
                item
            }
        };
        menu.addItem(&item);
    }
}

#[cfg(test)]
mod tests {
    use objc2::ClassType;

    use super::*;

    #[test]
    fn a_click_that_arrives_after_the_menu_changed_does_what_it_said() {
        let mut actions = Actions::default();
        let old = actions.add(MenuAction::Traffic);
        actions.start_over();
        let new = actions.add(MenuAction::SignIn);
        assert_eq!(actions.action(old), Some(MenuAction::Traffic));
        assert_eq!(actions.action(new), Some(MenuAction::SignIn));
        assert_eq!(actions.action(HEADER_TAG), None);
        actions.start_over();
        assert_eq!(actions.action(old), None);
    }

    /// *Quit Taillight* is the user's own quit, which stops the tunnel too (#42): in the menu and, through `quit:`, in
    /// the windows' app menu. AppKit's `terminate:`, which logging out, restarting, shutting down and updates take, is no
    /// longer what either sends.
    #[test]
    fn quit_taillight_is_the_users_own_quit() {
        let MenuEntry::Item(quit) = quit_entry() else {
            panic!("not an item");
        };
        assert_eq!(quit.title, "Quit Taillight");
        assert_eq!(quit.action, MenuAction::Quit);
        assert_eq!(quit.key, "q");
        assert!(quit.enabled);
        assert!(Target::class().instance_method(sel!(quit:)).is_some());
    }
}
