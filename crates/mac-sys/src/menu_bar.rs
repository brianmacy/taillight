//! The menu bar item: an icon with a menu that shows the state and offers what can be done next.

use std::{cell::RefCell, sync::Arc, thread, time::Duration};

use dispatch2::DispatchQueue;
use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, rc::Retained,
    runtime::AnyObject, sel,
};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSControlStateValueOn, NSImage, NSMenu,
    NSMenuItem, NSModalResponseOK, NSOpenPanel, NSPasteboard, NSPasteboardTypeString, NSStatusBar,
    NSStatusItem, NSVariableStatusItemLength,
};
use objc2_foundation::{NSObject, NSObjectProtocol, NSString, ns_string};

use crate::traffic_window::{self, TrafficSource};

/// How often the menu asks for the state.
const REFRESH: Duration = Duration::from_secs(2);

/// What the menu shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MenuState {
    /// Lines of information at the top, not clickable.
    pub lines: Vec<String>,
    /// The entries below them, in order. Quit always comes last.
    pub entries: Vec<MenuEntry>,
    /// Whether the icon shows the tunnel as up.
    pub connected: bool,
    /// A word beside the icon, for a state that needs the user, such as `Blocked`; empty for none.
    pub badge: String,
}

/// An entry of the menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuEntry {
    /// A clickable item.
    Item {
        /// What it says.
        title: String,
        /// What a click does.
        action: MenuAction,
        /// Whether it has a check mark.
        checked: bool,
        /// Whether it can be clicked.
        enabled: bool,
    },
    /// A submenu.
    Submenu {
        /// What it says.
        title: String,
        /// Its entries.
        entries: Vec<MenuEntry>,
    },
    /// A line between groups.
    Separator,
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
    /// Sign out: control expires this Mac's key, and the tunnel disconnects.
    SignOut,
    /// Want these exit nodes, in order: names and `auto`; empty for none.
    ExitNode(Vec<String>),
    /// Open the traffic window.
    Traffic,
    /// Put this text on the clipboard, such as a device's address.
    Copy(String),
    /// Have macOS open Taillight at login, or not.
    StartAtLogin(bool),
    /// Choose files in an Open panel to send to this device: the menu bar asks, then hands on
    /// [`MenuAction::SendFiles`].
    ChooseFiles(String),
    /// Send these files to this device (Taildrop).
    SendFiles {
        /// The device's name.
        target: String,
        /// The files.
        files: Vec<std::path::PathBuf>,
    },
}

/// The app's side of the menu, and where the traffic window gets its samples. All are called on
/// threads other than the main thread.
pub trait MenuHandler: TrafficSource {
    /// What the menu shows now; may block for a moment.
    fn state(&self) -> MenuState;
    /// Does what the user chose.
    fn act(&self, action: MenuAction);
}

/// What the main thread keeps of the menu.
struct Ui {
    item: Retained<NSStatusItem>,
    target: Retained<Target>,
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
}

define_class!(
    /// Receives the menu's clicks.
    // SAFETY: NSObject may be subclassed, and Target does not implement Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = Clicks]
    struct Target;

    impl Target {
        // SAFETY: an action method, as NSMenuItem calls it.
        #[unsafe(method(act:))]
        fn act(&self, item: &NSMenuItem) {
            let actions = self.ivars().actions.borrow();
            let Some(action) = usize::try_from(item.tag()).ok().and_then(|i| actions.get(i).cloned()) else {
                return;
            };
            let handler = self.ivars().handler.clone();
            if action == MenuAction::Traffic {
                traffic_window::open(self.mtm(), handler);
                return;
            }
            if let MenuAction::Copy(text) = &action {
                copy(text);
                return;
            }
            let action = match action {
                MenuAction::ChooseFiles(target) => {
                    let files = choose_files(self.mtm(), &target);
                    if files.is_empty() {
                        return;
                    }
                    MenuAction::SendFiles { target, files }
                }
                other => other,
            };
            thread::spawn(move || handler.act(action));
        }
    }

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Target {}
);

/// The handler, and the actions of the menu shown now: an item's tag is its action's index.
struct Clicks {
    handler: Arc<dyn MenuHandler>,
    actions: RefCell<Vec<MenuAction>>,
}

impl Target {
    fn new(main: MainThreadMarker, handler: Arc<dyn MenuHandler>) -> Retained<Self> {
        let this = Self::alloc(main).set_ivars(Clicks {
            handler,
            actions: RefCell::default(),
        });
        // SAFETY: NSObject's init, on a fresh object.
        unsafe { msg_send![super(this), init] }
    }
}

/// Shows the menu bar item and handles events until the app quits. Call from `main`, on the main thread.
pub fn run(handler: impl MenuHandler) -> ! {
    let main = MainThreadMarker::new().expect("the menu bar runs on the main thread");
    let app = NSApplication::sharedApplication(main);
    // No Dock icon.
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let handler: Arc<dyn MenuHandler> = Arc::new(handler);
    let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
    let target = Target::new(main, handler.clone());
    UI.with(|ui| *ui.borrow_mut() = Some(Ui { item, target }));
    show(main, &MenuState::default());
    thread::spawn(move || {
        loop {
            let state = handler.state();
            DispatchQueue::main().exec_async(move || {
                let main = MainThreadMarker::new().expect("the main queue runs on the main thread");
                show(main, &state);
            });
            thread::sleep(REFRESH);
        }
    });
    app.run();
    std::process::exit(0)
}

/// Puts `state` into the icon and the menu.
fn show(main: MainThreadMarker, state: &MenuState) {
    UI.with(|ui| {
        let ui = ui.borrow();
        let Some(ui) = ui.as_ref() else { return };
        if let Some(button) = ui.item.button(main) {
            let symbol = if state.connected {
                ns_string!("network")
            } else {
                ns_string!("network.slash")
            };
            let image = NSImage::imageWithSystemSymbolName_accessibilityDescription(
                symbol,
                Some(ns_string!("Taillight")),
            );
            if let Some(image) = &image {
                image.setTemplate(true);
            }
            button.setImage(image.as_deref());
            if state.badge.is_empty() {
                button.setTitle(ns_string!(""));
            } else {
                button.setTitle(&NSString::from_str(&format!(" {}", state.badge)));
            }
        }
        let menu = NSMenu::new(main);
        menu.setAutoenablesItems(false);
        for line in &state.lines {
            let item = NSMenuItem::new(main);
            item.setTitle(&NSString::from_str(line));
            item.setEnabled(false);
            menu.addItem(&item);
        }
        if !state.lines.is_empty() {
            menu.addItem(&NSMenuItem::separatorItem(main));
        }
        let mut actions = Vec::new();
        add_entries(main, &menu, &state.entries, &ui.target, &mut actions);
        *ui.target.ivars().actions.borrow_mut() = actions;
        menu.addItem(&NSMenuItem::separatorItem(main));
        // SAFETY: NSApplication implements terminate: for a menu item.
        let quit = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                NSMenuItem::alloc(main),
                ns_string!("Quit Taillight"),
                Some(sel!(terminate:)),
                ns_string!("q"),
            )
        };
        menu.addItem(&quit);
        ui.item.setMenu(Some(&menu));
    });
}

/// The files the user chooses in an Open panel to send to `target`; none if they cancel.
fn choose_files(main: MainThreadMarker, target: &str) -> Vec<std::path::PathBuf> {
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
        .map(|path| std::path::PathBuf::from(path.to_string()))
        .collect()
}

/// Puts `text` on the general pasteboard, as Copy does.
fn copy(text: &str) {
    let pasteboard = NSPasteboard::generalPasteboard();
    pasteboard.clearContents();
    // SAFETY: NSPasteboardTypeString is an immutable constant of AppKit.
    let kind = unsafe { NSPasteboardTypeString };
    pasteboard.setString_forType(&NSString::from_str(text), kind);
}

/// Adds `entries` to `menu`, collecting their actions in `actions`.
fn add_entries(
    main: MainThreadMarker,
    menu: &NSMenu,
    entries: &[MenuEntry],
    target: &Target,
    actions: &mut Vec<MenuAction>,
) {
    for entry in entries {
        match entry {
            MenuEntry::Separator => menu.addItem(&NSMenuItem::separatorItem(main)),
            MenuEntry::Submenu { title, entries } => {
                let title = NSString::from_str(title);
                let submenu = NSMenu::initWithTitle(NSMenu::alloc(main), &title);
                submenu.setAutoenablesItems(false);
                add_entries(main, &submenu, entries, target, actions);
                let item = NSMenuItem::new(main);
                item.setTitle(&title);
                item.setSubmenu(Some(&submenu));
                menu.addItem(&item);
            }
            MenuEntry::Item {
                title,
                action,
                checked,
                enabled,
            } => {
                // SAFETY: `act:` is a method of the target set below.
                let item = unsafe {
                    NSMenuItem::initWithTitle_action_keyEquivalent(
                        NSMenuItem::alloc(main),
                        &NSString::from_str(title),
                        Some(sel!(act:)),
                        ns_string!(""),
                    )
                };
                item.setTag(actions.len() as isize);
                actions.push(action.clone());
                // SAFETY: the target lives as long as the app.
                unsafe { item.setTarget(Some(target as &AnyObject)) };
                item.setEnabled(*enabled);
                if *checked {
                    item.setState(NSControlStateValueOn);
                }
                menu.addItem(&item);
            }
        }
    }
}
