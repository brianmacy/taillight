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
            // VoiceOver reads this for the icon, so it says the state, not just the name.
            let description = if !state.badge.is_empty() {
                format!("Taillight, {}", state.badge.to_lowercase())
            } else if state.connected {
                "Taillight, connected".to_string()
            } else {
                "Taillight, not connected".to_string()
            };
            let image = NSImage::imageWithSystemSymbolName_accessibilityDescription(
                symbol,
                Some(&NSString::from_str(&description)),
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

/// The menu that [`show`] builds for `state`, as text: the icon, then one line per item, indented per
/// submenu, with `[off]` for an item that cannot be clicked and `✓` for a checked one. For reviewing the
/// design and the copy without opening the menu on the screen.
pub fn outline(state: &MenuState) -> String {
    fn entries(out: &mut String, list: &[MenuEntry], depth: usize) {
        let pad = "    ".repeat(depth);
        for entry in list {
            match entry {
                MenuEntry::Separator => out.push_str(&format!("{pad}----\n")),
                MenuEntry::Submenu {
                    title,
                    entries: inner,
                } => {
                    out.push_str(&format!("{pad}{title} ▸\n"));
                    entries(out, inner, depth + 1);
                }
                MenuEntry::Item {
                    title,
                    checked,
                    enabled,
                    ..
                } => {
                    let check = if *checked { "✓ " } else { "" };
                    let off = if *enabled { "" } else { "  [off]" };
                    out.push_str(&format!("{pad}{check}{title}{off}\n"));
                }
            }
        }
    }
    let icon = if state.connected {
        "network"
    } else {
        "network.slash"
    };
    let mut out = format!("icon: {icon}, badge: {:?}\n", state.badge);
    for line in &state.lines {
        out.push_str(&format!("{line}  [off]\n"));
    }
    if !state.lines.is_empty() {
        out.push_str("----\n");
    }
    entries(&mut out, &state.entries, 0);
    out.push_str("----\nQuit Taillight  ⌘Q\n");
    out
}

/// Writes, for reviewing the design, each of `states`' menus as text into `folder` as `<name>.txt` (see
/// [`outline`]), and the traffic window with `source`'s samples as `traffic-light.png` and
/// `traffic-dark.png`, then exits. Nothing is shown on the screen: no status item, no window. Call from
/// `main`, on the main thread.
pub fn looks(
    source: impl TrafficSource,
    states: Vec<(String, MenuState)>,
    folder: std::path::PathBuf,
) -> ! {
    let main = MainThreadMarker::new().expect("on the main thread");
    NSApplication::sharedApplication(main)
        .setActivationPolicy(NSApplicationActivationPolicy::Prohibited);
    let write = |name: &str, bytes: &[u8]| {
        let path = folder.join(name);
        if let Err(e) = std::fs::write(&path, bytes) {
            eprintln!("{}: {e}", path.display());
            std::process::exit(1);
        }
    };
    for (name, state) in &states {
        write(&format!("{name}.txt"), outline(state).as_bytes());
    }
    let samples = match source.samples(0) {
        Ok(samples) => samples,
        Err(e) => {
            eprintln!("samples: {e}");
            std::process::exit(1);
        }
    };
    for dark in [false, true] {
        let Some(png) = traffic_window::window_png(main, samples.clone(), Some(450.0), dark) else {
            eprintln!("the traffic window could not be drawn");
            std::process::exit(1);
        };
        write(
            &format!("traffic-{}.png", if dark { "dark" } else { "light" }),
            &png,
        );
    }
    std::process::exit(0)
}

/// For reviewing the design on the screen, once: if `traffic`, opens the real traffic window with `handler`'s samples
/// and saves it as `traffic.png`, closes it, then opens the real menu for each of `states` in turn and
/// saves each as `<name>.png`, the menu's own window alone, and exits. Only Taillight's own windows
/// are captured; nothing else is opened. Call from `main`, on the main thread.
pub fn looks_on_screen(
    handler: impl MenuHandler,
    states: Vec<(String, MenuState)>,
    traffic: bool,
    folder: std::path::PathBuf,
) -> ! {
    let main = MainThreadMarker::new().expect("on the main thread");
    let app = NSApplication::sharedApplication(main);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let handler: Arc<dyn MenuHandler> = Arc::new(handler);
    let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
    let target = Target::new(main, handler.clone());
    UI.with(|ui| *ui.borrow_mut() = Some(Ui { item, target }));
    thread::spawn(move || {
        let on_main = |f: Box<dyn FnOnce(MainThreadMarker) + Send>| {
            let (done, wait) = std::sync::mpsc::channel();
            DispatchQueue::main().exec_async(move || {
                f(MainThreadMarker::new().expect("main queue"));
                let _ = done.send(());
            });
            let _ = wait.recv();
        };
        if traffic {
            let traffic = handler.clone();
            on_main(Box::new(move |main| traffic_window::open(main, traffic)));
            thread::sleep(Duration::from_secs(2));
            let shot = folder.clone();
            on_main(Box::new(move |main| {
                let app = NSApplication::sharedApplication(main);
                for window in app.windows().iter() {
                    if window.isVisible() && window.level() == 0 {
                        capture(
                            &shot.join("traffic.png"),
                            &["-l", &window.windowNumber().to_string()],
                        );
                        window.close();
                    }
                }
            }));
        }
        for (name, state) in states {
            on_main(Box::new(move |main| {
                show(main, &state);
                // From a timer, not this block: the menu's tracking runs the main queue, which this
                // block holds.
                let block =
                    block2::RcBlock::new(|_: std::ptr::NonNull<objc2_foundation::NSTimer>| {
                        UI.with(|ui| {
                            let ui = ui.borrow();
                            let main = MainThreadMarker::new().expect("main thread");
                            if let Some(button) = ui.as_ref().and_then(|ui| ui.item.button(main)) {
                                // SAFETY: a click without a sender, as the user's own.
                                unsafe { button.performClick(None) };
                            }
                        });
                    });
                // SAFETY: the block lives as long as the timer, which fires once.
                let timer = unsafe {
                    objc2_foundation::NSTimer::timerWithTimeInterval_repeats_block(
                        0.05, false, &block,
                    )
                };
                // SAFETY: the main run loop, on the main thread, in the common modes.
                unsafe {
                    objc2_foundation::NSRunLoop::mainRunLoop()
                        .addTimer_forMode(&timer, objc2_foundation::NSRunLoopCommonModes);
                }
            }));
            thread::sleep(Duration::from_millis(600));
            let shot = folder.join(format!("{name}.png"));
            on_main(Box::new(move |main| {
                if let Some(number) = menu_window(main) {
                    capture(&shot, &["-l", &number.to_string()]);
                } else {
                    eprintln!("{}: the menu did not open", shot.display());
                }
                UI.with(|ui| {
                    if let Some(menu) = ui.borrow().as_ref().and_then(|ui| ui.item.menu(main)) {
                        menu.cancelTracking();
                    }
                });
            }));
            // Long enough for the menu to fade out before the next one opens.
            thread::sleep(Duration::from_millis(800));
        }
        std::process::exit(0);
    });
    app.run();
    std::process::exit(0)
}

/// The open menu's window number: this app's largest visible window above the normal level. Captured
/// by number, it shows the menu alone, nothing of what lies behind it.
fn menu_window(main: MainThreadMarker) -> Option<isize> {
    let app = NSApplication::sharedApplication(main);
    app.windows()
        .iter()
        .filter(|w| w.isVisible() && w.level() > 0)
        .max_by(|a, b| {
            let (a, b) = (a.frame().size, b.frame().size);
            (a.width * a.height).total_cmp(&(b.width * b.height))
        })
        .map(|w| w.windowNumber())
}

/// Runs `screencapture` without its sound or the window's shadow into `path`.
fn capture(path: &std::path::Path, how: &[&str]) {
    let status = std::process::Command::new("/usr/sbin/screencapture")
        .args(["-x", "-o"])
        .args(how)
        .arg(path)
        .status();
    if !matches!(status, Ok(s) if s.success()) {
        eprintln!("{}: screencapture failed: {status:?}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_outline_follows_the_menu() {
        let state = MenuState {
            lines: vec!["Connected".into()],
            entries: vec![
                MenuEntry::Submenu {
                    title: "Exit Node".into(),
                    entries: vec![MenuEntry::Item {
                        title: "home-nas".into(),
                        action: MenuAction::Connect,
                        checked: true,
                        enabled: true,
                    }],
                },
                MenuEntry::Separator,
                MenuEntry::Item {
                    title: "Disconnect".into(),
                    action: MenuAction::Disconnect,
                    checked: false,
                    enabled: false,
                },
            ],
            connected: true,
            badge: String::new(),
        };
        assert_eq!(
            outline(&state),
            "icon: network, badge: \"\"\nConnected  [off]\n----\nExit Node ▸\n    ✓ home-nas\n\
             ----\nDisconnect  [off]\n----\nQuit Taillight  ⌘Q\n"
        );
    }
}
