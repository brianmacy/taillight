//! The menu bar item: an icon with a menu that shows the state and offers what can be done next.

use std::{cell::RefCell, sync::Arc, thread, time::Duration};

use dispatch2::DispatchQueue;
use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, rc::Retained,
    runtime::AnyObject, sel,
};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSImage, NSMenu, NSMenuItem, NSStatusBar,
    NSStatusItem, NSVariableStatusItemLength,
};
use objc2_foundation::{NSObject, NSObjectProtocol, NSString, ns_string};

/// How often the menu asks for the state.
const REFRESH: Duration = Duration::from_secs(2);

/// What the menu shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MenuState {
    /// Lines of information at the top, not clickable.
    pub lines: Vec<String>,
    /// The actions offered, in order.
    pub actions: Vec<MenuAction>,
    /// Whether the icon shows the tunnel as up.
    pub connected: bool,
}

/// What the user can choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuAction {
    /// Install the extension and the VPN configuration.
    Install,
    /// Connect.
    Connect,
    /// Disconnect.
    Disconnect,
    /// Sign in in the browser.
    SignIn,
}

impl MenuAction {
    const ALL: [MenuAction; 4] = [
        MenuAction::Install,
        MenuAction::Connect,
        MenuAction::Disconnect,
        MenuAction::SignIn,
    ];

    fn title(self) -> &'static str {
        match self {
            MenuAction::Install => "Install…",
            MenuAction::Connect => "Connect",
            MenuAction::Disconnect => "Disconnect",
            MenuAction::SignIn => "Sign In…",
        }
    }
}

/// The app's side of the menu. Both are called on threads other than the main thread.
pub trait MenuHandler: Send + Sync + 'static {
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
    #[ivars = Arc<dyn MenuHandler>]
    struct Target;

    impl Target {
        // SAFETY: an action method, as NSMenuItem calls it.
        #[unsafe(method(act:))]
        fn act(&self, item: &NSMenuItem) {
            let Some(action) = usize::try_from(item.tag()).ok().and_then(|i| MenuAction::ALL.get(i).copied()) else {
                return;
            };
            let handler = self.ivars().clone();
            thread::spawn(move || handler.act(action));
        }
    }

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Target {}
);

impl Target {
    fn new(main: MainThreadMarker, handler: Arc<dyn MenuHandler>) -> Retained<Self> {
        let this = Self::alloc(main).set_ivars(handler);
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
        for action in &state.actions {
            let index = MenuAction::ALL
                .iter()
                .position(|a| a == action)
                .unwrap_or_default();
            // SAFETY: `act:` is a method of the target set below.
            let item = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    NSMenuItem::alloc(main),
                    &NSString::from_str(action.title()),
                    Some(sel!(act:)),
                    ns_string!(""),
                )
            };
            item.setTag(index as isize);
            // SAFETY: the target lives as long as the app.
            unsafe { item.setTarget(Some(&*ui.target as &AnyObject)) };
            menu.addItem(&item);
        }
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
