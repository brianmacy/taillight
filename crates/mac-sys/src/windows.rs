//! What Taillight's windows share. A menu bar app has no Dock icon and no menus; while one of its
//! windows is open it has both, so that the window can be found again and its keys work.

use std::cell::OnceCell;

use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
    rc::Retained,
    runtime::{ProtocolObject, Sel},
    sel,
};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSEventModifierFlags, NSMenu,
    NSMenuItem, NSWindow, NSWindowDelegate, NSWindowStyleMask,
};
use objc2_foundation::{
    NSNotification, NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize, NSString, ns_string,
};

use crate::views::on_main;

/// Told when its window comes to the front.
type ToFront = Box<dyn Fn()>;

define_class!(
    /// Watches one window come to the front and close.
    // SAFETY: NSObject may be subclassed, and Watch does not implement Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = ToFront]
    pub(crate) struct Watch;

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Watch {}

    // SAFETY: the methods have the types NSWindowDelegate declares.
    unsafe impl NSWindowDelegate for Watch {
        #[unsafe(method(windowDidBecomeKey:))]
        fn window_did_become_key(&self, _: &NSNotification) {
            self.ivars()();
        }

        #[unsafe(method(windowWillClose:))]
        fn window_will_close(&self, _: &NSNotification) {
            // Once it is gone from the screen.
            on_main(|main| {
                let app = NSApplication::sharedApplication(main);
                let open = app.windows().iter().any(|w| {
                    (w.isVisible() || w.isMiniaturized())
                        && w.styleMask().contains(NSWindowStyleMask::Titled)
                });
                if !open {
                    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
                }
            });
        }
    }
);

/// A window that is kept when it is closed, with `name` to remember its size and place by.
/// `to_front` runs each time it comes to the front. Keep the [`Watch`] as long as the window.
pub(crate) fn window(
    main: MainThreadMarker,
    title: &str,
    name: &str,
    size: NSSize,
    resizable: bool,
    to_front: impl Fn() + 'static,
) -> (Retained<NSWindow>, Retained<Watch>) {
    let mut style =
        NSWindowStyleMask::Titled | NSWindowStyleMask::Closable | NSWindowStyleMask::Miniaturizable;
    if resizable {
        style |= NSWindowStyleMask::Resizable;
    }
    // SAFETY: NSWindow's designated initializer, on a fresh object.
    let window = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(main),
            NSRect::new(NSPoint::new(0.0, 0.0), size),
            style,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    // SAFETY: the caller keeps the window, so it may outlive being closed and be shown again.
    unsafe { window.setReleasedWhenClosed(false) };
    window.setTitle(&NSString::from_str(title));
    window.center();
    window.setFrameAutosaveName(&NSString::from_str(name));
    let watch = Watch::alloc(main).set_ivars(Box::new(to_front));
    // SAFETY: NSObject's init, on a fresh object.
    let watch: Retained<Watch> = unsafe { msg_send![super(watch), init] };
    window.setDelegate(Some(ProtocolObject::from_ref(&*watch)));
    (window, watch)
}

/// Shows `window` in front, with the app's Dock icon and menus.
pub(crate) fn open(main: MainThreadMarker, window: &NSWindow) {
    let app = NSApplication::sharedApplication(main);
    thread_local! {
        static MENUS: OnceCell<()> = const { OnceCell::new() };
    }
    MENUS.with(|made| {
        made.get_or_init(|| app.setMainMenu(Some(&main_menu(main))));
    });
    app.setActivationPolicy(NSApplicationActivationPolicy::Regular);
    if window.isMiniaturized() {
        window.deminiaturize(None);
    }
    // First the window, also in front of the app that is active: macOS refuses to bring an app to the front that has a
    // Dock icon and no window on the screen.
    window.orderFrontRegardless();
    window.makeKeyWindow();
    app.activate();
}

/// An item of a menu: its title, action and key. A title of [`LINE`] is a separator.
type Command = (&'static str, Sel, &'static str);

/// The title of a separator in [`main_menu`].
const LINE: &str = "-";

/// The menus of the menu bar while a window is open: without them Command-C, -V, -W and -Q do nothing.
fn main_menu(main: MainThreadMarker) -> Retained<NSMenu> {
    let bar = NSMenu::new(main);
    let menus: [(&str, &[Command]); 3] = [
        (
            "Taillight",
            &[
                ("About Taillight", sel!(orderFrontStandardAboutPanel:), ""),
                (LINE, sel!(terminate:), ""),
                ("Settings…", sel!(openSettings:), ","),
                (LINE, sel!(terminate:), ""),
                ("Hide Taillight", sel!(hide:), "h"),
                ("Hide Others", sel!(hideOtherApplications:), "h"),
                ("Show All", sel!(unhideAllApplications:), ""),
                (LINE, sel!(terminate:), ""),
                // The user's own quit, as in the menu: not `terminate:`, which every other way of ending takes (#42).
                ("Quit Taillight", sel!(quit:), "q"),
            ],
        ),
        (
            "Edit",
            &[
                ("Undo", sel!(undo:), "z"),
                ("Redo", sel!(redo:), "Z"),
                ("Cut", sel!(cut:), "x"),
                ("Copy", sel!(copy:), "c"),
                ("Paste", sel!(paste:), "v"),
                ("Select All", sel!(selectAll:), "a"),
            ],
        ),
        (
            "Window",
            &[
                ("Close", sel!(performClose:), "w"),
                ("Minimize", sel!(performMiniaturize:), "m"),
            ],
        ),
    ];
    for (title, items) in menus {
        let title = NSString::from_str(title);
        let menu = NSMenu::initWithTitle(NSMenu::alloc(main), &title);
        for (title, action, key) in items {
            if *title == LINE {
                menu.addItem(&NSMenuItem::separatorItem(main));
                continue;
            }
            // SAFETY: AppKit's own actions; without a target they go to whatever has the focus.
            let item = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    NSMenuItem::alloc(main),
                    &NSString::from_str(title),
                    Some(*action),
                    &NSString::from_str(key),
                )
            };
            if *action == sel!(openSettings:) || *action == sel!(quit:) {
                // SAFETY: the menu bar's target has `openSettings:` and `quit:`, and lives as long as the app.
                unsafe { item.setTarget(crate::menu_bar::menu_target().as_deref()) };
            }
            if *action == sel!(hideOtherApplications:) {
                item.setKeyEquivalentModifierMask(
                    NSEventModifierFlags::Command | NSEventModifierFlags::Option,
                );
            }
            menu.addItem(&item);
        }
        let item = NSMenuItem::new(main);
        item.setTitle(ns_string!(""));
        item.setSubmenu(Some(&menu));
        bar.addItem(&item);
    }
    bar
}
