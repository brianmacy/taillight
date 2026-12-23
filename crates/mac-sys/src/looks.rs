//! For reviewing the design: the menu as text, and pictures of Taillight's own windows, each captured
//! alone by its window number, so that nothing else on the screen is in them.

use std::{ffi::c_void, path::Path, path::PathBuf, sync::Arc, thread, time::Duration};

use block2::RcBlock;
use objc2::{AllocAnyThread, MainThreadMarker, MainThreadOnly, rc::Retained};
use objc2_app_kit::{
    NSAppearance, NSAppearanceCustomization, NSAppearanceNameAccessibilityHighContrastAqua,
    NSAppearanceNameAccessibilityHighContrastDarkAqua, NSAppearanceNameAqua,
    NSAppearanceNameDarkAqua, NSApplication, NSBackingStoreType, NSBitmapImageFileType,
    NSBitmapImageRep, NSColor, NSEvent, NSEventModifierFlags, NSEventType, NSImageView, NSMenu,
    NSPasteboard, NSScreen, NSUserInterfaceLayoutOrientation as Orientation, NSView, NSWindow,
    NSWindowStyleMask,
};
use objc2_core_foundation::CFArray;
use objc2_core_graphics::CGWindowImageOption;
use objc2_foundation::{
    NSDictionary, NSPoint, NSRect, NSRunLoop, NSRunLoopCommonModes, NSSize, NSString, NSTimer,
};

use crate::{
    firefly,
    menu_bar::{self, Icon, MenuEntry, MenuHandler, MenuState},
    settings_window::{self, Page, SettingsView},
    traffic_window,
    views::{MARGIN, TEXT, Weight, fill, label, on_main, stack},
    windows,
};

/// Long enough for a window to open and draw, or to fade out.
const SETTLE: Duration = Duration::from_millis(900);

/// How often a menu that was closed is opened again.
const TRIES: usize = 4;

/// The title of the window behind the menus, which has no title bar.
const BACKDROP: &str = "Backdrop";

/// A key to press, as its code and what it types.
pub type Key = (u16, &'static str);
/// The down arrow.
pub const DOWN: Key = (125, "\u{f701}");
/// The right arrow, which opens a submenu.
pub const RIGHT: Key = (124, "\u{f703}");
/// Return.
pub const RETURN: Key = (36, "\r");
/// Space.
pub const SPACE: Key = (49, " ");

/// How macOS draws: in light or dark mode, and with Increase Contrast.
#[derive(Debug, Clone, Copy, Default)]
pub struct Look {
    /// Dark mode.
    pub dark: bool,
    /// Increase Contrast.
    pub contrast: bool,
}

/// Something to look at.
pub enum Shot {
    /// The menu in this state, after these keys; each open submenu is a picture of its own.
    Menu(MenuState, Vec<Key>),
    /// The menu bar icon in each state, beside its name, in colour and as a template image.
    Icons,
    /// This page of the Settings window with this in it, after adding this entry to the list.
    Settings(SettingsView, Page, Option<String>),
    /// The question before signing out, over the Settings window with this in it.
    SignOut(SettingsView),
    /// The traffic window while the menu is in this state, reading out the moment this many seconds ago.
    Traffic(MenuState, Option<u64>),
}

/// The menu that `state` makes, as text: the icon, the header, then one line per item, indented per
/// submenu, with `[off]` for an item that cannot be clicked and `✓` for a checked one.
pub fn outline(state: &MenuState) -> String {
    fn line(out: &mut String, pad: &str, title: &str, detail: &str, end: &str) {
        let gap = if detail.is_empty() { "" } else { "   " };
        out.push_str(&format!("{pad}{title}{gap}{detail}{end}\n"));
    }
    fn entries(out: &mut String, list: &[MenuEntry], depth: usize) {
        let pad = "    ".repeat(depth);
        for entry in list {
            match entry {
                MenuEntry::Separator => line(out, &pad, "----", "", ""),
                MenuEntry::Heading(title) => line(out, &pad, &format!("# {title}"), "", ""),
                MenuEntry::Submenu {
                    title,
                    detail,
                    entries: inner,
                } => {
                    line(out, &pad, title, detail, " ▸");
                    entries(out, inner, depth + 1);
                }
                MenuEntry::Item(item) => {
                    let check = if item.checked { "✓ " } else { "" };
                    let off = if item.enabled { "" } else { "  [off]" };
                    let title = format!("{check}{}", item.title);
                    line(out, &pad, &title, &item.detail, off);
                }
            }
        }
    }
    let icon = match state.icon {
        Icon::Connected => "white light, no rays",
        Icon::ThroughExitNode => "yellow light with rays",
        Icon::Off => "off, with a slash",
        Icon::Blocked => "a red !, and Blocked",
    };
    let header = &state.header;
    let switch = match header.switch {
        Some(true) => "  (switch: on)",
        Some(false) => "  (switch: off)",
        None => "",
    };
    let warning = if header.alert { " ⚠" } else { "" };
    let mut out = format!("icon: {icon}\n{}{warning}{switch}\n", header.title);
    for text in std::iter::once(&header.detail).chain(&header.notes) {
        if !text.is_empty() {
            out.push_str(&format!("{text}\n"));
        }
    }
    out.push_str("----\n");
    entries(&mut out, &state.entries, 0);
    out.push_str("----\nQuit Taillight  ⌘Q\n");
    out
}

/// Opens each of `shots` in turn, drawn as `look` says, saves it in `folder` under its name, and
/// exits. Only Taillight's own windows are captured. Call from `main`, on the main thread.
pub fn on_screen(
    handler: impl MenuHandler,
    shots: Vec<(String, Shot)>,
    look: Look,
    folder: PathBuf,
) -> ! {
    let main = MainThreadMarker::new().expect("on the main thread");
    let app = NSApplication::sharedApplication(main);
    let handler: Arc<dyn MenuHandler> = Arc::new(handler);
    let (_, changes) = menu_bar::start(
        main,
        handler.clone(),
        NSPasteboard::pasteboardWithUniqueName(),
    );
    // SAFETY: AppKit's constants.
    let name = unsafe {
        match (look.dark, look.contrast) {
            (false, false) => NSAppearanceNameAqua,
            (true, false) => NSAppearanceNameDarkAqua,
            (false, true) => NSAppearanceNameAccessibilityHighContrastAqua,
            (true, true) => NSAppearanceNameAccessibilityHighContrastDarkAqua,
        }
    };
    app.setAppearance(NSAppearance::appearanceNamed(name).as_deref());
    show_backdrop(main);
    thread::spawn(move || {
        for (name, shot) in shots {
            let file = |part: &str| folder.join(format!("{name}{part}.png"));
            match shot {
                Shot::Menu(state, keys) => {
                    // A click of the user's in another app closes it.
                    let path = file("");
                    let taken = (0..TRIES).any(|_| {
                        let (state, path) = (state.clone(), path.clone());
                        and_wait(move |main| menu_bar::show(main, &state));
                        while changes.try_recv().is_ok() {}
                        and_wait(|_| open_menu());
                        thread::sleep(SETTLE);
                        if !is_menu_open() {
                            return false;
                        }
                        menu_bar::show_traffic(&*handler);
                        // That the menu opened is no key's doing.
                        while changes.try_recv().is_ok() {}
                        for key in &keys {
                            let key = *key;
                            let before = place();
                            // An arrow key that did nothing was lost, and is pressed again.
                            for _ in 0..TRIES {
                                and_wait(move |main| press(main, key));
                                thread::sleep(SETTLE / 3);
                                if (key != DOWN && key != RIGHT) || place() != before {
                                    break;
                                }
                            }
                            // What the key did, if it did something: as the running app shows it.
                            if changes.try_recv().is_ok() {
                                let state = handler.state();
                                and_wait(move |main| menu_bar::show(main, &state));
                            }
                        }
                        thread::sleep(SETTLE / 2);
                        let (answer, taken) = std::sync::mpsc::channel();
                        and_wait(move |main| {
                            let _ = answer.send(capture_menus(main, &path));
                            if let Some(menu) = menu_bar::menu() {
                                menu.cancelTracking();
                            }
                        });
                        taken.recv().unwrap_or(false)
                    });
                    if !taken {
                        eprintln!("{}: the menu did not stay open", path.display());
                    }
                }
                Shot::Icons => {
                    let path = file("");
                    and_wait(show_icons);
                    thread::sleep(SETTLE);
                    and_wait(move |main| capture_front(main, &path));
                }
                Shot::Settings(view, page, add) => {
                    let (source, path) = (handler.clone(), file(""));
                    and_wait(|main| {
                        settings_window::open(main, source, std::sync::mpsc::channel().0);
                    });
                    thread::sleep(SETTLE);
                    and_wait(move |_| settings_window::look_at(view, page));
                    if let Some(entry) = add {
                        and_wait(|_| settings_window::add_to_list(entry));
                    }
                    thread::sleep(SETTLE);
                    and_wait(move |main| capture_front(main, &path));
                }
                Shot::SignOut(view) => {
                    let (source, path) = (handler.clone(), file(""));
                    and_wait(|main| {
                        settings_window::open(main, source, std::sync::mpsc::channel().0);
                    });
                    thread::sleep(SETTLE);
                    and_wait(|_| {
                        settings_window::look_at(view, Page::General);
                        settings_window::ask_to_sign_out();
                    });
                    // The sheet fades in after its window has dimmed.
                    thread::sleep(3 * SETTLE);
                    and_wait(move |main| capture_front(main, &path));
                }
                Shot::Traffic(state, moment) => {
                    let (source, path) = (handler.clone(), file(""));
                    and_wait(move |main| {
                        menu_bar::show(main, &state);
                        traffic_window::open(main, source);
                    });
                    thread::sleep(2 * SETTLE);
                    and_wait(move |_| {
                        traffic_window::read_out(moment);
                    });
                    thread::sleep(SETTLE / 3);
                    and_wait(move |main| capture_front(main, &path));
                }
            }
            thread::sleep(SETTLE);
        }
        std::process::exit(0);
    });
    app.run();
    std::process::exit(0)
}

/// An empty window to show through the glass of the menus, in place of whatever else is on the screen.
fn show_backdrop(main: MainThreadMarker) {
    let frame = NSRect::new(NSPoint::new(150.0, 100.0), NSSize::new(1100.0, 760.0));
    // SAFETY: the window's designated initializer; it is kept until the app exits.
    let window = unsafe {
        let window = NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(main),
            frame,
            NSWindowStyleMask::Borderless,
            NSBackingStoreType::Buffered,
            false,
        );
        window.setReleasedWhenClosed(false);
        window
    };
    window.setTitle(&NSString::from_str(BACKDROP));
    window.setBackgroundColor(Some(&NSColor::underPageBackgroundColor()));
    window.orderFront(None);
    // AppKit's list of windows does not keep it.
    std::mem::forget(window);
}

fn backdrop(main: MainThreadMarker) -> Option<Retained<NSWindow>> {
    NSApplication::sharedApplication(main)
        .windows()
        .iter()
        .find(|w| w.title().to_string() == BACKDROP)
}

/// Runs `f` on the main thread and waits for it.
fn and_wait(f: impl FnOnce(MainThreadMarker) + Send + 'static) {
    let (done, wait) = std::sync::mpsc::channel();
    on_main(move |main| {
        f(main);
        // The other end waits for it.
        let _ = done.send(());
    });
    // An error means that `f` panicked, which the main thread reports.
    let _ = wait.recv();
}

/// Opens the menu over the backdrop, from a timer: while it is open it holds the block that opened it.
/// It opens as for the mouse; without one, macOS would choose the first item at once.
fn open_menu() {
    let block = RcBlock::new(|_: std::ptr::NonNull<NSTimer>| {
        let main = MainThreadMarker::new().expect("a timer of the main run loop");
        let (Some(menu), Some(backdrop)) = (menu_bar::menu(), backdrop(main)) else {
            return;
        };
        let look = NSApplication::sharedApplication(main).effectiveAppearance();
        menu.setAppearance(Some(&look));
        let click = NSEvent::mouseEventWithType_location_modifierFlags_timestamp_windowNumber_context_eventNumber_clickCount_pressure(
            NSEventType::LeftMouseDown,
            NSPoint::new(60.0, 700.0),
            NSEventModifierFlags::empty(),
            0.0,
            backdrop.windowNumber(),
            None,
            0,
            1,
            1.0,
        );
        if let (Some(click), Some(view)) = (click, backdrop.contentView()) {
            NSMenu::popUpContextMenu_withEvent_forView(&menu, &click, &view);
        }
    });
    // SAFETY: the block lives as long as the timer, which fires once on the main run loop.
    unsafe {
        let timer = NSTimer::timerWithTimeInterval_repeats_block(0.05, false, &block);
        NSRunLoop::mainRunLoop().addTimer_forMode(&timer, NSRunLoopCommonModes);
    }
}

/// Opens a window with the icon of each state.
fn show_icons(main: MainThreadMarker) {
    let rows = [
        ("Connected", Icon::Connected, false),
        ("Through an exit node", Icon::ThroughExitNode, false),
        ("Not connected", Icon::Off, false),
        ("Blocked", Icon::Blocked, false),
        ("Connected, one colour", Icon::Connected, true),
        (
            "Through an exit node, one colour",
            Icon::ThroughExitNode,
            true,
        ),
        ("Not connected, one colour", Icon::Off, true),
        ("Blocked, one colour", Icon::Blocked, true),
    ]
    .map(|(name, icon, plain)| {
        let view = NSImageView::new(main);
        view.setImage(Some(&firefly::icon_image(icon, plain, name)));
        let name = label(main, name, TEXT, Weight::Regular);
        stack(main, Orientation::Horizontal, 8.0, &[&view, &name])
    });
    let all = stack(
        main,
        Orientation::Vertical,
        12.0,
        &rows.each_ref().map(|row| -> &NSView { row }),
    );
    let size = NSSize::new(260.0, 230.0);
    let (window, _watch) = windows::window(main, "Icons", "Icons", size, false, || {});
    if let Some(content) = window.contentView() {
        fill(&content, &all, MARGIN);
    }
    windows::open(main, &window);
}

/// Presses a key in this app alone.
fn press(main: MainThreadMarker, (code, types): Key) {
    let types = NSString::from_str(types);
    for kind in [NSEventType::KeyDown, NSEventType::KeyUp] {
        let event = NSEvent::keyEventWithType_location_modifierFlags_timestamp_windowNumber_context_characters_charactersIgnoringModifiers_isARepeat_keyCode(
            kind,
            NSPoint::new(0.0, 0.0),
            NSEventModifierFlags::empty(),
            0.0,
            0,
            None,
            &types,
            &types,
            false,
            code,
        );
        if let Some(event) = event {
            NSApplication::sharedApplication(main).postEvent_atStart(&event, false);
        }
    }
}

/// This app's open menus, the first level first: macOS draws each in a window of glass.
fn menu_windows(main: MainThreadMarker) -> Vec<Retained<NSWindow>> {
    let mut menus: Vec<_> = NSApplication::sharedApplication(main)
        .windows()
        .iter()
        .filter(|w| w.isVisible() && w.class().name().to_bytes().ends_with(b"GlassEffectWindow"))
        .collect();
    menus.sort_by_key(|w| w.windowNumber());
    menus
}

/// Where the highlight is: the chosen item's place in the menu, then in each open submenu.
fn place() -> Vec<isize> {
    let (answer, place) = std::sync::mpsc::channel();
    and_wait(move |_| {
        let mut place = Vec::new();
        let mut menu = menu_bar::menu();
        while let Some(open) = menu {
            let item = open.highlightedItem();
            place.extend(item.as_ref().map(|item| open.indexOfItem(item)));
            menu = item.and_then(|item| item.submenu());
        }
        let _ = answer.send(place);
    });
    place.recv().unwrap_or_default()
}

fn is_menu_open() -> bool {
    let (answer, open) = std::sync::mpsc::channel();
    and_wait(move |main| {
        let _ = answer.send(!menu_windows(main).is_empty());
    });
    open.recv().unwrap_or(false)
}

/// The front window with a title.
fn front(main: MainThreadMarker) -> Option<Retained<NSWindow>> {
    let app = NSApplication::sharedApplication(main);
    app.orderedWindows().iter().find(|w| {
        w.isVisible() && !w.isSheet() && w.styleMask().contains(NSWindowStyleMask::Titled)
    })
}

fn capture_front(main: MainThreadMarker, path: &Path) {
    match front(main) {
        // A sheet on it is in the picture too.
        Some(window) => capture(path, &window),
        None => eprintln!("{}: no window", path.display()),
    }
}

/// The smallest rectangle around both.
fn union(a: NSRect, b: NSRect) -> NSRect {
    let (x, y) = (a.origin.x.min(b.origin.x), a.origin.y.min(b.origin.y));
    let end = |r: NSRect| (r.origin.x + r.size.width, r.origin.y + r.size.height);
    let ((ax, ay), (bx, by)) = (end(a), end(b));
    NSRect::new(
        NSPoint::new(x, y),
        NSSize::new(ax.max(bx) - x, ay.max(by) - y),
    )
}

/// Saves the open menus over the backdrop, and nothing else that may be on the screen. Whether it did.
fn capture_menus(main: MainThreadMarker, path: &Path) -> bool {
    let menus = menu_windows(main);
    let (Some(backdrop), false) = (backdrop(main), menus.is_empty()) else {
        return false;
    };
    let frame = menus
        .iter()
        .map(|menu| menu.frame())
        .reduce(union)
        .unwrap_or_default();
    let all: Vec<&NSWindow> = menus
        .iter()
        .rev()
        .chain([&backdrop])
        .map(|w| &**w)
        .collect();
    capture_together(main, path, frame, &all)
}

/// Saves `frame` of the screen with these windows alone, the front one first. Whether it did.
fn capture_together(
    main: MainThreadMarker,
    path: &Path,
    frame: NSRect,
    windows: &[&NSWindow],
) -> bool {
    // Core Graphics counts from the top of the first screen.
    let top = NSScreen::screens(main)
        .firstObject()
        .map_or(0.0, |screen| screen.frame().size.height);
    let bounds = NSRect::new(
        NSPoint::new(frame.origin.x, top - frame.origin.y - frame.size.height),
        frame.size,
    );
    let mut windows: Vec<*const c_void> = windows
        .iter()
        .map(|w| w.windowNumber() as *const c_void)
        .collect();
    #[expect(
        deprecated,
        reason = "ScreenCaptureKit has no simpler way for a debug tool"
    )]
    // SAFETY: the array holds window numbers, which are not objects, so it has no callbacks, as
    // Core Graphics asks.
    let image = unsafe {
        CFArray::new(
            None,
            windows.as_mut_ptr(),
            windows.len() as isize,
            std::ptr::null(),
        )
        .and_then(|windows| {
            objc2_core_graphics::CGWindowListCreateImageFromArray(
                bounds,
                &windows,
                CGWindowImageOption::Default,
            )
        })
    };
    let png = image.and_then(|image| {
        let image = NSBitmapImageRep::initWithCGImage(NSBitmapImageRep::alloc(), &image);
        // SAFETY: no properties.
        unsafe {
            image.representationUsingType_properties(
                NSBitmapImageFileType::PNG,
                &NSDictionary::new(),
            )
        }
    });
    match png.map(|png| std::fs::write(path, png.to_vec())) {
        Some(Ok(())) => true,
        failed => {
            eprintln!("{}: not captured: {failed:?}", path.display());
            false
        }
    }
}

/// Saves `window` alone, without its shadow.
fn capture(path: &Path, window: &NSWindow) {
    let status = std::process::Command::new("/usr/sbin/screencapture")
        .args(["-x", "-o", "-l", &window.windowNumber().to_string()])
        .arg(path)
        .status();
    if !matches!(status, Ok(s) if s.success()) {
        eprintln!("{}: screencapture failed: {status:?}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use crate::menu_bar::{Header, MenuAction, MenuItem};

    use super::*;

    #[test]
    fn the_outline_follows_the_menu() {
        let item = |title: &str, checked, enabled| {
            MenuEntry::Item(MenuItem {
                title: title.into(),
                detail: String::new(),
                action: MenuAction::Traffic,
                key: "",
                checked,
                enabled,
            })
        };
        let state = MenuState {
            header: Header {
                title: "Connected".into(),
                detail: "Internet traffic leaves through home-nas".into(),
                switch: Some(true),
                ..Header::default()
            },
            entries: vec![
                MenuEntry::Submenu {
                    title: "Exit Node".into(),
                    detail: "home-nas".into(),
                    entries: vec![
                        MenuEntry::Heading("Yours".into()),
                        item("home-nas", true, true),
                    ],
                },
                MenuEntry::Separator,
                item("Show Traffic", false, false),
            ],
            icon: Icon::ThroughExitNode,
        };
        assert_eq!(
            outline(&state),
            "icon: yellow light with rays\nConnected  (switch: on)\nInternet traffic leaves through home-nas\n----\n\
             Exit Node   home-nas ▸\n    # Yours\n    ✓ home-nas\n----\nShow Traffic  [off]\n\
             ----\nQuit Taillight  ⌘Q\n"
        );
    }
}
