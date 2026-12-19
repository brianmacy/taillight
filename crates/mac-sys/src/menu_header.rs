//! The menu's first item: the state in words and the switch that connects and disconnects.
//! A menu gives a view of its own no keys, no highlight and no name for VoiceOver, so the view has all
//! three itself.

use std::cell::{Cell, RefCell};

use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, rc::Retained,
    runtime::AnyObject,
};
use objc2_app_kit::{
    NSAccessibility, NSAccessibilityCheckBoxRole, NSAccessibilityPostNotification,
    NSAccessibilityStaticTextRole, NSAccessibilitySwitchSubrole,
    NSAccessibilityValueChangedNotification, NSAutoresizingMaskOptions, NSBezierPath, NSColor,
    NSEvent, NSImageView, NSTextField, NSView,
};
use objc2_foundation::{NSArray, NSNumber, NSObjectProtocol, NSPoint, NSRect, NSSize, NSString};

use crate::views::{TEXT, Weight, detail, label, triangle};

/// The header's width before the menu widens it, and the room around what is in it.
const WIDTH: f64 = 300.0;
const SIDE: f64 = 14.0;
const TOP: f64 = 6.0;
const BOTTOM: f64 = 7.0;
/// The first line's height, and between it and the sentence below it.
const LINE: f64 = 20.0;
const GAP: f64 = 2.0;
/// The height of one line of the sentence.
const DETAIL_LINE: f64 = 14.0;

/// The highlight's distance from the menu's edge, and its corners, as the menu's own.
const HIGHLIGHT_INSET: f64 = 5.0;
const HIGHLIGHT_RADIUS: f64 = 8.0;
/// The switch and its knob, as the system's small one, and the room around the knob.
const SWITCH: NSSize = NSSize::new(44.0, 20.0);
const KNOB: f64 = 26.0;
const KNOB_INSET: f64 = 2.0;

/// The keys that turn the switch over: Return, Enter and Space.
const KEYS: [u16; 3] = [36, 76, 49];

/// What the header says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Header {
    /// The state, in a word or two.
    pub title: String,
    /// What it means, such as how internet traffic leaves; empty for nothing.
    pub detail: String,
    /// What else needs the user's eyes, such as a key that expires soon or an action that failed.
    pub notes: Vec<String>,
    /// Whether the state is a warning, which shows a triangle beside the title.
    pub alert: bool,
    /// The switch, on or off; `None` for a state in which there is nothing to connect.
    pub switch: Option<bool>,
    /// The switch's name for VoiceOver, which reads it as "Connected, switch, on".
    pub switch_name: String,
}

impl Header {
    /// What VoiceOver reads after the switch's name and value.
    fn help(&self) -> String {
        let mut parts = Vec::new();
        if self.title != self.switch_name {
            parts.push(self.title.as_str());
        }
        if !self.detail.is_empty() {
            parts.push(&self.detail);
        }
        parts.extend(self.notes.iter().map(String::as_str));
        parts.join(". ")
    }
}

/// The header's parts and what it shows.
pub(crate) struct Parts {
    title: Retained<NSTextField>,
    triangle: Retained<NSImageView>,
    detail: Retained<NSTextField>,
    shown: RefCell<Header>,
    highlighted: Cell<bool>,
    /// Called with the switch's new value.
    turn: Box<dyn Fn(bool)>,
}

define_class!(
    /// The header.
    // SAFETY: NSView may be subclassed, and HeaderView does not implement Drop.
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = Parts]
    pub(crate) struct HeaderView;

    impl HeaderView {
        // SAFETY: the methods below are declared so by NSView, NSResponder and NSAccessibility.
        #[unsafe(method(isFlipped))]
        fn is_flipped(&self) -> bool {
            true
        }

        /// Only while it is highlighted: AppKit highlights an item whose view takes the focus, so the menu
        /// would open with the header highlighted.
        #[unsafe(method(acceptsFirstResponder))]
        fn accepts_first_responder(&self) -> bool {
            self.ivars().highlighted.get()
        }

        #[unsafe(method(setFrameSize:))]
        fn set_frame_size(&self, size: NSSize) {
            // SAFETY: NSView's own method.
            let _: () = unsafe { msg_send![super(self), setFrameSize: size] };
            self.place();
        }

        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, _dirty: NSRect) {
            let highlighted = self.ivars().highlighted.get();
            if highlighted {
                let size = self.bounds().size;
                let rect = NSRect::new(
                    NSPoint::new(HIGHLIGHT_INSET, 0.0),
                    NSSize::new(size.width - 2.0 * HIGHLIGHT_INSET, size.height),
                );
                NSColor::controlAccentColor().setFill();
                rounded(rect, HIGHLIGHT_RADIUS).fill();
            }
            if let Some(on) = self.ivars().shown.borrow().switch {
                draw_switch(self.switch_frame(), on, highlighted);
            }
        }

        /// A click anywhere is for the header, not for the switch in it.
        #[unsafe(method(hitTest:))]
        fn hit_test(&self, point: NSPoint) -> *mut NSView {
            let frame = self.frame();
            let inside = point.x >= frame.origin.x
                && point.x < frame.origin.x + frame.size.width
                && point.y >= frame.origin.y
                && point.y < frame.origin.y + frame.size.height;
            if inside {
                let view: &NSView = self;
                std::ptr::from_ref(view).cast_mut()
            } else {
                std::ptr::null_mut()
            }
        }

        #[unsafe(method(acceptsFirstMouse:))]
        fn accepts_first_mouse(&self, _event: Option<&NSEvent>) -> bool {
            true
        }

        #[unsafe(method(mouseUp:))]
        fn mouse_up(&self, _event: &NSEvent) {
            self.turn_over();
        }

        #[unsafe(method(keyDown:))]
        fn key_down(&self, event: &NSEvent) {
            // The view gets the keys while any item is highlighted.
            if KEYS.contains(&event.keyCode()) && self.ivars().highlighted.get() {
                if !event.isARepeat() {
                    self.turn_over();
                }
            } else {
                // SAFETY: NSResponder's own method.
                let _: () = unsafe { msg_send![super(self), keyDown: event] };
            }
        }

        #[unsafe(method(accessibilityPerformPress))]
        fn accessibility_perform_press(&self) -> bool {
            self.turn_over()
        }
    }

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for HeaderView {}
);

fn rounded(rect: NSRect, radius: f64) -> Retained<NSBezierPath> {
    NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(rect, radius, radius)
}

/// Draws the switch. An `NSSwitch` would be grey even while it is on: a menu's window is never the key
/// window, and the system draws controls in other windows as inactive.
fn draw_switch(frame: NSRect, on: bool, highlighted: bool) {
    let accent = NSColor::controlAccentColor();
    let white = NSColor::whiteColor();
    let (track, edge, knob) = match (on, highlighted) {
        (true, false) => (accent.clone(), accent, white),
        (false, false) => (
            NSColor::systemGrayColor(),
            NSColor::systemGrayColor(),
            white,
        ),
        // On the highlight, which has the accent's colour.
        (true, true) => (white.clone(), white, accent),
        (false, true) => (NSColor::clearColor(), white.clone(), white),
    };
    let inside = |rect: NSRect, by: f64| {
        NSRect::new(
            NSPoint::new(rect.origin.x + by, rect.origin.y + by),
            NSSize::new(rect.size.width - 2.0 * by, rect.size.height - 2.0 * by),
        )
    };
    let body = inside(frame, 0.5);
    let shape = rounded(body, body.size.height / 2.0);
    track.setFill();
    shape.fill();
    edge.setStroke();
    shape.stroke();
    let place = inside(frame, KNOB_INSET);
    let x = if on {
        place.origin.x + place.size.width - KNOB
    } else {
        place.origin.x
    };
    let body = NSRect::new(
        NSPoint::new(x, place.origin.y),
        NSSize::new(KNOB, place.size.height),
    );
    knob.setFill();
    rounded(body, place.size.height / 2.0).fill();
}

impl HeaderView {
    /// An empty header. `turn` is called with the switch's new value when the user turns it over.
    pub(crate) fn new(main: MainThreadMarker, turn: impl Fn(bool) + 'static) -> Retained<Self> {
        let this = Self::alloc(main).set_ivars(Parts {
            title: label(main, "", TEXT, Weight::Semibold),
            triangle: triangle(main),
            detail: detail(main, "", WIDTH - 2.0 * SIDE),
            shown: RefCell::default(),
            highlighted: Cell::new(false),
            turn: Box::new(turn),
        });
        let frame = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(WIDTH, LINE));
        // SAFETY: NSView's designated initializer, on a fresh object.
        let view: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };
        let parts = view.ivars();
        let children: [&NSView; 3] = [&parts.title, &parts.triangle, &parts.detail];
        for child in children {
            view.addSubview(child);
            child.setAccessibilityElement(false);
        }
        view.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
        view.setAccessibilityElement(true);
        // SAFETY: an empty list of elements.
        unsafe { view.setAccessibilityChildren(Some(&NSArray::<AnyObject>::new())) };
        view
    }

    /// Shows `header`, and says whether that changed the height.
    pub(crate) fn show(&self, header: &Header) -> bool {
        let parts = self.ivars();
        let before = parts.shown.replace(header.clone());
        if before == *header {
            return false;
        }
        parts
            .title
            .setStringValue(&NSString::from_str(&header.title));
        parts.triangle.setHidden(!header.alert);
        self.setNeedsDisplay(true);
        let lines: Vec<&str> = std::iter::once(header.detail.as_str())
            .filter(|line| !line.is_empty())
            .chain(header.notes.iter().map(String::as_str))
            .collect();
        parts
            .detail
            .setStringValue(&NSString::from_str(&lines.join("\n")));
        self.name_for_voice_over(header);
        let (size, height) = (self.frame().size, self.height());
        self.setFrameSize(NSSize::new(size.width.max(WIDTH), height));
        self.place();
        if before.switch != header.switch {
            // SAFETY: this view is an accessibility element, and the notification is AppKit's constant.
            unsafe {
                NSAccessibilityPostNotification(self, NSAccessibilityValueChangedNotification);
            }
        }
        size.height != height
    }

    /// The header is one element: a switch with the state's sentence as its help, or plain text.
    fn name_for_voice_over(&self, header: &Header) {
        // SAFETY: AppKit's constants.
        let (checkbox, switch, text) = unsafe {
            (
                NSAccessibilityCheckBoxRole,
                NSAccessibilitySwitchSubrole,
                NSAccessibilityStaticTextRole,
            )
        };
        let help = NSString::from_str(&header.help());
        if let Some(on) = header.switch {
            self.setAccessibilityRole(Some(checkbox));
            self.setAccessibilitySubrole(Some(switch));
            self.setAccessibilityLabel(Some(&NSString::from_str(&header.switch_name)));
            // SAFETY: a switch's value is a number, 0 or 1.
            unsafe { self.setAccessibilityValue(Some(&NSNumber::new_isize(on.into()))) };
            self.setAccessibilityHelp(Some(&help));
        } else {
            self.setAccessibilityRole(Some(text));
            self.setAccessibilitySubrole(None);
            self.setAccessibilityLabel(None);
            // SAFETY: a text's value is a string.
            unsafe { self.setAccessibilityValue(Some(&help)) };
            self.setAccessibilityHelp(None);
        }
    }

    /// Shows whether the header is the item that Return acts on.
    pub(crate) fn highlight(&self, on: bool) {
        let parts = self.ivars();
        if parts.highlighted.replace(on) == on {
            return;
        }
        let (title, detail) = if on {
            let selected = NSColor::selectedMenuItemTextColor();
            (selected.clone(), selected)
        } else {
            (NSColor::labelColor(), NSColor::secondaryLabelColor())
        };
        parts.title.setTextColor(Some(&title));
        parts.detail.setTextColor(Some(&detail));
        // For Return and Space.
        if on && let Some(window) = self.window() {
            window.makeFirstResponder(Some(self));
        }
        self.setNeedsDisplay(true);
    }

    /// Turns the switch over, if there is one. The menu stays open and shows what comes of it.
    fn turn_over(&self) -> bool {
        let on = self.ivars().shown.borrow().switch;
        if let Some(on) = on {
            (self.ivars().turn)(!on);
        }
        on.is_some()
    }

    /// The height of the sentence and the notes at the header's least width. Without either it is a line's,
    /// so that the header keeps its height while the switch is turned over.
    fn detail_height(&self) -> f64 {
        let detail = &self.ivars().detail;
        let fits = detail.sizeThatFits(NSSize::new(WIDTH - 2.0 * SIDE, f64::MAX));
        fits.height.max(DETAIL_LINE)
    }

    fn height(&self) -> f64 {
        TOP + LINE + GAP + self.detail_height() + BOTTOM
    }

    fn switch_frame(&self) -> NSRect {
        let x = self.bounds().size.width - SIDE - SWITCH.width;
        NSRect::new(NSPoint::new(x, TOP + (LINE - SWITCH.height) / 2.0), SWITCH)
    }

    /// Puts the parts where they go in the header's present size.
    fn place(&self) {
        let parts = self.ivars();
        let width = self.bounds().size.width;
        let middle = TOP + LINE / 2.0;
        let put = |view: &NSView, x: f64, size: NSSize| {
            let y = (middle - size.height / 2.0).round();
            view.setFrame(NSRect::new(NSPoint::new(x, y), size));
        };
        parts.title.sizeToFit();
        let title = parts.title.frame().size;
        let title_x = SIDE;
        put(&parts.title, title_x, title);
        let triangle = NSSize::new(TEXT + 4.0, TEXT + 4.0);
        put(&parts.triangle, title_x + title.width + 4.0, triangle);
        parts.detail.setFrame(NSRect::new(
            NSPoint::new(SIDE, TOP + LINE + GAP),
            NSSize::new(width - 2.0 * SIDE, self.detail_height()),
        ));
    }
}
