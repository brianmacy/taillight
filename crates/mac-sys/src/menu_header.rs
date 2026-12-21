//! The menu's first item: the state in words, the switch that connects and disconnects, and a line with the
//! last minute's traffic.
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
    NSEvent, NSFont, NSFontWeightRegular, NSImageView, NSRectFill, NSTextAlignment, NSTextField,
    NSView,
};
use objc2_foundation::{NSArray, NSNumber, NSObjectProtocol, NSPoint, NSRect, NSSize, NSString};

use taillight_core::traffic::{Line, Sample};

use crate::{
    palette::{BLUE, YELLOW, YELLOW_LINE},
    traffic_window::rate,
    views::{DETAIL, TEXT, Weight, detail, label, triangle},
};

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

/// How far a text field's words start from its edge.
const INSET: f64 = 2.0;
/// The traffic's line: the room above it, its height, the seconds it shows, and the room for the figures.
const GRAPH_GAP: f64 = 5.0;
const GRAPH: f64 = 16.0;
const GRAPH_SECONDS: u64 = 60;
const RATES: f64 = 146.0;
/// The least top of the graph's scale in Mbit/s, so that a trickle does not look like a flood.
const LEAST_PEAK: f64 = 1.0;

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
    /// Whether the last minute's traffic shows below.
    pub graph: bool,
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
    rates: Retained<NSTextField>,
    shown: RefCell<Header>,
    /// The traffic, and until when.
    traffic: RefCell<(Vec<Sample>, u64)>,
    highlighted: Cell<bool>,
    /// Called with the switch's new value.
    turn: Box<dyn Fn(bool)>,
    /// Called when the traffic is clicked.
    open_traffic: Box<dyn Fn()>,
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
            if self.ivars().shown.borrow().graph {
                let (samples, now) = &*self.ivars().traffic.borrow();
                draw_traffic(self.graph_frame(), samples, *now, highlighted);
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
        fn mouse_up(&self, event: &NSEvent) {
            let point = self.convertPoint_fromView(event.locationInWindow(), None);
            // A click on the graph is not meant for the switch.
            if self.ivars().shown.borrow().graph && point.y >= self.graph_top() {
                (self.ivars().open_traffic)();
            } else {
                self.turn_over();
            }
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
        // As the system's switch while off: a faint track, light in light mode and dark in dark mode.
        (false, false) => (
            NSColor::quaternaryLabelColor(),
            NSColor::quaternaryLabelColor(),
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
    let knob_shape = rounded(body, place.size.height / 2.0);
    knob_shape.fill();
    // A white knob on the faint track needs an edge, as the system's has a shadow.
    if !on && !highlighted {
        NSColor::tertiaryLabelColor().setStroke();
        knob_shape.setLineWidth(0.5);
        knob_shape.stroke();
    }
}

/// How high the bars of a second's received and sent traffic are, of `height` for both together, for
/// peaks of `received` and `sent` Mbit/s. Both have one scale, as in the traffic window.
fn bars(sample: &Sample, received: f64, sent: f64, height: f64) -> (f64, f64) {
    let scale = height / (received + sent).max(LEAST_PEAK);
    (
        sample.mbits(Line::Received) * scale,
        sample.mbits(Line::Sent) * scale,
    )
}

/// Draws the last minute up to `now`, newest at the right: sent upwards, received downwards.
fn draw_traffic(frame: NSRect, samples: &[Sample], now: u64, highlighted: bool) {
    let peak = |line| samples.iter().map(|s| s.mbits(line)).fold(0.0, f64::max);
    let (received, sent) = (peak(Line::Received), peak(Line::Sent));
    // One point is the line between the two.
    let height = frame.size.height - 1.0;
    // Sent goes up and received down, as the arrows beside it say.
    let zero = if received + sent > 0.0 {
        height * sent / (received + sent)
    } else {
        0.0
    };
    let zero = (frame.origin.y + zero).round();
    let fill = |x: f64, y: f64, width: f64, height: f64| {
        NSRectFill(NSRect::new(NSPoint::new(x, y), NSSize::new(width, height)));
    };
    let white = NSColor::selectedMenuItemTextColor();
    let (up, down) = if highlighted {
        // Both are white, and the gap between them keeps them apart.
        (white.clone(), white)
    } else {
        NSColor::separatorColor().setFill();
        fill(frame.origin.x, zero, frame.size.width, 1.0);
        (YELLOW.color(), BLUE.color())
    };
    let step = frame.size.width / GRAPH_SECONDS as f64;
    for sample in samples {
        let age = now.saturating_sub(sample.at);
        if age >= GRAPH_SECONDS {
            continue;
        }
        let x = frame.origin.x + frame.size.width - (age + 1) as f64 * step;
        let (below, above) = bars(sample, received, sent, height);
        up.setFill();
        fill(x, zero - above, step, above);
        down.setFill();
        fill(x, zero + 1.0, step, below);
        // Yellow alone can't be seen on a light menu.
        if !highlighted && above >= 0.5 {
            YELLOW_LINE.color().setFill();
            fill(x, zero - above, step, 0.5);
        }
    }
}

/// The newest second's rates; `None` without one from the last few seconds.
fn rates(samples: &[Sample], now: u64) -> Option<(String, String)> {
    let newest = samples.last().filter(|s| now.saturating_sub(s.at) <= 3)?;
    Some((
        rate(newest.mbits(Line::Received)),
        rate(newest.mbits(Line::Sent)),
    ))
}

impl HeaderView {
    /// An empty header. `turn` is called with the switch's new value when the user turns it over, and
    /// `open_traffic` when they click the traffic.
    pub(crate) fn new(
        main: MainThreadMarker,
        turn: impl Fn(bool) + 'static,
        open_traffic: impl Fn() + 'static,
    ) -> Retained<Self> {
        let this = Self::alloc(main).set_ivars(Parts {
            title: label(main, "", TEXT, Weight::Semibold),
            triangle: triangle(main),
            detail: detail(main, "", WIDTH - 2.0 * SIDE),
            rates: label(main, "", DETAIL, Weight::Regular),
            shown: RefCell::default(),
            traffic: RefCell::default(),
            highlighted: Cell::new(false),
            turn: Box::new(turn),
            open_traffic: Box::new(open_traffic),
        });
        let frame = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(WIDTH, LINE));
        // SAFETY: NSView's designated initializer, on a fresh object.
        let view: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };
        let parts = view.ivars();
        // Figures of one width, at the right, so that they stand still as they change.
        // SAFETY: AppKit's constant.
        let figures =
            unsafe { NSFont::monospacedDigitSystemFontOfSize_weight(DETAIL, NSFontWeightRegular) };
        parts.rates.setFont(Some(&figures));
        parts.rates.setAlignment(NSTextAlignment::Right);
        parts
            .rates
            .setTextColor(Some(&NSColor::secondaryLabelColor()));
        let children: [&NSView; 4] = [&parts.title, &parts.triangle, &parts.detail, &parts.rates];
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

    /// Shows the last minute's traffic up to `now`, in seconds since the epoch.
    pub(crate) fn show_traffic(&self, samples: Vec<Sample>, now: u64) {
        let parts = self.ivars();
        let figures = rates(&samples, now).map_or_else(String::new, |(received, sent)| {
            format!("↓ {received}  ↑ {sent} Mbit/s")
        });
        parts.rates.setStringValue(&NSString::from_str(&figures));
        parts.traffic.replace((samples, now));
        self.name_for_voice_over(&parts.shown.borrow());
        self.setNeedsDisplay(true);
    }

    /// Takes the height that what it shows needs, once the menu is closed.
    pub(crate) fn fit(&self) {
        let width = self.frame().size.width;
        self.setFrameSize(NSSize::new(width, self.height()));
    }

    /// Shows `header`, and says whether that changed the height. In an `open` menu it never gets lower:
    /// the menu would jump, and lose its highlight.
    pub(crate) fn show(&self, header: &Header, open: bool) -> bool {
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
        parts.rates.setHidden(!header.graph);
        let size = self.frame().size;
        let height = if open {
            self.height().max(size.height)
        } else {
            self.height()
        };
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
        let mut help = header.help();
        let (samples, now) = &*self.ivars().traffic.borrow();
        if header.graph
            && let Some((received, sent)) = rates(samples, *now)
        {
            help.push_str(&format!(
                ". Receiving {received} and sending {sent} megabits per second"
            ));
        }
        let help = NSString::from_str(&help);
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
        parts.rates.setTextColor(Some(&detail));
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

    /// Where the traffic's line starts.
    fn graph_top(&self) -> f64 {
        TOP + LINE + GAP + self.detail_height() + GRAPH_GAP
    }

    fn graph_frame(&self) -> NSRect {
        let width = self.bounds().size.width - 2.0 * SIDE - RATES - INSET;
        NSRect::new(
            NSPoint::new(SIDE + INSET, self.graph_top()),
            NSSize::new(width, GRAPH),
        )
    }

    fn height(&self) -> f64 {
        if self.ivars().shown.borrow().graph {
            self.graph_top() + GRAPH + BOTTOM
        } else {
            TOP + LINE + GAP + self.detail_height() + BOTTOM
        }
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
        parts.rates.sizeToFit();
        let tall = parts.rates.frame().size.height;
        parts.rates.setFrame(NSRect::new(
            NSPoint::new(
                width - SIDE - RATES,
                (self.graph_top() + (GRAPH - tall) / 2.0).round(),
            ),
            NSSize::new(RATES, tall),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn second(at: u64, received: u64, sent: u64) -> Sample {
        Sample {
            at,
            received_bytes: received,
            sent_bytes: sent,
            ..Sample::default()
        }
    }

    #[test]
    fn the_bars_share_one_scale_and_fit() {
        // 8 Mbit/s received and 2 sent at their peaks.
        let (above, below) = bars(&second(0, 1_000_000, 250_000), 8.0, 2.0, 15.0);
        assert!((above - 12.0).abs() < 1e-9 && (below - 3.0).abs() < 1e-9);
        // A trickle stays low.
        let (above, _) = bars(&second(0, 1250, 0), 0.01, 0.0, 15.0);
        assert!(above < 0.2);
    }

    #[test]
    fn only_a_new_second_counts_as_now() {
        let samples = [second(100, 1_000_000, 12_500)];
        assert_eq!(rates(&samples, 101), Some(("8.00".into(), "0.10".into())));
        assert_eq!(rates(&samples, 110), None);
        assert_eq!(rates(&[], 110), None);
    }
}
