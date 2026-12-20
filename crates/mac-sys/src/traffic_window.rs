//! The traffic window: what this Mac received and sent in Mbit/s, a sample a second (plan, task 6.1).
//! A table with now, average and peak, and a chart with received traffic above the line and sent traffic
//! below it. It asks for new samples once a second while it is open; nothing runs while it is closed.

use std::{
    cell::RefCell,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use objc2::{
    AllocAnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
    rc::Retained, runtime::AnyObject, sel,
};
use objc2_app_kit::{
    NSAccessibility, NSAccessibilityPostNotification, NSAccessibilitySliderRole,
    NSAccessibilityValueChangedNotification, NSApplication, NSBezierPath, NSColor, NSEvent,
    NSEventType, NSFocusRingType, NSFontAttributeName, NSForegroundColorAttributeName,
    NSGridCellPlacement, NSGridView, NSImageView, NSLayoutConstraintOrientation, NSLineJoinStyle,
    NSSegmentSwitchTracking, NSSegmentedControl, NSStringDrawing, NSTextField, NSTrackingArea,
    NSTrackingAreaOptions, NSUserInterfaceLayoutOrientation as Orientation, NSView, NSWindow,
};
use objc2_foundation::{
    NSArray, NSAttributedStringKey, NSDictionary, NSObjectProtocol, NSPoint, NSRect, NSSize,
    NSString, ns_string,
};
use taillight_core::traffic::{
    KEPT, Line, Sample, axis, exit_share, points, sample_at, stats, window,
};

use crate::{
    menu_header::Header,
    palette::{BLUE, Token, YELLOW, YELLOW_LINE},
    views::{
        DETAIL, MARGIN, TEXT, Weight, detail, fill, font, label, on_main, same_width, separator,
        spacer, stack, triangle,
    },
    windows::{self, Watch},
};

/// A span of time to choose from.
struct Span {
    seconds: u64,
    /// In the control.
    label: &'static str,
    /// In a sentence.
    words: &'static str,
}

const SPANS: [Span; 4] = [
    Span {
        seconds: 60,
        label: "1 min",
        words: "minute",
    },
    Span {
        seconds: 300,
        label: "5 min",
        words: "5 minutes",
    },
    Span {
        seconds: 900,
        label: "15 min",
        words: "15 minutes",
    },
    Span {
        seconds: 3600,
        label: "1 h",
        words: "hour",
    },
];
const FIRST_SPAN: usize = 1;
/// How often the window asks for new samples.
const REFRESH: Duration = Duration::from_secs(1);
/// The arrow keys' steps across the chart.
const KEY_STEPS: u64 = 60;
/// Room around the chart, in points: left for the axis's figures, top for the readout, bottom for the
/// time.
const LEFT: f64 = 36.0;
const TOP: f64 = 40.0;
const BOTTOM: f64 = 24.0;
/// The window's size at first, and its least.
const SIZE: NSSize = NSSize::new(600.0, 460.0);
const LEAST: NSSize = NSSize::new(480.0, 360.0);
/// The table's lines, from the top.
const TABLE: [Line; 4] = [Line::Received, Line::Sent, Line::Total, Line::ExitNode];
/// The keys that move the moment: the arrows, and Escape, which lets go of it.
const KEY_LEFT: u16 = 123;
const KEY_RIGHT: u16 = 124;
const KEY_ESCAPE: u16 = 53;

/// Where the window gets its samples: those after `since`, in seconds since the epoch.
pub trait TrafficSource: Send + Sync + 'static {
    /// The samples after `since`, oldest first; an error says why there are none, such as the tunnel
    /// being down.
    fn samples(&self, since: u64) -> Result<Vec<Sample>, String>;
}

/// What the chart shows.
#[derive(Default)]
struct Chart {
    samples: Vec<Sample>,
    /// The span shown, an index into [`SPANS`].
    span: usize,
    /// The moment that is read out, in seconds before the last sample.
    moment: Option<u64>,
    /// Why there are no new samples, if the last ask failed.
    problem: Option<String>,
}

impl Chart {
    fn seconds(&self) -> u64 {
        SPANS[self.span].seconds
    }

    fn now(&self) -> u64 {
        self.samples.last().map_or(0, |s| s.at)
    }

    fn shown(&self) -> &[Sample] {
        window(&self.samples, self.now(), self.seconds())
    }

    /// The sample at the moment that is read out.
    fn read_out(&self) -> Option<Sample> {
        let seconds = self.seconds();
        let x = seconds.checked_sub(self.moment?)?;
        sample_at(self.shown(), self.now(), seconds, seconds as f64, x as f64)
    }

    /// What VoiceOver reads as the chart's value: the moment's figures, or the newest.
    fn value(&self) -> String {
        match self.read_out().or(self.samples.last().copied()) {
            Some(sample) => {
                let parts = readout(&sample, self.now());
                parts.join(", ")
            }
            None => "No traffic yet".into(),
        }
    }
}

/// The words for one moment: when, received, sent and the total.
fn readout(sample: &Sample, now: u64) -> [String; 4] {
    [
        ago(now.saturating_sub(sample.at)),
        format!("Received {}", rate(sample.mbits(Line::Received))),
        format!("Sent {}", rate(sample.mbits(Line::Sent))),
        format!("Total {} Mbit/s", rate(sample.mbits(Line::Total))),
    ]
}

/// How long ago, such as `2 min 15 s ago`.
fn ago(seconds: u64) -> String {
    match (seconds / 60, seconds % 60) {
        (0, 0) => "Now".into(),
        (0, s) => format!("{s} s ago"),
        (m, 0) => format!("{m} min ago"),
        (m, s) => format!("{m} min {s} s ago"),
    }
}

define_class!(
    /// Draws the chart and reads out the moment that the pointer or the arrow keys choose.
    // SAFETY: NSView may be subclassed, and ChartView does not implement Drop.
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = RefCell<Chart>]
    struct ChartView;

    impl ChartView {
        // SAFETY: the methods below are declared so by NSView, NSResponder and NSAccessibility.
        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, _dirty: NSRect) {
            draw(&self.ivars().borrow(), self.bounds());
        }

        #[unsafe(method(mouseMoved:))]
        fn mouse_moved(&self, event: &NSEvent) {
            let point = self.convertPoint_fromView(event.locationInWindow(), None);
            let width = plot(self.bounds()).size.width;
            let seconds = self.ivars().borrow().seconds();
            let part = 1.0 - (point.x - LEFT) / width;
            self.read_out((0.0..=1.0).contains(&part).then(|| (part * seconds as f64).round() as u64));
        }

        #[unsafe(method(mouseExited:))]
        fn mouse_exited(&self, _event: &NSEvent) {
            self.read_out(None);
        }

        #[unsafe(method(acceptsFirstResponder))]
        fn accepts_first_responder(&self) -> bool {
            true
        }

        /// The ring shows once the keyboard is used: the chart has the focus when the window opens, and a
        /// ring then would only look like a frame.
        #[unsafe(method(becomeFirstResponder))]
        fn become_first_responder(&self) -> bool {
            let event = NSApplication::sharedApplication(self.mtm()).currentEvent();
            let keyboard = event.is_some_and(|event| event.r#type() == NSEventType::KeyDown);
            self.setFocusRingType(if keyboard {
                NSFocusRingType::Exterior
            } else {
                NSFocusRingType::None
            });
            true
        }

        #[unsafe(method(keyDown:))]
        fn key_down(&self, event: &NSEvent) {
            self.setFocusRingType(NSFocusRingType::Exterior);
            match event.keyCode() {
                KEY_LEFT => self.step(true),
                KEY_RIGHT => self.step(false),
                KEY_ESCAPE if self.ivars().borrow().moment.is_some() => self.read_out(None),
                // SAFETY: NSResponder's own method.
                _ => unsafe { msg_send![super(self), keyDown: event] },
            }
        }

        #[unsafe(method(drawFocusRingMask))]
        fn draw_focus_ring_mask(&self) {
            NSBezierPath::fillRect(self.focus_ring());
        }

        #[unsafe(method(focusRingMaskBounds))]
        fn focus_ring_mask_bounds(&self) -> NSRect {
            self.focus_ring()
        }

        #[unsafe(method(accessibilityPerformIncrement))]
        fn accessibility_increment(&self) -> bool {
            self.step(false);
            true
        }

        #[unsafe(method(accessibilityPerformDecrement))]
        fn accessibility_decrement(&self) -> bool {
            self.step(true);
            true
        }
    }

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for ChartView {}
);

impl ChartView {
    fn new(main: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(main).set_ivars(RefCell::new(Chart {
            span: FIRST_SPAN,
            ..Chart::default()
        }));
        // SAFETY: NSView's designated initializer, on a fresh object.
        let view: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: NSRect::ZERO] };
        let options = NSTrackingAreaOptions::MouseMoved
            | NSTrackingAreaOptions::MouseEnteredAndExited
            | NSTrackingAreaOptions::ActiveAlways
            | NSTrackingAreaOptions::InVisibleRect;
        // SAFETY: the owner is the view, which keeps the area; no user info.
        let area = unsafe {
            NSTrackingArea::initWithRect_options_owner_userInfo(
                NSTrackingArea::alloc(),
                NSRect::ZERO,
                options,
                Some(&view),
                None,
            )
        };
        view.addTrackingArea(&area);
        // VoiceOver moves through the moments as on a slider; the table holds the rest.
        view.setAccessibilityElement(true);
        // SAFETY: AppKit's constant.
        view.setAccessibilityRole(Some(unsafe { NSAccessibilitySliderRole }));
        view
    }

    fn focus_ring(&self) -> NSRect {
        plot(self.bounds())
    }

    /// Reads out the moment `age` seconds before the last sample, or none.
    fn read_out(&self, age: Option<u64>) {
        self.ivars().borrow_mut().moment = age;
        self.changed();
    }

    /// Moves the moment by one step of the arrow keys; from none, it starts at the newest.
    fn step(&self, back: bool) {
        let age = {
            let chart = self.ivars().borrow();
            let step = (chart.seconds() / KEY_STEPS).max(1);
            match chart.moment {
                None => 0,
                Some(age) if back => {
                    let oldest = chart.shown().first();
                    let oldest = oldest.map_or(0, |s| chart.now().saturating_sub(s.at));
                    (age + step).min(oldest)
                }
                Some(age) => age.saturating_sub(step),
            }
        };
        self.read_out(Some(age));
        // SAFETY: this view is an accessibility element, and the notification is AppKit's constant.
        unsafe { NSAccessibilityPostNotification(self, NSAccessibilityValueChangedNotification) };
    }

    /// Adds new samples, keeping the last hour.
    fn add(&self, samples: Result<Vec<Sample>, String>) {
        {
            let mut chart = self.ivars().borrow_mut();
            match samples {
                Ok(new) => {
                    chart.problem = None;
                    chart.samples.extend(new);
                    let extra = chart.samples.len().saturating_sub(KEPT);
                    chart.samples.drain(..extra);
                }
                Err(problem) => chart.problem = Some(problem),
            }
        }
        self.changed();
    }

    /// Draws again, and tells VoiceOver what is shown.
    fn changed(&self) {
        let chart = self.ivars().borrow();
        let name = format!("Traffic of the last {} in Mbit/s", SPANS[chart.span].words);
        self.setAccessibilityLabel(Some(&NSString::from_str(&name)));
        // SAFETY: the value is a string, which a slider may have.
        unsafe {
            self.setAccessibilityValue(Some(&NSString::from_str(&chart.value()) as &AnyObject));
        }
        self.setNeedsDisplay(true);
    }
}

/// What the main thread keeps of the window while the app runs.
struct Ui {
    window: Retained<NSWindow>,
    _watch: Retained<Watch>,
    chart: Retained<ChartView>,
    spans: Retained<NSSegmentedControl>,
    /// Now, average and peak of each line of [`TABLE`].
    figures: [[Retained<NSTextField>; 3]; 4],
    /// Beside the route, while that is a warning.
    triangle: Retained<NSImageView>,
    route: Retained<NSTextField>,
    share: Retained<NSTextField>,
    /// Whether the refresher runs: set while the window is open.
    /// Whether the thread that asks for samples runs; each has its own.
    running: RefCell<Arc<AtomicBool>>,
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
    /// The state as the menu said it last.
    static ROUTE: RefCell<Header> = RefCell::default();
}

impl Ui {
    /// Puts the chart's samples into the table and the foot.
    fn fill_in(&self) {
        let chart = self.chart.ivars().borrow();
        let shown = chart.shown();
        for (line, figures) in TABLE.into_iter().zip(&self.figures) {
            let s = stats(shown, line);
            for (value, figure) in [s.current, s.average, s.peak].into_iter().zip(figures) {
                figure.setStringValue(&NSString::from_str(&rate(value)));
            }
        }
        let share = exit_share(shown).map(|share| {
            format!(
                "{share}% of the traffic in the last {} went through an exit node.",
                SPANS[chart.span].words
            )
        });
        self.share.setHidden(share.is_none());
        self.share
            .setStringValue(&NSString::from_str(&share.unwrap_or_default()));
        ROUTE.with(|route| {
            let route = route.borrow();
            self.triangle.setHidden(!route.alert);
            let words = if route.detail.is_empty() {
                &route.title
            } else {
                &route.detail
            };
            self.route.setStringValue(&NSString::from_str(words));
        });
    }
}

/// Says the state and how internet traffic leaves, as the menu's header does, at the window's foot.
pub(crate) fn set_route(header: &Header) {
    ROUTE.with(|route| *route.borrow_mut() = header.clone());
    UI.with(|ui| {
        if let Some(ui) = ui.borrow().as_ref() {
            ui.fill_in();
        }
    });
}

/// Opens the traffic window, or brings it to the front. Call on the main thread.
pub fn open(main: MainThreadMarker, source: Arc<dyn TrafficSource>) {
    if UI.with(|ui| ui.borrow().is_none()) {
        let made = build(main);
        UI.with(|ui| *ui.borrow_mut() = Some(made));
    }
    let window = UI.with(|ui| {
        let ui = ui.borrow();
        let ui = ui.as_ref()?;
        ui.fill_in();
        if !ui.running.borrow().load(Ordering::SeqCst) {
            let running = Arc::new(AtomicBool::new(true));
            ui.running.replace(running.clone());
            refresh(running, ui.chart.ivars().borrow().now(), source);
        }
        Some(ui.window.clone())
    });
    if let Some(window) = window {
        windows::open(main, &window);
    }
}

/// Reads out the moment `age` seconds ago, as the pointer does: for looking at the design.
#[cfg(debug_assertions)]
pub(crate) fn read_out(age: Option<u64>) {
    UI.with(|ui| {
        if let Some(ui) = ui.borrow().as_ref() {
            ui.chart.read_out(age);
        }
    });
}

define_class!(
    /// The swatch beside a line's name in the table.
    // SAFETY: NSView may be subclassed, and Swatch does not implement Drop.
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = (Token, Token)]
    struct Swatch;

    impl Swatch {
        // SAFETY: drawRect: as NSView declares it.
        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, _dirty: NSRect) {
            let (inside, edge) = *self.ivars();
            let bounds = self.bounds();
            let rect = NSRect::new(
                NSPoint::new(bounds.origin.x + 0.75, bounds.origin.y + 0.75),
                NSSize::new(bounds.size.width - 1.5, bounds.size.height - 1.5),
            );
            let path = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(rect, 2.5, 2.5);
            path.setLineWidth(1.5);
            inside.color().setFill();
            path.fill();
            edge.color().setStroke();
            path.stroke();
        }
    }
);

impl Swatch {
    fn new(main: MainThreadMarker, inside: Token, edge: Token) -> Retained<Self> {
        let this = Self::alloc(main).set_ivars((inside, edge));
        // SAFETY: NSView's designated initializer, on a fresh object.
        let view: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: NSRect::ZERO] };
        for side in [view.widthAnchor(), view.heightAnchor()] {
            side.constraintEqualToConstant(12.0).setActive(true);
        }
        view
    }
}

/// The table of figures: a heading, then each line of [`TABLE`] with its swatch.
fn table(main: MainThreadMarker) -> (Retained<NSGridView>, [[Retained<NSTextField>; 3]; 4]) {
    let heading = |text: &str| -> Retained<NSView> {
        let heading = label(main, text, DETAIL, Weight::Regular);
        heading.setTextColor(Some(&NSColor::secondaryLabelColor()));
        Retained::into_super(Retained::into_super(heading))
    };
    let empty = || NSView::new(main);
    let mut rows = vec![NSArray::from_retained_slice(&[
        empty(),
        heading("Mbit/s"),
        heading("Now"),
        heading("Average"),
        heading("Peak"),
    ])];
    let figures = TABLE.map(|line| {
        let all = line == Line::Total;
        let weight = |now: bool| {
            if now || all {
                Weight::Semibold
            } else {
                Weight::Regular
            }
        };
        [0, 1, 2].map(|column| {
            let figure = label(main, "0.00", TEXT, weight(column == 0));
            let spoken = format!("{} {}", name(line), ["now", "average", "peak"][column]);
            figure.setAccessibilityLabel(Some(&NSString::from_str(&spoken)));
            figure
        })
    });
    for (line, figures) in TABLE.into_iter().zip(&figures) {
        let swatch: Retained<NSView> = match line {
            Line::Received => Retained::into_super(Swatch::new(main, BLUE, BLUE)),
            Line::Sent => Retained::into_super(Swatch::new(main, YELLOW, YELLOW_LINE)),
            Line::Total | Line::ExitNode => empty(),
        };
        let weight = if line == Line::Total {
            Weight::Semibold
        } else {
            Weight::Regular
        };
        let mut row: Vec<Retained<NSView>> = vec![
            swatch,
            Retained::into_super(Retained::into_super(label(main, name(line), TEXT, weight))),
        ];
        row.extend(
            figures
                .iter()
                .map(|f| Retained::into_super(Retained::into_super(f.clone()))),
        );
        rows.push(NSArray::from_retained_slice(&row));
    }
    let grid = NSGridView::gridViewWithViews(&NSArray::from_retained_slice(&rows), main);
    grid.setRowSpacing(4.0);
    grid.setColumnSpacing(8.0);
    grid.setYPlacement(NSGridCellPlacement::Center);
    for column in 2..5 {
        let column = grid.columnAtIndex(column);
        column.setXPlacement(NSGridCellPlacement::Trailing);
        column.setWidth(58.0);
    }
    (grid, figures)
}

fn build(main: MainThreadMarker) -> Ui {
    let (window, watch) = windows::window(main, "Traffic", "Traffic", SIZE, true, || {});
    window.setContentMinSize(LEAST);

    let chart = ChartView::new(main);
    for orientation in [
        NSLayoutConstraintOrientation::Horizontal,
        NSLayoutConstraintOrientation::Vertical,
    ] {
        chart.setContentHuggingPriority_forOrientation(1.0, orientation);
    }
    let labels: Vec<Retained<NSString>> = SPANS
        .iter()
        .map(|span| NSString::from_str(span.label))
        .collect();
    let target = SpanTarget::new(main);
    // SAFETY: the target has the action, and SPAN_TARGET keeps it.
    let spans = unsafe {
        NSSegmentedControl::segmentedControlWithLabels_trackingMode_target_action(
            &NSArray::from_retained_slice(&labels),
            NSSegmentSwitchTracking::SelectOne,
            Some(&target),
            Some(sel!(chooseSpan:)),
            main,
        )
    };
    spans.setSelectedSegment(FIRST_SPAN as isize);
    spans.setAccessibilityLabel(Some(ns_string!("Time shown")));
    SPAN_TARGET.with(|kept| *kept.borrow_mut() = Some(target));

    let (grid, figures) = table(main);
    let top = stack(
        main,
        Orientation::Horizontal,
        8.0,
        &[&grid, &spacer(main), &spans],
    );
    top.setAlignment(objc2_app_kit::NSLayoutAttribute::Top);
    let triangle = triangle(main);
    let route = label(main, "", TEXT, Weight::Regular);
    let share = detail(main, "", LEAST.width - 100.0);
    let route_row = stack(main, Orientation::Horizontal, 6.0, &[&triangle, &route]);
    let foot = stack(main, Orientation::Vertical, 2.0, &[&route_row, &share]);
    let line = separator(main);
    let all = stack(
        main,
        Orientation::Vertical,
        12.0,
        &[&top, &chart, &line, &foot],
    );
    let wide: [&NSView; 3] = [&top, &chart, &line];
    for view in wide {
        same_width(view, &all);
    }
    if let Some(content) = window.contentView() {
        fill(&content, &all, MARGIN);
    }
    window.setInitialFirstResponder(Some(&chart));
    Ui {
        window,
        _watch: watch,
        chart,
        spans,
        figures,
        triangle,
        route,
        share,
        running: RefCell::default(),
    }
}

define_class!(
    /// Takes the choice of the span.
    // SAFETY: NSObject may be subclassed, and SpanTarget does not implement Drop.
    #[unsafe(super(objc2_foundation::NSObject))]
    #[thread_kind = MainThreadOnly]
    struct SpanTarget;

    impl SpanTarget {
        // SAFETY: an action method, as NSSegmentedControl calls it.
        #[unsafe(method(chooseSpan:))]
        fn choose_span(&self, _sender: &NSSegmentedControl) {
            UI.with(|ui| {
                let ui = ui.borrow();
                let Some(ui) = ui.as_ref() else { return };
                if let Ok(span) = usize::try_from(ui.spans.selectedSegment()) && span < SPANS.len() {
                    {
                        let mut chart = ui.chart.ivars().borrow_mut();
                        chart.span = span;
                        chart.moment = None;
                    }
                    ui.chart.changed();
                    ui.fill_in();
                }
            });
        }
    }
);

thread_local! {
    static SPAN_TARGET: RefCell<Option<Retained<SpanTarget>>> = const { RefCell::new(None) };
}

impl SpanTarget {
    fn new(main: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(main).set_ivars(());
        // SAFETY: NSObject's init, on a fresh object.
        unsafe { msg_send![super(this), init] }
    }
}

/// Asks for new samples once a second, and stops once the window is closed.
fn refresh(running: Arc<AtomicBool>, newest: u64, source: Arc<dyn TrafficSource>) {
    thread::spawn(move || {
        // The first time, the whole hour that is kept.
        let mut since = newest;
        while running.load(Ordering::SeqCst) {
            let samples = source.samples(since);
            if let Ok(new) = &samples
                && let Some(last) = new.last()
            {
                since = last.at;
            }
            let running = running.clone();
            on_main(move |main| {
                UI.with(|ui| {
                    let ui = ui.borrow();
                    let Some(ui) = ui.as_ref() else { return };
                    // A hidden app's windows are not visible either, but come back without `open`.
                    let hidden = NSApplication::sharedApplication(main).isHidden();
                    if hidden || ui.window.isVisible() || ui.window.isMiniaturized() {
                        ui.chart.add(samples);
                        ui.fill_in();
                    } else {
                        running.store(false, Ordering::SeqCst);
                    }
                });
            });
            thread::sleep(REFRESH);
        }
    });
}

/// Text attributes: the system's font with figures of one width, in `color`.
fn attributes(
    size: f64,
    weight: Weight,
    color: &NSColor,
) -> Retained<NSDictionary<NSAttributedStringKey, AnyObject>> {
    let font = font(size, weight);
    // SAFETY: AppKit's constant keys.
    let keys = unsafe { [NSFontAttributeName, NSForegroundColorAttributeName] };
    let values: [&AnyObject; 2] = [&font, color];
    NSDictionary::from_slices(&keys, &values)
}

type Attributes = NSDictionary<NSAttributedStringKey, AnyObject>;

fn text(string: &str, at: NSPoint, attributes: &Attributes) {
    // SAFETY: the attributes are a font and a colour under their keys.
    unsafe { NSString::from_str(string).drawAtPoint_withAttributes(at, Some(attributes)) };
}

fn text_width(string: &str, attributes: &Attributes) -> f64 {
    // SAFETY: as for `text`.
    unsafe {
        NSString::from_str(string)
            .sizeWithAttributes(Some(attributes))
            .width
    }
}

/// A line's name in the table and on the chart.
fn name(line: Line) -> &'static str {
    match line {
        Line::Sent => "Sent",
        Line::Received => "Received",
        Line::Total => "Total",
        Line::ExitNode => "Exit node",
    }
}

/// Where the chart itself is in the view.
fn plot(bounds: NSRect) -> NSRect {
    NSRect::new(
        NSPoint::new(LEFT, BOTTOM),
        NSSize::new(
            (bounds.size.width - LEFT).max(1.0),
            (bounds.size.height - BOTTOM - TOP).max(1.0),
        ),
    )
}

fn stroke(from: NSPoint, to: NSPoint, width: f64, color: &NSColor) {
    let path = NSBezierPath::bezierPath();
    path.setLineWidth(width);
    path.moveToPoint(from);
    path.lineToPoint(to);
    color.setStroke();
    path.stroke();
}

/// Draws the chart into `bounds`: the grid, both areas with their names, and the moment read out.
fn draw(chart: &Chart, bounds: NSRect) {
    let plot = plot(bounds);
    let quiet = attributes(DETAIL, Weight::Regular, &NSColor::secondaryLabelColor());
    let shown = chart.shown();
    let right = plot.origin.x + plot.size.width;
    let peak = |line| stats(shown, line).peak;
    let axis = axis(peak(Line::Received), peak(Line::Sent));
    let step = plot.size.height / f64::from(axis.up + axis.down);
    let zero = plot.origin.y + step * f64::from(axis.down);

    // The grid: faint, with plain figures. The unit is in the table's heading.
    for i in 0..=axis.up + axis.down {
        let y = plot.origin.y + step * f64::from(i);
        let steps = i.abs_diff(axis.down);
        stroke(
            NSPoint::new(plot.origin.x, y),
            NSPoint::new(right, y),
            1.0,
            &NSColor::separatorColor(),
        );
        let figure = tick(axis.step * f64::from(steps));
        let x = LEFT - 8.0 - text_width(&figure, &quiet);
        text(&figure, NSPoint::new(x, y - 7.0), &quiet);
    }
    if shown.is_empty() {
        let (what, then) = match &chart.problem {
            Some(problem) => (problem.as_str(), ""),
            None => (
                "No traffic yet.",
                "The chart fills in as this Mac sends and receives.",
            ),
        };
        let strong = attributes(TEXT, Weight::Semibold, &NSColor::labelColor());
        let middle = |words: &str, y: f64, attributes: &Attributes| {
            let x = plot.origin.x + (plot.size.width - text_width(words, attributes)) / 2.0;
            text(words, NSPoint::new(x, y), attributes);
        };
        middle(what, zero + 24.0, &strong);
        middle(then, zero + 6.0, &quiet);
        return;
    }

    let (blue, yellow, edge) = (BLUE.color(), YELLOW.color(), YELLOW_LINE.color());
    area(
        chart,
        plot,
        Line::Received,
        (zero, step * f64::from(axis.up)),
        axis.step * f64::from(axis.up),
        (&blue, &blue),
    );
    area(
        chart,
        plot,
        Line::Sent,
        (zero, -step * f64::from(axis.down)),
        axis.step * f64::from(axis.down),
        (&yellow, &edge),
    );
    stroke(
        NSPoint::new(plot.origin.x, zero),
        NSPoint::new(right, zero),
        1.0,
        &NSColor::secondaryLabelColor(),
    );

    // The names, on the window's colour so that they read over an area too.
    let strong = attributes(DETAIL, Weight::Semibold, &NSColor::labelColor());
    let top = plot.origin.y + plot.size.height;
    for (line, y) in [
        (Line::Received, top - 20.0),
        (Line::Sent, plot.origin.y + 5.0),
    ] {
        let at = NSPoint::new(plot.origin.x + 8.0, y);
        let size = NSSize::new(text_width(name(line), &strong) + 8.0, 16.0);
        let chip = NSRect::new(NSPoint::new(at.x - 4.0, at.y - 1.0), size);
        NSColor::windowBackgroundColor().setFill();
        NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(chip, 4.0, 4.0).fill();
        text(name(line), at, &strong);
    }

    // The time.
    let start = format!("{} ago", SPANS[chart.span].label);
    text(&start, NSPoint::new(plot.origin.x, 4.0), &quiet);
    text(
        "Now",
        NSPoint::new(right - text_width("Now", &quiet), 4.0),
        &quiet,
    );

    if let Some(sample) = chart.read_out() {
        let age = (chart.now() - sample.at) as f64;
        let x = plot.origin.x + plot.size.width * (1.0 - age / chart.seconds() as f64);
        stroke(
            NSPoint::new(x, plot.origin.y),
            NSPoint::new(x, top + 6.0),
            1.0,
            &NSColor::labelColor(),
        );
        let scale = step / axis.step;
        dot(
            NSPoint::new(x, zero + sample.mbits(Line::Received) * scale),
            &blue,
        );
        dot(
            NSPoint::new(x, zero - sample.mbits(Line::Sent) * scale),
            &edge,
        );
        draw_readout(&readout(&sample, chart.now()), x, bounds);
    }
    if let Some(problem) = &chart.problem {
        let words = format!("No new figures. {problem}");
        let x = right - text_width(&words, &quiet);
        text(&words, NSPoint::new(x, top + 10.0), &quiet);
    }
}

/// One line's area, filled from zero to its samples. `(zero, reach)` is where zero is and how far `top`
/// Mbit/s are from it, up or down; `(inside, edge)` are its colours.
fn area(
    chart: &Chart,
    plot: NSRect,
    line: Line,
    (zero, reach): (f64, f64),
    top: f64,
    (inside, edge): (&NSColor, &NSColor),
) {
    let shown = chart.shown();
    let places = points(
        shown,
        line,
        chart.now(),
        chart.seconds(),
        (plot.size.width, reach.abs()),
        top,
    );
    let place =
        |(x, height): (f64, f64)| NSPoint::new(plot.origin.x + x, zero + height * reach.signum());
    // A second without a sample, such as while the tunnel was down, leaves a gap.
    let seconds: Vec<(u64, NSPoint)> = shown
        .iter()
        .map(|s| s.at)
        .zip(places.into_iter().map(place))
        .collect();
    for run in seconds.chunk_by(|(a, _), (b, _)| *b == a + 1) {
        let (Some((_, first)), Some((_, last))) = (run.first(), run.last()) else {
            continue;
        };
        let top = NSBezierPath::bezierPath();
        top.setLineWidth(2.0);
        top.setLineJoinStyle(NSLineJoinStyle::Round);
        let filled = NSBezierPath::bezierPath();
        filled.moveToPoint(NSPoint::new(first.x, zero));
        for (i, (_, point)) in run.iter().enumerate() {
            filled.lineToPoint(*point);
            if i == 0 {
                top.moveToPoint(*point);
            } else {
                top.lineToPoint(*point);
            }
        }
        filled.lineToPoint(NSPoint::new(last.x, zero));
        filled.closePath();
        inside.colorWithAlphaComponent(0.86).setFill();
        filled.fill();
        edge.setStroke();
        top.stroke();
    }
}

/// A point on a line at the moment read out.
fn dot(at: NSPoint, color: &NSColor) {
    let circle = |radius: f64| {
        let origin = NSPoint::new(at.x - radius, at.y - radius);
        let rect = NSRect::new(origin, NSSize::new(2.0 * radius, 2.0 * radius));
        NSBezierPath::bezierPathWithOvalInRect(rect)
    };
    NSColor::windowBackgroundColor().setFill();
    circle(5.5).fill();
    color.setFill();
    circle(3.5).fill();
}

/// The moment's words in a box above the chart, at `x` but inside `bounds`.
fn draw_readout(parts: &[String; 4], x: f64, bounds: NSRect) {
    let plain = attributes(DETAIL, Weight::Regular, &NSColor::labelColor());
    let strong = attributes(DETAIL, Weight::Semibold, &NSColor::labelColor());
    let styled = |i: usize| if i == 3 { &strong } else { &plain };
    let (gap, side) = (14.0, 10.0);
    let widths: Vec<f64> = parts
        .iter()
        .enumerate()
        .map(|(i, part)| text_width(part, styled(i)))
        .collect();
    let width = widths.iter().sum::<f64>() + gap * 3.0 + side * 2.0;
    let left = (x - width / 2.0)
        .min(bounds.size.width - width - 1.0)
        .max(1.0);
    let frame = NSRect::new(
        NSPoint::new(left, bounds.size.height - 30.0),
        NSSize::new(width, 26.0),
    );
    let shape = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(frame, 8.0, 8.0);
    NSColor::windowBackgroundColor().setFill();
    shape.fill();
    NSColor::quaternarySystemFillColor().setFill();
    shape.fill();
    NSColor::separatorColor().setStroke();
    shape.stroke();
    let mut at = left + side;
    for (i, (part, width)) in parts.iter().zip(widths).enumerate() {
        text(part, NSPoint::new(at, frame.origin.y + 6.0), styled(i));
        at += width + gap;
    }
}

/// A figure of the axis: no more decimals than it has, such as `5`, `2.5` or `0.25`.
fn tick(mbits: f64) -> String {
    let text = format!("{mbits:.2}");
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// A rate as the window shows it, with three digits.
pub(crate) fn rate(mbits: f64) -> String {
    // From where the next form rounds to one more digit.
    if mbits < 9.995 {
        format!("{mbits:.2}")
    } else if mbits < 99.95 {
        format!("{mbits:.1}")
    } else {
        format!("{mbits:.0}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chart(moment: Option<u64>) -> Chart {
        Chart {
            samples: (0..100)
                .map(|i| Sample {
                    at: 1000 + i,
                    received_bytes: 500_000,
                    sent_bytes: 125_000,
                    ..Sample::default()
                })
                .collect(),
            span: 0,
            moment,
            problem: None,
        }
    }

    #[test]
    fn rates_have_as_many_decimals_as_matter() {
        assert_eq!(rate(0.0), "0.00");
        assert_eq!(rate(3.456), "3.46");
        assert_eq!(rate(9.996), "10.0");
        assert_eq!(rate(53.04), "53.0");
        assert_eq!(rate(99.96), "100");
        assert_eq!(rate(111.3), "111");
    }

    #[test]
    fn ticks_have_no_extra_decimals() {
        assert_eq!(tick(0.0), "0");
        assert_eq!(tick(5.0), "5");
        assert_eq!(tick(2.5), "2.5");
        assert_eq!(tick(0.25), "0.25");
        assert_eq!(tick(20.0), "20");
    }

    #[test]
    fn a_moment_is_read_out_with_its_total() {
        assert_eq!(
            chart(Some(15)).value(),
            "15 s ago, Received 4.00, Sent 1.00, Total 5.00 Mbit/s"
        );
        assert_eq!(
            chart(None).value(),
            "Now, Received 4.00, Sent 1.00, Total 5.00 Mbit/s"
        );
        assert_eq!(Chart::default().value(), "No traffic yet");
        // Older than the span shown.
        assert_eq!(chart(Some(70)).read_out(), None);
    }

    #[test]
    fn times_are_in_minutes_and_seconds() {
        assert_eq!(ago(0), "Now");
        assert_eq!(ago(59), "59 s ago");
        assert_eq!(ago(120), "2 min ago");
        assert_eq!(ago(135), "2 min 15 s ago");
    }
}
