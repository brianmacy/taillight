//! The traffic window: a line graph of Mbit/s sent, received and total, a point a second (plan,
//! task 6.1). It asks for new samples once a second while it is open; nothing runs while it is closed.

use std::{
    cell::RefCell,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use dispatch2::DispatchQueue;
use objc2::{
    AllocAnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
    rc::Retained, runtime::AnyObject, sel,
};
use objc2_app_kit::{
    NSAccessibility, NSAccessibilityImageRole, NSAppearance, NSAppearanceCustomization,
    NSAppearanceNameAqua, NSAppearanceNameDarkAqua, NSApplication, NSAutoresizingMaskOptions,
    NSBackingStoreType, NSBezierPath, NSBitmapImageFileType, NSColor, NSEvent, NSFont,
    NSFontAttributeName, NSFontWeightRegular, NSForegroundColorAttributeName,
    NSSegmentSwitchTracking, NSSegmentedControl, NSStringDrawing, NSTrackingArea,
    NSTrackingAreaOptions, NSView, NSWindow, NSWindowStyleMask,
};
use objc2_foundation::{
    NSArray, NSAttributedStringKey, NSDictionary, NSObjectProtocol, NSPoint, NSRect, NSSize,
    NSString, ns_string,
};
use taillight_core::traffic::{KEPT, Line, Sample, axis_top, points, sample_at, stats, window};

/// The spans to choose from, in seconds, and the one shown first.
const SPANS: [(u64, &str); 4] = [
    (60, "1 min"),
    (300, "5 min"),
    (900, "15 min"),
    (3600, "1 h"),
];
const FIRST_SPAN: usize = 1;
/// How often the window asks for new samples.
const REFRESH: Duration = Duration::from_secs(1);
/// Room around the graph, in points: left for the axis's labels, top for the legend.
const LEFT: f64 = 64.0;
const RIGHT: f64 = 16.0;
const TOP: f64 = 96.0;
const BOTTOM: f64 = 28.0;

/// Where the window gets its samples: those after `since`, in seconds since the epoch.
pub trait TrafficSource: Send + Sync + 'static {
    /// The samples after `since`, oldest first; an error says why there are none, such as the tunnel
    /// being down.
    fn samples(&self, since: u64) -> Result<Vec<Sample>, String>;
}

/// What the graph shows.
#[derive(Default)]
struct Graph {
    samples: Vec<Sample>,
    span: u64,
    /// Where the pointer is, in points from the graph's left edge.
    hover: Option<f64>,
    /// Why there are no new samples, if the last ask failed.
    problem: Option<String>,
}

define_class!(
    /// Draws the graph, follows the pointer, and takes the span's choice.
    // SAFETY: NSView may be subclassed, and GraphView does not implement Drop.
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = RefCell<Graph>]
    struct GraphView;

    impl GraphView {
        // SAFETY: drawRect: as NSView declares it.
        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, _dirty: NSRect) {
            draw(&self.ivars().borrow(), self.bounds());
        }

        // SAFETY: mouseMoved: as NSResponder declares it.
        #[unsafe(method(mouseMoved:))]
        fn mouse_moved(&self, event: &NSEvent) {
            let point = self.convertPoint_fromView(event.locationInWindow(), None);
            self.ivars().borrow_mut().hover = Some(point.x - LEFT);
            self.setNeedsDisplay(true);
        }

        // SAFETY: mouseExited: as NSResponder declares it.
        #[unsafe(method(mouseExited:))]
        fn mouse_exited(&self, _event: &NSEvent) {
            self.ivars().borrow_mut().hover = None;
            self.setNeedsDisplay(true);
        }

        // SAFETY: an action method, as NSSegmentedControl calls it.
        #[unsafe(method(chooseSpan:))]
        fn choose_span(&self, sender: &NSSegmentedControl) {
            if let Some((span, _)) = usize::try_from(sender.selectedSegment()).ok().and_then(|i| SPANS.get(i)) {
                self.ivars().borrow_mut().span = *span;
                let summary = summary(&self.ivars().borrow());
                self.setAccessibilityLabel(Some(&NSString::from_str(&summary)));
                self.setNeedsDisplay(true);
            }
        }
    }

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for GraphView {}
);

impl GraphView {
    fn new(main: MainThreadMarker, frame: NSRect) -> Retained<Self> {
        let this = Self::alloc(main).set_ivars(RefCell::new(Graph {
            span: SPANS[FIRST_SPAN].0,
            ..Graph::default()
        }));
        // SAFETY: NSView's designated initializer, on a fresh object.
        let view: Retained<Self> = unsafe { msg_send![super(this), initWithFrame: frame] };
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
        // VoiceOver cannot see a drawing: it reads the summary that `add` keeps up to date.
        view.setAccessibilityElement(true);
        // SAFETY: AppKit's constant.
        view.setAccessibilityRole(Some(unsafe { NSAccessibilityImageRole }));
        view
    }

    /// Adds new samples, keeping the last hour.
    fn add(&self, samples: Result<Vec<Sample>, String>) {
        let mut graph = self.ivars().borrow_mut();
        match samples {
            Ok(new) => {
                graph.problem = None;
                graph.samples.extend(new);
                let extra = graph.samples.len().saturating_sub(KEPT);
                graph.samples.drain(..extra);
            }
            Err(problem) => graph.problem = Some(problem),
        }
        let summary = summary(&graph);
        drop(graph);
        self.setAccessibilityLabel(Some(&NSString::from_str(&summary)));
        self.setNeedsDisplay(true);
    }

    fn newest(&self) -> u64 {
        self.ivars().borrow().samples.last().map_or(0, |s| s.at)
    }
}

/// The graph drawn as a PNG, `size` points, for samples up to the last one, in light or dark mode,
/// with the pointer at `hover` points from the graph's left edge: to look at the drawing without a
/// window. Call on the main thread.
pub fn render_png(
    main: MainThreadMarker,
    samples: Vec<Sample>,
    span: u64,
    hover: Option<f64>,
    size: NSSize,
    dark: bool,
) -> Option<Vec<u8>> {
    let view = GraphView::new(main, NSRect::new(NSPoint::new(0.0, 0.0), size));
    *view.ivars().borrow_mut() = Graph {
        samples,
        span,
        hover,
        problem: None,
    };
    // SAFETY: AppKit's constants.
    let name = unsafe {
        if dark {
            NSAppearanceNameDarkAqua
        } else {
            NSAppearanceNameAqua
        }
    };
    view.setAppearance(NSAppearance::appearanceNamed(name).as_deref());
    let bounds = view.bounds();
    let bitmap = view.bitmapImageRepForCachingDisplayInRect(bounds)?;
    view.cacheDisplayInRect_toBitmapImageRep(bounds, &bitmap);
    // SAFETY: no properties, which PNG does not need.
    let png = unsafe {
        bitmap.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new())
    }?;
    Some(png.to_vec())
}

/// The traffic window as it would look with `samples`, the pointer at `hover` points from the graph's
/// left edge, in light or dark mode, drawn as a PNG from a window that is never shown. Call on the main
/// thread.
pub fn window_png(
    main: MainThreadMarker,
    samples: Vec<Sample>,
    hover: Option<f64>,
    dark: bool,
) -> Option<Vec<u8>> {
    let ui = build(main);
    {
        let mut graph = ui.graph.ivars().borrow_mut();
        graph.samples = samples;
        graph.hover = hover;
    }
    // SAFETY: AppKit's constants.
    let name = unsafe {
        if dark {
            NSAppearanceNameDarkAqua
        } else {
            NSAppearanceNameAqua
        }
    };
    ui.window
        .setAppearance(NSAppearance::appearanceNamed(name).as_deref());
    let view = ui.window.contentView()?;
    let bounds = view.bounds();
    let bitmap = view.bitmapImageRepForCachingDisplayInRect(bounds)?;
    view.cacheDisplayInRect_toBitmapImageRep(bounds, &bitmap);
    // SAFETY: no properties, which PNG does not need.
    let png = unsafe {
        bitmap.representationUsingType_properties(NSBitmapImageFileType::PNG, &NSDictionary::new())
    }?;
    Some(png.to_vec())
}

/// What the main thread keeps of the window while the app runs.
struct Ui {
    window: Retained<NSWindow>,
    graph: Retained<GraphView>,
    /// Whether the refresher runs: set while the window is open.
    running: Arc<AtomicBool>,
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
}

/// Opens the traffic window, or brings it to the front. Call on the main thread.
pub fn open(main: MainThreadMarker, source: Arc<dyn TrafficSource>) {
    UI.with(|ui| {
        let mut ui = ui.borrow_mut();
        let ui = ui.get_or_insert_with(|| build(main));
        ui.window.makeKeyAndOrderFront(None);
        NSApplication::sharedApplication(main).activate();
        if !ui.running.swap(true, Ordering::SeqCst) {
            refresh(ui.running.clone(), ui.graph.newest(), source);
        }
    });
}

fn build(main: MainThreadMarker) -> Ui {
    let frame = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(720.0, 400.0));
    let style = NSWindowStyleMask::Titled
        | NSWindowStyleMask::Closable
        | NSWindowStyleMask::Miniaturizable
        | NSWindowStyleMask::Resizable;
    // SAFETY: NSWindow's designated initializer, on a fresh object.
    let window = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(main),
            frame,
            style,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    // SAFETY: kept in `UI`, so it may outlive being closed and be shown again.
    unsafe { window.setReleasedWhenClosed(false) };
    window.setTitle(ns_string!("Taillight Traffic"));
    window.setContentMinSize(NSSize::new(420.0, 240.0));

    let graph = GraphView::new(main, frame);
    graph.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    let labels: Vec<Retained<NSString>> =
        SPANS.iter().map(|(_, l)| NSString::from_str(l)).collect();
    let labels = NSArray::from_retained_slice(&labels);
    // SAFETY: the target is the graph view, which outlives the control in the same window.
    let spans = unsafe {
        NSSegmentedControl::segmentedControlWithLabels_trackingMode_target_action(
            &labels,
            NSSegmentSwitchTracking::SelectOne,
            Some(&graph),
            Some(sel!(chooseSpan:)),
            main,
        )
    };
    spans.setSelectedSegment(FIRST_SPAN as isize);
    let size = spans.fittingSize();
    spans.setFrame(NSRect::new(
        NSPoint::new(
            frame.size.width - size.width - RIGHT,
            frame.size.height - size.height - 10.0,
        ),
        size,
    ));
    spans.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewMinXMargin | NSAutoresizingMaskOptions::ViewMinYMargin,
    );
    if let Some(content) = window.contentView() {
        content.addSubview(&graph);
        content.addSubview(&spans);
    }
    window.center();
    Ui {
        window,
        graph,
        running: Arc::new(AtomicBool::new(false)),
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
            DispatchQueue::main().exec_async(move || {
                UI.with(|ui| {
                    let ui = ui.borrow();
                    let Some(ui) = ui.as_ref() else { return };
                    if ui.window.isVisible() {
                        ui.graph.add(samples);
                    } else {
                        running.store(false, Ordering::SeqCst);
                    }
                });
            });
            thread::sleep(REFRESH);
        }
    });
}

/// The colour of a line: system colours, which differ from each other in light and dark mode alike.
fn colour(line: Line) -> Retained<NSColor> {
    match line {
        Line::Sent => NSColor::systemBlueColor(),
        Line::Received => NSColor::systemGreenColor(),
        Line::Total => NSColor::systemOrangeColor(),
        Line::ExitNode => NSColor::systemPurpleColor(),
    }
}

/// Text attributes: the system's font with digits of one width, in `color`.
fn attributes(
    size: f64,
    color: &NSColor,
) -> Retained<NSDictionary<NSAttributedStringKey, AnyObject>> {
    // SAFETY: AppKit's constant, read on the main thread.
    let weight = unsafe { NSFontWeightRegular };
    let font = NSFont::monospacedDigitSystemFontOfSize_weight(size, weight);
    // SAFETY: AppKit's constant keys.
    let keys = unsafe { [NSFontAttributeName, NSForegroundColorAttributeName] };
    let values: [&AnyObject; 2] = [&font, color];
    NSDictionary::from_slices(&keys, &values)
}

fn text(string: &str, at: NSPoint, attributes: &NSDictionary<NSAttributedStringKey, AnyObject>) {
    // SAFETY: the attributes are a font and a colour under their keys.
    unsafe { NSString::from_str(string).drawAtPoint_withAttributes(at, Some(attributes)) };
}

fn text_width(string: &str, attributes: &NSDictionary<NSAttributedStringKey, AnyObject>) -> f64 {
    // SAFETY: as for `text`.
    unsafe {
        NSString::from_str(string)
            .sizeWithAttributes(Some(attributes))
            .width
    }
}

/// Text that must be read, but less than the figures: the label colour, a little lighter, which keeps
/// well above 4.5:1 against the window in light and dark mode.
fn quiet() -> Retained<NSColor> {
    NSColor::labelColor().colorWithAlphaComponent(0.72)
}

/// A line's name in the legend and the readout.
fn title(line: Line) -> &'static str {
    match line {
        Line::Sent => "Sent",
        Line::Received => "Received",
        Line::Total => "Total",
        Line::ExitNode => "Exit node",
    }
}

/// What VoiceOver reads for the graph: the span, then each line's now, average and peak.
fn summary(graph: &Graph) -> String {
    let now = graph.samples.last().map_or(0, |s| s.at);
    let shown = window(&graph.samples, now, graph.span);
    let span = SPANS
        .iter()
        .find(|(s, _)| *s == graph.span)
        .map_or("", |(_, l)| l);
    let mut out = format!("Traffic over the last {span}, in Mbit/s.");
    for line in Line::ALL {
        let s = stats(shown, line);
        out.push_str(&format!(
            " {}: now {}, average {}, peak {}.",
            title(line),
            rate(s.current),
            rate(s.average),
            rate(s.peak)
        ));
    }
    out
}

/// Draws the graph into `bounds`: the legend, a table of now, average and peak, above; the axis's
/// labels left; the lines; and the values under the pointer in a box.
fn draw(graph: &Graph, bounds: NSRect) {
    let plot = NSRect::new(
        NSPoint::new(LEFT, BOTTOM),
        NSSize::new(
            (bounds.size.width - LEFT - RIGHT).max(1.0),
            (bounds.size.height - BOTTOM - TOP).max(1.0),
        ),
    );
    NSColor::windowBackgroundColor().setFill();
    NSBezierPath::fillRect(bounds);
    let small = attributes(11.0, &quiet());
    let body = attributes(12.0, &NSColor::labelColor());
    let now = graph.samples.last().map_or(0, |s| s.at);
    let shown = window(&graph.samples, now, graph.span);
    let top = axis_top(stats(shown, Line::Total).peak);

    // Grid and its labels: plain numbers, the unit once at the top.
    for i in 0..=4 {
        let y = plot.origin.y + plot.size.height * f64::from(i) / 4.0;
        // Each time: drawing text sets the colour.
        NSColor::separatorColor().setStroke();
        NSBezierPath::strokeLineFromPoint_toPoint(
            NSPoint::new(plot.origin.x, y),
            NSPoint::new(plot.origin.x + plot.size.width, y),
        );
        let label = tick(top * f64::from(i) / 4.0);
        let width = text_width(&label, &small);
        text(&label, NSPoint::new(LEFT - width - 8.0, y - 7.0), &small);
    }
    text(
        "Mbit/s",
        NSPoint::new(
            LEFT - text_width("Mbit/s", &small) - 8.0,
            plot.origin.y + plot.size.height + 8.0,
        ),
        &small,
    );
    let span = SPANS
        .iter()
        .find(|(s, _)| *s == graph.span)
        .map_or("", |(_, l)| l);
    text(
        &format!("{span} ago"),
        NSPoint::new(plot.origin.x, 8.0),
        &small,
    );
    let width = text_width("now", &small);
    text(
        "now",
        NSPoint::new(plot.origin.x + plot.size.width - width, 8.0),
        &small,
    );

    // The lines: total first and dashed, so it reads apart from the others where they meet.
    for line in [Line::Total, Line::Received, Line::Sent, Line::ExitNode] {
        let path = NSBezierPath::bezierPath();
        path.setLineWidth(1.5);
        if line == Line::Total {
            let dash: [f64; 2] = [4.0, 3.0];
            // SAFETY: the pattern holds the two values counted, and outlives the call.
            unsafe { path.setLineDash_count_phase(dash.as_ptr(), 2, 0.0) };
        }
        let size = (plot.size.width, plot.size.height);
        let mut previous: Option<u64> = None;
        for (sample, (x, y)) in shown
            .iter()
            .zip(points(shown, line, now, graph.span, size, top))
        {
            let point = NSPoint::new(plot.origin.x + x, plot.origin.y + y);
            // A second without a sample, such as while the tunnel was down, leaves a gap.
            if previous.is_some_and(|p| sample.at == p + 1) {
                path.lineToPoint(point);
            } else {
                path.moveToPoint(point);
            }
            previous = Some(sample.at);
        }
        colour(line).setStroke();
        path.stroke();
    }

    // The legend: a table with a heading, each line's swatch and name, and the figures right-aligned.
    let name_x = LEFT + 22.0;
    let columns = [name_x + 150.0, name_x + 230.0, name_x + 310.0];
    let right =
        |label: &str, x: f64, y: f64, attrs: &NSDictionary<NSAttributedStringKey, AnyObject>| {
            text(label, NSPoint::new(x - text_width(label, attrs), y), attrs);
        };
    let mut y = bounds.size.height - 22.0;
    for (heading, x) in ["now", "average", "peak"].into_iter().zip(columns) {
        right(heading, x, y, &small);
    }
    text("Mbit/s", NSPoint::new(name_x, y), &small);
    for line in Line::ALL {
        y -= 16.0;
        let s = stats(shown, line);
        let swatch = NSBezierPath::bezierPath();
        swatch.setLineWidth(2.5);
        if line == Line::Total {
            let dash: [f64; 2] = [4.0, 3.0];
            // SAFETY: as for the line above.
            unsafe { swatch.setLineDash_count_phase(dash.as_ptr(), 2, 0.0) };
        }
        swatch.moveToPoint(NSPoint::new(LEFT, y + 8.0));
        swatch.lineToPoint(NSPoint::new(LEFT + 15.0, y + 8.0));
        colour(line).setStroke();
        swatch.stroke();
        text(title(line), NSPoint::new(name_x, y), &body);
        for (value, x) in [s.current, s.average, s.peak].into_iter().zip(columns) {
            right(&rate(value), x, y, &body);
        }
    }

    // The values under the pointer, in a box at the top of the graph.
    if let Some(x) = graph.hover
        && let Some(sample) = sample_at(shown, now, graph.span, plot.size.width, x)
    {
        NSColor::secondaryLabelColor().setStroke();
        let at = plot.origin.x + x;
        NSBezierPath::strokeLineFromPoint_toPoint(
            NSPoint::new(at, plot.origin.y),
            NSPoint::new(at, plot.origin.y + plot.size.height),
        );
        let label = format!(
            "{} s ago    Sent {}   Received {}   Total {}   Exit node {}  Mbit/s",
            now - sample.at,
            rate(sample.mbits(Line::Sent)),
            rate(sample.mbits(Line::Received)),
            rate(sample.mbits(Line::Total)),
            rate(sample.mbits(Line::ExitNode))
        );
        let readout = attributes(11.0, &NSColor::labelColor());
        let width = text_width(&label, &readout) + 12.0;
        let left = (at + 8.0)
            .min(plot.origin.x + plot.size.width - width)
            .max(plot.origin.x);
        let frame = NSRect::new(
            NSPoint::new(left, plot.origin.y + plot.size.height - 26.0),
            NSSize::new(width, 20.0),
        );
        let box_path = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(frame, 5.0, 5.0);
        NSColor::controlBackgroundColor().setFill();
        box_path.fill();
        NSColor::separatorColor().setStroke();
        box_path.stroke();
        text(
            &label,
            NSPoint::new(frame.origin.x + 6.0, frame.origin.y + 3.0),
            &readout,
        );
    }

    if let Some(problem) = &graph.problem {
        let label = format!("No new samples: {problem}");
        text(
            &label,
            NSPoint::new(plot.origin.x + 8.0, plot.origin.y + 8.0),
            &small,
        );
    }
}

/// A figure of the axis: no more decimals than it has, such as `5`, `2.5` or `0.25`.
fn tick(mbits: f64) -> String {
    let text = format!("{mbits:.2}");
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// A rate as the window shows it: two decimals under 10, one under 100, none above.
fn rate(mbits: f64) -> String {
    if mbits < 10.0 {
        format!("{mbits:.2}")
    } else if mbits < 100.0 {
        format!("{mbits:.1}")
    } else {
        format!("{mbits:.0}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_have_as_many_decimals_as_matter() {
        assert_eq!(rate(0.0), "0.00");
        assert_eq!(rate(3.456), "3.46");
        assert_eq!(rate(53.04), "53.0");
        assert_eq!(rate(111.3), "111");
    }

    #[test]
    fn ticks_have_no_extra_decimals() {
        assert_eq!(tick(0.0), "0");
        assert_eq!(tick(5.0), "5");
        assert_eq!(tick(2.5), "2.5");
        assert_eq!(tick(0.25), "0.25");
    }
}
