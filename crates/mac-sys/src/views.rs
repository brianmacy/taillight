//! Small pieces that the windows and the menu's header are made of.

use dispatch2::DispatchQueue;
use objc2::{MainThreadMarker, rc::Retained};
use objc2_app_kit::{
    NSAccessibility, NSBox, NSBoxType, NSColor, NSFont, NSFontWeight, NSFontWeightRegular,
    NSFontWeightSemibold, NSImage, NSImageView, NSLayoutConstraint, NSLayoutConstraintOrientation,
    NSStackView, NSTextField, NSUserInterfaceLayoutOrientation, NSView,
};
use objc2_foundation::{NSArray, NSString, ns_string};

use crate::palette::ALERT;

/// The size of text, and of the line below it, in points.
pub(crate) const TEXT: f64 = 13.0;
pub(crate) const DETAIL: f64 = 11.0;
/// Between a window's edge and what is in it.
pub(crate) const MARGIN: f64 = 20.0;

/// How heavy a label's text is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Weight {
    Regular,
    Semibold,
}

/// Runs `f` on the main thread, soon.
pub(crate) fn on_main(f: impl FnOnce(MainThreadMarker) + Send + 'static) {
    DispatchQueue::main().exec_async(move || {
        f(MainThreadMarker::new().expect("the main queue runs on the main thread"));
    });
}

/// The system font, with figures of one width, so that numbers line up and do not jump.
pub(crate) fn font(size: f64, weight: Weight) -> Retained<NSFont> {
    // SAFETY: AppKit's constants.
    let weight: NSFontWeight = unsafe {
        match weight {
            Weight::Regular => NSFontWeightRegular,
            Weight::Semibold => NSFontWeightSemibold,
        }
    };
    NSFont::monospacedDigitSystemFontOfSize_weight(size, weight)
}

/// One line of text.
pub(crate) fn label(
    main: MainThreadMarker,
    text: &str,
    size: f64,
    weight: Weight,
) -> Retained<NSTextField> {
    let label = NSTextField::labelWithString(&NSString::from_str(text), main);
    label.setFont(Some(&font(size, weight)));
    label
}

/// Quieter text that wraps at `width`.
pub(crate) fn detail(main: MainThreadMarker, text: &str, width: f64) -> Retained<NSTextField> {
    let label = NSTextField::wrappingLabelWithString(&NSString::from_str(text), main);
    label.setFont(Some(&font(DETAIL, Weight::Regular)));
    label.setTextColor(Some(&NSColor::secondaryLabelColor()));
    label.setPreferredMaxLayoutWidth(width);
    label.setSelectable(false);
    label
}

/// The triangle that goes with every warning. Its words are beside it, so VoiceOver skips it.
pub(crate) fn triangle(main: MainThreadMarker) -> Retained<NSImageView> {
    let image = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        ns_string!("exclamationmark.triangle.fill"),
        None,
    );
    let view = NSImageView::new(main);
    view.setImage(image.as_deref());
    view.setContentTintColor(Some(&ALERT.color()));
    view.setAccessibilityElement(false);
    view
}

/// `views` beside or below each other, `spacing` apart.
pub(crate) fn stack(
    main: MainThreadMarker,
    orientation: NSUserInterfaceLayoutOrientation,
    spacing: f64,
    views: &[&NSView],
) -> Retained<NSStackView> {
    let stack = NSStackView::stackViewWithViews(&NSArray::from_slice(views), main);
    stack.setOrientation(orientation);
    stack.setSpacing(spacing);
    if orientation == NSUserInterfaceLayoutOrientation::Vertical {
        stack.setAlignment(objc2_app_kit::NSLayoutAttribute::Leading);
    }
    stack
}

/// A view that takes the room left over in a horizontal stack.
pub(crate) fn spacer(main: MainThreadMarker) -> Retained<NSView> {
    let view = NSView::new(main);
    view.setContentHuggingPriority_forOrientation(1.0, NSLayoutConstraintOrientation::Horizontal);
    view
}

/// A thin line between groups.
pub(crate) fn separator(main: MainThreadMarker) -> Retained<NSBox> {
    let line = NSBox::new(main);
    line.setBoxType(NSBoxType::Separator);
    line
}

/// Puts `inner` into `outer`, `margin` from each edge.
pub(crate) fn fill(outer: &NSView, inner: &NSView, margin: f64) {
    inner.setTranslatesAutoresizingMaskIntoConstraints(false);
    outer.addSubview(inner);
    NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&[
        inner
            .topAnchor()
            .constraintEqualToAnchor_constant(&outer.topAnchor(), margin),
        inner
            .bottomAnchor()
            .constraintEqualToAnchor_constant(&outer.bottomAnchor(), -margin),
        inner
            .leadingAnchor()
            .constraintEqualToAnchor_constant(&outer.leadingAnchor(), margin),
        inner
            .trailingAnchor()
            .constraintEqualToAnchor_constant(&outer.trailingAnchor(), -margin),
    ]));
}

/// Makes `view` as wide as `other`.
pub(crate) fn same_width(view: &NSView, other: &NSView) {
    view.widthAnchor()
        .constraintEqualToAnchor(&other.widthAnchor())
        .setActive(true);
}
