//! The menu bar icon: a firefly seen from above, whose light is white while connected directly and shines
//! yellow while internet traffic leaves through an exit node. The shapes are those of
//! the design's drawings, in points from the top left. They are drawn here and not loaded from its SVG files
//! because macOS blurs the cut-outs of those.

use block2::RcBlock;
use objc2::{rc::Retained, runtime::Bool};
use objc2_app_kit::{
    NSAffineTransformNSAppKitAdditions, NSBezierPath, NSColor, NSGraphicsContext, NSImage,
    NSImageCacheMode, NSLineCapStyle, NSWindingRule, NSWorkspace,
};
use objc2_foundation::{NSAffineTransform, NSPoint, NSRect, NSSize, NSString};

use crate::palette::{ALERT, BLUE, GLOW, INK, LIGHT, Token, YELLOW};

/// The icon's size, in points.
const SIZE: NSSize = NSSize::new(24.0, 18.0);

/// What the menu bar icon shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Icon {
    /// Connected, internet traffic leaving directly: the light is white, without rays.
    Connected,
    /// Connected, internet traffic leaving through an exit node: the light shines yellow, with rays.
    ThroughExitNode,
    /// Its outline, crossed out.
    #[default]
    Off,
    /// Its light is a sign with a cut-out exclamation mark.
    Blocked,
}

type Path = Retained<NSBezierPath>;

/// An ellipse around `(x, y)`, turned by `degrees`.
fn ellipse(x: f64, y: f64, across: f64, up: f64, degrees: f64) -> Path {
    let rect = NSRect::new(
        NSPoint::new(-across, -up),
        NSSize::new(2.0 * across, 2.0 * up),
    );
    moved(
        &NSBezierPath::bezierPathWithOvalInRect(rect),
        (x, y),
        degrees,
    )
}

fn circle(x: f64, y: f64, radius: f64) -> Path {
    ellipse(x, y, radius, radius, 0.0)
}

/// A line with round ends, as a shape to fill.
fn line((x1, y1): (f64, f64), (x2, y2): (f64, f64), width: f64) -> Path {
    let (dx, dy) = (x2 - x1, y2 - y1);
    let half = width / 2.0;
    let rect = NSRect::new(
        NSPoint::new(-half, -half),
        NSSize::new(dx.hypot(dy) + width, width),
    );
    let path = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(rect, half, half);
    moved(&path, (x1, y1), dy.atan2(dx).to_degrees())
}

/// `path`, turned around its origin and moved to `(x, y)`.
fn moved(path: &NSBezierPath, (x, y): (f64, f64), degrees: f64) -> Path {
    let transform = NSAffineTransform::transform();
    transform.translateXBy_yBy(x, y);
    transform.rotateByDegrees(degrees);
    transform.transformBezierPath(path)
}

fn fill(path: &NSBezierPath, color: &NSColor) {
    color.setFill();
    path.fill();
}

fn stroke(path: &NSBezierPath, width: f64, color: &NSColor) {
    path.setLineWidth(width);
    path.setLineCapStyle(NSLineCapStyle::Round);
    color.setStroke();
    path.stroke();
}

/// Draws with `cuts` left clear.
fn without(cuts: &[Path], draw: impl FnOnce()) {
    NSGraphicsContext::saveGraphicsState_class();
    for cut in cuts {
        let outside = NSBezierPath::bezierPathWithRect(NSRect::new(NSPoint::new(0.0, 0.0), SIZE));
        outside.appendBezierPath(cut);
        outside.setWindingRule(NSWindingRule::EvenOdd);
        outside.addClip();
    }
    draw();
    NSGraphicsContext::restoreGraphicsState_class();
}

fn wings() -> [Path; 2] {
    [
        ellipse(6.0, 7.9, 5.2, 2.1, -20.0),
        ellipse(18.0, 7.9, 5.2, 2.1, 20.0),
    ]
}

/// The head, the shoulders and the feelers.
fn draw_front(color: &NSColor) {
    fill(&ellipse(12.0, 5.4, 2.7, 1.8, 0.0), color);
    fill(&circle(12.0, 3.0, 1.7), color);
    for (from, bend, to) in [
        ((11.0, 1.8), (10.2, 0.7), (8.8, 0.9)),
        ((13.0, 1.8), (13.8, 0.7), (15.2, 0.9)),
    ] {
        let point = |(x, y)| NSPoint::new(x, y);
        let feeler = NSBezierPath::bezierPath();
        feeler.moveToPoint(point(from));
        feeler.curveToPoint_controlPoint(point(to), point(bend));
        stroke(&feeler, 1.1, color);
    }
}

/// The tail, which holds the light, as wide as it is with `more` around it.
fn tail(more: f64) -> Path {
    ellipse(12.0, 11.9, 3.7 + more, 4.9 + more, 0.0)
}

/// Draws `icon` in the colours that `color` gives for the design's.
fn draw(icon: Icon, color: impl Fn(Token) -> Retained<NSColor>) {
    let ink = color(INK);
    match icon {
        Icon::Connected | Icon::ThroughExitNode => {
            let shining = icon == Icon::ThroughExitNode;
            without(&[tail(1.6)], || {
                without(&[ellipse(12.0, 5.4, 3.5, 2.6, 0.0)], || {
                    for wing in wings() {
                        fill(&wing, &ink);
                    }
                });
            });
            let blue = color(BLUE);
            without(&[tail(0.5)], || draw_front(&blue));
            fill(&tail(0.0), &color(if shining { YELLOW } else { LIGHT }));
            stroke(&tail(0.0), 1.4, &blue);
            if !shining {
                return;
            }
            for (from, to) in [
                ((5.6, 12.7), (3.9, 13.1)),
                ((6.6, 15.6), (5.2, 16.7)),
                ((18.4, 12.7), (20.1, 13.1)),
                ((17.4, 15.6), (18.8, 16.7)),
            ] {
                fill(&line(from, to, 1.3), &color(GLOW));
            }
        }
        Icon::Off => {
            let (from, to) = ((4.5, 16.4), (19.5, 1.6));
            without(&[line(from, to, 3.6)], || {
                without(&[tail(1.3)], || {
                    for wing in wings() {
                        stroke(&wing, 1.2, &ink);
                    }
                    draw_front(&ink);
                });
                stroke(&tail(0.0), 1.4, &ink);
            });
            fill(&line(from, to, 1.5), &ink);
        }
        Icon::Blocked => {
            without(&[circle(12.0, 11.4, 7.0)], || {
                draw_front(&ink);
                for wing in wings() {
                    fill(&wing, &ink);
                }
            });
            let mark = [
                line((12.0, 8.2), (12.0, 11.5), 1.9),
                circle(12.0, 14.5, 1.1),
            ];
            without(&mark, || fill(&circle(12.0, 11.4, 6.0), &color(ALERT)));
        }
    }
}

/// The menu bar icon, which follows the menu bar it is in. With Increase Contrast or Differentiate
/// Without Color it is the same shape in one colour, a template image.
pub(crate) fn icon(icon: Icon, description: &str) -> Retained<NSImage> {
    let workspace = NSWorkspace::sharedWorkspace();
    let plain = workspace.accessibilityDisplayShouldIncreaseContrast()
        || workspace.accessibilityDisplayShouldDifferentiateWithoutColor();
    icon_image(icon, plain, description)
}

pub(crate) fn icon_image(icon: Icon, plain: bool, description: &str) -> Retained<NSImage> {
    let draw = RcBlock::new(move |_: NSRect| {
        draw(icon, |token| {
            if plain {
                NSColor::blackColor()
            } else {
                token.color()
            }
        });
        Bool::YES
    });
    let image = NSImage::imageWithSize_flipped_drawingHandler(SIZE, true, &draw);
    // Drawn anew each time, so that it follows the menu bar's appearance.
    image.setCacheMode(NSImageCacheMode::Never);
    image.setTemplate(plain);
    image.setAccessibilityDescription(Some(&NSString::from_str(description)));
    image
}
