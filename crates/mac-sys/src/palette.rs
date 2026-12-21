//! The colours of the Fittings design system that Taillight draws with. Controls, text and
//! backgrounds use the system's own colours.

use std::ptr::NonNull;

use block2::RcBlock;
use objc2::rc::Retained;
use objc2_app_kit::{NSAppearance, NSAppearanceNameAqua, NSAppearanceNameDarkAqua, NSColor};
use objc2_foundation::NSArray;

/// A colour with a value for light mode and one for dark mode, in sRGB.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Token {
    light: [u8; 3],
    dark: [u8; 3],
}

/// The firefly where it has no colour of its own.
pub(crate) const INK: Token = Token::new([29, 29, 31], [245, 245, 247]);
/// Received traffic.
pub(crate) const BLUE: Token = Token::new([0, 87, 183], [67, 137, 221]);
/// A light that is on, and sent traffic. Never text; on a light background it needs [`YELLOW_LINE`].
pub(crate) const YELLOW: Token = Token::new([255, 215, 0], [251, 222, 74]);
/// The edge of yellow.
pub(crate) const YELLOW_LINE: Token = Token::new([179, 134, 0], [191, 146, 0]);
/// The firefly's light while connected directly, with no exit node in use.
pub(crate) const LIGHT: Token = Token::new([255, 255, 255], [255, 255, 255]);
/// The rays around the firefly's light: yellow, dark enough for a light menu bar.
pub(crate) const GLOW: Token = Token::new([179, 134, 0], [251, 222, 74]);
/// A warning, always with a triangle and words.
pub(crate) const ALERT: Token = Token::new([191, 42, 34], [255, 107, 94]);

impl Token {
    const fn new(light: [u8; 3], dark: [u8; 3]) -> Self {
        Self { light, dark }
    }

    /// The colour, which follows the appearance of whatever it is drawn in.
    pub(crate) fn color(self) -> Retained<NSColor> {
        let provider = RcBlock::new(move |appearance: NonNull<NSAppearance>| {
            // SAFETY: AppKit passes a valid appearance for the time of the call.
            let dark = is_dark(unsafe { appearance.as_ref() });
            let color = srgb(if dark { self.dark } else { self.light });
            NonNull::new(Retained::autorelease_return(color)).expect("a colour")
        });
        // SAFETY: the block returns an autoreleased colour, as AppKit asks, and holds only numbers.
        unsafe { NSColor::colorWithName_dynamicProvider(None, &provider) }
    }
}

/// A colour that is the same in light and dark mode.
pub(crate) fn srgb([red, green, blue]: [u8; 3]) -> Retained<NSColor> {
    let part = |value: u8| f64::from(value) / 255.0;
    NSColor::colorWithSRGBRed_green_blue_alpha(part(red), part(green), part(blue), 1.0)
}

/// Whether `appearance` is one of the dark ones.
fn is_dark(appearance: &NSAppearance) -> bool {
    // SAFETY: AppKit's constants.
    let (light, dark) = unsafe { (NSAppearanceNameAqua, NSAppearanceNameDarkAqua) };
    appearance
        .bestMatchFromAppearancesWithNames(&NSArray::from_slice(&[light, dark]))
        .is_some_and(|name| &*name == dark)
}

#[cfg(test)]
mod tests {
    use objc2_app_kit::NSColorSpace;

    use super::*;

    /// The red, green and blue that `token` has in the appearance `name`.
    fn drawn(token: Token, dark: bool) -> [u8; 3] {
        // SAFETY: AppKit's constants.
        let name = unsafe {
            if dark {
                NSAppearanceNameDarkAqua
            } else {
                NSAppearanceNameAqua
            }
        };
        let appearance = NSAppearance::appearanceNamed(name).unwrap();
        let color = token.color();
        let found = std::rc::Rc::new(std::cell::Cell::new([0; 3]));
        let seen = found.clone();
        let block = RcBlock::new(move || {
            let color = color
                .colorUsingColorSpace(&NSColorSpace::sRGBColorSpace())
                .unwrap();
            let part = |value: f64| (value * 255.0).round() as u8;
            seen.set([
                part(color.redComponent()),
                part(color.greenComponent()),
                part(color.blueComponent()),
            ]);
        });
        appearance.performAsCurrentDrawingAppearance(&block);
        found.get()
    }

    #[test]
    fn a_token_follows_the_appearance() {
        for token in [INK, BLUE, YELLOW, YELLOW_LINE, GLOW, ALERT] {
            assert_eq!(drawn(token, false), token.light);
            assert_eq!(drawn(token, true), token.dark);
        }
    }
}
