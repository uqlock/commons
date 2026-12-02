//! Colours as a theme writes them (`#rrggbb` or `#rrggbbaa`) and the measures the rules
//! use: WCAG relative luminance and contrast ratio, compositing over an opaque
//! background, and hue and saturation.
//!
//! Only the hexadecimal forms are accepted: names, functions and variables would need a
//! CSS parser to judge, and a theme never reaches a style sheet as text (ADR 0029).

use std::fmt;

/// An sRGB colour with straight (not premultiplied) alpha, 8 bits per channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Rgba {
    /// An opaque colour.
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// Parses `#rrggbb` or `#rrggbbaa` (hexadecimal digits in either case). Anything
    /// else, including the short forms `#rgb`, names and functions, is refused.
    ///
    /// ```
    /// use theme::colour::Rgba;
    /// assert_eq!(Rgba::parse("#1c1c1e"), Ok(Rgba::rgb(0x1c, 0x1c, 0x1e)));
    /// assert_eq!(Rgba::parse("#FFFFFFEB").map(|c| c.a), Ok(0xeb));
    /// assert!(Rgba::parse("white").is_err());
    /// ```
    pub fn parse(text: &str) -> Result<Self, String> {
        let digits = text
            .strip_prefix('#')
            .ok_or("is not a colour written #rrggbb or #rrggbbaa")?;
        if !(digits.len() == 6 || digits.len() == 8)
            || !digits.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("is not a colour written #rrggbb or #rrggbbaa".to_string());
        }
        // Every byte is an ASCII hexadecimal digit, so each pair is a valid number.
        let channel =
            |i: usize| u8::from_str_radix(&digits[i..i + 2], 16).map_err(|e| e.to_string());
        Ok(Self {
            r: channel(0)?,
            g: channel(2)?,
            b: channel(4)?,
            a: if digits.len() == 8 { channel(6)? } else { 255 },
        })
    }

    /// Whether the colour is fully opaque.
    pub fn is_opaque(self) -> bool {
        self.a == 255
    }

    /// The colour over the opaque `background`, as browsers blend it: each sRGB channel
    /// is `alpha * colour + (1 - alpha) * background`. Channels are kept unrounded.
    pub fn over(self, background: Rgba) -> [f64; 3] {
        let a = f64::from(self.a) / 255.0;
        let mix = |c: u8, b: u8| a * f64::from(c) + (1.0 - a) * f64::from(b);
        [
            mix(self.r, background.r),
            mix(self.g, background.g),
            mix(self.b, background.b),
        ]
    }

    /// The colour as ARGB in one number, as CEF takes colours (`0xAARRGGBB`).
    pub fn argb(self) -> u32 {
        u32::from_be_bytes([self.a, self.r, self.g, self.b])
    }

    /// The colour mixed with `other`: `t` 0 is this colour, 1 is `other`; each channel
    /// is interpolated in sRGB, as CSS transitions do for hexadecimal colours.
    pub fn mix(self, other: Rgba, t: f64) -> Rgba {
        let t = t.clamp(0.0, 1.0);
        let lerp = |a: u8, b: u8| (f64::from(a) + (f64::from(b) - f64::from(a)) * t).round() as u8;
        Rgba {
            r: lerp(self.r, other.r),
            g: lerp(self.g, other.g),
            b: lerp(self.b, other.b),
            a: lerp(self.a, other.a),
        }
    }
}

/// Lowercase `#rrggbb` for opaque colours, `#rrggbbaa` otherwise: the form CSS and
/// `theme.json` take.
impl fmt::Display for Rgba {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{:02x}{:02x}{:02x}", self.r, self.g, self.b)?;
        if self.a != 255 {
            write!(f, "{:02x}", self.a)?;
        }
        Ok(())
    }
}

/// WCAG 2.2 relative luminance of an opaque sRGB colour given as channels from 0 to
/// 255: each channel is linearised (`c / 12.92` up to 0.04045, otherwise
/// `((c + 0.055) / 1.055) ^ 2.4`) and weighted 0.2126, 0.7152 and 0.0722.
pub fn luminance(rgb: [f64; 3]) -> f64 {
    let linear = |c: f64| {
        let c = c / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * linear(rgb[0]) + 0.7152 * linear(rgb[1]) + 0.0722 * linear(rgb[2])
}

/// WCAG contrast ratio of `colour` over the opaque `background`: `(L1 + 0.05) / (L2 +
/// 0.05)` with the lighter luminance first, from 1 to 21. A translucent colour is
/// measured as it shows, composited over the background.
pub fn contrast(colour: Rgba, background: Rgba) -> f64 {
    let a = luminance(colour.over(background));
    let b = luminance(background.over(background));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// Hue in degrees (0 to 360) and HSL saturation (0 to 1) of sRGB channels from 0 to
/// 255. A grey has hue 0 and saturation 0.
pub fn hue_saturation(rgb: [f64; 3]) -> (f64, f64) {
    let [r, g, b] = rgb.map(|c| c / 255.0);
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let delta = max - min;
    if delta <= f64::EPSILON {
        return (0.0, 0.0);
    }
    let lightness = (max + min) / 2.0;
    let saturation = delta / (1.0 - (2.0 * lightness - 1.0).abs());
    let hue = if max == r {
        60.0 * ((g - b) / delta).rem_euclid(6.0)
    } else if max == g {
        60.0 * ((b - r) / delta + 2.0)
    } else {
        60.0 * ((r - g) / delta + 4.0)
    };
    (hue, saturation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hexadecimal_colours_parse_in_either_case() {
        assert_eq!(Rgba::parse("#4f7fd9"), Ok(Rgba::rgb(0x4f, 0x7f, 0xd9)));
        assert_eq!(Rgba::parse("#4F7FD9"), Ok(Rgba::rgb(0x4f, 0x7f, 0xd9)));
        assert_eq!(
            Rgba::parse("#ffffff0f"),
            Ok(Rgba {
                r: 255,
                g: 255,
                b: 255,
                a: 15
            })
        );
    }

    #[test]
    fn every_other_colour_syntax_is_refused() {
        for text in [
            "",
            "#",
            "#fff",
            "#ffff",
            "#fffff",
            "#fffffff",
            "#fffffffff",
            "ffffff",
            "white",
            "Red",
            "transparent",
            "currentColor",
            "rgb(0, 0, 0)",
            "rgba(0,0,0,.5)",
            "hsl(0 0% 0%)",
            "oklch(0.5 0.1 20)",
            "var(--ground)",
            "#ggggggg",
            "#12345g",
            " #ffffff",
            "#ffffff ",
            "#ff ffff",
            "#+fffff",
            "#-fffff",
            "＃ffffff",
            "#ｆｆｆｆｆｆ",
            "#ffffff;",
            "#ffffff}",
            "#ff\u{0}fff",
        ] {
            assert!(Rgba::parse(text).is_err(), "{text:?} was accepted");
        }
    }

    #[test]
    fn colours_print_in_the_form_they_are_read() {
        for text in ["#1c1c1e", "#ffffff0f", "#000000e0"] {
            assert_eq!(Rgba::parse(text).unwrap().to_string(), text);
        }
        // An explicit opaque alpha is the same colour, printed without it.
        assert_eq!(Rgba::parse("#1c1c1eff").unwrap().to_string(), "#1c1c1e");
    }

    #[test]
    fn luminance_follows_the_wcag_formula() {
        // Black and white are the ends of the scale.
        assert_eq!(luminance([0.0; 3]), 0.0);
        assert!((luminance([255.0; 3]) - 1.0).abs() < 1e-12);
        // #1c1c1e by hand: 28/255 = 0.109804 -> ((0.109804 + 0.055) / 1.055)^2.4 =
        // 0.011612; 30/255 = 0.117647 -> 0.012983. 0.9278 * 0.011612 + 0.0722 *
        // 0.012983 = 0.011711.
        assert!((luminance([28.0, 28.0, 30.0]) - 0.011711).abs() < 1e-5);
        // 10/255 = 0.0392 is below 0.04045: 0.0392157 / 12.92 = 0.0030353.
        assert!((luminance([10.0, 10.0, 10.0]) - 0.0030353).abs() < 1e-6);
    }

    #[test]
    fn contrast_is_measured_on_the_colour_as_it_shows() {
        // Black on white is 21:1 either way round.
        assert!((contrast(Rgba::rgb(0, 0, 0), Rgba::rgb(255, 255, 255)) - 21.0).abs() < 1e-9);
        assert!((contrast(Rgba::rgb(255, 255, 255), Rgba::rgb(0, 0, 0)) - 21.0).abs() < 1e-9);
        // White at alpha 128 over black shows as 128/255 * 255 = 128 in each channel:
        // 0.501961 -> ((0.501961 + 0.055) / 1.055)^2.4 = 0.215861; (0.215861 + 0.05) /
        // 0.05 = 5.3172.
        let half = Rgba {
            r: 255,
            g: 255,
            b: 255,
            a: 128,
        };
        assert!((contrast(half, Rgba::rgb(0, 0, 0)) - 5.3172).abs() < 1e-3);
        // A colour fully transparent shows the background: 1:1.
        let clear = Rgba {
            r: 255,
            g: 0,
            b: 0,
            a: 0,
        };
        assert!((contrast(clear, Rgba::rgb(40, 40, 40)) - 1.0).abs() < 1e-12);
    }

    #[test]
    fn hue_and_saturation_of_primaries_and_greys() {
        let hs = |r, g, b| hue_saturation([r, g, b]);
        assert_eq!(hs(255.0, 0.0, 0.0), (0.0, 1.0));
        assert_eq!(hs(0.0, 255.0, 0.0), (120.0, 1.0));
        assert_eq!(hs(0.0, 0.0, 255.0), (240.0, 1.0));
        assert_eq!(hs(128.0, 128.0, 128.0), (0.0, 0.0));
        // Just short of red going round: 255, 0, 1 -> 360 - 60/255 = 359.76.
        let (h, _) = hs(255.0, 0.0, 1.0);
        assert!((h - 359.7647).abs() < 1e-3);
        // #6cc597: max g 197, min r 108, delta 89/255; hue 60 * ((151 - 108) / 89 + 2) =
        // 148.99; lightness (197 + 108) / 510 = 0.598; saturation 0.349 / (1 - 0.196) =
        // 0.434.
        let (h, s) = hs(108.0, 197.0, 151.0);
        assert!((h - 148.99).abs() < 0.01);
        assert!((s - 0.434).abs() < 0.001);
    }

    #[test]
    fn mixing_interpolates_each_channel() {
        let a = Rgba::rgb(0x1c, 0x1c, 0x1e);
        let b = Rgba::rgb(0xf2, 0xf0, 0xec);
        assert_eq!(a.mix(b, 0.0), a);
        assert_eq!(a.mix(b, 1.0), b);
        // Halfway: (28 + 242) / 2 = 135, (28 + 240) / 2 = 134, (30 + 236) / 2 = 133.
        assert_eq!(a.mix(b, 0.5), Rgba::rgb(135, 134, 133));
        assert_eq!(Rgba::rgb(1, 2, 3).argb(), 0xFF01_0203);
    }
}
