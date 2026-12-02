//! The token catalog: every value a theme can set, its name in `theme.json` and the
//! range it must lie in.
//!
//! The catalog is a storage format and a public API: tokens can be added in a new
//! `schema` revision, never renamed or removed within one (ADR 0029).

use crate::colour::Rgba;
use std::fmt;

/// The two variants of a theme: the dark one and the light one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Variant {
    Dark,
    Light,
}

impl Variant {
    /// Both variants, dark first.
    pub const ALL: [Variant; 2] = [Variant::Dark, Variant::Light];

    /// The variant's key in `theme.json`.
    pub fn name(self) -> &'static str {
        match self {
            Variant::Dark => "dark",
            Variant::Light => "light",
        }
    }
}

impl fmt::Display for Variant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

macro_rules! colours {
    ($($variant:ident = $name:literal),* $(,)?) => {
        /// The colour tokens.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Colour {
            $($variant),*
        }

        impl Colour {
            /// Every colour token, in catalog order.
            pub const ALL: [Colour; [$($name),*].len()] = [$(Colour::$variant),*];

            /// The token's name in `theme.json`.
            pub fn name(self) -> &'static str {
                match self {
                    $(Colour::$variant => $name),*
                }
            }
        }
    };
}

colours! {
    // The window's background, behind the sidebar and around the pages.
    Ground = "ground",
    // Raised panels: menus, cards, sheets.
    Surface = "surface",
    Fill = "fill",
    FillHover = "fill-hover",
    FillActive = "fill-active",
    Hairline = "hairline",
    Text = "text",
    Text2 = "text-2",
    Text3 = "text-3",
    Text4 = "text-4",
    // Text of disabled controls only.
    TextOff = "text-off",
    Focus = "focus",
    Accent = "accent",
    Good = "good",
    Warn = "warn",
    Bad = "bad",
    Bar = "bar",
    TintBlue = "tint-blue",
    TintGreen = "tint-green",
    TintYellow = "tint-yellow",
    TintOrange = "tint-orange",
    TintRed = "tint-red",
    TintPink = "tint-pink",
    TintPurple = "tint-purple",
    TintGray = "tint-gray",
}

/// How much room the interface takes: text size and row heights.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Density {
    Compact,
    #[default]
    Regular,
    Spacious,
}

impl Density {
    /// Every density, from the smallest.
    pub const ALL: [Density; 3] = [Density::Compact, Density::Regular, Density::Spacious];

    /// The density's name in `theme.json`.
    pub fn name(self) -> &'static str {
        match self {
            Density::Compact => "compact",
            Density::Regular => "regular",
            Density::Spacious => "spacious",
        }
    }
}

/// The interface's typeface. A family that is not installed falls back to
/// `system-ui`; font files are never part of a theme.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Font {
    SystemUi,
    SansSerif,
    Serif,
    /// An installed family: 1 to [`MAX_FAMILY_CHARS`] letters, digits, spaces and `-`.
    Family(String),
}

/// The longest font family name a theme may give, in characters.
pub const MAX_FAMILY_CHARS: usize = 64;

impl Font {
    /// The font as `theme.json` writes it.
    pub fn name(&self) -> &str {
        match self {
            Font::SystemUi => "system-ui",
            Font::SansSerif => "sans-serif",
            Font::Serif => "serif",
            Font::Family(family) => family,
        }
    }
}

/// A cubic Bézier timing curve (`cubic-bezier(x1, y1, x2, y2)`): the browser's spring.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Curve(pub [f64; 4]);

impl Curve {
    /// The curve's progress at time `x` (0 to 1), as CSS computes `cubic-bezier()`:
    /// the curve's parameter for `x` is found by bisection, which converges for every
    /// curve whose x coordinates lie in 0 to 1 (x then grows with the parameter).
    pub fn y_at(self, x: f64) -> f64 {
        let [x1, y1, x2, y2] = self.0;
        let x = x.clamp(0.0, 1.0);
        let bezier = |p1: f64, p2: f64, t: f64| {
            let u = 1.0 - t;
            3.0 * u * u * t * p1 + 3.0 * u * t * t * p2 + t * t * t
        };
        let (mut low, mut high) = (0.0, 1.0);
        for _ in 0..60 {
            let mid = (low + high) / 2.0;
            if bezier(x1, x2, mid) < x {
                low = mid;
            } else {
                high = mid;
            }
        }
        bezier(y1, y2, (low + high) / 2.0)
    }
}

/// The range of the curve's x coordinates (CSS requires 0 to 1).
pub const CURVE_X: std::ops::RangeInclusive<f64> = 0.0..=1.0;
/// The range of the curve's y coordinates: enough for an overshoot of half the move.
pub const CURVE_Y: std::ops::RangeInclusive<f64> = -0.5..=1.5;

/// A token other than a colour, with its own type and range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Other {
    RadiusS,
    RadiusM,
    RadiusL,
    Density,
    GlassBlur,
    GlassOpacity,
    Shadow,
    MotionCurve,
    Font,
}

impl Other {
    /// Every token that is not a colour, in catalog order.
    pub const ALL: [Other; 9] = [
        Other::RadiusS,
        Other::RadiusM,
        Other::RadiusL,
        Other::Density,
        Other::GlassBlur,
        Other::GlassOpacity,
        Other::Shadow,
        Other::MotionCurve,
        Other::Font,
    ];

    /// The token's name in `theme.json`.
    pub fn name(self) -> &'static str {
        match self {
            Other::RadiusS => "radius-s",
            Other::RadiusM => "radius-m",
            Other::RadiusL => "radius-l",
            Other::Density => "density",
            Other::GlassBlur => "glass-blur",
            Other::GlassOpacity => "glass-opacity",
            Other::Shadow => "shadow",
            Other::MotionCurve => "motion-curve",
            Other::Font => "font",
        }
    }

    /// The range of a numeric token; `None` for the others.
    pub fn range(self) -> Option<std::ops::RangeInclusive<f64>> {
        match self {
            // In DIP.
            Other::RadiusS | Other::RadiusM | Other::RadiusL => Some(0.0..=24.0),
            Other::GlassBlur => Some(0.0..=40.0),
            Other::GlassOpacity => Some(0.6..=1.0),
            Other::Shadow => Some(0.0..=1.0),
            Other::Density | Other::MotionCurve | Other::Font => None,
        }
    }
}

/// Any token of the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Token {
    Colour(Colour),
    Other(Other),
}

impl Token {
    /// Every token, colours first, in catalog order.
    pub fn all() -> impl Iterator<Item = Token> {
        Colour::ALL
            .into_iter()
            .map(Token::Colour)
            .chain(Other::ALL.into_iter().map(Token::Other))
    }

    /// The token's name in `theme.json`.
    pub fn name(self) -> &'static str {
        match self {
            Token::Colour(c) => c.name(),
            Token::Other(o) => o.name(),
        }
    }

    /// The token called `name` exactly (names are lowercase; no other spelling is one).
    pub fn from_name(name: &str) -> Option<Token> {
        Token::all().find(|t| t.name() == name)
    }
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A token's value, of the token's type.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Colour(Rgba),
    /// A radius, a blur, an opacity or a shadow strength, within the token's range.
    Number(f64),
    Density(Density),
    Curve(Curve),
    Font(Font),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_names_are_unique_and_found_only_as_written() {
        let names: Vec<&str> = Token::all().map(Token::name).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len(), "a name is used twice");
        for token in Token::all() {
            assert_eq!(Token::from_name(token.name()), Some(token));
            assert_eq!(Token::from_name(&token.name().to_uppercase()), None);
            assert_eq!(Token::from_name(&format!(" {}", token.name())), None);
            if token.name().contains('-') {
                assert_eq!(Token::from_name(&token.name().replace('-', "_")), None);
            }
        }
    }

    #[test]
    fn curves_give_the_progress_css_gives() {
        // `linear` as a curve is the identity.
        let linear = Curve([0.0, 0.0, 1.0, 1.0]);
        for x in [0.0, 0.25, 0.5, 0.9, 1.0] {
            assert!((linear.y_at(x) - x).abs() < 1e-9, "{x}");
        }
        // A symmetric curve passes through its middle: for (0.42, 0, 0.58, 1) at t 0.5,
        // x = 3 * 0.25 * 0.5 * 0.42 + 3 * 0.5 * 0.25 * 0.58 + 0.125 = 0.5, y = 0.5.
        assert!((Curve([0.42, 0.0, 0.58, 1.0]).y_at(0.5) - 0.5).abs() < 1e-9);
        // Ends are fixed, and an overshooting spring passes 1 before settling: at t 0.75,
        // x = 3 * 0.0625 * 0.75 * 0.22 + 3 * 0.25 * 0.5625 * 0.36 + 0.4219 = 0.6047 and
        // y = 3 * 0.0625 * 0.75 * 1.18 + 3 * 0.25 * 0.5625 + 0.4219 = 1.0096.
        let spring = Curve([0.22, 1.18, 0.36, 1.0]);
        assert!(spring.y_at(0.0).abs() < 1e-9);
        assert!((spring.y_at(1.0) - 1.0).abs() < 1e-9);
        assert!(spring.y_at(0.6) > 1.0);
    }

    #[test]
    fn the_catalog_has_the_tokens_of_schema_1() {
        // A storage format: these names and this count change only with the schema.
        assert_eq!(Colour::ALL.len(), 25);
        assert_eq!(Token::all().count(), 34);
    }
}
