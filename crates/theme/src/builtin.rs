//! The themes that ship with the browser, and the accent swatches the settings offer.
//!
//! The default theme is the bottom layer of every look, so it is code: it cannot fail
//! to parse and it sets every token. Its values are those of `ui/src/styles/tokens.css`
//! before themes existed, so the default look draws the interface as it was. The other
//! built-in themes are `theme.json` files read through the same parser and rules as any
//! other theme; a test proves they pass.

use crate::catalog::{Colour, Curve, Density, Font, Variant};
use crate::colour::Rgba;
use crate::layout::{Layout, LayoutError};
use crate::resolve::Look;
use crate::rules::Refusal;
use crate::theme::Theme;

/// The id of the default theme.
pub const DEFAULT_ID: &str = "builtin.default";
/// The default theme's name.
pub const DEFAULT_NAME: &str = "Default";

const fn hex(argb: u32) -> Rgba {
    let [a, r, g, b] = argb.to_be_bytes();
    Rgba { r, g, b, a }
}

/// Every colour of the default theme's `variant`, in [`Colour::ALL`] order. Opaque
/// colours are written `0xFFrrggbb`; the alphas are the CSS ones rounded as the UI's
/// style minifier rounds them (`rgba(255, 255, 255, 0.92)` is `#ffffffeb`).
const fn default_colours(variant: Variant) -> [Rgba; Colour::ALL.len()] {
    let tints = [
        hex(0xFF4F_7FD9),
        hex(0xFF4A_9A72),
        hex(0xFFC4_A13D),
        hex(0xFFC4_703D),
        hex(0xFFC9_524D),
        hex(0xFFC6_5377),
        hex(0xFF8A_63C9),
        hex(0xFF7D_838D),
    ];
    let main = match variant {
        Variant::Dark => [
            hex(0xFF1C_1C1E), // ground
            hex(0xFF27_272A), // surface
            hex(0x0FFF_FFFF), // fill
            hex(0x0FFF_FFFF), // fill-hover
            hex(0x1CFF_FFFF), // fill-active
            hex(0x12FF_FFFF), // hairline
            hex(0xEBFF_FFFF), // text
            hex(0xB8FF_FFFF), // text-2
            hex(0x99FF_FFFF), // text-3
            hex(0x80FF_FFFF), // text-4
            hex(0x52FF_FFFF), // text-off
            hex(0x4DFF_FFFF), // focus
            hex(0xFF4F_7FD9), // accent
            hex(0xFF6C_C597), // good
            hex(0xFFE6_B450), // warn
            hex(0xFFFF_7B72), // bad
            hex(0xFF6F_9BF0), // bar
        ],
        Variant::Light => [
            hex(0xFFE6_E4DF), // ground
            hex(0xFFF6_F5F2), // surface
            hex(0x0E00_0000), // fill
            hex(0x1100_0000), // fill-hover
            hex(0xFFF8_F7F4), // fill-active
            hex(0x1F00_0000), // hairline
            hex(0xE600_0000), // text
            hex(0xBD00_0000), // text-2
            hex(0xA300_0000), // text-3
            hex(0x9400_0000), // text-4
            hex(0x5700_0000), // text-off
            hex(0x5C00_0000), // focus
            hex(0xFF4F_7FD9), // accent
            hex(0xFF2F_8A5B), // good
            hex(0xFFA8_700A), // warn
            hex(0xFFC9_362C), // bad
            hex(0xFF3F_73D9), // bar
        ],
    };
    let mut all = [hex(0); Colour::ALL.len()];
    let mut i = 0;
    while i < main.len() {
        all[i] = main[i];
        i += 1;
    }
    while i < all.len() {
        all[i] = tints[i - main.len()];
        i += 1;
    }
    all
}

/// The default theme's `variant`: every token, the radii left to the elements.
pub fn default_look(variant: Variant) -> Look {
    Look {
        variant,
        colours: default_colours(variant),
        radius: [None; 3],
        density: Density::Regular,
        // `backdrop-filter: blur(18px)` and the glass colours' alphas in `tokens.css`.
        glass_blur: 18.0,
        glass_opacity: match variant {
            Variant::Dark => 0.72,
            Variant::Light => 0.78,
        },
        shadow: 1.0,
        // `--spring` in `tokens.css`.
        curve: Curve([0.2, 0.0, 0.0, 1.0]),
        // The family `fonts.css` declares.
        font: Font::Family("Inter Variable".to_string()),
    }
}

/// The theme files of the other built-in themes, in the order the settings show them.
const FILES: [&str; 4] = [
    include_str!("../themes/fjord.json"),
    include_str!("../themes/ember.json"),
    include_str!("../themes/moss.json"),
    include_str!("../themes/contrast.json"),
];

/// The id of the high contrast theme, which the browser uses in place of the chosen one
/// while the system asks for more contrast (`prefers-contrast: more`, forced colours).
pub const CONTRAST_ID: &str = "builtin.contrast";

/// The default theme as a [`Theme`]: no tokens of its own over the default looks.
pub fn default_theme() -> Theme {
    Theme {
        schema: crate::theme::SCHEMA,
        id: DEFAULT_ID.to_string(),
        name: DEFAULT_NAME.to_string(),
        dark: Some(crate::tokens::Tokens::new()),
        light: Some(crate::tokens::Tokens::new()),
        layout: None,
    }
}

/// The browser's own layout: the window as it was arranged before layouts existed. The
/// Default theme and every theme without a layout of its own use it, and so does the
/// browser in safe mode. It is read through the same checks as any layout; a test
/// proves it passes them, so an error here is a bug in this crate.
pub fn default_layout() -> Result<Layout, LayoutError> {
    Layout::parse(include_str!("../layouts/default.json"))
}

/// Every built-in theme, the default first. A built-in file that fails the checks is a
/// bug in this crate (a test reads them all); it is returned as an error so the
/// browser can say so and offer the others.
pub fn themes() -> Vec<Result<Theme, Refusal>> {
    std::iter::once(Ok(default_theme()))
        .chain(FILES.iter().map(|text| Theme::parse_builtin(text)))
        .collect()
}

/// An accent swatch of the settings: a name and its colour in each variant.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Accent {
    pub name: &'static str,
    pub dark: Rgba,
    pub light: Rgba,
}

impl Accent {
    /// The swatch's colour in `variant`.
    pub fn colour(self, variant: Variant) -> Rgba {
        match variant {
            Variant::Dark => self.dark,
            Variant::Light => self.light,
        }
    }
}

/// The accent swatches, with the colours of `appearance.css` before themes existed.
/// The light orange is darker than the dark one: `#d9822b` has only 2.67:1 against the
/// light surface (`#f6f5f2`), below the rule's 3:1; `#c87322` has 3.25:1.
pub const ACCENTS: [Accent; 6] = [
    Accent {
        name: "blue",
        dark: hex(0xFF4F_7FD9),
        light: hex(0xFF4F_7FD9),
    },
    Accent {
        name: "green",
        dark: hex(0xFF3F_9B6F),
        light: hex(0xFF3F_9B6F),
    },
    Accent {
        name: "purple",
        dark: hex(0xFF8A_63D2),
        light: hex(0xFF8A_63D2),
    },
    Accent {
        name: "orange",
        dark: hex(0xFFD9_822B),
        light: hex(0xFFC8_7322),
    },
    Accent {
        name: "pink",
        dark: hex(0xFFD2_5B8A),
        light: hex(0xFFD2_5B8A),
    },
    Accent {
        name: "graphite",
        dark: hex(0xFF8A_8F98),
        // A step darker in light, for 3:1 against the light surface (`#8a8f98` has 2.98:1).
        light: hex(0xFF85_8A93),
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{Token, Value};
    use crate::colour::contrast;
    use crate::rules::check_all;
    use crate::tokens::Tokens;

    #[test]
    fn the_high_contrast_theme_goes_beyond_the_rules() {
        let theme = themes()
            .into_iter()
            .map(|t| t.unwrap())
            .find(|t| t.id == CONTRAST_ID)
            .expect("the high contrast theme ships");
        let white = Rgba::rgb(0xff, 0xff, 0xff);
        for variant in Variant::ALL {
            let look = theme.look(variant);
            for ground in [Colour::Ground, Colour::Surface] {
                let ground = look.colour(ground);
                // Body and secondary text reach WCAG's enhanced contrast (1.4.6, 7:1),
                // the third and fourth levels its minimum for body text (4.5:1).
                for (text, min) in [
                    (Colour::Text, 7.0),
                    (Colour::Text2, 7.0),
                    (Colour::Text3, 4.5),
                    (Colour::Text4, 4.5),
                ] {
                    let ratio = contrast(look.colour(text), ground);
                    assert!(ratio >= min, "{variant} {} {ratio}", text.name());
                }
                // The focus ring and the verdicts stand out by 3:1 from both grounds.
                for signal in [
                    Colour::Focus,
                    Colour::Hairline,
                    Colour::Good,
                    Colour::Warn,
                    Colour::Bad,
                ] {
                    let ratio = contrast(look.colour(signal), ground);
                    assert!(ratio >= 3.0, "{variant} {} {ratio}", signal.name());
                }
            }
            // The interface writes white on the accent (`--on-accent`).
            let ratio = contrast(white, look.colour(Colour::Accent));
            assert!(ratio >= 4.5, "{variant} white on accent {ratio}");
        }
    }

    #[test]
    fn the_default_look_has_the_values_of_the_style_sheets() {
        // Golden values from `tokens.css` and `appearance.css`, converted by hand:
        // rgba(255, 255, 255, 0.92) -> 0.92 * 255 = 234.6 -> eb; 0.06 -> 15.3 -> 0f.
        let dark = default_look(Variant::Dark);
        assert_eq!(dark.colour(Colour::Ground).to_string(), "#1c1c1e");
        assert_eq!(dark.colour(Colour::Text).to_string(), "#ffffffeb");
        assert_eq!(dark.colour(Colour::Fill).to_string(), "#ffffff0f");
        assert_eq!(dark.colour(Colour::TextOff).to_string(), "#ffffff52");
        assert_eq!(dark.colour(Colour::TintGray).to_string(), "#7d838d");
        // rgba(0, 0, 0, 0.88) -> 224.4 -> e0; 0.55 -> 140.25 -> 8c.
        let light = default_look(Variant::Light);
        assert_eq!(light.colour(Colour::Ground).to_string(), "#e6e4df");
        assert_eq!(light.colour(Colour::Text).to_string(), "#000000e6");
        assert_eq!(light.colour(Colour::Text4).to_string(), "#00000094");
        assert_eq!(light.colour(Colour::Warn).to_string(), "#a8700a");
        assert_eq!(light.colour(Colour::TintBlue).to_string(), "#4f7fd9");
        assert_eq!(light.radius(), [None; 3]);
    }

    #[test]
    fn every_built_in_theme_passes_the_rules_with_every_accent() {
        let themes: Vec<Theme> = themes().into_iter().map(|t| t.unwrap()).collect();
        assert_eq!(themes.len(), 1 + FILES.len());
        for theme in &themes {
            assert!(theme.id.starts_with("builtin."));
            for variant in Variant::ALL {
                // Built-in themes give both variants, so none mixes with another's.
                assert!(theme.tokens(variant).is_some(), "{} {variant}", theme.id);
                let look = theme.look(variant);
                assert_eq!(check_all(&look), vec![], "{} {variant}", theme.id);
                for accent in ACCENTS {
                    let mut tokens = Tokens::new();
                    tokens
                        .set(
                            Token::Colour(Colour::Accent),
                            Value::Colour(accent.colour(variant)),
                        )
                        .unwrap();
                    assert_eq!(
                        check_all(&look.clone().with(&tokens)),
                        vec![],
                        "{} {variant} {}",
                        theme.id,
                        accent.name
                    );
                }
            }
        }
        let mut ids: Vec<&str> = themes.iter().map(|t| t.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), themes.len());
    }

    /// `accent` as it shows over `surface` in `look`, made opaque.
    fn shown_accent(look: &Look) -> Rgba {
        let [r, g, b] = look
            .colour(Colour::Accent)
            .over(look.colour(Colour::Surface))
            .map(|c| c.round() as u8);
        Rgba::rgb(r, g, b)
    }

    #[test]
    fn text_on_every_accent_has_body_text_contrast() {
        for theme in themes().into_iter().map(|t| t.unwrap()) {
            for variant in Variant::ALL {
                let own = theme.look(variant);
                let swatches = ACCENTS.map(|accent| {
                    let mut tokens = Tokens::new();
                    tokens
                        .set(
                            Token::Colour(Colour::Accent),
                            Value::Colour(accent.colour(variant)),
                        )
                        .unwrap();
                    (accent.name, own.clone().with(&tokens))
                });
                for (name, look) in [("own", own.clone())].into_iter().chain(swatches) {
                    // WCAG 1.4.3: 4.5:1 for body text; link hints are small text.
                    let ratio = contrast(look.on_accent(), shown_accent(&look));
                    assert!(
                        ratio >= 4.5,
                        "{} {variant} {name}: {} on {} is {ratio:.2}:1",
                        theme.id,
                        look.on_accent(),
                        shown_accent(&look)
                    );
                }
            }
        }
    }

    #[test]
    fn text_on_the_accent_is_white_where_white_is_readable() {
        let white = Rgba::rgb(0xff, 0xff, 0xff);
        let black = Rgba::rgb(0, 0, 0);
        // Worked out by hand with WCAG's formulas: `#4f7fd9` has a relative luminance
        // of 0.218, so white on it is 1.05 / 0.268 = 3.9:1 and black 0.268 / 0.05 = 5.4:1.
        assert_eq!(default_look(Variant::Dark).on_accent(), black);
        // `#d9822b` (orange in dark): luminance 0.31, white 2.9:1, black 7.2:1.
        let mut orange = Tokens::new();
        orange
            .set(
                Token::Colour(Colour::Accent),
                Value::Colour(Rgba::rgb(0xd9, 0x82, 0x2b)),
            )
            .unwrap();
        assert_eq!(default_look(Variant::Dark).with(&orange).on_accent(), black);
        // `#1f4fa8`: luminance 0.087, white 1.05 / 0.137 = 7.7:1.
        let mut navy = Tokens::new();
        navy.set(
            Token::Colour(Colour::Accent),
            Value::Colour(Rgba::rgb(0x1f, 0x4f, 0xa8)),
        )
        .unwrap();
        assert_eq!(default_look(Variant::Light).with(&navy).on_accent(), white);
        // High contrast keeps white on its accent in both variants.
        let contrast_theme = themes()
            .into_iter()
            .map(|t| t.unwrap())
            .find(|t| t.id == CONTRAST_ID)
            .expect("the high contrast theme ships");
        for variant in Variant::ALL {
            assert_eq!(contrast_theme.look(variant).on_accent(), white, "{variant}");
        }
    }

    #[test]
    fn accent_names_are_unique() {
        for (i, a) in ACCENTS.iter().enumerate() {
            assert!(
                ACCENTS[i + 1..].iter().all(|b| b.name != a.name),
                "{}",
                a.name
            );
        }
    }
}
