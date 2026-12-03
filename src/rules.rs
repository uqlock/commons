//! The rules every resolved look must pass, and the refusal that names what failed.
//!
//! The browser's warnings rely on colour: the lock and shield verdicts, the prompt sheet
//! and the hold-to-confirm sheet use `bad`, `warn` and `good`, and every label uses the
//! text tokens. A look that made them unreadable or swapped their meaning would let a
//! theme hide a warning, so the rules refuse it; they never move a colour to make it
//! pass, because the author must see what was refused rather than get another theme.
//!
//! Contrast follows WCAG 2.2 (relative luminance, contrast ratio). Colours with alpha
//! are measured as they show, composited over the background they are measured against.
//! `text-off` colours only disabled controls, which WCAG 1.4.3 exempts from contrast
//! minimums; it must still be visible (1.5:1).

use crate::catalog::{Colour, Token, Variant};
use crate::colour::{contrast, hue_saturation, luminance};
use crate::resolve::Look;
use std::fmt;

/// Why a theme, an override or a theme file was refused.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    /// The variant whose tokens were refused, when one was.
    pub variant: Option<Variant>,
    /// The token that failed, when one did.
    pub token: Option<Token>,
    /// The rule or the parse error, in words.
    pub message: String,
}

impl Refusal {
    pub(crate) fn new(
        variant: Option<Variant>,
        token: Option<Token>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            variant,
            token,
            message: message.into(),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(variant) = self.variant {
            write!(f, "{variant}: ")?;
        }
        if let Some(token) = self.token {
            write!(f, "{token} ")?;
        }
        f.write_str(&self.message)
    }
}

/// The largest relative luminance of `ground` and `surface` in a dark look, and the
/// smallest in a light one. The interface draws hover and pressed states as white
/// overlays in the dark variant and black ones in the light variant (`tokens.css`), so a
/// light ground in the dark variant would make them invisible. 0.18 is the luminance of
/// a mid grey (#767676 is 0.18); 0.4 is that of #aaaaaa.
pub const DARK_MAX_LUMINANCE: f64 = 0.18;
/// See [`DARK_MAX_LUMINANCE`].
pub const LIGHT_MIN_LUMINANCE: f64 = 0.4;

/// Minimum contrast of each text token against `ground` and `surface`: 4.5:1 for body
/// text (WCAG 1.4.3), 3:1 for secondary text, 1.5:1 for disabled controls.
pub const TEXT_CONTRAST: [(Colour, f64); 5] = [
    (Colour::Text, 4.5),
    (Colour::Text2, 4.5),
    (Colour::Text3, 3.0),
    (Colour::Text4, 3.0),
    (Colour::TextOff, 1.5),
];

/// Colours that mark state and must stand out from `surface` by 3:1 (WCAG 1.4.11,
/// non-text contrast): the accent, the verdicts and the progress bar. The verdicts are
/// shown on cards and sheets, which are `surface`.
pub const SIGNAL_COLOURS: [Colour; 5] = [
    Colour::Accent,
    Colour::Good,
    Colour::Warn,
    Colour::Bad,
    Colour::Bar,
];
/// See [`SIGNAL_COLOURS`].
pub const SIGNAL_CONTRAST: f64 = 3.0;

/// Hue ranges, in degrees, that keep the verdicts' meaning: `bad` red, `warn` amber,
/// `good` green. A range whose start exceeds its end wraps round 360 (red does). The
/// colour is measured as it shows over `surface`.
pub const HUES: [(Colour, f64, f64, &str); 3] = [
    (Colour::Bad, 345.0, 20.0, "red"),
    (Colour::Warn, 25.0, 55.0, "amber"),
    (Colour::Good, 85.0, 170.0, "green"),
];
/// The verdicts' minimum HSL saturation: below it a hue is a grey that reads as none.
pub const MIN_SATURATION: f64 = 0.3;

/// The first rule `look` breaks, in the order of [`check_all`].
pub fn check(look: &Look) -> Result<(), Refusal> {
    match check_all(look).into_iter().next() {
        Some(refusal) => Err(refusal),
        None => Ok(()),
    }
}

/// Every rule `look` breaks: opaque grounds, the variant's polarity, text contrast,
/// signal contrast, then the verdicts' hues.
pub fn check_all(look: &Look) -> Vec<Refusal> {
    let variant = look.variant;
    let mut refusals = Vec::new();
    let mut refuse = |colour: Colour, message: String| {
        refusals.push(Refusal::new(
            Some(variant),
            Some(Token::Colour(colour)),
            message,
        ));
    };
    let grounds = [Colour::Ground, Colour::Surface];

    for colour in grounds {
        if !look.colour(colour).is_opaque() {
            refuse(
                colour,
                "must be opaque: written #rrggbb or with alpha ff".to_string(),
            );
        }
    }
    for colour in grounds {
        let l = luminance(look.colour(colour).over(look.colour(colour)));
        match variant {
            Variant::Dark if l > DARK_MAX_LUMINANCE => refuse(
                colour,
                format!(
                    "is too light for a dark theme: luminance {}, at most {DARK_MAX_LUMINANCE}",
                    two(l)
                ),
            ),
            Variant::Light if l < LIGHT_MIN_LUMINANCE => refuse(
                colour,
                format!(
                    "is too dark for a light theme: luminance {}, at least {LIGHT_MIN_LUMINANCE}",
                    two(l)
                ),
            ),
            _ => {}
        }
    }
    // Contrast against a translucent ground would depend on what lies under the window.
    let opaque_grounds = || grounds.into_iter().filter(|g| look.colour(*g).is_opaque());

    for (colour, minimum) in TEXT_CONTRAST {
        for ground in opaque_grounds() {
            let ratio = contrast(look.colour(colour), look.colour(ground));
            if ratio < minimum {
                refuse(colour, contrast_message(ratio, ground, minimum));
            }
        }
    }
    let surface = look.colour(Colour::Surface);
    if surface.is_opaque() {
        for colour in SIGNAL_COLOURS {
            let ratio = contrast(look.colour(colour), surface);
            if ratio < SIGNAL_CONTRAST {
                refuse(
                    colour,
                    contrast_message(ratio, Colour::Surface, SIGNAL_CONTRAST),
                );
            }
        }
        for (colour, from, to, meaning) in HUES {
            let (hue, saturation) = hue_saturation(look.colour(colour).over(surface));
            let inside = if from <= to {
                (from..=to).contains(&hue)
            } else {
                hue >= from || hue <= to
            };
            if !inside || saturation < MIN_SATURATION {
                refuse(
                    colour,
                    format!(
                        "must be {meaning}: hue {from}° to {to}° with saturation at least {}%, but it has hue {}° and saturation {}%",
                        MIN_SATURATION * 100.0,
                        hue.floor(),
                        (saturation * 100.0).floor()
                    ),
                );
            }
        }
    }
    refusals
}

fn contrast_message(ratio: f64, ground: Colour, minimum: f64) -> String {
    format!(
        "has a contrast of {}:1 against {}, below the {minimum}:1 required",
        two(ratio),
        ground.name()
    )
}

/// `n` with two decimals, cut rather than rounded, so a value just under a limit never
/// prints as the limit itself.
fn two(n: f64) -> String {
    format!("{:.2}", (n * 100.0).floor() / 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtin::default_look;
    use crate::catalog::Value;
    use crate::colour::Rgba;
    use crate::tokens::Tokens;

    fn with(variant: Variant, colour: Colour, rgba: Rgba) -> Look {
        let mut tokens = Tokens::new();
        tokens
            .set(Token::Colour(colour), Value::Colour(rgba))
            .unwrap();
        default_look(variant).with(&tokens)
    }

    fn refused(look: &Look) -> Vec<(Colour, String)> {
        check_all(look)
            .into_iter()
            .map(|r| match r.token {
                Some(Token::Colour(c)) => (c, r.message),
                other => panic!("refusal without a colour: {other:?}"),
            })
            .collect()
    }

    #[test]
    fn the_built_in_looks_pass_every_rule() {
        for variant in Variant::ALL {
            assert_eq!(check_all(&default_look(variant)), vec![], "{variant}");
        }
    }

    #[test]
    fn every_text_token_is_refused_when_it_matches_the_ground() {
        // A text colour equal to the ground has 1:1 against it, below every minimum.
        for variant in Variant::ALL {
            let ground = default_look(variant).colour(Colour::Ground);
            for (colour, minimum) in TEXT_CONTRAST {
                let look = with(variant, colour, ground);
                let refusals = refused(&look);
                assert!(
                    refusals.iter().any(|(c, m)| *c == colour
                        && m.contains("1.00:1 against ground")
                        && m.contains(&format!("{minimum}:1"))),
                    "{variant} {colour:?}: {refusals:?}"
                );
            }
        }
    }

    #[test]
    fn text_contrast_limits_are_exact() {
        // Over the dark ground #1c1c1e (luminance 0.011711, computed in colour.rs), a
        // grey g passes 4.5:1 when (L(g) + 0.05) / 0.061711 >= 4.5, i.e. L(g) >= 0.22770.
        // #848484: 132/255 = 0.517647 -> ((0.517647 + 0.055) / 1.055)^2.4 = 0.230740,
        // ratio 4.5493. #828282: 130/255 = 0.509804 -> 0.223228, ratio 4.4275.
        let pass = with(Variant::Dark, Colour::Text, Rgba::rgb(0x84, 0x84, 0x84));
        assert!(
            !refused(&pass)
                .iter()
                .any(|(c, m)| *c == Colour::Text && m.contains("ground"))
        );
        let fail = with(Variant::Dark, Colour::Text, Rgba::rgb(0x82, 0x82, 0x82));
        let messages = refused(&fail);
        assert!(
            messages.contains(&(
                Colour::Text,
                "has a contrast of 4.42:1 against ground, below the 4.5:1 required".to_string()
            )),
            "{messages:?}"
        );
    }

    #[test]
    fn every_signal_colour_needs_contrast_against_the_surface() {
        for variant in Variant::ALL {
            let surface = default_look(variant).colour(Colour::Surface);
            for colour in SIGNAL_COLOURS {
                let refusals = refused(&with(variant, colour, surface));
                assert!(
                    refusals
                        .iter()
                        .any(|(c, m)| *c == colour && m.contains("1.00:1 against surface")),
                    "{variant} {colour:?}: {refusals:?}"
                );
            }
        }
    }

    #[test]
    fn verdicts_cannot_swap_their_meaning() {
        // Each verdict given another verdict's built-in colour leaves its hue range.
        let dark = default_look(Variant::Dark);
        let swaps = [
            (Colour::Bad, Colour::Good),
            (Colour::Good, Colour::Bad),
            (Colour::Warn, Colour::Good),
            (Colour::Good, Colour::Warn),
            (Colour::Bad, Colour::Warn),
        ];
        for (colour, from) in swaps {
            let refusals = refused(&with(Variant::Dark, colour, dark.colour(from)));
            assert!(
                refusals
                    .iter()
                    .any(|(c, m)| *c == colour && m.starts_with("must be")),
                "{colour:?}: {refusals:?}"
            );
        }
        // A grey bad has hue 0 but no saturation: refused.
        let grey = refused(&with(
            Variant::Dark,
            Colour::Bad,
            Rgba::rgb(0xa0, 0xa0, 0xa0),
        ));
        assert!(
            grey.iter()
                .any(|(c, m)| *c == Colour::Bad && m.contains("saturation 0%")),
            "{grey:?}"
        );
    }

    #[test]
    fn the_red_range_wraps_round_360_degrees() {
        // #ff6680: max r, delta (255 - 102) = 153; hue 60 * ((102 - 128) / 153 mod 6) =
        // 60 * 5.830 = 349.8, inside 345 to 20. #ff8066: 60 * (128 - 102) / 153 = 10.2.
        for rgb in [Rgba::rgb(0xff, 0x66, 0x80), Rgba::rgb(0xff, 0x80, 0x66)] {
            let refusals = refused(&with(Variant::Dark, Colour::Bad, rgb));
            assert!(
                !refusals.iter().any(|(c, _)| *c == Colour::Bad),
                "{rgb}: {refusals:?}"
            );
        }
        // #ff66b3: 60 * ((102 - 179) / 153 mod 6) = 60 * 5.497 = 329.8, outside.
        let refusals = refused(&with(
            Variant::Dark,
            Colour::Bad,
            Rgba::rgb(0xff, 0x66, 0xb3),
        ));
        assert!(
            refusals
                .iter()
                .any(|(c, m)| *c == Colour::Bad && m.contains("hue 329°")),
            "{refusals:?}"
        );
    }

    #[test]
    fn grounds_must_be_opaque_and_of_the_variants_polarity() {
        let clear = refused(&with(
            Variant::Dark,
            Colour::Surface,
            Rgba {
                r: 0x27,
                g: 0x27,
                b: 0x2a,
                a: 0xf0,
            },
        ));
        assert!(
            clear
                .iter()
                .any(|(c, m)| *c == Colour::Surface && m.starts_with("must be opaque")),
            "{clear:?}"
        );
        // #aaaaaa has luminance 0.402 (170/255 = 0.6667 -> 0.4020): too light for dark,
        // and just light enough for light.
        let light_in_dark = refused(&with(
            Variant::Dark,
            Colour::Ground,
            Rgba::rgb(0xaa, 0xaa, 0xaa),
        ));
        assert!(
            light_in_dark.iter().any(|(c, m)| *c == Colour::Ground
                && m == "is too light for a dark theme: luminance 0.40, at most 0.18"),
            "{light_in_dark:?}"
        );
        let dark_in_light = refused(&with(
            Variant::Light,
            Colour::Ground,
            Rgba::rgb(0x1c, 0x1c, 0x1e),
        ));
        assert!(
            dark_in_light.iter().any(|(c, m)| *c == Colour::Ground
                && m.starts_with("is too dark for a light theme: luminance 0.01")),
            "{dark_in_light:?}"
        );
    }

    #[test]
    fn refusals_name_the_variant_the_token_and_the_rule() {
        let look = with(Variant::Light, Colour::Text2, Rgba::rgb(0xe6, 0xe4, 0xdf));
        let first = check(&look).unwrap_err();
        assert_eq!(
            first.to_string(),
            "light: text-2 has a contrast of 1.00:1 against ground, below the 4.5:1 required"
        );
    }

    #[test]
    fn numbers_are_cut_not_rounded() {
        assert_eq!(two(2.999), "2.99");
        assert_eq!(two(4.5), "4.50");
    }
}
