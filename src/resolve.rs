//! A resolved variant: every token with a value, from the layers the browser stacks.
//!
//! The layers are the built-in theme, then the chosen theme, then the user's overrides
//! (ADR 0029); each sets some tokens and leaves the rest to the layer below. The radius
//! tokens are the exception: a look without them keeps each element's own radius, since
//! the interface uses several radii and one scale cannot reproduce them all.

use crate::catalog::{Colour, Curve, Density, Font, Other, Token, Value, Variant};
use crate::colour::{Rgba, contrast};
use crate::tokens::Tokens;

/// Every token of one variant, resolved.
#[derive(Debug, Clone, PartialEq)]
pub struct Look {
    /// The variant the look belongs to; the rules depend on it.
    pub variant: Variant,
    pub(crate) colours: [Rgba; Colour::ALL.len()],
    /// `radius-s`, `radius-m` and `radius-l`; `None` keeps the elements' own radii.
    pub(crate) radius: [Option<f64>; 3],
    pub(crate) density: Density,
    pub(crate) glass_blur: f64,
    pub(crate) glass_opacity: f64,
    pub(crate) shadow: f64,
    pub(crate) curve: Curve,
    pub(crate) font: Font,
}

impl Look {
    /// The value of the colour token `colour`.
    pub fn colour(&self, colour: Colour) -> Rgba {
        self.colours[colour as usize]
    }

    /// This look with the values of `tokens` laid over it.
    pub fn with(mut self, tokens: &Tokens) -> Look {
        for (token, value) in tokens.iter() {
            self.set(token, value);
        }
        self
    }

    /// Sets one token. A value of another type than the token's is ignored: [`Tokens`]
    /// holds only values of the right type, so that cannot happen.
    fn set(&mut self, token: Token, value: &Value) {
        match (token, value) {
            (Token::Colour(c), Value::Colour(rgba)) => self.colours[c as usize] = *rgba,
            (Token::Other(Other::RadiusS), Value::Number(n)) => self.radius[0] = Some(*n),
            (Token::Other(Other::RadiusM), Value::Number(n)) => self.radius[1] = Some(*n),
            (Token::Other(Other::RadiusL), Value::Number(n)) => self.radius[2] = Some(*n),
            (Token::Other(Other::Density), Value::Density(d)) => self.density = *d,
            (Token::Other(Other::GlassBlur), Value::Number(n)) => self.glass_blur = *n,
            (Token::Other(Other::GlassOpacity), Value::Number(n)) => self.glass_opacity = *n,
            (Token::Other(Other::Shadow), Value::Number(n)) => self.shadow = *n,
            (Token::Other(Other::MotionCurve), Value::Curve(c)) => self.curve = *c,
            (Token::Other(Other::Font), Value::Font(f)) => self.font = f.clone(),
            _ => {}
        }
    }

    /// `radius-s`, `radius-m` and `radius-l`; `None` keeps the elements' own radii.
    pub fn radius(&self) -> [Option<f64>; 3] {
        self.radius
    }

    pub fn density(&self) -> Density {
        self.density
    }

    /// The glass's blur, in DIP.
    pub fn glass_blur(&self) -> f64 {
        self.glass_blur
    }

    /// The glass's opacity, 0.6 to 1.
    pub fn glass_opacity(&self) -> f64 {
        self.glass_opacity
    }

    /// The shadows' strength, 0 to 1.
    pub fn shadow(&self) -> f64 {
        self.shadow
    }

    /// The spring curve.
    pub fn curve(&self) -> Curve {
        self.curve
    }

    pub fn font(&self) -> &Font {
        &self.font
    }

    /// The colour of text on the accent (`--on-accent`): white where white has 4.5:1
    /// against the accent as it shows over `surface` (WCAG 1.4.3, body text), black
    /// otherwise. No theme sets it, so every accent a theme or the user may choose gets
    /// readable text: against any opaque colour, white or black has at least 4.58:1
    /// (the square root of 21, where both are equal).
    pub fn on_accent(&self) -> Rgba {
        const WHITE: Rgba = Rgba::rgb(0xff, 0xff, 0xff);
        const BLACK: Rgba = Rgba::rgb(0, 0, 0);
        let [r, g, b] = self
            .colour(Colour::Accent)
            .over(self.colour(Colour::Surface))
            .map(|c| c.round() as u8);
        if contrast(WHITE, Rgba::rgb(r, g, b)) >= 4.5 {
            WHITE
        } else {
            BLACK
        }
    }

    /// The value of `token`; `None` for a radius the look leaves to the elements.
    pub fn value(&self, token: Token) -> Option<Value> {
        Some(match token {
            Token::Colour(c) => Value::Colour(self.colour(c)),
            Token::Other(Other::RadiusS) => Value::Number(self.radius[0]?),
            Token::Other(Other::RadiusM) => Value::Number(self.radius[1]?),
            Token::Other(Other::RadiusL) => Value::Number(self.radius[2]?),
            Token::Other(Other::Density) => Value::Density(self.density),
            Token::Other(Other::GlassBlur) => Value::Number(self.glass_blur),
            Token::Other(Other::GlassOpacity) => Value::Number(self.glass_opacity),
            Token::Other(Other::Shadow) => Value::Number(self.shadow),
            Token::Other(Other::MotionCurve) => Value::Curve(self.curve),
            Token::Other(Other::Font) => Value::Font(self.font.clone()),
        })
    }

    /// The tokens whose value differs from `base`: what a theme file must hold to turn
    /// `base` into this look.
    pub fn difference(&self, base: &Look) -> Tokens {
        let mut tokens = Tokens::new();
        for token in Token::all() {
            let value = self.value(token);
            if value != base.value(token)
                && let Some(value) = value
            {
                // The value comes from a look, so it has the token's type and range.
                tokens.0.insert(token, value);
            }
        }
        tokens
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtin;

    #[test]
    fn later_layers_win_and_absent_tokens_keep_the_layer_below() {
        let base = builtin::default_look(Variant::Dark);
        let mut theme = Tokens::new();
        theme
            .set(
                Token::Colour(Colour::Surface),
                Value::Colour(Rgba::rgb(1, 2, 3)),
            )
            .unwrap();
        theme
            .set(
                Token::Colour(Colour::Accent),
                Value::Colour(Rgba::rgb(4, 5, 6)),
            )
            .unwrap();
        let mut overrides = Tokens::new();
        overrides
            .set(
                Token::Colour(Colour::Accent),
                Value::Colour(Rgba::rgb(7, 8, 9)),
            )
            .unwrap();
        overrides
            .set(Token::Other(Other::RadiusM), Value::Number(12.0))
            .unwrap();

        let look = base.clone().with(&theme).with(&overrides);
        assert_eq!(look.colour(Colour::Surface), Rgba::rgb(1, 2, 3));
        assert_eq!(look.colour(Colour::Accent), Rgba::rgb(7, 8, 9));
        assert_eq!(look.colour(Colour::Ground), Rgba::rgb(0x1c, 0x1c, 0x1e));
        assert_eq!(look.radius, [None, Some(12.0), None]);
        assert_eq!(look.density, base.density);
    }

    #[test]
    fn a_look_is_its_base_plus_its_difference() {
        let base = builtin::default_look(Variant::Light);
        let mut tokens = Tokens::new();
        tokens
            .set(
                Token::Colour(Colour::Text),
                Value::Colour(Rgba::rgb(9, 9, 9)),
            )
            .unwrap();
        tokens
            .set(Token::Other(Other::Shadow), Value::Number(0.25))
            .unwrap();
        tokens
            .set(Token::Other(Other::RadiusL), Value::Number(20.0))
            .unwrap();
        let look = base.clone().with(&tokens);
        assert_eq!(look.difference(&base), tokens);
        assert_eq!(base.clone().with(&look.difference(&base)), look);
        assert!(base.difference(&base).is_empty());
    }

    #[test]
    fn every_token_set_on_a_look_reads_back() {
        let base = builtin::default_look(Variant::Dark);
        for token in Token::all() {
            let value = match token {
                Token::Colour(_) => Value::Colour(Rgba::rgb(1, 2, 3)),
                Token::Other(Other::Density) => Value::Density(Density::Spacious),
                Token::Other(Other::MotionCurve) => Value::Curve(Curve([0.1, 0.2, 0.3, 0.4])),
                Token::Other(Other::Font) => Value::Font(Font::Serif),
                Token::Other(o) => Value::Number(*o.range().unwrap().start()),
            };
            let mut tokens = Tokens::new();
            tokens.set(token, value.clone()).unwrap();
            assert_eq!(
                base.clone().with(&tokens).value(token),
                Some(value),
                "{token}"
            );
        }
    }
}
