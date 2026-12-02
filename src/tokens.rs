//! A set of token values: one variant of a theme file, or the user's overrides.
//!
//! Every value is parsed into its token's type when read, so a set holds only values
//! that can be used. Reading refuses unknown tokens (names are exact: `Ground` is not
//! `ground`), a token given twice, `null`, values of the wrong type and values out of
//! range, and names what it refused.

use crate::catalog::{
    CURVE_X, CURVE_Y, Colour, Curve, Density, Font, MAX_FAMILY_CHARS, Other, Token, Value,
};
use crate::colour::Rgba;
use crate::quote;
use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;

/// Token values by token; tokens that are absent take the value of the layer below.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Tokens(pub(crate) BTreeMap<Token, Value>);

impl Tokens {
    /// No values.
    pub fn new() -> Self {
        Self::default()
    }

    /// The value of `token`, if the set has one.
    pub fn get(&self, token: Token) -> Option<&Value> {
        self.0.get(&token)
    }

    /// Sets `token` to `value`; `value` must be of the token's type.
    pub fn set(&mut self, token: Token, value: Value) -> Result<(), String> {
        check_type(token, &value)?;
        self.0.insert(token, value);
        Ok(())
    }

    /// Removes the value of `token`.
    pub fn remove(&mut self, token: Token) {
        self.0.remove(&token);
    }

    /// The values, in catalog order.
    pub fn iter(&self) -> impl Iterator<Item = (Token, &Value)> {
        self.0.iter().map(|(t, v)| (*t, v))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Parses one value of `token` from JSON, as a theme file writes it.
    pub fn parse_value(token: Token, json: &serde_json::Value) -> Result<Value, String> {
        parse_value(token, json).map_err(|e| format!("{token} {e}"))
    }

    /// The value of `token` as `theme.json` writes it.
    pub fn json_value(value: &Value) -> serde_json::Value {
        match value {
            Value::Colour(c) => serde_json::Value::String(c.to_string()),
            Value::Number(n) => serde_json::json!(n),
            Value::Density(d) => serde_json::Value::String(d.name().to_string()),
            Value::Curve(Curve(points)) => serde_json::json!(points),
            Value::Font(f) => serde_json::Value::String(f.name().to_string()),
        }
    }
}

fn check_type(token: Token, value: &Value) -> Result<(), String> {
    let fits = match (token, value) {
        (Token::Colour(_), Value::Colour(_)) => true,
        (Token::Other(Other::Density), Value::Density(_)) => true,
        (Token::Other(Other::MotionCurve), Value::Curve(_)) => true,
        (Token::Other(Other::Font), Value::Font(_)) => true,
        (Token::Other(o), Value::Number(n)) => o.range().is_some_and(|r| r.contains(n)),
        _ => false,
    };
    if fits {
        Ok(())
    } else {
        Err(format!("{token} cannot take {value:?}"))
    }
}

fn parse_value(token: Token, json: &serde_json::Value) -> Result<Value, String> {
    use serde_json::Value as J;
    match token {
        Token::Colour(_) => match json {
            J::String(text) => Rgba::parse(text)
                .map(Value::Colour)
                .map_err(|e| format!("{} {e}", quote(text))),
            _ => Err("must be a colour written \"#rrggbb\" or \"#rrggbbaa\"".to_string()),
        },
        Token::Other(Other::Density) => {
            let names = Density::ALL.map(Density::name).join(", ");
            match json {
                J::String(text) => Density::ALL
                    .into_iter()
                    .find(|d| d.name() == text)
                    .map(Value::Density)
                    .ok_or_else(|| format!("{} is not one of {names}", quote(text))),
                _ => Err(format!("must be one of {names}")),
            }
        }
        Token::Other(Other::MotionCurve) => {
            let points = match json {
                J::Array(items) if items.len() == 4 => {
                    items.iter().map(J::as_f64).collect::<Option<Vec<f64>>>()
                }
                _ => None,
            };
            let Some([x1, y1, x2, y2]) = points.and_then(|p| <[f64; 4]>::try_from(p).ok()) else {
                return Err("must be four numbers [x1, y1, x2, y2]".to_string());
            };
            if !CURVE_X.contains(&x1) || !CURVE_X.contains(&x2) {
                return Err(format!(
                    "x1 and x2 must be within {} to {}",
                    CURVE_X.start(),
                    CURVE_X.end()
                ));
            }
            if !CURVE_Y.contains(&y1) || !CURVE_Y.contains(&y2) {
                return Err(format!(
                    "y1 and y2 must be within {} to {}",
                    CURVE_Y.start(),
                    CURVE_Y.end()
                ));
            }
            Ok(Value::Curve(Curve([x1, y1, x2, y2])))
        }
        Token::Other(Other::Font) => match json {
            J::String(text) => parse_font(text)
                .map(Value::Font)
                .map_err(|e| format!("{} {e}", quote(text))),
            _ => Err("must be a font family name".to_string()),
        },
        Token::Other(other) => {
            let Some(range) = other.range() else {
                return Err("has no numeric range".to_string());
            };
            match json.as_f64() {
                Some(n) if range.contains(&n) => Ok(Value::Number(n)),
                Some(n) => Err(format!(
                    "is {n}, outside {} to {}",
                    range.start(),
                    range.end()
                )),
                None => Err(format!(
                    "must be a number from {} to {}",
                    range.start(),
                    range.end()
                )),
            }
        }
    }
}

/// `system-ui`, `sans-serif`, `serif`, or a family name of letters, digits, single
/// spaces between words and `-`. The family is written quoted into CSS, so none of
/// these characters can end the string or start another declaration.
fn parse_font(text: &str) -> Result<Font, String> {
    match text {
        "system-ui" => return Ok(Font::SystemUi),
        "sans-serif" => return Ok(Font::SansSerif),
        "serif" => return Ok(Font::Serif),
        _ => {}
    }
    let count = text.chars().count();
    if count == 0 || count > MAX_FAMILY_CHARS {
        return Err(format!("must be 1 to {MAX_FAMILY_CHARS} characters"));
    }
    if !text
        .chars()
        .all(|c| c.is_alphanumeric() || c == ' ' || c == '-')
    {
        return Err("may hold only letters, digits, spaces and -".to_string());
    }
    if text.starts_with(' ') || text.ends_with(' ') || text.contains("  ") {
        return Err("must not start or end with a space or hold two in a row".to_string());
    }
    Ok(Font::Family(text.to_string()))
}

impl Serialize for Tokens {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (token, value) in &self.0 {
            map.serialize_entry(token.name(), &Tokens::json_value(value))?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Tokens {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TokensVisitor;

        impl<'de> Visitor<'de> for TokensVisitor {
            type Value = Tokens;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of token values")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Tokens, A::Error> {
                let mut tokens = Tokens::new();
                while let Some(name) = map.next_key::<String>()? {
                    let json: serde_json::Value = map.next_value()?;
                    let token = Token::from_name(&name).ok_or_else(|| {
                        de::Error::custom(format!("unknown token {}", quote(&name)))
                    })?;
                    if tokens.0.contains_key(&token) {
                        return Err(de::Error::custom(format!(
                            "the token {token} is given twice"
                        )));
                    }
                    let value = Tokens::parse_value(token, &json).map_err(de::Error::custom)?;
                    tokens.0.insert(token, value);
                }
                Ok(tokens)
            }
        }

        deserializer.deserialize_map(TokensVisitor)
    }
}

/// The colour tokens of `tokens` that are set.
pub fn colours(tokens: &Tokens) -> impl Iterator<Item = (Colour, Rgba)> + '_ {
    tokens.iter().filter_map(|(t, v)| match (t, v) {
        (Token::Colour(c), Value::Colour(rgba)) => Some((c, *rgba)),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> Result<Tokens, String> {
        serde_json::from_str::<Tokens>(json).map_err(|e| e.to_string())
    }

    #[test]
    fn every_token_reads_a_value_of_its_type() {
        for token in Token::all() {
            let json = match token {
                Token::Colour(_) => r##""#102030""##.to_string(),
                Token::Other(Other::Density) => r#""compact""#.to_string(),
                Token::Other(Other::MotionCurve) => "[0.2, 1.1, 0.3, 1]".to_string(),
                Token::Other(Other::Font) => r#""Inter Variable""#.to_string(),
                Token::Other(o) => format!("{}", o.range().unwrap().end()),
            };
            let tokens = parse(&format!(r#"{{"{}": {json}}}"#, token.name())).unwrap();
            assert!(tokens.get(token).is_some(), "{token}");
            // It writes back as it was read.
            let back = serde_json::to_string(&tokens).unwrap();
            assert_eq!(parse(&back).unwrap(), tokens, "{token}");
        }
    }

    #[test]
    fn every_token_refuses_values_of_another_type() {
        for token in Token::all() {
            for json in [
                "null",
                "true",
                "{}",
                "[]",
                r#""""#,
                r##""#1""##,
                "-1",
                "1e400",
                r##"["#000000"]"##,
            ] {
                let text = format!(r#"{{"{}": {json}}}"#, token.name());
                // A number token accepts the numbers in its range only.
                if let (Token::Other(o), Ok(n)) = (token, json.parse::<f64>())
                    && o.range().is_some_and(|r| r.contains(&n))
                {
                    continue;
                }
                let error = parse(&text).expect_err(&text);
                assert!(
                    error.contains(token.name()) || error.contains("number"),
                    "{text}: {error}"
                );
            }
        }
    }

    #[test]
    fn unknown_tokens_odd_spellings_and_duplicates_are_refused() {
        for json in [
            r##"{"Ground": "#000000"}"##,
            r##"{"GROUND": "#000000"}"##,
            r##"{"ground ": "#000000"}"##,
            r##"{"text_2": "#000000"}"##,
            r##"{"background": "#000000"}"##,
            r##"{"--ground": "#000000"}"##,
            r##"{"": "#000000"}"##,
            r##"{"ground\u0000": "#000000"}"##,
        ] {
            let error = parse(json).expect_err(json);
            assert!(error.contains("unknown token"), "{json}: {error}");
        }
        let error = parse(r##"{"ground": "#000000", "ground": "#111111"}"##).unwrap_err();
        assert!(error.contains("given twice"), "{error}");
    }

    #[test]
    fn numbers_outside_their_range_are_refused_at_both_ends() {
        for other in Other::ALL {
            let Some(range) = other.range() else { continue };
            for n in [range.start() - 0.001, range.end() + 0.001] {
                let json = format!(r#"{{"{}": {n}}}"#, other.name());
                let error = parse(&json).expect_err(&json);
                assert!(error.contains("outside"), "{json}: {error}");
            }
            for n in [*range.start(), *range.end()] {
                assert!(parse(&format!(r#"{{"{}": {n}}}"#, other.name())).is_ok());
            }
            // Text that looks like a number is not one.
            assert!(parse(&format!(r#"{{"{}": "1"}}"#, other.name())).is_err());
        }
    }

    #[test]
    fn colours_must_be_hexadecimal() {
        for colour in [
            "white",
            "rgb(0,0,0)",
            "#fff",
            "var(--x)",
            "#1c1c1e; color: red",
            "hsl(0,0%,0%)",
        ] {
            let json = serde_json::json!({ "ground": colour }).to_string();
            let error = parse(&json).expect_err(&json);
            assert!(error.contains("ground"), "{error}");
        }
    }

    #[test]
    fn curves_are_four_bounded_numbers() {
        for json in [
            "[0.2, 1.1, 0.3]",
            "[0.2, 1.1, 0.3, 1, 0]",
            r#"[0.2, 1.1, 0.3, "1"]"#,
            "[-0.1, 0, 1, 1]",
            "[0, 0, 1.1, 1]",
            "[0, -0.6, 1, 1]",
            "[0, 0, 1, 1.6]",
            r#""cubic-bezier(0, 0, 1, 1)""#,
            r#""ease""#,
        ] {
            let text = format!(r#"{{"motion-curve": {json}}}"#);
            assert!(parse(&text).is_err(), "{text}");
        }
        assert!(parse(r#"{"motion-curve": [0, -0.5, 1, 1.5]}"#).is_ok());
    }

    #[test]
    fn fonts_are_generic_families_or_plain_names() {
        for name in [
            "system-ui",
            "sans-serif",
            "serif",
            "Inter Variable",
            "Source Sans 3",
            "Noto-Sans",
            "Ubuntu",
            "Schoolbook Ü",
        ] {
            let json = serde_json::json!({ "font": name }).to_string();
            assert!(parse(&json).is_ok(), "{name}");
        }
        let long = "a".repeat(MAX_FAMILY_CHARS + 1);
        for name in [
            "",
            " Inter",
            "Inter ",
            "Two  spaces",
            "Inter\"; color: red",
            "Inter, serif",
            "url(x)",
            "Inter'",
            "Inter\\",
            "Inter;",
            "a{b}",
            "Inter\u{202E}",
            "Inter\t",
            "Inter\n",
            &long,
            "System-UI",
        ] {
            let json = serde_json::json!({ "font": name }).to_string();
            if name == "System-UI" {
                // Not the generic family, but a valid family name.
                assert!(matches!(
                    parse(&json).unwrap().get(Token::Other(Other::Font)),
                    Some(Value::Font(Font::Family(_)))
                ));
                continue;
            }
            assert!(parse(&json).is_err(), "{name:?}");
        }
    }

    #[test]
    fn refused_text_is_quoted_safely_in_errors() {
        let error = parse(r##"{"ground": "#zz\u001b[31mred"}"##).unwrap_err();
        assert!(!error.contains('\u{1b}'), "{error}");
        let error = parse(&format!(r#"{{"{}": "x"}}"#, "y".repeat(500))).unwrap_err();
        assert!(error.len() < 200, "{error}");
    }

    #[test]
    fn values_of_the_wrong_type_cannot_be_set() {
        let mut tokens = Tokens::new();
        assert!(
            tokens
                .set(Token::Colour(Colour::Ground), Value::Number(1.0))
                .is_err()
        );
        assert!(
            tokens
                .set(Token::Other(Other::Shadow), Value::Number(2.0))
                .is_err()
        );
        assert!(
            tokens
                .set(Token::Other(Other::Shadow), Value::Number(0.5))
                .is_ok()
        );
    }
}
