//! The `theme.json` file: an id, a name, one or both variants and optionally a layout.
//!
//! ```json
//! { "schema": 1, "id": "org.example.dusk", "name": "Dusk",
//!   "dark": { "ground": "#16161d", "accent": "#7f8cff" } }
//! ```
//!
//! A variant the file leaves out is the built-in one, and so is the layout. A file is
//! accepted only whole: its syntax, every value, the rules on each variant it gives,
//! resolved over the built-in theme, and the layout's rules in every combination of
//! the settings it reads (`layout`).

use crate::builtin::default_look;
use crate::catalog::Variant;
use crate::layout::{Layout, LayoutNode, refuse_arrays};
use crate::quote;
use crate::resolve::Look;
use crate::rules::{Refusal, check};
use crate::tokens::Tokens;
use serde::{Deserialize, Deserializer, Serialize};
use unicode_normalization::is_nfc;

/// The `schema` this code reads and writes.
pub const SCHEMA: u64 = 1;

/// The largest `theme.json` read, in bytes: every token of both variants written out
/// takes about 2 KiB, so anything near this size is not a theme.
pub const MAX_FILE_BYTES: usize = 64 * 1024;

/// The longest theme name, in characters.
pub const MAX_NAME_CHARS: usize = 48;

/// The byte lengths a theme id may have.
pub const ID_LEN: std::ops::RangeInclusive<usize> = 3..=128;

/// The id prefix of the themes that ship with the browser; no file may use it, so a
/// file cannot pass itself off as one of them.
pub const BUILTIN_PREFIX: &str = "builtin.";

/// A theme that passed every check.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Theme {
    pub schema: u64,
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dark: Option<Tokens>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub light: Option<Tokens>,
    /// How the theme arranges the window; without one, the browser's own layout
    /// (`builtin::default_layout`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layout: Option<Layout>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[expect(
        dead_code,
        reason = "checked before the strict parse, which only refuses it twice"
    )]
    schema: u64,
    id: String,
    name: String,
    #[serde(default, deserialize_with = "present")]
    dark: Option<Tokens>,
    #[serde(default, deserialize_with = "present")]
    light: Option<Tokens>,
    #[serde(default, deserialize_with = "present")]
    layout: Option<LayoutNode>,
}

/// A field that is written must have a value: `null` is refused rather than read as
/// absent, so a file means one thing.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

impl Theme {
    /// Reads a `theme.json` from outside the browser: a user's import or a package.
    /// Refuses ids starting with [`BUILTIN_PREFIX`].
    pub fn parse(text: &str) -> Result<Theme, Refusal> {
        let theme = Self::parse_unchecked_id(text)?;
        if theme.id.starts_with(BUILTIN_PREFIX) {
            return Err(Refusal::new(
                None,
                None,
                format!(
                    "id {} is reserved for the browser's own themes",
                    quote(&theme.id)
                ),
            ));
        }
        Ok(theme)
    }

    /// Reads a built-in theme's file, whose id starts with [`BUILTIN_PREFIX`].
    pub(crate) fn parse_builtin(text: &str) -> Result<Theme, Refusal> {
        let theme = Self::parse_unchecked_id(text)?;
        if !theme.id.starts_with(BUILTIN_PREFIX) {
            return Err(Refusal::new(
                None,
                None,
                format!("built-in id {} lacks {BUILTIN_PREFIX}", quote(&theme.id)),
            ));
        }
        Ok(theme)
    }

    fn parse_unchecked_id(text: &str) -> Result<Theme, Refusal> {
        let refuse = |message: String| Refusal::new(None, None, message);
        if text.len() > MAX_FILE_BYTES {
            return Err(refuse(format!(
                "the file is larger than {MAX_FILE_BYTES} bytes"
            )));
        }
        // The schema decides how the rest is read, so it is checked first: a file of a
        // later schema is refused as such, not for the tokens this code does not know.
        let loose: serde_json::Value =
            serde_json::from_str(text).map_err(|e| refuse(format!("is not JSON: {e}")))?;
        let schema = match loose.get("schema") {
            Some(serde_json::Value::Number(n)) if n.as_u64() == Some(SCHEMA) => SCHEMA,
            Some(serde_json::Value::Number(n)) => {
                return Err(refuse(format!(
                    "schema {} is not supported; this browser reads schema {SCHEMA}",
                    quote(&n.to_string())
                )));
            }
            Some(_) => return Err(refuse("schema must be a number".to_string())),
            None => return Err(refuse("schema is missing".to_string())),
        };
        if let Some(layout) = loose.get("layout") {
            refuse_arrays(layout).map_err(|e| refuse(e.to_string()))?;
        }
        let file: File = serde_json::from_str(text).map_err(|e| refuse(e.to_string()))?;
        check_id(&file.id).map_err(|e| refuse(format!("id {} {e}", quote(&file.id))))?;
        check_name(&file.name).map_err(|e| refuse(format!("name {} {e}", quote(&file.name))))?;
        if file.dark.is_none() && file.light.is_none() {
            return Err(refuse(
                "gives neither a dark nor a light variant".to_string(),
            ));
        }
        let layout = match file.layout {
            Some(root) => Some(Layout::check(root).map_err(|e| refuse(e.to_string()))?),
            None => None,
        };
        let theme = Theme {
            schema,
            id: file.id,
            name: file.name,
            dark: file.dark,
            light: file.light,
            layout,
        };
        for variant in Variant::ALL {
            check(&theme.look(variant))?;
        }
        Ok(theme)
    }

    /// The tokens the theme gives for `variant`, if it gives that variant.
    pub fn tokens(&self, variant: Variant) -> Option<&Tokens> {
        match variant {
            Variant::Dark => self.dark.as_ref(),
            Variant::Light => self.light.as_ref(),
        }
    }

    /// The theme's `variant` resolved over the built-in theme.
    pub fn look(&self, variant: Variant) -> Look {
        let base = default_look(variant);
        match self.tokens(variant) {
            Some(tokens) => base.with(tokens),
            None => base,
        }
    }

    /// The theme as `theme.json`, indented, with the schema first.
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self)
            .map_err(|e| format!("cannot write the theme {}: {e}", quote(&self.id)))
    }
}

/// A reverse-DNS name, as plugin package ids (`org.example.dusk`): two or more labels
/// of lowercase ASCII letters, digits and `-`, no label starting or ending with `-`.
fn check_id(id: &str) -> Result<(), String> {
    if !ID_LEN.contains(&id.len()) {
        return Err(format!(
            "is not {} to {} bytes long",
            ID_LEN.start(),
            ID_LEN.end()
        ));
    }
    let labels: Vec<&str> = id.split('.').collect();
    if labels.len() < 2 {
        return Err("is not a reverse-DNS name of at least two labels".to_string());
    }
    for label in labels {
        if label.is_empty() {
            return Err("has an empty label".to_string());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("has characters other than lowercase a-z, 0-9, - and .".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("has a label that starts or ends with -".to_string());
        }
    }
    Ok(())
}

/// Plain text shown in the settings: 1 to [`MAX_NAME_CHARS`] characters, no control,
/// bidirectional or invisible characters, no white space at either end, in Unicode
/// Normalization Form C. The same rules as plugin packages' names (`package::text`).
fn check_name(name: &str) -> Result<(), String> {
    let count = name.chars().count();
    if count == 0 {
        return Err("is empty".to_string());
    }
    if count > MAX_NAME_CHARS {
        return Err(format!("is longer than {MAX_NAME_CHARS} characters"));
    }
    if let Some(c) = name.chars().find(|c| is_refused(*c)) {
        return Err(format!(
            "contains the control, formatting or invisible character U+{:04X}",
            c as u32
        ));
    }
    if name.starts_with(char::is_whitespace) || name.ends_with(char::is_whitespace) {
        return Err("starts or ends with white space".to_string());
    }
    if !is_nfc(name) {
        return Err("is not in Unicode Normalization Form C".to_string());
    }
    Ok(())
}

/// Characters refused in a name besides the C0 and C1 controls: bidirectional
/// formatting, zero-width and other invisible characters, and characters without an
/// agreed glyph. A copy of `package::text::is_refused`, which is private to that crate;
/// keep the two lists the same.
fn is_refused(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{10FFFF}'
            | '\u{FDD0}'..='\u{FDEF}')
        || (c as u32) & 0xFFFE == 0xFFFE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{Colour, Token};
    use crate::colour::Rgba;

    const MINIMAL: &str = r##"{"schema": 1, "id": "org.example.dusk", "name": "Dusk", "dark": {"accent": "#7f8cff"}}"##;

    fn error(text: &str) -> String {
        Theme::parse(text).unwrap_err().to_string()
    }

    #[test]
    fn a_minimal_theme_resolves_over_the_built_in_one() {
        let theme = Theme::parse(MINIMAL).unwrap();
        assert_eq!(theme.name, "Dusk");
        let dark = theme.look(Variant::Dark);
        assert_eq!(dark.colour(Colour::Accent), Rgba::rgb(0x7f, 0x8c, 0xff));
        assert_eq!(
            dark.colour(Colour::Ground),
            default_look(Variant::Dark).colour(Colour::Ground)
        );
        // The variant it leaves out is the built-in one.
        assert_eq!(theme.look(Variant::Light), default_look(Variant::Light));
    }

    #[test]
    fn a_theme_writes_back_to_the_same_theme() {
        let text = r##"{"schema": 1, "id": "org.example.all", "name": "Everything",
            "dark": {"ground": "#101014", "radius-m": 12, "density": "compact", "motion-curve": [0.3, 1.2, 0.4, 1], "font": "serif", "glass-blur": 0},
            "light": {"text": "#000000e0", "shadow": 0.5, "glass-opacity": 1}}"##;
        let theme = Theme::parse(text).unwrap();
        let json = theme.to_json().unwrap();
        assert!(
            json.trim_start().starts_with("{\n  \"schema\": 1,"),
            "{json}"
        );
        assert_eq!(Theme::parse(&json).unwrap(), theme);
    }

    /// A theme file around `layout`, written as text so repeated fields survive.
    fn with_layout(layout: &str) -> String {
        format!(
            r##"{{"schema": 1, "id": "org.example.dusk", "name": "Dusk", "dark": {{}}, "layout": {layout}}}"##
        )
    }

    #[test]
    fn a_theme_may_carry_a_layout_checked_like_any_other() {
        let browser = include_str!("../layouts/default.json");
        let theme = Theme::parse(&with_layout(browser)).unwrap();
        assert_eq!(
            theme.layout.as_ref().map(Layout::root),
            Some(crate::builtin::default_layout().unwrap().root())
        );
        // Written back with its layout.
        assert_eq!(Theme::parse(&theme.to_json().unwrap()).unwrap(), theme);
        // A theme without one leaves the window to the browser's layout.
        assert_eq!(Theme::parse(MINIMAL).unwrap().layout, None);
        // A layout breaking a rule refuses the theme whole, saying why and in which
        // combination of the settings it reads (the first one checked).
        let no_address = browser.replace(r#"{ "kind": "omnibox" }"#, r#"{ "kind": "spacer" }"#);
        assert_ne!(no_address, browser);
        assert_eq!(
            error(&with_layout(&no_address)),
            "layout with address_bar \"sidebar\", sidebar_side \"left\", compact false, \
             dock_side \"right\": has no omnibox: the address field with its lock must always \
             be shown"
        );
        // `null`, an array and a repeated field.
        assert!(error(&with_layout("null")).contains("invalid type: null"));
        assert_eq!(
            error(&with_layout(r#"["window", []]"#)),
            "layout: has an array where an object or a value belongs; only children is a list"
        );
        let repeated = browser.replacen(r#""height": 40,"#, r#""height": 40, "height": 64,"#, 1);
        assert_ne!(repeated, browser);
        assert!(error(&with_layout(&repeated)).contains("duplicate field `height`"));
        let twice = format!(
            r##"{{"schema": 1, "id": "org.example.dusk", "name": "Dusk", "dark": {{}}, "layout": {browser}, "layout": {browser}}}"##
        );
        assert!(error(&twice).contains("duplicate field `layout`"));
    }

    #[test]
    fn the_schema_is_checked_before_anything_else() {
        assert_eq!(
            error(r#"{"id": "a.b", "name": "x", "dark": {}}"#),
            "schema is missing"
        );
        assert!(
            error(r##"{"schema": 2, "id": "a.b", "name": "x", "dark": {"new-token": "#000000"}}"##)
                .starts_with("schema \"2\" is not supported")
        );
        for schema in ["\"1\"", "1.0", "true", "null", "[1]"] {
            let text = format!(r#"{{"schema": {schema}, "id": "a.b", "name": "x", "dark": {{}}}}"#);
            let message = error(&text);
            assert!(message.starts_with("schema"), "{schema}: {message}");
        }
    }

    #[test]
    fn unknown_fields_duplicates_and_nulls_are_refused() {
        for (text, expected) in [
            (
                r#"{"schema": 1, "id": "a.b", "name": "x", "dark": {}, "css": "body{}"}"#,
                "unknown field `css`",
            ),
            (
                r#"{"schema": 1, "id": "a.b", "name": "x", "Dark": {}}"#,
                "unknown field `Dark`",
            ),
            (
                r#"{"schema": 1, "id": "a.b", "id": "c.d", "name": "x", "dark": {}}"#,
                "duplicate field `id`",
            ),
            (
                r#"{"schema": 1, "id": "a.b", "name": "x", "dark": {}, "dark": {}}"#,
                "duplicate field `dark`",
            ),
            (
                r#"{"schema": 1, "id": "a.b", "name": "x", "dark": null}"#,
                "invalid type: null",
            ),
            (
                r#"{"schema": 1, "id": "a.b", "name": "x"}"#,
                "neither a dark nor a light variant",
            ),
            (
                r##"{"schema": 1, "id": "a.b", "name": "x", "dark": {"ground": "#000000", "ground": "#000000"}}"##,
                "given twice",
            ),
            (r#"[1]"#, "schema is missing"),
            (
                r#"{"schema": 1, "id": "a.b", "name": "x", "dark": {}"#,
                "is not JSON",
            ),
        ] {
            let message = error(text);
            assert!(message.contains(expected), "{text}: {message}");
        }
    }

    #[test]
    fn ids_are_reverse_dns_names_outside_the_built_in_prefix() {
        for id in [
            "",
            "dusk",
            "Org.Example.Dusk",
            "org..dusk",
            ".org.dusk",
            "org.dusk.",
            "org.-dusk",
            "org.dusk-",
            "org.du sk",
            "org.düsk",
            "org.dusk/x",
            "a.",
            &format!("a.{}", "b".repeat(127)),
        ] {
            let text =
                serde_json::json!({"schema": 1, "id": id, "name": "x", "dark": {}}).to_string();
            assert!(error(&text).starts_with("id "), "{id:?}");
        }
        let text = r#"{"schema": 1, "id": "builtin.default", "name": "x", "dark": {}}"#;
        assert!(error(text).contains("reserved"));
        assert!(
            Theme::parse(r#"{"schema": 1, "id": "a.b-2.c3", "name": "x", "dark": {}}"#).is_ok()
        );
    }

    #[test]
    fn names_are_plain_text() {
        for name in [
            "",
            " Dusk",
            "Dusk ",
            "Du\u{202E}sk",
            "Du\u{200B}sk",
            "Dusk\n",
            "e\u{301}",
            &"x".repeat(MAX_NAME_CHARS + 1),
        ] {
            let text =
                serde_json::json!({"schema": 1, "id": "a.b", "name": name, "dark": {}}).to_string();
            assert!(error(&text).starts_with("name "), "{name:?}");
        }
        for name in ["Dusk", "Crépuscule", "黄昏", &"x".repeat(MAX_NAME_CHARS)] {
            let text = serde_json::json!({"schema": 1, "id": "a.b", "name": name, "light": {}})
                .to_string();
            assert!(Theme::parse(&text).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn a_theme_breaking_a_rule_is_refused_whole() {
        let text = r##"{"schema": 1, "id": "a.b", "name": "x", "dark": {"accent": "#7f8cff"}, "light": {"text-3": "#00000033"}}"##;
        let refusal = Theme::parse(text).unwrap_err();
        assert_eq!(refusal.variant, Some(Variant::Light));
        assert_eq!(refusal.token, Some(Token::Colour(Colour::Text3)));
    }

    #[test]
    fn oversized_files_are_refused_before_parsing() {
        let padding = " ".repeat(MAX_FILE_BYTES);
        assert!(error(&format!("{MINIMAL}{padding}")).contains("larger than"));
    }
}
