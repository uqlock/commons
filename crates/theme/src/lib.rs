//! Themes: typed design tokens, the `theme.json` format that carries them, the rules a
//! theme must pass, and how the built-in theme, a chosen theme and the user's overrides
//! resolve into the values the browser draws with (ADR 0029).
//!
//! A theme is data from outside the browser, so everything here is a parser of hostile
//! input: values are parsed into types, never passed on as text; unknown tokens and
//! unknown `schema` values are refused; and the contrast and hue rules refuse a theme
//! rather than adjust it, naming the token and the rule. The crate does no I/O and knows
//! nothing of CEF, so the browser, the package checks and a theme author's tools run the
//! same code.

pub mod builtin;
pub mod catalog;
pub mod colour;
pub mod layout;
pub mod resolve;
pub mod rules;
pub mod theme;
pub mod tokens;

pub use catalog::{Colour, Curve, Density, Font, Other, Token, Value, Variant};
pub use colour::Rgba;
pub use resolve::Look;
pub use rules::Refusal;
pub use theme::Theme;
pub use tokens::Tokens;

/// Where `cargo test` writes the JavaScript SDK's TypeScript types (layouts), relative
/// to `bindings/` in the crate being tested: `bindings/` of `ipc`, where every type the
/// SDK is generated from ends up.
#[cfg(any(test, feature = "ts"))]
const SDK_BINDINGS: &str = "../../ipc/bindings/";

/// Where the browser's UI page keeps its TypeScript types (arrangements), relative to
/// `bindings/` in the crate being tested. Only the browser's `app` crate, whose UI types
/// contain them, exports them with its own types; this crate's tests do not, since the
/// UI page is not part of this repository.
#[cfg(any(test, feature = "ts"))]
const UI_BINDINGS: &str = "../../app/ui/src/bindings/";

/// Longest quotation of untrusted text in an error message, in characters.
const MAX_QUOTE: usize = 64;

/// `text` quoted for an error message: printable ASCII as is, everything else as
/// `\u{...}`, cut after [`MAX_QUOTE`] characters. Error messages reach the settings
/// page and terminals, so they never repeat untrusted text as it is.
pub(crate) fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    for (i, c) in text.chars().enumerate() {
        if i == MAX_QUOTE {
            out.push_str("...");
            break;
        }
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            _ => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_escape_everything_but_printable_ascii_and_stop_early() {
        assert_eq!(quote("Ground"), "\"Ground\"");
        assert_eq!(quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(
            quote("\u{1b}[31m\u{202e}é"),
            "\"\\u{1b}[31m\\u{202e}\\u{e9}\""
        );
        let long = quote(&"x".repeat(100));
        assert_eq!(long.len(), 1 + MAX_QUOTE + 3 + 1);
    }
}
