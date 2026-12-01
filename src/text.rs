//! Plain text from a manifest, and quoting of untrusted text in error messages.
//!
//! Names, titles and descriptions are shown by the browser next to its own interface,
//! so text that could hide or reorder what the user reads is refused, never cleaned:
//! a publisher must see that the browser will not show it rather than have it changed
//! silently. Error messages may end up in the browser's interface and in terminals, so
//! they never repeat untrusted text as it is.

use unicode_normalization::is_nfc;

/// Characters refused in plain text besides the C0 and C1 controls: bidirectional
/// formatting, zero-width and other invisible characters, and characters without an
/// agreed glyph.
fn is_refused(c: char) -> bool {
    c.is_control()
        || matches!(c,
            // Soft hyphen: invisible unless a line breaks at it.
            '\u{00AD}'
            // Combining grapheme joiner, invisible.
            | '\u{034F}'
            // Arabic letter mark, a bidi control.
            | '\u{061C}'
            // Hangul fillers, rendered as blank space.
            | '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}'
            // Mongolian vowel separator, invisible.
            | '\u{180E}'
            // Zero-width space, non-joiner and joiner, left-to-right and right-to-left
            // marks.
            | '\u{200B}'..='\u{200F}'
            // Line and paragraph separators, then the bidi embeddings and overrides.
            | '\u{2028}'..='\u{202E}'
            // Word joiner, invisible operators and the bidi isolates.
            | '\u{2060}'..='\u{2069}'
            // Byte order mark, used as a zero-width no-break space.
            | '\u{FEFF}'
            // Interlinear annotation controls.
            | '\u{FFF9}'..='\u{FFFB}'
            // Tag characters, invisible.
            | '\u{E0000}'..='\u{E007F}'
            // Private use: no agreed glyph, a font can draw anything.
            | '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{10FFFF}'
            // Noncharacters.
            | '\u{FDD0}'..='\u{FDEF}')
        || (c as u32) & 0xFFFE == 0xFFFE
}

/// Checks that `text` is plain text of `min` to `max` characters (Unicode scalar
/// values): no character [`is_refused`] lets through, no leading or trailing white
/// space, and in Normalization Form C.
pub(crate) fn check_plain(text: &str, min: usize, max: usize) -> Result<(), String> {
    let count = text.chars().count();
    if count < min {
        return Err(if min == 1 {
            "is empty".to_string()
        } else {
            format!("is shorter than {min} characters")
        });
    }
    if count > max {
        return Err(format!("is longer than {max} characters"));
    }
    if let Some(c) = text.chars().find(|c| is_refused(*c)) {
        return Err(format!(
            "contains the control, formatting or invisible character U+{:04X}",
            c as u32
        ));
    }
    if text.starts_with(char::is_whitespace) || text.ends_with(char::is_whitespace) {
        return Err("starts or ends with white space".to_string());
    }
    if !is_nfc(text) {
        return Err("is not in Unicode Normalization Form C".to_string());
    }
    Ok(())
}

/// Longest quotation of untrusted text in an error message, in characters.
const MAX_QUOTE: usize = 64;

/// `text` quoted for an error message: printable ASCII as is, everything else as
/// `\u{...}`, cut after [`MAX_QUOTE`] characters.
pub(crate) fn quote(text: &str) -> String {
    let mut out = String::from("\"");
    out.push_str(&escape(text, MAX_QUOTE));
    out.push('"');
    out
}

/// `text` with everything but printable ASCII escaped, cut after `max` characters.
pub(crate) fn escape(text: &str, max: usize) -> String {
    let mut out = String::new();
    for (i, c) in text.chars().enumerate() {
        if i == max {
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
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_text_with_letters_from_any_script() {
        for text in ["Weather", "Météo", "天気", "Погода", "طقس", "Tab counter 2"] {
            assert_eq!(check_plain(text, 1, 48), Ok(()), "{text}");
        }
    }

    #[test]
    fn counts_characters_not_bytes() {
        let at = "é".repeat(48);
        assert_eq!(check_plain(&at, 1, 48), Ok(()));
        let past = "é".repeat(49);
        assert!(check_plain(&past, 1, 48).is_err());
    }

    #[test]
    fn refuses_every_listed_character_inside_text() {
        let listed = [
            '\u{0}',
            '\u{7}',
            '\t',
            '\n',
            '\r',
            '\u{1B}',
            '\u{7F}',
            '\u{85}',
            '\u{9F}',
            '\u{AD}',
            '\u{34F}',
            '\u{61C}',
            '\u{115F}',
            '\u{1160}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{180E}',
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{200E}',
            '\u{200F}',
            '\u{2028}',
            '\u{2029}',
            '\u{202A}',
            '\u{202B}',
            '\u{202C}',
            '\u{202D}',
            '\u{202E}',
            '\u{2060}',
            '\u{2061}',
            '\u{2064}',
            '\u{2066}',
            '\u{2067}',
            '\u{2068}',
            '\u{2069}',
            '\u{FEFF}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{E0001}',
            '\u{E007F}',
            '\u{E000}',
            '\u{F8FF}',
            '\u{F0000}',
            '\u{10FFFD}',
            '\u{FDD0}',
            '\u{FDEF}',
            '\u{FFFE}',
            '\u{FFFF}',
            '\u{1FFFE}',
            '\u{10FFFF}',
        ];
        for c in listed {
            let text = format!("Wea{c}ther");
            assert!(
                check_plain(&text, 1, 48).is_err(),
                "U+{:04X} accepted",
                c as u32
            );
        }
    }

    #[test]
    fn refuses_white_space_around_text_and_blank_text() {
        for text in [
            " Weather",
            "Weather ",
            "\u{3000}Weather",
            "Weather\u{A0}",
            " ",
        ] {
            assert!(check_plain(text, 1, 48).is_err(), "{text:?}");
        }
        assert_eq!(check_plain("Weather now", 1, 48), Ok(()));
    }

    #[test]
    fn refuses_text_that_is_not_nfc() {
        // "é" as "e" and a combining acute accent.
        assert!(check_plain("Me\u{301}te\u{301}o", 1, 48).is_err());
        assert_eq!(check_plain("M\u{E9}t\u{E9}o", 1, 48), Ok(()));
    }

    #[test]
    fn empty_text_is_refused_only_when_a_minimum_is_set() {
        assert!(check_plain("", 1, 48).is_err());
        assert_eq!(check_plain("", 0, 48), Ok(()));
    }

    #[test]
    fn quotes_escape_everything_but_printable_ascii() {
        assert_eq!(quote("a\u{202E}b\"c\\"), "\"a\\u{202e}b\\\"c\\\\\"");
        assert_eq!(quote("\n\u{0}"), "\"\\u{a}\\u{0}\"");
        let long = "x".repeat(100);
        assert_eq!(quote(&long), format!("\"{}...\"", "x".repeat(64)));
    }
}
