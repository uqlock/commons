//! Strings and lists that carry their limit in their type.
//!
//! A message is checked once, while it is decoded: a [`Text`] or [`List`] over its limit
//! fails to deserialize, so no code ever sees one, and a value built in Rust cannot
//! exceed its limit either, since the constructors check it. Both serialize as a plain
//! JSON string or array.

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;

/// A value over its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLong {
    /// The limit.
    pub max: usize,
    /// The value's length (characters for text, items for lists).
    pub len: usize,
}

impl fmt::Display for TooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "length {} is over the limit of {}", self.len, self.max)
    }
}

impl std::error::Error for TooLong {}

/// Text of at most `MAX` characters (Unicode scalar values).
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Text<const MAX: usize>(String);

impl<const MAX: usize> Text<MAX> {
    /// `text`, or [`TooLong`] when it has more than `MAX` characters.
    pub fn new(text: impl Into<String>) -> Result<Self, TooLong> {
        let text = text.into();
        // Counting stops one past the limit, so a huge string costs no more than that.
        let len = text.chars().take(MAX + 1).count();
        if len > MAX {
            return Err(TooLong { max: MAX, len });
        }
        Ok(Self(text))
    }

    /// The first `MAX` characters of `text`, for display text that may be cut (a page
    /// title, a name).
    pub fn truncated(text: &str) -> Self {
        let end = text.char_indices().nth(MAX).map_or(text.len(), |(i, _)| i);
        Self(text[..end].to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl<const MAX: usize> Deref for Text<MAX> {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl<const MAX: usize> PartialEq<str> for Text<MAX> {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl<const MAX: usize> PartialEq<&str> for Text<MAX> {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl<const MAX: usize> fmt::Display for Text<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de, const MAX: usize> Deserialize<'de> for Text<MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::new(text).map_err(|e| de::Error::custom(format_args!("text {e}")))
    }
}

#[cfg(any(test, feature = "ts"))]
impl<const MAX: usize> ts_rs::TS for Text<MAX> {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(_: &ts_rs::Config) -> String {
        "string".to_owned()
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        Self::name(cfg)
    }
}

/// A list of at most `MAX` items. Decoding stops at the first item past the limit.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct List<T, const MAX: usize>(Vec<T>);

impl<T, const MAX: usize> List<T, MAX> {
    /// `items`, or [`TooLong`] when there are more than `MAX`.
    pub fn new(items: Vec<T>) -> Result<Self, TooLong> {
        if items.len() > MAX {
            return Err(TooLong {
                max: MAX,
                len: items.len(),
            });
        }
        Ok(Self(items))
    }

    pub fn into_vec(self) -> Vec<T> {
        self.0
    }
}

impl<T, const MAX: usize> Default for List<T, MAX> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T, const MAX: usize> Deref for List<T, MAX> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for List<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ListVisitor<T, const MAX: usize>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for ListVisitor<T, MAX> {
            type Value = List<T, MAX>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a list of at most {MAX} items")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                // The size hint comes from the input; never reserve more than the limit.
                let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX));
                while let Some(item) = seq.next_element()? {
                    if items.len() == MAX {
                        return Err(de::Error::custom(format_args!(
                            "list has more than {MAX} items"
                        )));
                    }
                    items.push(item);
                }
                Ok(List(items))
            }
        }

        deserializer.deserialize_seq(ListVisitor(PhantomData))
    }
}

#[cfg(any(test, feature = "ts"))]
impl<T: ts_rs::TS, const MAX: usize> ts_rs::TS for List<T, MAX> {
    type WithoutGenerics = Vec<ts_rs::Dummy>;
    type OptionInnerType = Self;

    fn ident(cfg: &ts_rs::Config) -> String {
        <Vec<T> as ts_rs::TS>::ident(cfg)
    }

    fn name(cfg: &ts_rs::Config) -> String {
        <Vec<T> as ts_rs::TS>::name(cfg)
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        <Vec<T> as ts_rs::TS>::inline(cfg)
    }

    fn visit_dependencies(v: &mut impl ts_rs::TypeVisitor)
    where
        Self: 'static,
    {
        <Vec<T> as ts_rs::TS>::visit_dependencies(v);
    }

    fn visit_generics(v: &mut impl ts_rs::TypeVisitor)
    where
        Self: 'static,
    {
        <Vec<T> as ts_rs::TS>::visit_generics(v);
    }
}

/// Whether `text` is plain text a plugin may show: no control characters, and none of
/// the bidirectional, zero-width or joiner characters that can make text look like
/// something else. The same rule as component text (components, section 5).
pub fn is_plain(text: &str) -> bool {
    !text.chars().any(|c| {
        c.is_control()
            || matches!(c,
                '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}' | '\u{061C}')
    })
}

/// A string that is not of the required form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyntaxError {
    /// What the string should have been, in words.
    pub expected: &'static str,
}

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The value itself is not repeated: it may be long, or data the reader of a log
        // should not see.
        write!(f, "not {}", self.expected)
    }
}

impl std::error::Error for SyntaxError {}

/// Defines a string type that only holds values of one form, checked by `$check` when
/// it is built and when it is decoded.
macro_rules! syntax_string {
    ($(#[$doc:meta])* $name:ident, $expected:literal, $check:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// The value, or [`SyntaxError`](crate::text::SyntaxError) when it is not of
            /// this type's form.
            pub fn new(value: impl Into<String>) -> Result<Self, $crate::text::SyntaxError> {
                let value = value.into();
                let check: fn(&str) -> bool = $check;
                if check(&value) {
                    Ok(Self(value))
                } else {
                    Err($crate::text::SyntaxError { expected: $expected })
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl std::ops::Deref for $name {
            type Target = str;

            fn deref(&self) -> &str {
                &self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = String::deserialize(deserializer)?;
                Self::new(value).map_err(serde::de::Error::custom)
            }
        }

        #[cfg(any(test, feature = "ts"))]
        impl ts_rs::TS for $name {
            type WithoutGenerics = Self;
            type OptionInnerType = Self;

            fn name(_: &ts_rs::Config) -> String {
                "string".to_owned()
            }

            fn inline(cfg: &ts_rs::Config) -> String {
                <Self as ts_rs::TS>::name(cfg)
            }
        }
    };
}

pub(crate) use syntax_string;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_counts_characters_not_bytes() {
        assert!(Text::<3>::new("äöü").is_ok());
        assert_eq!(Text::<3>::new("äöüx"), Err(TooLong { max: 3, len: 4 }));
        assert!(Text::<0>::new("").is_ok());
        assert!(Text::<0>::new("a").is_err());
    }

    #[test]
    fn text_is_refused_one_past_its_limit_when_decoded() {
        let at = format!("\"{}\"", "a".repeat(5));
        let past = format!("\"{}\"", "a".repeat(6));
        assert!(serde_json::from_str::<Text<5>>(&at).is_ok());
        assert!(serde_json::from_str::<Text<5>>(&past).is_err());
    }

    #[test]
    fn truncation_cuts_on_character_boundaries() {
        assert_eq!(Text::<2>::truncated("äöü").as_str(), "äö");
        assert_eq!(Text::<5>::truncated("ab").as_str(), "ab");
        assert_eq!(Text::<0>::truncated("ab").as_str(), "");
    }

    #[test]
    fn lists_are_refused_one_past_their_limit() {
        assert!(serde_json::from_str::<List<u8, 2>>("[1,2]").is_ok());
        assert!(serde_json::from_str::<List<u8, 2>>("[1,2,3]").is_err());
        assert!(serde_json::from_str::<List<u8, 0>>("[]").is_ok());
        assert!(List::<u8, 1>::new(vec![1, 2]).is_err());
    }

    #[test]
    fn plain_text_refuses_controls_bidi_and_zero_width_characters() {
        assert!(is_plain("Hello, wörld"));
        for c in [
            '\n', '\t', '\u{0}', '\u{7F}', '\u{9B}', '\u{200B}', '\u{200D}', '\u{200E}',
            '\u{202E}', '\u{2066}', '\u{2069}', '\u{FEFF}', '\u{061C}',
        ] {
            assert!(!is_plain(&format!("a{c}b")), "{:04X}", c as u32);
        }
    }
}
