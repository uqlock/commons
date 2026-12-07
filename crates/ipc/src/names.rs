//! Identifiers and names that travel in messages, each a string of one fixed form.
//!
//! The forms come from the documents that define them; a value of another form fails
//! to decode. Names chosen by plugins (keys, widget ids, storage keys) use small ASCII
//! alphabets so they can never carry markup, bidirectional tricks or paths. Values
//! chosen by the browser and secret to everyone else (gesture tokens, session ids) are
//! random base64url [`Token`]s.

use crate::limits::{
    MAX_CAPABILITY_NAME, MAX_ICON_NAME, MAX_ICON_PATH, MAX_ICON_PATH_SEGMENTS, MAX_INSTANCE_KEY,
    MAX_KEY, MAX_LOCALE, MAX_PLACEMENT, MAX_PLUGIN_ID, MAX_STORAGE_KEY_BYTES, MAX_TOKEN,
    MAX_WIDGET_ID, MIN_TOKEN,
};
use crate::text::syntax_string;

/// Whether `s` has `min..=max` bytes, all accepted by `allowed`.
fn made_of(s: &str, min: usize, max: usize, allowed: fn(u8) -> bool) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(allowed)
}

fn base64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn key_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
}

fn name_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
}

/// Whether `s` is a lowercase host name: dot-separated labels of 1 to 63 letters,
/// digits and hyphens, no label starting or ending with a hyphen, at most 253
/// characters, no trailing dot.
pub(crate) fn is_host_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

syntax_string!(
    /// A key or name a plugin chose: component keys, modal, timer and data source ids,
    /// command names, colour names. 1 to 64 characters of `a-z`, `0-9`, `_`, `-` and
    /// `.` (components, section 5).
    Key,
    "a key (1 to 64 characters of a-z, 0-9, '_', '-', '.')",
    |s| made_of(s, 1, MAX_KEY, key_char)
);

syntax_string!(
    /// A widget's id in its plugin: 1 to 32 characters of `a-z`, `0-9`, `_` and `-`
    /// (widgets, section 1).
    WidgetId,
    "a widget id (1 to 32 characters of a-z, 0-9, '_', '-')",
    |s| made_of(s, 1, MAX_WIDGET_ID, name_char)
);

syntax_string!(
    /// One placed copy of a widget, as the browser numbers it: 1 to 64 base64url
    /// characters (a random key, or a tab id for per-tab placements).
    InstanceKey,
    "an instance key (1 to 64 base64url characters)",
    |s| made_of(s, 1, MAX_INSTANCE_KEY, base64url)
);

syntax_string!(
    /// An unguessable value the browser chose (gesture tokens, agent session ids): 22
    /// to 43 base64url characters, 128 to 256 random bits (ipc, section 3).
    Token,
    "a token (22 to 43 base64url characters)",
    |s| made_of(s, MIN_TOKEN, MAX_TOKEN, base64url)
);

syntax_string!(
    /// A name from the browser's icon set: 1 to 32 characters of `a-z`, `0-9`, `_` and
    /// `-`.
    IconName,
    "an icon name (1 to 32 characters of a-z, 0-9, '_', '-')",
    |s| made_of(s, 1, MAX_ICON_NAME, name_char)
);

/// Whether `s` is the path of a PNG file a package can hold: 1 to 128 bytes of
/// `[a-z0-9._-]` segments separated by `/`, at most 4 segments, no empty, `.` or `..`
/// segment, and a last segment of a non-empty name and `.png` (the package's path
/// rules, `package::path`).
fn is_png_path(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_ICON_PATH {
        return false;
    }
    let segments: Vec<&str> = s.split('/').collect();
    segments.len() <= MAX_ICON_PATH_SEGMENTS
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && *segment != "."
                && *segment != ".."
                && segment.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                })
        })
        && segments
            .last()
            .and_then(|name| name.strip_suffix(".png"))
            .is_some_and(|stem| !stem.is_empty())
}

syntax_string!(
    /// The icon of an address-bar suggestion row: a name from the browser's icon set
    /// ([`IconName`]'s form), or the path of a PNG file in the plugin's package, which
    /// the browser decodes and re-encodes before drawing it (ADR 0075). The two forms
    /// cannot be confused: an icon name has no `.`, and a path ends in `.png`.
    RowIcon,
    "an icon name (1 to 32 characters of a-z, 0-9, '_', '-') or the path of a .png file in the package",
    |s| made_of(s, 1, MAX_ICON_NAME, name_char) || is_png_path(s)
);

impl RowIcon {
    /// The package path when the icon is a file of the plugin's package; `None` for a
    /// name from the browser's icon set.
    pub fn package_path(&self) -> Option<&str> {
        is_png_path(&self.0).then_some(self.0.as_str())
    }
}

syntax_string!(
    /// A placement of the widget catalog (`sidebar.top`, `titlebar.trailing`): 1 to 32
    /// characters of `a-z`, `0-9`, `_`, `-` and `.`. Whether it names a placement that
    /// exists is the browser's check.
    Placement,
    "a placement name (1 to 32 characters of a-z, 0-9, '_', '-', '.')",
    |s| made_of(s, 1, MAX_PLACEMENT, key_char)
);

syntax_string!(
    /// A plugin key-value store key: 1 to 128 bytes of `A-Z`, `a-z`, `0-9` and
    /// `._:/-` (storage-and-network, section 1.3).
    StorageKey,
    "a storage key (1 to 128 bytes of A-Z, a-z, 0-9, '.', '_', ':', '/', '-')",
    |s| made_of(s, 1, MAX_STORAGE_KEY_BYTES, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
    })
);

syntax_string!(
    /// A plugin id: 3 to 64 bytes, lowercase reverse-DNS, at least two labels of
    /// `a-z`, `0-9` and `-`, no label starting or ending with `-` (packages, section 2).
    PluginId,
    "a plugin id (lowercase reverse-DNS, 3 to 64 bytes)",
    |s| (3..=MAX_PLUGIN_ID).contains(&s.len()) && s.contains('.') && is_host_name(s)
);

syntax_string!(
    /// A capability's name as plugins know it (`tabs.read`, `net:api.example.org`,
    /// `net:user`; permissions, section 2): dot-separated words of `a-z` and `_`, or
    /// `net:` and a lowercase host name. Whether the catalog has it is the browser's
    /// check.
    CapabilityName,
    "a capability name",
    |s| {
        s.len() <= MAX_CAPABILITY_NAME
            && match s.strip_prefix("net:") {
                Some(host) => is_host_name(host),
                None => {
                    !s.is_empty()
                        && s.split('.').all(|word| {
                            !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                        })
                }
            }
    }
);

syntax_string!(
    /// The interface's language as a BCP 47 tag (`en`, `de-CH`, `zh-Hant-TW`): a
    /// primary subtag of 2 to 8 letters, then subtags of 1 to 8 letters and digits,
    /// joined by `-`, at most 35 characters.
    Locale,
    "a BCP 47 language tag",
    |s| {
        let mut parts = s.split('-');
        s.len() <= MAX_LOCALE
            && parts
                .next()
                .is_some_and(|p| (2..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphabetic()))
            && parts.all(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_icons_are_icon_names_or_png_paths_of_the_package() {
        let name = RowIcon::new("calculator").unwrap();
        assert_eq!(name.package_path(), None);
        for path in ["icon.png", "icons/row-1.png", "a/b/c/d.png", "x.y.png"] {
            let icon = RowIcon::new(path).unwrap();
            assert_eq!(icon.package_path(), Some(path));
        }
        let longest = format!("{}.png", "a".repeat(MAX_ICON_PATH - 4));
        assert!(RowIcon::new(longest.as_str()).is_ok());
        for bad in [
            String::new(),
            "a".repeat(MAX_ICON_NAME + 1),
            format!("{}.png", "a".repeat(MAX_ICON_PATH - 3)),
            "Icon".into(),
            ".png".into(),
            "icons/.png".into(),
            "../icon.png".into(),
            "icons/../icon.png".into(),
            "./icon.png".into(),
            "/icon.png".into(),
            "icons//icon.png".into(),
            "a/b/c/d/e.png".into(),
            "icon.PNG".into(),
            "Icons/icon.png".into(),
            "icon.svg".into(),
            "icon.png/".into(),
            "https://a.example/icon.png".into(),
            "icons\\icon.png".into(),
            "icon .png".into(),
            "ic\u{202e}on.png".into(),
            "plugin.json".into(),
        ] {
            assert!(RowIcon::new(bad.as_str()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn keys_accept_their_alphabet_up_to_the_limit_only() {
        assert!(Key::new("save-for-later.v2_x").is_ok());
        assert!(Key::new("a".repeat(MAX_KEY)).is_ok());
        for bad in [
            String::new(),
            "a".repeat(MAX_KEY + 1),
            "Upper".into(),
            "sp ace".into(),
            "slash/".into(),
            "ünï".into(),
            "<b>".into(),
        ] {
            assert!(Key::new(bad.clone()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn tokens_are_base64url_of_22_to_43_characters() {
        assert!(Token::new("A".repeat(MIN_TOKEN)).is_ok());
        assert!(Token::new("a-_9".repeat(10) + "abc").is_ok());
        assert!(Token::new("A".repeat(MIN_TOKEN - 1)).is_err());
        assert!(Token::new("A".repeat(MAX_TOKEN + 1)).is_err());
        assert!(Token::new(format!("{}=", "A".repeat(MIN_TOKEN))).is_err());
        assert!(Token::new(format!("{}+/", "A".repeat(MIN_TOKEN))).is_err());
    }

    #[test]
    fn widget_ids_refuse_dots_and_length_past_32() {
        assert!(WidgetId::new("now-playing_2").is_ok());
        assert!(WidgetId::new("a".repeat(MAX_WIDGET_ID)).is_ok());
        assert!(WidgetId::new("a".repeat(MAX_WIDGET_ID + 1)).is_err());
        assert!(WidgetId::new("a.b").is_err());
    }

    #[test]
    fn storage_keys_are_limited_in_bytes_and_alphabet() {
        assert!(StorageKey::new("Notes/2024:draft-1.v_2").is_ok());
        assert!(StorageKey::new("k".repeat(MAX_STORAGE_KEY_BYTES)).is_ok());
        assert!(StorageKey::new("k".repeat(MAX_STORAGE_KEY_BYTES + 1)).is_err());
        assert!(StorageKey::new("").is_err());
        assert!(StorageKey::new("a b").is_err());
        assert!(StorageKey::new("a\\b").is_err());
        assert!(StorageKey::new("é").is_err());
    }

    #[test]
    fn capability_names_are_catalog_words_or_network_hosts() {
        for good in [
            "tabs.read",
            "browser.events",
            "net:api.example.org",
            "net:user",
            "automation",
        ] {
            assert!(CapabilityName::new(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "Tabs.read",
            "tabs..read",
            "tabs.read.",
            "net:",
            "net:API.example.org",
            "net:-a.example",
            "net:a.example.",
            "net:a_b.example",
            "net:1.2.3.4:443",
            "tabs-read",
        ] {
            assert!(CapabilityName::new(bad).is_err(), "{bad}");
        }
        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 characters, the longest host name.
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(longest.len(), 253);
        assert!(CapabilityName::new(format!("net:{longest}")).is_ok());
        assert!(CapabilityName::new(format!("net:{longest}b")).is_err());
    }

    #[test]
    fn plugin_ids_are_lowercase_reverse_dns() {
        assert!(PluginId::new("org.example.tabs").is_ok());
        assert!(PluginId::new("a.b").is_ok());
        for bad in [
            "ab",
            "example",
            "Org.example",
            "org..example",
            "org.-x",
            "org.example.",
        ] {
            assert!(PluginId::new(bad).is_err(), "{bad}");
        }
        assert!(PluginId::new(format!("org.{}", "a".repeat(MAX_PLUGIN_ID - 4))).is_ok());
        assert!(PluginId::new(format!("org.{}", "a".repeat(MAX_PLUGIN_ID - 3))).is_err());
    }

    #[test]
    fn locales_follow_bcp_47_syntax() {
        for good in ["en", "de-CH", "zh-Hant-TW", "sr-Latn-RS", "es-419"] {
            assert!(Locale::new(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "e",
            "en_US",
            "en-",
            "-en",
            "en--us",
            "en-toolongsubtag",
            "1en",
        ] {
            assert!(Locale::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_decode_only_in_their_form() {
        assert!(serde_json::from_str::<Key>(r#""ok-key""#).is_ok());
        assert!(serde_json::from_str::<Key>(r#""Bad Key""#).is_err());
        assert!(serde_json::from_str::<Key>("5").is_err());
    }
}
