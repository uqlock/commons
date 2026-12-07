//! Feeds arbitrary bytes to the manifest parser. The parser must never panic, and
//! every refusal must be a message of printable ASCII, since it may be shown to the
//! user and printed in terminals.

#![no_main]

use libfuzzer_sys::fuzz_target;
use package::manifest::{Vocabulary, parse};

/// A small catalog, so that inputs can reach the checks behind every catalog lookup.
struct Catalog;

impl Vocabulary for Catalog {
    fn is_capability(&self, name: &str) -> bool {
        matches!(
            name,
            "notify" | "tabs.read" | "tabs.urls" | "net:user" | "automation" | "omnibox.keyword"
                | "omnibox.suggest"
        )
    }

    fn reveals_browsing_data(&self, capability: &str) -> bool {
        matches!(capability, "tabs.urls" | "automation" | "omnibox.keyword" | "omnibox.suggest")
    }

    fn is_event_kind(&self, kind: &str) -> bool {
        matches!(kind, "tab.created" | "window.theme_changed")
    }

    fn is_menu_context(&self, context: &str) -> bool {
        matches!(context, "page" | "link" | "tab")
    }

    fn check_when(&self, predicate: &str) -> Result<(), String> {
        match predicate {
            "always" | "link" => Ok(()),
            // Repeats the input as a catalog's message may: the parser must escape it.
            other => Err(format!("unknown fact {other}")),
        }
    }

    fn check_hotkey(&self, chord: &str) -> Result<(), String> {
        if chord.starts_with("Ctrl+Alt+") {
            Ok(())
        } else {
            Err(format!("{chord} cannot be suggested"))
        }
    }

    fn is_piece(&self, name: &str) -> bool {
        matches!(name, "tab_list" | "omnibox")
    }
}

fuzz_target!(|data: &[u8]| {
    if let Err(error) = parse(data, &Catalog) {
        let message = error.to_string();
        assert!(
            message.chars().all(|c| (' '..='~').contains(&c)),
            "unescaped text in {message:?}"
        );
    }
});
