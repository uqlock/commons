//! Feeds arbitrary bytes to the marketplace media parser and the image checks. Neither
//! may panic, every refusal must be a message of printable ASCII, and a media file the
//! parser accepts must be read back unchanged from the file it writes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use package::media::{self, Role};

fn printable(message: String) {
    assert!(
        message.chars().all(|c| (' '..='~').contains(&c)),
        "unescaped text in {message:?}"
    );
}

fuzz_target!(|data: &[u8]| {
    match media::parse(data) {
        Ok(parsed) => {
            let again = media::parse(&parsed.to_json());
            assert_eq!(again.as_ref(), Ok(&parsed));
        }
        Err(error) => printable(error.to_string()),
    }
    for role in [Role::Cover, Role::Screenshot] {
        if let Err(error) = media::inspect(data, role) {
            printable(error.to_string());
        }
    }
});
