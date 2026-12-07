//! Feeds arbitrary bytes to the marketplace index parser. The parser must never panic,
//! every refusal must be a message of printable ASCII, and an index it accepts must be
//! read back unchanged from the file it writes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use package::index;

fuzz_target!(|data: &[u8]| {
    match index::parse(data) {
        Ok(parsed) => {
            let again = index::parse(&parsed.to_json());
            assert_eq!(again.as_ref(), Ok(&parsed));
        }
        Err(error) => {
            let message = error.to_string();
            assert!(
                message.chars().all(|c| (' '..='~').contains(&c)),
                "unescaped text in {message:?}"
            );
        }
    }
});
