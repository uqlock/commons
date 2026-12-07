//! Feeds arbitrary bytes to the key rotation file parser. The parser must never panic,
//! every refusal must be a message of printable ASCII, and a chain it accepts must be
//! read back unchanged from the file it writes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use package::rotation::Rotation;

fuzz_target!(|data: &[u8]| {
    match Rotation::parse(data) {
        Ok(rotation) => {
            let again = Rotation::parse(&rotation.to_json());
            assert_eq!(again.as_ref(), Ok(&rotation));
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
