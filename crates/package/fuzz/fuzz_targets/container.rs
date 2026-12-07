//! Feeds arbitrary bytes to the package container reader. The reader must never panic;
//! every refusal must be a message of printable ASCII, since it may be shown to the user
//! and printed in terminals; and every package it accepts must have one encoding:
//! writing the files it read gives back the same bytes, apart from the key and
//! signature, which the writer leaves zero, and the digests, which only verification
//! checks.

#![no_main]

use libfuzzer_sys::fuzz_target;
use package::container::{read, write};

fn assert_printable(message: &str) {
    assert!(
        message.chars().all(|c| (' '..='~').contains(&c)),
        "unescaped text in {message:?}"
    );
}

fuzz_target!(|data: &[u8]| {
    let container = match read(data) {
        Ok(container) => container,
        Err(error) => return assert_printable(&error.to_string()),
    };
    let files: Vec<(&str, &[u8])> = container
        .entries()
        .iter()
        .map(|entry| (entry.path(), entry.contents()))
        .collect();
    let mut rewritten = match write(&files) {
        Ok(rewritten) => rewritten,
        Err(error) => panic!("the reader accepted what the writer refuses: {error}"),
    };
    assert_eq!(rewritten.len(), data.len());
    // The reader does not check digests (verification does), so the input's digests may
    // differ from the ones the writer computes: carry them over before comparing.
    let mut at = 12;
    for entry in container.entries() {
        at += 1 + entry.path().len() + 4;
        rewritten[at..at + 32].copy_from_slice(entry.digest());
        at += 32;
    }
    let contents: usize = files.iter().map(|(_, contents)| contents.len()).sum();
    let header_end = data.len() - contents - 64;
    let key_at = header_end - 32;
    assert_eq!(
        rewritten[..key_at],
        data[..key_at],
        "the header has a second encoding"
    );
    assert_eq!(rewritten[header_end + 64..], data[header_end + 64..]);
    if let Err(error) = container.verify() {
        assert_printable(&error.to_string());
    }
});
