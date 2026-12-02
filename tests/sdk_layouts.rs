//! The browser's checks on the JavaScript SDK's output: every layout the SDK's golden
//! tests expect (`sdk/js/test/layouts/*.layout.json`) must pass them as it is. The
//! SDK's tests compare its output with the same files (and the browser's own layout
//! with `layouts/default.json`), so a layout the SDK produces and the browser refuses
//! fails one of the two.

use std::path::Path;
use theme::layout::Layout;

#[test]
fn every_layout_the_sdk_is_expected_to_produce_passes_the_checks() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/js/test/layouts");
    let entries = std::fs::read_dir(&fixtures)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", fixtures.display()));
    let mut layouts = 0;
    for entry in entries {
        let path = entry.unwrap().path();
        if !path.to_string_lossy().ends_with(".layout.json") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        if let Err(e) = Layout::parse(&text) {
            panic!("{}: {e}", path.display());
        }
        layouts += 1;
    }
    // At least the theme layout beside the browser's own.
    assert!(layouts >= 1, "no layouts found in {}", fixtures.display());
}
