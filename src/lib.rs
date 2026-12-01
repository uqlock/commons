//! The plugin protocol: the messages between the browser, the plugin host and the
//! plugins it runs, and the rules every message is checked against.
//!
//! Each side of each boundary builds and checks messages with these types, so the
//! browser, the host and the plugin SDK cannot disagree about the format. The crate is
//! pure: it performs no I/O of its own (frames come from and go to whatever the caller
//! passes) and does not depend on CEF or on the browser, so the host and the SDK can use
//! it and every rule can be tested without a browser.
