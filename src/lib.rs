//! The plugin protocol: the messages between the browser, the plugin host and the
//! plugins it runs, and the rules every message is checked against
//! (`docs/plugins/ipc.md`, `docs/plugins/host-api.md`).
//!
//! Each side of each boundary builds and checks messages with these types, so the
//! browser, the host and the plugin SDK cannot disagree about the format. The crate is
//! pure: it performs no I/O of its own (frames come from and go to whatever the caller
//! passes) and does not depend on CEF or on the browser, so the host and the SDK can use
//! it and every rule can be tested without a browser.
//!
//! What a message may contain is decided while it is decoded: every string and list
//! carries its limit in its type ([`text`]), names have a fixed form ([`names`]),
//! integers fit in 53 bits and free-form JSON has no duplicate keys ([`json`]), and
//! unknown or repeated fields fail. [`codec`] adds the frame rules and pairs messages
//! with their attachments.

pub mod codec;
pub mod events;
pub mod json;
pub mod limits;
pub mod names;
pub mod text;
pub mod url;

/// A tab, as the browser's tab list numbers them.
pub type TabId = u32;
/// A workspace, as the browser numbers them.
pub type WorkspaceId = u32;
/// A tab group, as the browser numbers them.
pub type GroupId = u32;

/// Where `cargo test` writes the plugin SDK's TypeScript types, relative to `bindings/`
/// in the crate being tested: `bindings/` of this crate, so that every type the SDK is
/// generated from ends up in one place, whichever crate defines it. Separate from the UI
/// page's types, so the plugin API and the UI can change on their own schedules.
#[cfg(any(test, feature = "ts"))]
const SDK_BINDINGS: &str = "../../ipc/bindings/";
