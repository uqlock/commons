//! Names that contain the product's name.
//!
//! The product name may still change. Everything that spells it in the plugin formats
//! (the install link's scheme, the package file extension, the reverse-DNS labels
//! reserved for first-party plugin ids) comes from these constants, so a rename changes
//! this file only. Signature domain strings do not contain the product name and are not
//! here.

/// The scheme of install and add-marketplace links (`nyzuri://install?...`), without
/// the `://`.
pub const URL_SCHEME: &str = "nyzuri";

/// The file extension of a plugin package (`<id>-<version>.nlplugin`), without the dot.
/// It comes from the browser's earlier working name and stays: packages already built
/// and published carry it.
pub const PACKAGE_EXTENSION: &str = "nlplugin";

/// The product's labels in reverse-DNS names: its name, and its earlier working name.
/// Plugin ids with a label that starts with one (`org.nyzuri.notes`, `nyzuri.tools`,
/// `io.northlighthq.x`) are reserved for the browser's own contributions, so a
/// third-party package cannot look like one.
pub const PRODUCT_ID_LABELS: [&str; 2] = ["nyzuri", "northlight"];
