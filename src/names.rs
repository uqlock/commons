//! Names that contain the product's working name.
//!
//! The product name is provisional. Everything that spells it in the plugin formats (the
//! install link's scheme, the package file extension, the reverse-DNS label reserved
//! for first-party plugin ids) comes from these constants, so a rename changes this
//! file only. Signature domain strings do not contain the product name and are not here.

/// The scheme of install and add-marketplace links (`northlight://install?...`),
/// without the `://`.
pub const URL_SCHEME: &str = "northlight";

/// The file extension of a plugin package (`<id>-<version>.nlplugin`), without the dot.
pub const PACKAGE_EXTENSION: &str = "nlplugin";

/// The product's label in reverse-DNS names. Plugin ids with a label that starts with
/// it (`org.northlight.notes`, `northlight.tools`, `io.northlighthq.x`) are reserved for
/// the browser's own contributions, so a third-party package cannot look like one.
pub const PRODUCT_ID_LABEL: &str = "northlight";
