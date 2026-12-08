//! Plugin packages: what a package declares, and how it is checked before anything in it
//! is used.
//!
//! The browser and the tools that build packages share this code, so a package is
//! judged the same way when it is made and when it is installed. The crate is pure: it
//! works on bytes the caller passes, performs no I/O of its own and does not depend on
//! CEF or on the browser. Where a check needs one of the browser's catalogs, the caller
//! passes it in ([`manifest::Vocabulary`]).
//!
//! The same signing rules also cover two files that are not plugins': the manifest of
//! reviewed uBlock Origin versions whose scriptlets the browser accepts ([`resources`]),
//! and the manifest of the browser's own releases ([`releases`]), with the formats of
//! the configuration and state an AppImage installation keeps ([`installation`]).

pub mod container;
mod host;
pub mod index;
pub mod installation;
pub mod key;
pub mod keyfile;
pub mod manifest;
pub mod media;
pub mod names;
pub mod path;
pub mod pattern;
pub mod releases;
pub mod resources;
pub mod rotation;
mod text;
pub mod version;
