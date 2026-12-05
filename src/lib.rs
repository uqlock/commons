//! Plugin packages: what a package declares, and how it is checked before anything in it
//! is used.
//!
//! The browser and the tools that build packages share this code, so a package is
//! judged the same way when it is made and when it is installed. The crate is pure: it
//! works on bytes the caller passes, performs no I/O of its own and does not depend on
//! CEF or on the browser. Where a check needs one of the browser's catalogs, the caller
//! passes it in ([`manifest::Vocabulary`]).
//!
//! The same signing rules also cover one file that is not a plugin's: the manifest of
//! reviewed uBlock Origin versions whose scriptlets the browser accepts ([`resources`]).

pub mod container;
mod host;
pub mod index;
pub mod key;
pub mod keyfile;
pub mod manifest;
pub mod names;
pub mod path;
pub mod resources;
pub mod rotation;
mod text;
pub mod version;
