//! Paths of files inside a package.
//!
//! A package has no directories, links or permissions: a path is only a name, and the
//! same rules apply to the paths in the container and to the paths a manifest names, so
//! a manifest can only refer to names the container can hold. Only lowercase ASCII is
//! allowed, which leaves no room for look-alike or case-folded duplicates.

use std::fmt;

/// Longest package path, in bytes.
pub const MAX_PATH: usize = 128;

/// Most segments in a package path.
pub const MAX_SEGMENTS: usize = 4;

/// Paths a manifest may not name as one of its files: the manifest itself, and the key
/// rotation statement that the container reader checks on its own.
const RESERVED: &[&str] = &["plugin.json", "key-rotation.json"];

/// The kind of file a manifest expects at a path, named by its extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// A JSON document (`.json`).
    Json,
    /// A PNG image (`.png`).
    Png,
    /// A WebAssembly module (`.wasm`).
    Wasm,
    /// A JavaScript module built by the JavaScript SDK (`.js`, ADR 0030).
    Js,
    /// Plain text (`.txt`), such as a filter list.
    Txt,
    /// A style sheet (`.css`) of a content script.
    Css,
}

impl FileKind {
    /// The extension, without the dot.
    pub fn extension(self) -> &'static str {
        match self {
            FileKind::Json => "json",
            FileKind::Png => "png",
            FileKind::Wasm => "wasm",
            FileKind::Js => "js",
            FileKind::Txt => "txt",
            FileKind::Css => "css",
        }
    }
}

/// A valid path of a file in the package, as a manifest names it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PackagePath(String);

impl PackagePath {
    /// Parses a path the manifest expects to hold a file of `kind`: 1 to
    /// [`MAX_PATH`] bytes of `[a-z0-9._-]` segments separated by `/`, at most
    /// [`MAX_SEGMENTS`] segments, no empty, `.` or `..` segment, ending in `kind`'s
    /// extension, and not one of the paths reserved for the container itself.
    pub fn parse(path: &str, kind: FileKind) -> Result<PackagePath, String> {
        if extension(path)? != kind.extension() {
            return Err(format!("is not a .{} file", kind.extension()));
        }
        if RESERVED.contains(&path) {
            return Err("names a file the package reserves for itself".to_string());
        }
        Ok(PackagePath(path.to_string()))
    }

    /// The path as the package spells it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Checks the rules every package path follows, in the container and in the manifest:
/// 1 to [`MAX_PATH`] bytes of `[a-z0-9._-]` segments separated by `/`, at most
/// [`MAX_SEGMENTS`] segments, no empty, `.` or `..` segment, and a last segment with a
/// non-empty name before its extension. Returns the extension, without the dot.
pub(crate) fn extension(path: &str) -> Result<&str, String> {
    if path.is_empty() {
        return Err("is empty".to_string());
    }
    if path.len() > MAX_PATH {
        return Err(format!("is longer than {MAX_PATH} bytes"));
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() > MAX_SEGMENTS {
        return Err(format!("has more than {MAX_SEGMENTS} segments"));
    }
    for segment in &segments {
        if segment.is_empty() || *segment == "." || *segment == ".." {
            return Err("has an empty, . or .. segment".to_string());
        }
        if !segment.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        }) {
            return Err("has characters other than a-z, 0-9, ., _, - and /".to_string());
        }
    }
    let name = segments.last().copied().unwrap_or_default();
    match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => Ok(extension),
        _ => Err("has no extension".to_string()),
    }
}

impl fmt::Display for PackagePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_plain_package_paths() {
        for (path, kind) in [
            ("icon.png", FileKind::Png),
            ("widgets/now.json", FileKind::Json),
            ("a/b/c/d.json", FileKind::Json),
            ("logic/weather_v2-final.wasm", FileKind::Wasm),
            ("..icon.png", FileKind::Png),
            ("sources/current.data.json", FileKind::Json),
        ] {
            assert_eq!(PackagePath::parse(path, kind).unwrap().as_str(), path);
        }
    }

    #[test]
    fn refuses_hostile_paths() {
        for path in [
            "",
            "/icon.png",
            "./icon.png",
            "../icon.png",
            "a/../icon.png",
            "a//icon.png",
            "a/./icon.png",
            "a/",
            "a\\icon.png",
            "Icon.png",
            "icon.PNG",
            "icon.Png",
            "icön.png",
            "ic\u{0}on.png",
            "ic on.png",
            "icon.png\n",
            "ic\u{202E}gnp.png",
            "a/b/c/d/icon.png",
            ".png",
            "a/.png",
            "icon",
            "icon.json",
            "icon.png.json",
            "icon.png/",
            "C:/icon.png",
            "%2e%2e/icon.png",
        ] {
            assert!(
                PackagePath::parse(path, FileKind::Png).is_err(),
                "{path:?} accepted"
            );
        }
    }

    #[test]
    fn suggestion_row_icons_take_exactly_the_png_paths_a_package_can_hold() {
        // `ipc` checks a row's package icon without this crate; both must agree on every
        // path, the accepted and the hostile ones above alike.
        let longest = format!("{}.png", "a".repeat(MAX_PATH - 4));
        let too_long = format!("{}.png", "a".repeat(MAX_PATH - 3));
        for path in [
            "icon.png",
            "icons/book.png",
            "a/b/c/d.png",
            "..icon.png",
            "a.png.png",
            longest.as_str(),
            too_long.as_str(),
            "",
            "/icon.png",
            "./icon.png",
            "../icon.png",
            "a/../icon.png",
            "a//icon.png",
            "a/./icon.png",
            "a\\icon.png",
            "Icon.png",
            "icon.PNG",
            "ic\u{0}on.png",
            "ic on.png",
            "icon.png\n",
            "a/b/c/d/icon.png",
            ".png",
            "a/.png",
            "icon.png/",
            "C:/icon.png",
            "%2e%2e/icon.png",
            "icon.json",
        ] {
            let package = PackagePath::parse(path, FileKind::Png).is_ok();
            let icon = ipc::names::RowIcon::new(path)
                .ok()
                .and_then(|icon| icon.package_path().map(str::to_owned));
            assert_eq!(icon.is_some(), package, "{path:?}");
        }
    }

    #[test]
    fn refuses_the_paths_the_container_reserves() {
        for path in RESERVED {
            assert!(PackagePath::parse(path, FileKind::Json).is_err(), "{path}");
        }
        assert!(PackagePath::parse("widgets/plugin.json", FileKind::Json).is_ok());
    }

    #[test]
    fn length_at_and_past_the_limit() {
        let at = format!("{}.png", "a".repeat(MAX_PATH - 4));
        assert!(PackagePath::parse(&at, FileKind::Png).is_ok());
        let past = format!("{}.png", "a".repeat(MAX_PATH - 3));
        assert!(PackagePath::parse(&past, FileKind::Png).is_err());
    }

    #[test]
    fn every_kind_needs_its_own_extension() {
        let kinds = [
            FileKind::Json,
            FileKind::Png,
            FileKind::Wasm,
            FileKind::Js,
            FileKind::Txt,
            FileKind::Css,
        ];
        for kind in kinds {
            let path = format!("file.{}", kind.extension());
            assert!(PackagePath::parse(&path, kind).is_ok());
            for other in kinds {
                if other != kind {
                    assert!(PackagePath::parse(&path, other).is_err());
                }
            }
        }
    }
}
