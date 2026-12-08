//! Marketplace media: the cover image and screenshots a marketplace shows for each plugin
//! it lists, in `media.json` beside its index, signed by the marketplace's key.
//!
//! The media are a file of their own, never fields of the index: the index format
//! refuses unknown fields, and browsers that read only formats 1 and 2 of the index must
//! keep reading every marketplace unchanged. A reader that does not know `media.json`
//! never fetches it. Its signature has its own domain ([`MEDIA_DOMAIN`]), so neither file's
//! signature verifies as the other's.
//!
//! Each entry names the plugin's id, version and the SHA-256 of its package, so media
//! apply only to the exact package the index lists; an entry for another version or
//! package is stale and ignored ([`Media::entry_for`]). The images themselves are
//! files beside the package (in the tree, or assets of the same GitHub release), at
//! addresses derived from the marketplace's base URL like the package's ([`media_url`]).
//! The file pins each image's type, dimensions, size and SHA-256.
//!
//! Images are hostile input. Only PNG, JPEG and WebP are accepted (no SVG, no animation),
//! sniffed from their bytes, and their structure is walked far enough to read the
//! dimensions the decoder will use: PNG chunks with their CRCs, JPEG markers up to the
//! scan, WebP's RIFF chunks and the VP8, VP8L or VP8X header. Pixel data is not decoded
//! here; whoever draws an image decodes it with a decoder that bounds its memory, and
//! should compare the decoded dimensions with the pinned ones ([`inspect`]).
//! Like the rest of the crate this module does no I/O.

use crate::index::{IndexError, Packages, package_url};
use crate::key::{KeyError, PublicKey, SIGNATURE_LEN, SigningKey, hex, hex_array};
use crate::manifest::check_id;
use crate::text::{check_plain, escape, quote};
use crate::version::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;

/// The domain string that starts every signed media file. It differs from the index's
/// and the package's, so no other signature verifies as a media file's.
pub const MEDIA_DOMAIN: &[u8] = b"plugin marketplace media v1\0";

/// The media file's name under the base URL.
pub const MEDIA_FILE: &str = "media.json";

/// Its signature's file name under the base URL: 64 raw bytes.
pub const MEDIA_SIGNATURE_FILE: &str = "media.json.sig";

/// The format this code reads and writes.
pub const FORMAT: u32 = 1;

/// Largest `media.json`, in bytes. An entry with a cover and six screenshots takes
/// about 2 KB.
pub const MAX_MEDIA: usize = 8 * 1024 * 1024;

/// Most screenshots of one plugin.
pub const MAX_SCREENSHOTS: usize = 6;

/// Longest screenshot caption, in characters. A caption is the image's text alternative.
pub const MAX_CAPTION: usize = 140;

/// Largest cover file, in bytes.
pub const MAX_COVER_BYTES: u64 = 1024 * 1024;

/// Largest screenshot file, in bytes.
pub const MAX_SCREENSHOT_BYTES: u64 = 2 * 1024 * 1024;

/// Cover widths: a cover is exactly 16:9, from 960 by 540 to 3840 by 2160 pixels.
pub const COVER_WIDTH: (u32, u32) = (960, 3840);

/// Screenshot widths and heights, in pixels. A screenshot is landscape, from square to
/// 21:9 ([`check_dimensions`]).
pub const SCREENSHOT_WIDTH: (u32, u32) = (640, 3840);
/// See [`SCREENSHOT_WIDTH`].
pub const SCREENSHOT_HEIGHT: (u32, u32) = (360, 2400);

/// Why a media file, its signature or an image is refused. Untrusted text in the
/// message is escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaError(String);

impl fmt::Display for MediaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MediaError {}

fn error(why: impl Into<String>) -> MediaError {
    MediaError(why.into())
}

/// The image formats a marketplace may show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageType {
    Png,
    Jpeg,
    Webp,
}

impl ImageType {
    /// The name the media file writes: `png`, `jpeg` or `webp`.
    pub fn name(self) -> &'static str {
        match self {
            ImageType::Png => "png",
            ImageType::Jpeg => "jpeg",
            ImageType::Webp => "webp",
        }
    }

    /// The extension of the image's file name: `png`, `jpg` or `webp`.
    pub fn extension(self) -> &'static str {
        match self {
            ImageType::Png => "png",
            ImageType::Jpeg => "jpg",
            ImageType::Webp => "webp",
        }
    }

    /// The type a file name's extension names (`.png`, `.jpg`, `.jpeg`, `.webp`, in any
    /// case), or `None`. Tools compare it with the type sniffed from the bytes, so a file
    /// is never served under a type it is not.
    pub fn from_file_name(name: &str) -> Option<ImageType> {
        let (_, extension) = name.rsplit_once('.')?;
        match extension.to_ascii_lowercase().as_str() {
            "png" => Some(ImageType::Png),
            "jpg" | "jpeg" => Some(ImageType::Jpeg),
            "webp" => Some(ImageType::Webp),
            _ => None,
        }
    }

    /// The MIME type a server sends with the image.
    pub fn mime(self) -> &'static str {
        match self {
            ImageType::Png => "image/png",
            ImageType::Jpeg => "image/jpeg",
            ImageType::Webp => "image/webp",
        }
    }
}

/// What an image is used for; each role has its own limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The large picture of a plugin's card and page: 16:9.
    Cover,
    /// One of up to [`MAX_SCREENSHOTS`] pictures of the plugin at work.
    Screenshot,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Role::Cover => "cover",
            Role::Screenshot => "screenshot",
        }
    }

    /// The largest file of this role, in bytes.
    pub fn max_bytes(self) -> u64 {
        match self {
            Role::Cover => MAX_COVER_BYTES,
            Role::Screenshot => MAX_SCREENSHOT_BYTES,
        }
    }
}

/// An image as the media file pins it: what its bytes are, read from them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub kind: ImageType,
    /// In pixels, as the image's own header states them.
    pub width: u32,
    pub height: u32,
    /// The file's size in bytes.
    pub size: u64,
    /// SHA-256 of the file.
    pub sha256: [u8; 32],
}

/// A screenshot and the text that describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screenshot {
    pub image: Image,
    /// Plain text, 1 to [`MAX_CAPTION`] characters: shown with the image and read out
    /// in its place.
    pub caption: String,
}

/// The media of one listed package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub version: Version,
    /// SHA-256 of the package the index lists for `id` at `version`.
    pub package_sha256: [u8; 32],
    pub cover: Option<Image>,
    /// In the order the marketplace shows them; at most [`MAX_SCREENSHOTS`]. An entry has
    /// a cover, a screenshot or both.
    pub screenshots: Vec<Screenshot>,
}

/// A checked media file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Media {
    /// The marketplace's key, which signs the file; the same key as its index's.
    pub key: PublicKey,
    /// Raised by every signing; never 0.
    pub serial: u64,
    /// Unique ids, in the order the file lists them.
    pub plugins: Vec<Entry>,
}

impl Media {
    /// The media of the package `entry` of an index lists: the entry with the same id,
    /// version and package SHA-256, or `None` (no media, or media of another package,
    /// which a reader ignores).
    pub fn entry_for(&self, entry: &crate::index::Entry) -> Option<&Entry> {
        self.plugins.iter().find(|m| {
            m.id == entry.id && m.version == entry.version && m.package_sha256 == entry.sha256
        })
    }

    /// The file as `media.json` holds it: pretty-printed JSON, ending with a line break.
    pub fn to_json(&self) -> Vec<u8> {
        let image = |i: &Image, caption: Option<&str>| raw::Image {
            kind: i.kind,
            width: i.width,
            height: i.height,
            size: i.size,
            sha256: hex(&i.sha256),
            caption: caption.map(str::to_string),
        };
        let raw = raw::Media {
            format: FORMAT,
            key: self.key.to_hex(),
            serial: self.serial,
            plugins: self
                .plugins
                .iter()
                .map(|e| raw::Entry {
                    id: e.id.clone(),
                    version: e.version.to_string(),
                    package_sha256: hex(&e.package_sha256),
                    cover: e.cover.as_ref().map(|c| image(c, None)),
                    screenshots: e
                        .screenshots
                        .iter()
                        .map(|s| image(&s.image, Some(&s.caption)))
                        .collect(),
                })
                .collect(),
        };
        #[expect(
            clippy::expect_used,
            reason = "every field is a string, a number or a list of them, and the map keys \
                      are field names, so serializing cannot fail"
        )]
        let mut out = serde_json::to_vec_pretty(&raw).expect("a media file always serializes");
        out.push(b'\n');
        out
    }
}

/// The file name of plugin `id`'s cover at `version`: `<id>-<version>-cover.<ext>`.
/// Ids are `[a-z0-9.-]` and versions `[0-9A-Za-z.-]`, so the name needs no escaping.
pub fn cover_file(id: &str, version: &Version, kind: ImageType) -> String {
    format!("{id}-{version}-cover.{}", kind.extension())
}

/// The file name of plugin `id`'s screenshot `number` (from 1) at `version`:
/// `<id>-<version>-screenshot-<number>.<ext>`.
pub fn screenshot_file(id: &str, version: &Version, number: usize, kind: ImageType) -> String {
    format!("{id}-{version}-screenshot-{number}.{}", kind.extension())
}

/// The address of `file` (a name [`cover_file`] or [`screenshot_file`] gave) of plugin
/// `id` at `version`, in the marketplace at `base` that keeps its packages as `packages`
/// says: beside the package, in `packages/<id>/` of the tree or as an asset of the
/// release `<id>-<version>`. Like a package's address it is derived, never read, so a
/// media file cannot send a reader to another host or repository.
pub fn media_url(
    base: &str,
    packages: Packages,
    id: &str,
    version: &Version,
    file: &str,
) -> Result<String, IndexError> {
    // The package's own address (which checks the base URL), with the package's file
    // name replaced by `file`.
    let package = package_url(base, packages, id, version)?;
    let directory = package
        .rsplit_once('/')
        .map(|(directory, _)| directory)
        .ok_or_else(|| crate::index::error(format!("{} has no path", quote(&package))))?;
    Ok(format!("{directory}/{file}"))
}

/// The JSON forms, in the order they are written. Derived struct deserialization
/// refuses duplicate fields; `deny_unknown_fields` refuses unknown ones.
mod raw {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Media {
        pub format: u32,
        pub key: String,
        pub serial: u64,
        pub plugins: Vec<Entry>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Entry {
        pub id: String,
        pub version: String,
        pub package_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cover: Option<Image>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub screenshots: Vec<Image>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Image {
        #[serde(rename = "type")]
        pub kind: ImageType,
        pub width: u32,
        pub height: u32,
        pub size: u64,
        pub sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub caption: Option<String>,
    }
}

/// Whether `value` holds a `null` anywhere: refused like a missing field, rather than
/// read as absent.
fn has_null(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => true,
        serde_json::Value::Array(list) => list.iter().any(has_null),
        serde_json::Value::Object(map) => map.values().any(has_null),
        _ => false,
    }
}

/// Whether every place the format has an object holds one (serde would read a struct
/// from an array of its values too).
fn objects_where_expected(tree: &serde_json::Value) -> bool {
    let is_object = serde_json::Value::is_object;
    tree.is_object()
        && tree
            .get("plugins")
            .and_then(serde_json::Value::as_array)
            .is_none_or(|list| {
                list.iter().all(|entry| {
                    is_object(entry)
                        && entry.get("cover").is_none_or(is_object)
                        && entry
                            .get("screenshots")
                            .and_then(serde_json::Value::as_array)
                            .is_none_or(|shots| shots.iter().all(is_object))
                })
            })
}

/// Parses and checks `media.json` without its signature: size, JSON shape, format, then
/// every field. Use [`open`] for a file from a marketplace; this is for tools that are
/// about to sign one.
pub fn parse(bytes: &[u8]) -> Result<Media, MediaError> {
    if bytes.len() > MAX_MEDIA {
        return Err(error(format!(
            "the media file is larger than {MAX_MEDIA} bytes"
        )));
    }
    let invalid = |err: serde_json::Error| {
        error(format!(
            "the media file is not valid: {}",
            escape(&err.to_string(), 300)
        ))
    };
    let tree: serde_json::Value = serde_json::from_slice(bytes).map_err(invalid)?;
    if has_null(&tree) {
        return Err(error("the media file has a null value"));
    }
    if !objects_where_expected(&tree) {
        return Err(error(
            "the media file is not a JSON object whose plugins, covers and screenshots \
             are objects",
        ));
    }
    if let Some(format) = tree.get("format")
        && format.as_u64() != Some(u64::from(FORMAT))
    {
        return Err(error(format!(
            "the media file's format is {}; this version reads format {FORMAT}",
            escape(&format.to_string(), 20)
        )));
    }
    let raw: raw::Media = serde_json::from_slice(bytes).map_err(invalid)?;
    check(raw)
}

fn check(raw: raw::Media) -> Result<Media, MediaError> {
    let key =
        PublicKey::from_hex(&raw.key).map_err(|e| error(format!("the media file's key: {e}")))?;
    if raw.serial == 0 || raw.serial > crate::index::MAX_SERIAL {
        return Err(error(format!(
            "the media file's serial is not 1 to {}",
            crate::index::MAX_SERIAL
        )));
    }
    if raw.plugins.len() > crate::index::MAX_PLUGINS {
        return Err(error(format!(
            "the media file lists more than {} plugins",
            crate::index::MAX_PLUGINS
        )));
    }
    let mut seen = HashSet::new();
    let mut plugins = Vec::with_capacity(raw.plugins.len());
    for (i, entry) in raw.plugins.into_iter().enumerate() {
        let entry = check_entry(entry).map_err(|why| error(format!("plugins[{i}]: {why}")))?;
        if !seen.insert(entry.id.clone()) {
            return Err(error(format!(
                "plugins[{i}]: the id {} is listed more than once",
                quote(&entry.id)
            )));
        }
        plugins.push(entry);
    }
    Ok(Media {
        key,
        serial: raw.serial,
        plugins,
    })
}

fn check_entry(raw: raw::Entry) -> Result<Entry, String> {
    check_id(&raw.id).map_err(|e| format!("id {} {e}", quote(&raw.id)))?;
    let version = Version::parse(&raw.version).map_err(|e| format!("version: {e}"))?;
    if version.to_string() != raw.version {
        return Err(format!(
            "version {} is not written in its canonical form",
            quote(&raw.version)
        ));
    }
    let package_sha256 = hex_array::<32>(&raw.package_sha256)
        .map_err(|e: KeyError| format!("package_sha256: {e}"))?;
    let cover = match raw.cover {
        Some(image) => {
            if image.caption.is_some() {
                return Err("the cover has a caption; only screenshots have one".to_string());
            }
            Some(check_pinned(&image, Role::Cover).map_err(|e| format!("cover: {e}"))?)
        }
        None => None,
    };
    if raw.screenshots.len() > MAX_SCREENSHOTS {
        return Err(format!("more than {MAX_SCREENSHOTS} screenshots"));
    }
    let mut screenshots = Vec::with_capacity(raw.screenshots.len());
    for (n, image) in raw.screenshots.iter().enumerate() {
        let at = |e: String| format!("screenshots[{n}]: {e}");
        let pinned = check_pinned(image, Role::Screenshot).map_err(at)?;
        let caption = image
            .caption
            .clone()
            .ok_or_else(|| at("has no caption".into()))?;
        check_caption(&caption).map_err(|e| at(e.to_string()))?;
        screenshots.push(Screenshot {
            image: pinned,
            caption,
        });
    }
    if cover.is_none() && screenshots.is_empty() {
        return Err("neither a cover nor a screenshot".to_string());
    }
    Ok(Entry {
        id: raw.id,
        version,
        package_sha256,
        cover,
        screenshots,
    })
}

/// Checks a screenshot's caption: plain text of 1 to [`MAX_CAPTION`] characters, by the
/// manifest's rules for plain text.
pub fn check_caption(caption: &str) -> Result<(), MediaError> {
    check_plain(caption, 1, MAX_CAPTION).map_err(|e| error(format!("caption {e}")))
}

/// An image as the file pins it, held to its role's limits.
fn check_pinned(raw: &raw::Image, role: Role) -> Result<Image, String> {
    let sha256 = hex_array::<32>(&raw.sha256).map_err(|e: KeyError| format!("sha256: {e}"))?;
    if raw.size == 0 || raw.size > role.max_bytes() {
        return Err(format!("size is not 1 to {} bytes", role.max_bytes()));
    }
    check_dimensions(raw.width, raw.height, role)?;
    Ok(Image {
        kind: raw.kind,
        width: raw.width,
        height: raw.height,
        size: raw.size,
        sha256,
    })
}

/// Checks an image's dimensions against its role: a cover exactly 16:9 with a width in
/// [`COVER_WIDTH`]; a screenshot within [`SCREENSHOT_WIDTH`] and [`SCREENSHOT_HEIGHT`],
/// at least as wide as high and at most 21:9.
pub fn check_dimensions(width: u32, height: u32, role: Role) -> Result<(), String> {
    let (w, h) = (u64::from(width), u64::from(height));
    match role {
        Role::Cover => {
            if !(COVER_WIDTH.0..=COVER_WIDTH.1).contains(&width) || w * 9 != h * 16 {
                return Err(format!(
                    "is {width} by {height} pixels; a cover is exactly 16:9, from {} by {} \
                     to {} by {}",
                    COVER_WIDTH.0,
                    COVER_WIDTH.0 / 16 * 9,
                    COVER_WIDTH.1,
                    COVER_WIDTH.1 / 16 * 9
                ));
            }
        }
        Role::Screenshot => {
            let fits = (SCREENSHOT_WIDTH.0..=SCREENSHOT_WIDTH.1).contains(&width)
                && (SCREENSHOT_HEIGHT.0..=SCREENSHOT_HEIGHT.1).contains(&height);
            if !fits || w < h || w * 9 > h * 21 {
                return Err(format!(
                    "is {width} by {height} pixels; a screenshot is {} to {} wide, {} to {} \
                     high, and from square to 21:9",
                    SCREENSHOT_WIDTH.0,
                    SCREENSHOT_WIDTH.1,
                    SCREENSHOT_HEIGHT.0,
                    SCREENSHOT_HEIGHT.1
                ));
            }
        }
    }
    Ok(())
}

/// What `bytes` are as an image for `role`: its type and dimensions read from its own
/// headers, its size and SHA-256. Refused: anything but a PNG, JPEG or WebP whose
/// structure holds together (see the module documentation), animation, and a size or
/// dimensions outside the role's limits.
pub fn inspect(bytes: &[u8], role: Role) -> Result<Image, MediaError> {
    let size = bytes.len() as u64;
    if size > role.max_bytes() {
        return Err(error(format!(
            "the {} is {size} bytes; at most {} are allowed",
            role.name(),
            role.max_bytes()
        )));
    }
    let (kind, width, height) =
        sniff(bytes).map_err(|e| error(format!("the {}: {e}", role.name())))?;
    check_dimensions(width, height, role).map_err(|e| error(format!("the {} {e}", role.name())))?;
    Ok(Image {
        kind,
        width,
        height,
        size,
        sha256: Sha256::digest(bytes).into(),
    })
}

/// Checks that `bytes`, downloaded for `pinned`, are that image: the size and SHA-256
/// first, before anything of the bytes is read, then [`inspect`] again, which must find
/// the pinned type and dimensions.
pub fn check_image(pinned: &Image, role: Role, bytes: &[u8]) -> Result<(), MediaError> {
    if bytes.len() as u64 != pinned.size {
        return Err(error(format!(
            "the {} is {} bytes, the media file lists {}",
            role.name(),
            bytes.len(),
            pinned.size
        )));
    }
    if Sha256::digest(bytes).as_slice() != pinned.sha256 {
        return Err(error(format!(
            "the {}'s SHA-256 is not the one the media file lists",
            role.name()
        )));
    }
    let found = inspect(bytes, role)?;
    if found != *pinned {
        return Err(error(format!(
            "the {} is a {} of {} by {} pixels, the media file lists a {} of {} by {}",
            role.name(),
            found.kind.name(),
            found.width,
            found.height,
            pinned.kind.name(),
            pinned.width,
            pinned.height
        )));
    }
    Ok(())
}

/// Signs `media` (the bytes of `media.json`) with the marketplace's key: the contents of
/// `media.json.sig`.
pub fn sign(media: &[u8], key: &SigningKey) -> [u8; SIGNATURE_LEN] {
    key.sign(MEDIA_DOMAIN, &[media])
}

/// Opens a marketplace's media file: verifies `signature` over `bytes` with `key` (the
/// key the marketplace's index verified with), then parses it and requires it to name
/// that key.
pub fn open(bytes: &[u8], signature: &[u8], key: &PublicKey) -> Result<Media, MediaError> {
    if bytes.len() > MAX_MEDIA {
        return Err(error(format!(
            "the media file is larger than {MAX_MEDIA} bytes"
        )));
    }
    let Ok(signature) = <&[u8; SIGNATURE_LEN]>::try_from(signature) else {
        return Err(error(format!(
            "the media file's signature is {} bytes, not {SIGNATURE_LEN}",
            signature.len()
        )));
    };
    key.verify(MEDIA_DOMAIN, &[bytes], signature).map_err(|_| {
        error("the media file's signature does not verify with the marketplace's key")
    })?;
    let media = parse(bytes)?;
    if media.key != *key {
        return Err(error(format!(
            "the media file names the key {}, not the marketplace's key {}",
            media.key.fingerprint(),
            key.fingerprint()
        )));
    }
    Ok(media)
}

// ------------------------------------------------------------------ image headers

/// The type and dimensions of an image, from its structure.
fn sniff(bytes: &[u8]) -> Result<(ImageType, u32, u32), String> {
    if bytes.starts_with(PNG_SIGNATURE) {
        let (w, h) = png(bytes)?;
        Ok((ImageType::Png, w, h))
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        let (w, h) = jpeg(bytes)?;
        Ok((ImageType::Jpeg, w, h))
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        let (w, h) = webp(bytes)?;
        Ok((ImageType::Webp, w, h))
    } else {
        Err("is not a PNG, JPEG or WebP image".to_string())
    }
}

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    let b = bytes.get(at..at + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

/// CRC-32 as PNG uses it (ISO 3309, polynomial 0xEDB88320, reflected).
fn crc32(parts: &[&[u8]]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for part in parts {
        for &byte in *part {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
    }
    !crc
}

/// A PNG's dimensions: every chunk's length and CRC holds, IHDR comes first with valid
/// values, at least one IDAT, no animation (acTL), and IEND ends the file.
fn png(bytes: &[u8]) -> Result<(u32, u32), String> {
    let truncated = || "is a truncated PNG".to_string();
    let mut at = PNG_SIGNATURE.len();
    let mut size = None;
    let mut idat = false;
    loop {
        let length = be32(bytes, at).ok_or_else(truncated)?;
        if length > 0x7FFF_FFFF {
            return Err("is a PNG with a chunk longer than 2^31 - 1 bytes".to_string());
        }
        let data_start = at + 8;
        let data_end = data_start
            .checked_add(length as usize)
            .ok_or_else(truncated)?;
        let crc = be32(bytes, data_end).ok_or_else(truncated)?;
        let kind = &bytes[at + 4..data_start];
        let data = &bytes[data_start..data_end];
        if !kind.iter().all(u8::is_ascii_alphabetic) {
            return Err("is a PNG with a malformed chunk type".to_string());
        }
        if crc32(&[kind, data]) != crc {
            return Err(format!(
                "is a PNG whose {} chunk fails its CRC",
                escape(&String::from_utf8_lossy(kind), 4)
            ));
        }
        match (size, kind) {
            (None, b"IHDR") => size = Some(ihdr(data)?),
            (None, _) => return Err("is a PNG that does not start with IHDR".to_string()),
            (Some(_), b"IHDR") => return Err("is a PNG with two IHDR chunks".to_string()),
            (Some(_), b"acTL") => return Err("is an animated PNG".to_string()),
            (Some(_), b"IDAT") => idat = true,
            (Some(dimensions), b"IEND") => {
                if length != 0 || data_end + 4 != bytes.len() {
                    return Err("is a PNG with data after IEND".to_string());
                }
                if !idat {
                    return Err("is a PNG without image data".to_string());
                }
                return Ok(dimensions);
            }
            _ => {}
        }
        at = data_end + 4;
    }
}

/// The width and height an IHDR chunk states, with its other fields valid.
fn ihdr(data: &[u8]) -> Result<(u32, u32), String> {
    let [
        w0,
        w1,
        w2,
        w3,
        h0,
        h1,
        h2,
        h3,
        depth,
        color,
        compression,
        filter,
        interlace,
    ] = data
    else {
        return Err("is a PNG whose IHDR is not 13 bytes".to_string());
    };
    let width = u32::from_be_bytes([*w0, *w1, *w2, *w3]);
    let height = u32::from_be_bytes([*h0, *h1, *h2, *h3]);
    if width == 0 || height == 0 || width > 0x7FFF_FFFF || height > 0x7FFF_FFFF {
        return Err("is a PNG with a zero or out-of-range dimension".to_string());
    }
    let depth_ok = match color {
        0 => matches!(depth, 1 | 2 | 4 | 8 | 16),
        3 => matches!(depth, 1 | 2 | 4 | 8),
        2 | 4 | 6 => matches!(depth, 8 | 16),
        _ => false,
    };
    if !depth_ok || *compression != 0 || *filter != 0 || *interlace > 1 {
        return Err("is a PNG whose IHDR states an invalid format".to_string());
    }
    Ok((width, height))
}

/// A JPEG's dimensions: markers with valid lengths from SOI to the first scan, exactly
/// one baseline, extended or progressive Huffman frame (SOF0 to SOF2) with one or three
/// components before it, and EOI at the end of the file.
fn jpeg(bytes: &[u8]) -> Result<(u32, u32), String> {
    let truncated = || "is a truncated JPEG".to_string();
    if !bytes.ends_with(&[0xFF, 0xD9]) {
        return Err("is a JPEG that does not end with EOI".to_string());
    }
    let mut at = 2;
    let mut size = None;
    loop {
        if *bytes.get(at).ok_or_else(truncated)? != 0xFF {
            return Err("is a JPEG with data between its markers".to_string());
        }
        // Any number of fill bytes may precede a marker.
        while bytes.get(at + 1) == Some(&0xFF) {
            at += 1;
        }
        let marker = *bytes.get(at + 1).ok_or_else(truncated)?;
        let length = usize::from(be16(bytes, at + 2).ok_or_else(truncated)?);
        if !matches!(marker, 0xC0..=0xFE) || marker == 0xD8 || (0xD0..=0xD9).contains(&marker) {
            return Err(format!(
                "is a JPEG with the marker {marker:#04X} before its scan"
            ));
        }
        if length < 2 || at + 2 + length > bytes.len() {
            return Err(truncated());
        }
        let segment = &bytes[at + 4..at + 2 + length];
        match marker {
            0xC0..=0xC2 => {
                if size.is_some() {
                    return Err("is a JPEG with two frames".to_string());
                }
                let [_precision, h0, h1, w0, w1, components, rest @ ..] = segment else {
                    return Err("is a JPEG with a short frame header".to_string());
                };
                if !matches!(components, 1 | 3) || rest.len() != 3 * usize::from(*components) {
                    return Err(
                        "is a JPEG whose frame has neither one nor three components".to_string()
                    );
                }
                let height = u32::from(u16::from_be_bytes([*h0, *h1]));
                let width = u32::from(u16::from_be_bytes([*w0, *w1]));
                if width == 0 || height == 0 {
                    return Err("is a JPEG with a zero dimension".to_string());
                }
                size = Some((width, height));
            }
            0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
                return Err(
                    "is a lossless, hierarchical or arithmetic-coded JPEG, which browsers do \
                     not all draw"
                        .to_string(),
                );
            }
            0xDA => {
                return size.ok_or_else(|| "is a JPEG whose scan comes before its frame".into());
            }
            _ => {}
        }
        at += 2 + length;
    }
}

/// A WebP's dimensions: the RIFF size is the file's, chunks are well formed and end with
/// the file, and the image is a still lossy (VP8) or lossless (VP8L) bitstream, alone or
/// after an extended header (VP8X) whose canvas matches it. Animation is refused, and so
/// is any chunk the format does not define.
fn webp(bytes: &[u8]) -> Result<(u32, u32), String> {
    let truncated = || "is a truncated WebP".to_string();
    let riff = le32(bytes, 4).ok_or_else(truncated)? as usize;
    if riff.checked_add(8) != Some(bytes.len()) {
        return Err("is a WebP whose RIFF size is not its file's".to_string());
    }
    let mut chunks = Vec::new();
    let mut at = 12;
    while at < bytes.len() {
        let kind: [u8; 4] = bytes
            .get(at..at + 4)
            .and_then(|k| k.try_into().ok())
            .ok_or_else(truncated)?;
        let length = le32(bytes, at + 4).ok_or_else(truncated)? as usize;
        let end = (at + 8).checked_add(length).ok_or_else(truncated)?;
        let data = bytes.get(at + 8..end).ok_or_else(truncated)?;
        chunks.push((kind, data));
        // Chunks are padded to an even length.
        at = end + (length & 1);
    }
    if at != bytes.len() {
        return Err(truncated());
    }
    let mut chunks = chunks.into_iter();
    let (first, data) = chunks.next().ok_or_else(truncated)?;
    match &first {
        b"VP8 " | b"VP8L" => {
            if chunks.next().is_some() {
                return Err("is a simple WebP with more than one chunk".to_string());
            }
            bitstream(&first, data)
        }
        b"VP8X" => {
            let [flags, _, _, _, w0, w1, w2, h0, h1, h2] = data else {
                return Err("is a WebP whose VP8X header is not 10 bytes".to_string());
            };
            if flags & 0x02 != 0 {
                return Err("is an animated WebP".to_string());
            }
            let canvas = (
                u32::from_le_bytes([*w0, *w1, *w2, 0]) + 1,
                u32::from_le_bytes([*h0, *h1, *h2, 0]) + 1,
            );
            let mut image = None;
            for (kind, data) in chunks {
                match &kind {
                    b"VP8 " | b"VP8L" if image.is_none() => image = Some(bitstream(&kind, data)?),
                    b"VP8 " | b"VP8L" => {
                        return Err("is a WebP with two image bitstreams".to_string());
                    }
                    b"ICCP" | b"ALPH" | b"EXIF" | b"XMP " => {}
                    b"ANIM" | b"ANMF" => return Err("is an animated WebP".to_string()),
                    _ => {
                        return Err(format!(
                            "is a WebP with the unknown chunk {}",
                            quote(&String::from_utf8_lossy(&kind))
                        ));
                    }
                }
            }
            let image = image.ok_or_else(|| "is a WebP without an image bitstream".to_string())?;
            if image != canvas {
                return Err("is a WebP whose canvas and image differ in size".to_string());
            }
            Ok(image)
        }
        _ => Err("is a WebP that does not start with VP8, VP8L or VP8X".to_string()),
    }
}

/// The dimensions a VP8 key frame or a VP8L header states.
fn bitstream(kind: &[u8; 4], data: &[u8]) -> Result<(u32, u32), String> {
    if kind == b"VP8 " {
        let [tag, _, _, 0x9D, 0x01, 0x2A, w0, w1, h0, h1, ..] = data else {
            return Err("is a WebP whose VP8 data is not a key frame".to_string());
        };
        if tag & 1 != 0 {
            return Err("is a WebP whose VP8 data is not a key frame".to_string());
        }
        let width = u32::from(u16::from_le_bytes([*w0, *w1]) & 0x3FFF);
        let height = u32::from(u16::from_le_bytes([*h0, *h1]) & 0x3FFF);
        if width == 0 || height == 0 {
            return Err("is a WebP with a zero dimension".to_string());
        }
        Ok((width, height))
    } else {
        let [0x2F, b0, b1, b2, b3, ..] = data else {
            return Err("is a WebP whose VP8L data has no signature".to_string());
        };
        let bits = u32::from_le_bytes([*b0, *b1, *b2, *b3]);
        if bits >> 29 != 0 {
            return Err("is a WebP whose VP8L version is not 0".to_string());
        }
        Ok(((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1))
    }
}

#[cfg(test)]
mod tests;
