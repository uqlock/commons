//! The package container: one file holding a plugin's files, each listed in a header
//! with its SHA-256, and the publisher's Ed25519 signature over that header.
//!
//! A package may come from anyone, so it is read as hostile input. The layout is a
//! simple one instead of zip or tar, so there is one way to read it: no directories,
//! links, permissions, compression or duplicate names, every count and size bounded,
//! and no byte that is not accounted for. Every accepted package has exactly one
//! encoding: entries after the manifest are sorted, and writing what was read gives the
//! same bytes. The signature covers the header byte for byte, never a re-serialization,
//! and the header carries each file's digest, so the signature covers every file.
//!
//! Layout (integers little-endian):
//!
//! ```text
//! magic          8   "PLUGPKG\0"
//! version        2   1
//! entry_count    2   1..=256
//! entry × entry_count
//!   path_len     1   1..=128
//!   path             UTF-8
//!   size         4   0..=8 MiB
//!   sha256      32
//! key           32   Ed25519 public key of the publisher
//! signature     64   Ed25519 signature
//! contents           the files' bytes, in entry order, no padding
//! ```
//!
//! Reading is in steps, in the order the browser applies them: [`read`] checks the
//! layout, [`Container::verify`] the signature, every digest and the key rotation chain,
//! and [`Package::check_manifest`] what the parsed manifest names against the files.
//! Nothing in a package is used before it is verified.

use crate::key::{KeyError, PUBLIC_KEY_LEN, PublicKey, SIGNATURE_LEN, SigningKey};
use crate::manifest::Manifest;
use crate::path::{MAX_PATH, PackagePath, extension};
use crate::rotation::{Rotation, RotationError};
use crate::text::quote;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;

/// The bytes a package starts with.
pub const MAGIC: [u8; 8] = *b"PLUGPKG\0";
/// The one container format version this crate reads and writes.
pub const FORMAT_VERSION: u16 = 1;
/// Most files in a package.
pub const MAX_ENTRIES: usize = 256;
/// Largest file in a package, in bytes.
pub const MAX_FILE: usize = 8 * 1024 * 1024;
/// Largest package, header included, in bytes.
pub const MAX_PACKAGE: usize = 16 * 1024 * 1024;
/// Largest icon, in bytes.
pub const MAX_ICON: usize = 256 * 1024;
/// The manifest's path, always the first entry.
pub const MANIFEST_PATH: &str = "plugin.json";
/// The key rotation chain's path, when the package carries one.
pub const ROTATION_PATH: &str = "key-rotation.json";
/// The file extensions a package may hold, without the dot. A `.wasm` or `.js` file must
/// be the one module the manifest's `logic.module` names. Each is there for: `json` the
/// manifest, contributions' declarations, settings schemas, themes and the rotation
/// chain; `png` icons; `wasm` and `js` the plugin's logic (`js` from the JavaScript SDK,
/// ADR 0030); `txt` licences, notices and filter lists; `css` content scripts' style
/// sheets.
pub const EXTENSIONS: &[&str] = &["json", "png", "wasm", "js", "txt", "css"];

/// The domain string that starts every signed package header. It does not contain the
/// product's name and never changes with a rename.
pub const PACKAGE_DOMAIN: &[u8] = b"plugin package v1\0";

/// Length of a SHA-256 digest.
const DIGEST_LEN: usize = 32;

/// Why a package is refused. Untrusted text in the message is escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerError {
    /// The bytes are not a well-formed package.
    Layout(String),
    /// The package has not been signed (its key and signature are zero).
    Unsigned,
    /// The package's public key is refused.
    Key(KeyError),
    /// The signature does not verify with the package's key.
    Signature,
    /// The named file's contents do not match the digest in the header.
    Digest(String),
    /// The key rotation chain is refused.
    Rotation(RotationError),
    /// The files do not match what the manifest names.
    Contents(String),
}

impl fmt::Display for ContainerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContainerError::Layout(why) => write!(f, "not a valid plugin package: {why}"),
            ContainerError::Unsigned => f.write_str("the package is not signed"),
            ContainerError::Key(why) => write!(f, "the package's publisher key: {why}"),
            ContainerError::Signature => {
                f.write_str("the package's signature does not verify: it was changed after signing")
            }
            ContainerError::Digest(path) => write!(
                f,
                "the contents of {path} do not match the package's header: the package \
                 was changed after signing"
            ),
            ContainerError::Rotation(why) => write!(f, "{why}"),
            ContainerError::Contents(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for ContainerError {}

fn layout(why: impl Into<String>) -> ContainerError {
    ContainerError::Layout(why.into())
}

/// One file of a package. Its contents are unverified until the package is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<'a> {
    path: &'a str,
    digest: [u8; DIGEST_LEN],
    contents: &'a [u8],
}

impl<'a> Entry<'a> {
    /// The file's path.
    pub fn path(&self) -> &'a str {
        self.path
    }

    /// The SHA-256 the header states for the file.
    pub fn digest(&self) -> &[u8; DIGEST_LEN] {
        &self.digest
    }

    /// The file's bytes.
    pub fn contents(&self) -> &'a [u8] {
        self.contents
    }
}

/// A package whose layout is valid; its signature and digests are not checked yet.
#[derive(Debug)]
pub struct Container<'a> {
    bytes: &'a [u8],
    entries: Vec<Entry<'a>>,
    /// Offset just past the key: the signed header is `bytes[..header_end]`.
    header_end: usize,
}

/// Bounded reads from the package, naming what was cut short.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize, what: &str) -> Result<&'a [u8], ContainerError> {
        match self.bytes.get(self.pos..self.pos.saturating_add(len)) {
            Some(slice) => {
                self.pos += len;
                Ok(slice)
            }
            None => Err(layout(format!("it ends inside {what}"))),
        }
    }

    fn array<const N: usize>(&mut self, what: &str) -> Result<[u8; N], ContainerError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N, what)?);
        Ok(out)
    }
}

/// Checks the path of a file in the package: the rules of every package path (see
/// [`crate::path`]) and an extension of [`EXTENSIONS`]. Paths are lowercase ASCII only,
/// so two paths that differ only in case cannot both exist.
pub fn check_entry_path(path: &str) -> Result<(), String> {
    let extension = extension(path)?;
    if !EXTENSIONS.contains(&extension) {
        return Err(format!(
            "has an extension other than .{}",
            EXTENSIONS.join(", .")
        ));
    }
    Ok(())
}

/// Reads and checks a package's layout: size, magic, format version, entry count, each
/// entry's path and size, the order of the entries, and that the files' sizes add up to
/// exactly the bytes after the header. The manifest must be the first entry, the
/// others sorted by their path's bytes, each path once, at most one `.wasm` file, and
/// no path may be the directory of another. Neither the signature nor the digests are
/// checked; [`Container::verify`] does that.
pub fn read(bytes: &[u8]) -> Result<Container<'_>, ContainerError> {
    if bytes.len() > MAX_PACKAGE {
        return Err(layout(format!(
            "it is larger than {} MiB",
            MAX_PACKAGE / (1024 * 1024)
        )));
    }
    let mut reader = Reader { bytes, pos: 0 };
    if reader.take(MAGIC.len(), "the magic")? != MAGIC {
        return Err(layout("it does not start with the package magic"));
    }
    let version = u16::from_le_bytes(reader.array("the format version")?);
    if version != FORMAT_VERSION {
        return Err(layout(format!(
            "its format version is {version}; this browser reads version {FORMAT_VERSION}"
        )));
    }
    let count = usize::from(u16::from_le_bytes(reader.array("the entry count")?));
    if count == 0 || count > MAX_ENTRIES {
        return Err(layout(format!(
            "it lists {count} files, not 1 to {MAX_ENTRIES}"
        )));
    }
    let mut headers = Vec::with_capacity(count);
    for i in 0..count {
        let what = format!("entry {i}");
        let [path_len] = reader.array::<1>(&what)?;
        let path_len = usize::from(path_len);
        if path_len == 0 || path_len > MAX_PATH {
            return Err(layout(format!(
                "{what}: its path is {path_len} bytes long, not 1 to {MAX_PATH}"
            )));
        }
        let path = reader.take(path_len, &what)?;
        let path = std::str::from_utf8(path)
            .map_err(|_| layout(format!("{what}: its path is not UTF-8")))?;
        check_entry_path(path)
            .map_err(|why| layout(format!("{what}: the path {} {why}", quote(path))))?;
        let size = u32::from_le_bytes(reader.array(&what)?);
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        if size > MAX_FILE {
            return Err(layout(format!(
                "{what}: {} is larger than {} MiB",
                quote(path),
                MAX_FILE / (1024 * 1024)
            )));
        }
        let digest = reader.array(&what)?;
        headers.push((path, size, digest));
    }
    reader.take(PUBLIC_KEY_LEN, "the publisher key")?;
    let header_end = reader.pos;
    reader.take(SIGNATURE_LEN, "the signature")?;

    let following = bytes.len() - reader.pos;
    // At most 256 sizes of at most 8 MiB each: the sum fits in any usize of 32 bits
    // or more.
    let total: usize = headers.iter().map(|(_, size, _)| size).sum();
    if total != following {
        return Err(layout(format!(
            "the files' sizes add up to {total} bytes, but {following} bytes follow the header"
        )));
    }
    check_names(headers.iter().map(|(path, _, _)| *path))?;

    let mut entries = Vec::with_capacity(count);
    let mut offset = reader.pos;
    for (path, size, digest) in headers {
        entries.push(Entry {
            path,
            digest,
            contents: &bytes[offset..offset + size],
        });
        offset += size;
    }
    Ok(Container {
        bytes,
        entries,
        header_end,
    })
}

/// The rules between paths: the manifest first, the others in ascending byte order
/// (so each once), at most one module, and no path that is another's directory.
fn check_names<'a>(paths: impl Iterator<Item = &'a str>) -> Result<(), ContainerError> {
    let paths: Vec<&str> = paths.collect();
    if paths.first() != Some(&MANIFEST_PATH) {
        return Err(layout(format!("the first file is not {MANIFEST_PATH}")));
    }
    for pair in paths[1..].windows(2) {
        if pair[0].as_bytes() >= pair[1].as_bytes() {
            return Err(layout(format!(
                "{} is listed after {}: files after {MANIFEST_PATH} must be sorted, each \
                 once",
                quote(pair[1]),
                quote(pair[0])
            )));
        }
    }
    if let Some(path) = paths[1..].iter().find(|path| **path == MANIFEST_PATH) {
        return Err(layout(format!("{} is listed twice", quote(path))));
    }
    if paths.iter().filter(|path| path.ends_with(".wasm")).count() > 1 {
        return Err(layout("it holds more than one .wasm module"));
    }
    let directories: HashSet<&str> = paths
        .iter()
        .flat_map(|path| path.match_indices('/').map(|(i, _)| &path[..i]))
        .collect();
    if let Some(path) = paths.iter().find(|path| directories.contains(*path)) {
        return Err(layout(format!(
            "{} is both a file and the directory of another file",
            quote(path)
        )));
    }
    Ok(())
}

impl<'a> Container<'a> {
    /// The files, the manifest first.
    pub fn entries(&self) -> &[Entry<'a>] {
        &self.entries
    }

    /// The public key bytes in the header, unchecked.
    pub fn key_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut key = [0u8; PUBLIC_KEY_LEN];
        key.copy_from_slice(&self.bytes[self.header_end - PUBLIC_KEY_LEN..self.header_end]);
        key
    }

    fn signature_bytes(&self) -> [u8; SIGNATURE_LEN] {
        let mut signature = [0u8; SIGNATURE_LEN];
        signature.copy_from_slice(&self.bytes[self.header_end..self.header_end + SIGNATURE_LEN]);
        signature
    }

    /// Whether the key and signature are all zero, as [`write`] leaves them.
    pub fn is_unsigned(&self) -> bool {
        self.key_bytes() == [0; PUBLIC_KEY_LEN] && self.signature_bytes() == [0; SIGNATURE_LEN]
    }

    /// Verifies the package, in order: it is signed, its key is a valid public key, the
    /// signature over [`PACKAGE_DOMAIN`] and the header from the magic up to and
    /// including the key verifies with that key, every file matches its digest, and a
    /// key rotation chain, if the package carries one, is valid and ends at the
    /// package's key.
    pub fn verify(self) -> Result<Package<'a>, ContainerError> {
        if self.is_unsigned() {
            return Err(ContainerError::Unsigned);
        }
        let key = PublicKey::from_bytes(&self.key_bytes()).map_err(ContainerError::Key)?;
        key.verify(
            PACKAGE_DOMAIN,
            &[&self.bytes[..self.header_end]],
            &self.signature_bytes(),
        )
        .map_err(|_| ContainerError::Signature)?;
        for entry in &self.entries {
            if Sha256::digest(entry.contents).as_slice() != entry.digest {
                return Err(ContainerError::Digest(quote(entry.path)));
            }
        }
        let rotation = match self.entries.iter().find(|e| e.path == ROTATION_PATH) {
            None => None,
            Some(entry) => {
                let rotation = Rotation::parse(entry.contents).map_err(ContainerError::Rotation)?;
                if *rotation.last_key() != key {
                    return Err(ContainerError::Contents(format!(
                        "the key rotation chain ends at {}, but the package is signed by {}",
                        rotation.last_key().fingerprint(),
                        key.fingerprint()
                    )));
                }
                Some(rotation)
            }
        };
        Ok(Package {
            entries: self.entries,
            key,
            rotation,
        })
    }
}

/// A package whose signature, digests and rotation chain are verified.
#[derive(Debug)]
pub struct Package<'a> {
    entries: Vec<Entry<'a>>,
    key: PublicKey,
    rotation: Option<Rotation>,
}

impl<'a> Package<'a> {
    /// The publisher key that signed the package.
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The key rotation chain, when the package carries one.
    pub fn rotation(&self) -> Option<&Rotation> {
        self.rotation.as_ref()
    }

    /// The files, the manifest first.
    pub fn entries(&self) -> &[Entry<'a>] {
        &self.entries
    }

    /// The contents of the file at `path`, if the package holds one.
    pub fn file(&self, path: &str) -> Option<&'a [u8]> {
        self.entries
            .iter()
            .find(|entry| entry.path == path)
            .map(|entry| entry.contents)
    }

    /// The manifest's bytes, for [`crate::manifest::parse`].
    pub fn manifest(&self) -> &'a [u8] {
        // `read` refuses a package whose first entry is not the manifest.
        self.entries[0].contents
    }

    /// Checks the files against the parsed manifest: every file it names is in the
    /// package, the icon is at most [`MAX_ICON`] bytes, a `.wasm` or `.js` file is the
    /// module `logic.module` names, and a key rotation chain is about the manifest's id.
    /// The contents of widget, data source and settings files are checked by their
    /// own validators.
    pub fn check_manifest(&self, manifest: &Manifest) -> Result<(), ContainerError> {
        for path in manifest.files() {
            if self.file(path.as_str()).is_none() {
                return Err(ContainerError::Contents(format!(
                    "the manifest names {}, which is not in the package",
                    quote(path.as_str())
                )));
            }
        }
        if let Some(icon) = self.file(manifest.icon.as_str())
            && icon.len() > MAX_ICON
        {
            return Err(ContainerError::Contents(format!(
                "the icon {} is larger than {} KiB",
                quote(manifest.icon.as_str()),
                MAX_ICON / 1024
            )));
        }
        let module = manifest.logic.as_ref().map(|logic| logic.module.as_str());
        let page_scripts: Vec<&str> = manifest
            .contributes
            .content_scripts
            .iter()
            .flat_map(|c| &c.js)
            .map(PackagePath::as_str)
            .collect();
        if let Some(script) = page_scripts.iter().find(|p| Some(**p) == module) {
            return Err(ContainerError::Contents(format!(
                "{} is both the logic module and a content script",
                quote(script)
            )));
        }
        if let Some(entry) = self.entries.iter().find(|entry| {
            is_module(entry.path)
                && Some(entry.path) != module
                && !page_scripts.contains(&entry.path)
        }) {
            return Err(ContainerError::Contents(format!(
                "{} is not the module the manifest's logic names nor a content script",
                quote(entry.path)
            )));
        }
        if let Some(rotation) = &self.rotation
            && rotation.id() != manifest.id
        {
            return Err(ContainerError::Contents(format!(
                "the key rotation chain is about {}, not {}",
                quote(rotation.id()),
                quote(&manifest.id)
            )));
        }
        Ok(())
    }
}

/// Whether `path` is code: a logic module (`.wasm`, or `.js` from the JavaScript SDK) or
/// a content script (`.js`, ADR 0035). Each must be named by the manifest for what it
/// is, so no file runs in a role the install card did not show.
fn is_module(path: &str) -> bool {
    path.ends_with(".wasm") || path.ends_with(".js")
}

/// Writes an unsigned package holding `files` (path and contents): the manifest first,
/// the others sorted by path, the key and signature zero until [`sign`] fills them.
/// Fails with the same checks [`read`] applies.
pub fn write(files: &[(&str, &[u8])]) -> Result<Vec<u8>, ContainerError> {
    if files.is_empty() || files.len() > MAX_ENTRIES {
        return Err(layout(format!(
            "it lists {} files, not 1 to {MAX_ENTRIES}",
            files.len()
        )));
    }
    let mut sorted: Vec<&(&str, &[u8])> = files.iter().collect();
    sorted.sort_by(|a, b| {
        (a.0 != MANIFEST_PATH)
            .cmp(&(b.0 != MANIFEST_PATH))
            .then_with(|| a.0.as_bytes().cmp(b.0.as_bytes()))
    });
    let mut header = Vec::new();
    header.extend_from_slice(&MAGIC);
    header.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    // Bounded by MAX_ENTRIES above.
    header.extend_from_slice(&(sorted.len() as u16).to_le_bytes());
    let mut contents_len: usize = 0;
    for (path, contents) in &sorted {
        check_entry_path(path).map_err(|why| layout(format!("the path {} {why}", quote(path))))?;
        if contents.len() > MAX_FILE {
            return Err(layout(format!(
                "{} is larger than {} MiB",
                quote(path),
                MAX_FILE / (1024 * 1024)
            )));
        }
        // `check_entry_path` bounds the length by MAX_PATH (128) and MAX_FILE fits u32.
        header.push(path.len() as u8);
        header.extend_from_slice(path.as_bytes());
        header.extend_from_slice(&(contents.len() as u32).to_le_bytes());
        header.extend_from_slice(&Sha256::digest(contents));
        contents_len += contents.len();
    }
    header.extend_from_slice(&[0; PUBLIC_KEY_LEN + SIGNATURE_LEN]);
    if header.len() + contents_len > MAX_PACKAGE {
        return Err(layout(format!(
            "it would be larger than {} MiB",
            MAX_PACKAGE / (1024 * 1024)
        )));
    }
    let mut out = header;
    out.reserve(contents_len);
    for (_, contents) in &sorted {
        out.extend_from_slice(contents);
    }
    read(&out)?;
    Ok(out)
}

/// Signs a package with `key`: writes the key's public half into the header, signs
/// [`PACKAGE_DOMAIN`] and the header up to and including the key, and checks the
/// result as [`Container::verify`] does (a key rotation chain must end at `key`). An
/// already signed package is signed again with the new key.
pub fn sign(package: &[u8], key: &SigningKey) -> Result<Vec<u8>, ContainerError> {
    let header_end = read(package)?.header_end;
    let mut out = package.to_vec();
    out[header_end - PUBLIC_KEY_LEN..header_end].copy_from_slice(key.public_key().as_bytes());
    let signature = key.sign(PACKAGE_DOMAIN, &[&out[..header_end]]);
    out[header_end..header_end + SIGNATURE_LEN].copy_from_slice(&signature);
    read(&out)?.verify()?;
    Ok(out)
}

#[cfg(test)]
mod tests;
