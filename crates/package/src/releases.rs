//! The release manifest: the list of the browser's releases, signed for the project,
//! that the browser fetches once a day to tell the user that a newer release exists
//! (`docs/adr/0056-distribution-and-updates.md`).
//!
//! The browser never installs anything from it: installing is the package manager's
//! job (or a root-owned installer's), which checks the files itself. The manifest only
//! decides what the browser says, so its worst failure is a wrong notice, or none; it
//! is still hostile input, parsed strictly before and after its signatures verify:
//! unknown, duplicate, missing and `null` fields are refused, versions are
//! `MAJOR.MINOR.PATCH` with an optional pre-release (`0.1.0-alpha.1`, ordered as
//! Semantic Versioning orders them) and no build metadata, releases are listed newest
//! first without repeats, and every count is bounded.
//!
//! Two keys sign it. The root key, kept offline and compiled into the browser, signs
//! only a [`Delegation`]: a statement that an online release key may sign manifests
//! until a time, numbered by a serial. The release key signs the manifest, which
//! carries its delegation, so the root key is needed only to replace the release key
//! or extend its time. A delegation with a higher serial replaces the earlier ones: a
//! browser that saw it refuses manifests carried by a lower one ([`check_fresh`]), so
//! a stolen release key is revoked by delegating to a new one. The two signatures use
//! their own domains ([`RELEASES_DOMAIN`], [`DELEGATION_DOMAIN`]), which no plugin,
//! marketplace or scriptlet signature shares.
//!
//! Freshness: a manifest lives at most [`MAX_LIFETIME`] (the project signs a new one
//! more often, because Chromium security releases are frequent), and one with a lower
//! serial than the last accepted is refused, so a host cannot serve an old manifest
//! to hide a release for longer than that. A newer serial may withdraw a release, so
//! a manifest whose newest release is older than the last one's is accepted; the
//! browser shows a notice only for a release newer than itself ([`Manifest::advice`]).
//! Each manifest is for one channel and one architecture ([`Arch`]), and the browser
//! refuses another's.
//!
//! An artifact kind, architecture or `format` this code does not know refuses the
//! whole manifest, so every kind planned (`msi` included) is accepted now, and a new
//! format means older browsers stop seeing updates. Like the rest of the crate this
//! module does no I/O and reads no clock.

use crate::host::check_https_url;
use crate::index::{format_time, parse_time};
use crate::key::{PublicKey, SIGNATURE_LEN, SigningKey, hex, hex_array};
use crate::text::{escape, quote};
use crate::version::Version;
use serde::{Deserialize, Serialize};
use std::fmt;

/// The domain string that starts every release manifest signature. It differs from
/// the package, rotation, index, scriptlet manifest and delegation domains, so no other
/// signature verifies as a release manifest's.
pub const RELEASES_DOMAIN: &[u8] = b"browser release manifest v1\0";

/// The domain string that starts every delegation signature, made with the root key.
pub const DELEGATION_DOMAIN: &[u8] = b"browser release delegation v1\0";

/// The manifest format this code reads and writes.
pub const FORMAT: u32 = 1;

/// Largest manifest, in bytes.
pub const MAX_MANIFEST: usize = 256 * 1024;

/// Largest delegation file (the browser's `maintainer release delegate`), in bytes.
pub const MAX_DELEGATION_FILE: usize = 4 * 1024;

/// Most releases in one manifest.
pub const MAX_RELEASES: usize = 32;

/// Largest artifact, in bytes (4 GiB).
pub const MAX_ARTIFACT_SIZE: u64 = 4 << 30;

/// Longest time from `generated` to `expires`, in seconds (14 days): a host that
/// serves an old manifest hides a new release for at most that long.
pub const MAX_LIFETIME: i64 = 14 * 86_400;

/// Longest time a delegation may still run when it is checked, in seconds (400 days):
/// a release key is delegated again at least about once a year.
pub const MAX_DELEGATION_LIFETIME: i64 = 400 * 86_400;

/// Highest manifest and delegation serial, as for marketplace indexes.
pub const MAX_SERIAL: u64 = (1 << 53) - 1;

/// Longest artifact file name.
const MAX_FILE_NAME: usize = 128;

/// Longest release notes URL.
const MAX_NOTES_URL: usize = 512;

/// Why a manifest is refused. Untrusted text in the message is escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestError(String);

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ManifestError {}

fn error(why: impl Into<String>) -> ManifestError {
    ManifestError(why.into())
}

/// Which releases a manifest lists. Each channel has a manifest of its own, at an
/// address of its own; a copy following one channel refuses another's manifest
/// ([`check_fresh`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Stable,
    Beta,
    Nightly,
}

/// Every channel, in the order of their names in messages.
pub const CHANNELS: [Channel; 3] = [Channel::Stable, Channel::Beta, Channel::Nightly];

impl Channel {
    /// The channel's name in the manifest.
    pub fn name(self) -> &'static str {
        match self {
            Channel::Stable => "stable",
            Channel::Beta => "beta",
            Channel::Nightly => "nightly",
        }
    }

    /// The channel named `name` exactly (lowercase), or `None`.
    pub fn from_name(name: &str) -> Option<Channel> {
        CHANNELS.into_iter().find(|c| c.name() == name)
    }
}

/// The kind of a release's file: how it is installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// The install tree as a compressed tar archive.
    Tarball,
    Deb,
    Rpm,
    AppImage,
    /// Windows Installer package (not built yet; accepted so that older browsers keep
    /// reading manifests that list one).
    Msi,
}

/// Every kind, in the order a release lists them.
pub const KINDS: [Kind; 5] = [
    Kind::Tarball,
    Kind::Deb,
    Kind::Rpm,
    Kind::AppImage,
    Kind::Msi,
];

impl Kind {
    /// The kind's name in the manifest.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Tarball => "tarball",
            Kind::Deb => "deb",
            Kind::Rpm => "rpm",
            Kind::AppImage => "appimage",
            Kind::Msi => "msi",
        }
    }

    /// The kind named `name`, exactly as written in the manifest.
    pub fn from_name(name: &str) -> Option<Kind> {
        KINDS.into_iter().find(|k| k.name() == name)
    }

    /// The endings a file of this kind's name has.
    fn suffixes(self) -> &'static [&'static str] {
        match self {
            Kind::Tarball => &[".tar.gz", ".tar.xz", ".tar.zst"],
            Kind::Deb => &[".deb"],
            Kind::Rpm => &[".rpm"],
            Kind::AppImage => &[".AppImage"],
            Kind::Msi => &[".msi"],
        }
    }

    /// The kind of a file, from its name's ending (case-sensitive); `None` for any
    /// other file.
    pub fn of_file(name: &str) -> Option<Kind> {
        KINDS
            .into_iter()
            .find(|k| k.suffixes().iter().any(|s| name.ends_with(s)))
    }
}

/// One file of a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    pub kind: Kind,
    /// The file's name ([`check_file_name`]).
    pub file: String,
    /// Its size in bytes, 1 to [`MAX_ARTIFACT_SIZE`].
    pub size: u64,
    pub sha256: [u8; 32],
}

/// One release of the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    /// The day it was released, `YYYY-MM-DD`.
    pub date: String,
    /// Where its release notes are: an `https` URL ([`check_notes_url`]).
    pub notes: String,
    /// Copies older than this version must update: they have a security problem this
    /// release fixes. At most `version`.
    pub minimum: Version,
    /// Its files, at most one of each kind, in the order of [`KINDS`].
    pub artifacts: Vec<Artifact>,
}

/// The processor architecture a manifest's files are built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    Aarch64,
}

/// Every architecture.
pub const ARCHS: [Arch; 2] = [Arch::X86_64, Arch::Aarch64];

impl Arch {
    /// The architecture's name in the manifest, as Rust's `std::env::consts::ARCH`
    /// spells it.
    pub fn name(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "aarch64",
        }
    }

    /// The architecture named `name`, exactly as written; `None` for one the project
    /// does not build.
    pub fn from_name(name: &str) -> Option<Arch> {
        ARCHS.into_iter().find(|a| a.name() == name)
    }
}

/// The root key's statement that `key` may sign release manifests until `expires`.
/// Its signature covers the domain and the fields at fixed widths (the key's 32 bytes,
/// the serial and the expiry as 8-byte big-endian integers), never JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    /// The release key.
    pub key: PublicKey,
    /// Raised with every delegation; a higher one replaces the lower ones.
    pub serial: u64,
    /// When it stops being accepted (seconds since the epoch).
    pub expires: i64,
    pub signature: [u8; SIGNATURE_LEN],
}

impl Delegation {
    /// Signs a delegation to `key` with the root key `root`.
    pub fn sign(root: &SigningKey, key: PublicKey, serial: u64, expires: i64) -> Delegation {
        let signature = root.sign(
            DELEGATION_DOMAIN,
            &[
                key.as_bytes(),
                &serial.to_be_bytes(),
                &expires.to_be_bytes(),
            ],
        );
        Delegation {
            key,
            serial,
            expires,
            signature,
        }
    }

    /// Checks that the root key `root` signed the delegation.
    pub fn verify(&self, root: &PublicKey) -> Result<(), ManifestError> {
        root.verify(
            DELEGATION_DOMAIN,
            &[
                self.key.as_bytes(),
                &self.serial.to_be_bytes(),
                &self.expires.to_be_bytes(),
            ],
            &self.signature,
        )
        .map_err(|_| {
            error(format!(
                "the release key's delegation is not signed by the root key {}",
                root.fingerprint()
            ))
        })
    }
}

/// A checked manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Raised with every new manifest, across delegations.
    pub serial: u64,
    /// When it was made and when it stops being accepted (seconds since the epoch).
    pub generated: i64,
    pub expires: i64,
    pub channel: Channel,
    pub arch: Arch,
    /// The root key's delegation to the key that signs the manifest.
    pub delegation: Delegation,
    /// Newest first, each strictly older than the one before.
    pub releases: Vec<Release>,
}

/// What the browser keeps of the last manifest it accepted, to refuse older ones
/// whatever happens to the manifest itself (it may expire, or its file be lost).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    pub serial: u64,
    /// SHA-256 of the manifest's bytes.
    #[serde(with = "hex_32")]
    pub sha256: [u8; 32],
    /// Its delegation's serial.
    pub delegation: u64,
}

impl Seen {
    /// What to keep of `manifest`, whose bytes have the SHA-256 `sha256`.
    pub fn of(manifest: &Manifest, sha256: [u8; 32]) -> Seen {
        Seen {
            serial: manifest.serial,
            sha256,
            delegation: manifest.delegation.serial,
        }
    }
}

/// `[u8; 32]` as 64 lowercase hex digits in JSON.
mod hex_32 {
    use super::*;

    pub fn serialize<S: serde::Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex(bytes))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        hex_array::<32>(&text).map_err(serde::de::Error::custom)
    }
}

/// What a manifest means for a copy of the browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Advice<'a> {
    /// The copy is the newest release listed, or newer.
    UpToDate,
    /// A newer release exists.
    Newer(&'a Release),
    /// A newer release exists and the copy is older than a release's minimum: it has a
    /// security problem that a newer release fixes.
    Required(&'a Release),
}

mod raw {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Manifest {
        pub format: u32,
        pub serial: u64,
        pub generated: String,
        pub expires: String,
        pub channel: String,
        pub arch: String,
        pub delegation: Delegation,
        pub releases: Vec<Release>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Delegation {
        pub key: String,
        pub serial: u64,
        pub expires: String,
        pub signature: String,
    }

    /// The delegation file the browser's `maintainer release delegate` writes: a
    /// delegation and the root key that signed it.
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct DelegationFile {
        pub root: String,
        pub delegation: Delegation,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Release {
        pub version: String,
        pub date: String,
        pub notes: String,
        pub minimum: String,
        pub artifacts: Vec<Artifact>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Artifact {
        pub kind: String,
        pub file: String,
        pub size: u64,
        pub sha256: String,
    }
}

/// Checks an artifact's file name: 1 to 128 bytes of ASCII letters, digits and
/// `._+~-`, not starting with `.` or `-`, without `..`, ending as `kind`'s files do.
pub fn check_file_name(name: &str, kind: Kind) -> Result<(), String> {
    let fine = !name.is_empty()
        && name.len() <= MAX_FILE_NAME
        && !name.starts_with(['.', '-'])
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'~' | b'-'));
    if !fine {
        return Err(format!(
            "the file name {} is not 1 to {MAX_FILE_NAME} ASCII letters, digits and ._+~-",
            quote(name)
        ));
    }
    if Kind::of_file(name) != Some(kind) {
        return Err(format!(
            "the file name {} does not end in {}, as {} files do",
            quote(name),
            kind.suffixes().join(" or "),
            kind.name()
        ));
    }
    Ok(())
}

/// Checks a release notes URL: an `https` URL of a public host, without a fragment,
/// at most 512 bytes.
pub fn check_notes_url(url: &str) -> Result<(), String> {
    if url.len() > MAX_NOTES_URL {
        return Err(format!(
            "the notes URL is longer than {MAX_NOTES_URL} bytes"
        ));
    }
    check_https_url(url, false).map_err(|why| format!("the notes URL {} {why}", quote(url)))
}

/// Checks a release date: `YYYY-MM-DD`, a real day from 1970 on.
pub fn check_date(date: &str) -> Result<(), String> {
    if date.len() == 10 && parse_time(&format!("{date}T00:00:00Z")).is_ok() {
        Ok(())
    } else {
        Err(format!(
            "the date {} is not a day written YYYY-MM-DD",
            quote(date)
        ))
    }
}

/// Parses a release's version: `MAJOR.MINOR.PATCH` with an optional pre-release
/// (`0.1.0-alpha.1`), which sorts before the release it precedes; no build metadata.
/// The stable channel lists pre-releases too, so that the first releases, which are
/// pre-releases, reach copies through it.
pub fn release_version(text: &str) -> Result<Version, String> {
    Version::parse(text).map_err(|why| format!("the version {} {why}", quote(text)))
}

fn has_null(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => true,
        serde_json::Value::Array(items) => items.iter().any(has_null),
        serde_json::Value::Object(fields) => fields.values().any(has_null),
        _ => false,
    }
}

/// Refuses `null` anywhere in `value`, and anything but an object where the format
/// has one (the manifest, its delegation, each release and artifact): serde reads
/// `null` as a missing optional field, and a struct from an array of its values.
fn check_shape(tree: &serde_json::Value) -> Result<(), ManifestError> {
    if has_null(tree) {
        return Err(error("the manifest has a null value"));
    }
    let all_objects = |list: Option<&serde_json::Value>| {
        list.and_then(serde_json::Value::as_array)
            .is_none_or(|items| items.iter().all(serde_json::Value::is_object))
    };
    let objects = tree.is_object()
        && tree
            .get("delegation")
            .is_none_or(serde_json::Value::is_object)
        && all_objects(tree.get("releases"))
        && tree
            .get("releases")
            .and_then(serde_json::Value::as_array)
            .is_none_or(|releases| releases.iter().all(|r| all_objects(r.get("artifacts"))));
    if objects {
        Ok(())
    } else {
        Err(error(
            "the manifest is not a JSON object of delegation, release and artifact objects",
        ))
    }
}

/// Parses and checks a manifest without checking its signatures. Use [`open`] for one
/// from the network; this is for tools that are about to sign one.
pub fn parse(bytes: &[u8]) -> Result<Manifest, ManifestError> {
    if bytes.len() > MAX_MANIFEST {
        return Err(error(format!(
            "the manifest is larger than {MAX_MANIFEST} bytes"
        )));
    }
    let invalid = |err: serde_json::Error| {
        error(format!(
            "the manifest is not valid: {}",
            escape(&err.to_string(), 300)
        ))
    };
    let tree: serde_json::Value = serde_json::from_slice(bytes).map_err(invalid)?;
    check_shape(&tree)?;
    if let Some(format) = tree.get("format")
        && format.as_u64() != Some(u64::from(FORMAT))
    {
        return Err(error(format!(
            "the manifest's format is {}; this version reads format {FORMAT}",
            escape(&format.to_string(), 20)
        )));
    }
    // From the bytes again, not the tree: only the derived structs refuse a field
    // given twice (the tree keeps the last).
    let raw: raw::Manifest = serde_json::from_slice(bytes).map_err(invalid)?;
    check(raw)
}

fn check_serial(serial: u64) -> Result<(), String> {
    if serial == 0 || serial > MAX_SERIAL {
        Err(format!("is not 1 to {MAX_SERIAL}"))
    } else {
        Ok(())
    }
}

fn check_delegation(raw: raw::Delegation) -> Result<Delegation, ManifestError> {
    let field = |name: &str, why: String| error(format!("the delegation's {name} {why}"));
    let key = PublicKey::from_hex(&raw.key).map_err(|e| field("key", e.to_string()))?;
    check_serial(raw.serial).map_err(|why| field("serial", why))?;
    let expires = parse_time(&raw.expires).map_err(|e| field("expires", e.to_string()))?;
    let signature = hex_array::<SIGNATURE_LEN>(&raw.signature)
        .map_err(|e| field("signature", e.to_string()))?;
    Ok(Delegation {
        key,
        serial: raw.serial,
        expires,
        signature,
    })
}

fn raw_delegation(delegation: &Delegation) -> raw::Delegation {
    raw::Delegation {
        key: delegation.key.to_hex(),
        serial: delegation.serial,
        expires: format_time(delegation.expires),
        signature: hex(&delegation.signature),
    }
}

fn check(raw: raw::Manifest) -> Result<Manifest, ManifestError> {
    let field = |name: &str, why: String| error(format!("the manifest's {name} {why}"));
    check_serial(raw.serial).map_err(|why| field("serial", why))?;
    let generated = parse_time(&raw.generated).map_err(|e| field("generated", e.to_string()))?;
    let expires = parse_time(&raw.expires).map_err(|e| field("expires", e.to_string()))?;
    if expires <= generated {
        return Err(field("expires", "is not after generated".to_string()));
    }
    if expires - generated > MAX_LIFETIME {
        return Err(field(
            "expires",
            format!(
                "is more than {} days after generated",
                MAX_LIFETIME / 86_400
            ),
        ));
    }
    let channel = Channel::from_name(&raw.channel).ok_or_else(|| {
        field(
            "channel",
            format!(
                "is {}, not one of {}",
                quote(&raw.channel),
                CHANNELS.map(Channel::name).join(", ")
            ),
        )
    })?;
    let arch = Arch::from_name(&raw.arch).ok_or_else(|| {
        field(
            "arch",
            format!(
                "is {}, not one of {}",
                quote(&raw.arch),
                ARCHS.map(Arch::name).join(", ")
            ),
        )
    })?;
    let delegation = check_delegation(raw.delegation)?;
    if raw.releases.is_empty() || raw.releases.len() > MAX_RELEASES {
        return Err(error(format!(
            "the manifest lists {} releases, not 1 to {MAX_RELEASES}",
            raw.releases.len()
        )));
    }
    let mut releases: Vec<Release> = Vec::with_capacity(raw.releases.len());
    for (i, release) in raw.releases.into_iter().enumerate() {
        let release =
            check_release(release).map_err(|why| error(format!("releases[{i}]: {why}")))?;
        if let Some(previous) = releases.last()
            && release.version >= previous.version
        {
            return Err(error(format!(
                "releases[{i}]: {} is not older than {}, listed before it (newest first, \
                 each version once)",
                release.version, previous.version
            )));
        }
        releases.push(release);
    }
    Ok(Manifest {
        serial: raw.serial,
        generated,
        expires,
        channel,
        arch,
        delegation,
        releases,
    })
}

fn check_release(raw: raw::Release) -> Result<Release, String> {
    let version = release_version(&raw.version)?;
    check_date(&raw.date)?;
    check_notes_url(&raw.notes)?;
    let minimum = release_version(&raw.minimum).map_err(|why| format!("minimum: {why}"))?;
    if minimum > version {
        return Err(format!(
            "its minimum {minimum} is newer than the release {version}"
        ));
    }
    if raw.artifacts.is_empty() || raw.artifacts.len() > KINDS.len() {
        return Err(format!(
            "it lists {} files, not 1 to {}",
            raw.artifacts.len(),
            KINDS.len()
        ));
    }
    let mut artifacts: Vec<Artifact> = Vec::with_capacity(raw.artifacts.len());
    for artifact in raw.artifacts {
        let kind = Kind::from_name(&artifact.kind).ok_or_else(|| {
            format!(
                "the file kind {} is not one of {}",
                quote(&artifact.kind),
                KINDS.map(Kind::name).join(", ")
            )
        })?;
        if artifacts.iter().any(|a| a.kind == kind) {
            return Err(format!("it lists more than one {} file", kind.name()));
        }
        check_file_name(&artifact.file, kind)?;
        if artifact.size == 0 || artifact.size > MAX_ARTIFACT_SIZE {
            return Err(format!(
                "the size of {} is not 1 to {MAX_ARTIFACT_SIZE} bytes",
                quote(&artifact.file)
            ));
        }
        let sha256 = hex_array::<32>(&artifact.sha256)
            .map_err(|e| format!("the sha256 of {}: {e}", quote(&artifact.file)))?;
        artifacts.push(Artifact {
            kind,
            file: artifact.file,
            size: artifact.size,
            sha256,
        });
    }
    artifacts.sort_by_key(|a| a.kind);
    Ok(Release {
        version,
        date: raw.date,
        notes: raw.notes,
        minimum,
        artifacts,
    })
}

impl Manifest {
    /// The key that signs the manifest: its delegation's.
    pub fn key(&self) -> &PublicKey {
        &self.delegation.key
    }

    /// The manifest as JSON: pretty-printed, fields in a fixed order, final line break.
    pub fn to_json(&self) -> Vec<u8> {
        let raw = raw::Manifest {
            format: FORMAT,
            serial: self.serial,
            generated: format_time(self.generated),
            expires: format_time(self.expires),
            channel: self.channel.name().to_string(),
            arch: self.arch.name().to_string(),
            delegation: raw_delegation(&self.delegation),
            releases: self
                .releases
                .iter()
                .map(|r| raw::Release {
                    version: r.version.to_string(),
                    date: r.date.clone(),
                    notes: r.notes.clone(),
                    minimum: r.minimum.to_string(),
                    artifacts: r
                        .artifacts
                        .iter()
                        .map(|a| raw::Artifact {
                            kind: a.kind.name().to_string(),
                            file: a.file.clone(),
                            size: a.size,
                            sha256: hex(&a.sha256),
                        })
                        .collect(),
                })
                .collect(),
        };
        #[expect(
            clippy::expect_used,
            reason = "every field is a string, a number or a list of them, so serializing \
                      cannot fail"
        )]
        let mut out = serde_json::to_vec_pretty(&raw).expect("a manifest always serializes");
        out.push(b'\n');
        out
    }

    /// The newest release ([`check`] refuses a manifest without one).
    pub fn newest(&self) -> &Release {
        &self.releases[0]
    }

    /// The release that lists a `kind` file of exactly `size` bytes and SHA-256
    /// `sha256`; `None` when no release does.
    pub fn release_of(&self, kind: Kind, size: u64, sha256: &[u8; 32]) -> Option<&Release> {
        self.releases.iter().find(|r| {
            r.artifacts
                .iter()
                .any(|a| a.kind == kind && a.size == size && a.sha256 == *sha256)
        })
    }

    /// What the manifest means for a copy whose version is `running`: up to date when
    /// it is the newest release or newer (a pre-release of a later version, or a
    /// build the manifest does not list yet); otherwise a newer release exists, and is
    /// required when `running` is older than any release's minimum.
    pub fn advice(&self, running: &Version) -> Advice<'_> {
        let newest = self.newest();
        if *running >= newest.version {
            return Advice::UpToDate;
        }
        if self.releases.iter().any(|r| *running < r.minimum) {
            Advice::Required(newest)
        } else {
            Advice::Newer(newest)
        }
    }
}

/// The delegation file the browser's `maintainer release delegate` writes, as JSON: the
/// root key's public half and the delegation it signed.
pub fn delegation_file(root: &PublicKey, delegation: &Delegation) -> Vec<u8> {
    let raw = raw::DelegationFile {
        root: root.to_hex(),
        delegation: raw_delegation(delegation),
    };
    #[expect(
        clippy::expect_used,
        reason = "every field is a string or a number, so serializing cannot fail"
    )]
    let mut out = serde_json::to_vec_pretty(&raw).expect("a delegation always serializes");
    out.push(b'\n');
    out
}

/// Reads a delegation file: its root key and the delegation, whose signature by that
/// root key is checked.
pub fn parse_delegation_file(bytes: &[u8]) -> Result<(PublicKey, Delegation), ManifestError> {
    if bytes.len() > MAX_DELEGATION_FILE {
        return Err(error(format!(
            "the delegation file is larger than {MAX_DELEGATION_FILE} bytes"
        )));
    }
    let invalid = |err: serde_json::Error| {
        error(format!(
            "the delegation file is not valid: {}",
            escape(&err.to_string(), 300)
        ))
    };
    let tree: serde_json::Value = serde_json::from_slice(bytes).map_err(invalid)?;
    if has_null(&tree)
        || !tree
            .get("delegation")
            .is_some_and(serde_json::Value::is_object)
    {
        return Err(error(
            "the delegation file is not a JSON object with a delegation object",
        ));
    }
    let raw: raw::DelegationFile = serde_json::from_slice(bytes).map_err(invalid)?;
    let root = PublicKey::from_hex(&raw.root)
        .map_err(|e| error(format!("the delegation file's root {e}")))?;
    let delegation = check_delegation(raw.delegation)?;
    delegation.verify(&root)?;
    Ok((root, delegation))
}

/// Signs the exact bytes of a manifest with the release key; the result is its whole
/// detached signature.
pub fn sign(manifest: &[u8], key: &SigningKey) -> [u8; SIGNATURE_LEN] {
    key.sign(RELEASES_DOMAIN, &[manifest])
}

/// The bytes that end a file carrying an embedded manifest ([`embedded_trailer`]). Like
/// the signature domains, the string names this format and no other.
pub const EMBEDDED_MAGIC: &[u8; 28] = b"browser release embedded v1\0";

/// Largest trailer [`split_embedded`] reads: a manifest, its signature, its length and
/// [`EMBEDDED_MAGIC`].
pub const MAX_EMBEDDED_TRAILER: usize = MAX_MANIFEST + SIGNATURE_LEN + 4 + EMBEDDED_MAGIC.len();

/// A signed manifest appended to a release file, as [`split_embedded`] finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Embedded<'a> {
    /// The length of the file before the trailer: the image the manifest's artifact
    /// describes.
    pub image_len: u64,
    pub manifest: &'a [u8],
    pub signature: &'a [u8; SIGNATURE_LEN],
}

/// The trailer that embeds `manifest` and its release-key `signature` in a release
/// file: the manifest, the signature, the manifest's length (4 bytes, big-endian) and
/// [`EMBEDDED_MAGIC`]. An AppImage carries one after its file system image, which the
/// AppImage runtime never reads past, so that a root-owned installer can check a file
/// it was handed before parsing it (ADR 0056). The manifest's `appimage` artifact gives
/// the size and SHA-256 of the file *without* the trailer: a file cannot carry a
/// manifest naming its own hash.
///
/// Returns `None` for a manifest longer than [`MAX_MANIFEST`], which no reader accepts.
pub fn embedded_trailer(manifest: &[u8], signature: &[u8; SIGNATURE_LEN]) -> Option<Vec<u8>> {
    if manifest.is_empty() || manifest.len() > MAX_MANIFEST {
        return None;
    }
    let length = u32::try_from(manifest.len()).ok()?;
    let mut out = Vec::with_capacity(manifest.len() + SIGNATURE_LEN + 4 + EMBEDDED_MAGIC.len());
    out.extend_from_slice(manifest);
    out.extend_from_slice(signature);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(EMBEDDED_MAGIC);
    Some(out)
}

/// How many bytes from the end of a file of `file_len` bytes [`split_embedded`] needs.
pub fn embedded_tail_len(file_len: u64) -> usize {
    usize::try_from(file_len)
        .unwrap_or(usize::MAX)
        .min(MAX_EMBEDDED_TRAILER)
}

/// Finds the embedded manifest at the end of a file of `file_len` bytes, given its last
/// [`embedded_tail_len`] bytes. `Ok(None)` when the file does not end in
/// [`EMBEDDED_MAGIC`]. The manifest is neither parsed nor verified here ([`open`] does
/// both), and the image before it is not checked.
pub fn split_embedded(file_len: u64, tail: &[u8]) -> Result<Option<Embedded<'_>>, ManifestError> {
    let expected = embedded_tail_len(file_len);
    if tail.len() != expected {
        return Err(error(format!(
            "the end of the file is {} bytes, not the last {expected}",
            tail.len()
        )));
    }
    let Some(rest) = tail.strip_suffix(EMBEDDED_MAGIC.as_slice()) else {
        return Ok(None);
    };
    let Some((rest, length)) = rest.split_last_chunk::<4>() else {
        return Err(error("the embedded manifest's trailer is cut short"));
    };
    let length = u32::from_be_bytes(*length) as usize;
    if length == 0 || length > MAX_MANIFEST {
        return Err(error(format!(
            "the embedded manifest is {length} bytes, not 1 to {MAX_MANIFEST}"
        )));
    }
    let Some((rest, signature)) = rest.split_last_chunk::<SIGNATURE_LEN>() else {
        return Err(error("the embedded manifest's signature is cut short"));
    };
    if rest.len() < length {
        return Err(error("the embedded manifest is cut short"));
    }
    let manifest = &rest[rest.len() - length..];
    let trailer = (length + SIGNATURE_LEN + 4 + EMBEDDED_MAGIC.len()) as u64;
    // `tail` is at most `file_len` bytes and holds the whole trailer, so this cannot
    // underflow.
    let image_len = file_len - trailer;
    if image_len == 0 {
        return Err(error(
            "the file holds an embedded manifest and nothing else",
        ));
    }
    Ok(Some(Embedded {
        image_len,
        manifest,
        signature,
    }))
}

/// Checks a manifest from the network against `root`, the root key compiled into the
/// browser: its delegation is signed by `root`, and `signature` is the delegated key's
/// over the exact bytes. The manifest is parsed (strictly, bounded) before its
/// signature is checked, to learn the delegated key. Expiry, rollback and the
/// architecture are [`check_fresh`]'s.
pub fn open(bytes: &[u8], signature: &[u8], root: &PublicKey) -> Result<Manifest, ManifestError> {
    if bytes.len() > MAX_MANIFEST {
        return Err(error(format!(
            "the manifest is larger than {MAX_MANIFEST} bytes"
        )));
    }
    let Ok(signature) = <&[u8; SIGNATURE_LEN]>::try_from(signature) else {
        return Err(error(format!(
            "the manifest's signature is {} bytes, not {SIGNATURE_LEN}",
            signature.len()
        )));
    };
    let manifest = parse(bytes)?;
    manifest.delegation.verify(root)?;
    manifest
        .key()
        .verify(RELEASES_DOMAIN, &[bytes], signature)
        .map_err(|_| {
            error(format!(
                "the manifest's signature does not verify with its release key {}",
                manifest.key().fingerprint()
            ))
        })?;
    Ok(manifest)
}

/// Checks that an opened manifest applies to this copy and is current at `now`: for
/// `arch` and the `channel` the copy follows (every channel's manifest is signed by the
/// same keys, so a host could otherwise serve a nightly manifest where a stable one is
/// expected); neither it nor its delegation expired; the delegation not running more than
/// [`MAX_DELEGATION_LIFETIME`]; and not older than the `last` one accepted (a lower
/// delegation serial, a lower serial, or the same serial with other bytes; `sha256` is
/// this manifest's).
pub fn check_fresh(
    manifest: &Manifest,
    sha256: &[u8; 32],
    last: Option<&Seen>,
    arch: Arch,
    channel: Channel,
    now: i64,
) -> Result<(), ManifestError> {
    if manifest.arch != arch {
        return Err(error(format!(
            "the manifest is for {}, and this copy is {}",
            manifest.arch.name(),
            arch.name()
        )));
    }
    if manifest.channel != channel {
        return Err(error(format!(
            "the manifest is for the {} channel, and this copy follows {}",
            manifest.channel.name(),
            channel.name()
        )));
    }
    if manifest.expires <= now {
        return Err(error(format!(
            "the manifest expired on {}; the project must sign it again",
            format_time(manifest.expires)
        )));
    }
    let delegation = &manifest.delegation;
    if delegation.expires <= now {
        return Err(error(format!(
            "the release key's delegation expired on {}; the project must delegate again",
            format_time(delegation.expires)
        )));
    }
    if delegation.expires - now > MAX_DELEGATION_LIFETIME {
        return Err(error(format!(
            "the release key's delegation runs until {}, more than {} days from now",
            format_time(delegation.expires),
            MAX_DELEGATION_LIFETIME / 86_400
        )));
    }
    if let Some(last) = last {
        if delegation.serial < last.delegation {
            return Err(error(format!(
                "the release key's delegation has serial {}, older than serial {} seen \
                 before: that key was replaced",
                delegation.serial, last.delegation
            )));
        }
        if manifest.serial < last.serial {
            return Err(error(format!(
                "the manifest has serial {}, older than serial {} seen before; the host \
                 may be serving an old copy",
                manifest.serial, last.serial
            )));
        }
        if manifest.serial == last.serial && *sha256 != last.sha256 {
            return Err(error(format!(
                "the manifest has serial {} like the one seen before, but different \
                 contents",
                manifest.serial
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
