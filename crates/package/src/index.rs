//! Marketplace indexes (ADR 0039): the list of plugins a marketplace offers, signed by
//! the marketplace's key.
//!
//! A marketplace is a Git repository whose files are read over HTTPS from a base URL:
//! `index.json`, its detached signature `index.json.sig` and one package per plugin.
//! A package lives in the tree under the base URL, or, for a repository on GitHub, as
//! an asset of a release of that same repository (ADR 0076); the index says which
//! ([`Packages`]), and its address is derived from the base URL, the plugin's id and its
//! version ([`package_url`]), so an index can never send the browser to another host or
//! repository. Only package downloads follow redirects ([`redirect_target`]): a package
//! is trusted for nothing but matching the size and SHA-256 its signed entry lists.
//!
//! The index is hostile input until its signature verified with the pinned key, and is
//! parsed strictly even then: unknown, duplicate, missing and `null` fields are refused,
//! every count and length is bounded, and text follows the manifest's plain-text rules.
//! Signing marks the index as the marketplace's, at that serial, until it expires; what
//! a package is, is still decided by its publisher's signature when it is installed.
//! Like the rest of the crate this module does no I/O and reads no clock: the caller
//! passes the time.

use crate::key::{KeyError, PublicKey, SIGNATURE_LEN, SigningKey, hex, hex_array};
use crate::manifest::{MAX_DESCRIPTION, MAX_NAME, MAX_PUBLISHER_NAME, check_id};
use crate::names::PACKAGE_EXTENSION;
use crate::text::{check_plain, escape, quote};
use crate::version::Version;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;

/// The domain string that starts every signed index. It differs from the package and
/// key rotation domains, so no other signature verifies as an index's.
pub const INDEX_DOMAIN: &[u8] = b"plugin marketplace index v1\0";

/// The index's file name under the base URL.
pub const INDEX_FILE: &str = "index.json";

/// The signature's file name under the base URL: 64 raw bytes.
pub const SIGNATURE_FILE: &str = "index.json.sig";

/// The directory under the base URL that holds the packages.
pub const PACKAGES_DIR: &str = "packages";

/// The newest index format, which this code reads and writes. Format 2 added
/// `packages` (ADR 0076).
pub const FORMAT: u32 = 2;

/// The first index format, still read as one whose packages are in the tree. An index
/// whose packages are in the tree is written in it, so browsers that read only format 1
/// keep reading it.
pub const FORMAT_TREE_ONLY: u32 = 1;

/// Most redirects a package download follows. GitHub's take one (from `github.com` to
/// its asset host); the rest is room for a change on its side (ADR 0068).
pub const MAX_REDIRECTS: usize = 5;

/// Longest address a redirect may lead to. GitHub's asset addresses carry a signed
/// query of about a thousand characters.
pub const MAX_LOCATION: usize = 8 * 1024;

/// The host whose raw-file URLs a marketplace with packages in GitHub releases must use
/// as its base.
const GITHUB_RAW: &str = "https://raw.githubusercontent.com/";

/// Where a marketplace keeps its packages (ADR 0076).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Packages {
    /// In the tree under the base URL: [`package_path`] (ADR 0039).
    Tree,
    /// As the asset `<id>-<version>.nlplugin` of the release tagged `<id>-<version>` of
    /// the GitHub repository the base URL names ([`release_tag`]).
    GithubReleases,
}

impl Packages {
    /// The name the index writes: `tree` or `github-releases`.
    pub fn name(self) -> &'static str {
        match self {
            Packages::Tree => "tree",
            Packages::GithubReleases => "github-releases",
        }
    }

    /// Parses a name [`Packages::name`] gives.
    pub fn parse(name: &str) -> Option<Packages> {
        match name {
            "tree" => Some(Packages::Tree),
            "github-releases" => Some(Packages::GithubReleases),
            _ => None,
        }
    }
}

/// Largest `index.json`, in bytes. An entry takes about 700 bytes at most.
pub const MAX_INDEX: usize = 4 * 1024 * 1024;

/// Most plugins in one index.
pub const MAX_PLUGINS: usize = 2000;

/// Longest time from `generated` to `expires`, in seconds (180 days): a marketplace is
/// signed again at least this often, which bounds how long a host can keep serving an
/// old index (freeze).
pub const MAX_LIFETIME: i64 = 180 * 86_400;

/// Highest serial: 2^53 - 1, so that tools reading JSON numbers as doubles see it
/// exactly.
pub const MAX_SERIAL: u64 = (1 << 53) - 1;

/// Longest base URL, in bytes.
pub const MAX_BASE_URL: usize = 1024;

/// Why an index, its signature, a base URL or a time is refused. Untrusted text in the
/// message is escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexError(String);

impl fmt::Display for IndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for IndexError {}

pub(crate) fn error(why: impl Into<String>) -> IndexError {
    IndexError(why.into())
}

/// A checked index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    /// The marketplace's name, as it states it: plain text, 1 to [`MAX_NAME`] characters.
    pub name: String,
    /// The marketplace's key, which signs the index.
    pub key: PublicKey,
    /// Raised by every signing; never 0.
    pub serial: u64,
    /// Where the packages are.
    pub packages: Packages,
    /// Seconds since the Unix epoch.
    pub generated: i64,
    /// Seconds since the Unix epoch; after `generated`, at most [`MAX_LIFETIME`] later.
    pub expires: i64,
    /// Unique ids, in the order the index lists them.
    pub plugins: Vec<Entry>,
}

/// One plugin of an index: its current package and what the index says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    /// Plain text, as the package's manifest states it.
    pub name: String,
    pub description: String,
    /// The publisher's name, as the package's manifest states it.
    pub publisher: String,
    /// The publisher's key, which must sign the package.
    pub key: PublicKey,
    pub version: Version,
    /// SHA-256 of the package file.
    pub sha256: [u8; 32],
    /// Size of the package file in bytes, 1 to `container::MAX_PACKAGE`.
    pub size: u64,
}

impl Entry {
    /// The package's path under the base URL: `packages/<id>/<id>-<version>.nlplugin`.
    /// Ids and versions hold only characters that need no escaping in a URL.
    pub fn package_path(&self) -> String {
        package_path(&self.id, &self.version)
    }
}

/// The path of the package of plugin `id` at `version` under the base URL.
pub fn package_path(id: &str, version: &Version) -> String {
    format!("{PACKAGES_DIR}/{id}/{id}-{version}.{PACKAGE_EXTENSION}")
}

/// The tag of the GitHub release whose asset is the package of plugin `id` at
/// `version`: `<id>-<version>`. Ids are `[a-z0-9.-]` and versions `[0-9A-Za-z.-]`, so the
/// tag is a valid Git tag and needs no escaping in a URL.
pub fn release_tag(id: &str, version: &Version) -> String {
    format!("{id}-{version}")
}

/// The file name of the package of plugin `id` at `version`: `<id>-<version>.nlplugin`,
/// in the tree and as a release asset.
pub fn package_file(id: &str, version: &Version) -> String {
    format!("{id}-{version}.{PACKAGE_EXTENSION}")
}

/// The address of the package of plugin `id` at `version` in the marketplace at `base`
/// (as [`base_url`] returned it) that keeps its packages as `packages` says:
///
/// - with [`Packages::Tree`], `<base>packages/<id>/<id>-<version>.nlplugin`;
/// - with [`Packages::GithubReleases`], `https://github.com/<owner>/<repo>/releases/download/<id>-<version>/<id>-<version>.nlplugin`,
///   where `base` must be `https://raw.githubusercontent.com/<owner>/<repo>/<ref>/`.
///
/// Refused: releases with any other base, so an index can name no other host or
/// repository than the one the user added.
pub fn package_url(
    base: &str,
    packages: Packages,
    id: &str,
    version: &Version,
) -> Result<String, IndexError> {
    match packages {
        Packages::Tree => Ok(format!("{base}{}", package_path(id, version))),
        Packages::GithubReleases => {
            let (owner, repo) = github_repository(base).ok_or_else(|| {
                error(format!(
                    "the marketplace keeps its packages in GitHub releases, but its URL {} \
                     is not a GitHub repository's raw-file URL \
                     (https://raw.githubusercontent.com/<owner>/<repo>/<ref>/)",
                    quote(base)
                ))
            })?;
            Ok(format!(
                "https://github.com/{owner}/{repo}/releases/download/{}/{}",
                release_tag(id, version),
                package_file(id, version)
            ))
        }
    }
}

/// The owner and repository of a base URL of the form
/// `https://raw.githubusercontent.com/<owner>/<repo>/<ref>/`: three non-empty segments
/// of `[A-Za-z0-9._-]`, none `.` or `..`, and nothing else.
fn github_repository(base: &str) -> Option<(&str, &str)> {
    let rest = base.strip_prefix(GITHUB_RAW)?.strip_suffix('/')?;
    let segments: Vec<&str> = rest.split('/').collect();
    let [owner, repo, reference] = segments.as_slice() else {
        return None;
    };
    let plain = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    (plain(owner) && plain(repo) && plain(reference)).then_some((*owner, *repo))
}

/// The scheme, host and port of `url`: all of a redirected address that messages show,
/// since the rest may carry a signed query.
pub fn origin_of(url: &str) -> &str {
    let Some((_, rest)) = url.split_once("://") else {
        return "";
    };
    let end = url.len() - rest.len() + rest.find(['/', '?', '#']).unwrap_or(rest.len());
    &url[..end]
}

/// Where a redirect of a package download from `from` (an address already allowed) to
/// `location` (its `Location` header) leads, when `hops` redirects were followed before
/// it (ADR 0068, ADR 0076): an absolute `https://` address (or `http://` from an
/// `http://` address, only when `allow_http` is on, for tests against a local server),
/// with a host and no user name, of printable ASCII and at most [`MAX_LOCATION`] bytes.
/// Refused: a missing or relative `Location`, a downgrade from HTTPS, and a redirect
/// after [`MAX_REDIRECTS`] were followed. Messages name only the scheme, host and port.
pub fn redirect_target(
    from: &str,
    location: Option<&str>,
    hops: usize,
    allow_http: bool,
) -> Result<String, IndexError> {
    let shown = origin_of(from);
    if hops >= MAX_REDIRECTS {
        return Err(error(format!(
            "{shown} redirects more than {MAX_REDIRECTS} times"
        )));
    }
    let location =
        location.ok_or_else(|| error(format!("{shown} redirects without a Location")))?;
    if location.len() > MAX_LOCATION || !location.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(error(format!(
            "{shown} redirects to an address that is too long or not printable ASCII"
        )));
    }
    let rest = if let Some(rest) = location.strip_prefix("https://") {
        rest
    } else if let Some(rest) = location.strip_prefix("http://") {
        if !(allow_http && from.starts_with("http://")) {
            return Err(error(format!(
                "{shown} redirects to {}, which is not HTTPS",
                quote(origin_of(location))
            )));
        }
        rest
    } else {
        return Err(error(format!(
            "{shown} redirects to a relative or non-HTTPS address"
        )));
    };
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return Err(error(format!(
            "{shown} redirects to an address without a host or with a user name"
        )));
    }
    Ok(location.to_string())
}

/// The JSON forms, in the order they are written. Derived struct deserialization
/// refuses duplicate fields; `deny_unknown_fields` refuses unknown ones.
mod raw {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Index {
        pub format: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub packages: Option<Packages>,
        pub name: String,
        pub key: String,
        pub serial: u64,
        pub generated: String,
        pub expires: String,
        pub plugins: Vec<Entry>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Entry {
        pub id: String,
        pub name: String,
        pub description: String,
        pub publisher: String,
        pub key: String,
        pub version: String,
        pub sha256: String,
        pub size: u64,
    }
}

/// Parses and checks `index.json` without its signature: size, JSON shape, format,
/// then every field. Use [`open`] for an index from a marketplace; this is for tools
/// that are about to sign one.
pub fn parse(bytes: &[u8]) -> Result<Index, IndexError> {
    if bytes.len() > MAX_INDEX {
        return Err(error(format!("the index is larger than {MAX_INDEX} bytes")));
    }
    let invalid = |err: serde_json::Error| {
        error(format!(
            "the index is not valid: {}",
            escape(&err.to_string(), 300)
        ))
    };
    // serde reads a struct from an array of its values too; only objects are accepted
    // where the format has objects.
    let tree: serde_json::Value = serde_json::from_slice(bytes).map_err(invalid)?;
    let objects = tree.is_object()
        && tree
            .get("plugins")
            .and_then(serde_json::Value::as_array)
            .is_none_or(|list| list.iter().all(serde_json::Value::is_object));
    if !objects {
        return Err(error(
            "the index is not a JSON object whose plugins are objects",
        ));
    }
    if let Some(format) = tree.get("format")
        && ![FORMAT_TREE_ONLY, FORMAT]
            .iter()
            .any(|known| format.as_u64() == Some(u64::from(*known)))
    {
        return Err(error(format!(
            "the index's format is {}; this version reads formats {FORMAT_TREE_ONLY} \
             and {FORMAT}",
            escape(&format.to_string(), 20)
        )));
    }
    // `null` is refused like a missing field, rather than read as absent.
    if tree.get("packages").is_some_and(serde_json::Value::is_null) {
        return Err(error("the index's packages is null"));
    }
    let raw: raw::Index = serde_json::from_slice(bytes).map_err(invalid)?;
    check(raw)
}

/// Checks a marketplace's name as an index states it: plain text of 1 to [`MAX_NAME`]
/// characters, by the manifest's rules.
pub fn check_name(name: &str) -> Result<(), IndexError> {
    check_plain(name, 1, MAX_NAME).map_err(|e| error(format!("the index's name {e}")))
}

fn check(raw: raw::Index) -> Result<Index, IndexError> {
    let field = |name: &str, why: String| error(format!("the index's {name} {why}"));
    let packages = match (raw.format, raw.packages) {
        (FORMAT_TREE_ONLY, None) => Packages::Tree,
        (FORMAT_TREE_ONLY, Some(_)) => {
            return Err(field(
                "packages",
                format!("is set, which format {FORMAT_TREE_ONLY} does not have"),
            ));
        }
        (_, Some(packages)) => packages,
        (_, None) => {
            return Err(field(
                "packages",
                format!("is missing, which format {FORMAT} requires"),
            ));
        }
    };
    check_name(&raw.name)?;
    let key = PublicKey::from_hex(&raw.key).map_err(|e| field("key", e.to_string()))?;
    if raw.serial == 0 || raw.serial > MAX_SERIAL {
        return Err(field("serial", format!("is not 1 to {MAX_SERIAL}")));
    }
    let generated = parse_time(&raw.generated).map_err(|e| field("generated", e.0))?;
    let expires = parse_time(&raw.expires).map_err(|e| field("expires", e.0))?;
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
    if raw.plugins.len() > MAX_PLUGINS {
        return Err(error(format!(
            "the index lists more than {MAX_PLUGINS} plugins"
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
    Ok(Index {
        name: raw.name,
        key,
        serial: raw.serial,
        packages,
        generated,
        expires,
        plugins,
    })
}

fn check_entry(raw: raw::Entry) -> Result<Entry, String> {
    check_id(&raw.id).map_err(|e| format!("id {} {e}", quote(&raw.id)))?;
    check_plain(&raw.name, 1, MAX_NAME).map_err(|e| format!("name {e}"))?;
    check_plain(&raw.description, 1, MAX_DESCRIPTION).map_err(|e| format!("description {e}"))?;
    check_plain(&raw.publisher, 1, MAX_PUBLISHER_NAME).map_err(|e| format!("publisher {e}"))?;
    let key = PublicKey::from_hex(&raw.key).map_err(|e| format!("key: {e}"))?;
    let version = Version::parse(&raw.version).map_err(|e| format!("version: {e}"))?;
    // One spelling per version, so the package's path has one spelling too.
    if version.to_string() != raw.version {
        return Err(format!(
            "version {} is not written in its canonical form",
            quote(&raw.version)
        ));
    }
    let sha256 = hex_array::<32>(&raw.sha256).map_err(|e: KeyError| format!("sha256: {e}"))?;
    let max = crate::container::MAX_PACKAGE as u64;
    if raw.size == 0 || raw.size > max {
        return Err(format!("size is not 1 to {max} bytes"));
    }
    Ok(Entry {
        id: raw.id,
        name: raw.name,
        description: raw.description,
        publisher: raw.publisher,
        key,
        version,
        sha256,
        size: raw.size,
    })
}

impl Index {
    /// The index as `index.json`: pretty-printed JSON with the fields in a fixed order
    /// and a final line break, so one index has one file and diffs read well.
    pub fn to_json(&self) -> Vec<u8> {
        let (format, packages) = match self.packages {
            Packages::Tree => (FORMAT_TREE_ONLY, None),
            packages => (FORMAT, Some(packages)),
        };
        let raw = raw::Index {
            format,
            packages,
            name: self.name.clone(),
            key: self.key.to_hex(),
            serial: self.serial,
            generated: format_time(self.generated),
            expires: format_time(self.expires),
            plugins: self
                .plugins
                .iter()
                .map(|e| raw::Entry {
                    id: e.id.clone(),
                    name: e.name.clone(),
                    description: e.description.clone(),
                    publisher: e.publisher.clone(),
                    key: e.key.to_hex(),
                    version: e.version.to_string(),
                    sha256: hex(&e.sha256),
                    size: e.size,
                })
                .collect(),
        };
        #[expect(
            clippy::expect_used,
            reason = "every field is a string, a number or a list of them, and the map keys \
                      are field names, so serializing cannot fail"
        )]
        let mut out = serde_json::to_vec_pretty(&raw).expect("an index always serializes");
        out.push(b'\n');
        out
    }

    /// The address of `entry`'s package in this marketplace at `base` ([`package_url`]).
    pub fn package_url(&self, base: &str, entry: &Entry) -> Result<String, IndexError> {
        package_url(base, self.packages, &entry.id, &entry.version)
    }

    /// The entry of plugin `id`.
    pub fn entry(&self, id: &str) -> Option<&Entry> {
        self.plugins.iter().find(|e| e.id == id)
    }
}

/// Signs the exact bytes of `index.json` with the marketplace's key; the result is the
/// whole `index.json.sig`.
pub fn sign(index: &[u8], key: &SigningKey) -> [u8; SIGNATURE_LEN] {
    key.sign(INDEX_DOMAIN, &[index])
}

/// What an index from a marketplace is checked against.
#[derive(Debug, Clone, Copy)]
pub enum Pin<'a> {
    /// The key pinned when the marketplace was added (or compiled in).
    Key(&'a PublicKey),
    /// The fingerprint the user gave when adding the marketplace, in the short or full
    /// form ([`fingerprint_matches`]).
    Fingerprint(&'a str),
}

/// Checks an index from a marketplace: its signature with the pinned key (or, when
/// adding, with the key whose fingerprint the user gave), then every field, then that
/// the index names that key. Freshness is [`check_fresh`]'s.
pub fn open(bytes: &[u8], signature: &[u8], pin: Pin<'_>) -> Result<Index, IndexError> {
    if bytes.len() > MAX_INDEX {
        return Err(error(format!("the index is larger than {MAX_INDEX} bytes")));
    }
    let Ok(signature) = <&[u8; SIGNATURE_LEN]>::try_from(signature) else {
        return Err(error(format!(
            "the index's signature is {} bytes, not {SIGNATURE_LEN}",
            signature.len()
        )));
    };
    let pinned = match pin {
        Pin::Key(key) => *key,
        Pin::Fingerprint(text) => {
            // The key comes from the index itself here, so the index is parsed before
            // its signature is checked; it is accepted only if the user's fingerprint
            // names that key and the key signed it.
            let index = parse(bytes)?;
            if !fingerprint_matches(&index.key, text) {
                return Err(error(format!(
                    "the marketplace's key is {}, not the fingerprint given ({})",
                    index.key.fingerprint(),
                    quote(text)
                )));
            }
            index.key
        }
    };
    pinned
        .verify(INDEX_DOMAIN, &[bytes], signature)
        .map_err(|_| error("the index's signature does not verify with the marketplace's key"))?;
    let index = parse(bytes)?;
    if index.key != pinned {
        return Err(error(format!(
            "the index names the key {}, not the marketplace's key {}",
            index.key.fingerprint(),
            pinned.fingerprint()
        )));
    }
    Ok(index)
}

/// The last index accepted from a marketplace: what the next one is compared with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accepted {
    pub serial: u64,
    /// SHA-256 of its `index.json`.
    pub sha256: [u8; 32],
}

/// Checks that an opened index is current: not expired at `now` (seconds since the
/// epoch), and not older than the `last` one accepted: a lower serial is a rollback,
/// and the same serial is accepted only for the same bytes (`sha256` of this index).
pub fn check_fresh(
    index: &Index,
    sha256: &[u8; 32],
    last: Option<&Accepted>,
    now: i64,
) -> Result<(), IndexError> {
    if index.expires <= now {
        return Err(error(format!(
            "the index expired on {}; its maintainers must sign it again \
             (marketmaker sign)",
            format_time(index.expires)
        )));
    }
    if let Some(last) = last {
        if index.serial < last.serial {
            return Err(error(format!(
                "the index has serial {}, older than serial {} seen before; the host \
                 may be serving an old copy",
                index.serial, last.serial
            )));
        }
        if index.serial == last.serial && *sha256 != last.sha256 {
            return Err(error(format!(
                "the index has serial {} like the one seen before, but different \
                 contents",
                index.serial
            )));
        }
    }
    Ok(())
}

/// Whether `text` is `key`'s fingerprint in the short (20 characters) or full form
/// that `devkit key show` prints, ignoring case, `-` and white space.
pub fn fingerprint_matches(key: &PublicKey, text: &str) -> bool {
    let given: String = text
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let full: String = key
        .fingerprint()
        .full()
        .chars()
        .filter(|c| *c != '-')
        .collect();
    let short: String = key
        .fingerprint()
        .to_string()
        .chars()
        .filter(|c| *c != '-')
        .collect();
    given == full || given == short
}

/// The marketplace's base URL from what the user entered: a GitHub repository's page
/// (`https://github.com/<owner>/<repo>`) becomes its raw-file URL at its default branch
/// (`https://raw.githubusercontent.com/<owner>/<repo>/HEAD/`); any other `https` URL is
/// taken as the base itself, with a `/` added at the end. Refused: other schemes, user
/// info, a query or fragment, `.` and `..` segments, characters outside printable ASCII
/// and anything over [`MAX_BASE_URL`] bytes. The host may be any name or address the
/// user can reach, with a port: the user typed it, as they would a page's address.
pub fn base_url(input: &str) -> Result<String, IndexError> {
    let input = input.trim();
    let refuse = |why: &str| error(format!("the marketplace URL {} {why}", quote(input)));
    if input.len() > MAX_BASE_URL {
        return Err(refuse(&format!("is longer than {MAX_BASE_URL} bytes")));
    }
    if !input.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(refuse(
            "has spaces or characters outside printable ASCII; percent-encode them",
        ));
    }
    let lowered_scheme = input.get(..8).map(str::to_ascii_lowercase);
    if lowered_scheme.as_deref() != Some("https://") {
        return Err(refuse("does not start with https://"));
    }
    let rest = &input[8..];
    if rest.contains(['?', '#']) {
        return Err(refuse("has a query or fragment"));
    }
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if authority.contains('@') {
        return Err(refuse("has user info"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let host = host.to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with(['.', '-'])
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(refuse(
            "has no host, or a host with characters other than a-z, 0-9, - and .",
        ));
    }
    if let Some(port) = port
        && (port.is_empty()
            || port.len() > 5
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u32>().map_or(true, |p| p == 0 || p > 65_535))
    {
        return Err(refuse("has a port that is not 1 to 65535"));
    }
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    if segments.iter().any(|s| *s == "." || *s == "..") {
        return Err(refuse("has . or .. segments"));
    }
    if host == "github.com" && port.is_none() {
        let named: Vec<&str> = segments.iter().copied().filter(|s| !s.is_empty()).collect();
        let [owner, repo] = named.as_slice() else {
            return Err(refuse(
                "is a GitHub page but not a repository's (https://github.com/<owner>/<repo>)",
            ));
        };
        let repo = repo.strip_suffix(".git").unwrap_or(repo);
        return Ok(format!(
            "https://raw.githubusercontent.com/{owner}/{repo}/HEAD/"
        ));
    }
    let mut base = format!(
        "https://{host}{}{path}",
        port.map(|p| format!(":{p}")).unwrap_or_default()
    );
    if !base.ends_with('/') {
        base.push('/');
    }
    Ok(base)
}

/// The host (and port, if any) of a base URL [`base_url`] returned, as the install card
/// names the marketplace.
pub fn base_host(base: &str) -> &str {
    let rest = base.strip_prefix("https://").unwrap_or(base);
    &rest[..rest.find('/').unwrap_or(rest.len())]
}

/// Parses a time written `YYYY-MM-DDTHH:MM:SSZ` (RFC 3339 in UTC, whole seconds, years
/// 1970 to 9999) into seconds since the Unix epoch. Any other form is refused, so a
/// time has one spelling.
pub fn parse_time(text: &str) -> Result<i64, IndexError> {
    let refuse = || {
        error(format!(
            "{} is not a time written YYYY-MM-DDTHH:MM:SSZ",
            quote(text)
        ))
    };
    let b = text.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return Err(refuse());
    }
    let number = |range: std::ops::Range<usize>| -> Result<i64, IndexError> {
        let digits = &b[range];
        if !digits.iter().all(u8::is_ascii_digit) {
            return Err(refuse());
        }
        Ok(digits.iter().fold(0, |n, d| n * 10 + i64::from(d - b'0')))
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(refuse()),
    };
    if year < 1970 || day == 0 || day > days_in_month || hour > 23 || minute > 59 || second > 59 {
        return Err(refuse());
    }
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Writes seconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ`; the inverse of
/// [`parse_time`] for times from 1970 to 9999.
pub fn format_time(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar (Howard
/// Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The date `days` after 1970-01-01 (Howard Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests;
