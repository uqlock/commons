//! Reviewed uBlock Origin resource versions: a manifest, signed with the browser
//! project's key, that names uBlock Origin commits whose scriptlet resources the project
//! reviewed, with the SHA-256 of every file the browser downloads from each.
//!
//! The browser never receives resource code from the project: it downloads each file
//! from uBlock Origin's repository at a commit the manifest names and accepts it only if
//! its hash is the one listed. The manifest is hostile input until its signature
//! verified with the key compiled into the browser, and is parsed strictly even then:
//! unknown, duplicate, missing and `null` fields are refused, commits are full lowercase
//! hex, file paths follow one fixed pattern, and every count is bounded. Freshness
//! (expiry and rollback) is [`crate::index::check_fresh`]'s rule, applied by
//! [`check_fresh`]. Like the rest of the crate this module does no I/O and reads no
//! clock.

use crate::index::{Accepted, format_time, parse_time};
use crate::key::{PublicKey, SIGNATURE_LEN, SigningKey, hex, hex_array};
use crate::text::{escape, quote};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;

/// The domain string that starts every signed manifest. It differs from the package,
/// rotation and index domains, so no other signature verifies as a manifest's.
pub const MANIFEST_DOMAIN: &[u8] = b"ublock origin resources manifest v1\0";

/// The manifest format this code reads and writes.
pub const FORMAT: u32 = 1;

/// Largest manifest, in bytes.
pub const MAX_MANIFEST: usize = 256 * 1024;

/// Most releases in one manifest.
pub const MAX_RELEASES: usize = 16;

/// Most files in one release (uBlock Origin 1.77.4 has 35).
pub const MAX_FILES: usize = 200;

/// Longest time from `generated` to `expires`, in seconds (180 days), as for
/// marketplace indexes.
pub const MAX_LIFETIME: i64 = 180 * 86_400;

/// Highest serial, as for marketplace indexes.
pub const MAX_SERIAL: u64 = (1 << 53) - 1;

/// Longest version text.
const MAX_VERSION: usize = 32;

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

/// A checked manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The key that signs it.
    pub key: PublicKey,
    /// Raised with every new manifest.
    pub serial: u64,
    /// When it was made and when it stops being accepted (seconds since the epoch).
    pub generated: i64,
    pub expires: i64,
    /// Newest first; the browser downloads the first.
    pub releases: Vec<Release>,
}

/// One reviewed uBlock Origin commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// uBlock Origin's version at that commit, as shown to users (`1.77.4`).
    pub version: String,
    /// The full commit hash, 40 lowercase hex digits.
    pub commit: String,
    /// The files to download, by path in the repository ([`check_path`]), with their
    /// SHA-256; no path twice.
    pub files: Vec<(String, [u8; 32])>,
}

mod raw {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Manifest {
        pub format: u32,
        pub key: String,
        pub serial: u64,
        pub generated: String,
        pub expires: String,
        pub releases: Vec<Release>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Release {
        pub version: String,
        pub commit: String,
        pub files: Vec<File>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct File {
        pub path: String,
        pub sha256: String,
    }
}

/// Checks a path a release may name: `src/js/resources/<name>.js` or `src/js/<name>.js`,
/// where `<name>` is ASCII letters, digits and `-`. Nothing else in uBlock Origin's
/// repository is ever downloaded.
pub fn check_path(path: &str) -> Result<(), String> {
    let name = path
        .strip_prefix("src/js/resources/")
        .or_else(|| path.strip_prefix("src/js/"))
        .and_then(|rest| rest.strip_suffix(".js"));
    let fine = name.is_some_and(|n| {
        !n.is_empty() && n.len() <= 64 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    if fine {
        Ok(())
    } else {
        Err(format!(
            "the path {} is not src/js/resources/<name>.js or src/js/<name>.js",
            quote(path)
        ))
    }
}

/// Checks a commit hash: 40 lowercase hex digits, so a commit has one spelling and is
/// never a branch or tag name.
pub fn check_commit(commit: &str) -> Result<(), String> {
    if commit.len() == 40
        && commit
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(format!(
            "the commit {} is not 40 lowercase hex digits",
            quote(commit)
        ))
    }
}

/// Checks a version text: digits and dots, with an optional `b`, `rc` or `-` part (as
/// uBlock Origin's betas are written), at most 32 characters.
pub fn check_version(version: &str) -> Result<(), String> {
    let fine = !version.is_empty()
        && version.len() <= MAX_VERSION
        && version.starts_with(|c: char| c.is_ascii_digit())
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if fine {
        Ok(())
    } else {
        Err(format!("the version {} is not a version", quote(version)))
    }
}

/// Parses and checks a manifest without its signature. Use [`open`] for one from the
/// network; this is for tools that are about to sign one.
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
    // serde reads a struct from an array of its values too; only objects are accepted.
    let tree: serde_json::Value = serde_json::from_slice(bytes).map_err(invalid)?;
    let objects = tree.is_object()
        && tree
            .get("releases")
            .and_then(serde_json::Value::as_array)
            .is_none_or(|releases| {
                releases.iter().all(|r| {
                    r.is_object()
                        && r.get("files")
                            .and_then(serde_json::Value::as_array)
                            .is_none_or(|files| files.iter().all(serde_json::Value::is_object))
                })
            });
    if !objects {
        return Err(error(
            "the manifest is not a JSON object of release and file objects",
        ));
    }
    if let Some(format) = tree.get("format")
        && format.as_u64() != Some(u64::from(FORMAT))
    {
        return Err(error(format!(
            "the manifest's format is {}; this version reads format {FORMAT}",
            escape(&format.to_string(), 20)
        )));
    }
    let raw: raw::Manifest = serde_json::from_slice(bytes).map_err(invalid)?;
    check(raw)
}

fn check(raw: raw::Manifest) -> Result<Manifest, ManifestError> {
    let field = |name: &str, why: String| error(format!("the manifest's {name} {why}"));
    let key = PublicKey::from_hex(&raw.key).map_err(|e| field("key", e.to_string()))?;
    if raw.serial == 0 || raw.serial > MAX_SERIAL {
        return Err(field("serial", format!("is not 1 to {MAX_SERIAL}")));
    }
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
    if raw.releases.is_empty() || raw.releases.len() > MAX_RELEASES {
        return Err(error(format!(
            "the manifest lists {} releases, not 1 to {MAX_RELEASES}",
            raw.releases.len()
        )));
    }
    let mut commits = HashSet::new();
    let mut releases = Vec::with_capacity(raw.releases.len());
    for (i, release) in raw.releases.into_iter().enumerate() {
        let release =
            check_release(release).map_err(|why| error(format!("releases[{i}]: {why}")))?;
        if !commits.insert(release.commit.clone()) {
            return Err(error(format!(
                "releases[{i}]: the commit {} is listed more than once",
                release.commit
            )));
        }
        releases.push(release);
    }
    Ok(Manifest {
        key,
        serial: raw.serial,
        generated,
        expires,
        releases,
    })
}

fn check_release(raw: raw::Release) -> Result<Release, String> {
    check_version(&raw.version)?;
    check_commit(&raw.commit)?;
    if raw.files.is_empty() || raw.files.len() > MAX_FILES {
        return Err(format!(
            "it lists {} files, not 1 to {MAX_FILES}",
            raw.files.len()
        ));
    }
    let mut seen = HashSet::new();
    let mut files = Vec::with_capacity(raw.files.len());
    for file in raw.files {
        check_path(&file.path)?;
        if !seen.insert(file.path.clone()) {
            return Err(format!("{} is listed more than once", quote(&file.path)));
        }
        let sha256 = hex_array::<32>(&file.sha256)
            .map_err(|e| format!("the sha256 of {}: {e}", quote(&file.path)))?;
        files.push((file.path, sha256));
    }
    Ok(Release {
        version: raw.version,
        commit: raw.commit,
        files,
    })
}

impl Manifest {
    /// The manifest as JSON: pretty-printed, fields in a fixed order, final line break.
    pub fn to_json(&self) -> Vec<u8> {
        let raw = raw::Manifest {
            format: FORMAT,
            key: self.key.to_hex(),
            serial: self.serial,
            generated: format_time(self.generated),
            expires: format_time(self.expires),
            releases: self
                .releases
                .iter()
                .map(|r| raw::Release {
                    version: r.version.clone(),
                    commit: r.commit.clone(),
                    files: r
                        .files
                        .iter()
                        .map(|(path, sha256)| raw::File {
                            path: path.clone(),
                            sha256: hex(sha256),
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
}

/// Signs the exact bytes of a manifest; the result is its whole detached signature.
pub fn sign(manifest: &[u8], key: &SigningKey) -> [u8; SIGNATURE_LEN] {
    key.sign(MANIFEST_DOMAIN, &[manifest])
}

/// Checks a manifest from the network: its signature with the pinned key, then every
/// field, then that it names that key. Freshness is [`check_fresh`]'s.
pub fn open(bytes: &[u8], signature: &[u8], key: &PublicKey) -> Result<Manifest, ManifestError> {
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
    key.verify(MANIFEST_DOMAIN, &[bytes], signature)
        .map_err(|_| error("the manifest's signature does not verify with the project's key"))?;
    let manifest = parse(bytes)?;
    if manifest.key != *key {
        return Err(error(format!(
            "the manifest names the key {}, not the project's key {}",
            manifest.key.fingerprint(),
            key.fingerprint()
        )));
    }
    Ok(manifest)
}

/// Checks that an opened manifest is current: not expired at `now`, and not older than
/// the `last` one accepted (a lower serial, or the same serial with other bytes).
pub fn check_fresh(
    manifest: &Manifest,
    sha256: &[u8; 32],
    last: Option<&Accepted>,
    now: i64,
) -> Result<(), ManifestError> {
    if manifest.expires <= now {
        return Err(error(format!(
            "the manifest expired on {}; the project must sign it again",
            format_time(manifest.expires)
        )));
    }
    if let Some(last) = last {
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
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_seed(&[7; 32])
    }

    fn manifest() -> Manifest {
        Manifest {
            key: key().public_key(),
            serial: 4,
            generated: parse_time("2026-12-01T00:00:00Z").unwrap(),
            expires: parse_time("2027-03-01T00:00:00Z").unwrap(),
            releases: vec![Release {
                version: "1.77.4".to_string(),
                commit: "107ff911f2c091fb38ef9b3d3c7e84e2d0eb18fa".to_string(),
                files: vec![
                    ("src/js/resources/base.js".to_string(), [1; 32]),
                    ("src/js/jsonpath.js".to_string(), [2; 32]),
                ],
            }],
        }
    }

    #[test]
    fn a_signed_manifest_opens_with_the_project_key_only() {
        let bytes = manifest().to_json();
        let signature = sign(&bytes, &key());
        assert_eq!(
            open(&bytes, &signature, &key().public_key()),
            Ok(manifest())
        );
        // Another key, a changed byte, a short signature, another domain.
        let other = SigningKey::from_seed(&[8; 32]);
        assert!(open(&bytes, &signature, &other.public_key()).is_err());
        let mut changed = bytes.clone();
        let at = changed.iter().position(|&b| b == b'4').unwrap();
        changed[at] = b'5';
        assert!(open(&changed, &signature, &key().public_key()).is_err());
        assert!(open(&bytes, &signature[..63], &key().public_key()).is_err());
        let index_signature = crate::index::sign(&bytes, &key());
        assert!(open(&bytes, &index_signature, &key().public_key()).is_err());
        // Signed by the project's key but naming another key.
        let mut named_other = manifest();
        named_other.key = other.public_key();
        let bytes = named_other.to_json();
        let error = open(&bytes, &sign(&bytes, &key()), &key().public_key()).unwrap_err();
        assert!(error.to_string().contains("names the key"), "{error}");
    }

    fn refused(edit: impl FnOnce(&mut serde_json::Value)) -> String {
        let mut tree: serde_json::Value = serde_json::from_slice(&manifest().to_json()).unwrap();
        edit(&mut tree);
        parse(&serde_json::to_vec(&tree).unwrap())
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn refuses_hostile_fields() {
        use serde_json::json;
        let release = |tree: &mut serde_json::Value| tree["releases"][0].clone();
        for (edit, why) in [
            (
                Box::new(|t: &mut serde_json::Value| t["extra"] = json!(1))
                    as Box<dyn FnOnce(&mut serde_json::Value)>,
                "unknown field",
            ),
            (Box::new(|t| t["format"] = json!(2)), "format is 2"),
            (Box::new(|t| t["serial"] = json!(0)), "serial"),
            (Box::new(|t| t["releases"] = json!([])), "0 releases"),
            (
                Box::new(|t| t["expires"] = json!("2028-01-01T00:00:00Z")),
                "more than 180 days",
            ),
            (
                Box::new(|t| t["releases"][0]["commit"] = json!("master")),
                "40 lowercase hex",
            ),
            (
                Box::new(|t| {
                    t["releases"][0]["commit"] = json!("107FF911F2C091FB38EF9B3D3C7E84E2D0EB18FA")
                }),
                "40 lowercase hex",
            ),
            (
                Box::new(|t| t["releases"][0]["version"] = json!("1.77.4; rm")),
                "not a version",
            ),
            (
                Box::new(|t| {
                    t["releases"][0]["files"][0]["path"] = json!("src/js/resources/../../x.js")
                }),
                "is not src/js",
            ),
            (
                Box::new(|t| t["releases"][0]["files"][0]["path"] = json!("platform/x.js")),
                "is not src/js",
            ),
            (
                Box::new(|t| t["releases"][0]["files"][0]["path"] = json!("src/js/x.mjs")),
                "is not src/js",
            ),
            (
                Box::new(|t| t["releases"][0]["files"][1] = t["releases"][0]["files"][0].clone()),
                "more than once",
            ),
            (
                Box::new(|t| t["releases"][0]["files"][0]["sha256"] = json!("00")),
                "sha256",
            ),
            (
                Box::new(move |t| {
                    let r = release(t);
                    t["releases"] = json!([r.clone(), r]);
                }),
                "listed more than once",
            ),
            (
                Box::new(|t| t["releases"][0]["files"][0] = json!(["a", "b"])),
                "JSON object",
            ),
            (Box::new(|t| t["serial"] = json!(null)), "invalid type"),
        ] {
            let error = refused(edit);
            assert!(error.contains(why), "{why}: {error}");
        }
    }

    #[test]
    fn freshness_refuses_expired_and_rolled_back_manifests() {
        let m = manifest();
        let bytes = m.to_json();
        let sha = [9; 32];
        let now = m.generated + 10;
        assert_eq!(check_fresh(&m, &sha, None, now), Ok(()));
        assert!(check_fresh(&m, &sha, None, m.expires).is_err());
        let newer = Accepted {
            serial: 5,
            sha256: sha,
        };
        assert!(check_fresh(&m, &sha, Some(&newer), now).is_err());
        let same = Accepted {
            serial: 4,
            sha256: sha,
        };
        assert_eq!(check_fresh(&m, &sha, Some(&same), now), Ok(()));
        assert!(check_fresh(&m, &[1; 32], Some(&same), now).is_err());
        assert!(!bytes.is_empty());
    }
}
