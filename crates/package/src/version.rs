//! Plugin versions: `MAJOR.MINOR.PATCH` with an optional pre-release, ordered as
//! Semantic Versioning 2.0.0 orders them.
//!
//! An update is applied only to a strictly higher version, so the ordering decides
//! whether a package may replace an installed one. The grammar is a strict subset of
//! semver: no build metadata (`+...`), which semver ignores when ordering and which
//! would let two different packages claim the same version.

use std::cmp::Ordering;
use std::fmt;

/// Longest version text, in bytes.
pub const MAX_VERSION_LEN: usize = 32;

/// Highest value of each numeric part: 2^31 - 1, so that tools in languages without
/// unsigned integers read every version.
pub const MAX_PART: u32 = i32::MAX as u32;

/// A parsed plugin version.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Version {
    major: u32,
    minor: u32,
    patch: u32,
    pre: Vec<Identifier>,
}

/// One dot-separated part of a pre-release.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Identifier {
    /// Digits only, without leading zeros; ordered numerically.
    Numeric(String),
    /// Any other `[0-9A-Za-z-]+`; ordered by ASCII bytes.
    Alphanumeric(String),
}

impl Ord for Identifier {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            // Without leading zeros, a longer number is a larger one.
            (Identifier::Numeric(a), Identifier::Numeric(b)) => {
                a.len().cmp(&b.len()).then_with(|| a.cmp(b))
            }
            (Identifier::Numeric(_), Identifier::Alphanumeric(_)) => Ordering::Less,
            (Identifier::Alphanumeric(_), Identifier::Numeric(_)) => Ordering::Greater,
            (Identifier::Alphanumeric(a), Identifier::Alphanumeric(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for Identifier {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// One of `MAJOR`, `MINOR` and `PATCH`: digits, no leading zero, at most [`MAX_PART`].
fn part(text: &str, which: &str) -> Result<u32, String> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("its {which} part is not a number"));
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err(format!("its {which} part has a leading zero"));
    }
    match text.parse::<u32>() {
        Ok(n) if n <= MAX_PART => Ok(n),
        _ => Err(format!("its {which} part is larger than {MAX_PART}")),
    }
}

impl Version {
    /// Parses `MAJOR.MINOR.PATCH[-PRERELEASE]`. Fails, saying why, for anything else:
    /// more than [`MAX_VERSION_LEN`] bytes, missing parts, leading zeros, parts above
    /// [`MAX_PART`], empty pre-release identifiers, numeric ones with leading zeros, and
    /// build metadata.
    pub fn parse(text: &str) -> Result<Version, String> {
        if text.len() > MAX_VERSION_LEN {
            return Err(format!("is longer than {MAX_VERSION_LEN} bytes"));
        }
        if text.contains('+') {
            return Err("has build metadata (`+...`), which plugin versions do not use".into());
        }
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (text, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        let [major, minor, patch] = parts.as_slice() else {
            return Err("is not MAJOR.MINOR.PATCH".to_string());
        };
        let major = part(major, "major")?;
        let minor = part(minor, "minor")?;
        let patch = part(patch, "patch")?;
        let mut identifiers = Vec::new();
        if let Some(pre) = pre {
            for id in pre.split('.') {
                if id.is_empty() {
                    return Err("has an empty pre-release identifier".to_string());
                }
                if !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    return Err(
                        "has a pre-release with characters other than [0-9A-Za-z-.]".to_string()
                    );
                }
                if id.bytes().all(|b| b.is_ascii_digit()) {
                    if id.len() > 1 && id.starts_with('0') {
                        return Err(
                            "has a numeric pre-release identifier with a leading zero".to_string()
                        );
                    }
                    identifiers.push(Identifier::Numeric(id.to_string()));
                } else {
                    identifiers.push(Identifier::Alphanumeric(id.to_string()));
                }
            }
        }
        Ok(Version {
            major,
            minor,
            patch,
            pre: identifiers,
        })
    }

    /// Whether the version has a pre-release part (`1.2.3-rc.1`).
    pub fn is_pre_release(&self) -> bool {
        !self.pre.is_empty()
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                // A release is higher than its pre-releases.
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        for (i, id) in self.pre.iter().enumerate() {
            f.write_str(if i == 0 { "-" } else { "." })?;
            match id {
                Identifier::Numeric(s) | Identifier::Alphanumeric(s) => f.write_str(s)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn parses_and_prints_valid_versions_unchanged() {
        for text in [
            "0.0.0",
            "1.2.3",
            "10.20.30",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-0.3.7",
            "1.0.0-x.7.z.92",
            "1.0.0-x-y-z.--",
            "2147483647.2147483647.2147483647",
        ] {
            assert_eq!(v(text).to_string(), text);
        }
    }

    #[test]
    fn refuses_malformed_versions() {
        for text in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1..3",
            ".1.2",
            "1.2.",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "+1.2.3",
            "1.+2.3",
            "-1.2.3",
            "1.2.3-",
            "1.2.3-alpha..1",
            "1.2.3-alpha.",
            "1.2.3-01",
            "1.2.3-alpha.01",
            "1.2.3-alpha_1",
            "1.2.3-é",
            "1.2.3+build",
            "1.2.3-alpha+build",
            "v1.2.3",
            " 1.2.3",
            "1.2.3 ",
            "1.2.3\u{0}",
            "١.٢.٣",
            "2147483648.0.0",
            "0.2147483648.0",
            "0.0.4294967296",
            "99999999999999999999.0.0",
        ] {
            assert!(Version::parse(text).is_err(), "{text:?} accepted");
        }
    }

    #[test]
    fn length_limit_is_32_bytes() {
        let at = format!("1.0.0-{}", "a".repeat(MAX_VERSION_LEN - 6));
        assert_eq!(at.len(), MAX_VERSION_LEN);
        assert!(Version::parse(&at).is_ok());
        let past = format!("1.0.0-{}", "a".repeat(MAX_VERSION_LEN - 5));
        assert!(Version::parse(&past).is_err());
    }

    #[test]
    fn orders_as_semver_does() {
        // The precedence example of Semantic Versioning 2.0.0, section 11, plus parts
        // that compare numerically.
        let ordered = [
            "0.9.9",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.2.0",
            "1.10.0",
            "2.0.0",
            "10.0.0",
        ];
        for pair in ordered.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
    }

    #[test]
    fn numeric_identifiers_compare_as_numbers() {
        assert!(v("1.0.0-9") < v("1.0.0-10"));
        assert!(v("1.0.0-10") < v("1.0.0-a"));
        assert!(v("1.0.0-a") < v("1.0.0-a.0"));
        assert_eq!(v("1.0.0-rc.1").cmp(&v("1.0.0-rc.1")), Ordering::Equal);
    }
}
