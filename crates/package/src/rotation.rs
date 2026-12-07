//! Publisher key rotation, and the decision whether a package's key may replace the key
//! pinned for its plugin.
//!
//! The first install of a plugin id pins the key that signs its package; later packages
//! must be signed by that key. Rotation lets a publisher replace a key without losing
//! every user's pin: the old key signs a statement naming the new one, and a package
//! signed by the new key carries the statement in `key-rotation.json`. The file holds a
//! chain of statements, oldest first, so a user who skipped the versions of an
//! intermediate key can still follow the publisher. A key that is lost cannot sign a
//! statement; its plugin can only be installed again as a new identity.
//!
//! The chain is checked as a whole whenever a package carries one, whatever is pinned:
//! every statement is signed by the key it replaces, each starts where the previous one
//! ended, no key appears twice (no cycles), every statement names the same plugin id,
//! and the last one ends at the key that signs the package.

use crate::container::Package;
use crate::key::{KeyError, PublicKey, SIGNATURE_LEN, SigningKey, hex, hex_array};
use crate::manifest::check_id;
use crate::text::{escape, quote};
use serde::Deserialize;
use std::collections::HashSet;
use std::fmt;

/// The domain string that starts every signed rotation statement. It does not contain
/// the product's name and never changes with a rename.
pub const ROTATION_DOMAIN: &[u8] = b"plugin key rotation v1\0";

/// Largest `key-rotation.json`, in bytes. A statement takes about 330 bytes.
pub const MAX_ROTATION_FILE: usize = 16 * 1024;

/// Most statements in a chain.
pub const MAX_STATEMENTS: usize = 16;

/// Why a rotation statement or chain is refused, or why a package's key does not
/// replace the pinned one. Untrusted text in the message is escaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationError(String);

impl fmt::Display for RotationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RotationError {}

fn error(text: impl Into<String>) -> RotationError {
    RotationError(text.into())
}

/// One statement: `old_key` hands the plugin `id` over to `new_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    id: String,
    old_key: PublicKey,
    new_key: PublicKey,
    signature: [u8; SIGNATURE_LEN],
}

impl Statement {
    /// Signs a statement with the old key. Fails when `id` is not a valid plugin id or
    /// the new key is the old one.
    pub fn sign(
        id: &str,
        old: &SigningKey,
        new_key: &PublicKey,
    ) -> Result<Statement, RotationError> {
        check_id(id).map_err(|why| error(format!("the plugin id {} {why}", quote(id))))?;
        let old_key = old.public_key();
        if old_key == *new_key {
            return Err(error("the new key is the old key"));
        }
        let signature = old.sign(
            ROTATION_DOMAIN,
            &[id.as_bytes(), b"\0", old_key.as_bytes(), new_key.as_bytes()],
        );
        Ok(Statement {
            id: id.to_string(),
            old_key,
            new_key: *new_key,
            signature,
        })
    }

    /// The plugin id the statement is about.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The key that is replaced, which signed the statement.
    pub fn old_key(&self) -> &PublicKey {
        &self.old_key
    }

    /// The key that replaces it.
    pub fn new_key(&self) -> &PublicKey {
        &self.new_key
    }

    /// Checks the statement on its own: a valid id, two different keys, and the old
    /// key's signature over the domain string, the id, a zero byte, the old key and
    /// the new key.
    fn check(&self) -> Result<(), String> {
        check_id(&self.id).map_err(|why| format!("its id {} {why}", quote(&self.id)))?;
        if self.old_key == self.new_key {
            return Err("its new key is its old key".to_string());
        }
        self.old_key
            .verify(
                ROTATION_DOMAIN,
                &[
                    self.id.as_bytes(),
                    b"\0",
                    self.old_key.as_bytes(),
                    self.new_key.as_bytes(),
                ],
                &self.signature,
            )
            .map_err(|_| "is not signed by its old key".to_string())
    }
}

/// The JSON form of a statement, as `key-rotation.json` holds it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStatement {
    id: String,
    old_key: String,
    new_key: String,
    signature: String,
}

/// A chain of statements that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    statements: Vec<Statement>,
}

impl Rotation {
    /// Checks a chain built from statements, oldest first: 1 to [`MAX_STATEMENTS`]
    /// statements, each valid on its own, about the same plugin id, each starting at the
    /// key the previous one ends at, and no key twice.
    pub fn new(statements: Vec<Statement>) -> Result<Rotation, RotationError> {
        if statements.is_empty() || statements.len() > MAX_STATEMENTS {
            return Err(error(format!(
                "the key rotation chain does not have 1 to {MAX_STATEMENTS} statements"
            )));
        }
        let mut keys = HashSet::new();
        for (i, statement) in statements.iter().enumerate() {
            let at = |why: String| error(format!("key rotation statement {i} {why}"));
            statement.check().map_err(at)?;
            if i == 0 {
                keys.insert(statement.old_key);
            } else {
                let previous = &statements[i - 1];
                if statement.id != previous.id {
                    return Err(at(format!(
                        "names the plugin id {}, not {}",
                        quote(&statement.id),
                        quote(&previous.id)
                    )));
                }
                if statement.old_key != previous.new_key {
                    return Err(at(
                        "does not start at the key the previous statement ends at".to_string(),
                    ));
                }
            }
            if !keys.insert(statement.new_key) {
                return Err(at(
                    "hands over to a key that appears earlier in the chain".to_string()
                ));
            }
        }
        Ok(Rotation { statements })
    }

    /// Parses and checks `key-rotation.json`: a JSON array of statements, oldest first,
    /// each `{ "id", "old_key", "new_key", "signature" }` with the keys and signature in
    /// lowercase hex. Unknown, duplicate and missing fields are refused.
    pub fn parse(bytes: &[u8]) -> Result<Rotation, RotationError> {
        if bytes.len() > MAX_ROTATION_FILE {
            return Err(error(format!(
                "the key rotation file is larger than {MAX_ROTATION_FILE} bytes"
            )));
        }
        let invalid = |err: serde_json::Error| {
            error(format!(
                "the key rotation file is not valid: {}",
                escape(&err.to_string(), 300)
            ))
        };
        // serde reads a struct from an array of its values too; only objects are
        // statements.
        let tree: serde_json::Value = serde_json::from_slice(bytes).map_err(invalid)?;
        let objects = tree
            .as_array()
            .is_some_and(|list| list.iter().all(serde_json::Value::is_object));
        if !objects {
            return Err(error(
                "the key rotation file is not a JSON array of statement objects",
            ));
        }
        let raw: Vec<RawStatement> = serde_json::from_slice(bytes).map_err(invalid)?;
        if raw.is_empty() || raw.len() > MAX_STATEMENTS {
            return Err(error(format!(
                "the key rotation chain does not have 1 to {MAX_STATEMENTS} statements"
            )));
        }
        let mut statements = Vec::with_capacity(raw.len());
        for (i, raw) in raw.into_iter().enumerate() {
            let at = |field: &str, why: KeyError| {
                error(format!("key rotation statement {i}: {field}: {why}"))
            };
            statements.push(Statement {
                old_key: PublicKey::from_hex(&raw.old_key).map_err(|e| at("old_key", e))?,
                new_key: PublicKey::from_hex(&raw.new_key).map_err(|e| at("new_key", e))?,
                signature: hex_array(&raw.signature).map_err(|e| at("signature", e))?,
                id: raw.id,
            });
        }
        Rotation::new(statements)
    }

    /// A new chain: this one followed by `statement`, which must start at this chain's
    /// last key.
    pub fn extend(&self, statement: Statement) -> Result<Rotation, RotationError> {
        let mut statements = self.statements.clone();
        statements.push(statement);
        Rotation::new(statements)
    }

    /// The statements, oldest first.
    pub fn statements(&self) -> &[Statement] {
        &self.statements
    }

    /// The plugin id every statement names.
    pub fn id(&self) -> &str {
        // `new` refuses an empty chain, so the index exists.
        &self.statements[0].id
    }

    /// The key the chain ends at, which must sign the package that carries it.
    pub fn last_key(&self) -> &PublicKey {
        // `new` refuses an empty chain, so the index exists.
        &self.statements[self.statements.len() - 1].new_key
    }

    /// The chain as `key-rotation.json`: a JSON array, one statement per element,
    /// indented, with a final newline.
    pub fn to_json(&self) -> Vec<u8> {
        // Written by hand: every value is a checked plugin id (`[a-z0-9.-]`) or hex, so
        // nothing needs escaping.
        let statements: Vec<String> = self
            .statements
            .iter()
            .map(|s| {
                format!(
                    "  {{\n    \"id\": \"{}\",\n    \"old_key\": \"{}\",\n    \"new_key\": \
                     \"{}\",\n    \"signature\": \"{}\"\n  }}",
                    s.id,
                    s.old_key.to_hex(),
                    s.new_key.to_hex(),
                    hex(&s.signature)
                )
            })
            .collect();
        format!("[\n{}\n]\n", statements.join(",\n")).into_bytes()
    }
}

/// What a package's key means for an installed plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyDecision {
    /// The package is signed by the pinned key.
    Same,
    /// The package is signed by a key the pinned key handed the plugin over to, through
    /// the package's rotation chain; the pin becomes `to`. The browser tells the user
    /// that the publisher changed its signing key.
    Rotated {
        /// The pinned key.
        from: PublicKey,
        /// The package's key, the new pin.
        to: PublicKey,
    },
}

/// Decides whether `package`, an update of the installed plugin `id` whose key is
/// `pinned`, is signed by the pinned key or by a key the pinned key handed over to.
/// Anything else is refused: the package can only be installed as a new plugin.
pub fn accept_key(
    pinned: &PublicKey,
    id: &str,
    package: &Package<'_>,
) -> Result<KeyDecision, RotationError> {
    if package.key() == pinned {
        return Ok(KeyDecision::Same);
    }
    let Some(rotation) = package.rotation() else {
        return Err(error(format!(
            "the package is signed by {}, not by the pinned key {}, and carries no key \
             rotation statement",
            package.key().fingerprint(),
            pinned.fingerprint()
        )));
    };
    if rotation.id() != id {
        return Err(error(format!(
            "the key rotation chain is about {}, not {}",
            quote(rotation.id()),
            quote(id)
        )));
    }
    // A chain is continuous and ends at the package's key (checked when the package was
    // verified), so the pinned key hands over to it if it is any statement's old key.
    if rotation.statements().iter().any(|s| s.old_key == *pinned) {
        Ok(KeyDecision::Rotated {
            from: *pinned,
            to: *package.key(),
        })
    } else {
        Err(error(format!(
            "the key rotation chain does not start from the pinned key {}",
            pinned.fingerprint()
        )))
    }
}

#[cfg(test)]
mod tests;
