//! Publisher keys: Ed25519 (RFC 8032) public keys, signing keys, signatures and the
//! fingerprint users compare.
//!
//! A package's identity is its id together with the publisher key that signs it, and
//! the key is pinned by its 32 bytes, so a key must have exactly one accepted encoding
//! and must not be one that "signs" messages without a secret. Public keys are refused
//! when their encoding is not canonical (a y coordinate at or above the field prime) or
//! the point has small order, and signatures are checked with `verify_strict`, which also
//! refuses non-canonical scalars and small-order commitments: a valid signature cannot be
//! turned into a second valid signature, and no key signs everything.

use crate::text::escape;
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

/// Length of an Ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;
/// Length of an Ed25519 secret key (the seed RFC 8032 calls the private key).
pub const SEED_LEN: usize = 32;

/// The DER prefix of an Ed25519 private key in PKCS#8 version 1 (RFC 8410, section 7):
/// `SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.101.112 }, OCTET STRING { OCTET STRING
/// (32 bytes) } }`. The seed follows it.
const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Length of the PKCS#8 document [`SigningKey::to_pkcs8`] writes.
pub const PKCS8_LEN: usize = PKCS8_PREFIX.len() + SEED_LEN;

/// Length of the short fingerprint, in base32 characters (100 bits).
const SHORT_FINGERPRINT: usize = 20;

/// Why a key or signature is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// The bytes are not a canonical encoding of a curve point of large order.
    PublicKey(&'static str),
    /// The private key document is not the PKCS#8 form this crate writes.
    Pkcs8,
    /// Text that should be lowercase hex of a given length is not.
    Hex(String),
    /// The signature does not verify for this key and message.
    Signature,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::PublicKey(why) => write!(f, "the public key {why}"),
            KeyError::Pkcs8 => f.write_str(
                "the private key is not an unencrypted Ed25519 PKCS#8 version 1 document \
                 (RFC 8410)",
            ),
            KeyError::Hex(why) => f.write_str(why),
            KeyError::Signature => f.write_str("the signature does not verify"),
        }
    }
}

impl std::error::Error for KeyError {}

/// An Ed25519 public key that is canonically encoded and not of small order.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; PUBLIC_KEY_LEN]);

impl PublicKey {
    /// Checks and wraps a public key. Fails when the y coordinate is not below the field
    /// prime 2^255 - 19 (a second spelling of a valid point), when the bytes are not a
    /// curve point, or when the point has small order (it would verify forged
    /// signatures).
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<PublicKey, KeyError> {
        if !is_canonical_y(bytes) {
            return Err(KeyError::PublicKey(
                "is not canonically encoded (y is not below 2^255 - 19)",
            ));
        }
        let key = VerifyingKey::from_bytes(bytes)
            .map_err(|_| KeyError::PublicKey("is not a point of the curve"))?;
        if key.is_weak() {
            return Err(KeyError::PublicKey("has small order"));
        }
        Ok(PublicKey(*bytes))
    }

    /// Parses 64 lowercase hex digits.
    pub fn from_hex(text: &str) -> Result<PublicKey, KeyError> {
        PublicKey::from_bytes(&hex_array(text)?)
    }

    /// The 32 bytes, as they appear in packages.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }

    /// The key as 64 lowercase hex digits.
    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }

    /// The fingerprint users compare: SHA-256 of the 32 bytes.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(Sha256::digest(self.0).into())
    }

    /// Checks `signature` over `domain` followed by `message`, strictly: the scalar must
    /// be canonical and the commitment of large order. Each kind of signed message has
    /// its own `domain` (ending with a zero byte), so a signature over one kind cannot
    /// be passed off as another.
    pub fn verify(
        &self,
        domain: &[u8],
        message: &[&[u8]],
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<(), KeyError> {
        let key = VerifyingKey::from_bytes(&self.0).map_err(|_| KeyError::Signature)?;
        let signature = Signature::from_bytes(signature);
        key.verify_strict(&signed_message(domain, message), &signature)
            .map_err(|_| KeyError::Signature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_hex())
    }
}

/// Whether the y coordinate of an encoded point (the low 255 bits, little-endian) is
/// below the field prime p = 2^255 - 19. The values from p to 2^255 - 1 would be a
/// second encoding of y - p.
fn is_canonical_y(bytes: &[u8; PUBLIC_KEY_LEN]) -> bool {
    let top_is_max = bytes[31] & 0x7f == 0x7f && bytes[1..31].iter().all(|&b| b == 0xff);
    !(top_is_max && bytes[0] >= 0xed)
}

/// SHA-256 of a public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// The digest.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The whole digest in base32 (RFC 4648, no padding: 52 characters), in groups of
    /// four separated by `-`, for the plugin's page.
    pub fn full(&self) -> String {
        grouped(&base32(&self.0))
    }
}

impl fmt::Display for Fingerprint {
    /// The first 20 base32 characters in groups of four (`K7QF-2M4D-...`), as the
    /// install card shows it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = base32(&self.0);
        f.write_str(&grouped(&text[..SHORT_FINGERPRINT]))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self.full())
    }
}

/// An Ed25519 signing key. The secret is zeroed when the key is dropped.
pub struct SigningKey(ed25519_dalek::SigningKey);

impl SigningKey {
    /// The key for a 32-byte secret (RFC 8032's private key). The caller draws the
    /// secret from a cryptographically secure generator.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> SigningKey {
        SigningKey(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    /// Reads the PKCS#8 version 1 document [`SigningKey::to_pkcs8`] writes, the form
    /// RFC 8410 gives and OpenSSL writes for Ed25519. Other forms (version 2 with the
    /// public key, attributes, other algorithms, other lengths) are refused.
    pub fn from_pkcs8(document: &[u8]) -> Result<SigningKey, KeyError> {
        if document.len() != PKCS8_LEN || document[..PKCS8_PREFIX.len()] != PKCS8_PREFIX {
            return Err(KeyError::Pkcs8);
        }
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(&document[PKCS8_PREFIX.len()..]);
        Ok(SigningKey::from_seed(&seed))
    }

    /// The key as an unencrypted PKCS#8 version 1 document (RFC 8410), in a buffer that
    /// is zeroed on drop.
    pub fn to_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(PKCS8_LEN));
        out.extend_from_slice(&PKCS8_PREFIX);
        out.extend_from_slice(self.0.as_bytes());
        out
    }

    /// The public key.
    pub fn public_key(&self) -> PublicKey {
        // A key derived from a secret is a multiple of the base point by a clamped
        // scalar: canonically encoded and of large order, so it is used as is.
        PublicKey(self.0.verifying_key().to_bytes())
    }

    /// Signs `domain` followed by `message`; see [`PublicKey::verify`] for `domain`.
    pub fn sign(&self, domain: &[u8], message: &[&[u8]]) -> [u8; SIGNATURE_LEN] {
        self.0.sign(&signed_message(domain, message)).to_bytes()
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey(public {})", self.public_key().to_hex())
    }
}

/// The bytes a signature covers: a domain string (which ends with a zero byte) and the
/// message's parts, concatenated.
fn signed_message(domain: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + parts.iter().map(|p| p.len()).sum::<usize>());
    out.extend_from_slice(domain);
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// `bytes` as lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// Parses exactly `N` bytes of lowercase hex. Uppercase is refused, so each value has
/// one spelling.
pub(crate) fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], KeyError> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let bytes = text.as_bytes();
    if bytes.len() != N * 2 {
        return Err(KeyError::Hex(format!(
            "\"{}\" is not {} hex digits",
            escape(text, 140),
            N * 2
        )));
    }
    let mut out = [0u8; N];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        match (digit(pair[0]), digit(pair[1])) {
            (Some(high), Some(low)) => out[i] = high << 4 | low,
            _ => {
                return Err(KeyError::Hex(format!(
                    "\"{}\" has characters other than lowercase hex digits",
                    escape(text, 140)
                )));
            }
        }
    }
    Ok(out)
}

/// `bytes` in base32 (RFC 4648, section 6), uppercase, without padding.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &b in bytes {
        // Only the bits not yet written matter; at most 12 are pending here.
        buffer = ((buffer << 8) | u32::from(b)) & 0xfff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// `text` in groups of four characters separated by `-`.
fn grouped(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 4);
    for (i, c) in text.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests;
