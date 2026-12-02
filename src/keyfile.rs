//! Publisher key files: an Ed25519 private key in PKCS#8, sealed with a passphrase.
//!
//! Authors keep their signing keys themselves, so the file must be safe to lose: the
//! private key is encrypted with XChaCha20-Poly1305 under a key that Argon2id derives
//! from the passphrase, with the vault's password costs. The public key is stored in the
//! clear (and authenticated) so that `devkit key show` needs no passphrase. The
//! unencrypted document only exists in memory, in buffers that are zeroed on drop.
//! Randomness (salt, nonce) is passed in by the caller; this module does no I/O.
//!
//! Layout (integers little-endian), [`KEY_FILE_LEN`] bytes:
//!
//! ```text
//! magic        8   "PLUGKEY\0"
//! version      2   1
//! m_cost_kib   4   Argon2id memory, KiB
//! t_cost       4   Argon2id passes
//! p_cost       4   Argon2id lanes
//! salt        16
//! nonce       24   XChaCha20-Poly1305
//! public key  32
//! sealed      64   the 48-byte PKCS#8 document, encrypted, and the 16-byte tag
//! ```
//!
//! Everything before `sealed` is the associated data, so changing a cost, the salt or
//! the public key makes the file fail to open. Costs are bounded before Argon2id runs,
//! so a crafted file can neither weaken the derivation nor make it run for minutes.

use crate::key::{PKCS8_LEN, PUBLIC_KEY_LEN, PublicKey, SigningKey};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use std::fmt;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// The bytes a key file starts with.
pub const MAGIC: [u8; 8] = *b"PLUGKEY\0";
/// The one key file format version this crate reads and writes.
pub const FORMAT_VERSION: u16 = 1;
/// Length of the Argon2id salt.
pub const SALT_LEN: usize = 16;
/// Length of the XChaCha20-Poly1305 nonce.
pub const NONCE_LEN: usize = 24;
/// Length of the Poly1305 tag.
const TAG_LEN: usize = 16;
/// Offset of the sealed document: everything before it is associated data.
const SEALED_AT: usize = 8 + 2 + 12 + SALT_LEN + NONCE_LEN + PUBLIC_KEY_LEN;
/// Length of a key file.
pub const KEY_FILE_LEN: usize = SEALED_AT + PKCS8_LEN + TAG_LEN;

/// Argon2id costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory, in KiB.
    pub m_cost_kib: u32,
    /// Passes over the memory.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
}

/// The costs new key files use: the vault's password costs (64 MiB, 3 passes, 4 lanes).
pub const DEFAULT_PARAMS: KdfParams = KdfParams {
    m_cost_kib: 64 * 1024,
    t_cost: 3,
    p_cost: 4,
};

/// The weakest costs accepted from a file, as the vault's. Lanes add no cost to an
/// attacker, so one is enough.
pub const MIN_PARAMS: KdfParams = KdfParams {
    m_cost_kib: 64 * 1024,
    t_cost: 3,
    p_cost: 1,
};

/// The highest costs accepted from a file, as the vault's: at most 1 GiB of memory.
pub const MAX_PARAMS: KdfParams = KdfParams {
    m_cost_kib: 1024 * 1024,
    t_cost: 16,
    p_cost: 8,
};

/// The bounds applied when opening, and the costs used when sealing.
#[derive(Debug, Clone, Copy)]
struct Policy {
    min: KdfParams,
    max: KdfParams,
    new_files: KdfParams,
}

const PRODUCTION: Policy = Policy {
    min: MIN_PARAMS,
    max: MAX_PARAMS,
    new_files: DEFAULT_PARAMS,
};

/// Weak costs so tests can open files many times. Only compiled into this crate's unit
/// tests; no public API can select it.
#[cfg(test)]
const TEST_ONLY_WEAK: Policy = Policy {
    min: KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    },
    max: MAX_PARAMS,
    new_files: KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    },
};

/// Why a key file cannot be written or opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFileError {
    /// The bytes are not a key file of this format.
    Malformed(String),
    /// The file's Argon2id costs are outside the accepted bounds.
    Params(String),
    /// The passphrase is empty.
    EmptyPassphrase,
    /// The passphrase is wrong, or the file was changed.
    WrongPassphrase,
    /// Argon2id or the cipher failed for another reason.
    Failed(String),
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyFileError::Malformed(why) => write!(f, "not a publisher key file: {why}"),
            KeyFileError::Params(why) => write!(f, "the key file's {why}"),
            KeyFileError::EmptyPassphrase => f.write_str("the passphrase is empty"),
            KeyFileError::WrongPassphrase => f.write_str(
                "the key file does not open: the passphrase is wrong or the file was changed",
            ),
            KeyFileError::Failed(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for KeyFileError {}

/// Seals `key` under `passphrase` with [`DEFAULT_PARAMS`]. `salt` and `nonce` must come
/// from a cryptographically secure generator, fresh for every file.
pub fn seal(
    key: &SigningKey,
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, KeyFileError> {
    seal_with(&PRODUCTION, key, passphrase, salt, nonce)
}

fn seal_with(
    policy: &Policy,
    key: &SigningKey,
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, KeyFileError> {
    if passphrase.is_empty() {
        return Err(KeyFileError::EmptyPassphrase);
    }
    let params = policy.new_files;
    let mut out = Vec::with_capacity(KEY_FILE_LEN);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&params.m_cost_kib.to_le_bytes());
    out.extend_from_slice(&params.t_cost.to_le_bytes());
    out.extend_from_slice(&params.p_cost.to_le_bytes());
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out.extend_from_slice(key.public_key().as_bytes());
    let wrapping = derive(passphrase, salt, &params)?;
    let mut sealed = Zeroizing::new(Vec::with_capacity(PKCS8_LEN + TAG_LEN));
    sealed.extend_from_slice(&key.to_pkcs8());
    XChaCha20Poly1305::new((&*wrapping).into())
        .encrypt_in_place(&XNonce::from(*nonce), &out, &mut *sealed)
        .map_err(|_| KeyFileError::Failed("cannot encrypt the private key".to_string()))?;
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// The fields of a key file whose layout is valid.
struct Layout {
    params: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    public_key: PublicKey,
}

fn layout(file: &[u8]) -> Result<Layout, KeyFileError> {
    if file.len() != KEY_FILE_LEN {
        return Err(KeyFileError::Malformed(format!(
            "it is {} bytes long, not {KEY_FILE_LEN}",
            file.len()
        )));
    }
    if file[..8] != MAGIC {
        return Err(KeyFileError::Malformed(
            "it does not start with the key file magic".to_string(),
        ));
    }
    let u16_at = |at: usize| u16::from_le_bytes([file[at], file[at + 1]]);
    let u32_at =
        |at: usize| u32::from_le_bytes([file[at], file[at + 1], file[at + 2], file[at + 3]]);
    let version = u16_at(8);
    if version != FORMAT_VERSION {
        return Err(KeyFileError::Malformed(format!(
            "its format version is {version}; this tool reads version {FORMAT_VERSION}"
        )));
    }
    let params = KdfParams {
        m_cost_kib: u32_at(10),
        t_cost: u32_at(14),
        p_cost: u32_at(18),
    };
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&file[22..22 + SALT_LEN]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&file[38..38 + NONCE_LEN]);
    let mut public = [0u8; PUBLIC_KEY_LEN];
    public.copy_from_slice(&file[62..SEALED_AT]);
    let public_key =
        PublicKey::from_bytes(&public).map_err(|why| KeyFileError::Malformed(why.to_string()))?;
    Ok(Layout {
        params,
        salt,
        nonce,
        public_key,
    })
}

/// The public key of a key file, without the passphrase. The file's layout is checked;
/// whether the private key matches is only known when the file is opened.
pub fn public_key(file: &[u8]) -> Result<PublicKey, KeyFileError> {
    Ok(layout(file)?.public_key)
}

/// Opens a key file with `passphrase`. Fails when the layout is not this format, the
/// costs are outside [`MIN_PARAMS`] and [`MAX_PARAMS`] (checked before Argon2id runs),
/// the passphrase is wrong or any byte was changed.
pub fn open(file: &[u8], passphrase: &str) -> Result<SigningKey, KeyFileError> {
    open_with(&PRODUCTION, file, passphrase)
}

fn open_with(policy: &Policy, file: &[u8], passphrase: &str) -> Result<SigningKey, KeyFileError> {
    let layout = layout(file)?;
    check_bounds(policy, &layout.params)?;
    let wrapping = derive(passphrase, &layout.salt, &layout.params)?;
    let mut document = Zeroizing::new(file[SEALED_AT..].to_vec());
    XChaCha20Poly1305::new((&*wrapping).into())
        .decrypt_in_place(
            &XNonce::from(layout.nonce),
            &file[..SEALED_AT],
            &mut *document,
        )
        .map_err(|_| KeyFileError::WrongPassphrase)?;
    let key = SigningKey::from_pkcs8(&document)
        .map_err(|why| KeyFileError::Malformed(why.to_string()))?;
    if key.public_key() != layout.public_key {
        return Err(KeyFileError::Malformed(
            "its public key does not belong to its private key".to_string(),
        ));
    }
    Ok(key)
}

fn check_bounds(policy: &Policy, params: &KdfParams) -> Result<(), KeyFileError> {
    let KdfParams {
        m_cost_kib: m,
        t_cost: t,
        p_cost: p,
    } = *params;
    let (min, max) = (policy.min, policy.max);
    if m < min.m_cost_kib || t < min.t_cost || p < min.p_cost {
        return Err(KeyFileError::Params(format!(
            "argon2id m={m} KiB t={t} p={p} is below the minimum m={} KiB t={} p={}",
            min.m_cost_kib, min.t_cost, min.p_cost
        )));
    }
    if m > max.m_cost_kib || t > max.t_cost || p > max.p_cost {
        return Err(KeyFileError::Params(format!(
            "argon2id m={m} KiB t={t} p={p} is above the maximum m={} KiB t={} p={}",
            max.m_cost_kib, max.t_cost, max.p_cost
        )));
    }
    Ok(())
}

/// The wrapping key: Argon2id (version 0x13) over the passphrase in Unicode
/// Normalization Form C, so a passphrase typed with composed or decomposed characters
/// opens the same file. Working memory is allocated here (a failure is an error, not an
/// abort) and zeroed afterwards.
fn derive(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, KeyFileError> {
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|err| KeyFileError::Params(format!("argon2id costs are refused: {err}")))?;
    let mut blocks: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    blocks
        .try_reserve_exact(argon_params.block_count())
        .map_err(|err| {
            KeyFileError::Failed(format!(
                "cannot allocate {} KiB for argon2id: {err}",
                params.m_cost_kib
            ))
        })?;
    blocks.resize(argon_params.block_count(), Block::new());
    let passphrase = nfc(passphrase);
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_into_with_memory(passphrase.as_bytes(), salt, &mut *out, &mut blocks[..])
        .map_err(|err| KeyFileError::Failed(format!("argon2id failed: {err}")))?;
    Ok(out)
}

/// `text` in Normalization Form C, in a buffer that is zeroed on drop and reserved up
/// front so it never reallocates (NFC grows a string by at most a factor of three, UAX
/// #15).
fn nfc(text: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(text.len().saturating_mul(3)));
    for c in text.nfc() {
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests;
