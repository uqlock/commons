use super::*;
use crate::key::hex_array;

/// A key file made with Python (`cryptography`'s Argon2id, PyNaCl's
/// XChaCha20-Poly1305) from the layout in the module documentation: the RFC 8410
/// example key, salt 00..0f, nonce 10..27, the vault's costs (64 MiB, 3 passes,
/// 4 lanes) and the passphrase "café au lait" in NFC.
const GOLDEN: &str = "504c55474b4559000100000001000300000004000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262719bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1d1416db38a0147918548e8f0bdf5acd520220b10271c16ed533daeab90d5d8c78ec44ea439dbe2fc3961e4221a09da1b4348cba854314837f2acab700e0a9600";

const RFC8410_PUBLIC: &str = "19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1";

fn salt() -> [u8; SALT_LEN] {
    std::array::from_fn(|i| i as u8)
}

fn nonce() -> [u8; NONCE_LEN] {
    std::array::from_fn(|i| 16 + i as u8)
}

fn rfc8410_key() -> SigningKey {
    SigningKey::from_seed(
        &hex_array("d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842").unwrap(),
    )
}

#[test]
fn opens_and_writes_the_reference_file() {
    let golden = hex_array::<KEY_FILE_LEN>(GOLDEN).unwrap();
    assert_eq!(public_key(&golden).unwrap().to_hex(), RFC8410_PUBLIC);
    // Composed and decomposed spellings of the passphrase open the same file.
    for passphrase in ["caf\u{e9} au lait", "cafe\u{301} au lait"] {
        let key = open(&golden, passphrase).unwrap();
        assert_eq!(key.public_key().to_hex(), RFC8410_PUBLIC);
    }
    let sealed = seal(&rfc8410_key(), "caf\u{e9} au lait", &salt(), &nonce()).unwrap();
    assert_eq!(sealed, golden);
}

#[test]
fn a_wrong_passphrase_does_not_open() {
    let file = seal_with(&TEST_ONLY_WEAK, &rfc8410_key(), "right", &salt(), &nonce()).unwrap();
    assert!(open_with(&TEST_ONLY_WEAK, &file, "right").is_ok());
    for wrong in ["wrong", "Right", "right ", ""] {
        assert_eq!(
            open_with(&TEST_ONLY_WEAK, &file, wrong).err(),
            Some(KeyFileError::WrongPassphrase)
        );
    }
}

#[test]
fn an_empty_passphrase_is_refused() {
    assert_eq!(
        seal(&rfc8410_key(), "", &salt(), &nonce()).err(),
        Some(KeyFileError::EmptyPassphrase)
    );
}

#[test]
fn any_changed_byte_is_refused() {
    let file = seal_with(&TEST_ONLY_WEAK, &rfc8410_key(), "pass", &salt(), &nonce()).unwrap();
    for i in 0..file.len() {
        let mut changed = file.clone();
        changed[i] ^= 0x01;
        assert!(
            open_with(&TEST_ONLY_WEAK, &changed, "pass").is_err(),
            "byte {i}"
        );
    }
}

#[test]
fn any_other_length_is_refused() {
    let file = seal_with(&TEST_ONLY_WEAK, &rfc8410_key(), "pass", &salt(), &nonce()).unwrap();
    for cut in 0..file.len() {
        assert!(matches!(
            open_with(&TEST_ONLY_WEAK, &file[..cut], "pass"),
            Err(KeyFileError::Malformed(_))
        ));
        assert!(public_key(&file[..cut]).is_err());
    }
    let mut longer = file.clone();
    longer.push(0);
    assert!(matches!(
        public_key(&longer),
        Err(KeyFileError::Malformed(_))
    ));
}

#[test]
fn costs_outside_the_bounds_are_refused_before_argon2_runs() {
    let golden = hex_array::<KEY_FILE_LEN>(GOLDEN).unwrap();
    let with = |m: u32, t: u32, p: u32| {
        let mut file = golden.to_vec();
        file[10..14].copy_from_slice(&m.to_le_bytes());
        file[14..18].copy_from_slice(&t.to_le_bytes());
        file[18..22].copy_from_slice(&p.to_le_bytes());
        file
    };
    for (m, t, p) in [
        (MIN_PARAMS.m_cost_kib - 1, 3, 4),
        (64 * 1024, MIN_PARAMS.t_cost - 1, 4),
        (64 * 1024, 3, 0),
        (8, 1, 1),
        (MAX_PARAMS.m_cost_kib + 1, 3, 4),
        (64 * 1024, MAX_PARAMS.t_cost + 1, 4),
        (64 * 1024, 3, MAX_PARAMS.p_cost + 1),
        (u32::MAX, u32::MAX, u32::MAX),
    ] {
        assert!(
            matches!(
                open(&with(m, t, p), "café au lait"),
                Err(KeyFileError::Params(_))
            ),
            "m={m} t={t} p={p}"
        );
    }
}

#[test]
fn the_public_key_must_be_the_private_keys() {
    // A file whose clear public key was replaced fails authentication: the public key
    // is associated data.
    let file = seal_with(&TEST_ONLY_WEAK, &rfc8410_key(), "pass", &salt(), &nonce()).unwrap();
    let mut changed = file.clone();
    changed[62..94].copy_from_slice(SigningKey::from_seed(&[3; 32]).public_key().as_bytes());
    assert_eq!(
        open_with(&TEST_ONLY_WEAK, &changed, "pass").err(),
        Some(KeyFileError::WrongPassphrase)
    );
    // `public_key` reads the clear key without the passphrase.
    assert_eq!(
        public_key(&changed).unwrap(),
        SigningKey::from_seed(&[3; 32]).public_key()
    );
}

#[test]
fn magic_and_version_are_checked() {
    let golden = hex_array::<KEY_FILE_LEN>(GOLDEN).unwrap();
    let mut magic = golden.to_vec();
    magic[0] = b'Q';
    assert!(matches!(
        public_key(&magic),
        Err(KeyFileError::Malformed(_))
    ));
    let mut version = golden.to_vec();
    version[8] = 2;
    assert!(matches!(
        public_key(&version),
        Err(KeyFileError::Malformed(_))
    ));
    let mut weak = golden.to_vec();
    weak[62..94].copy_from_slice(&[0; 32]);
    assert!(matches!(public_key(&weak), Err(KeyFileError::Malformed(_))));
}
