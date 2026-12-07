use super::*;
use ed25519_dalek::Verifier;

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    hex_array(text).unwrap()
}

/// RFC 8032, section 7.1: TEST 1, 2 and 3 (secret key, public key, message, signature).
const RFC8032: &[(&str, &str, &str, &str)] = &[
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
];

fn message(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn signs_and_verifies_the_rfc_8032_test_vectors() {
    for (secret, public, msg, signature) in RFC8032 {
        let key = SigningKey::from_seed(&bytes(secret));
        assert_eq!(key.public_key().to_hex(), *public);
        let msg = message(msg);
        // An empty domain makes the signed bytes the RFC's message.
        let signed = key.sign(b"", &[&msg]);
        assert_eq!(hex(&signed), *signature);
        let public = PublicKey::from_hex(public).unwrap();
        assert_eq!(public.verify(b"", &[&msg], &signed), Ok(()));
    }
}

#[test]
fn a_signature_covers_the_domain_and_every_byte_of_the_message() {
    let key = SigningKey::from_seed(&bytes(RFC8032[2].0));
    let public = key.public_key();
    let msg = b"plugin bytes".to_vec();
    let signature = key.sign(b"domain\0", &[&msg]);
    assert_eq!(public.verify(b"domain\0", &[&msg], &signature), Ok(()));
    // The parts are concatenated: how the caller splits them does not matter.
    assert_eq!(
        public.verify(b"domain\0", &[&msg[..3], &msg[3..]], &signature),
        Ok(())
    );
    assert_eq!(
        public.verify(b"domain\x01", &[&msg], &signature),
        Err(KeyError::Signature)
    );
    assert_eq!(
        public.verify(b"", &[b"domain\0", &msg], &signature),
        Ok(()),
        "the domain is a prefix of the signed bytes"
    );
    for i in 0..msg.len() {
        for bit in 0..8 {
            let mut changed = msg.clone();
            changed[i] ^= 1 << bit;
            assert_eq!(
                public.verify(b"domain\0", &[&changed], &signature),
                Err(KeyError::Signature)
            );
        }
    }
    for i in 0..SIGNATURE_LEN {
        let mut changed = signature;
        changed[i] ^= 0x01;
        assert_eq!(
            public.verify(b"domain\0", &[&msg], &changed),
            Err(KeyError::Signature),
            "signature byte {i}"
        );
    }
    let other = SigningKey::from_seed(&bytes(RFC8032[0].0)).public_key();
    assert_eq!(
        other.verify(b"domain\0", &[&msg], &signature),
        Err(KeyError::Signature)
    );
}

#[test]
fn refuses_a_signature_with_a_scalar_at_or_above_the_group_order() {
    // RFC 8032 TEST 1's signature with L added to S (computed with Python integers):
    // the same signature in a second spelling, which RFC 8032 section 5.1.7 rejects.
    let public = PublicKey::from_hex(RFC8032[0].1).unwrap();
    let original: [u8; 64] = bytes(RFC8032[0].3);
    let malleated: [u8; 64] = bytes(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901554c8c7872aa064e049dbb3013fbf29380d25bf5f0595bbe24655141438e7a101b",
    );
    assert_eq!(public.verify(b"", &[], &original), Ok(()));
    assert_eq!(
        public.verify(b"", &[], &malleated),
        Err(KeyError::Signature)
    );
}

#[test]
fn refuses_a_signature_with_a_small_order_commitment() {
    // R is the identity and S = k * a mod L, with a the secret scalar of RFC 8032
    // TEST 1 and k = SHA-512(R || A || M) mod L for the empty message (computed with
    // Python integers). It satisfies the cofactorless equation [S]B = R + [k]A, so a
    // lax verifier accepts it; libsodium refuses it, and so does this crate.
    let public = PublicKey::from_hex(RFC8032[0].1).unwrap();
    let signature: [u8; 64] = bytes(
        "0100000000000000000000000000000000000000000000000000000000000000756cf9b1d6f0d7a979b9d2af3dc2bc1294ec7cb6daa20eaff534c024fc57920f",
    );
    let lax = VerifyingKey::from_bytes(public.as_bytes()).unwrap();
    assert!(
        lax.verify(b"", &Signature::from_bytes(&signature)).is_ok(),
        "the vector must satisfy the lax equation, or this test proves nothing"
    );
    assert_eq!(
        public.verify(b"", &[], &signature),
        Err(KeyError::Signature)
    );
}

#[test]
fn refuses_small_order_public_keys() {
    // Encodings of the eight points of small order (y = 1, y = -1, the two points with
    // y = 0, which include the all-zero key unsigned packages carry, and the four of
    // order 8; each checked with Python integers to have an order dividing 8).
    for key in [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // The same two with the sign bit set: x = 0 written as negative.
        "0100000000000000000000000000000000000000000000000000000000000080",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ] {
        assert!(PublicKey::from_hex(key).is_err(), "{key} accepted");
    }
}

#[test]
fn refuses_non_canonical_public_keys() {
    // y = 3 is a point of large order (checked with Python integers); written as
    // y + p it is a second encoding of the same point.
    let canonical = "0300000000000000000000000000000000000000000000000000000000000000";
    let second = "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";
    assert!(PublicKey::from_hex(canonical).is_ok());
    assert_eq!(
        PublicKey::from_hex(second),
        Err(KeyError::PublicKey(
            "is not canonically encoded (y is not below 2^255 - 19)"
        ))
    );
    // Every value of y from p to 2^255 - 1, with either sign bit.
    for low in 0xed..=0xffu8 {
        for sign in [0x7f, 0xff] {
            let mut key = [0xffu8; 32];
            key[0] = low;
            key[31] = sign;
            assert!(PublicKey::from_bytes(&key).is_err(), "{}", hex(&key));
        }
    }
    // p - 1 itself (y = -1) is canonical; it is refused for its small order only.
    assert_eq!(
        PublicKey::from_hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        Err(KeyError::PublicKey("has small order"))
    );
}

#[test]
fn refuses_bytes_that_are_not_a_curve_point() {
    // y = 2 has no x on the curve (checked with Python integers).
    assert_eq!(
        PublicKey::from_hex("0200000000000000000000000000000000000000000000000000000000000000"),
        Err(KeyError::PublicKey("is not a point of the curve"))
    );
}

#[test]
fn reads_the_rfc_8410_private_key_example() {
    // RFC 8410, section 10.3 (base64 "MC4CAQAw...EdVhC"); its public key is the one of
    // section 10.1.
    let document = bytes::<48>(
        "302e020100300506032b657004220420d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842",
    );
    let key = SigningKey::from_pkcs8(&document).unwrap();
    assert_eq!(
        key.public_key().to_hex(),
        "19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1"
    );
    assert_eq!(key.to_pkcs8().as_slice(), document.as_slice());
}

#[test]
fn refuses_other_private_key_documents() {
    let document = SigningKey::from_seed(&[7; 32]).to_pkcs8();
    assert!(SigningKey::from_pkcs8(&document).is_ok());
    for cut in 0..document.len() {
        assert_eq!(
            SigningKey::from_pkcs8(&document[..cut]).err(),
            Some(KeyError::Pkcs8)
        );
    }
    let mut longer = document.to_vec();
    longer.push(0);
    assert_eq!(SigningKey::from_pkcs8(&longer).err(), Some(KeyError::Pkcs8));
    for i in 0..PKCS8_PREFIX.len() {
        let mut changed = document.to_vec();
        changed[i] ^= 0x01;
        assert_eq!(
            SigningKey::from_pkcs8(&changed).err(),
            Some(KeyError::Pkcs8),
            "byte {i}"
        );
    }
    // RFC 8410, section 10.3: version 2 with attributes and the public key.
    let version2 = bytes::<116>(
        "3072020101300506032b657004220420d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842a01f301d060a2a864886f70d01090914310f0c0d437572646c6520436861697273812100\
19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1",
    );
    assert_eq!(
        SigningKey::from_pkcs8(&version2).err(),
        Some(KeyError::Pkcs8)
    );
}

#[test]
fn fingerprint_is_base32_of_sha256() {
    // Python: base64.b32encode(hashlib.sha256(public_key).digest()) for RFC 8032
    // TEST 1's public key, padding removed.
    let public = PublicKey::from_hex(RFC8032[0].1).unwrap();
    let fingerprint = public.fingerprint();
    assert_eq!(fingerprint.to_string(), "EH7D-DX5B-KSRG-CYTL-7BKA");
    assert_eq!(
        fingerprint.full(),
        "EH7D-DX5B-KSRG-CYTL-7BKA-I36S-E4NX-X3KL-NK7E-LKSY-Q57P-I74X-EG4Q"
    );
}

#[test]
fn base32_matches_the_rfc_4648_test_vectors() {
    // RFC 4648, section 10, without padding.
    for (input, output) in [
        ("", ""),
        ("f", "MY"),
        ("fo", "MZXQ"),
        ("foo", "MZXW6"),
        ("foob", "MZXW6YQ"),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI"),
    ] {
        assert_eq!(base32(input.as_bytes()), output);
    }
}

#[test]
fn hex_has_one_spelling() {
    let key = RFC8032[0].1;
    assert!(PublicKey::from_hex(key).is_ok());
    for bad in [
        key.to_uppercase(),
        format!("{key}00"),
        key[2..].to_string(),
        format!(" {}", &key[1..]),
        format!("0x{}", &key[2..]),
        format!("{}g", &key[..63]),
        String::new(),
        format!("{}\u{e9}", &key[..62]),
    ] {
        assert!(
            matches!(PublicKey::from_hex(&bad), Err(KeyError::Hex(_))),
            "{bad:?} accepted"
        );
    }
}

#[test]
fn messages_are_printable_ascii() {
    let error = PublicKey::from_hex("\u{202e}\u{0}zz")
        .unwrap_err()
        .to_string();
    assert!(error.chars().all(|c| (' '..='~').contains(&c)), "{error}");
}
