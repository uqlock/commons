use super::*;
use crate::container::{self, MANIFEST_PATH, ROTATION_PATH};
use serde_json::{Value, json};

const ID: &str = "org.example.weather";

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed(&[n; 32])
}

fn statement(old: u8, new: u8) -> Statement {
    Statement::sign(ID, &key(old), &key(new).public_key()).unwrap()
}

fn chain(steps: &[(u8, u8)]) -> Vec<Statement> {
    steps
        .iter()
        .map(|&(old, new)| statement(old, new))
        .collect()
}

/// A JSON chain with every statement's fields as given, for hostile-input tests.
fn json_of(statements: &[Statement]) -> Value {
    serde_json::from_slice(
        &Rotation {
            statements: statements.to_vec(),
        }
        .to_json(),
    )
    .unwrap()
}

fn parse_value(value: &Value) -> Result<Rotation, RotationError> {
    Rotation::parse(&serde_json::to_vec(value).unwrap())
}

/// A verified package for `ID` signed by `signer`, with `rotation` as its chain.
fn package_bytes(signer: u8, rotation: Option<&[u8]>) -> Vec<u8> {
    let mut files: Vec<(&str, &[u8])> = vec![(MANIFEST_PATH, b"{}")];
    if let Some(rotation) = rotation {
        files.push((ROTATION_PATH, rotation));
    }
    container::sign(&container::write(&files).unwrap(), &key(signer)).unwrap()
}

fn decide(pinned: u8, signer: u8, steps: &[(u8, u8)]) -> Result<KeyDecision, RotationError> {
    let rotation = (!steps.is_empty()).then(|| Rotation::new(chain(steps)).unwrap().to_json());
    let bytes = package_bytes(signer, rotation.as_deref());
    let package = container::read(&bytes).unwrap().verify().unwrap();
    accept_key(&key(pinned).public_key(), ID, &package)
}

#[test]
fn a_statement_signs_the_documented_bytes() {
    // The old key of RFC 8032 TEST 1 hands `org.example.weather` to TEST 2's public
    // key. Signature computed with PyNaCl over "plugin key rotation v1", a zero byte,
    // the id, a zero byte, the old key and the new key.
    let old = SigningKey::from_seed(
        &hex_array("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap(),
    );
    let new =
        PublicKey::from_hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
            .unwrap();
    let statement = Statement::sign(ID, &old, &new).unwrap();
    assert_eq!(
        hex(&statement.signature),
        "af5e7313e41bd4bc0991ce88ff10e9b96d10c7e1465c82e9a5a437e7030d724e8c1aff382e7d7483d0ab6f5d707dc1731afca9eeb4a251b6670debe842584702"
    );
    let file = json!([{
        "id": ID,
        "old_key": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "new_key": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "signature": "af5e7313e41bd4bc0991ce88ff10e9b96d10c7e1465c82e9a5a437e7030d724e8c1aff382e7d7483d0ab6f5d707dc1731afca9eeb4a251b6670debe842584702",
    }]);
    let rotation = parse_value(&file).unwrap();
    assert_eq!(rotation.statements(), &[statement]);
    assert_eq!(rotation.id(), ID);
    assert_eq!(*rotation.last_key(), new);
}

#[test]
fn written_chains_read_back() {
    for steps in [
        &[(1, 2)][..],
        &[(1, 2), (2, 3)],
        &[(1, 2), (2, 3), (3, 4), (4, 5)],
    ] {
        let rotation = Rotation::new(chain(steps)).unwrap();
        assert_eq!(Rotation::parse(&rotation.to_json()).unwrap(), rotation);
    }
}

#[test]
fn extend_appends_a_statement_that_starts_at_the_last_key() {
    let rotation = Rotation::new(chain(&[(1, 2)])).unwrap();
    let longer = rotation.extend(statement(2, 3)).unwrap();
    assert_eq!(longer.statements().len(), 2);
    assert_eq!(*longer.last_key(), key(3).public_key());
    assert!(rotation.extend(statement(1, 3)).is_err());
    assert!(
        rotation.extend(statement(2, 1)).is_err(),
        "back to a key of the chain"
    );
}

#[test]
fn a_statement_signed_by_the_new_key_is_refused() {
    let mut forged = statement(1, 2);
    // Signed by the new key over the same bytes.
    forged.signature = key(2).sign(
        ROTATION_DOMAIN,
        &[
            ID.as_bytes(),
            b"\0",
            forged.old_key.as_bytes(),
            forged.new_key.as_bytes(),
        ],
    );
    let error = Rotation::new(vec![forged]).unwrap_err().to_string();
    assert!(error.contains("not signed by its old key"), "{error}");
}

#[test]
fn every_signed_field_is_covered() {
    let good = statement(1, 2);
    let mut other_id = good.clone();
    other_id.id = "org.example.other".to_string();
    let mut swapped = good.clone();
    std::mem::swap(&mut swapped.old_key, &mut swapped.new_key);
    let mut other_new = good.clone();
    other_new.new_key = key(3).public_key();
    for bad in [other_id, swapped, other_new] {
        assert!(Rotation::new(vec![bad]).is_err());
    }
    for i in 0..SIGNATURE_LEN {
        let mut changed = good.clone();
        changed.signature[i] ^= 0x80;
        assert!(Rotation::new(vec![changed]).is_err(), "signature byte {i}");
    }
}

#[test]
fn a_signature_with_another_domain_is_refused() {
    let mut statement = statement(1, 2);
    statement.signature = key(1).sign(
        b"plugin package v1\0",
        &[
            ID.as_bytes(),
            b"\0",
            statement.old_key.as_bytes(),
            statement.new_key.as_bytes(),
        ],
    );
    assert!(Rotation::new(vec![statement]).is_err());
}

#[test]
fn a_statement_to_the_same_key_is_refused() {
    assert!(Statement::sign(ID, &key(1), &key(1).public_key()).is_err());
    // Built by hand and validly signed, it is still refused.
    let same = Statement {
        id: ID.to_string(),
        old_key: key(1).public_key(),
        new_key: key(1).public_key(),
        signature: key(1).sign(
            ROTATION_DOMAIN,
            &[
                ID.as_bytes(),
                b"\0",
                key(1).public_key().as_bytes(),
                key(1).public_key().as_bytes(),
            ],
        ),
    };
    assert!(Rotation::new(vec![same]).is_err());
}

#[test]
fn invalid_ids_are_refused() {
    for id in [
        "",
        "weather",
        "Org.Example.Weather",
        "org.northlight.x",
        "org..x",
        "org.ex\0ample",
    ] {
        assert!(
            Statement::sign(id, &key(1), &key(2).public_key()).is_err(),
            "{id:?}"
        );
    }
}

#[test]
fn a_chain_must_be_continuous() {
    // A to B, then C to D: C was never handed the plugin.
    let error = Rotation::new(chain(&[(1, 2), (3, 4)]))
        .unwrap_err()
        .to_string();
    assert!(error.contains("statement 1"), "{error}");
    // In the wrong order.
    assert!(Rotation::new(chain(&[(2, 3), (1, 2)])).is_err());
}

#[test]
fn a_chain_may_not_return_to_a_key() {
    for steps in [
        &[(1, 2), (2, 1)][..],
        &[(1, 2), (2, 3), (3, 1)],
        &[(1, 2), (2, 3), (3, 2)],
    ] {
        let error = Rotation::new(chain(steps)).unwrap_err().to_string();
        assert!(error.contains("appears earlier"), "{steps:?}: {error}");
    }
}

#[test]
fn every_statement_names_the_same_plugin() {
    let first = statement(1, 2);
    let second = Statement::sign("org.example.other", &key(2), &key(3).public_key()).unwrap();
    assert!(Rotation::new(vec![first, second]).is_err());
}

#[test]
fn chain_length_at_and_past_the_limit() {
    let steps: Vec<(u8, u8)> = (1..=MAX_STATEMENTS as u8).map(|n| (n, n + 1)).collect();
    let rotation = Rotation::new(chain(&steps)).unwrap();
    assert!(Rotation::parse(&rotation.to_json()).is_ok());
    let steps: Vec<(u8, u8)> = (1..=MAX_STATEMENTS as u8 + 1).map(|n| (n, n + 1)).collect();
    let statements = chain(&steps);
    assert!(Rotation::new(statements.clone()).is_err());
    assert!(parse_value(&json_of(&statements)).is_err());
    assert!(Rotation::new(Vec::new()).is_err());
    assert!(Rotation::parse(b"[]").is_err());
}

#[test]
fn file_size_at_and_past_the_limit() {
    let file = Rotation::new(chain(&[(1, 2)])).unwrap().to_json();
    let mut padded = file.clone();
    padded.resize(MAX_ROTATION_FILE, b' ');
    assert!(Rotation::parse(&padded).is_ok());
    padded.push(b' ');
    assert!(Rotation::parse(&padded).is_err());
}

#[test]
fn hostile_json_is_refused() {
    let good = json_of(&chain(&[(1, 2)]));
    let first = good[0].clone();
    let fields = ["id", "old_key", "new_key", "signature"];
    let mut cases: Vec<Value> = vec![
        // One statement, not in an array.
        first.clone(),
        // A statement written as an array of its values.
        json!([[
            first["id"].clone(),
            first["old_key"].clone(),
            first["new_key"].clone(),
            first["signature"].clone()
        ]]),
        json!({ "statements": [first.clone()] }),
        json!([first.clone(), null]),
        json!(null),
        json!("text"),
    ];
    for field in fields {
        let mut missing = first.clone();
        missing.as_object_mut().unwrap().remove(field);
        cases.push(json!([missing]));
        let mut null = first.clone();
        null[field] = Value::Null;
        cases.push(json!([null]));
        let mut upper = first.clone();
        upper[field] = json!(first[field].as_str().unwrap().to_uppercase());
        cases.push(json!([upper]));
        let mut number = first.clone();
        number[field] = json!(1);
        cases.push(json!([number]));
        let mut renamed = first.clone().as_object().unwrap().clone();
        let value = renamed.remove(field).unwrap();
        renamed.insert(field.to_uppercase(), value);
        cases.push(json!([renamed]));
    }
    let mut unknown = first.clone();
    unknown["comment"] = json!("hello");
    cases.push(json!([unknown]));
    for case in &cases {
        assert!(parse_value(case).is_err(), "{case} accepted");
    }
    // Uppercase hex is a second spelling of the same key: refused. An uppercase id is
    // refused by the id rules.
    assert!(parse_value(&good).is_ok());
}

#[test]
fn duplicate_fields_are_refused() {
    let text = String::from_utf8(Rotation::new(chain(&[(1, 2)])).unwrap().to_json()).unwrap();
    for field in ["id", "old_key", "new_key", "signature"] {
        let line = text
            .lines()
            .find(|line| line.trim_start().starts_with(&format!("\"{field}\"")))
            .unwrap();
        let line = line.trim_end_matches(',');
        let doubled = text.replacen("{\n", &format!("{{\n{line},\n"), 1);
        assert!(Rotation::parse(doubled.as_bytes()).is_err(), "{field}");
    }
    // An array of two identical statements is a chain that returns to a key.
    let doubled = json!([json_of(&chain(&[(1, 2)]))[0], json_of(&chain(&[(1, 2)]))[0]]);
    assert!(parse_value(&doubled).is_err());
}

#[test]
fn errors_are_printable_ascii() {
    let mut hostile = json_of(&chain(&[(1, 2)]));
    hostile[0]["id"] = json!("\u{202e}org.example.\u{0}x");
    hostile[0]["\u{1b}[31m"] = json!(1);
    for value in [hostile, json!([{"id\u{7}": 1}])] {
        let error = parse_value(&value).unwrap_err().to_string();
        assert!(error.chars().all(|c| (' '..='~').contains(&c)), "{error}");
    }
}

#[test]
fn the_pinned_key_accepts_its_own_packages() {
    assert_eq!(decide(1, 1, &[]), Ok(KeyDecision::Same));
    // A package that still carries the chain that led to the pinned key.
    assert_eq!(decide(2, 2, &[(1, 2)]), Ok(KeyDecision::Same));
}

#[test]
fn a_rotation_from_the_pinned_key_moves_the_pin() {
    assert_eq!(
        decide(1, 2, &[(1, 2)]),
        Ok(KeyDecision::Rotated {
            from: key(1).public_key(),
            to: key(2).public_key()
        })
    );
}

#[test]
fn a_user_several_rotations_behind_follows_the_chain() {
    for pinned in [1, 2, 3] {
        assert_eq!(
            decide(pinned, 4, &[(1, 2), (2, 3), (3, 4)]),
            Ok(KeyDecision::Rotated {
                from: key(pinned).public_key(),
                to: key(4).public_key()
            }),
            "pinned {pinned}"
        );
    }
}

#[test]
fn another_key_without_a_chain_from_the_pin_is_refused() {
    // No statement at all.
    assert!(decide(1, 2, &[]).is_err());
    // A chain that does not involve the pinned key.
    assert!(decide(1, 3, &[(2, 3)]).is_err());
    assert!(decide(9, 4, &[(1, 2), (2, 3), (3, 4)]).is_err());
}

#[test]
fn a_chain_about_another_plugin_is_refused() {
    let rotation = Rotation::new(vec![
        Statement::sign("org.example.other", &key(1), &key(2).public_key()).unwrap(),
    ])
    .unwrap()
    .to_json();
    let bytes = package_bytes(2, Some(&rotation));
    let package = container::read(&bytes).unwrap().verify().unwrap();
    assert!(accept_key(&key(1).public_key(), ID, &package).is_err());
}

#[test]
fn a_package_whose_chain_does_not_end_at_its_key_cannot_be_signed() {
    let rotation = Rotation::new(chain(&[(1, 2)])).unwrap().to_json();
    let unsigned = container::write(&[(MANIFEST_PATH, b"{}"), (ROTATION_PATH, &rotation)]).unwrap();
    assert!(container::sign(&unsigned, &key(3)).is_err());
    assert!(container::sign(&unsigned, &key(1)).is_err());
    assert!(container::sign(&unsigned, &key(2)).is_ok());
}
