use super::*;
use serde_json::json;

/// The offline root key compiled into the browser.
fn root() -> SigningKey {
    SigningKey::from_seed(&[6; 32])
}

/// The online release key the root delegates to.
fn key() -> SigningKey {
    SigningKey::from_seed(&[7; 32])
}

fn time(text: &str) -> i64 {
    parse_time(text).unwrap()
}

fn delegation(serial: u64) -> Delegation {
    Delegation::sign(
        &root(),
        key().public_key(),
        serial,
        time("2027-06-01T00:00:00Z"),
    )
}

fn version(text: &str) -> Version {
    Version::parse(text).unwrap()
}

fn release(v: &str, minimum: &str) -> Release {
    Release {
        version: version(v),
        date: "2026-12-05".to_string(),
        notes: format!("https://example.org/releases/{v}"),
        minimum: version(minimum),
        artifacts: vec![
            Artifact {
                kind: Kind::Tarball,
                file: format!("nyzuri-browser-{v}-x86_64.tar.zst"),
                size: 123_456_789,
                sha256: [1; 32],
            },
            Artifact {
                kind: Kind::Deb,
                file: format!("nyzuri-browser_{v}_amd64.deb"),
                size: 98_765_432,
                sha256: [2; 32],
            },
        ],
    }
}

fn manifest() -> Manifest {
    Manifest {
        serial: 4,
        generated: time("2026-12-01T00:00:00Z"),
        expires: time("2026-12-08T00:00:00Z"),
        channel: Channel::Stable,
        arch: Arch::X86_64,
        delegation: delegation(2),
        releases: vec![release("1.3.0", "1.2.1"), release("1.2.1", "1.0.0")],
    }
}

/// A moment while `manifest()` and its delegation are current.
fn now() -> i64 {
    time("2026-12-02T00:00:00Z")
}

#[test]
fn a_manifest_survives_writing_and_parsing() {
    let m = manifest();
    assert_eq!(parse(&m.to_json()), Ok(m));
}

#[test]
fn a_signed_manifest_opens_with_the_root_key_only() {
    let bytes = manifest().to_json();
    let signature = sign(&bytes, &key());
    let root = root().public_key();
    assert_eq!(open(&bytes, &signature, &root), Ok(manifest()));
    // Another root, a changed byte, a short signature.
    let other = SigningKey::from_seed(&[8; 32]);
    let error = open(&bytes, &signature, &other.public_key()).unwrap_err();
    assert!(
        error.to_string().contains("not signed by the root key"),
        "{error}"
    );
    let mut changed = bytes.clone();
    let at = changed.iter().position(|&b| b == b'4').unwrap();
    changed[at] = b'5';
    assert!(open(&changed, &signature, &root).is_err());
    assert!(open(&bytes, &signature[..63], &root).is_err());
}

#[test]
fn only_the_delegated_key_signs_the_manifest() {
    let bytes = manifest().to_json();
    let root_key = root().public_key();
    // Signed by the root key itself, or by a key the root never delegated to.
    for signer in [root(), SigningKey::from_seed(&[8; 32])] {
        let error = open(&bytes, &sign(&bytes, &signer), &root_key).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not verify with its release key"),
            "{error}"
        );
    }
    // A delegation another root signed, carried by a manifest the delegated key signed.
    let stranger = SigningKey::from_seed(&[9; 32]);
    let m = Manifest {
        delegation: Delegation::sign(
            &stranger,
            key().public_key(),
            2,
            manifest().delegation.expires,
        ),
        ..manifest()
    };
    let bytes = m.to_json();
    let error = open(&bytes, &sign(&bytes, &key()), &root_key).unwrap_err();
    assert!(
        error.to_string().contains("not signed by the root key"),
        "{error}"
    );
}

#[test]
fn every_field_of_a_delegation_is_signed() {
    let root_key = root().public_key();
    let good = delegation(2);
    assert_eq!(good.verify(&root_key), Ok(()));
    let other = SigningKey::from_seed(&[8; 32]).public_key();
    for tampered in [
        Delegation {
            key: other,
            ..good.clone()
        },
        Delegation {
            serial: 3,
            ..good.clone()
        },
        Delegation {
            expires: good.expires + 86_400,
            ..good.clone()
        },
    ] {
        assert!(tampered.verify(&root_key).is_err(), "{tampered:?}");
        // Carried by a manifest signed by its key, it is refused the same.
        let m = Manifest {
            delegation: tampered.clone(),
            ..manifest()
        };
        let bytes = m.to_json();
        assert!(open(&bytes, &sign(&bytes, &key()), &root_key).is_err());
    }
}

#[test]
fn no_other_domain_signature_opens_a_release_manifest_or_a_delegation() {
    let bytes = manifest().to_json();
    let root_key = root().public_key();
    // The manifest signed by the release key for another purpose.
    for signature in [
        crate::index::sign(&bytes, &key()),
        crate::resources::sign(&bytes, &key()),
    ] {
        assert!(open(&bytes, &signature, &root_key).is_err());
    }
    // A release manifest's signature is no scriptlet manifest's.
    assert!(crate::resources::open(&bytes, &sign(&bytes, &key()), &key().public_key()).is_err());
    // The root key's manifest signature is no delegation, and a delegation's signature
    // is no manifest signature.
    let d = delegation(2);
    let message = [
        d.key.as_bytes().as_slice(),
        &d.serial.to_be_bytes(),
        &d.expires.to_be_bytes(),
    ]
    .concat();
    let as_manifest = Delegation {
        signature: sign(&message, &root()),
        ..d.clone()
    };
    assert!(as_manifest.verify(&root_key).is_err());
    assert!(
        root_key
            .verify(RELEASES_DOMAIN, &[&message], &d.signature)
            .is_err()
    );
    assert_ne!(RELEASES_DOMAIN, DELEGATION_DOMAIN);
    for other in [
        crate::index::INDEX_DOMAIN,
        crate::resources::MANIFEST_DOMAIN,
        crate::container::PACKAGE_DOMAIN,
        crate::rotation::ROTATION_DOMAIN,
    ] {
        assert_ne!(other, RELEASES_DOMAIN);
        assert_ne!(other, DELEGATION_DOMAIN);
    }
}

#[test]
fn a_delegation_file_round_trips_and_is_checked() {
    let root_key = root().public_key();
    let file = delegation_file(&root_key, &delegation(3));
    assert_eq!(parse_delegation_file(&file), Ok((root_key, delegation(3))));
    // Its root did not sign it.
    let other = SigningKey::from_seed(&[8; 32]).public_key();
    let error = parse_delegation_file(&delegation_file(&other, &delegation(3))).unwrap_err();
    assert!(
        error.to_string().contains("not signed by the root key"),
        "{error}"
    );
    for bad in [
        b"{}".as_slice(),
        b"[]",
        b"{\"root\": null, \"delegation\": {}}",
    ] {
        assert!(parse_delegation_file(bad).is_err());
    }
    let mut tree: serde_json::Value = serde_json::from_slice(&file).unwrap();
    tree["delegation"]["extra"] = json!(1);
    assert!(parse_delegation_file(&serde_json::to_vec(&tree).unwrap()).is_err());
}

fn refused(edit: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut tree: serde_json::Value = serde_json::from_slice(&manifest().to_json()).unwrap();
    edit(&mut tree);
    parse(&serde_json::to_vec(&tree).unwrap())
        .unwrap_err()
        .to_string()
}

type Edit = Box<dyn FnOnce(&mut serde_json::Value)>;

#[test]
fn refuses_hostile_fields() {
    let cases: Vec<(Edit, &str)> = vec![
        (Box::new(|t| t["extra"] = json!(1)), "unknown field"),
        (
            Box::new(|t| t["releases"][0]["extra"] = json!(1)),
            "unknown field",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][0]["url"] = json!("https://x.org/")),
            "unknown field",
        ),
        (Box::new(|t| t["format"] = json!(2)), "format is 2"),
        (Box::new(|t| t["serial"] = json!(0)), "serial"),
        (Box::new(|t| t["serial"] = json!(1u64 << 53)), "serial"),
        (Box::new(|t| t["serial"] = json!(-1)), "invalid value"),
        (Box::new(|t| t["serial"] = json!(null)), "null"),
        (
            Box::new(|t| t["delegation"]["serial"] = json!(null)),
            "null",
        ),
        (
            Box::new(|t| t["releases"][0]["notes"] = json!(null)),
            "null",
        ),
        (
            Box::new(|t| t["channel"] = json!("Stable")),
            "not one of stable, beta, nightly",
        ),
        (
            Box::new(|t| t["channel"] = json!("dev")),
            "not one of stable, beta, nightly",
        ),
        (Box::new(|t| t["releases"] = json!([])), "0 releases"),
        (
            Box::new(|t| t["expires"] = json!("2026-12-15T00:00:01Z")),
            "more than 14 days",
        ),
        (
            Box::new(|t| t["expires"] = json!("2026-11-01T00:00:00Z")),
            "not after generated",
        ),
        (
            Box::new(|t| t["releases"][0]["version"] = json!("1.3.0-rc.01")),
            "leading zero",
        ),
        (
            Box::new(|t| t["releases"][0]["version"] = json!("1.3.0-rc_1")),
            "pre-release with characters",
        ),
        (
            Box::new(|t| t["releases"][1]["version"] = json!("1.3.1-rc.1")),
            "not older than",
        ),
        (
            Box::new(|t| t["releases"][0]["version"] = json!("1.3")),
            "MAJOR.MINOR.PATCH",
        ),
        (
            Box::new(|t| t["releases"][0]["version"] = json!("01.3.0")),
            "leading zero",
        ),
        (
            Box::new(|t| t["releases"][0]["version"] = json!("1.3.0+build")),
            "build metadata",
        ),
        (
            Box::new(|t| t["releases"][0]["version"] = json!(" 1.3.0")),
            "not a number",
        ),
        (
            Box::new(|t| t["releases"][0]["minimum"] = json!("1.4.0")),
            "newer than the release",
        ),
        (
            Box::new(|t| t["releases"][0]["minimum"] = json!("1.3.0-rc..1")),
            "empty pre-release identifier",
        ),
        (
            Box::new(|t| t["releases"][0]["minimum"] = json!("1.3.1-rc.1")),
            "newer than the release",
        ),
        (
            Box::new(|t| t["releases"][0]["date"] = json!("2026-02-30")),
            "YYYY-MM-DD",
        ),
        (
            Box::new(|t| t["releases"][0]["date"] = json!("2026-12-05T00:00:00Z")),
            "YYYY-MM-DD",
        ),
        (
            Box::new(|t| t["releases"][0]["notes"] = json!("http://example.org/notes")),
            "https://",
        ),
        (
            Box::new(|t| t["releases"][0]["notes"] = json!("HTTPS://example.org/notes")),
            "https://",
        ),
        (
            Box::new(|t| t["releases"][0]["notes"] = json!("https://user@example.org/")),
            "user info",
        ),
        (
            Box::new(|t| t["releases"][0]["notes"] = json!("https://localhost/notes")),
            "single label",
        ),
        (
            Box::new(|t| t["releases"][0]["notes"] = json!("https://example.org/a b")),
            "not allowed",
        ),
        (
            Box::new(|t| {
                t["releases"][0]["notes"] =
                    json!(format!("https://example.org/{}", "a".repeat(600)))
            }),
            "longer than 512",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"] = json!([])),
            "0 files",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][0]["kind"] = json!("Tarball")),
            "is not one of",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][0]["kind"] = json!("snap")),
            "is not one of",
        ),
        (
            Box::new(|t| {
                t["releases"][0]["artifacts"][1] = t["releases"][0]["artifacts"][0].clone()
            }),
            "more than one tarball",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][1]["file"] = json!("browser.rpm")),
            "does not end in .deb",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][1]["file"] = json!("../browser.deb")),
            "is not 1 to 128",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][1]["file"] = json!("dir/browser.deb")),
            "is not 1 to 128",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][1]["file"] = json!(".browser.deb")),
            "is not 1 to 128",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][1]["file"] = json!("browser.DEB")),
            "does not end in .deb",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][0]["size"] = json!(0)),
            "size",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][0]["size"] = json!((4u64 << 30) + 1)),
            "size",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][0]["size"] = json!(1.5)),
            "invalid type",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][0]["sha256"] = json!("00")),
            "sha256",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][0]["sha256"] = json!("AB".repeat(32))),
            "sha256",
        ),
        (
            Box::new(|t| t["releases"][0]["artifacts"][0] = json!(["tarball", "x.tar.zst"])),
            "JSON object",
        ),
        (
            Box::new(|t| t["releases"][0] = json!(["1.3.0"])),
            "JSON object",
        ),
        (Box::new(|t| t["arch"] = json!("x86-64")), "not one of"),
        (Box::new(|t| t["arch"] = json!("X86_64")), "not one of"),
        (Box::new(|t| t["arch"] = json!("arm64")), "not one of"),
        (Box::new(|t| t["delegation"] = json!([])), "JSON object"),
        (
            Box::new(|t| t["delegation"]["extra"] = json!(1)),
            "unknown field",
        ),
        (
            Box::new(|t| t["delegation"]["serial"] = json!(0)),
            "delegation's serial",
        ),
        (
            Box::new(|t| t["delegation"]["key"] = json!("00")),
            "delegation's key",
        ),
        (
            Box::new(|t| t["delegation"]["signature"] = json!("00")),
            "delegation's signature",
        ),
        (
            Box::new(|t| t["delegation"]["expires"] = json!("2027-06-01")),
            "delegation's expires",
        ),
        (
            Box::new(|t| {
                t.as_object_mut().unwrap().remove("delegation");
            }),
            "missing field",
        ),
        (
            Box::new(|t| t["key"] = json!("00".repeat(32))),
            "unknown field",
        ),
        // Listed oldest first, or twice.
        (
            Box::new(|t| {
                let releases = t["releases"].as_array().unwrap().clone();
                t["releases"] = json!([releases[1], releases[0]]);
            }),
            "is not older than",
        ),
        (
            Box::new(|t| {
                let first = t["releases"][0].clone();
                t["releases"] = json!([first.clone(), first]);
            }),
            "is not older than",
        ),
    ];
    for (edit, why) in cases {
        let error = refused(edit);
        assert!(error.contains(why), "{why}: {error}");
    }
}

#[test]
fn refuses_fields_given_twice_and_values_that_are_not_objects() {
    let text = String::from_utf8(manifest().to_json()).unwrap();
    // A second `serial`, at the top and inside an artifact.
    let twice = text.replacen("\"serial\": 4,", "\"serial\": 4,\n  \"serial\": 9,", 1);
    assert!(
        parse(twice.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("duplicate field")
    );
    let twice = text.replacen(
        "\"size\": 123456789,",
        "\"size\": 1,\n \"size\": 123456789,",
        1,
    );
    assert!(
        parse(twice.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("duplicate field")
    );
    for not_object in ["[]", "1", "\"manifest\"", "null"] {
        assert!(parse(not_object.as_bytes()).is_err(), "{not_object}");
    }
    assert!(parse(b"{").is_err());
    assert!(
        parse(&vec![b' '; MAX_MANIFEST + 1])
            .unwrap_err()
            .to_string()
            .contains("larger")
    );
}

#[test]
fn refuses_too_many_releases() {
    let releases: Vec<Release> = (0..=MAX_RELEASES)
        .rev()
        .map(|i| release(&format!("1.{i}.0"), "1.0.0"))
        .collect();
    let m = Manifest {
        releases,
        ..manifest()
    };
    let error = parse(&m.to_json()).unwrap_err().to_string();
    assert!(error.contains("33 releases, not 1 to 32"), "{error}");
}

#[test]
fn every_kind_is_accepted_with_its_own_file_ending() {
    for kind in KINDS {
        let file = format!("browser-1.0.0{}", kind.suffixes()[0]);
        assert_eq!(Kind::of_file(&file), Some(kind), "{file}");
        assert_eq!(check_file_name(&file, kind), Ok(()));
        assert_eq!(Kind::from_name(kind.name()), Some(kind));
        for other in KINDS.into_iter().filter(|k| *k != kind) {
            assert!(
                check_file_name(&file, other).is_err(),
                "{file} as {other:?}"
            );
        }
    }
    assert_eq!(Kind::of_file("browser.zip"), None);
    assert_eq!(Kind::of_file("browser.tar"), None);
    assert_eq!(Kind::of_file("browser.appimage"), None);
}

#[test]
fn pre_releases_are_listed_in_semantic_versioning_order() {
    let mut m = manifest();
    m.releases = vec![
        release("0.1.0", "0.1.0-alpha.2"),
        release("0.1.0-beta", "0.0.1"),
        release("0.1.0-alpha.10", "0.0.1"),
        release("0.1.0-alpha.2", "0.0.1"),
        release("0.1.0-alpha.1", "0.0.1"),
    ];
    assert_eq!(parse(&m.to_json()), Ok(m.clone()));
    let newest = &m.releases[0];
    for (running, expected) in [
        ("0.1.0", Advice::UpToDate),
        ("0.1.1-alpha.1", Advice::UpToDate),
        ("0.1.0-beta", Advice::Newer(newest)),
        ("0.1.0-alpha.2", Advice::Newer(newest)),
        ("0.1.0-alpha.1", Advice::Required(newest)),
        ("0.0.9", Advice::Required(newest)),
    ] {
        assert_eq!(m.advice(&version(running)), expected, "{running}");
    }
    // Listed out of order (alpha.2 before alpha.10), the manifest is refused.
    m.releases.swap(2, 3);
    assert!(
        parse(&m.to_json())
            .unwrap_err()
            .to_string()
            .contains("not older than")
    );
}

#[test]
fn advice_compares_versions_numerically() {
    let m = manifest(); // 1.3.0 (minimum 1.2.1), 1.2.1 (minimum 1.0.0)
    let newest = &m.releases[0];
    for (running, expected) in [
        ("1.3.0", Advice::UpToDate),
        ("1.3.1", Advice::UpToDate),
        ("1.10.0", Advice::UpToDate),
        ("2.0.0-rc.1", Advice::UpToDate),
        ("1.3.0-rc.1", Advice::Newer(newest)),
        ("1.2.9", Advice::Newer(newest)),
        ("1.2.1", Advice::Newer(newest)),
        ("1.2.1-rc.2", Advice::Required(newest)),
        ("1.2.0", Advice::Required(newest)),
        ("0.9.0", Advice::Required(newest)),
    ] {
        assert_eq!(m.advice(&version(running)), expected, "{running}");
    }
}

#[test]
fn an_older_release_minimum_still_requires_the_update() {
    // The newest release raised no minimum, an older one did: copies below it must
    // update anyway.
    let m = Manifest {
        releases: vec![release("1.3.0", "1.0.0"), release("1.2.1", "1.2.1")],
        ..manifest()
    };
    assert_eq!(
        m.advice(&version("1.2.0")),
        Advice::Required(&m.releases[0])
    );
    assert_eq!(m.advice(&version("1.2.1")), Advice::Newer(&m.releases[0]));
}

#[test]
fn freshness_refuses_expired_and_rolled_back_manifests() {
    let m = manifest();
    let sha = [9; 32];
    let now = now();
    let fresh = |m: &Manifest, sha: &[u8; 32], last: Option<&Seen>, now: i64| {
        check_fresh(m, sha, last, Arch::X86_64, Channel::Stable, now)
    };
    assert_eq!(fresh(&m, &sha, None, now), Ok(()));
    assert!(fresh(&m, &sha, None, m.expires).is_err());
    let newer = Seen {
        serial: 5,
        sha256: sha,
        delegation: 2,
    };
    let error = fresh(&m, &sha, Some(&newer), now).unwrap_err();
    assert!(error.to_string().contains("older than serial 5"), "{error}");
    let same = Seen::of(&m, sha);
    assert_eq!(fresh(&m, &sha, Some(&same), now), Ok(()));
    assert!(fresh(&m, &[1; 32], Some(&same), now).is_err());
    // A higher serial may withdraw a release: its newest release is older.
    let older = Seen {
        serial: 3,
        sha256: [5; 32],
        delegation: 2,
    };
    let withdrawn = Manifest {
        releases: vec![release("1.2.1", "1.0.0")],
        ..manifest()
    };
    assert_eq!(fresh(&withdrawn, &sha, Some(&older), now), Ok(()));
}

#[test]
fn a_newer_delegation_revokes_the_older_ones() {
    let sha = [9; 32];
    // Delegation 3 was seen with manifest serial 3; a manifest with a higher serial
    // still carried by delegation 2 (a stolen key's) is refused.
    let seen = Seen {
        serial: 3,
        sha256: [5; 32],
        delegation: 3,
    };
    let error = check_fresh(
        &manifest(),
        &sha,
        Some(&seen),
        Arch::X86_64,
        Channel::Stable,
        now(),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("that key was replaced"),
        "{error}"
    );
    // A new delegation (to the same key or another) carries on the serials.
    let m = Manifest {
        delegation: delegation(4),
        ..manifest()
    };
    assert_eq!(
        check_fresh(&m, &sha, Some(&seen), Arch::X86_64, Channel::Stable, now()),
        Ok(())
    );
}

#[test]
fn freshness_refuses_an_expired_or_overlong_delegation() {
    let sha = [9; 32];
    let m = manifest();
    // The delegation expires before the manifest does.
    let late = m.delegation.expires;
    let short = Manifest {
        expires: late + 86_400,
        generated: late - 86_400,
        ..manifest()
    };
    let error = check_fresh(&short, &sha, None, Arch::X86_64, Channel::Stable, late).unwrap_err();
    assert!(
        error.to_string().contains("delegation expired on"),
        "{error}"
    );
    // A delegation that runs more than 400 days from now.
    let long = Manifest {
        delegation: Delegation::sign(
            &root(),
            key().public_key(),
            2,
            now() + MAX_DELEGATION_LIFETIME + 1,
        ),
        ..manifest()
    };
    let error = check_fresh(&long, &sha, None, Arch::X86_64, Channel::Stable, now()).unwrap_err();
    assert!(error.to_string().contains("more than 400 days"), "{error}");
}

#[test]
fn a_manifest_for_another_architecture_is_refused() {
    let m = Manifest {
        arch: Arch::Aarch64,
        ..manifest()
    };
    let error = check_fresh(&m, &[9; 32], None, Arch::X86_64, Channel::Stable, now()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("for aarch64, and this copy is x86_64"),
        "{error}"
    );
    for arch in ARCHS {
        assert_eq!(Arch::from_name(arch.name()), Some(arch));
    }
    assert_eq!(Arch::from_name("x86-64"), None);
    assert_eq!(Arch::from_name("arm64"), None);
}

#[test]
fn what_is_seen_round_trips_as_json() {
    let seen = Seen::of(&manifest(), [0xab; 32]);
    let text = serde_json::to_string(&seen).unwrap();
    assert!(text.contains(&"ab".repeat(32)), "{text}");
    assert_eq!(serde_json::from_str::<Seen>(&text).unwrap(), seen);
    assert!(serde_json::from_str::<Seen>(r#"{"serial":1,"sha256":"00","delegation":1}"#).is_err());
}

/// `image` followed by the trailer embedding `manifest()` signed by `key()`.
fn embedded_file(image: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let bytes = manifest().to_json();
    let signature = sign(&bytes, &key());
    let mut file = image.to_vec();
    file.extend(embedded_trailer(&bytes, &signature).unwrap());
    (file, bytes)
}

fn tail_of(file: &[u8]) -> &[u8] {
    &file[file.len() - embedded_tail_len(file.len() as u64)..]
}

#[test]
fn an_embedded_manifest_is_found_after_the_image_and_opens() {
    let image = b"\x7fELF and a file system image".repeat(20_000);
    let (file, bytes) = embedded_file(&image);
    assert!(file.len() > MAX_EMBEDDED_TRAILER);
    let found = split_embedded(file.len() as u64, tail_of(&file))
        .unwrap()
        .unwrap();
    assert_eq!(found.image_len, image.len() as u64);
    assert_eq!(found.manifest, bytes.as_slice());
    let opened = open(found.manifest, found.signature, &root().public_key()).unwrap();
    assert_eq!(opened, manifest());
    // A short file: the tail is the whole file.
    let (small, _) = embedded_file(b"x");
    assert_eq!(embedded_tail_len(small.len() as u64), small.len());
    let found = split_embedded(small.len() as u64, &small).unwrap().unwrap();
    assert_eq!(found.image_len, 1);
}

#[test]
fn a_file_without_the_magic_has_no_embedded_manifest() {
    let file = vec![7u8; 5000];
    assert_eq!(split_embedded(5000, &file).unwrap(), None);
    assert_eq!(split_embedded(0, &[]).unwrap(), None);
    // The magic with one byte changed.
    let (mut file, _) = embedded_file(b"image");
    let last = file.len() - 1;
    file[last] ^= 1;
    assert_eq!(split_embedded(file.len() as u64, &file).unwrap(), None);
}

#[test]
fn hostile_trailers_are_refused() {
    let (file, bytes) = embedded_file(b"image");
    let len_at = file.len() - EMBEDDED_MAGIC.len() - 4;
    let with_length = |length: u32| {
        let mut f = file.clone();
        f[len_at..len_at + 4].copy_from_slice(&length.to_be_bytes());
        f
    };
    for (length, why) in [
        (0, "not 1 to"),
        (MAX_MANIFEST as u32 + 1, "not 1 to"),
        (u32::MAX, "not 1 to"),
        // Longer than what precedes the signature.
        (bytes.len() as u32 + 6, "cut short"),
        // Exactly the bytes before the signature: no image is left.
        (bytes.len() as u32 + 5, "nothing else"),
    ] {
        let f = with_length(length);
        let error = split_embedded(f.len() as u64, &f).unwrap_err().to_string();
        assert!(error.contains(why), "{length}: {error}");
    }
    // The magic and a length with nothing before them.
    let mut bare = 9u32.to_be_bytes().to_vec();
    bare.extend_from_slice(EMBEDDED_MAGIC);
    let error = split_embedded(bare.len() as u64, &bare)
        .unwrap_err()
        .to_string();
    assert!(error.contains("cut short"), "{error}");
    let error = split_embedded(EMBEDDED_MAGIC.len() as u64, EMBEDDED_MAGIC)
        .unwrap_err()
        .to_string();
    assert!(error.contains("cut short"), "{error}");
    // A tail that is not the file's last bytes as asked.
    let error = split_embedded(file.len() as u64 + 1, &file)
        .unwrap_err()
        .to_string();
    assert!(error.contains("not the last"), "{error}");
    // A manifest too long to embed, or empty.
    assert_eq!(
        embedded_trailer(&vec![b' '; MAX_MANIFEST + 1], &[0; 64]),
        None
    );
    assert_eq!(embedded_trailer(&[], &[0; 64]), None);
}

#[test]
fn a_changed_embedded_manifest_or_signature_does_not_open() {
    let (file, _) = embedded_file(b"image");
    let found = split_embedded(file.len() as u64, &file).unwrap().unwrap();
    let mut manifest_bytes = found.manifest.to_vec();
    let at = manifest_bytes.iter().position(|&b| b == b'4').unwrap();
    manifest_bytes[at] = b'5';
    assert!(open(&manifest_bytes, found.signature, &root().public_key()).is_err());
    let mut signature = *found.signature;
    signature[0] ^= 1;
    assert!(open(found.manifest, &signature, &root().public_key()).is_err());
}

#[test]
fn the_release_of_an_artifact_is_found_by_kind_size_and_hash() {
    let m = manifest();
    let r = m.release_of(Kind::Deb, 98_765_432, &[2; 32]).unwrap();
    assert_eq!(r.version, version("1.3.0"));
    assert_eq!(m.release_of(Kind::Deb, 98_765_433, &[2; 32]), None);
    assert_eq!(m.release_of(Kind::Deb, 98_765_432, &[1; 32]), None);
    assert_eq!(m.release_of(Kind::Tarball, 98_765_432, &[2; 32]), None);
}

// ------------------------------------------------------------------ channels

#[test]
fn every_channel_survives_writing_and_parsing() {
    for (channel, name) in [
        (Channel::Stable, "stable"),
        (Channel::Beta, "beta"),
        (Channel::Nightly, "nightly"),
    ] {
        assert_eq!(channel.name(), name);
        assert_eq!(Channel::from_name(name), Some(channel));
        let m = Manifest {
            channel,
            ..manifest()
        };
        let written: serde_json::Value = serde_json::from_slice(&m.to_json()).unwrap();
        assert_eq!(written["channel"], json!(name));
        assert_eq!(parse(&m.to_json()), Ok(m));
    }
    assert_eq!(CHANNELS.len(), 3);
}

#[test]
fn a_stable_manifest_is_still_written_with_its_channel_named_stable() {
    let text = String::from_utf8(manifest().to_json()).unwrap();
    assert!(text.contains("\n  \"channel\": \"stable\",\n"), "{text}");
}

#[test]
fn unknown_channel_names_are_refused() {
    for name in [
        "",
        "Stable",
        "BETA",
        "Nightly",
        "dev",
        "canary",
        "stable ",
        " beta",
        "beta\u{0}",
        "nightly2",
    ] {
        assert_eq!(Channel::from_name(name), None, "{name:?}");
        let error = refused(|t| t["channel"] = json!(name));
        assert!(error.contains("channel"), "{name:?}: {error}");
    }
}

#[test]
fn a_manifest_of_one_channel_is_refused_where_another_is_expected() {
    for channel in CHANNELS {
        let m = Manifest {
            channel,
            ..manifest()
        };
        for expected in CHANNELS {
            let sha = [9; 32];
            let result = check_fresh(&m, &sha, None, Arch::X86_64, expected, now());
            assert_eq!(
                result.is_ok(),
                channel == expected,
                "{channel:?} as {expected:?}"
            );
            if let Err(error) = result {
                assert_eq!(
                    error.to_string(),
                    format!(
                        "the manifest is for the {} channel, and this copy follows {}",
                        channel.name(),
                        expected.name()
                    )
                );
            }
        }
    }
}
