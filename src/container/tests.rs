use super::*;
use crate::key::hex_array;
use crate::manifest::{self, Vocabulary};
use crate::rotation::Statement;
use serde_json::{Value, json};

/// RFC 8032 TEST 1's secret key.
fn rfc_key() -> SigningKey {
    SigningKey::from_seed(
        &hex_array("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap(),
    )
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed(&[n; 32])
}

/// A package's bytes laid out without any check, so tests can build what the writer
/// refuses to write.
fn raw(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for (path, contents) in entries {
        out.push(path.len() as u8);
        out.extend_from_slice(path);
        out.extend_from_slice(&(contents.len() as u32).to_le_bytes());
        out.extend_from_slice(&Sha256::digest(contents));
    }
    out.extend_from_slice(&[0; PUBLIC_KEY_LEN + SIGNATURE_LEN]);
    for (_, contents) in entries {
        out.extend_from_slice(contents);
    }
    out
}

/// `raw` signed with `key`, so layout problems are not hidden behind a bad signature.
fn raw_signed(entries: &[(&[u8], &[u8])], key: &SigningKey) -> Vec<u8> {
    let mut out = raw(entries);
    let header_end = out.len()
        - SIGNATURE_LEN
        - entries
            .iter()
            .map(|(_, contents)| contents.len())
            .sum::<usize>();
    out[header_end - PUBLIC_KEY_LEN..header_end].copy_from_slice(key.public_key().as_bytes());
    let signature = key.sign(PACKAGE_DOMAIN, &[&out[..header_end]]);
    out[header_end..header_end + SIGNATURE_LEN].copy_from_slice(&signature);
    out
}

fn small() -> Vec<u8> {
    let unsigned = write(&[
        (MANIFEST_PATH, b"{}"),
        ("icon.png", b"PNG"),
        ("widgets/now.json", b"[1]"),
    ])
    .unwrap();
    sign(&unsigned, &key(1)).unwrap()
}

fn open(bytes: &[u8]) -> Result<Package<'_>, ContainerError> {
    read(bytes)?.verify()
}

fn layout_error(result: Result<Container<'_>, ContainerError>) -> String {
    match result {
        Err(ContainerError::Layout(why)) => why,
        other => panic!("expected a layout error, got {other:?}"),
    }
}

#[test]
fn writes_and_signs_the_documented_layout() {
    // Built by hand from section 2 of the package format; digests from Python's
    // hashlib, the signature from PyNaCl with RFC 8032 TEST 1's key over
    // "plugin package v1", a zero byte and the header up to and including the key.
    let mut expected = b"PLUGPKG\0".to_vec();
    expected.extend_from_slice(&[1, 0, 2, 0]);
    expected.push(11);
    expected.extend_from_slice(b"plugin.json");
    expected.extend_from_slice(&[2, 0, 0, 0]);
    expected.extend_from_slice(
        &hex_array::<32>("44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a")
            .unwrap(),
    );
    expected.push(8);
    expected.extend_from_slice(b"icon.png");
    expected.extend_from_slice(&[3, 0, 0, 0]);
    expected.extend_from_slice(
        &hex_array::<32>("796120837694d3f3f29259cfeb25091698c2a0aa87873658d840b4993ee889b3")
            .unwrap(),
    );
    let header_end = expected.len() + PUBLIC_KEY_LEN;
    expected.extend_from_slice(&[0; PUBLIC_KEY_LEN + SIGNATURE_LEN]);
    expected.extend_from_slice(b"{}PNG");

    // The writer puts the manifest first whatever order it is given.
    let unsigned = write(&[("icon.png", b"PNG"), (MANIFEST_PATH, b"{}")]).unwrap();
    assert_eq!(unsigned, expected);
    assert!(read(&unsigned).unwrap().is_unsigned());

    let signed = sign(&unsigned, &rfc_key()).unwrap();
    assert_eq!(signed.len(), 206);
    assert_eq!(
        crate::key::hex(&signed[header_end - PUBLIC_KEY_LEN..header_end]),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    assert_eq!(
        crate::key::hex(&signed[header_end..header_end + SIGNATURE_LEN]),
        "d5e800dfce9e9f5211cd7e51a88edc68806f8171d218cf8a0636f65d0234264ba15001ef6886d8747953ec7d43b9080268aec1fbd36aab725acf63cdb270040f"
    );
    assert_eq!(
        signed[..header_end - PUBLIC_KEY_LEN],
        expected[..header_end - PUBLIC_KEY_LEN]
    );
    assert_eq!(signed[header_end + SIGNATURE_LEN..], *b"{}PNG");

    let package = open(&signed).unwrap();
    assert_eq!(package.key(), &rfc_key().public_key());
    assert_eq!(package.manifest(), b"{}");
    assert_eq!(package.file("icon.png"), Some(&b"PNG"[..]));
    assert_eq!(package.file("missing.png"), None);
    let paths: Vec<&str> = package.entries().iter().map(Entry::path).collect();
    assert_eq!(paths, [MANIFEST_PATH, "icon.png"]);
    assert!(package.rotation().is_none());
}

#[test]
fn rewriting_what_was_read_gives_the_same_bytes() {
    let bytes = small();
    let container = read(&bytes).unwrap();
    let files: Vec<(&str, &[u8])> = container
        .entries()
        .iter()
        .map(|entry| (entry.path(), entry.contents()))
        .collect();
    let rewritten = sign(&write(&files).unwrap(), &key(1)).unwrap();
    assert_eq!(rewritten, bytes);
}

#[test]
fn truncation_at_every_byte_is_refused() {
    let bytes = small();
    for cut in 0..bytes.len() {
        assert!(
            matches!(read(&bytes[..cut]), Err(ContainerError::Layout(_))),
            "cut at {cut}"
        );
    }
}

#[test]
fn trailing_bytes_are_refused() {
    let mut bytes = small();
    bytes.push(0);
    let why = layout_error(read(&bytes));
    assert!(why.contains("add up"), "{why}");
}

#[test]
fn sizes_that_do_not_add_up_are_refused() {
    let bytes = small();
    // The size field of the first entry follows its 11-byte path.
    let size_at = 12 + 1 + MANIFEST_PATH.len();
    for delta in [1u32, u32::MAX] {
        let mut changed = bytes.clone();
        let size = u32::from_le_bytes(changed[size_at..size_at + 4].try_into().unwrap());
        changed[size_at..size_at + 4].copy_from_slice(&size.wrapping_add(delta).to_le_bytes());
        assert!(read(&changed).is_err(), "delta {delta}");
    }
}

#[test]
fn any_changed_byte_is_refused() {
    let bytes = small();
    let container = read(&bytes).unwrap();
    let header_end = container.header_end;
    for i in 0..bytes.len() {
        for bit in [0x01u8, 0x80] {
            let mut changed = bytes.clone();
            changed[i] ^= bit;
            let result = open(&changed);
            if i < header_end + SIGNATURE_LEN {
                assert!(
                    !matches!(result, Ok(_) | Err(ContainerError::Digest(_))),
                    "header byte {i}: {result:?}"
                );
            } else {
                assert!(
                    matches!(result, Err(ContainerError::Digest(_))),
                    "content byte {i}: {result:?}"
                );
            }
        }
    }
}

#[test]
fn a_signature_from_another_package_is_refused() {
    let a = small();
    let b = sign(
        &write(&[(MANIFEST_PATH, b"{\"other\":1}"), ("icon.png", b"PNG")]).unwrap(),
        &key(1),
    )
    .unwrap();
    let a_end = read(&a).unwrap().header_end;
    let b_end = read(&b).unwrap().header_end;
    let mut transplanted = a.clone();
    transplanted[a_end..a_end + SIGNATURE_LEN].copy_from_slice(&b[b_end..b_end + SIGNATURE_LEN]);
    assert_eq!(open(&transplanted).err(), Some(ContainerError::Signature));
}

#[test]
fn another_key_than_the_signers_is_refused() {
    let bytes = small();
    let end = read(&bytes).unwrap().header_end;
    let mut changed = bytes.clone();
    changed[end - PUBLIC_KEY_LEN..end].copy_from_slice(key(2).public_key().as_bytes());
    assert_eq!(open(&changed).err(), Some(ContainerError::Signature));
}

#[test]
fn a_weak_or_non_canonical_key_is_refused_before_the_signature() {
    let bytes = small();
    let end = read(&bytes).unwrap().header_end;
    for bad in [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ] {
        let mut changed = bytes.clone();
        changed[end - PUBLIC_KEY_LEN..end].copy_from_slice(&hex_array::<32>(bad).unwrap());
        assert!(
            matches!(open(&changed), Err(ContainerError::Key(_))),
            "{bad}"
        );
    }
}

#[test]
fn swapped_entries_are_refused() {
    let entries: [(&[u8], &[u8]); 3] = [
        (b"plugin.json", b"{}"),
        (b"icon.png", b"PNG"),
        (b"widgets/now.json", b"[1]"),
    ];
    assert!(open(&raw_signed(&entries, &key(1))).is_ok());
    let swapped = [entries[0], entries[2], entries[1]];
    let why = layout_error(read(&raw_signed(&swapped, &key(1))));
    assert!(why.contains("sorted"), "{why}");
    let manifest_second = [entries[1], entries[0], entries[2]];
    let why = layout_error(read(&raw_signed(&manifest_second, &key(1))));
    assert!(why.contains("first file"), "{why}");
}

#[test]
fn an_unsigned_package_is_refused() {
    let unsigned = write(&[(MANIFEST_PATH, b"{}")]).unwrap();
    assert_eq!(open(&unsigned).err(), Some(ContainerError::Unsigned));
    // A zero key with a signature, or a key without one, is not "unsigned": it fails.
    let end = read(&unsigned).unwrap().header_end;
    let mut zero_key = unsigned.clone();
    zero_key[end] = 1;
    assert!(matches!(open(&zero_key), Err(ContainerError::Key(_))));
    let mut no_signature = unsigned.clone();
    no_signature[end - PUBLIC_KEY_LEN..end].copy_from_slice(key(1).public_key().as_bytes());
    assert_eq!(open(&no_signature).err(), Some(ContainerError::Signature));
}

#[test]
fn signing_again_replaces_the_key() {
    let bytes = small();
    let resigned = sign(&bytes, &key(2)).unwrap();
    assert_eq!(open(&resigned).unwrap().key(), &key(2).public_key());
    assert_eq!(open(&bytes).unwrap().key(), &key(1).public_key());
}

#[test]
fn hostile_paths_are_refused() {
    let long = format!("{}.json", "a".repeat(MAX_PATH - 5));
    assert!(
        open(&raw_signed(
            &[(b"plugin.json", b"{}"), (long.as_bytes(), b"")],
            &key(1)
        ))
        .is_ok()
    );
    let too_long = format!("{}.json", "a".repeat(MAX_PATH - 4));
    let paths: Vec<&[u8]> = vec![
        b"../x.json",
        b"a/../x.json",
        b"/x.json",
        b"a//x.json",
        b"a/./x.json",
        b"./x.json",
        b"a\\x.json",
        b"x\0.json",
        b"\xc3\xa9.json",
        b"\xff.json",
        b"X.json",
        b"x.JSON",
        b"x.json/",
        b"x",
        b".json",
        b"a/.json",
        b"x.exe",
        b"x.mjs",
        b"x.json.exe",
        b"x.so",
        b"a/b/c/d/x.json",
        b" x.json",
        b"x.json\n",
        b"c:/x.json",
        b"%2e%2e/x.json",
        b"",
        too_long.as_bytes(),
    ];
    for path in paths {
        let bytes = raw_signed(&[(b"plugin.json", b"{}"), (path, b"")], &key(1));
        let why = layout_error(read(&bytes));
        assert!(why.chars().all(|c| (' '..='~').contains(&c)), "{why}");
        if let Ok(text) = std::str::from_utf8(path) {
            assert!(
                write(&[(MANIFEST_PATH, b"{}"), (text, b"")]).is_err(),
                "{text:?}"
            );
        }
    }
}

#[test]
fn every_allowed_extension_is_accepted() {
    for extension in EXTENSIONS {
        let path = format!("file.{extension}");
        let bytes = write(&[(MANIFEST_PATH, b"{}"), (&path, b"x")]).unwrap();
        assert!(read(&bytes).is_ok(), "{path}");
    }
}

#[test]
fn duplicates_are_refused() {
    for entries in [
        vec![
            (&b"plugin.json"[..], &b"{}"[..]),
            (b"icon.png", b"a"),
            (b"icon.png", b"a"),
        ],
        vec![(b"plugin.json", b"{}"), (b"plugin.json", b"{}")],
        vec![
            (b"plugin.json", b"{}"),
            (b"icon.png", b"a"),
            (b"plugin.json", b"{}"),
        ],
        // Case-folded duplicates cannot be written: uppercase is refused outright.
        vec![
            (b"plugin.json", b"{}"),
            (b"ICON.png", b"a"),
            (b"icon.png", b"a"),
        ],
        vec![
            (b"plugin.json", b"{}"),
            (b"icon.png", b"a"),
            (b"Icon.png", b"a"),
        ],
    ] {
        assert!(read(&raw_signed(&entries, &key(1))).is_err(), "{entries:?}");
        let files: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(path, contents)| (std::str::from_utf8(path).unwrap(), *contents))
            .collect();
        assert!(write(&files).is_err());
    }
}

#[test]
fn the_manifest_must_be_present_and_first() {
    assert!(write(&[("icon.png", b"a")]).is_err());
    assert!(read(&raw_signed(&[(b"icon.png", b"a")], &key(1))).is_err());
    assert!(read(&raw_signed(&[(b"widgets/plugin.json", b"{}")], &key(1))).is_err());
    assert!(write(&[]).is_err());
}

#[test]
fn at_most_one_module() {
    assert!(write(&[(MANIFEST_PATH, b"{}"), ("a.wasm", b"")]).is_ok());
    assert!(write(&[(MANIFEST_PATH, b"{}"), ("a.wasm", b""), ("b.wasm", b"")]).is_err());
    assert!(write(&[(MANIFEST_PATH, b"{}"), ("a.wasm", b""), ("x/a.wasm", b"")]).is_err());
}

#[test]
fn a_file_cannot_also_be_a_directory() {
    assert!(
        write(&[
            (MANIFEST_PATH, b"{}"),
            ("a.json", b""),
            ("a.json/b.json", b"")
        ])
        .is_err()
    );
    assert!(
        write(&[
            (MANIFEST_PATH, b"{}"),
            ("a/b.json", b""),
            ("a/b.json/c.json", b"")
        ])
        .is_err()
    );
    assert!(write(&[(MANIFEST_PATH, b"{}"), ("plugin.json/x.json", b"")]).is_err());
    assert!(write(&[(MANIFEST_PATH, b"{}"), ("a/b.json", b""), ("a/c.json", b"")]).is_ok());
}

#[test]
fn entry_count_at_and_past_its_bounds() {
    let names: Vec<String> = (0..MAX_ENTRIES).map(|i| format!("f{i:03}.txt")).collect();
    let mut files: Vec<(&str, &[u8])> = vec![(MANIFEST_PATH, b"{}")];
    files.extend(
        names
            .iter()
            .take(MAX_ENTRIES - 1)
            .map(|n| (n.as_str(), &b""[..])),
    );
    assert!(open(&sign(&write(&files).unwrap(), &key(1)).unwrap()).is_ok());
    files.push((names[MAX_ENTRIES - 1].as_str(), b""));
    assert!(write(&files).is_err());
    let raw_files: Vec<(&[u8], &[u8])> = files.iter().map(|(p, c)| (p.as_bytes(), *c)).collect();
    let why = layout_error(read(&raw_signed(&raw_files, &key(1))));
    assert!(why.contains("257 files"), "{why}");
    let why = layout_error(read(&raw(&[])));
    assert!(why.contains("0 files"), "{why}");
}

#[test]
fn path_length_field_at_and_past_its_bounds() {
    // A path_len of 0, and of 129 with 129 bytes of path following.
    let mut zero = raw(&[(b"plugin.json", b"")]);
    zero[12] = 0;
    assert!(layout_error(read(&zero)).contains("0 bytes long"));
    let long = format!("{}.json", "a".repeat(124));
    let bytes = raw(&[(b"plugin.json", b""), (long.as_bytes(), b"")]);
    assert!(layout_error(read(&bytes)).contains("129 bytes long"));
}

#[test]
fn file_and_package_sizes_at_and_past_their_bounds() {
    let at_limit = vec![b'x'; MAX_FILE];
    let past_limit = vec![b'x'; MAX_FILE + 1];
    let bytes = write(&[(MANIFEST_PATH, b"{}"), ("big.txt", &at_limit)]).unwrap();
    assert!(read(&bytes).is_ok());
    assert!(write(&[(MANIFEST_PATH, b"{}"), ("big.txt", &past_limit)]).is_err());
    let why = layout_error(read(&raw(&[
        (b"plugin.json", b"{}"),
        (b"big.txt", &past_limit),
    ])));
    assert!(why.contains("larger than 8 MiB"), "{why}");

    // Two files at the file limit and a manifest take the package past 16 MiB.
    let files: [(&str, &[u8]); 3] = [
        (MANIFEST_PATH, b"{}"),
        ("a.txt", &at_limit),
        ("b.txt", &at_limit),
    ];
    assert!(write(&files).is_err());
    let raw_files: Vec<(&[u8], &[u8])> = files.iter().map(|(p, c)| (p.as_bytes(), *c)).collect();
    let why = layout_error(read(&raw(&raw_files)));
    assert!(why.contains("larger than 16 MiB"), "{why}");

    // Exactly 16 MiB is accepted.
    let header = write(&[(MANIFEST_PATH, b""), ("a.txt", b""), ("b.txt", b"")])
        .unwrap()
        .len();
    let rest = MAX_PACKAGE - header - MAX_FILE;
    let filler = vec![b'y'; rest];
    let exact = write(&[
        (MANIFEST_PATH, b""),
        ("a.txt", &at_limit),
        ("b.txt", &filler),
    ])
    .unwrap();
    assert_eq!(exact.len(), MAX_PACKAGE);
    assert!(read(&exact).is_ok());
}

#[test]
fn magic_and_version_are_checked() {
    let bytes = small();
    let mut magic = bytes.clone();
    magic[0] = b'Q';
    assert!(layout_error(read(&magic)).contains("magic"));
    for version in [0u16, 2, 256] {
        let mut changed = bytes.clone();
        changed[8..10].copy_from_slice(&version.to_le_bytes());
        assert!(layout_error(read(&changed)).contains("format version"));
    }
}

struct Catalog;

impl Vocabulary for Catalog {
    fn is_capability(&self, name: &str) -> bool {
        name == "page.scripts"
    }
    fn reveals_browsing_data(&self, _: &str) -> bool {
        false
    }
    fn is_event_kind(&self, _: &str) -> bool {
        false
    }
    fn is_menu_context(&self, _: &str) -> bool {
        false
    }
    fn check_when(&self, _: &str) -> Result<(), String> {
        Err("no predicates".to_string())
    }
    fn check_hotkey(&self, _: &str) -> Result<(), String> {
        Err("no hotkeys".to_string())
    }
    fn is_piece(&self, _: &str) -> bool {
        false
    }
}

fn manifest_json(logic: Option<&str>) -> Vec<u8> {
    let mut value = json!({
        "manifest_version": 1,
        "id": "org.example.weather",
        "name": "Weather",
        "version": "1.2.0",
        "api": 1,
        "description": "Current weather.",
        "publisher": { "name": "Example Org" },
        "icon": "icon.png",
        "contributes": {
            "widgets": [{ "id": "now", "file": "widgets/now.json" }],
            "settings": { "schema": "settings.schema.json", "version": 1 }
        }
    });
    if let Some(module) = logic {
        value["logic"] = json!({ "module": module });
    }
    serde_json::to_vec(&value).unwrap()
}

/// Opens a package of `files` signed with key 1 and checks it against its manifest.
fn check(files: &[(&str, &[u8])]) -> Result<(), ContainerError> {
    let bytes = sign(&write(files).unwrap(), &key(1)).unwrap();
    let package = open(&bytes).unwrap();
    let manifest = manifest::parse(package.manifest(), &Catalog).unwrap();
    package.check_manifest(&manifest)
}

#[test]
fn every_file_the_manifest_names_must_be_in_the_package() {
    let manifest = manifest_json(Some("logic.wasm"));
    let all: Vec<(&str, &[u8])> = vec![
        (MANIFEST_PATH, &manifest),
        ("icon.png", b"PNG"),
        ("logic.wasm", b"\0asm"),
        ("widgets/now.json", b"{}"),
        ("settings.schema.json", b"{}"),
        ("licence.txt", b"MIT"),
    ];
    assert_eq!(check(&all), Ok(()));
    for missing in 1..5 {
        let mut files = all.clone();
        let (path, _) = files.remove(missing);
        let error = check(&files).unwrap_err().to_string();
        assert!(error.contains(path), "{error}");
    }
}

#[test]
fn a_module_must_be_the_one_the_logic_names() {
    let declarative = manifest_json(None);
    let base: Vec<(&str, &[u8])> = vec![
        (MANIFEST_PATH, &declarative),
        ("icon.png", b"PNG"),
        ("widgets/now.json", b"{}"),
        ("settings.schema.json", b"{}"),
    ];
    assert_eq!(check(&base), Ok(()));
    let mut with_module = base.clone();
    with_module.push(("stray.wasm", b"\0asm"));
    assert!(check(&with_module).is_err());

    let logic = manifest_json(Some("logic.wasm"));
    let mut other_module = base.clone();
    other_module[0] = (MANIFEST_PATH, &logic);
    other_module.push(("other.wasm", b"\0asm"));
    assert!(check(&other_module).is_err());
}

#[test]
fn a_javascript_module_is_a_module_like_a_webassembly_one() {
    let js = manifest_json(Some("logic.js"));
    let wasm = manifest_json(Some("logic.wasm"));
    let declarative = manifest_json(None);
    let with = |manifest: &[u8], extra: &[(&str, &[u8])]| {
        let mut files: Vec<(&str, &[u8])> = vec![
            (MANIFEST_PATH, manifest),
            ("icon.png", b"PNG"),
            ("widgets/now.json", b"{}"),
            ("settings.schema.json", b"{}"),
        ];
        files.extend_from_slice(extra);
        check(&files)
    };
    assert_eq!(with(&js, &[("logic.js", b"export {};")]), Ok(()));
    // A stray script beside a declarative manifest, beside WebAssembly logic, beside
    // script logic, and WebAssembly beside script logic.
    let wasm_bytes: &[u8] = b"\0asm";
    assert!(with(&declarative, &[("stray.js", b"")]).is_err());
    assert!(with(&wasm, &[("logic.wasm", wasm_bytes), ("stray.js", b"")]).is_err());
    assert!(with(&js, &[("logic.js", b""), ("other.js", b"")]).is_err());
    assert!(with(&js, &[("logic.js", b""), ("logic.wasm", wasm_bytes)]).is_err());
}

#[test]
fn content_scripts_are_code_the_manifest_names_and_never_the_logic_module() {
    let with_scripts = |module: &str, scripts: &[&str]| {
        let mut value: serde_json::Value =
            serde_json::from_slice(&manifest_json(Some(module))).unwrap();
        value["capabilities"] = json!({ "required": ["page.scripts"] });
        value["contributes"]["content_scripts"] =
            json!([{ "matches": ["https://example.org/*"], "js": scripts }]);
        serde_json::to_vec(&value).unwrap()
    };
    let check_with = |manifest: &[u8], extra: &[(&str, &[u8])]| {
        let mut files: Vec<(&str, &[u8])> = vec![
            (MANIFEST_PATH, manifest),
            ("icon.png", b"PNG"),
            ("widgets/now.json", b"{}"),
            ("settings.schema.json", b"{}"),
        ];
        files.extend_from_slice(extra);
        check(&files)
    };
    let wasm: &[u8] = b"\0asm";
    let named = with_scripts("logic.wasm", &["scripts/a.js", "scripts/b.js"]);
    let both = [
        ("logic.wasm", wasm),
        ("scripts/a.js", b"1"),
        ("scripts/b.js", b"2"),
    ];
    assert_eq!(check_with(&named, &both), Ok(()));
    // A script the manifest does not name is still refused beside named ones.
    let stray = [
        ("logic.wasm", wasm),
        ("scripts/a.js", b"1"),
        ("scripts/b.js", b"2"),
        ("scripts/c.js", b"3"),
    ];
    assert!(check_with(&named, &stray).is_err());
    // A script logic module named as a content script too would run in pages as well.
    let same = with_scripts("logic.js", &["logic.js"]);
    let err = check_with(&same, &[("logic.js", b"1")]).unwrap_err();
    assert!(
        err.to_string()
            .contains("both the logic module and a content script")
    );
}

#[test]
fn the_icon_is_at_most_256_kib() {
    let manifest = manifest_json(None);
    let at = vec![0u8; MAX_ICON];
    let past = vec![0u8; MAX_ICON + 1];
    for (icon, ok) in [(&at, true), (&past, false)] {
        let files: Vec<(&str, &[u8])> = vec![
            (MANIFEST_PATH, &manifest),
            ("icon.png", icon),
            ("widgets/now.json", b"{}"),
            ("settings.schema.json", b"{}"),
        ];
        assert_eq!(check(&files).is_ok(), ok);
    }
}

#[test]
fn a_rotation_chain_must_be_about_the_manifests_plugin() {
    let manifest = manifest_json(None);
    let chain = |id: &str| {
        Rotation::new(vec![
            Statement::sign(id, &key(9), &key(1).public_key()).unwrap(),
        ])
        .unwrap()
        .to_json()
    };
    for (id, ok) in [("org.example.weather", true), ("org.example.other", false)] {
        let rotation = chain(id);
        let files: Vec<(&str, &[u8])> = vec![
            (MANIFEST_PATH, &manifest),
            ("icon.png", b"PNG"),
            ("widgets/now.json", b"{}"),
            ("settings.schema.json", b"{}"),
            (ROTATION_PATH, &rotation),
        ];
        assert_eq!(check(&files).is_ok(), ok, "{id}");
    }
}

#[test]
fn a_broken_rotation_file_fails_verification() {
    let bytes = sign(
        &write(&[(MANIFEST_PATH, b"{}"), (ROTATION_PATH, b"[]")]).unwrap(),
        &key(1),
    );
    assert!(matches!(bytes, Err(ContainerError::Rotation(_))));
    // Signed by hand so verification itself meets the broken file.
    let raw = raw_signed(
        &[(b"plugin.json", b"{}"), (b"key-rotation.json", b"{")],
        &key(1),
    );
    assert!(matches!(open(&raw), Err(ContainerError::Rotation(_))));
}

#[test]
fn error_messages_are_printable_ascii() {
    let value: Value = json!("\u{202e}");
    let hostile = format!("{}.json", value.as_str().unwrap());
    let bytes = raw_signed(
        &[(b"plugin.json", b"{}"), (hostile.as_bytes(), b"")],
        &key(1),
    );
    for error in [
        read(&bytes).unwrap_err(),
        ContainerError::Digest(quote("\u{1b}[31m.json")),
    ] {
        let text = error.to_string();
        assert!(text.chars().all(|c| (' '..='~').contains(&c)), "{text}");
    }
}
