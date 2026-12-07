use super::*;
use crate::container::{MAX_PACKAGE, PACKAGE_DOMAIN};
use crate::rotation::ROTATION_DOMAIN;
use serde_json::{Value, json};

/// 2026-12-03T10:00:00Z: 2026-01-01 is 1,767,225,600, and December 3 is day 337.
const GENERATED: i64 = 1_796_292_000;
const DAY: i64 = 86_400;

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed(&[n; 32])
}

fn entry_json(id: &str) -> Value {
    json!({
        "id": id,
        "name": "Weather",
        "description": "Current weather for a city you choose.",
        "publisher": "Example Org",
        "key": key(2).public_key().to_hex(),
        "version": "1.2.0",
        "sha256": "ab".repeat(32),
        "size": 412_345
    })
}

/// A valid index signed by `key(1)`, as a JSON tree to change in tests.
fn index_json() -> Value {
    json!({
        "format": 1,
        "name": "Example plugins",
        "key": key(1).public_key().to_hex(),
        "serial": 7,
        "generated": "2026-12-03T10:00:00Z",
        "expires": "2027-03-03T10:00:00Z",
        "plugins": [entry_json("org.example.weather")]
    })
}

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn parse_value(value: &Value) -> Result<Index, IndexError> {
    parse(&bytes(value))
}

fn refused(value: &Value, part: &str) {
    match parse_value(value) {
        Ok(_) => panic!("accepted {value}"),
        Err(e) => assert!(
            e.to_string().contains(part),
            "{e} does not mention {part:?}"
        ),
    }
}

#[test]
fn reads_a_hand_written_index() {
    let index = parse_value(&index_json()).unwrap();
    assert_eq!(index.name, "Example plugins");
    assert_eq!(index.key, key(1).public_key());
    assert_eq!(index.serial, 7);
    assert_eq!(index.generated, GENERATED);
    // 2027-03-03 is 90 days later: 28 days left in December, 31 in January, 28 in
    // February and 3 in March.
    assert_eq!(index.expires, GENERATED + 90 * DAY);
    let entry = &index.plugins[0];
    assert_eq!(entry.id, "org.example.weather");
    assert_eq!(entry.publisher, "Example Org");
    assert_eq!(entry.key, key(2).public_key());
    assert_eq!(entry.version.to_string(), "1.2.0");
    assert_eq!(entry.sha256, [0xab; 32]);
    assert_eq!(entry.size, 412_345);
    assert_eq!(
        entry.package_path(),
        "packages/org.example.weather/org.example.weather-1.2.0.nlplugin"
    );
    assert_eq!(index.entry("org.example.weather"), Some(entry));
    assert_eq!(index.entry("org.example.other"), None);
}

#[test]
fn writes_the_documented_layout_and_reads_it_back() {
    let mut value = index_json();
    value["plugins"] = json!([]);
    let index = parse_value(&value).unwrap();
    let expected = format!(
        "{{\n  \"format\": 1,\n  \"name\": \"Example plugins\",\n  \"key\": \"{}\",\n  \
         \"serial\": 7,\n  \"generated\": \"2026-12-03T10:00:00Z\",\n  \
         \"expires\": \"2027-03-03T10:00:00Z\",\n  \"plugins\": []\n}}\n",
        key(1).public_key().to_hex()
    );
    assert_eq!(String::from_utf8(index.to_json()).unwrap(), expected);

    let full = parse_value(&index_json()).unwrap();
    assert_eq!(parse(&full.to_json()).unwrap(), full);
}

#[test]
fn opens_an_index_signed_by_the_pinned_key() {
    let index = bytes(&index_json());
    let signature = sign(&index, &key(1));
    let pinned = key(1).public_key();
    let opened = open(&index, &signature, Pin::Key(&pinned)).unwrap();
    assert_eq!(opened, parse(&index).unwrap());
}

#[test]
fn opens_an_index_whose_key_has_the_given_fingerprint_in_any_form() {
    let index = bytes(&index_json());
    let signature = sign(&index, &key(1));
    let fingerprint = key(1).public_key().fingerprint();
    let short = fingerprint.to_string();
    let full = fingerprint.full();
    for given in [
        short.clone(),
        full.clone(),
        short.to_lowercase(),
        short.replace('-', ""),
        format!("  {} ", full.replace('-', " ")),
    ] {
        assert!(
            open(&index, &signature, Pin::Fingerprint(&given)).is_ok(),
            "{given}"
        );
    }
}

#[test]
fn refuses_a_fingerprint_that_is_not_the_index_key() {
    let index = bytes(&index_json());
    let signature = sign(&index, &key(1));
    let other = key(3).public_key().fingerprint().to_string();
    let short = key(1).public_key().fingerprint().to_string();
    // A prefix of the short form, or the short form with one more character, is not it.
    for given in [
        other.as_str(),
        "",
        &short[..short.len() - 1],
        &format!("{short}A"),
    ] {
        let e = open(&index, &signature, Pin::Fingerprint(given)).unwrap_err();
        assert!(e.to_string().contains("not the fingerprint given"), "{e}");
    }
}

#[test]
fn refuses_an_index_with_any_byte_changed() {
    let index = bytes(&index_json());
    let signature = sign(&index, &key(1));
    let pinned = key(1).public_key();
    for at in (0..index.len()).step_by(7) {
        let mut changed = index.clone();
        changed[at] ^= 0x01;
        assert!(
            open(&changed, &signature, Pin::Key(&pinned)).is_err(),
            "byte {at}"
        );
    }
    let mut longer = index.clone();
    longer.push(b' ');
    assert!(open(&longer, &signature, Pin::Key(&pinned)).is_err());
}

#[test]
fn refuses_a_signature_with_any_byte_changed_or_of_another_length() {
    let index = bytes(&index_json());
    let signature = sign(&index, &key(1));
    let pinned = key(1).public_key();
    for at in 0..SIGNATURE_LEN {
        let mut changed = signature;
        changed[at] ^= 0x80;
        assert!(
            open(&index, &changed, Pin::Key(&pinned)).is_err(),
            "byte {at}"
        );
    }
    for length in [0, 63, 65, 128] {
        let mut wrong = signature.to_vec();
        wrong.resize(length, 0);
        let e = open(&index, &wrong, Pin::Key(&pinned)).unwrap_err();
        assert!(e.to_string().contains("not 64"), "{e}");
    }
}

#[test]
fn refuses_an_index_signed_by_another_key() {
    let index = bytes(&index_json());
    let pinned = key(1).public_key();
    let e = open(&index, &sign(&index, &key(3)), Pin::Key(&pinned)).unwrap_err();
    assert!(e.to_string().contains("does not verify"), "{e}");
    // Even when the index names the key that signed it.
    let mut value = index_json();
    value["key"] = json!(key(3).public_key().to_hex());
    let index = bytes(&value);
    assert!(open(&index, &sign(&index, &key(3)), Pin::Key(&pinned)).is_err());
}

#[test]
fn refuses_an_index_that_names_another_key_than_the_one_that_signed_it() {
    let mut value = index_json();
    value["key"] = json!(key(3).public_key().to_hex());
    let index = bytes(&value);
    let pinned = key(1).public_key();
    let e = open(&index, &sign(&index, &key(1)), Pin::Key(&pinned)).unwrap_err();
    assert!(e.to_string().contains("names the key"), "{e}");
    // Added by fingerprint: the fingerprint names key 3, which did not sign it.
    let given = key(3).public_key().fingerprint().to_string();
    let e = open(&index, &sign(&index, &key(1)), Pin::Fingerprint(&given)).unwrap_err();
    assert!(e.to_string().contains("does not verify"), "{e}");
}

#[test]
fn refuses_a_valid_signature_of_another_index() {
    let index = bytes(&index_json());
    let mut value = index_json();
    value["serial"] = json!(8);
    let other = sign(&bytes(&value), &key(1));
    let pinned = key(1).public_key();
    assert!(open(&index, &other, Pin::Key(&pinned)).is_err());
}

#[test]
fn refuses_signatures_made_for_packages_or_key_rotations() {
    let index = bytes(&index_json());
    let pinned = key(1).public_key();
    for domain in [PACKAGE_DOMAIN, ROTATION_DOMAIN, b"".as_slice()] {
        let replayed = key(1).sign(domain, &[index.as_slice()]);
        assert!(
            open(&index, &replayed, Pin::Key(&pinned)).is_err(),
            "{domain:?}"
        );
    }
}

#[test]
fn refuses_an_index_over_the_size_limit_before_reading_it() {
    let mut value = index_json();
    value["name"] = json!("x".repeat(MAX_INDEX));
    let index = bytes(&value);
    let pinned = key(1).public_key();
    for e in [
        parse(&index).unwrap_err(),
        open(&index, &sign(&index, &key(1)), Pin::Key(&pinned)).unwrap_err(),
    ] {
        assert!(e.to_string().contains("larger than"), "{e}");
    }
}

#[test]
fn refuses_unknown_duplicate_missing_and_null_fields() {
    let mut unknown = index_json();
    unknown["mirror"] = json!("https://example.org/");
    refused(&unknown, "unknown field");
    let mut unknown_in_entry = index_json();
    unknown_in_entry["plugins"][0]["homepage"] = json!("https://example.org/");
    refused(&unknown_in_entry, "unknown field");

    let text = String::from_utf8(bytes(&index_json())).unwrap();
    let duplicate = text.replacen("\"serial\":7", "\"serial\":7,\"serial\":9", 1);
    assert!(
        parse(duplicate.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("duplicate field")
    );
    let duplicate_in_entry = text.replacen("\"size\":412345", "\"size\":412345,\"size\":1", 1);
    assert!(
        parse(duplicate_in_entry.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("duplicate field")
    );

    for field in [
        "format",
        "name",
        "key",
        "serial",
        "generated",
        "expires",
        "plugins",
    ] {
        let mut missing = index_json();
        missing.as_object_mut().unwrap().remove(field);
        assert!(parse_value(&missing).is_err(), "without {field}");
        let mut null = index_json();
        null[field] = Value::Null;
        assert!(parse_value(&null).is_err(), "{field} null");
    }
    for field in [
        "id",
        "name",
        "description",
        "publisher",
        "key",
        "version",
        "sha256",
        "size",
    ] {
        let mut missing = index_json();
        missing["plugins"][0].as_object_mut().unwrap().remove(field);
        assert!(parse_value(&missing).is_err(), "without plugins[0].{field}");
        let mut null = index_json();
        null["plugins"][0][field] = Value::Null;
        assert!(parse_value(&null).is_err(), "plugins[0].{field} null");
    }
}

#[test]
fn refuses_objects_written_as_arrays_and_other_shapes() {
    let entry: Vec<Value> = entry_json("org.example.weather")
        .as_object()
        .unwrap()
        .values()
        .cloned()
        .collect();
    let mut as_array = index_json();
    as_array["plugins"] = json!([entry]);
    refused(&as_array, "not a JSON object");
    let top: Vec<Value> = index_json()
        .as_object()
        .unwrap()
        .values()
        .cloned()
        .collect();
    refused(&json!(top), "not a JSON object");
    for other in [json!(null), json!("index"), json!(1)] {
        refused(&other, "not a JSON object");
    }
    let mut plugins_object = index_json();
    plugins_object["plugins"] = json!({ "org.example.weather": entry_json("org.example.weather") });
    assert!(parse_value(&plugins_object).is_err());
    assert!(parse(b"").is_err());
    assert!(parse(b"{").is_err());
    assert!(parse(&[0xff, 0xfe]).is_err());
}

#[test]
fn refuses_other_formats() {
    for format in [
        json!(0),
        json!(3),
        json!("1"),
        json!("2"),
        json!(1.5),
        json!(-1),
    ] {
        let mut value = index_json();
        value["format"] = format;
        refused(&value, "format");
    }
}

#[test]
fn checks_the_serial_range() {
    for serial in [
        json!(0),
        json!(MAX_SERIAL + 1),
        json!(-1),
        json!(1.5),
        json!("7"),
    ] {
        let mut value = index_json();
        value["serial"] = serial.clone();
        assert!(parse_value(&value).is_err(), "{serial}");
    }
    let mut highest = index_json();
    highest["serial"] = json!(MAX_SERIAL);
    assert_eq!(parse_value(&highest).unwrap().serial, MAX_SERIAL);
}

#[test]
fn checks_the_lifetime() {
    let with = |generated: &str, expires: &str| {
        let mut value = index_json();
        value["generated"] = json!(generated);
        value["expires"] = json!(expires);
        parse_value(&value)
    };
    // 2026-12-03 plus 180 days is 2027-06-01: 28 + 31 + 28 + 31 + 30 + 31 + 1 days.
    assert!(with("2026-12-03T10:00:00Z", "2027-06-01T10:00:00Z").is_ok());
    let e = with("2026-12-03T10:00:00Z", "2027-06-01T10:00:01Z").unwrap_err();
    assert!(e.to_string().contains("more than 180 days"), "{e}");
    let e = with("2026-12-03T10:00:00Z", "2026-12-03T10:00:00Z").unwrap_err();
    assert!(e.to_string().contains("not after generated"), "{e}");
    assert!(with("2026-12-03T10:00:00Z", "2026-12-02T10:00:00Z").is_err());
    assert!(with("2026-12-03T10:00:00Z", "2026-12-03T10:00:01Z").is_ok());
}

#[test]
fn refuses_bad_text_in_names_descriptions_and_publishers() {
    let cases: &[(&str, &str, usize)] = &[
        ("name", "name", MAX_NAME),
        ("description", "description", MAX_DESCRIPTION),
        ("publisher", "publisher", MAX_PUBLISHER_NAME),
    ];
    for (field, mention, max) in cases {
        for bad in [
            String::new(),
            "x".repeat(max + 1),
            " leading".to_string(),
            "trailing ".to_string(),
            "line\nbreak".to_string(),
            "right\u{202e}left".to_string(),
            "zero\u{200b}width".to_string(),
            // "é" as e and a combining acute: not in Normalization Form C.
            "Me\u{301}te\u{301}o".to_string(),
        ] {
            let mut value = index_json();
            value["plugins"][0][*field] = json!(bad);
            refused(&value, mention);
        }
        let mut longest = index_json();
        longest["plugins"][0][*field] = json!("é".repeat(*max));
        assert!(parse_value(&longest).is_ok(), "{field} of {max} characters");
    }
    for bad in [
        String::new(),
        "x".repeat(MAX_NAME + 1),
        "tab\there".to_string(),
    ] {
        let mut value = index_json();
        value["name"] = json!(bad);
        refused(&value, "name");
    }
}

#[test]
fn refuses_bad_ids_and_repeated_ids() {
    for id in [
        "weather",
        "Org.Example.Weather",
        "org..weather",
        "org.example.weather/",
        "../../etc",
        "org.example.we ather",
        "org.northlight.weather",
        "",
    ] {
        let mut value = index_json();
        value["plugins"][0]["id"] = json!(id);
        refused(&value, "id");
    }
    let mut repeated = index_json();
    repeated["plugins"] = json!([
        entry_json("org.example.weather"),
        entry_json("org.example.notes"),
        entry_json("org.example.weather")
    ]);
    refused(&repeated, "listed more than once");
}

#[test]
fn refuses_bad_keys_digests_versions_and_sizes() {
    let canonical_key = key(2).public_key().to_hex();
    for (field, bad) in [
        ("key", json!(canonical_key.to_uppercase())),
        ("key", json!(&canonical_key[..62])),
        ("key", json!("00".repeat(32))),
        // y = p (2^255 - 19): a second encoding of 0.
        ("key", json!(format!("ed{}7f", "ff".repeat(30)))),
        ("sha256", json!("AB".repeat(32))),
        ("sha256", json!("ab".repeat(31))),
        ("sha256", json!("zz".repeat(32))),
        ("version", json!("1.2")),
        ("version", json!("01.2.0")),
        ("version", json!("1.2.0+build")),
        ("version", json!(" 1.2.0")),
        ("size", json!(0)),
        ("size", json!(MAX_PACKAGE as u64 + 1)),
        ("size", json!(-1)),
    ] {
        let mut value = index_json();
        value["plugins"][0][field] = bad.clone();
        assert!(parse_value(&value).is_err(), "{field} {bad}");
    }
    let mut largest = index_json();
    largest["plugins"][0]["size"] = json!(MAX_PACKAGE);
    assert!(parse_value(&largest).is_ok());
    let mut marketplace_key = index_json();
    marketplace_key["key"] = json!(canonical_key.to_uppercase());
    refused(&marketplace_key, "key");
}

#[test]
fn accepts_pre_release_versions_in_canonical_form_only() {
    let mut value = index_json();
    value["plugins"][0]["version"] = json!("2.0.0-beta.1");
    let entry = parse_value(&value).unwrap().plugins.remove(0);
    assert_eq!(
        entry.package_path(),
        "packages/org.example.weather/org.example.weather-2.0.0-beta.1.nlplugin"
    );
}

#[test]
fn bounds_the_number_of_plugins() {
    let entries = |n: usize| -> Vec<Value> {
        (0..n)
            .map(|i| entry_json(&format!("org.example.p{i}")))
            .collect()
    };
    let mut at_limit = index_json();
    at_limit["plugins"] = json!(entries(MAX_PLUGINS));
    assert_eq!(parse_value(&at_limit).unwrap().plugins.len(), MAX_PLUGINS);
    let mut over = index_json();
    over["plugins"] = json!(entries(MAX_PLUGINS + 1));
    refused(&over, "more than 2000 plugins");
}

#[test]
fn an_index_is_fresh_until_it_expires() {
    let index = parse_value(&index_json()).unwrap();
    let digest = [1; 32];
    assert!(check_fresh(&index, &digest, None, GENERATED).is_ok());
    assert!(check_fresh(&index, &digest, None, index.expires - 1).is_ok());
    let e = check_fresh(&index, &digest, None, index.expires).unwrap_err();
    assert!(
        e.to_string().contains("expired on 2027-03-03T10:00:00Z"),
        "{e}"
    );
}

#[test]
fn refuses_an_older_serial_and_a_reused_one_with_other_contents() {
    let index = parse_value(&index_json()).unwrap();
    let digest = [1; 32];
    let last = |serial, sha256| Accepted { serial, sha256 };
    assert!(check_fresh(&index, &digest, Some(&last(6, [9; 32])), GENERATED).is_ok());
    assert!(check_fresh(&index, &digest, Some(&last(7, digest)), GENERATED).is_ok());
    let e = check_fresh(&index, &digest, Some(&last(7, [9; 32])), GENERATED).unwrap_err();
    assert!(e.to_string().contains("different contents"), "{e}");
    let e = check_fresh(&index, &digest, Some(&last(8, digest)), GENERATED).unwrap_err();
    assert!(e.to_string().contains("older than serial 8"), "{e}");
}

#[test]
fn turns_a_github_repository_page_into_its_raw_file_url() {
    for input in [
        "https://github.com/uqlock/plugins",
        "https://github.com/uqlock/plugins/",
        "https://github.com/uqlock/plugins.git",
        "  https://GitHub.com/uqlock/plugins  ",
        "HTTPS://github.com/uqlock/plugins",
    ] {
        assert_eq!(
            base_url(input).unwrap(),
            "https://raw.githubusercontent.com/uqlock/plugins/HEAD/",
            "{input}"
        );
    }
    for input in [
        "https://github.com/uqlock",
        "https://github.com/uqlock/plugins/tree/main",
        "https://github.com/",
    ] {
        assert!(base_url(input).is_err(), "{input}");
    }
}

#[test]
fn takes_other_https_urls_as_the_base() {
    for (input, base) in [
        (
            "https://raw.githubusercontent.com/example/plugins/main",
            "https://raw.githubusercontent.com/example/plugins/main/",
        ),
        (
            "https://plugins.example.org/",
            "https://plugins.example.org/",
        ),
        (
            "https://Plugins.Example.org/Market",
            "https://plugins.example.org/Market/",
        ),
        ("https://127.0.0.1:8443/m", "https://127.0.0.1:8443/m/"),
        ("https://intranet:8443/", "https://intranet:8443/"),
        ("https://example.org", "https://example.org/"),
    ] {
        assert_eq!(base_url(input).unwrap(), base, "{input}");
    }
    assert_eq!(base_host("https://127.0.0.1:8443/m/"), "127.0.0.1:8443");
    assert_eq!(
        base_host("https://raw.githubusercontent.com/example/plugins/HEAD/"),
        "raw.githubusercontent.com"
    );
}

#[test]
fn refuses_urls_that_are_not_plain_https_bases() {
    for input in [
        "http://example.org/",
        "ftp://example.org/",
        "file:///home/user/marketplace/",
        "example.org/plugins",
        "https://",
        "https:///plugins",
        "https://user@example.org/",
        "https://user:pass@example.org/",
        "https://example.org/?ref=main",
        "https://example.org/#top",
        "https://example.org/a b/",
        "https://exämple.org/",
        "https://example.org/../etc/",
        "https://example.org/./",
        "https://example.org:0/",
        "https://example.org:65536/",
        "https://example.org:/",
        "https://example.org:443x/",
        "https://exa_mple.org/",
        "https://.example.org/",
        "https://[::1]/",
        "https://example.org/\u{202e}/",
        "https://example.org/\t/",
    ] {
        assert!(base_url(input).is_err(), "{input:?}");
    }
    assert!(base_url(&format!("https://example.org/{}", "a".repeat(MAX_BASE_URL))).is_err());
}

#[test]
fn reads_times_in_one_form() {
    assert_eq!(parse_time("1970-01-01T00:00:00Z").unwrap(), 0);
    // 2000-03-01: 30 years of 365 days, 7 leap days (1972 to 1996), then January and
    // February of the leap year 2000 (31 + 29 days): 11,017 days.
    assert_eq!(parse_time("2000-03-01T00:00:00Z").unwrap(), 11_017 * DAY);
    assert_eq!(parse_time("2026-12-03T10:00:00Z").unwrap(), GENERATED);
    // 2024-01-01 is 1,704,067,200; February 29 is 59 days later.
    assert_eq!(
        parse_time("2024-02-29T12:00:00Z").unwrap(),
        1_704_067_200 + 59 * DAY + 12 * 3600
    );
    assert_eq!(parse_time("9999-12-31T23:59:59Z").unwrap(), 253_402_300_799);
    for bad in [
        "2023-02-29T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-12-00T00:00:00Z",
        "2026-12-03T24:00:00Z",
        "2026-12-03T10:60:00Z",
        "2026-12-03T10:00:60Z",
        "2026-12-03t10:00:00Z",
        "2026-12-03T10:00:00z",
        "2026-12-03 10:00:00Z",
        "2026-12-03T10:00:00+00:00",
        "2026-12-03T10:00:00.5Z",
        "2026-12-03T10:00Z",
        " 2026-12-03T10:00:00Z",
        "1969-12-31T23:59:59Z",
        "+026-12-03T10:00:00Z",
        "2026-1２-03T10:00:00Z",
        "",
    ] {
        assert!(parse_time(bad).is_err(), "{bad}");
    }
}

#[test]
fn writes_times_that_read_back() {
    for text in [
        "1970-01-01T00:00:00Z",
        "2000-02-29T23:59:59Z",
        "2026-12-03T10:00:00Z",
        "2100-03-01T00:00:00Z",
        "9999-12-31T23:59:59Z",
    ] {
        assert_eq!(format_time(parse_time(text).unwrap()), text);
    }
    for day in (0..2_900_000).step_by(997) {
        let seconds = day * DAY + 3_723;
        assert_eq!(parse_time(&format_time(seconds)).unwrap(), seconds);
    }
}

// ------------------------------------------------------------------ packages (ADR 0076)

/// A valid format 2 index whose packages are where `packages` says.
fn index_v2(packages: &str) -> Value {
    let mut value = index_json();
    value["format"] = json!(2);
    value["packages"] = json!(packages);
    value
}

fn version(text: &str) -> Version {
    Version::parse(text).unwrap()
}

#[test]
fn a_format_1_index_keeps_its_packages_in_the_tree() {
    assert_eq!(parse_value(&index_json()).unwrap().packages, Packages::Tree);
    let mut with_packages = index_json();
    with_packages["packages"] = json!("tree");
    refused(&with_packages, "packages is set");
}

#[test]
fn a_format_2_index_names_where_its_packages_are() {
    assert_eq!(
        parse_value(&index_v2("tree")).unwrap().packages,
        Packages::Tree
    );
    assert_eq!(
        parse_value(&index_v2("github-releases")).unwrap().packages,
        Packages::GithubReleases
    );
    let mut missing = index_v2("tree");
    missing.as_object_mut().unwrap().remove("packages");
    refused(&missing, "packages is missing");
    let mut null = index_v2("tree");
    null["packages"] = Value::Null;
    refused(&null, "packages is null");
    for bad in [
        json!("Tree"),
        json!("github_releases"),
        json!("releases"),
        json!(""),
        json!(2),
        json!(["tree"]),
    ] {
        let mut value = index_v2("tree");
        value["packages"] = bad.clone();
        assert!(parse_value(&value).is_err(), "{bad}");
    }
}

#[test]
fn writes_releases_as_format_2_and_the_tree_as_format_1() {
    let mut value = index_v2("github-releases");
    value["plugins"] = json!([]);
    let index = parse_value(&value).unwrap();
    let expected = format!(
        "{{\n  \"format\": 2,\n  \"packages\": \"github-releases\",\n  \"name\": \"Example plugins\",\n  \
         \"key\": \"{}\",\n  \"serial\": 7,\n  \"generated\": \"2026-12-03T10:00:00Z\",\n  \
         \"expires\": \"2027-03-03T10:00:00Z\",\n  \"plugins\": []\n}}\n",
        key(1).public_key().to_hex()
    );
    assert_eq!(String::from_utf8(index.to_json()).unwrap(), expected);
    assert_eq!(parse(&index.to_json()).unwrap(), index);

    let tree = parse_value(&index_v2("tree")).unwrap();
    let written: Value = serde_json::from_slice(&tree.to_json()).unwrap();
    assert_eq!(written["format"], json!(1));
    assert!(written.get("packages").is_none());
    assert_eq!(parse(&tree.to_json()).unwrap(), tree);
}

#[test]
fn derives_package_addresses_in_the_tree_and_in_github_releases() {
    let v = version("1.2.0");
    assert_eq!(
        package_url(
            "https://plugins.example.org/market/",
            Packages::Tree,
            "org.example.weather",
            &v
        )
        .unwrap(),
        "https://plugins.example.org/market/packages/org.example.weather/org.example.weather-1.2.0.nlplugin"
    );
    assert_eq!(
        package_url(
            "https://raw.githubusercontent.com/uqlock/registry/HEAD/",
            Packages::GithubReleases,
            "com.uqlock.bangs",
            &version("0.1.0-beta.2")
        )
        .unwrap(),
        "https://github.com/uqlock/registry/releases/download/com.uqlock.bangs-0.1.0-beta.2/com.uqlock.bangs-0.1.0-beta.2.nlplugin"
    );
    assert_eq!(
        release_tag("com.uqlock.bangs", &v),
        "com.uqlock.bangs-1.2.0"
    );
    assert_eq!(
        package_file("com.uqlock.bangs", &v),
        "com.uqlock.bangs-1.2.0.nlplugin"
    );

    let index = parse_value(&index_v2("github-releases")).unwrap();
    assert_eq!(
        index
            .package_url(
                "https://raw.githubusercontent.com/Owner-1/my.repo_x/main/",
                &index.plugins[0]
            )
            .unwrap(),
        "https://github.com/Owner-1/my.repo_x/releases/download/org.example.weather-1.2.0/org.example.weather-1.2.0.nlplugin"
    );
}

#[test]
fn releases_are_refused_unless_the_base_is_a_github_repository_raw_url() {
    let v = version("1.0.0");
    for base in [
        "https://plugins.example.org/",
        "https://raw.githubusercontent.com/",
        "https://raw.githubusercontent.com/uqlock/",
        "https://raw.githubusercontent.com/uqlock/registry/",
        "https://raw.githubusercontent.com/uqlock/registry/HEAD",
        "https://raw.githubusercontent.com/uqlock/registry/HEAD/sub/",
        "https://raw.githubusercontent.com/uqlock//HEAD/",
        "https://raw.githubusercontent.com/../registry/HEAD/",
        "https://raw.githubusercontent.com/uqlock/../HEAD/",
        "https://raw.githubusercontent.com/uqlock/reg%2Fistry/HEAD/",
        "https://raw.githubusercontent.com/%2e%2e/registry/HEAD/",
        "https://raw.githubusercontent.com/./registry/HEAD/",
        "https://raw.githubusercontent.com/uqlock/registry/./",
        "https://raw.githubusercontent.com/uqlock/registry/HEAD/?x=1",
        "https://raw.githubusercontent.com/uqlock/registry/HEAD?/",
        "https://raw.githubusercontent.com/uqlock/registry/HEAD/#a",
        "https://raw.githubusercontent.com/uqlock/registry#/HEAD/",
        "https://raw.githubusercontent.com/uqlock\\registry/HEAD/",
        "https://raw.githubusercontent.com/uq lock/registry/HEAD/",
        "https://user@raw.githubusercontent.com/uqlock/registry/HEAD/",
        "HTTPS://RAW.GITHUBUSERCONTENT.COM/uqlock/registry/HEAD/",
        "https://raw.githubusercontent.com:8443/uqlock/registry/HEAD/",
        "https://raw.githubusercontent.com.evil.example/uqlock/registry/HEAD/",
        "https://evil.example/raw.githubusercontent.com/uqlock/registry/HEAD/",
        "http://raw.githubusercontent.com/uqlock/registry/HEAD/",
        "https://github.com/uqlock/registry/",
    ] {
        assert!(
            package_url(base, Packages::GithubReleases, "org.example.a", &v).is_err(),
            "{base}"
        );
    }
}

const GITHUB: &str =
    "https://github.com/uqlock/registry/releases/download/a-1.0.0/a-1.0.0.nlplugin";

#[test]
fn package_downloads_follow_https_redirects_with_a_host() {
    let asset = "https://release-assets.githubusercontent.com/github-production-release-asset/1/2?sp=r&sig=abc";
    assert_eq!(
        redirect_target(GITHUB, Some(asset), 0, false).unwrap(),
        asset
    );
    assert_eq!(
        redirect_target(asset, Some(GITHUB), MAX_REDIRECTS - 1, false).unwrap(),
        GITHUB
    );
    let long = format!(
        "https://a.example/{}",
        "x".repeat(MAX_LOCATION - "https://a.example/".len())
    );
    assert!(redirect_target(GITHUB, Some(&long), 0, false).is_ok());
}

#[test]
fn package_redirects_are_refused_when_relative_plain_too_many_or_odd() {
    let too_long = format!("https://a.example/{}", "x".repeat(MAX_LOCATION));
    for location in [
        None,
        Some("/releases/download/a"),
        Some("//evil.example/a"),
        Some("release-assets.githubusercontent.com/a"),
        Some("http://release-assets.githubusercontent.com/a"),
        Some("HTTPS://a.example/"),
        Some("ftp://a.example/a"),
        Some("javascript:alert(1)"),
        Some("https://"),
        Some("https:///a"),
        Some("https://user@a.example/a"),
        Some("https://user:pass@a.example/a"),
        Some("https://:pass@a.example/a"),
        Some("https://@a.example/a"),
        Some("https://a.example@evil.example/a"),
        Some("https:\\\\evil.example/a"),
        Some("https:/evil.example/a"),
        Some("https://a.example\tb/"),
        Some("https://a.example/a\tb"),
        Some("https://a.example/a\nb"),
        Some("https://a.example\\@b.example/"),
        Some("https://a.example/a b"),
        Some("https://a.example/\u{e9}"),
        Some("https://a.example/a\r\nSet-Cookie: x"),
        Some(too_long.as_str()),
        Some(""),
    ] {
        assert!(
            redirect_target(GITHUB, location, 0, false).is_err(),
            "{location:?}"
        );
    }
    let next = "https://a.example/a";
    assert!(redirect_target(GITHUB, Some(next), MAX_REDIRECTS, false).is_err());
    let error =
        redirect_target(GITHUB, Some("http://a.example/x?sig=secret"), 0, false).unwrap_err();
    assert!(!error.to_string().contains("secret"), "{error}");
    assert!(!error.to_string().contains("releases/download"), "{error}");
}

#[test]
fn plain_http_redirects_are_followed_only_from_plain_http_when_allowed() {
    let local = "http://127.0.0.1:8080/a";
    let next = "http://127.0.0.1:8080/b";
    assert_eq!(redirect_target(local, Some(next), 0, true).unwrap(), next);
    assert!(redirect_target(local, Some(next), 0, false).is_err());
    assert!(redirect_target(GITHUB, Some(next), 0, true).is_err());
}

#[test]
fn origins_hide_paths_and_queries() {
    assert_eq!(
        origin_of("https://a.example:8443/x?sig=1"),
        "https://a.example:8443"
    );
    assert_eq!(origin_of("https://a.example?sig=1"), "https://a.example");
    assert_eq!(origin_of("no scheme"), "");
}
