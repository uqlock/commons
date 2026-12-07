use super::*;
use serde_json::{Value, json};

/// The catalogs of the design documents (`docs/plugins/permissions.md`, section 2;
/// `events-and-contributions.md`, sections 1.2 and 2), written out by hand. The
/// browser's own vocabulary is tested against real manifests where it is implemented;
/// these tests check the manifest's own rules and that every catalog check is applied.
struct Fixture;

const CAPABILITIES: &[&str] = &[
    "browser.events",
    "notify",
    "clipboard.write",
    "tabs.read",
    "tabs.write",
    "workspaces.read",
    "workspaces.write",
    "net:user",
    "omnibox.keyword",
    "omnibox.suggest",
    "shield.lists",
    "page.rules",
    "page.styles",
    "tabs.origins",
    "tabs.urls",
    "history.read",
    "downloads.read",
    "shield.read",
    "page.redirect",
    "page.read",
    "clipboard.read",
    "automation",
    "credentials.fill",
];

/// High, Critical and Sensitive grades, and the address-bar keyword (typed queries).
const REVEALING: &[&str] = &[
    "omnibox.keyword",
    "omnibox.suggest",
    "tabs.origins",
    "tabs.urls",
    "history.read",
    "downloads.read",
    "shield.read",
    "page.redirect",
    "page.read",
    "clipboard.read",
    "automation",
    "credentials.fill",
];

const EVENT_KINDS: &[&str] = &["window.theme_changed", "tab.created", "tab.closed"];

const CONTEXTS: &[&str] = &["page", "link", "image", "selection", "tab", "sidebar_empty"];

const FACTS: &[&str] = &["always", "true", "false", "link", "selection", "tab.pinned"];

/// The pieces of ADR 0032 a plugin may replace, ordinary and trust.
const PIECES: &[&str] = &["tab_list", "footer", "workspaces", "omnibox", "prompts"];

impl Vocabulary for Fixture {
    fn is_capability(&self, name: &str) -> bool {
        // `test.*` stands for catalog entries of any length.
        CAPABILITIES.contains(&name) || name.starts_with("test.")
    }

    fn reveals_browsing_data(&self, capability: &str) -> bool {
        REVEALING.contains(&capability)
    }

    fn is_event_kind(&self, kind: &str) -> bool {
        EVENT_KINDS.contains(&kind) || kind.starts_with("test.")
    }

    fn is_menu_context(&self, context: &str) -> bool {
        CONTEXTS.contains(&context)
    }

    fn check_when(&self, predicate: &str) -> Result<(), String> {
        for term in predicate.split(['|', '&']) {
            let term = term.trim().trim_start_matches('!');
            if !term.is_empty() && !FACTS.contains(&term) {
                return Err(format!("unknown fact {term}"));
            }
        }
        Ok(())
    }

    fn check_hotkey(&self, chord: &str) -> Result<(), String> {
        if chord == "Ctrl+Alt+Delete" {
            return Err(format!("{chord} is used by the system"));
        }
        if chord.starts_with("Ctrl+Alt+") || chord.starts_with("Ctrl+Shift+") {
            Ok(())
        } else {
            Err(format!("{chord} is not a shortcut plugins may suggest"))
        }
    }

    fn is_piece(&self, name: &str) -> bool {
        // `test.*` stands for catalog entries of any length.
        PIECES.contains(&name) || name.starts_with("test.")
    }
}

/// The example of `docs/plugins/packages.md`, section 1.
fn example() -> Value {
    json!({
      "manifest_version": 1,
      "id": "org.example.weather",
      "name": "Weather",
      "version": "1.2.0",
      "api": 1,
      "description": "Current weather for a city you choose.",
      "publisher": { "name": "Example Org", "url": "https://example.org" },
      "homepage": "https://example.org/weather",
      "icon": "icon.png",
      "logic": { "module": "weather.wasm", "memory_mib": 8 },
      "capabilities": {
        "required": ["net:api.example.org"],
        "optional": ["notify"]
      },
      "scopes": {},
      "events": [{ "kind": "window.theme_changed", "wake": false }],
      "contributes": {
        "commands": [{ "id": "refresh", "title": "Refresh weather" }],
        "widgets": [{ "id": "now", "file": "widgets/now.json" }],
        "data_sources": [{ "id": "current", "file": "sources/current.json" }],
        "menus": [{ "context": "sidebar_empty", "command": "refresh", "title": "Refresh weather", "when": "always" }],
        "hotkeys": [{ "command": "refresh", "suggested": "Ctrl+Alt+W" }],
        "settings": { "schema": "settings.schema.json", "version": 1 }
      },
      "update": { "release_url": "https://example.org/weather/release.json" }
    })
}

/// A manifest with every field and every object present, so that walking it reaches
/// every field the format has.
fn full() -> Value {
    json!({
      "manifest_version": 1,
      "id": "org.example.agent",
      "name": "Agent",
      "version": "1.0.0-rc.1",
      "api": 1,
      "description": "Shops for you.",
      "publisher": { "name": "Example Org", "url": "https://example.org" },
      "homepage": "https://example.org/agent",
      "icon": "icon.png",
      "logic": { "module": "agent.wasm", "memory_mib": 32 },
      "capabilities": {
        "required": ["automation", "net:api.example.org"],
        "optional": ["notify"]
      },
      "scopes": { "automation": { "sites": ["shop.example", "*.shop.example"] } },
      "storage": { "mode": "sealed", "quota_mib": 4 },
      "events": [{ "kind": "tab.created", "wake": true }],
      "replaces": ["tab_list", "omnibox"],
      "contributes": {
        "commands": [{ "id": "run", "title": "Run agent" }],
        "widgets": [{ "id": "status", "file": "widgets/status.json" }],
        "data_sources": [{ "id": "prices", "file": "sources/prices.json" }],
        "menus": [{
          "context": "link", "command": "run", "title": "Buy this",
          "icon": "menu.png", "when": "link", "receives": ["link.url"]
        }],
        "hotkeys": [{ "command": "run", "suggested": "Ctrl+Alt+A" }],
        "settings": { "schema": "settings.json", "version": 2 },
        "themes": [{ "id": "dusk", "file": "themes/dusk.json" }]
      },
      "update": { "release_url": "https://example.org/agent/release.json" }
    })
}

/// The smallest valid manifest: the required fields only.
fn minimal() -> Value {
    json!({
      "manifest_version": 1,
      "id": "org.example.min",
      "name": "Min",
      "version": "0.1.0",
      "api": 1,
      "description": "Nothing.",
      "publisher": { "name": "Me" },
      "icon": "icon.png"
    })
}

fn check(value: &Value) -> Result<Manifest, ManifestError> {
    parse(&serde_json::to_vec(value).unwrap(), &Fixture)
}

fn check_text(text: &str) -> Result<Manifest, ManifestError> {
    parse(text.as_bytes(), &Fixture)
}

/// `value` with the field at JSON pointer `pointer` set to `new`; the field is added
/// when its object does not have it yet.
fn with(value: &Value, pointer: &str, new: Value) -> Value {
    let mut value = value.clone();
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    match value.pointer_mut(parent).unwrap() {
        Value::Object(map) => {
            map.insert(key.to_string(), new);
        }
        Value::Array(list) => list[key.parse::<usize>().unwrap()] = new,
        other => panic!("{parent} is {other}"),
    }
    value
}

/// `value` without the field at `pointer`.
fn without(value: &Value, pointer: &str) -> Value {
    let mut value = value.clone();
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    value
        .pointer_mut(parent)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove(key)
        .unwrap();
    value
}

/// The manifest's name for the field at `pointer`: `/contributes/menus/0/when` is
/// `contributes.menus[0].when`.
fn field_name(pointer: &str) -> String {
    let mut name = String::new();
    for segment in pointer.split('/').skip(1) {
        if segment.bytes().all(|b| b.is_ascii_digit()) {
            name.push_str(&format!("[{segment}]"));
        } else {
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(segment);
        }
    }
    name
}

/// Every JSON pointer in `value`, with the value there.
fn walk(value: &Value) -> Vec<(String, Value)> {
    fn go(pointer: String, value: &Value, out: &mut Vec<(String, Value)>) {
        match value {
            Value::Object(map) => {
                for (k, v) in map {
                    go(format!("{pointer}/{k}"), v, out);
                }
            }
            Value::Array(list) => {
                for (i, v) in list.iter().enumerate() {
                    go(format!("{pointer}/{i}"), v, out);
                }
            }
            _ => {}
        }
        out.push((pointer, value.clone()));
    }
    let mut out = Vec::new();
    go(String::new(), value, &mut out);
    out
}

/// Asserts that `result` is refused for `field`, with a message of printable ASCII.
#[track_caller]
fn refused_at(result: Result<Manifest, ManifestError>, field: &str) -> ManifestError {
    let error = result.expect_err("accepted");
    assert_eq!(error.field(), field, "{error}");
    assert_printable(&error);
    error
}

#[track_caller]
fn assert_printable(error: &ManifestError) {
    let message = error.to_string();
    assert!(
        message.chars().all(|c| (' '..='~').contains(&c)),
        "message with raw text: {message:?}"
    );
}

// ------------------------------------------------------------------ whole manifests

#[test]
fn the_documented_example_parses() {
    let manifest = check(&example()).unwrap();
    assert_eq!(manifest.id, "org.example.weather");
    assert_eq!(manifest.version, Version::parse("1.2.0").unwrap());
    assert_eq!(
        manifest.publisher.url.as_deref(),
        Some("https://example.org")
    );
    assert_eq!(manifest.icon.as_str(), "icon.png");
    assert_eq!(manifest.logic.as_ref().unwrap().memory_mib, 8);
    assert_eq!(
        manifest.required,
        [Capability::Net("api.example.org".to_string())]
    );
    assert_eq!(manifest.optional, [Capability::Named("notify".to_string())]);
    assert_eq!(manifest.automation_sites, None);
    assert_eq!(
        manifest.storage,
        Storage {
            mode: StorageMode::Session,
            quota_mib: DEFAULT_QUOTA_MIB
        }
    );
    assert_eq!(manifest.contributes.menus[0].when, "always");
    assert_eq!(
        manifest.release_url.as_deref(),
        Some("https://example.org/weather/release.json")
    );
}

#[test]
fn every_field_present_parses() {
    let manifest = check(&full()).unwrap();
    assert_eq!(
        manifest.automation_sites,
        Some(Sites::Listed(vec![
            Site::Host("shop.example".to_string()),
            Site::Under("shop.example".to_string()),
        ]))
    );
    assert_eq!(manifest.storage.mode, StorageMode::Sealed);
    assert_eq!(manifest.storage.quota_mib, 4);
    assert_eq!(manifest.contributes.menus[0].receives, ["link.url"]);
    assert_eq!(manifest.replaces, ["tab_list", "omnibox"]);
    assert_eq!(
        manifest.contributes.menus[0]
            .icon
            .as_ref()
            .unwrap()
            .as_str(),
        "menu.png"
    );
}

#[test]
fn optional_fields_take_their_documented_defaults() {
    let manifest = check(&minimal()).unwrap();
    assert_eq!(manifest.logic, None);
    assert!(manifest.required.is_empty() && manifest.optional.is_empty());
    assert_eq!(manifest.storage.mode, StorageMode::Session);
    assert_eq!(manifest.storage.quota_mib, DEFAULT_QUOTA_MIB);
    assert!(manifest.events.is_empty());
    assert!(manifest.replaces.is_empty());
    assert_eq!(manifest.contributes, Contributions::default());
    assert_eq!(manifest.homepage, None);
    assert_eq!(manifest.release_url, None);
    let logic = with(&minimal(), "/logic", json!({ "module": "m.wasm" }));
    assert_eq!(
        check(&logic).unwrap().logic.unwrap().memory_mib,
        DEFAULT_MEMORY_MIB
    );
    let storage = with(&minimal(), "/storage", json!({ "mode": "local" }));
    assert_eq!(
        check(&storage).unwrap().storage.quota_mib,
        DEFAULT_QUOTA_MIB
    );
}

#[test]
fn every_required_field_is_required() {
    for field in [
        "/manifest_version",
        "/id",
        "/name",
        "/version",
        "/api",
        "/description",
        "/publisher",
        "/icon",
        "/publisher/name",
    ] {
        refused_at(check(&without(&minimal(), field)), "");
    }
    for (object, field) in [
        ("/logic", "module"),
        ("/scopes/automation", "sites"),
        ("/storage", "mode"),
        ("/events/0", "kind"),
        ("/events/0", "wake"),
        ("/contributes/commands/0", "id"),
        ("/contributes/commands/0", "title"),
        ("/contributes/widgets/0", "file"),
        ("/contributes/data_sources/0", "id"),
        ("/contributes/menus/0", "context"),
        ("/contributes/menus/0", "command"),
        ("/contributes/menus/0", "title"),
        ("/contributes/menus/0", "when"),
        ("/contributes/hotkeys/0", "command"),
        ("/contributes/hotkeys/0", "suggested"),
        ("/contributes/settings", "schema"),
        ("/contributes/settings", "version"),
        ("/update", "release_url"),
    ] {
        let pointer = format!("{object}/{field}");
        assert!(check(&without(&full(), &pointer)).is_err(), "{pointer}");
    }
}

// ------------------------------------------------------------------ size and encoding

#[test]
fn size_limit_is_64_kib_with_any_padding() {
    let text = serde_json::to_string(&example()).unwrap();
    let at = format!("{text}{}", " ".repeat(MAX_MANIFEST - text.len()));
    assert_eq!(at.len(), MAX_MANIFEST);
    assert!(check_text(&at).is_ok());
    let past = format!("{at} ");
    refused_at(check_text(&past), "");
}

#[test]
fn refuses_what_is_not_one_utf8_json_object() {
    let text = serde_json::to_string(&minimal()).unwrap();
    let mut bom = b"\xEF\xBB\xBF".to_vec();
    bom.extend_from_slice(text.as_bytes());
    let mut latin1 = text.as_bytes().to_vec();
    let at = text.find("Min").unwrap();
    latin1[at] = 0xC9;
    for bytes in [
        bom,
        latin1,
        Vec::new(),
        b"null".to_vec(),
        b"[]".to_vec(),
        b"\"plugin\"".to_vec(),
        format!("{text}{text}").into_bytes(),
        format!("{text} x").into_bytes(),
        text.as_bytes()[..text.len() - 1].to_vec(),
        text.replace("\"Min\"", "\"\\ud800\"").into_bytes(),
        text.replace("\"Min\"", "'Min'").into_bytes(),
        format!("{text}\0").into_bytes(),
    ] {
        let error = parse(&bytes, &Fixture).expect_err("accepted");
        assert_printable(&error);
    }
}

// ------------------------------------------------------------------ shape

#[test]
fn unknown_fields_are_refused_in_every_object() {
    for (pointer, value) in walk(&full()) {
        if value.is_object() {
            let changed = with(&full(), &format!("{pointer}/unexpected"), json!(1));
            refused_at(check(&changed), "");
        }
    }
}

/// `value` as JSON text with the first field of the object at `target` written twice.
fn duplicated(value: &Value, target: &str) -> String {
    fn go(pointer: &str, value: &Value, target: &str, out: &mut String) {
        match value {
            Value::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let key = serde_json::to_string(k).unwrap();
                    if i == 0 && pointer == target {
                        out.push_str(&format!("{key}:{v},"));
                    }
                    out.push_str(&key);
                    out.push(':');
                    go(&format!("{pointer}/{k}"), v, target, out);
                }
                out.push('}');
            }
            Value::Array(list) => {
                out.push('[');
                for (i, v) in list.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    go(&format!("{pointer}/{i}"), v, target, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut out = String::new();
    go("", value, target, &mut out);
    out
}

#[test]
fn duplicate_fields_are_refused_in_every_object() {
    let mut objects = 0;
    for (pointer, value) in walk(&full()) {
        if value.as_object().is_some_and(|m| !m.is_empty()) {
            let text = duplicated(&full(), &pointer);
            assert_ne!(text, serde_json::to_string(&full()).unwrap());
            let error = refused_at(check_text(&text), "");
            assert!(error.to_string().contains("duplicate field"), "{error}");
            objects += 1;
        }
    }
    assert!(objects >= 15, "{objects} objects");
}

#[test]
fn a_repeated_manifest_version_is_refused_before_anything_else() {
    let text = serde_json::to_string(&minimal()).unwrap();
    let text = text.replacen('{', "{\"manifest_version\":2,", 1);
    refused_at(check_text(&text), "");
}

#[test]
fn null_is_refused_for_every_field() {
    for (pointer, _) in walk(&full()) {
        if pointer.is_empty() {
            continue;
        }
        let changed = with(&full(), &pointer, Value::Null);
        assert!(check(&changed).is_err(), "null accepted at {pointer}");
    }
}

#[test]
fn keys_in_another_case_are_unknown_fields() {
    for (pointer, _) in walk(&full()) {
        let Some((parent, key)) = pointer.rsplit_once('/') else {
            continue;
        };
        if key.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let mut first_upper = key.to_string();
        first_upper[..1].make_ascii_uppercase();
        for odd in [key.to_ascii_uppercase(), first_upper] {
            let mut value = full();
            let map = value.pointer_mut(parent).unwrap().as_object_mut().unwrap();
            let moved = map.remove(key).unwrap();
            map.insert(odd.clone(), moved);
            refused_at(check(&value), "");
        }
    }
}

#[test]
fn unknown_field_names_are_escaped_in_the_error() {
    let changed = with(&minimal(), "/\u{202E}evil\u{0}", json!(1));
    let error = refused_at(check(&changed), "");
    assert!(error.to_string().contains("\\u{202e}evil\\u{0}"), "{error}");
}

#[test]
fn integers_must_be_plain_integers_in_range() {
    for (pointer, bad) in [
        ("/manifest_version", json!(1.0)),
        ("/manifest_version", json!("1")),
        ("/manifest_version", json!(-1)),
        ("/manifest_version", json!(true)),
        ("/api", json!(1.0)),
        ("/api", json!("1")),
        ("/api", json!(4_294_967_297u64)),
        ("/api", json!(-1)),
        ("/logic/memory_mib", json!(8.5)),
        ("/logic/memory_mib", json!(1e1)),
        ("/storage/quota_mib", json!(u64::MAX)),
        ("/contributes/settings/version", json!(-1)),
        ("/events/0/wake", json!(1)),
        ("/events/0/wake", json!("true")),
    ] {
        assert!(
            check(&with(&full(), pointer, bad.clone())).is_err(),
            "{pointer} = {bad}"
        );
    }
}

#[test]
fn other_manifest_versions_are_refused_naming_the_supported_one() {
    for version in [0, 2, 3, u32::MAX] {
        let error = refused_at(
            check(&with(&minimal(), "/manifest_version", json!(version))),
            "manifest_version",
        );
        assert!(error.to_string().contains("manifest version 1"), "{error}");
    }
    // A later format is refused for its version, not for fields this crate lacks.
    let future = with(
        &with(&minimal(), "/manifest_version", json!(2)),
        "/new_field",
        json!({}),
    );
    refused_at(check(&future), "manifest_version");
}

#[test]
fn api_versions_outside_the_supported_range_are_refused() {
    for api in [0, *API_VERSIONS.end() + 1, u32::MAX] {
        let error = refused_at(check(&with(&minimal(), "/api", json!(api))), "api");
        assert!(error.to_string().contains("supports 1 to 1"), "{error}");
    }
}

// ------------------------------------------------------------------ hostile strings

#[test]
fn hostile_characters_are_refused_in_every_string_field() {
    let hostile = [
        "\u{0}",
        "\u{7}",
        "\n",
        "\u{1B}[31m",
        "\u{85}",
        "\u{202E}",
        "\u{2067}",
        "\u{200B}",
        "\u{200D}",
        "\u{FEFF}",
        "\u{2028}",
        "\u{E0041}",
    ];
    let mut strings = 0;
    for (pointer, value) in walk(&full()) {
        let Value::String(text) = value else {
            continue;
        };
        strings += 1;
        for bad in hostile {
            for changed in [format!("{text}{bad}"), format!("{bad}{text}")] {
                let result = check(&with(&full(), &pointer, json!(changed)));
                // `storage.mode` is an enumeration that serde refuses before any field
                // check runs.
                let field = if pointer == "/storage/mode" {
                    String::new()
                } else {
                    field_name(&pointer)
                };
                refused_at(result, &field);
            }
        }
    }
    assert!(strings >= 30, "{strings} strings");
}

#[test]
fn very_long_strings_are_refused_in_every_string_field() {
    let long = "a".repeat(60_000);
    for (pointer, value) in walk(&full()) {
        if !value.is_string() {
            continue;
        }
        let result = check(&with(&full(), &pointer, json!(long)));
        let field = if pointer == "/storage/mode" {
            String::new()
        } else {
            field_name(&pointer)
        };
        refused_at(result, &field);
    }
}

/// The fields shown as plain text, with their limits in characters.
const TEXT_FIELDS: &[(&str, usize)] = &[
    ("/name", MAX_NAME),
    ("/description", MAX_DESCRIPTION),
    ("/publisher/name", MAX_PUBLISHER_NAME),
    ("/contributes/commands/0/title", MAX_TITLE),
    ("/contributes/menus/0/title", MAX_TITLE),
];

#[test]
fn text_fields_accept_their_limit_and_refuse_one_more_character() {
    for &(pointer, max) in TEXT_FIELDS {
        let at = "é".repeat(max);
        assert!(
            check(&with(&full(), pointer, json!(at))).is_ok(),
            "{pointer}"
        );
        let past = "é".repeat(max + 1);
        refused_at(
            check(&with(&full(), pointer, json!(past))),
            &field_name(pointer),
        );
        refused_at(
            check(&with(&full(), pointer, json!(""))),
            &field_name(pointer),
        );
    }
}

#[test]
fn text_fields_refuse_text_that_is_not_nfc_or_is_padded() {
    for &(pointer, _) in TEXT_FIELDS {
        for bad in [
            "Me\u{301}te\u{301}o",
            " Weather",
            "Weather ",
            "\t",
            "Wea\u{AD}ther",
        ] {
            refused_at(
                check(&with(&full(), pointer, json!(bad))),
                &field_name(pointer),
            );
        }
        assert!(check(&with(&full(), pointer, json!("M\u{E9}t\u{E9}o"))).is_ok());
    }
}

#[test]
fn every_error_message_is_printable_ascii() {
    // Every refusal above checks this; this one feeds bidi text to a catalog check, whose
    // message the catalog writes.
    let error = refused_at(
        check(&with(
            &full(),
            "/contributes/menus/0/when",
            json!("unknownfact"),
        )),
        "contributes.menus[0].when",
    );
    assert!(error.to_string().contains("unknown fact unknownfact"));
}

// ------------------------------------------------------------------ id and version

#[test]
fn ids_must_be_lowercase_reverse_dns() {
    for id in [
        "",
        "ab",
        "org",
        "a.",
        ".a",
        "a..b",
        "Org.example.weather",
        "org.Example.weather",
        "ORG.EXAMPLE.WEATHER",
        "org.example.weather.",
        "org.-example.weather",
        "org.example-.weather",
        "org.exa_mple.weather",
        "org.example/weather",
        "org.example weather",
        "org.exämple.weather",
        "org.example.weather\u{0}",
        "org.example.\u{202E}rehtaew",
        "оrg.example.weather",
    ] {
        refused_at(check(&with(&minimal(), "/id", json!(id))), "id");
    }
    for id in [
        "a.b",
        "org.example.weather",
        "com.1password.fill",
        "io.x-y.z9",
    ] {
        assert!(check(&with(&minimal(), "/id", json!(id))).is_ok(), "{id}");
    }
}

#[test]
fn id_length_at_and_past_its_bounds() {
    let at = format!("org.{}", "a".repeat(*ID_LEN.end() - 4));
    assert!(check(&with(&minimal(), "/id", json!(at))).is_ok());
    let past = format!("org.{}", "a".repeat(*ID_LEN.end() - 3));
    refused_at(check(&with(&minimal(), "/id", json!(past))), "id");
    assert!(check(&with(&minimal(), "/id", json!("a.b"))).is_ok());
    refused_at(check(&with(&minimal(), "/id", json!("ab"))), "id");
}

#[test]
fn ids_reserved_for_the_browser_are_refused() {
    let mut ids = vec![
        "browser.shield".to_string(),
        "browser.x".to_string(),
        "browserx.example".to_string(),
    ];
    for product in crate::names::PRODUCT_ID_LABELS {
        ids.extend([
            format!("org.{product}.notes"),
            format!("{product}.tools"),
            format!("io.{product}hq.x"),
            format!("com.example.{product}-helper"),
        ]);
    }
    for id in ids {
        let error = refused_at(check(&with(&minimal(), "/id", json!(id))), "id");
        assert!(error.to_string().contains("reserved"), "{error}");
    }
    for id in ["org.browserx.example", "org.example.mybrowser"] {
        assert!(check(&with(&minimal(), "/id", json!(id))).is_ok(), "{id}");
    }
}

#[test]
fn invalid_versions_are_refused() {
    for version in [
        "1",
        "1.2",
        "01.2.0",
        "1.2.0+build",
        "v1.2.0",
        "1.2.0-",
        "2147483648.0.0",
        "1.2.0-rc..1",
        "1.2.0-01",
    ] {
        refused_at(
            check(&with(&minimal(), "/version", json!(version))),
            "version",
        );
    }
    let at = format!("1.0.0-{}", "a".repeat(26));
    assert!(check(&with(&minimal(), "/version", json!(at))).is_ok());
    let past = format!("1.0.0-{}", "a".repeat(27));
    refused_at(check(&with(&minimal(), "/version", json!(past))), "version");
}

// ------------------------------------------------------------------ urls and paths

const URL_FIELDS: &[&str] = &["/publisher/url", "/homepage", "/update/release_url"];

#[test]
fn urls_must_be_https_with_a_public_dns_host() {
    for &pointer in URL_FIELDS {
        for url in [
            "http://example.org/",
            "HTTPS://example.org/",
            "https://user@example.org/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://localhost/",
            "https://example.org:8443/",
            "https://Example.org/",
            "https://bücher.example/",
            "javascript:alert(1)",
            "",
        ] {
            refused_at(
                check(&with(&full(), pointer, json!(url))),
                &field_name(pointer),
            );
        }
    }
}

#[test]
fn url_length_at_and_past_the_limit() {
    for &pointer in URL_FIELDS {
        let base = "https://example.org/";
        let at = format!("{base}{}", "a".repeat(crate::host::MAX_URL - base.len()));
        assert!(
            check(&with(&full(), pointer, json!(at))).is_ok(),
            "{pointer}"
        );
        refused_at(
            check(&with(&full(), pointer, json!(format!("{at}a")))),
            &field_name(pointer),
        );
    }
}

#[test]
fn only_shown_urls_may_have_a_fragment() {
    for pointer in ["/publisher/url", "/homepage"] {
        assert!(check(&with(&full(), pointer, json!("https://example.org/#about"))).is_ok());
    }
    refused_at(
        check(&with(
            &full(),
            "/update/release_url",
            json!("https://example.org/r.json#x"),
        )),
        "update.release_url",
    );
}

/// Every field that names a file, with the extension the file must have.
const PATH_FIELDS: &[(&str, &str)] = &[
    ("/icon", "png"),
    ("/logic/module", "wasm"),
    ("/logic/module", "js"),
    ("/contributes/widgets/0/file", "json"),
    ("/contributes/data_sources/0/file", "json"),
    ("/contributes/menus/0/icon", "png"),
    ("/contributes/settings/schema", "json"),
    ("/contributes/themes/0/file", "json"),
];

#[test]
fn every_path_must_be_a_package_path_of_the_expected_type() {
    for &(pointer, extension) in PATH_FIELDS {
        let field = field_name(pointer);
        for path in [
            format!("/x.{extension}"),
            format!("../x.{extension}"),
            format!("a//x.{extension}"),
            format!("a\\x.{extension}"),
            format!("X.{extension}"),
            format!("x.{}", extension.to_ascii_uppercase()),
            format!("a/b/c/d/x.{extension}"),
            "x.txt".to_string(),
            "x".to_string(),
            "plugin.json".to_string(),
        ] {
            refused_at(check(&with(&full(), pointer, json!(path))), &field);
        }
        let at = format!(
            "{}.{extension}",
            "a".repeat(crate::path::MAX_PATH - 1 - extension.len())
        );
        assert!(
            check(&with(&full(), pointer, json!(at))).is_ok(),
            "{pointer}"
        );
        let past = format!("a{at}");
        refused_at(check(&with(&full(), pointer, json!(past))), &field);
    }
}

#[test]
fn a_json_file_is_named_by_one_contribution_only() {
    let file = "shared.json";
    let pointers = [
        "/contributes/widgets/0/file",
        "/contributes/data_sources/0/file",
        "/contributes/themes/0/file",
        "/contributes/settings/schema",
    ];
    for (i, first) in pointers.iter().enumerate() {
        for second in &pointers[i + 1..] {
            let changed = with(&with(&full(), first, json!(file)), second, json!(file));
            refused_at(check(&changed), &field_name(second));
        }
    }
    // PNG files may be shared: a menu entry may use the plugin's icon.
    assert!(
        check(&with(
            &full(),
            "/contributes/menus/0/icon",
            json!("icon.png")
        ))
        .is_ok()
    );
}

// ------------------------------------------------------------------ logic

#[test]
fn a_logic_module_is_webassembly_or_javascript() {
    for (module, ok) in [
        ("m.wasm", true),
        ("logic/m.js", true),
        ("m.mjs", false),
        ("m.ts", false),
        ("m.json", false),
        ("m.js.txt", false),
    ] {
        let manifest = with(&minimal(), "/logic", json!({ "module": module }));
        assert_eq!(check(&manifest).is_ok(), ok, "{module}");
    }
}

#[test]
fn a_package_of_themes_alone_is_theme_only() {
    let themes = with(
        &minimal(),
        "/contributes",
        json!({ "themes": [{ "id": "dusk", "file": "themes/dusk.json" }] }),
    );
    assert!(check(&themes).unwrap().is_theme_only());
    assert!(!check(&minimal()).unwrap().is_theme_only());
    assert!(!check(&full()).unwrap().is_theme_only());
    // Anything a plugin can do besides themes makes it a plugin.
    for (pointer, value) in [
        ("/logic", json!({ "module": "m.wasm" })),
        ("/capabilities", json!({ "optional": ["tabs.read"] })),
        (
            "/contributes/commands",
            json!([{ "id": "a", "title": "A" }]),
        ),
        (
            "/contributes/widgets",
            json!([{ "id": "a", "file": "a.json" }]),
        ),
        (
            "/contributes/data_sources",
            json!([{ "id": "a", "file": "a.json" }]),
        ),
        (
            "/contributes/settings",
            json!({ "schema": "s.json", "version": 1 }),
        ),
    ] {
        let manifest = check(&with(&themes, pointer, value)).unwrap();
        assert!(!manifest.is_theme_only(), "{pointer}");
    }
}

#[test]
fn memory_limit_at_and_past_its_bounds() {
    for ok in [*MEMORY_MIB.start(), *MEMORY_MIB.end()] {
        let manifest = check(&with(&full(), "/logic/memory_mib", json!(ok))).unwrap();
        assert_eq!(manifest.logic.unwrap().memory_mib, ok);
    }
    for bad in [*MEMORY_MIB.start() - 1, *MEMORY_MIB.end() + 1] {
        refused_at(
            check(&with(&full(), "/logic/memory_mib", json!(bad))),
            "logic.memory_mib",
        );
    }
}

// ------------------------------------------------------------------ capabilities

fn with_capabilities(required: Value, optional: Value) -> Value {
    with(
        &minimal(),
        "/capabilities",
        json!({ "required": required, "optional": optional }),
    )
}

/// `manifest`, which lists capability `name`, with what that capability needs to be
/// listed: the scope of `automation`, and the logic, scope and contributions of filter
/// lists and request rules (`page.redirect` also lists `page.rules`, as optional).
fn with_needs(manifest: Value, name: &str) -> Value {
    let mut manifest = manifest;
    match name {
        AUTOMATION => manifest["scopes"] = json!({ "automation": { "sites": ["*"] } }),
        "omnibox.keyword" => {
            manifest["logic"] = json!({ "module": "l.wasm" });
            manifest["contributes"] = json!({ "omnibox": { "keyword": "wiki" } });
        }
        "omnibox.suggest" => {
            manifest["logic"] = json!({ "module": "l.wasm" });
            manifest["contributes"] = json!({ "omnibox": { "prefix": "=" } });
            let optional = &mut manifest["capabilities"]["optional"];
            if optional.is_null() {
                *optional = json!([]);
            }
            optional
                .as_array_mut()
                .expect("optional capabilities are a list")
                .push(json!("omnibox.keyword"));
        }
        "shield.lists" => {
            manifest["logic"] = json!({ "module": "l.wasm" });
            manifest["contributes"] =
                json!({ "filter_lists": [{ "id": "a", "title": "A", "file": "a.txt" }] });
        }
        "page.styles" => {
            manifest["logic"] = json!({ "module": "l.wasm" });
            manifest["contributes"] =
                json!({ "content_scripts": [{ "matches": ["<all_urls>"], "css": ["a.css"] }] });
        }
        "page.rules" | "page.redirect" => {
            manifest["logic"] = json!({ "module": "l.wasm" });
            manifest["contributes"] = json!({
                "rule_resources": [{ "id": "r", "title": "R", "file": "r.json", "enabled": true }]
            });
            manifest["scopes"] = json!({ "page.rules": { "sites": ["*"] } });
            if name == "page.redirect" {
                manifest["scopes"]["page.redirect"] = json!({ "sites": ["a.example"] });
                let optional = &mut manifest["capabilities"]["optional"];
                if optional.is_null() {
                    *optional = json!([]);
                }
                optional
                    .as_array_mut()
                    .expect("optional capabilities are a list")
                    .push(json!("page.rules"));
            }
        }
        _ => {}
    }
    manifest
}

#[test]
fn every_catalog_capability_is_accepted() {
    for &name in CAPABILITIES {
        let manifest = with_needs(with_capabilities(json!([name]), json!([])), name);
        let parsed = check(&manifest).unwrap();
        assert_eq!(parsed.required, [Capability::Named(name.to_string())]);
    }
}

#[test]
fn unknown_and_oddly_cased_capabilities_are_refused() {
    for name in [
        "Notify",
        "NOTIFY",
        "notify ",
        " notify",
        "notify\u{0}",
        "notify\u{200B}",
        "tabs.Read",
        "tabs",
        "tabs.*",
        "*",
        "",
        "NET:api.example.org",
        "Net:api.example.org",
        "net:User",
        "net:USER",
        "cookies",
        "vault",
    ] {
        refused_at(
            check(&with_capabilities(json!([name]), json!([]))),
            "capabilities.required[0]",
        );
        refused_at(
            check(&with_capabilities(json!([]), json!([name]))),
            "capabilities.optional[0]",
        );
    }
}

#[test]
fn capability_name_length_at_and_past_the_limit() {
    let at = format!("test.{}", "a".repeat(MAX_CAPABILITY_NAME - 5));
    assert!(check(&with_capabilities(json!([at]), json!([]))).is_ok());
    let past = format!("{at}a");
    refused_at(
        check(&with_capabilities(json!([past]), json!([]))),
        "capabilities.required[0]",
    );
}

#[test]
fn net_hosts_must_be_one_lowercase_public_dns_name() {
    for host in [
        "*.example.org",
        "*",
        "api.*.org",
        "127.0.0.1",
        "[::1]",
        "::1",
        "10.0.0.1:443",
        "api.example.org:80",
        "api.example.org:8443",
        "api.example.org:",
        "API.example.org",
        "api.Example.org",
        "bücher.example",
        "api.example.org.",
        "localhost",
        "printer.local",
        "api.example.org/path",
        "user@api.example.org",
        "",
        "example",
    ] {
        refused_at(
            check(&with_capabilities(
                json!([format!("net:{host}")]),
                json!([]),
            )),
            "capabilities.required[0]",
        );
    }
    for host in [
        "api.example.org",
        "xn--bcher-kva.example",
        "a.b.c.example.org",
    ] {
        let parsed = check(&with_capabilities(
            json!([format!("net:{host}")]),
            json!([]),
        ))
        .unwrap();
        assert_eq!(parsed.required, [Capability::Net(host.to_string())]);
    }
}

#[test]
fn net_port_443_is_the_same_capability_as_no_port() {
    let parsed = check(&with_capabilities(
        json!(["net:api.example.org:443"]),
        json!([]),
    ))
    .unwrap();
    assert_eq!(
        parsed.required,
        [Capability::Net("api.example.org".to_string())]
    );
    refused_at(
        check(&with_capabilities(
            json!(["net:api.example.org"]),
            json!(["net:api.example.org:443"]),
        )),
        "capabilities.optional[0]",
    );
}

#[test]
fn net_host_length_at_and_past_the_limit() {
    let label = "a".repeat(63);
    let at = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert!(check(&with_capabilities(json!([format!("net:{at}")]), json!([]))).is_ok());
    let past = format!("{label}.{label}.{label}.{}", "b".repeat(62));
    refused_at(
        check(&with_capabilities(
            json!([format!("net:{past}")]),
            json!([]),
        )),
        "capabilities.required[0]",
    );
}

#[test]
fn net_user_is_a_catalog_capability_not_a_host() {
    let parsed = check(&with_capabilities(json!(["net:user"]), json!([]))).unwrap();
    assert_eq!(parsed.required, [Capability::Named("net:user".to_string())]);
}

#[test]
fn duplicate_capabilities_are_refused_within_and_across_lists() {
    refused_at(
        check(&with_capabilities(json!(["notify", "notify"]), json!([]))),
        "capabilities.required[1]",
    );
    refused_at(
        check(&with_capabilities(
            json!([]),
            json!(["tabs.read", "tabs.read"]),
        )),
        "capabilities.optional[1]",
    );
    refused_at(
        check(&with_capabilities(json!(["notify"]), json!(["notify"]))),
        "capabilities.optional[0]",
    );
}

#[test]
fn capability_count_at_and_past_the_limit() {
    let names: Vec<String> = (0..=MAX_CAPABILITIES)
        .map(|i| format!("test.c{i}"))
        .collect();
    let (required, optional) = names[..MAX_CAPABILITIES].split_at(40);
    assert!(check(&with_capabilities(json!(required), json!(optional))).is_ok());
    let (required, optional) = names.split_at(40);
    refused_at(
        check(&with_capabilities(json!(required), json!(optional))),
        "capabilities",
    );
}

// ------------------------------------------------------------------ scopes

fn with_sites(sites: Value) -> Value {
    with(&full(), "/scopes/automation/sites", sites)
}

#[test]
fn automation_and_its_scope_come_together() {
    let no_scope = with(&full(), "/scopes", json!({}));
    refused_at(check(&no_scope), "scopes.automation");
    let optional_without_scope = with(
        &with_capabilities(json!([]), json!(["automation"])),
        "/scopes",
        json!({}),
    );
    refused_at(check(&optional_without_scope), "scopes.automation");
    let scope_without = with(
        &minimal(),
        "/scopes",
        json!({ "automation": { "sites": ["*"] } }),
    );
    refused_at(check(&scope_without), "scopes.automation");
}

/// A plugin with logic and request rules, with `capabilities` required and `scopes`.
fn with_rules(capabilities: Value, scopes: Value) -> Value {
    let mut manifest = Kind::RuleResources.valid();
    manifest["capabilities"] = json!({ "required": capabilities });
    manifest["scopes"] = scopes;
    manifest
}

#[test]
fn request_rules_and_redirects_come_with_their_scopes() {
    let rules = check(&with_rules(
        json!(["page.rules"]),
        json!({ "page.rules": { "sites": ["news.example", "*.shop.example"] } }),
    ))
    .unwrap();
    assert_eq!(
        rules.rules_sites,
        Some(Sites::Listed(vec![
            Site::Host("news.example".to_string()),
            Site::Under("shop.example".to_string()),
        ]))
    );
    assert_eq!(rules.redirect_sites, None);
    refused_at(
        check(&with_rules(json!(["page.rules"]), json!({}))),
        "scopes.page.rules",
    );
    let redirect = check(&with_rules(
        json!(["page.rules", "page.redirect", "net:links.example"]),
        json!({
            "page.rules": { "sites": ["*"] },
            "page.redirect": { "sites": ["video.example"] }
        }),
    ))
    .unwrap();
    assert_eq!(redirect.rules_sites, Some(Sites::All));
    assert_eq!(
        redirect.redirect_sites,
        Some(Sites::Listed(vec![Site::Host("video.example".to_string())]))
    );
    // Redirects that tell another host where the user is never apply on every site.
    refused_at(
        check(&with_rules(
            json!(["page.rules", "page.redirect"]),
            json!({ "page.rules": { "sites": ["*"] }, "page.redirect": { "sites": ["*"] } }),
        )),
        "scopes.page.redirect.sites",
    );
    refused_at(
        check(&with_rules(
            json!(["page.rules", "page.redirect"]),
            json!({ "page.rules": { "sites": ["*"] } }),
        )),
        "scopes.page.redirect",
    );
    refused_at(
        check(&with_rules(
            json!(["page.rules"]),
            json!({ "page.rules": { "sites": ["*"] }, "page.redirect": { "sites": ["a.example"] } }),
        )),
        "scopes.page.redirect",
    );
    refused_at(
        check(&with_rules(
            json!(["page.rules"]),
            json!({ "page.rules": { "sites": ["Shop.example"] } }),
        )),
        "scopes.page.rules.sites[0]",
    );
    // A scope without its capability is refused, wherever the plugin stands otherwise.
    refused_at(
        check(&with(
            &minimal(),
            "/scopes",
            json!({ "page.rules": { "sites": ["*"] } }),
        )),
        "scopes.page.rules",
    );
}

#[test]
fn a_redirect_capability_needs_the_rules_capability() {
    let mut manifest = with_rules(
        json!(["page.redirect"]),
        json!({ "page.redirect": { "sites": ["a.example"] } }),
    );
    manifest["contributes"] = json!({});
    refused_at(check(&manifest), "capabilities");
}

#[test]
fn lists_and_rules_need_their_capability_and_logic() {
    for kind in [Kind::FilterLists, Kind::RuleResources] {
        let field = format!("contributes.{}", kind.field());
        let valid = kind.valid();
        let mut without_capability = valid.clone();
        without_capability["capabilities"] = json!({ "required": ["notify"] });
        if kind == Kind::RuleResources {
            without_capability.as_object_mut().unwrap().remove("scopes");
        }
        refused_at(check(&without_capability), &field);
        let mut without_contribution = valid.clone();
        without_contribution["contributes"] = json!({});
        refused_at(check(&without_contribution), &field);
        let mut without_logic = valid.clone();
        without_logic.as_object_mut().unwrap().remove("logic");
        refused_at(check(&without_logic), &field);
    }
}

#[test]
fn filter_lists_start_off_and_rule_files_as_declared() {
    let lists = check(&Kind::FilterLists.valid()).unwrap();
    assert!(!lists.contributes.filter_lists[0].enabled);
    // `enabled` belongs to rule files; a filter list that declares it is refused.
    refused_at(
        check(&with(
            &Kind::FilterLists.valid(),
            "/contributes/filter_lists/0/enabled",
            json!(true),
        )),
        "",
    );
    for enabled in [true, false] {
        let rules = check(&with(
            &Kind::RuleResources.valid(),
            "/contributes/rule_resources/0/enabled",
            json!(enabled),
        ))
        .unwrap();
        assert_eq!(rules.contributes.rule_resources[0].enabled, enabled);
    }
    refused_at(
        check(&with(
            &Kind::RuleResources.valid(),
            "/contributes/rule_resources/0/enabled",
            json!("yes"),
        )),
        "",
    );
}

#[test]
fn lists_and_rule_files_are_among_the_files_and_not_theme_only() {
    for kind in [Kind::FilterLists, Kind::RuleResources] {
        let manifest = check(&kind.valid()).unwrap();
        let files: Vec<&str> = manifest.files().iter().map(|f| f.as_str()).collect();
        let expected = match kind {
            Kind::FilterLists => "ads.txt",
            _ => "r.json",
        };
        assert!(files.contains(&expected), "{kind:?}: {files:?}");
        assert!(!manifest.is_theme_only());
    }
    // A rule file is JSON, and a JSON file has one type across contributions.
    let mut shared = Kind::RuleResources.valid();
    shared["contributes"]["themes"] = json!([{ "id": "t", "file": "r.json" }]);
    refused_at(check(&shared), "contributes.rule_resources[0].file");
}

#[test]
fn all_sites_is_a_star_alone() {
    assert_eq!(
        check(&with_sites(json!(["*"]))).unwrap().automation_sites,
        Some(Sites::All)
    );
    refused_at(
        check(&with_sites(json!(["*", "shop.example"]))),
        "scopes.automation.sites",
    );
    refused_at(check(&with_sites(json!([]))), "scopes.automation.sites");
}

#[test]
fn sites_are_hosts_or_star_dot_suffixes() {
    for site in [
        "*.*.example.org",
        "**",
        "*example.org",
        "example.*",
        "Shop.example",
        "https://shop.example",
        "shop.example/path",
        "shop.example:443",
        "127.0.0.1",
        "*.127.0.0.1",
        "localhost",
        "*.local",
        "",
    ] {
        refused_at(
            check(&with_sites(json!([site]))),
            "scopes.automation.sites[0]",
        );
    }
    refused_at(
        check(&with_sites(json!(["shop.example", "shop.example"]))),
        "scopes.automation.sites[1]",
    );
    refused_at(
        check(&with_sites(json!(["*.shop.example", "*.shop.example"]))),
        "scopes.automation.sites[1]",
    );
}

#[test]
fn site_count_at_and_past_the_limit() {
    let sites: Vec<String> = (0..=MAX_SITES).map(|i| format!("s{i}.example")).collect();
    assert!(check(&with_sites(json!(sites[..MAX_SITES]))).is_ok());
    refused_at(check(&with_sites(json!(sites))), "scopes.automation.sites");
}

// ------------------------------------------------------------------ storage

#[test]
fn storage_modes_are_lowercase_names() {
    for (name, mode) in [
        ("session", StorageMode::Session),
        ("local", StorageMode::Local),
        ("sealed", StorageMode::Sealed),
    ] {
        let manifest = with(&minimal(), "/storage", json!({ "mode": name }));
        assert_eq!(check(&manifest).unwrap().storage.mode, mode);
    }
    for name in ["Sealed", "SESSION", "plain", ""] {
        let manifest = with(&minimal(), "/storage", json!({ "mode": name }));
        refused_at(check(&manifest), "");
    }
}

#[test]
fn local_storage_is_refused_with_any_capability_that_reveals_browsing_data() {
    for &name in REVEALING {
        for list in ["required", "optional"] {
            let mut manifest = with(
                &with(&minimal(), "/storage", json!({ "mode": "local" })),
                "/capabilities",
                json!({ list: [name] }),
            );
            manifest = with_needs(manifest, name);
            refused_at(check(&manifest), "storage.mode");
            let sealed = with(&manifest, "/storage/mode", json!("sealed"));
            assert!(check(&sealed).is_ok(), "{name}");
        }
    }
    for &name in CAPABILITIES.iter().filter(|c| !REVEALING.contains(c)) {
        let manifest = with(
            &with(&minimal(), "/storage", json!({ "mode": "local" })),
            "/capabilities",
            json!({ "required": [name, "net:api.example.org"] }),
        );
        let manifest = with_needs(manifest, name);
        assert!(check(&manifest).is_ok(), "{name}");
    }
}

#[test]
fn local_storage_is_refused_with_menu_entries_that_receive_page_data() {
    let manifest = with(
        &with(&full(), "/storage/mode", json!("local")),
        "/capabilities",
        json!({ "required": ["notify"] }),
    );
    let manifest = with(&manifest, "/scopes", json!({}));
    refused_at(check(&manifest), "storage.mode");
    let no_receives = without(&manifest, "/contributes/menus/0/receives");
    assert!(check(&no_receives).is_ok());
}

#[test]
fn quota_at_and_past_its_bounds() {
    for ok in [*QUOTA_MIB.start(), *QUOTA_MIB.end()] {
        let manifest = check(&with(&full(), "/storage/quota_mib", json!(ok))).unwrap();
        assert_eq!(manifest.storage.quota_mib, ok);
    }
    for bad in [*QUOTA_MIB.start() - 1, *QUOTA_MIB.end() + 1] {
        refused_at(
            check(&with(&full(), "/storage/quota_mib", json!(bad))),
            "storage.quota_mib",
        );
    }
}

// ------------------------------------------------------------------ replaced pieces

#[test]
fn replacing_pieces_needs_logic() {
    let manifest = with(&minimal(), "/replaces", json!(["tab_list"]));
    let error = refused_at(check(&manifest), "replaces");
    assert!(error.to_string().contains("needs logic"), "{error}");
    let with_logic = with(&manifest, "/logic", json!({ "module": "m.wasm" }));
    assert_eq!(check(&with_logic).unwrap().replaces, ["tab_list"]);
    // An empty list replaces nothing and needs nothing.
    assert!(
        check(&with(&minimal(), "/replaces", json!([])))
            .unwrap()
            .replaces
            .is_empty()
    );
}

#[test]
fn every_piece_of_the_catalog_may_be_replaced_in_the_order_listed() {
    let manifest = with(&full(), "/replaces", json!(PIECES));
    assert_eq!(check(&manifest).unwrap().replaces, PIECES);
    let reversed: Vec<&str> = PIECES.iter().rev().copied().collect();
    let manifest = with(&full(), "/replaces", json!(reversed));
    assert_eq!(check(&manifest).unwrap().replaces, reversed);
}

#[test]
fn unknown_and_oddly_written_pieces_are_refused() {
    for name in [
        "Tab_list",
        "TAB_LIST",
        "tab-list",
        "tablist",
        "tab_list ",
        " tab_list",
        "tab_list\u{0}",
        "",
        "lock",
        "omnibox.suggestions",
        "*",
        "tab_list,omnibox",
    ] {
        let error = refused_at(
            check(&with(&full(), "/replaces/1", json!(name))),
            "replaces[1]",
        );
        assert!(
            error.to_string().contains("is not a piece"),
            "{name:?}: {error}"
        );
        assert_printable(&error);
    }
    let long = format!("test.{}", "p".repeat(MAX_CAPABILITY_NAME - 5));
    assert!(check(&with(&full(), "/replaces/1", json!(long))).is_ok());
    let past = format!("{long}p");
    refused_at(
        check(&with(&full(), "/replaces/1", json!(past))),
        "replaces[1]",
    );
}

#[test]
fn a_piece_is_listed_once() {
    let manifest = with(
        &full(),
        "/replaces",
        json!(["omnibox", "tab_list", "omnibox"]),
    );
    let error = refused_at(check(&manifest), "replaces[2]");
    assert!(error.to_string().contains("a second time"), "{error}");
}

#[test]
fn replaces_must_be_a_list_of_names() {
    for bad in [
        json!("tab_list"),
        json!({ "tab_list": true }),
        json!([["tab_list"]]),
        json!([{ "piece": "tab_list" }]),
        json!([1]),
        json!([null]),
        json!(true),
    ] {
        let manifest = with(&full(), "/replaces", bad.clone());
        let error = check(&manifest).expect_err("accepted");
        assert_printable(&error);
    }
}

#[test]
fn replaced_piece_count_at_and_past_the_limit() {
    let pieces: Vec<String> = (0..=MAX_REPLACES).map(|i| format!("test.p{i}")).collect();
    let at = with(&full(), "/replaces", json!(pieces[..MAX_REPLACES]));
    assert_eq!(check(&at).unwrap().replaces.len(), MAX_REPLACES);
    refused_at(
        check(&with(&full(), "/replaces", json!(pieces))),
        "replaces",
    );
}

// ------------------------------------------------------------------ events

#[test]
fn events_need_logic() {
    let manifest = with(
        &minimal(),
        "/events",
        json!([{ "kind": "tab.created", "wake": false }]),
    );
    refused_at(check(&manifest), "events");
    let with_logic = with(&manifest, "/logic", json!({ "module": "m.wasm" }));
    assert!(check(&with_logic).is_ok());
}

#[test]
fn event_kinds_come_from_the_catalog() {
    for &kind in EVENT_KINDS {
        assert!(check(&with(&full(), "/events/0/kind", json!(kind))).is_ok());
    }
    for kind in [
        "Tab.created",
        "TAB.CREATED",
        "tab.Created",
        "tab.created ",
        "tab",
        "tab.*",
        "",
        "contribution.hotkey_pressed",
    ] {
        refused_at(
            check(&with(&full(), "/events/0/kind", json!(kind))),
            "events[0].kind",
        );
    }
}

#[test]
fn an_event_kind_is_subscribed_once() {
    let manifest = with(
        &full(),
        "/events",
        json!([{ "kind": "tab.created", "wake": true }, { "kind": "tab.created", "wake": false }]),
    );
    refused_at(check(&manifest), "events[1].kind");
}

#[test]
fn event_count_at_and_past_the_limit() {
    let events: Vec<Value> = (0..=MAX_EVENTS)
        .map(|i| json!({ "kind": format!("test.e{i}"), "wake": false }))
        .collect();
    assert!(check(&with(&full(), "/events", json!(events[..MAX_EVENTS]))).is_ok());
    refused_at(check(&with(&full(), "/events", json!(events))), "events");
}

// ------------------------------------------------------------------ contributions

/// The kinds of contribution a manifest can declare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Commands,
    Widgets,
    DataSources,
    Menus,
    Hotkeys,
    Settings,
    Themes,
    FilterLists,
    RuleResources,
    ContentScripts,
    Omnibox,
}

impl Kind {
    const ALL: [Kind; 11] = [
        Kind::Commands,
        Kind::Widgets,
        Kind::DataSources,
        Kind::Menus,
        Kind::Hotkeys,
        Kind::Settings,
        Kind::Themes,
        Kind::FilterLists,
        Kind::RuleResources,
        Kind::ContentScripts,
        Kind::Omnibox,
    ];

    /// How many contributions of this kind a parsed manifest holds. The destructuring
    /// has no `..`, so a new field of [`Contributions`] fails to compile here until it
    /// has a kind, and through [`Kind::ALL`] valid and invalid cases below.
    fn count(self, contributes: &Contributions) -> usize {
        let Contributions {
            commands,
            widgets,
            data_sources,
            menus,
            hotkeys,
            settings,
            themes,
            filter_lists,
            rule_resources,
            content_scripts,
            omnibox,
        } = contributes;
        match self {
            Kind::Commands => commands.len(),
            Kind::Widgets => widgets.len(),
            Kind::DataSources => data_sources.len(),
            Kind::Menus => menus.len(),
            Kind::Hotkeys => hotkeys.len(),
            Kind::Settings => usize::from(settings.is_some()),
            Kind::Themes => themes.len(),
            Kind::FilterLists => filter_lists.len(),
            Kind::RuleResources => rule_resources.len(),
            Kind::ContentScripts => content_scripts.len(),
            Kind::Omnibox => usize::from(omnibox.is_some()),
        }
    }

    /// The field of `contributes` this kind is declared in.
    fn field(self) -> &'static str {
        match self {
            Kind::Commands => "commands",
            Kind::Widgets => "widgets",
            Kind::DataSources => "data_sources",
            Kind::Menus => "menus",
            Kind::Hotkeys => "hotkeys",
            Kind::Settings => "settings",
            Kind::Themes => "themes",
            Kind::FilterLists => "filter_lists",
            Kind::RuleResources => "rule_resources",
            Kind::ContentScripts => "content_scripts",
            Kind::Omnibox => "omnibox",
        }
    }

    /// The manifest this kind's contributions are added to: the minimal one, with
    /// logic and the capability (and scope) lists and rules need.
    fn base(self) -> Value {
        let mut base = minimal();
        match self {
            Kind::FilterLists => {
                base["logic"] = json!({ "module": "l.wasm" });
                base["capabilities"] = json!({ "required": ["shield.lists"] });
            }
            Kind::RuleResources => {
                base["logic"] = json!({ "module": "l.wasm" });
                base["capabilities"] = json!({ "required": ["page.rules"] });
                base["scopes"] = json!({ "page.rules": { "sites": ["*"] } });
            }
            Kind::ContentScripts => {
                base["logic"] = json!({ "module": "l.wasm" });
                base["capabilities"] = json!({ "required": ["page.styles"] });
            }
            Kind::Omnibox => {
                base["logic"] = json!({ "module": "l.wasm" });
                base["capabilities"] = json!({ "optional": ["omnibox.keyword"] });
            }
            _ => {}
        }
        base
    }

    /// A minimal manifest with one valid contribution of this kind (and the command it
    /// needs, for menus and hotkeys).
    fn valid(self) -> Value {
        let command = json!([{ "id": "go", "title": "Go" }]);
        let contributes = match self {
            Kind::Commands => json!({ "commands": command }),
            Kind::Widgets => json!({ "widgets": [{ "id": "w", "file": "w.json" }] }),
            Kind::DataSources => json!({ "data_sources": [{ "id": "d", "file": "d.json" }] }),
            Kind::Menus => json!({
                "commands": command,
                "menus": [{ "context": "page", "command": "go", "title": "Go", "when": "always" }]
            }),
            Kind::Hotkeys => json!({
                "commands": command,
                "hotkeys": [{ "command": "go", "suggested": "Ctrl+Shift+G" }]
            }),
            Kind::Settings => json!({ "settings": { "schema": "s.json", "version": 1 } }),
            Kind::Themes => json!({ "themes": [{ "id": "t", "file": "t.json" }] }),
            Kind::FilterLists => json!({
                "filter_lists": [{ "id": "ads", "title": "Ads", "file": "ads.txt" }]
            }),
            Kind::RuleResources => json!({
                "rule_resources": [
                    { "id": "r", "title": "Rules", "file": "r.json", "enabled": true }
                ]
            }),
            Kind::ContentScripts => json!({
                "content_scripts": [{ "matches": ["https://*.example.org/*"], "css": ["s.css"] }]
            }),
            Kind::Omnibox => json!({ "omnibox": { "keyword": "wiki-2go" } }),
        };
        with(&self.base(), "/contributes", contributes)
    }

    /// Changes to [`Kind::valid`] that must each be refused, with the field that fails.
    fn invalid(self) -> Vec<(&'static str, Value, &'static str)> {
        match self {
            Kind::Commands => vec![
                (
                    "/contributes/commands/0/id",
                    json!(""),
                    "contributes.commands[0].id",
                ),
                (
                    "/contributes/commands/0/id",
                    json!("Go"),
                    "contributes.commands[0].id",
                ),
                (
                    "/contributes/commands/0/id",
                    json!("g.o"),
                    "contributes.commands[0].id",
                ),
                (
                    "/contributes/commands/0/id",
                    json!("g o"),
                    "contributes.commands[0].id",
                ),
                (
                    "/contributes/commands/0/title",
                    json!(""),
                    "contributes.commands[0].title",
                ),
                (
                    "/contributes/commands/0/title",
                    json!("G\u{202E}o"),
                    "contributes.commands[0].title",
                ),
                (
                    "/contributes/commands/1",
                    json!({ "id": "go", "title": "Again" }),
                    "contributes.commands[1].id",
                ),
            ],
            Kind::Widgets => vec![
                (
                    "/contributes/widgets/0/id",
                    json!("W"),
                    "contributes.widgets[0].id",
                ),
                (
                    "/contributes/widgets/0/file",
                    json!("w.png"),
                    "contributes.widgets[0].file",
                ),
                (
                    "/contributes/widgets/0/file",
                    json!("../w.json"),
                    "contributes.widgets[0].file",
                ),
                (
                    "/contributes/widgets/1",
                    json!({ "id": "w", "file": "x.json" }),
                    "contributes.widgets[1].id",
                ),
                (
                    "/contributes/widgets/1",
                    json!({ "id": "x", "file": "w.json" }),
                    "contributes.widgets[1].file",
                ),
            ],
            Kind::DataSources => vec![
                (
                    "/contributes/data_sources/0/id",
                    json!(""),
                    "contributes.data_sources[0].id",
                ),
                (
                    "/contributes/data_sources/0/file",
                    json!("d.wasm"),
                    "contributes.data_sources[0].file",
                ),
                (
                    "/contributes/data_sources/1",
                    json!({ "id": "d", "file": "e.json" }),
                    "contributes.data_sources[1].id",
                ),
            ],
            Kind::Menus => vec![
                (
                    "/contributes/menus/0/context",
                    json!("Page"),
                    "contributes.menus[0].context",
                ),
                (
                    "/contributes/menus/0/context",
                    json!("developer"),
                    "contributes.menus[0].context",
                ),
                (
                    "/contributes/menus/0/context",
                    json!("sidebar"),
                    "contributes.menus[0].context",
                ),
                (
                    "/contributes/menus/0/command",
                    json!("other"),
                    "contributes.menus[0].command",
                ),
                (
                    "/contributes/menus/0/command",
                    json!("Go"),
                    "contributes.menus[0].command",
                ),
                (
                    "/contributes/menus/0/title",
                    json!(""),
                    "contributes.menus[0].title",
                ),
                (
                    "/contributes/menus/0/icon",
                    json!("go.json"),
                    "contributes.menus[0].icon",
                ),
                (
                    "/contributes/menus/0/when",
                    json!("cookies"),
                    "contributes.menus[0].when",
                ),
                (
                    "/contributes/menus/0/when",
                    json!("link\u{0}"),
                    "contributes.menus[0].when",
                ),
                (
                    "/contributes/menus/0/when",
                    json!("lïnk"),
                    "contributes.menus[0].when",
                ),
                (
                    "/contributes/menus/0/receives",
                    json!(["cookies"]),
                    "contributes.menus[0].receives[0]",
                ),
                (
                    "/contributes/menus/0/receives",
                    json!(["Link.url"]),
                    "contributes.menus[0].receives[0]",
                ),
                (
                    "/contributes/menus/0/receives",
                    json!(["page.url", "page.url"]),
                    "contributes.menus[0].receives[1]",
                ),
                (
                    "/contributes/menus/1",
                    json!({ "context": "page", "command": "go", "title": "Again", "when": "true" }),
                    "contributes.menus[1]",
                ),
            ],
            Kind::Hotkeys => vec![
                (
                    "/contributes/hotkeys/0/command",
                    json!("other"),
                    "contributes.hotkeys[0].command",
                ),
                (
                    "/contributes/hotkeys/0/suggested",
                    json!("L"),
                    "contributes.hotkeys[0].suggested",
                ),
                (
                    "/contributes/hotkeys/0/suggested",
                    json!("Ctrl+Alt+Delete"),
                    "contributes.hotkeys[0].suggested",
                ),
                (
                    "/contributes/hotkeys/0/suggested",
                    json!("Ctrl+Alt+\u{202E}"),
                    "contributes.hotkeys[0].suggested",
                ),
                (
                    "/contributes/hotkeys/1",
                    json!({ "command": "go", "suggested": "Ctrl+Shift+H" }),
                    "contributes.hotkeys[1].command",
                ),
            ],
            Kind::Settings => vec![
                (
                    "/contributes/settings/schema",
                    json!("s.png"),
                    "contributes.settings.schema",
                ),
                (
                    "/contributes/settings/schema",
                    json!("/s.json"),
                    "contributes.settings.schema",
                ),
                (
                    "/contributes/settings/version",
                    json!(0),
                    "contributes.settings.version",
                ),
            ],
            Kind::Themes => vec![
                (
                    "/contributes/themes/0/id",
                    json!("T"),
                    "contributes.themes[0].id",
                ),
                (
                    "/contributes/themes/0/file",
                    json!("t.wasm"),
                    "contributes.themes[0].file",
                ),
                (
                    "/contributes/themes/1",
                    json!({ "id": "t", "file": "u.json" }),
                    "contributes.themes[1].id",
                ),
                (
                    "/contributes/themes/1",
                    json!({ "id": "u", "file": "t.json" }),
                    "contributes.themes[1].file",
                ),
            ],
            Kind::FilterLists => vec![
                (
                    "/contributes/filter_lists/0/id",
                    json!("Ads"),
                    "contributes.filter_lists[0].id",
                ),
                (
                    "/contributes/filter_lists/0/title",
                    json!(""),
                    "contributes.filter_lists[0].title",
                ),
                (
                    "/contributes/filter_lists/0/title",
                    json!("A\u{202E}ds"),
                    "contributes.filter_lists[0].title",
                ),
                (
                    "/contributes/filter_lists/0/file",
                    json!("ads.json"),
                    "contributes.filter_lists[0].file",
                ),
                (
                    "/contributes/filter_lists/0/file",
                    json!("../ads.txt"),
                    "contributes.filter_lists[0].file",
                ),
                (
                    "/contributes/filter_lists/1",
                    json!({ "id": "ads", "title": "Again", "file": "b.txt" }),
                    "contributes.filter_lists[1].id",
                ),
                (
                    "/contributes/filter_lists/1",
                    json!({ "id": "b", "title": "Again", "file": "ads.txt" }),
                    "contributes.filter_lists[1].file",
                ),
            ],
            Kind::RuleResources => vec![
                (
                    "/contributes/rule_resources/0/id",
                    json!("r 1"),
                    "contributes.rule_resources[0].id",
                ),
                (
                    "/contributes/rule_resources/0/title",
                    json!(""),
                    "contributes.rule_resources[0].title",
                ),
                (
                    "/contributes/rule_resources/0/file",
                    json!("r.txt"),
                    "contributes.rule_resources[0].file",
                ),
                (
                    "/contributes/rule_resources/1",
                    json!({ "id": "r", "title": "Again", "file": "s.json", "enabled": false }),
                    "contributes.rule_resources[1].id",
                ),
                (
                    "/contributes/rule_resources/1",
                    json!({ "id": "s", "title": "Again", "file": "r.json", "enabled": false }),
                    "contributes.rule_resources[1].file",
                ),
            ],
            Kind::ContentScripts => vec![
                (
                    "/contributes/content_scripts/0/matches",
                    json!([]),
                    "contributes.content_scripts[0].matches",
                ),
                (
                    "/contributes/content_scripts/0/matches/0",
                    json!("HTTPS://example.org/*"),
                    "contributes.content_scripts[0].matches[0]",
                ),
                (
                    "/contributes/content_scripts/0/matches/0",
                    json!("file:///*"),
                    "contributes.content_scripts[0].matches[0]",
                ),
                (
                    "/contributes/content_scripts/0/matches/1",
                    json!("https://*.example.org/*"),
                    "contributes.content_scripts[0].matches[1]",
                ),
                (
                    "/contributes/content_scripts/0/exclude_matches",
                    json!(["https://*.com/*"]),
                    "contributes.content_scripts[0].exclude_matches[0]",
                ),
                (
                    "/contributes/content_scripts/0/css/0",
                    json!("s.txt"),
                    "contributes.content_scripts[0].css[0]",
                ),
                (
                    "/contributes/content_scripts/0/css/1",
                    json!("s.css"),
                    "contributes.content_scripts[0].css[1]",
                ),
                (
                    "/contributes/content_scripts/0/css",
                    json!([]),
                    "contributes.content_scripts[0]",
                ),
                (
                    "/contributes/content_scripts/0/run_at",
                    json!("document_start"),
                    "contributes.content_scripts[0]",
                ),
                (
                    "/contributes/content_scripts/0/world",
                    json!("ISOLATED"),
                    "contributes.content_scripts[0]",
                ),
            ],
            Kind::Omnibox => {
                let keyword = "/contributes/omnibox/keyword";
                let field = "contributes.omnibox.keyword";
                let mut cases: Vec<(&'static str, Value, &'static str)> = [
                    "",
                    "Wiki",
                    "WIKI",
                    "wiki ",
                    " wiki",
                    "wi ki",
                    "wi\tki",
                    "wiki\u{0}",
                    "-wiki",
                    "wiki-",
                    ".wiki",
                    "wiki.",
                    "wi_ki",
                    "wi/ki",
                    "wi.ki",
                    "example.org",
                    "w\u{0456}ki",
                    "\u{FF57}iki",
                    "wiki\u{200B}",
                ]
                .into_iter()
                .map(|bad| (keyword, json!(bad), field))
                .collect();
                cases.push((keyword, json!("a".repeat(MAX_KEYWORD + 1)), field));
                cases
            }
        }
    }
}

/// `value` with `new` at `pointer`, appending to the array when `pointer` names the
/// element one past its end.
fn with_appended(value: &Value, pointer: &str, new: Value) -> Value {
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    if let (Some(Value::Array(list)), Ok(index)) = (value.pointer(parent), key.parse::<usize>())
        && index == list.len()
    {
        let mut value = value.clone();
        value
            .pointer_mut(parent)
            .unwrap()
            .as_array_mut()
            .unwrap()
            .push(new);
        return value;
    }
    with(value, pointer, new)
}

#[test]
fn content_scripts_need_the_capability_of_what_they_hold() {
    let base = Kind::ContentScripts.valid();
    // Scripts need page.scripts, and the page's own world page.scripts.main, which this
    // vocabulary does not have: both are refused at the entries.
    let js = with(
        &base,
        "/contributes/content_scripts/0",
        json!({ "matches": ["<all_urls>"], "css": ["s.css"], "js": ["s.js"] }),
    );
    assert_eq!(
        check(&js).unwrap_err().field(),
        "contributes.content_scripts"
    );
    let main = with(
        &base,
        "/contributes/content_scripts/0",
        json!({ "matches": ["<all_urls>"], "js": ["s.js"], "world": "MAIN" }),
    );
    assert_eq!(
        check(&main).unwrap_err().field(),
        "contributes.content_scripts"
    );
    for (field, value) in [
        ("run_at", json!("document_begin")),
        ("world", json!("main")),
    ] {
        let entry = json!({ "matches": ["<all_urls>"], "js": ["s.js"], field: value });
        let manifest = with(&base, "/contributes/content_scripts/0", entry);
        assert_eq!(
            check(&manifest).unwrap_err().field(),
            format!("contributes.content_scripts[0].{field}")
        );
    }
    // page.styles without a style sheet, and a style sheet without logic.
    let empty = with(&base, "/contributes", json!({}));
    assert_eq!(
        check(&empty).unwrap_err().field(),
        "contributes.content_scripts"
    );
    let mut no_logic = base.clone();
    no_logic.as_object_mut().unwrap().remove("logic");
    assert_eq!(
        check(&no_logic).unwrap_err().field(),
        "contributes.content_scripts"
    );
    // Parsed as written, with Chrome's defaults.
    let manifest = check(&base).unwrap();
    let script = &manifest.contributes.content_scripts[0];
    assert_eq!(script.matches[0].as_str(), "https://*.example.org/*");
    assert_eq!(script.run_at, RunAt::DocumentIdle);
    assert_eq!(script.world, World::Isolated);
    assert!(!script.all_frames);
    assert!(manifest.files().iter().any(|f| f.as_str() == "s.css"));
    assert!(script.applies_to("https://www.example.org/a"));
    assert!(!script.applies_to("https://example.com/"));
}

#[test]
fn every_contribution_kind_has_a_valid_example() {
    for kind in Kind::ALL {
        let manifest = check(&kind.valid()).unwrap_or_else(|e| panic!("{kind:?}: {e}"));
        assert_eq!(kind.count(&manifest.contributes), 1, "{kind:?}");
    }
}

#[test]
fn every_contribution_kind_refuses_its_invalid_examples() {
    for kind in Kind::ALL {
        let cases = kind.invalid();
        assert!(!cases.is_empty(), "{kind:?}");
        for (pointer, bad, field) in cases {
            assert!(field.starts_with(&format!("contributes.{}", kind.field())));
            let manifest = with_appended(&kind.valid(), pointer, bad.clone());
            let error = check(&manifest).expect_err(&format!("{kind:?}: {pointer} = {bad}"));
            assert_eq!(error.field(), field, "{kind:?}: {error}");
            assert_printable(&error);
        }
    }
}

#[test]
fn every_contribution_kind_refuses_unknown_and_null_fields() {
    for kind in Kind::ALL {
        let valid = kind.valid();
        let pointer = match kind {
            Kind::Settings => "/contributes/settings".to_string(),
            Kind::Omnibox => "/contributes/omnibox".to_string(),
            _ => format!("/contributes/{}/0", kind.field()),
        };
        refused_at(
            check(&with(&valid, &format!("{pointer}/extra"), json!(1))),
            "",
        );
        refused_at(
            check(&with(
                &valid,
                &format!("/contributes/{}", kind.field()),
                Value::Null,
            )),
            "",
        );
    }
}

/// A manifest with `count` contributions of `kind`, each valid on its own.
fn many(kind: Kind, count: usize) -> Value {
    let commands: Vec<Value> = (0..count.max(1))
        .map(|i| json!({ "id": format!("c{i}"), "title": "Go" }))
        .collect();
    let list: Vec<Value> = (0..count)
        .map(|i| match kind {
            Kind::Commands => commands[i].clone(),
            Kind::Widgets | Kind::DataSources | Kind::Themes => {
                json!({ "id": format!("x{i}"), "file": format!("{}/{i}.json", kind.field()) })
            }
            Kind::Menus => json!({
                "context": "page", "command": format!("c{i}"), "title": "Go", "when": "always"
            }),
            Kind::Hotkeys => {
                json!({ "command": format!("c{i}"), "suggested": format!("Ctrl+Alt+K{i}") })
            }
            Kind::FilterLists => {
                json!({ "id": format!("x{i}"), "title": "List", "file": format!("lists/{i}.txt") })
            }
            Kind::RuleResources => json!({
                "id": format!("x{i}"), "title": "Rules", "file": format!("rules/{i}.json"),
                "enabled": false
            }),
            Kind::ContentScripts => json!({
                "matches": [format!("https://s{i}.example.org/*")], "css": ["s.css"]
            }),
            Kind::Settings | Kind::Omnibox => unreachable!(),
        })
        .collect();
    let mut contributes = json!({ "commands": commands });
    contributes[kind.field()] = json!(list);
    with(&kind.base(), "/contributes", contributes)
}

#[test]
fn every_contribution_list_has_its_limit() {
    for kind in Kind::ALL {
        let max = match kind {
            Kind::Commands => MAX_COMMANDS,
            Kind::Widgets => MAX_WIDGETS,
            Kind::DataSources => MAX_DATA_SOURCES,
            Kind::Themes => MAX_THEMES,
            Kind::Menus => MAX_MENUS,
            Kind::Hotkeys => MAX_HOTKEYS,
            Kind::FilterLists => MAX_FILTER_LISTS,
            Kind::RuleResources => MAX_RULE_RESOURCES,
            Kind::ContentScripts => MAX_CONTENT_SCRIPTS,
            // One settings schema and one keyword per plugin: objects, not lists.
            Kind::Settings | Kind::Omnibox => continue,
        };
        let manifest = check(&many(kind, max)).unwrap_or_else(|e| panic!("{kind:?}: {e}"));
        assert_eq!(kind.count(&manifest.contributes), max);
        let past = many(kind, max + 1);
        let error = check(&past).expect_err("accepted");
        let list = format!("contributes.{}", kind.field());
        // One command more than the limit also makes the command list too long.
        assert!(
            error.field() == list || error.field() == "contributes.commands",
            "{kind:?}: {error}"
        );
    }
}

#[test]
fn contribution_id_length_at_and_past_the_limit() {
    let at = "a".repeat(MAX_CONTRIBUTION_ID);
    for (kind, pointer) in [
        (Kind::Commands, "/contributes/commands/0/id"),
        (Kind::Widgets, "/contributes/widgets/0/id"),
        (Kind::DataSources, "/contributes/data_sources/0/id"),
    ] {
        assert!(check(&with(&kind.valid(), pointer, json!(at))).is_ok());
        refused_at(
            check(&with(&kind.valid(), pointer, json!(format!("{at}a")))),
            &field_name(pointer),
        );
    }
}

#[test]
fn predicate_and_hotkey_text_at_and_past_their_limits() {
    let when = format!("link{}", " ".repeat(MAX_PREDICATE - 4));
    let menus = Kind::Menus.valid();
    assert!(check(&with(&menus, "/contributes/menus/0/when", json!(when))).is_ok());
    refused_at(
        check(&with(
            &menus,
            "/contributes/menus/0/when",
            json!(format!("{when} ")),
        )),
        "contributes.menus[0].when",
    );
    let chord = format!("Ctrl+Alt+{}", "K".repeat(MAX_CHORD - 9));
    let hotkeys = Kind::Hotkeys.valid();
    assert!(
        check(&with(
            &hotkeys,
            "/contributes/hotkeys/0/suggested",
            json!(chord)
        ))
        .is_ok()
    );
    refused_at(
        check(&with(
            &hotkeys,
            "/contributes/hotkeys/0/suggested",
            json!(format!("{chord}K")),
        )),
        "contributes.hotkeys[0].suggested",
    );
}

#[test]
fn every_menu_field_can_be_received_and_the_same_chord_only_once() {
    let menus = Kind::Menus.valid();
    let all = with(&menus, "/contributes/menus/0/receives", json!(MENU_FIELDS));
    assert_eq!(
        check(&all).unwrap().contributes.menus[0].receives,
        MENU_FIELDS
    );
    let mut lists = Kind::Hotkeys.valid();
    lists["contributes"]["commands"] = json!([
        { "id": "go", "title": "Go" }, { "id": "other", "title": "Other" }
    ]);
    lists["contributes"]["hotkeys"] = json!([
        { "command": "go", "suggested": "Ctrl+Shift+G" },
        { "command": "other", "suggested": "Ctrl+Shift+G" }
    ]);
    refused_at(check(&lists), "contributes.hotkeys[1].suggested");
}

#[test]
fn objects_written_as_arrays_are_refused() {
    // serde's derived structs also read a sequence of their fields in order, which
    // would be a second encoding of every object.
    let mut objects = 0;
    for (pointer, value) in walk(&full()) {
        let Value::Object(map) = &value else {
            continue;
        };
        let values: Vec<Value> = map.values().cloned().collect();
        let changed = if pointer.is_empty() {
            json!(values)
        } else {
            with(&full(), &pointer, json!(values))
        };
        refused_at(check(&changed), "");
        objects += 1;
    }
    assert!(objects >= 15, "{objects} objects");
    for (pointer, value) in [
        ("/publisher", json!(["Me"])),
        ("/logic", json!(["m.wasm"])),
        ("/storage", json!(["sealed"])),
        ("/contributes", json!({ "commands": [["go", "Go"]] })),
        ("/capabilities", json!([["notify"]])),
    ] {
        refused_at(check(&with(&minimal(), pointer, value)), "");
    }
}

#[test]
fn the_logic_module_is_one_wasm_or_one_js_file() {
    for module in ["m.wasm", "m.js", "logic/widgets.bundle.js", "a.wasm.js"] {
        let manifest = check(&with(&minimal(), "/logic", json!({ "module": module }))).unwrap();
        assert_eq!(manifest.logic.unwrap().module.as_str(), module);
    }
    for module in [
        "m.mjs",
        "m.cjs",
        "m.ts",
        "m.jsx",
        "m.JS",
        "m.Wasm",
        ".js",
        "logic/.js",
        "m.js/",
        "../m.js",
        "/m.js",
        "m.js\u{0}",
        "m\u{202E}sj.js",
        "m.js.txt",
        "m.wat",
        "plugin.json",
    ] {
        refused_at(
            check(&with(&minimal(), "/logic", json!({ "module": module }))),
            "logic.module",
        );
    }
    let error = check(&with(&minimal(), "/logic", json!({ "module": "m.ts" }))).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("neither a .wasm nor a .js module"),
        "{error}"
    );
}

// ------------------------------------------------------------------ address-bar prefixes

/// A plugin with logic and `omnibox.keyword` whose `contributes.omnibox` is `omnibox`.
fn omnibox_plugin(omnibox: Value) -> Value {
    let manifest = with(&minimal(), "/logic", json!({ "module": "l.wasm" }));
    let manifest = with(
        &manifest,
        "/capabilities",
        json!({ "required": ["omnibox.keyword"] }),
    );
    with(&manifest, "/contributes", json!({ "omnibox": omnibox }))
}

#[test]
fn an_omnibox_prefix_is_one_of_six_characters() {
    for (prefix, expected) in [
        ("!", '!'),
        ("=", '='),
        (">", '>'),
        ("#", '#'),
        (";", ';'),
        ("~", '~'),
    ] {
        let manifest = check(&omnibox_plugin(json!({ "prefix": prefix }))).unwrap();
        let omnibox = manifest.contributes.omnibox.unwrap();
        assert_eq!(omnibox.prefix, Some(expected));
        assert_eq!(omnibox.keyword, None);
    }
    for bad in [
        "",
        "!!",
        "! ",
        " !",
        "/",
        ".",
        ":",
        "?",
        "@",
        "a",
        "1",
        "-",
        "\u{FF01}",
        "\u{01C3}",
        "=\u{0}",
        "\u{200B}!",
        "!\u{FE0F}",
    ] {
        refused_at(
            check(&omnibox_plugin(json!({ "prefix": bad }))),
            "contributes.omnibox.prefix",
        );
    }
    refused_at(check(&omnibox_plugin(json!({ "prefix": 33 }))), "");
}

#[test]
fn an_omnibox_contribution_names_a_keyword_a_prefix_or_both() {
    let both = check(&omnibox_plugin(json!({ "keyword": "calc", "prefix": "=" }))).unwrap();
    let omnibox = both.contributes.omnibox.unwrap();
    assert_eq!(omnibox.keyword.as_deref(), Some("calc"));
    assert_eq!(omnibox.prefix, Some('='));
    let keyword = check(&omnibox_plugin(json!({ "keyword": "calc" }))).unwrap();
    assert_eq!(keyword.contributes.omnibox.unwrap().prefix, None);
    refused_at(check(&omnibox_plugin(json!({}))), "contributes.omnibox");
    refused_at(
        check(&omnibox_plugin(json!({ "keyword": null, "prefix": null }))),
        "contributes.omnibox",
    );
    refused_at(
        check(&omnibox_plugin(json!({ "prefix": "=", "match": "math" }))),
        "",
    );
}

#[test]
fn a_prefix_still_needs_omnibox_keyword() {
    let manifest = with(
        &omnibox_plugin(json!({ "prefix": "!" })),
        "/capabilities",
        json!({ "required": ["notify"] }),
    );
    refused_at(check(&manifest), "contributes.omnibox");
}

#[test]
fn omnibox_suggest_needs_a_keyword_or_prefix_as_well() {
    for capabilities in [
        json!({ "required": ["omnibox.keyword", "omnibox.suggest"] }),
        json!({ "required": ["omnibox.keyword"], "optional": ["omnibox.suggest"] }),
        json!({ "optional": ["omnibox.keyword", "omnibox.suggest"] }),
    ] {
        let manifest = with(
            &omnibox_plugin(json!({ "prefix": "=" })),
            "/capabilities",
            capabilities.clone(),
        );
        assert!(check(&manifest).is_ok(), "{capabilities}");
        refused_at(
            check(&without(&manifest, "/contributes")),
            "contributes.omnibox",
        );
    }
    // Live input alone, without omnibox.keyword for the prefix, is refused.
    let alone = with(
        &omnibox_plugin(json!({ "prefix": "=" })),
        "/capabilities",
        json!({ "optional": ["omnibox.suggest"] }),
    );
    refused_at(check(&alone), "contributes.omnibox");
}

/// A catalog that knows every name and calls none of them revealing, as a tool without
/// the browser's catalog does.
struct Permissive;

impl Vocabulary for Permissive {
    fn is_capability(&self, _: &str) -> bool {
        true
    }
    fn reveals_browsing_data(&self, _: &str) -> bool {
        false
    }
    fn is_event_kind(&self, _: &str) -> bool {
        true
    }
    fn is_menu_context(&self, _: &str) -> bool {
        true
    }
    fn check_when(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn check_hotkey(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn is_piece(&self, _: &str) -> bool {
        true
    }
}

#[test]
fn live_omnibox_input_is_refused_with_the_local_store_whatever_the_catalog_says() {
    for capabilities in [
        json!({ "required": ["omnibox.keyword", "omnibox.suggest"] }),
        json!({ "required": ["omnibox.keyword"], "optional": ["omnibox.suggest"] }),
    ] {
        let manifest = with(
            &omnibox_plugin(json!({ "prefix": "=" })),
            "/capabilities",
            capabilities.clone(),
        );
        let local = with(&manifest, "/storage", json!({ "mode": "local" }));
        let bytes = serde_json::to_vec(&local).unwrap();
        refused_at(parse(&bytes, &Permissive), "storage.mode");
        refused_at(check(&local), "storage.mode");
        let sealed = with(&manifest, "/storage", json!({ "mode": "sealed" }));
        assert!(parse(&serde_json::to_vec(&sealed).unwrap(), &Permissive).is_ok());
    }
    // A keyword alone may keep a local store.
    let keyword = with(
        &omnibox_plugin(json!({ "prefix": "=" })),
        "/storage",
        json!({ "mode": "local" }),
    );
    assert!(parse(&serde_json::to_vec(&keyword).unwrap(), &Permissive).is_ok());
}
