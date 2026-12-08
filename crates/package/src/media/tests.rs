use super::*;
use crate::index::{self, INDEX_DOMAIN};
use serde_json::{Value, json};

// Real files written by ImageMagick 7 (`magick -size 960x540 gradient:... -strip`), so
// the parsers are held to what an encoder writes, not only to what the tests build.
const COVER_PNG: &[u8] = include_bytes!("testdata/cover.png");
const COVER_JPEG: &[u8] = include_bytes!("testdata/cover.jpg");
const COVER_WEBP: &[u8] = include_bytes!("testdata/cover.webp");
const SHOT_LOSSLESS_WEBP: &[u8] = include_bytes!("testdata/shot-lossless.webp");
const SHOT_ALPHA_WEBP: &[u8] = include_bytes!("testdata/shot-alpha.webp");
const SHOT_PROGRESSIVE_JPEG: &[u8] = include_bytes!("testdata/shot-progressive.jpg");

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed(&[n; 32])
}

fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(&[kind, data]).to_be_bytes());
    out
}

fn ihdr_data(width: u32, height: u32) -> Vec<u8> {
    let mut data = width.to_be_bytes().to_vec();
    data.extend_from_slice(&height.to_be_bytes());
    data.extend_from_slice(&[8, 2, 0, 0, 0]);
    data
}

/// A PNG of `width` by `height` whose chunks are IHDR, `middle`, one IDAT and IEND.
/// The IDAT's contents are not a valid stream: the parser reads no pixel data.
fn png_with(width: u32, height: u32, middle: &[Vec<u8>]) -> Vec<u8> {
    let mut out = PNG_SIGNATURE.to_vec();
    out.extend(chunk(b"IHDR", &ihdr_data(width, height)));
    for c in middle {
        out.extend_from_slice(c);
    }
    out.extend(chunk(b"IDAT", &[0x78, 0x9C, 0, 0, 0, 1]));
    out.extend(chunk(b"IEND", &[]));
    out
}

fn png(width: u32, height: u32) -> Vec<u8> {
    png_with(width, height, &[])
}

/// A WebP from its chunks, with the RIFF size set.
fn webp_of(chunks: &[(&[u8; 4], Vec<u8>)]) -> Vec<u8> {
    let mut body = b"WEBP".to_vec();
    for (kind, data) in chunks {
        body.extend_from_slice(*kind);
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(data);
        if data.len() % 2 == 1 {
            body.push(0);
        }
    }
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend(body);
    out
}

fn vp8l(width: u32, height: u32) -> Vec<u8> {
    let bits = (width - 1) | ((height - 1) << 14);
    let mut data = vec![0x2F];
    data.extend_from_slice(&bits.to_le_bytes());
    data.extend_from_slice(&[0, 0, 0]);
    data
}

fn vp8x(flags: u8, width: u32, height: u32) -> Vec<u8> {
    let mut data = vec![flags, 0, 0, 0];
    data.extend_from_slice(&(width - 1).to_le_bytes()[..3]);
    data.extend_from_slice(&(height - 1).to_le_bytes()[..3]);
    data
}

/// A JPEG from its segments between SOI and EOI; `scan` adds a start of scan and some
/// entropy-coded bytes.
fn jpeg_of(segments: &[(u8, Vec<u8>)], scan: bool) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    for (marker, data) in segments {
        out.extend_from_slice(&[0xFF, *marker]);
        out.extend_from_slice(&((data.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
    if scan {
        out.extend_from_slice(&[0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 0x3F, 0, 0x12, 0x34]);
    }
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

fn sof(marker: u8, width: u16, height: u16, components: u8) -> (u8, Vec<u8>) {
    let mut data = vec![8];
    data.extend_from_slice(&height.to_be_bytes());
    data.extend_from_slice(&width.to_be_bytes());
    data.push(components);
    for i in 0..components {
        data.extend_from_slice(&[i + 1, 0x11, 0]);
    }
    (marker, data)
}

fn refused(bytes: &[u8], role: Role, part: &str) {
    match inspect(bytes, role) {
        Ok(image) => panic!("accepted {image:?}, expected a refusal mentioning {part:?}"),
        Err(e) => assert!(
            e.to_string().contains(part),
            "{e} does not mention {part:?}"
        ),
    }
}

#[test]
fn reads_the_type_and_size_of_images_encoders_write() {
    for (bytes, kind) in [
        (COVER_PNG, ImageType::Png),
        (COVER_JPEG, ImageType::Jpeg),
        (COVER_WEBP, ImageType::Webp),
    ] {
        let image = inspect(bytes, Role::Cover).unwrap();
        assert_eq!((image.kind, image.width, image.height), (kind, 960, 540));
        assert_eq!(image.size, bytes.len() as u64);
        assert_eq!(image.sha256, <[u8; 32]>::from(Sha256::digest(bytes)));
    }
    for (bytes, kind) in [
        (SHOT_LOSSLESS_WEBP, ImageType::Webp),
        (SHOT_ALPHA_WEBP, ImageType::Webp),
        (SHOT_PROGRESSIVE_JPEG, ImageType::Jpeg),
    ] {
        let image = inspect(bytes, Role::Screenshot).unwrap();
        assert_eq!((image.kind, image.width, image.height), (kind, 1280, 800));
    }
}

#[test]
fn only_png_jpeg_and_webp_are_images() {
    let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" width="960" height="540"><script>alert(1)</script></svg>"#;
    refused(svg, Role::Cover, "not a PNG, JPEG or WebP");
    refused(b"", Role::Cover, "not a PNG, JPEG or WebP");
    refused(
        b"GIF89a\xc0\x03\x1c\x02",
        Role::Cover,
        "not a PNG, JPEG or WebP",
    );
    refused(b"BM\0\0\0\0", Role::Cover, "not a PNG, JPEG or WebP");
    // A RIFF file that is not a WebP (a WAV header).
    refused(
        b"RIFF\x24\0\0\0WAVEfmt ",
        Role::Cover,
        "not a PNG, JPEG or WebP",
    );
}

#[test]
fn every_truncation_of_a_real_image_is_refused() {
    for bytes in [
        COVER_PNG,
        COVER_JPEG,
        COVER_WEBP,
        SHOT_ALPHA_WEBP,
        SHOT_LOSSLESS_WEBP,
    ] {
        for length in 0..bytes.len() {
            assert!(
                sniff(&bytes[..length]).is_err(),
                "accepted the first {length} of {} bytes",
                bytes.len()
            );
        }
    }
}

#[test]
fn a_png_must_hold_together() {
    assert_eq!(sniff(&png(1600, 900)).unwrap(), (ImageType::Png, 1600, 900));
    // A flipped byte in IHDR's width: the CRC no longer holds.
    let mut bad_crc = png(1600, 900);
    bad_crc[18] ^= 1;
    refused(&bad_crc, Role::Cover, "IHDR chunk fails its CRC");
    // IHDR not first.
    let mut out = PNG_SIGNATURE.to_vec();
    out.extend(chunk(b"tEXt", b"a"));
    out.extend(chunk(b"IHDR", &ihdr_data(1600, 900)));
    out.extend(chunk(b"IDAT", &[0]));
    out.extend(chunk(b"IEND", &[]));
    refused(&out, Role::Cover, "does not start with IHDR");
    // IHDR of 12 bytes.
    let mut out = PNG_SIGNATURE.to_vec();
    out.extend(chunk(b"IHDR", &ihdr_data(1600, 900)[..12]));
    out.extend(chunk(b"IEND", &[]));
    refused(&out, Role::Cover, "IHDR is not 13 bytes");
    refused(&png(0, 900), Role::Cover, "zero or out-of-range");
    refused(&png(1600, 0), Role::Cover, "zero or out-of-range");
    refused(&png(0x8000_0000, 900), Role::Cover, "zero or out-of-range");
    // Colour type 2 (RGB) at bit depth 4 does not exist.
    let mut data = ihdr_data(1600, 900);
    data[8] = 4;
    let mut out = PNG_SIGNATURE.to_vec();
    out.extend(chunk(b"IHDR", &data));
    out.extend(chunk(b"IDAT", &[0]));
    out.extend(chunk(b"IEND", &[]));
    refused(&out, Role::Cover, "invalid format");
    // Two IHDR.
    let twice = png_with(1600, 900, &[chunk(b"IHDR", &ihdr_data(16, 9))]);
    refused(&twice, Role::Cover, "two IHDR");
    // Animated (APNG).
    let animated = png_with(1600, 900, &[chunk(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0])]);
    refused(&animated, Role::Cover, "animated PNG");
    // No image data.
    let mut out = PNG_SIGNATURE.to_vec();
    out.extend(chunk(b"IHDR", &ihdr_data(1600, 900)));
    out.extend(chunk(b"IEND", &[]));
    refused(&out, Role::Cover, "without image data");
    // Anything after IEND, such as a second file appended.
    let mut appended = png(1600, 900);
    appended.extend_from_slice(b"<html>");
    refused(&appended, Role::Cover, "data after IEND");
    // A chunk length beyond the file.
    let mut long = png(1600, 900);
    let idat = long.len() - 12 - 18;
    long[idat..idat + 4].copy_from_slice(&0x7FFF_FFF0u32.to_be_bytes());
    refused(&long, Role::Cover, "truncated");
    // A chunk type that is not letters.
    let odd = png_with(1600, 900, &[chunk(b"a<>b", b"")]);
    refused(&odd, Role::Cover, "malformed chunk type");
}

#[test]
fn a_jpeg_must_hold_together() {
    let app0 = (0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0".to_vec());
    let good = jpeg_of(&[app0.clone(), sof(0xC0, 1600, 900, 3)], true);
    assert_eq!(sniff(&good).unwrap(), (ImageType::Jpeg, 1600, 900));
    let progressive = jpeg_of(&[sof(0xC2, 1600, 900, 1)], true);
    assert_eq!(sniff(&progressive).unwrap(), (ImageType::Jpeg, 1600, 900));
    refused(
        &jpeg_of(std::slice::from_ref(&app0), true),
        Role::Cover,
        "scan comes before its frame",
    );
    refused(
        &jpeg_of(&[sof(0xC0, 1600, 900, 3)], false),
        Role::Cover,
        "truncated",
    );
    for marker in [0xC3, 0xC9, 0xCA, 0xCB, 0xCD] {
        refused(
            &jpeg_of(&[sof(marker, 1600, 900, 3)], true),
            Role::Cover,
            "arithmetic-coded",
        );
    }
    refused(
        &jpeg_of(&[sof(0xC0, 1600, 0, 3)], true),
        Role::Cover,
        "zero dimension",
    );
    refused(
        &jpeg_of(&[sof(0xC0, 0, 900, 3)], true),
        Role::Cover,
        "zero dimension",
    );
    refused(
        &jpeg_of(&[sof(0xC0, 1600, 900, 4)], true),
        Role::Cover,
        "neither one nor three",
    );
    refused(
        &jpeg_of(&[sof(0xC0, 1600, 900, 3), sof(0xC1, 16, 9, 3)], true),
        Role::Cover,
        "two frames",
    );
    // A second SOI, and a restart marker before the scan.
    refused(
        &jpeg_of(&[(0xD8, vec![])], true),
        Role::Cover,
        "marker 0xD8",
    );
    refused(
        &jpeg_of(&[(0xD0, vec![])], true),
        Role::Cover,
        "marker 0xD0",
    );
    // Without EOI at the end (a file cut after its scan, or something appended).
    let mut appended = good.clone();
    appended.extend_from_slice(b"PK\x03\x04");
    refused(&appended, Role::Cover, "does not end with EOI");
    // A segment length that runs past the file.
    let mut long = good.clone();
    long[4..6].copy_from_slice(&0xFFF0u16.to_be_bytes());
    refused(&long, Role::Cover, "truncated");
    // Bytes between markers.
    let mut stray = good.clone();
    stray.insert(2 + 2 + 16, 0x00);
    refused(&stray, Role::Cover, "data between its markers");
}

#[test]
fn a_webp_must_hold_together() {
    assert_eq!(
        sniff(&webp_of(&[(b"VP8L", vp8l(1600, 900))])).unwrap(),
        (ImageType::Webp, 1600, 900)
    );
    let extended = webp_of(&[
        (b"VP8X", vp8x(0x10, 1600, 900)),
        (b"ALPH", vec![0]),
        (b"VP8L", vp8l(1600, 900)),
    ]);
    assert_eq!(sniff(&extended).unwrap(), (ImageType::Webp, 1600, 900));
    refused(
        &webp_of(&[(b"VP8X", vp8x(0x02, 1600, 900)), (b"VP8L", vp8l(1600, 900))]),
        Role::Cover,
        "animated WebP",
    );
    refused(
        &webp_of(&[
            (b"VP8X", vp8x(0, 1600, 900)),
            (b"ANIM", vec![0; 6]),
            (b"VP8L", vp8l(1600, 900)),
        ]),
        Role::Cover,
        "animated WebP",
    );
    refused(
        &webp_of(&[(b"VP8X", vp8x(0, 3840, 2160)), (b"VP8L", vp8l(1600, 900))]),
        Role::Cover,
        "canvas and image differ",
    );
    refused(
        &webp_of(&[
            (b"VP8X", vp8x(0, 1600, 900)),
            (b"VP8L", vp8l(1600, 900)),
            (b"VP8L", vp8l(1600, 900)),
        ]),
        Role::Cover,
        "two image bitstreams",
    );
    refused(
        &webp_of(&[(b"VP8X", vp8x(0, 1600, 900)), (b"zzzz", vec![1, 2])]),
        Role::Cover,
        "unknown chunk",
    );
    refused(
        &webp_of(&[(b"VP8X", vp8x(0, 1600, 900))]),
        Role::Cover,
        "without an image",
    );
    refused(
        &webp_of(&[(b"VP8L", vp8l(1600, 900)), (b"EXIF", vec![0])]),
        Role::Cover,
        "more than one chunk",
    );
    refused(
        &webp_of(&[(b"ICCP", vec![0])]),
        Role::Cover,
        "does not start with VP8",
    );
    let mut version = vp8l(1600, 900);
    version[4] |= 0x20;
    refused(&webp_of(&[(b"VP8L", version)]), Role::Cover, "VP8L version");
    refused(
        &webp_of(&[(b"VP8L", vec![0x2E, 0, 0, 0, 0])]),
        Role::Cover,
        "no signature",
    );
    // A VP8 inter frame, and a key frame without the start code.
    let mut inter = vec![1, 0, 0, 0x9D, 0x01, 0x2A, 0x40, 0x06, 0x84, 0x03];
    refused(
        &webp_of(&[(b"VP8 ", inter.clone())]),
        Role::Cover,
        "not a key frame",
    );
    inter[0] = 0;
    inter[3] = 0;
    refused(
        &webp_of(&[(b"VP8 ", inter)]),
        Role::Cover,
        "not a key frame",
    );
    // The RIFF size must be the file's.
    let mut riff = webp_of(&[(b"VP8L", vp8l(1600, 900))]);
    riff.push(0);
    refused(&riff, Role::Cover, "RIFF size");
    let mut riff = webp_of(&[(b"VP8L", vp8l(1600, 900))]);
    riff[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    refused(&riff, Role::Cover, "RIFF size");
}

#[test]
fn covers_are_sixteen_by_nine_within_bounds() {
    for (w, h) in [
        (960, 540),
        (1280, 720),
        (1600, 900),
        (1920, 1080),
        (3840, 2160),
    ] {
        assert!(inspect(&png(w, h), Role::Cover).is_ok(), "{w}x{h}");
    }
    for (w, h) in [
        (944, 531),
        (4096, 2304),
        (1600, 1000),
        (1600, 901),
        (1440, 900),
        (900, 1600),
    ] {
        refused(&png(w, h), Role::Cover, "a cover is exactly 16:9");
    }
}

#[test]
fn screenshots_are_landscape_up_to_twenty_one_by_nine() {
    for (w, h) in [
        (640, 640),
        (1280, 800),
        (1600, 900),
        (2520, 1080),
        (3840, 2400),
    ] {
        assert!(inspect(&png(w, h), Role::Screenshot).is_ok(), "{w}x{h}");
    }
    for (w, h) in [
        (800, 1280),
        (639, 400),
        (3841, 2000),
        (2560, 1000),
        (3840, 2401),
        (1000, 359),
    ] {
        refused(&png(w, h), Role::Screenshot, "a screenshot is");
    }
}

#[test]
fn images_over_their_role_s_byte_limit_are_refused_before_being_read() {
    let mut big = png_with(1600, 900, &[chunk(b"tEXt", &vec![b'a'; 1024 * 1024])]);
    refused(&big, Role::Cover, "at most 1048576");
    assert!(inspect(&big, Role::Screenshot).is_ok());
    big = png_with(1600, 900, &[chunk(b"tEXt", &vec![b'a'; 2 * 1024 * 1024])]);
    refused(&big, Role::Screenshot, "at most 2097152");
}

#[test]
fn a_downloaded_image_must_be_the_pinned_one() {
    let pinned = inspect(COVER_WEBP, Role::Cover).unwrap();
    check_image(&pinned, Role::Cover, COVER_WEBP).unwrap();
    let mut longer = COVER_WEBP.to_vec();
    longer.push(0);
    assert!(
        check_image(&pinned, Role::Cover, &longer)
            .unwrap_err()
            .to_string()
            .contains("bytes, the media file lists")
    );
    let mut flipped = COVER_WEBP.to_vec();
    flipped[100] ^= 1;
    assert!(
        check_image(&pinned, Role::Cover, &flipped)
            .unwrap_err()
            .to_string()
            .contains("SHA-256")
    );
    // The right bytes under a pin that states other dimensions.
    let lying = Image {
        width: 1920,
        height: 1080,
        ..pinned
    };
    assert!(
        check_image(&lying, Role::Cover, COVER_WEBP)
            .unwrap_err()
            .to_string()
            .contains("960 by 540")
    );
}

// ------------------------------------------------------------------ the media file

fn image_json(bytes: &[u8], role: Role, caption: Option<&str>) -> Value {
    let i = inspect(bytes, role).unwrap();
    let mut v = json!({
        "type": i.kind.name(), "width": i.width, "height": i.height,
        "size": i.size, "sha256": hex(&i.sha256)
    });
    if let Some(caption) = caption {
        v["caption"] = json!(caption);
    }
    v
}

fn media_json() -> Value {
    json!({
        "format": 1,
        "key": key(1).public_key().to_hex(),
        "serial": 3,
        "plugins": [{
            "id": "org.example.weather",
            "version": "1.2.0",
            "package_sha256": "ab".repeat(32),
            "cover": image_json(COVER_WEBP, Role::Cover, None),
            "screenshots": [
                image_json(SHOT_LOSSLESS_WEBP, Role::Screenshot, Some("Today's weather in the new tab")),
                image_json(SHOT_PROGRESSIVE_JPEG, Role::Screenshot, Some("Choosing a city")),
            ]
        }]
    })
}

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn refused_file(value: &Value, part: &str) {
    match parse(&bytes(value)) {
        Ok(_) => panic!("accepted {value}"),
        Err(e) => assert!(
            e.to_string().contains(part),
            "{e} does not mention {part:?}"
        ),
    }
}

#[test]
fn reads_a_hand_written_media_file_and_writes_it_back() {
    let media = parse(&bytes(&media_json())).unwrap();
    assert_eq!(media.serial, 3);
    let entry = &media.plugins[0];
    assert_eq!(entry.id, "org.example.weather");
    assert_eq!(entry.cover.as_ref().unwrap().kind, ImageType::Webp);
    assert_eq!(entry.screenshots[1].caption, "Choosing a city");
    assert_eq!(entry.screenshots[1].image.kind, ImageType::Jpeg);
    assert_eq!(parse(&media.to_json()).unwrap(), media);
}

#[test]
fn hostile_media_files_are_refused() {
    let mut v = media_json();
    v["format"] = json!(2);
    refused_file(&v, "reads format 1");
    let mut v = media_json();
    v["generated"] = json!("2026-12-08T00:00:00Z");
    refused_file(&v, "unknown field");
    let mut v = media_json();
    v["plugins"][0]["url"] = json!("https://elsewhere.example/cover.png");
    refused_file(&v, "unknown field");
    let mut v = media_json();
    v["plugins"][0]["cover"]["file"] = json!("../index.json");
    refused_file(&v, "unknown field");
    let mut v = media_json();
    v["plugins"][0]["cover"] = Value::Null;
    refused_file(&v, "null");
    let mut v = media_json();
    v["plugins"][0]["cover"] = json!([]);
    refused_file(&v, "are objects");
    let mut v = media_json();
    v["plugins"][0]["cover"]["type"] = json!("svg");
    refused_file(&v, "unknown variant");
    let mut v = media_json();
    v["plugins"][0]["cover"]["caption"] = json!("A cover");
    refused_file(&v, "only screenshots have one");
    let mut v = media_json();
    v["plugins"][0]["cover"]["width"] = json!(1000);
    refused_file(&v, "exactly 16:9");
    let mut v = media_json();
    v["plugins"][0]["cover"]["size"] = json!(MAX_COVER_BYTES + 1);
    refused_file(&v, "size is not");
    let mut v = media_json();
    v["plugins"][0]["screenshots"][0]
        .as_object_mut()
        .unwrap()
        .remove("caption");
    refused_file(&v, "has no caption");
    let mut v = media_json();
    v["plugins"][0]["screenshots"][0]["caption"] = json!("A\u{202E}gnp.exe");
    refused_file(&v, "U+202E");
    let mut v = media_json();
    v["plugins"][0]["screenshots"][0]["caption"] = json!("x".repeat(MAX_CAPTION + 1));
    refused_file(&v, "longer than 140");
    let mut v = media_json();
    let shot = v["plugins"][0]["screenshots"][0].clone();
    v["plugins"][0]["screenshots"] = json!(vec![shot; MAX_SCREENSHOTS + 1]);
    refused_file(&v, "more than 6 screenshots");
    let mut v = media_json();
    v["plugins"][0].as_object_mut().unwrap().remove("cover");
    v["plugins"][0]
        .as_object_mut()
        .unwrap()
        .remove("screenshots");
    refused_file(&v, "neither a cover nor a screenshot");
    let mut v = media_json();
    let entry = v["plugins"][0].clone();
    v["plugins"] = json!([entry.clone(), entry]);
    refused_file(&v, "more than once");
    let mut v = media_json();
    v["plugins"][0]["id"] = json!("Org.Example");
    refused_file(&v, "id");
    let mut v = media_json();
    v["plugins"][0]["version"] = json!("01.2.0");
    refused_file(&v, "version");
    let mut v = media_json();
    v["plugins"][0]["package_sha256"] = json!("AB".repeat(32));
    refused_file(&v, "package_sha256");
    let mut v = media_json();
    v["serial"] = json!(0);
    refused_file(&v, "serial");
    refused_file(&json!([1, "k", 3, []]), "is not a JSON object");
    let mut doubled = String::from_utf8(bytes(&media_json())).unwrap();
    doubled = doubled.replacen("\"serial\":3", "\"serial\":3,\"serial\":4", 1);
    assert!(
        parse(doubled.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("duplicate field")
    );
}

#[test]
fn a_media_file_opens_only_with_the_marketplace_s_key_and_its_own_domain() {
    let file = bytes(&media_json());
    let signature = sign(&file, &key(1));
    open(&file, &signature, &key(1).public_key()).unwrap();
    assert!(
        open(&file, &signature, &key(2).public_key())
            .unwrap_err()
            .to_string()
            .contains("does not verify")
    );
    assert!(
        open(&file, &signature[..63], &key(1).public_key())
            .unwrap_err()
            .to_string()
            .contains("63 bytes")
    );
    // Signed by key 2, naming key 1: verifies with key 2 but names another key.
    let other = sign(&file, &key(2));
    assert!(
        open(&file, &other, &key(2).public_key())
            .unwrap_err()
            .to_string()
            .contains("names the key")
    );
    // An index signature over the same bytes is not a media signature, nor the reverse.
    let as_index = key(1).sign(INDEX_DOMAIN, &[&file]);
    assert!(open(&file, &as_index, &key(1).public_key()).is_err());
    assert!(
        key(1)
            .public_key()
            .verify(INDEX_DOMAIN, &[&file], &signature)
            .is_err()
    );
    assert_ne!(MEDIA_DOMAIN, INDEX_DOMAIN);
}

#[test]
fn media_apply_only_to_the_exact_listed_package() {
    let media = parse(&bytes(&media_json())).unwrap();
    let index_entry = index::Entry {
        id: "org.example.weather".to_string(),
        name: "Weather".to_string(),
        description: "Current weather.".to_string(),
        publisher: "Example Org".to_string(),
        key: key(2).public_key(),
        version: Version::parse("1.2.0").unwrap(),
        sha256: [0xAB; 32],
        size: 1000,
    };
    assert!(media.entry_for(&index_entry).is_some());
    let newer = index::Entry {
        version: Version::parse("1.3.0").unwrap(),
        ..index_entry.clone()
    };
    assert!(media.entry_for(&newer).is_none());
    let repacked = index::Entry {
        sha256: [0xCD; 32],
        ..index_entry.clone()
    };
    assert!(media.entry_for(&repacked).is_none());
    let other = index::Entry {
        id: "org.example.clock".to_string(),
        ..index_entry
    };
    assert!(media.entry_for(&other).is_none());
}

#[test]
fn media_addresses_are_derived_beside_the_package() {
    let version = Version::parse("1.2.0").unwrap();
    let cover = cover_file("org.example.weather", &version, ImageType::Jpeg);
    assert_eq!(cover, "org.example.weather-1.2.0-cover.jpg");
    let shot = screenshot_file("org.example.weather", &version, 2, ImageType::Webp);
    assert_eq!(shot, "org.example.weather-1.2.0-screenshot-2.webp");
    assert_eq!(
        media_url(
            "https://plugins.example/market/",
            Packages::Tree,
            "org.example.weather",
            &version,
            &cover
        )
        .unwrap(),
        "https://plugins.example/market/packages/org.example.weather/org.example.weather-1.2.0-cover.jpg"
    );
    assert_eq!(
        media_url(
            "https://raw.githubusercontent.com/example/plugins/HEAD/",
            Packages::GithubReleases,
            "org.example.weather",
            &version,
            &shot
        )
        .unwrap(),
        "https://github.com/example/plugins/releases/download/org.example.weather-1.2.0/org.example.weather-1.2.0-screenshot-2.webp"
    );
    assert!(
        media_url(
            "https://plugins.example/market/",
            Packages::GithubReleases,
            "org.example.weather",
            &version,
            &shot
        )
        .is_err()
    );
}

#[test]
fn file_name_extensions_name_their_type() {
    for (name, kind) in [
        ("cover.png", Some(ImageType::Png)),
        ("COVER.PNG", Some(ImageType::Png)),
        ("shot.jpg", Some(ImageType::Jpeg)),
        ("shot.jpeg", Some(ImageType::Jpeg)),
        ("shot.webp", Some(ImageType::Webp)),
        ("shot.svg", None),
        ("shot.png.svg", None),
        ("shot", None),
        ("shot.gif", None),
    ] {
        assert_eq!(ImageType::from_file_name(name), kind, "{name}");
    }
}
