//! Cross-implementation tests against `tests/vectors/vectors.json`, produced by running the
//! canonical `protocol.mjs` under Node (see `tests/vectors/README.md`).
//!
//! * Rust decrypts what JS encrypted (random IV).
//! * Rust encrypts with the JS's fixed IV and must produce the identical ciphertext, id, read
//!   token and hash.
//! * Every pure helper (expiry codes, windows, link parsing, origins, base64url) must agree
//!   with the JS answer, including the cases where the JS throws.

use serde_json::Value;
use share::crypto::{
    LEGACY_SALT, decrypt_secret_bytes, encrypt_secret_message_with_iv, hash_read_token,
    hash_secret_key,
};
use share::encoding::{from_base64url, to_base64url};
use share::link::{
    LinkFormat, LinkKind, ParsedLink, build_api_url, build_secret_link, expiry_code,
    is_expiry_code_in_window, is_short_link_in_window, link_format, normalize_origin,
    parse_secret_link,
};
use share::short::{
    decrypt_legacy_secret_message, decrypt_short_secret_bytes, decrypt_short_secret_message,
    derive_legacy_read_token, derive_short_link, encrypt_short_secret_bytes_with_iv,
    encrypt_short_secret_message_with_iv,
};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/vectors.json")).expect("vectors.json parses")
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing string {key} in {v}"))
}

fn u(v: &Value, key: &str) -> u64 {
    v[key]
        .as_u64()
        .unwrap_or_else(|| panic!("missing number {key}"))
}

fn arr<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("missing array {key}"))
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn iv(h: &str) -> [u8; 12] {
    unhex(h).try_into().expect("12-byte IV")
}

#[test]
fn spec_vectors_v1_to_v6() {
    let v = vectors();
    let spec = &v["spec"];
    let key = s(spec, "legacyKey");

    // V1, V2
    let t = hash_secret_key(key, LEGACY_SALT);
    assert_eq!(t.expose(), s(spec, "legacyReadToken"));
    assert_eq!(hash_read_token(t.expose()), s(spec, "legacyReadTokenHash"));
    let t = hash_secret_key(&format!("correct horse{key}"), LEGACY_SALT);
    assert_eq!(t.expose(), s(spec, "legacyPassphraseReadToken"));
    assert_eq!(
        hash_read_token(t.expose()),
        s(spec, "legacyPassphraseReadTokenHash")
    );
    assert_eq!(
        derive_legacy_read_token(key, "correct horse").expose(),
        s(spec, "legacyPassphraseReadToken")
    );

    // V3
    let plain = decrypt_legacy_secret_message(s(spec, "legacyCryptedMessage"), key, "").unwrap();
    assert_eq!(plain.expose(), s(spec, "legacyPlaintext"));

    // V4: a file payload, decrypted as bytes
    let file = decode_std_base64(s(spec, "legacyFileBase64"));
    let plain = decrypt_secret_bytes(&file, key, LEGACY_SALT).unwrap();
    assert_eq!(hex(plain.expose()), s(spec, "legacyFilePlainHex"));
    let meta_len = u32::from_be_bytes(plain.expose()[..4].try_into().unwrap()) as usize;
    assert_eq!(
        std::str::from_utf8(&plain.expose()[4..4 + meta_len]).unwrap(),
        r#"{"name":"hello.txt","type":"text/plain","size":5}"#
    );
    assert_eq!(&plain.expose()[4 + meta_len..], b"hello");

    // V5
    match parse_secret_link(s(spec, "legacyLink"), "1time.io").unwrap() {
        ParsedLink::Legacy {
            origin,
            random_key,
            id,
            ..
        } => {
            assert_eq!(origin, "https://1time.io");
            assert_eq!(random_key.expose(), key);
            assert_eq!(id, "AbCdEfGhIjKlMnOpQrStUv");
        }
        other => panic!("{other:?}"),
    }

    // V6
    let token = s(spec, "token");
    let d = derive_short_link(token, "").unwrap();
    assert_eq!(
        (d.id.as_str(), d.read_token.expose()),
        (s(spec, "id"), s(spec, "readToken"))
    );
    assert_eq!(
        hash_read_token(d.read_token.expose()),
        s(spec, "readTokenHash")
    );
    let d = derive_short_link(token, s(spec, "passphrase")).unwrap();
    assert_eq!(d.id, s(spec, "id"));
    assert_eq!(d.read_token.expose(), s(spec, "passphraseReadToken"));
    assert_eq!(
        hash_read_token(d.read_token.expose()),
        s(spec, "passphraseReadTokenHash")
    );
    let fixed = iv(s(spec, "ivHex"));
    let sealed =
        encrypt_short_secret_message_with_iv("hello from 1time", token, "", fixed).unwrap();
    assert_eq!(sealed.sealed.encrypted_message, s(spec, "secretMessage"));
    assert_eq!(sealed.sealed.read_token_hash, s(spec, "readTokenHash"));
    let sealed = encrypt_short_secret_message_with_iv(
        "hello from 1time",
        token,
        s(spec, "passphrase"),
        fixed,
    )
    .unwrap();
    assert_eq!(
        sealed.sealed.encrypted_message,
        s(spec, "passphraseSecretMessage")
    );
    assert_eq!(
        sealed.sealed.read_token_hash,
        s(spec, "passphraseReadTokenHash")
    );

    // expiry example
    let e = &spec["expiry"];
    assert_eq!(
        expiry_code(u(e, "nowMs"), u(e, "durationSeconds")),
        s(e, "code")
    );
}

/// Standard (padded) base64, only for the V4 vector.
fn decode_std_base64(text: &str) -> Vec<u8> {
    let table = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => panic!("bad base64"),
    };
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.bytes().filter(|&c| c != b'=') {
        acc = (acc << 6) | u32::from(table(c));
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

#[test]
fn short_derivation_matches_js() {
    let v = vectors();
    let rows = arr(&v, "derive_short");
    assert!(rows.len() >= 30);
    for r in rows {
        let d = derive_short_link(s(r, "token"), s(r, "passphrase")).unwrap();
        assert_eq!(d.id, s(r, "id"), "{r}");
        assert_eq!(d.read_token.expose(), s(r, "readToken"), "{r}");
        assert_eq!(
            hash_read_token(d.read_token.expose()),
            s(r, "readTokenHash"),
            "{r}"
        );
    }
}

#[test]
fn legacy_derivation_matches_js() {
    let v = vectors();
    for r in arr(&v, "derive_legacy") {
        let token = derive_legacy_read_token(s(r, "randomKey"), s(r, "passphrase"));
        assert_eq!(token.expose(), s(r, "readToken"), "{r}");
        assert_eq!(
            hash_read_token(token.expose()),
            s(r, "readTokenHash"),
            "{r}"
        );
    }
}

#[test]
fn rust_reproduces_js_ciphertext_for_fixed_ivs() {
    let v = vectors();
    for r in arr(&v, "short_messages") {
        let fixed = iv(s(r, "ivHex"));
        let sealed = encrypt_short_secret_message_with_iv(
            s(r, "plaintext"),
            s(r, "token"),
            s(r, "passphrase"),
            fixed,
        )
        .unwrap();
        assert_eq!(sealed.id, s(r, "id"));
        assert_eq!(sealed.sealed.encrypted_message, s(r, "encryptedMessage"));
        assert_eq!(sealed.sealed.read_token.expose(), s(r, "readToken"));
        assert_eq!(sealed.sealed.read_token_hash, s(r, "readTokenHash"));
        // and the other direction, from the JS value
        let back = decrypt_short_secret_message(
            s(r, "encryptedMessage"),
            s(r, "token"),
            s(r, "passphrase"),
        )
        .unwrap();
        assert_eq!(back.expose(), s(r, "plaintext"));
    }
    for r in arr(&v, "legacy_messages") {
        let full = format!("{}{}", s(r, "passphrase"), s(r, "randomKey"));
        let sealed = encrypt_secret_message_with_iv(
            s(r, "plaintext"),
            &full,
            LEGACY_SALT,
            iv(s(r, "ivHex")),
        )
        .unwrap();
        assert_eq!(sealed.encrypted_message, s(r, "encryptedMessage"));
        assert_eq!(sealed.read_token.expose(), s(r, "readToken"));
        assert_eq!(sealed.read_token_hash, s(r, "readTokenHash"));
        let back = decrypt_legacy_secret_message(
            s(r, "encryptedMessage"),
            s(r, "randomKey"),
            s(r, "passphrase"),
        )
        .unwrap();
        assert_eq!(back.expose(), s(r, "plaintext"));
    }
    for r in arr(&v, "bytes") {
        let plain = unhex(s(r, "plaintextHex"));
        let sealed = encrypt_short_secret_bytes_with_iv(
            &plain,
            s(r, "token"),
            s(r, "passphrase"),
            iv(s(r, "ivHex")),
        )
        .unwrap();
        assert_eq!(sealed.id, s(r, "id"));
        assert_eq!(hex(&sealed.sealed.encrypted_bytes), s(r, "encryptedHex"));
        assert_eq!(sealed.sealed.read_token_hash, s(r, "readTokenHash"));
        let back = decrypt_short_secret_bytes(
            &unhex(s(r, "encryptedHex")),
            s(r, "token"),
            s(r, "passphrase"),
        )
        .unwrap();
        assert_eq!(back.expose(), plain.as_slice());
    }
}

#[test]
fn rust_decrypts_what_js_encrypted_with_random_ivs() {
    let v = vectors();
    let rows = arr(&v, "js_encrypted");
    assert!(rows.len() >= 9);
    for r in rows {
        let (plain, read_token) = match s(r, "kind") {
            "short" => {
                let d = derive_short_link(s(r, "token"), s(r, "passphrase")).unwrap();
                assert_eq!(d.id, s(r, "id"));
                (
                    decrypt_short_secret_message(
                        s(r, "encryptedMessage"),
                        s(r, "token"),
                        s(r, "passphrase"),
                    )
                    .unwrap(),
                    d.read_token,
                )
            }
            "legacy" => (
                decrypt_legacy_secret_message(
                    s(r, "encryptedMessage"),
                    s(r, "randomKey"),
                    s(r, "passphrase"),
                )
                .unwrap(),
                derive_legacy_read_token(s(r, "randomKey"), s(r, "passphrase")),
            ),
            other => panic!("{other}"),
        };
        assert_eq!(plain.expose(), s(r, "plaintext"));
        assert_eq!(read_token.expose(), s(r, "readToken"));
        // the same ciphertext does not open with a different passphrase
        let wrong = format!("{}!", s(r, "passphrase"));
        let opened = match s(r, "kind") {
            "short" => {
                decrypt_short_secret_message(s(r, "encryptedMessage"), s(r, "token"), &wrong)
            }
            _ => decrypt_legacy_secret_message(s(r, "encryptedMessage"), s(r, "randomKey"), &wrong),
        };
        assert!(opened.is_err(), "{r}");
    }
}

#[test]
fn expiry_codes_and_windows_match_js() {
    let v = vectors();
    for r in arr(&v, "expiry_codes") {
        assert_eq!(
            expiry_code(u(r, "nowMs"), u(r, "durationSeconds")),
            s(r, "code"),
            "{r}"
        );
    }
    let windows = arr(&v, "windows");
    assert!(windows.len() > 80);
    for r in windows {
        let now = u(r, "nowMs");
        assert_eq!(
            is_short_link_in_window(s(r, "token"), now),
            r["inWindow"].as_bool().unwrap(),
            "{r}"
        );
        assert_eq!(
            is_expiry_code_in_window(s(r, "code"), 10, now),
            r["inWindow10"].as_bool().unwrap(),
            "{r}"
        );
    }
}

#[test]
fn link_formats_match_js() {
    let v = vectors();
    for r in arr(&v, "link_formats") {
        let want = match r["format"].as_str() {
            Some("legacy") => Some(LinkFormat::Legacy),
            Some("short") => Some(LinkFormat::Short),
            None => None,
            other => panic!("{other:?}"),
        };
        assert_eq!(link_format(s(r, "token")), want, "{r}");
    }
}

#[test]
fn link_parsing_matches_js_including_failures() {
    let v = vectors();
    let rows = arr(&v, "parse");
    assert!(rows.len() > 40);
    for r in rows {
        let fallback = r["fallback"].as_str().unwrap_or("1time.io");
        let got = parse_secret_link(s(r, "input"), fallback);
        match r.get("ok") {
            Some(want) => {
                let got = got.unwrap_or_else(|e| panic!("{r}: {e}"));
                assert_eq!(got.origin(), s(want, "origin"), "{r}");
                // the JS ignores the path kind; ours keeps it, so it can refuse `/f/` and `/r/`
                let input =
                    s(r, "input").trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
                let path_of = |text: &str| -> Option<String> {
                    let rest = text.split_once("://").map_or(text, |(_, rest)| rest);
                    let rest = rest.split('#').next().unwrap_or("");
                    rest.find('/')
                        .map(|i| rest[i..].to_owned())
                        .or_else(|| rest.starts_with("/").then(|| rest.to_owned()))
                };
                let want_kind = match path_of(input) {
                    Some(path) if path.starts_with("/f/") => LinkKind::File,
                    Some(path) if path.starts_with("/r/") => LinkKind::Request,
                    _ => LinkKind::Text,
                };
                assert_eq!(got.kind(), want_kind, "{r}");
                match (got, s(want, "format")) {
                    (ParsedLink::Short { token, .. }, "short") => {
                        assert_eq!(token.expose(), s(want, "token"), "{r}")
                    }
                    (
                        ParsedLink::Legacy {
                            token,
                            random_key,
                            id,
                            ..
                        },
                        "legacy",
                    ) => {
                        assert_eq!(token.expose(), s(want, "token"), "{r}");
                        assert_eq!(random_key.expose(), s(want, "randomKey"), "{r}");
                        assert_eq!(id, s(want, "id"), "{r}");
                    }
                    (other, fmt) => panic!("{r}: got {other:?}, JS says {fmt}"),
                }
            }
            None => assert!(got.is_err(), "{r}: JS rejects but Rust returned {got:?}"),
        }
    }
}

#[test]
fn origins_match_js_including_failures() {
    let v = vectors();
    for r in arr(&v, "origins") {
        let got = normalize_origin(s(r, "input"));
        match r["ok"].as_str() {
            Some(want) => assert_eq!(got.as_deref(), Ok(want), "{r}"),
            None => assert!(got.is_err(), "{r}: JS rejects but Rust returned {got:?}"),
        }
    }
    for r in arr(&v, "api_urls") {
        assert_eq!(
            build_api_url(s(r, "origin"), s(r, "path")).unwrap(),
            s(r, "url")
        );
    }
    for r in arr(&v, "build_links") {
        let a = s(r, "a");
        let b = s(r, "b");
        assert_eq!(
            build_secret_link(s(r, "origin"), a, b).unwrap().expose(),
            s(r, "link")
        );
    }
}

#[test]
fn base64url_matches_js() {
    let v = vectors();
    for r in arr(&v, "base64url") {
        let bytes = unhex(s(r, "hex"));
        assert_eq!(to_base64url(&bytes), s(r, "text"));
        assert_eq!(from_base64url(s(r, "text")).unwrap(), bytes);
    }
}
