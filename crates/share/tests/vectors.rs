//! Cross-implementation tests against `tests/vectors/vectors.json`, produced by running the
//! canonical `protocol.mjs` under Node (see `tests/vectors/README.md`).
//!
//! * Rust encrypts with the JS's fixed IV and must produce the identical ciphertext, id, read
//!   token and hash.
//! * Every pure helper (expiry codes, short tokens, origins, base64url) must agree with the JS
//!   answer, including the cases where the JS throws.

use serde_json::Value;
use share::crypto::{encrypt_secret_message_with_iv, hash_read_token, hash_secret_key};
use share::encoding::to_base64url;
use share::link::{build_api_url, build_short_link, expiry_code, normalize_origin};
use share::short::{encrypt_short_secret_bytes_with_iv, encrypt_short_secret_message_with_iv};

/// The salt of the protocol's older links: their vectors still check the encryption.
const LEGACY_SALT: &str = "onetimelink:v2";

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

    // V6
    let token = s(spec, "token");
    let d = encrypt_short_secret_message_with_iv("x", token, "", [0; 12]).unwrap();
    assert_eq!(
        (d.id.as_str(), d.sealed.read_token.expose()),
        (s(spec, "id"), s(spec, "readToken"))
    );
    assert_eq!(
        hash_read_token(d.sealed.read_token.expose()),
        s(spec, "readTokenHash")
    );
    let d =
        encrypt_short_secret_message_with_iv("x", token, s(spec, "passphrase"), [0; 12]).unwrap();
    assert_eq!(d.id, s(spec, "id"));
    assert_eq!(d.sealed.read_token.expose(), s(spec, "passphraseReadToken"));
    assert_eq!(
        hash_read_token(d.sealed.read_token.expose()),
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

#[test]
fn short_derivation_matches_js() {
    let v = vectors();
    let rows = arr(&v, "derive_short");
    assert!(rows.len() >= 30);
    for r in rows {
        let d =
            encrypt_short_secret_message_with_iv("x", s(r, "token"), s(r, "passphrase"), [0; 12])
                .unwrap();
        assert_eq!(d.id, s(r, "id"), "{r}");
        assert_eq!(d.sealed.read_token.expose(), s(r, "readToken"), "{r}");
        assert_eq!(
            hash_read_token(d.sealed.read_token.expose()),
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
    }
}

#[test]
fn expiry_codes_match_js() {
    let v = vectors();
    for r in arr(&v, "expiry_codes") {
        assert_eq!(
            expiry_code(u(r, "nowMs"), u(r, "durationSeconds")),
            s(r, "code"),
            "{r}"
        );
    }
}

/// A link is built only from what the JS calls a short token.
#[test]
fn short_tokens_match_js() {
    let v = vectors();
    for r in arr(&v, "link_formats") {
        let short = r["format"].as_str() == Some("short");
        assert_eq!(
            build_short_link("1time.io", s(r, "token")).is_ok(),
            short,
            "{r}"
        );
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
    // the rows of a short link: a token and no id
    let mut short = 0;
    for r in arr(&v, "build_links") {
        if s(r, "b").is_empty() {
            short += 1;
            assert_eq!(
                build_short_link(s(r, "origin"), s(r, "a"))
                    .unwrap()
                    .expose(),
                s(r, "link")
            );
        }
    }
    assert!(short > 0);
}

#[test]
fn base64url_matches_js() {
    let v = vectors();
    for r in arr(&v, "base64url") {
        let bytes = unhex(s(r, "hex"));
        assert_eq!(to_base64url(&bytes), s(r, "text"));
    }
}
