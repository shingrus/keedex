//! Prints, as JSON on stdout, secrets this crate encrypted with random IVs, so that the JavaScript
//! can decrypt them: `cargo run -p share --example emit | node tests/vectors/verify_rust_output.mjs`.
//! The tokens printed here are throwaway test values.

use serde_json::json;
use share::crypto::encrypt_secret_message;
use share::short::{create_short_token, encrypt_short_secret_bytes, encrypt_short_secret_message};

fn main() -> Result<(), share::Error> {
    let now = 1_796_126_400_000;
    let mut rows = Vec::new();
    let cases = [
        ("hello from rust", ""),
        ("pässwörd ✓ 🔐 日本語", "correct horse"),
        ("", ""),
        ("line\nbreak\ttab \"quote\" \\", "p@ss"),
    ];
    for (i, (plain, pass)) in cases.iter().enumerate() {
        let token = create_short_token(3600 * (i as u64 + 1), now)?;
        let sealed = encrypt_short_secret_message(plain, token.expose(), pass)?;
        rows.push(json!({
            "kind": "short", "now": now, "token": token.expose(), "passphrase": pass, "plaintext": plain,
            "id": sealed.id, "encryptedMessage": sealed.sealed.encrypted_message,
            "readToken": sealed.sealed.read_token.expose(), "readTokenHash": sealed.sealed.read_token_hash,
        }));
    }
    let token = create_short_token(86_400, now)?;
    let bytes: Vec<u8> = (0..=255u8).collect();
    let sealed = encrypt_short_secret_bytes(&bytes, token.expose(), "bin")?;
    rows.push(json!({
        "kind": "short-bytes", "token": token.expose(), "passphrase": "bin", "id": sealed.id,
        "encryptedHex": sealed.sealed.encrypted_bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "readTokenHash": sealed.sealed.read_token_hash,
    }));
    let key = "K7bQ2mXp9vRt4nLw8zYc";
    // the salt of the protocol's older links
    let salt = "onetimelink:v2";
    let sealed = encrypt_secret_message("legacy from rust", &format!("pw{key}"), salt)?;
    rows.push(json!({
        "kind": "legacy", "randomKey": key, "passphrase": "pw", "plaintext": "legacy from rust",
        "encryptedMessage": sealed.encrypted_message, "readToken": sealed.read_token.expose(),
        "readTokenHash": sealed.read_token_hash,
    }));
    println!("{}", serde_json::to_string_pretty(&rows).unwrap());
    Ok(())
}
