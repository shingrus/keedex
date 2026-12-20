//! Key derivation, encryption and decryption: `deriveSecretKey`, `deriveAuthToken`,
//! `encryptSecretBytes`, `decryptSecretBytes` and their text wrappers from `protocol.mjs`.
//!
//! * HKDF-SHA256, input = UTF-8 of the "full secret key" string, salt = UTF-8 of a version
//!   string, info = `encrypt` (AES-256 key, 32 bytes) or `auth` (read token, 32 bytes, hex).
//! * AES-256-GCM, fresh random 12-byte IV, 128-bit tag appended, no associated data.
//! * Bytes wire format: `iv || ciphertext || tag`. Text wire format:
//!   `base64url(iv) + "." + base64url(ciphertext || tag)`.

use crate::encoding::{fill_random, from_base64url, to_base64url, to_hex};
use crate::error::{Error, Result};
use crate::secret::{SecretBytes, SecretString};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// HKDF salt of the legacy 42-character links (and of request answers).
pub const LEGACY_SALT: &str = "onetimelink:v2";
/// HKDF salt of the short 24-character links.
pub const SHORT_SALT: &str = "onetimelink:v4";
const INFO_ENCRYPT: &str = "encrypt";
const INFO_AUTH: &str = "auth";
/// Length of the AES-GCM IV that starts every encrypted payload.
pub const IV_LEN: usize = 12;

/// Result of encrypting bytes. `read_token` is what a reader presents to the server; it can read
/// and destroy the secret, so it is secret. `read_token_hash` is what a sender uploads.
#[derive(Debug)]
pub struct SealedBytes {
    /// `iv || ciphertext || tag`.
    pub encrypted_bytes: Vec<u8>,
    /// `hashedKey` in the JavaScript: 64 lowercase hex characters.
    pub read_token: SecretString,
    /// SHA-256 of the read token's hex string, 64 lowercase hex characters.
    pub read_token_hash: String,
}

/// Result of encrypting text: like [`SealedBytes`] with the text wire format.
#[derive(Debug)]
pub struct SealedMessage {
    /// `base64url(iv).base64url(ciphertext || tag)`.
    pub encrypted_message: String,
    /// See [`SealedBytes::read_token`].
    pub read_token: SecretString,
    /// See [`SealedBytes::read_token_hash`].
    pub read_token_hash: String,
}

fn hkdf_expand(full_secret_key: &str, salt: &str, info: &str) -> Zeroizing<[u8; 32]> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt.as_bytes()), full_secret_key.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    // 32 bytes is far below the 255 * 32 limit, so this cannot fail.
    hkdf.expand(info.as_bytes(), out.as_mut_slice())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

fn cipher(full_secret_key: &str, salt: &str) -> Aes256Gcm {
    // Built from the slice of the wiped-on-drop buffer: no second copy of the key on the stack.
    let key = hkdf_expand(full_secret_key, salt, INFO_ENCRYPT);
    Aes256Gcm::new_from_slice(key.as_slice()).expect("HKDF output is a valid AES-256 key")
}

/// `hashSecretKey`: the read token, 32 bytes of HKDF output (`info = "auth"`) as lowercase hex.
pub fn hash_secret_key(full_secret_key: &str, salt: &str) -> SecretString {
    let bits = hkdf_expand(full_secret_key, salt, INFO_AUTH);
    SecretString::new(to_hex(bits.as_slice()))
}

/// `hashReadToken`: SHA-256 of the read token's 64-character HEX STRING (not the 32 bytes it
/// encodes), as lowercase hex. The server hashes the same representation.
pub fn hash_read_token(read_token: &str) -> String {
    to_hex(Sha256::digest(read_token.as_bytes()).as_slice())
}

/// `encryptSecretBytes` with a random IV.
pub fn encrypt_secret_bytes(
    secret: &[u8],
    full_secret_key: &str,
    salt: &str,
) -> Result<SealedBytes> {
    let mut iv = [0u8; IV_LEN];
    fill_random(&mut iv)?;
    seal_bytes(secret, full_secret_key, salt, iv)
}

/// `encryptSecretBytes` with a caller-chosen IV. **Never reuse an IV under one key.** This exists
/// so tests can compare ciphertext byte for byte with the JavaScript; it is behind the
/// `test-vectors` feature.
#[cfg(any(test, feature = "test-vectors"))]
#[doc(hidden)]
pub fn encrypt_secret_bytes_with_iv(
    secret: &[u8],
    full_secret_key: &str,
    salt: &str,
    iv: [u8; IV_LEN],
) -> Result<SealedBytes> {
    seal_bytes(secret, full_secret_key, salt, iv)
}

fn seal_bytes(
    secret: &[u8],
    full_secret_key: &str,
    salt: &str,
    iv: [u8; IV_LEN],
) -> Result<SealedBytes> {
    let sealed = cipher(full_secret_key, salt)
        .encrypt(&Nonce::from(iv), secret)
        .map_err(|_| Error::InvalidInput("secret is too large to encrypt"))?;
    let mut encrypted_bytes = Vec::with_capacity(IV_LEN + sealed.len());
    encrypted_bytes.extend_from_slice(&iv);
    encrypted_bytes.extend_from_slice(&sealed);

    let read_token = hash_secret_key(full_secret_key, salt);
    let read_token_hash = hash_read_token(read_token.expose());
    Ok(SealedBytes {
        encrypted_bytes,
        read_token,
        read_token_hash,
    })
}

/// `decryptSecretBytes`. Fails with [`Error::MalformedPayload`] when the payload is no longer than
/// the IV, and with [`Error::DecryptionFailed`] when the tag does not verify.
pub fn decrypt_secret_bytes(
    encrypted_payload: &[u8],
    full_secret_key: &str,
    salt: &str,
) -> Result<SecretBytes> {
    if encrypted_payload.len() <= IV_LEN {
        return Err(Error::MalformedPayload);
    }
    let (iv, body) = encrypted_payload.split_at(IV_LEN);
    let iv: [u8; IV_LEN] = iv.try_into().map_err(|_| Error::MalformedPayload)?;
    cipher(full_secret_key, salt)
        .decrypt(&Nonce::from(iv), body)
        .map(SecretBytes::new)
        .map_err(|_| Error::DecryptionFailed)
}

/// `encryptSecretMessage` with a random IV.
pub fn encrypt_secret_message(
    message: &str,
    full_secret_key: &str,
    salt: &str,
) -> Result<SealedMessage> {
    let sealed = encrypt_secret_bytes(message.as_bytes(), full_secret_key, salt)?;
    Ok(into_message(sealed))
}

/// `encryptSecretMessage` with a caller-chosen IV. See [`encrypt_secret_bytes_with_iv`].
#[cfg(any(test, feature = "test-vectors"))]
#[doc(hidden)]
pub fn encrypt_secret_message_with_iv(
    message: &str,
    full_secret_key: &str,
    salt: &str,
    iv: [u8; IV_LEN],
) -> Result<SealedMessage> {
    let sealed = seal_bytes(message.as_bytes(), full_secret_key, salt, iv)?;
    Ok(into_message(sealed))
}

fn into_message(sealed: SealedBytes) -> SealedMessage {
    let (iv, body) = sealed.encrypted_bytes.split_at(IV_LEN);
    SealedMessage {
        encrypted_message: format!("{}.{}", to_base64url(iv), to_base64url(body)),
        read_token: sealed.read_token,
        read_token_hash: sealed.read_token_hash,
    }
}

/// `decryptSecretMessage`. The plaintext must be UTF-8 ([`Error::InvalidUtf8`] otherwise; the
/// JavaScript would substitute U+FFFD, which would silently change a secret).
pub fn decrypt_secret_message(
    crypted_message: &str,
    full_secret_key: &str,
    salt: &str,
) -> Result<SecretString> {
    let mut parts = crypted_message.split('.');
    let (Some(iv), Some(body), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(Error::MalformedPayload);
    };
    if iv.is_empty() || body.is_empty() {
        return Err(Error::MalformedPayload);
    }
    let iv = from_base64url(iv)?;
    if iv.len() != IV_LEN {
        return Err(Error::MalformedPayload);
    }
    let body = from_base64url(body)?;
    let mut payload = Zeroizing::new(Vec::with_capacity(IV_LEN + body.len()));
    payload.extend_from_slice(&iv);
    payload.extend_from_slice(&body);

    let plain = decrypt_secret_bytes(&payload, full_secret_key, salt)?;
    let text = std::str::from_utf8(plain.expose()).map_err(|_| Error::InvalidUtf8)?;
    Ok(SecretString::new(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "K7bQ2mXp9vRt4nLw8zYc";

    #[test]
    fn spec_vectors_v1_v2() {
        let v1 = hash_secret_key(KEY, LEGACY_SALT);
        assert_eq!(
            v1.expose(),
            "5e6c13f429c1e6eb0c69bc2e67e98e7aa18db0a4bac73f943858694ac3fbe957"
        );
        assert_eq!(
            hash_read_token(v1.expose()),
            "3bfecb0a1d1bc37a3e70eb843af6578ee1fa34c19fd059a89dfbdda4523bf396"
        );
        let v2 = hash_secret_key(&format!("correct horse{KEY}"), LEGACY_SALT);
        assert_eq!(
            v2.expose(),
            "236c0385cdff9e6707c0ab1d20f936c0e6ab75dc5ce09170ca528cd39cc3a10f"
        );
    }

    #[test]
    fn spec_vector_v3_decrypts() {
        let plain = decrypt_secret_message(
            "9uCJlv0mLOve6cWh.-Z5xKVVauhg2NAM1n-AjlKZsT4m5sWjAYgKGql9AIl0",
            KEY,
            LEGACY_SALT,
        )
        .unwrap();
        assert_eq!(plain.expose(), "hello from 1time");
    }

    #[test]
    fn round_trip_text_and_bytes() {
        let sealed = encrypt_secret_message("héllo 🔐", KEY, SHORT_SALT).unwrap();
        assert_eq!(
            decrypt_secret_message(&sealed.encrypted_message, KEY, SHORT_SALT)
                .unwrap()
                .expose(),
            "héllo 🔐"
        );
        let bytes = [0u8, 1, 2, 250, 251, 252, 253, 254, 255];
        let sealed = encrypt_secret_bytes(&bytes, KEY, SHORT_SALT).unwrap();
        assert_eq!(
            decrypt_secret_bytes(&sealed.encrypted_bytes, KEY, SHORT_SALT)
                .unwrap()
                .expose(),
            bytes
        );
        // The v2 salt cannot open a v4 secret.
        assert_eq!(
            decrypt_secret_bytes(&sealed.encrypted_bytes, KEY, LEGACY_SALT).unwrap_err(),
            Error::DecryptionFailed
        );
    }

    #[test]
    fn two_encryptions_differ() {
        let a = encrypt_secret_message("same", KEY, SHORT_SALT).unwrap();
        let b = encrypt_secret_message("same", KEY, SHORT_SALT).unwrap();
        assert_ne!(a.encrypted_message, b.encrypted_message);
        assert_eq!(a.read_token.expose(), b.read_token.expose());
    }

    #[test]
    fn tampering_is_rejected() {
        let sealed = encrypt_secret_bytes(b"secret", KEY, SHORT_SALT).unwrap();
        for i in 0..sealed.encrypted_bytes.len() {
            let mut bad = sealed.encrypted_bytes.clone();
            bad[i] ^= 0x01;
            assert_eq!(
                decrypt_secret_bytes(&bad, KEY, SHORT_SALT).unwrap_err(),
                Error::DecryptionFailed
            );
        }
        let mut truncated = sealed.encrypted_bytes.clone();
        truncated.pop();
        assert_eq!(
            decrypt_secret_bytes(&truncated, KEY, SHORT_SALT).unwrap_err(),
            Error::DecryptionFailed
        );
        assert_eq!(
            decrypt_secret_bytes(&sealed.encrypted_bytes, "wrong", SHORT_SALT).unwrap_err(),
            Error::DecryptionFailed
        );
    }

    #[test]
    fn malformed_payloads_are_errors_not_panics() {
        assert_eq!(
            decrypt_secret_bytes(&[], KEY, SHORT_SALT).unwrap_err(),
            Error::MalformedPayload
        );
        assert_eq!(
            decrypt_secret_bytes(&[0; 12], KEY, SHORT_SALT).unwrap_err(),
            Error::MalformedPayload
        );
        for bad in [
            "",
            ".",
            "a",
            "a.",
            ".b",
            "a.b.c",
            "AAAA.AAAA",
            "AAECAwQFBgcICQoL.",
            "AAECAwQFBgcICQoL.!!!!",
            "AAECAwQFBgcICQoL.AA==",
            "AAECAwQFBgcICQo.AAAAAAAAAAAAAAAAAAAAAAAA",
            "é.é",
        ] {
            assert!(
                decrypt_secret_message(bad, KEY, SHORT_SALT).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn non_utf8_plaintext_is_an_error() {
        let sealed = encrypt_secret_bytes(&[0xff, 0xfe], KEY, SHORT_SALT).unwrap();
        let (iv, body) = sealed.encrypted_bytes.split_at(IV_LEN);
        let text = format!("{}.{}", to_base64url(iv), to_base64url(body));
        assert_eq!(
            decrypt_secret_message(&text, KEY, SHORT_SALT).unwrap_err(),
            Error::InvalidUtf8
        );
    }

    #[test]
    fn debug_hides_tokens() {
        let sealed = encrypt_secret_message("m", KEY, SHORT_SALT).unwrap();
        let shown = format!("{sealed:?}");
        assert!(!shown.contains(sealed.read_token.expose()));
    }
}
