//! Short-link scheme (save scheme v4) and the legacy read path.
//!
//! A short link is `{origin}/v/#{token}`, `token = key(22 random) + marker(2)`. Everything else is
//! derived: the server id is `marker + base64url(HKDF(token, "id", 16 bytes))`, the AES key and
//! read token come from `token + passphrase`.

#[cfg(any(test, feature = "test-vectors"))]
use crate::crypto::{IV_LEN, encrypt_secret_bytes_with_iv, encrypt_secret_message_with_iv};
use crate::crypto::{
    LEGACY_SALT, SHORT_SALT, SealedBytes, SealedMessage, decrypt_secret_bytes,
    decrypt_secret_message, encrypt_secret_bytes, encrypt_secret_message, hash_read_token,
    hash_secret_key,
};
use crate::encoding::{fill_random, random_string, to_base64url, to_hex};
use crate::error::{Error, Result};
use crate::link::{LinkFormat, SHORT_KEY_LEN, expiry_code, link_format};
use crate::secret::{SecretBytes, SecretString};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Save scheme sent as `v` with a client-made id.
pub const SHORT_SAVE_SCHEME_VERSION: u32 = 4;

/// `createShortToken`: 22 random characters plus the expiry marker for `now + duration`.
pub fn create_short_token(duration_secs: u64, now_ms: u64) -> Result<SecretString> {
    let key = random_string(SHORT_KEY_LEN)?;
    let mut token = String::with_capacity(SHORT_KEY_LEN + 2);
    token.push_str(key.expose());
    token.push_str(&expiry_code(now_ms, duration_secs));
    Ok(SecretString::new(token))
}

/// What the server and the reader derive from a short token.
#[derive(Debug)]
pub struct ShortLink {
    /// The 24-character server id (marker + 22 characters). Independent of the passphrase.
    pub id: String,
    /// 64 hex characters; presented to `/api/get`. Depends on the passphrase.
    pub read_token: SecretString,
}

fn require_short_token(token: &str) -> Result<()> {
    if link_format(token) == Some(LinkFormat::Short) {
        Ok(())
    } else {
        Err(Error::InvalidToken)
    }
}

fn full_key(token: &str, passphrase: &str) -> Zeroizing<String> {
    let mut full = Zeroizing::new(String::with_capacity(token.len() + passphrase.len()));
    full.push_str(token);
    full.push_str(passphrase);
    full
}

/// The server id of a short token: `marker + base64url(HKDF(token, salt v4, info "id", 16 bytes))`.
pub fn short_id(token: &str) -> Result<String> {
    require_short_token(token)?;
    let hkdf = Hkdf::<Sha256>::new(Some(SHORT_SALT.as_bytes()), token.as_bytes());
    let mut bits = Zeroizing::new([0u8; 16]);
    hkdf.expand(b"id", bits.as_mut_slice())
        .expect("16 bytes is a valid HKDF-SHA256 output length");
    Ok(format!(
        "{}{}",
        &token[SHORT_KEY_LEN..],
        to_base64url(bits.as_slice())
    ))
}

/// `deriveShortLink`: the id (passphrase-independent) and the read token (`token + passphrase`).
pub fn derive_short_link(token: &str, passphrase: &str) -> Result<ShortLink> {
    let id = short_id(token)?;
    let read_token = hash_secret_key(&full_key(token, passphrase), SHORT_SALT);
    Ok(ShortLink { id, read_token })
}

/// A sealed short secret plus the id to save it under.
#[derive(Debug)]
pub struct ShortSealedMessage {
    /// The 24-character id to send with the save.
    pub id: String,
    /// The ciphertext, read token and its hash.
    pub sealed: SealedMessage,
}

/// A sealed short byte payload plus the id to save it under.
#[derive(Debug)]
pub struct ShortSealedBytes {
    /// The 24-character id to send with the save.
    pub id: String,
    /// The ciphertext, read token and its hash.
    pub sealed: SealedBytes,
}

/// `encryptShortSecretMessage`.
pub fn encrypt_short_secret_message(
    message: &str,
    token: &str,
    passphrase: &str,
) -> Result<ShortSealedMessage> {
    let id = short_id(token)?;
    let sealed = encrypt_secret_message(message, &full_key(token, passphrase), SHORT_SALT)?;
    Ok(ShortSealedMessage { id, sealed })
}

/// [`encrypt_short_secret_message`] with a fixed IV, for tests. Never reuse an IV under one key.
#[cfg(any(test, feature = "test-vectors"))]
#[doc(hidden)]
pub fn encrypt_short_secret_message_with_iv(
    message: &str,
    token: &str,
    passphrase: &str,
    iv: [u8; IV_LEN],
) -> Result<ShortSealedMessage> {
    let id = short_id(token)?;
    let sealed =
        encrypt_secret_message_with_iv(message, &full_key(token, passphrase), SHORT_SALT, iv)?;
    Ok(ShortSealedMessage { id, sealed })
}

/// `encryptShortSecretBytes`.
pub fn encrypt_short_secret_bytes(
    secret: &[u8],
    token: &str,
    passphrase: &str,
) -> Result<ShortSealedBytes> {
    let id = short_id(token)?;
    let sealed = encrypt_secret_bytes(secret, &full_key(token, passphrase), SHORT_SALT)?;
    Ok(ShortSealedBytes { id, sealed })
}

/// [`encrypt_short_secret_bytes`] with a fixed IV, for tests. Never reuse an IV under one key.
#[cfg(any(test, feature = "test-vectors"))]
#[doc(hidden)]
pub fn encrypt_short_secret_bytes_with_iv(
    secret: &[u8],
    token: &str,
    passphrase: &str,
    iv: [u8; IV_LEN],
) -> Result<ShortSealedBytes> {
    let id = short_id(token)?;
    let sealed =
        encrypt_secret_bytes_with_iv(secret, &full_key(token, passphrase), SHORT_SALT, iv)?;
    Ok(ShortSealedBytes { id, sealed })
}

/// `decryptShortSecretMessage`.
pub fn decrypt_short_secret_message(
    crypted_message: &str,
    token: &str,
    passphrase: &str,
) -> Result<SecretString> {
    require_short_token(token)?;
    decrypt_secret_message(crypted_message, &full_key(token, passphrase), SHORT_SALT)
}

/// `decryptShortSecretBytes`.
pub fn decrypt_short_secret_bytes(
    encrypted_payload: &[u8],
    token: &str,
    passphrase: &str,
) -> Result<SecretBytes> {
    require_short_token(token)?;
    decrypt_secret_bytes(encrypted_payload, &full_key(token, passphrase), SHORT_SALT)
}

// ----- legacy links (read only) ------------------------------------------------------------

/// Legacy full key: the passphrase first, then the 20-character random key.
fn legacy_full_key(random_key: &str, passphrase: &str) -> Zeroizing<String> {
    full_key(passphrase, random_key)
}

/// Read token of a legacy link (salt v2, `passphrase + random_key`).
pub fn derive_legacy_read_token(random_key: &str, passphrase: &str) -> SecretString {
    hash_secret_key(&legacy_full_key(random_key, passphrase), LEGACY_SALT)
}

/// Decrypts a legacy text secret.
pub fn decrypt_legacy_secret_message(
    crypted_message: &str,
    random_key: &str,
    passphrase: &str,
) -> Result<SecretString> {
    decrypt_secret_message(
        crypted_message,
        &legacy_full_key(random_key, passphrase),
        LEGACY_SALT,
    )
}

// ----- burn token --------------------------------------------------------------------------

/// A burn token lets its holder delete a secret early. Keep it; the link holder does not get it.
#[derive(Debug)]
pub struct BurnToken {
    /// 64 lowercase hex characters from 32 random bytes. Never derived from the link.
    pub token: SecretString,
    /// SHA-256 over the token's hex string; sent as `burnTokenHash` on save.
    pub hash: String,
}

/// `createBurnToken`.
pub fn create_burn_token() -> Result<BurnToken> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    fill_random(bytes.as_mut_slice())?;
    let token = SecretString::new(to_hex(bytes.as_slice()));
    let hash = hash_read_token(token.expose());
    Ok(BurnToken { token, hash })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "AbCdEfGhIjKlMnOpQrStUvBa";

    #[test]
    fn spec_vector_v6_derivation() {
        let plain = derive_short_link(TOKEN, "").unwrap();
        assert_eq!(plain.id, "Ba2PbF8oDTGswHDoAF9jkS-g");
        assert_eq!(
            plain.read_token.expose(),
            "93cd872a75f87f25e162e516b450e698381eb831ed5027f93069315c9baa2482"
        );
        let protected = derive_short_link(TOKEN, "correct horse").unwrap();
        assert_eq!(protected.id, plain.id);
        assert_eq!(
            protected.read_token.expose(),
            "d417b1252ce098160c2cb90034ee253172d9aae982dae4bd1664debb01928209"
        );
    }

    #[test]
    fn spec_vector_v6_encryption_with_fixed_iv() {
        let iv: [u8; 12] = std::array::from_fn(|i| i as u8);
        let plain =
            encrypt_short_secret_message_with_iv("hello from 1time", TOKEN, "", iv).unwrap();
        assert_eq!(plain.id, "Ba2PbF8oDTGswHDoAF9jkS-g");
        assert_eq!(
            plain.sealed.encrypted_message,
            "AAECAwQFBgcICQoL.4tY_-7goDqcZGnxoiVqIFv2tEzF_2K8HFMJZvtfRLgc"
        );
        assert_eq!(
            plain.sealed.read_token_hash,
            "b8c478e99ddd29ced34cdc4f0d9fc22a570d7b7f175a0551dbbccb217e0fa514"
        );
        let protected =
            encrypt_short_secret_message_with_iv("hello from 1time", TOKEN, "correct horse", iv)
                .unwrap();
        assert_eq!(
            protected.sealed.encrypted_message,
            "AAECAwQFBgcICQoL.MaZYxDpW9Mj_w9Ci3Xl_yap3h0DQKRZP1VoJA7QGZFI"
        );
        assert_eq!(
            protected.sealed.read_token_hash,
            "4b7afc4fe8c3a13f8818291852b6a56598384e153afccd19154d037023006356"
        );
    }

    #[test]
    fn passphrase_round_trip_and_wrong_passphrase() {
        let sealed = encrypt_short_secret_message("héllo 🔐", TOKEN, "pass phrase").unwrap();
        assert_eq!(
            decrypt_short_secret_message(&sealed.sealed.encrypted_message, TOKEN, "pass phrase")
                .unwrap()
                .expose(),
            "héllo 🔐"
        );
        for wrong in ["", "pass", "Pass phrase"] {
            assert_eq!(
                decrypt_short_secret_message(&sealed.sealed.encrypted_message, TOKEN, wrong)
                    .unwrap_err(),
                Error::DecryptionFailed
            );
            assert_eq!(derive_short_link(TOKEN, wrong).unwrap().id, sealed.id);
            assert_ne!(
                derive_short_link(TOKEN, wrong).unwrap().read_token.expose(),
                sealed.sealed.read_token.expose()
            );
        }
        assert_eq!(
            derive_short_link(TOKEN, "pass phrase")
                .unwrap()
                .read_token
                .expose(),
            sealed.sealed.read_token.expose()
        );
    }

    #[test]
    fn invalid_tokens_are_errors() {
        for bad in [
            "",
            "short",
            "kkkkkkkkkkkkkkkkkkkkkkA_",
            "AbCdEfGhIjKlMnOpQrStUvBaX",
            "ééééééééééééééééééééééé",
        ] {
            assert_eq!(
                derive_short_link(bad, "").unwrap_err(),
                Error::InvalidToken,
                "{bad:?}"
            );
            assert!(encrypt_short_secret_message("x", bad, "").is_err());
            assert!(decrypt_short_secret_message("a.b", bad, "").is_err());
        }
    }

    #[test]
    fn created_tokens_are_short_tokens() {
        let now = 1_796_126_400_000;
        let token = create_short_token(3600, now).unwrap();
        assert_eq!(token.expose().len(), 24);
        assert_eq!(&token.expose()[22..], expiry_code(now, 3600));
        assert_eq!(link_format(token.expose()), Some(LinkFormat::Short));
        assert_ne!(
            create_short_token(3600, now).unwrap().expose(),
            token.expose()
        );
    }

    #[test]
    fn legacy_read_path() {
        let key = "K7bQ2mXp9vRt4nLw8zYc";
        assert_eq!(
            derive_legacy_read_token(key, "").expose(),
            "5e6c13f429c1e6eb0c69bc2e67e98e7aa18db0a4bac73f943858694ac3fbe957"
        );
        assert_eq!(
            derive_legacy_read_token(key, "correct horse").expose(),
            "236c0385cdff9e6707c0ab1d20f936c0e6ab75dc5ce09170ca528cd39cc3a10f"
        );
        assert_eq!(
            decrypt_legacy_secret_message(
                "9uCJlv0mLOve6cWh.-Z5xKVVauhg2NAM1n-AjlKZsT4m5sWjAYgKGql9AIl0",
                key,
                ""
            )
            .unwrap()
            .expose(),
            "hello from 1time"
        );
    }

    #[test]
    fn burn_tokens() {
        let a = create_burn_token().unwrap();
        assert_eq!(a.token.expose().len(), 64);
        assert_eq!(a.hash, hash_read_token(a.token.expose()));
        assert_ne!(
            a.token.expose(),
            create_burn_token().unwrap().token.expose()
        );
        assert!(!format!("{a:?}").contains(a.token.expose()));
    }
}
