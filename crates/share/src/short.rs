//! Short-link scheme (save scheme v4).
//!
//! A short link is `{origin}/v/#{token}`, `token = key(22 random) + marker(2)`. Everything else is
//! derived: the server id is `marker + base64url(HKDF(token, "id", 16 bytes))`, the AES key and
//! read token come from `token + passphrase`.

#[cfg(any(test, feature = "test-vectors"))]
use crate::crypto::{IV_LEN, encrypt_secret_bytes_with_iv, encrypt_secret_message_with_iv};
use crate::crypto::{
    SHORT_SALT, SealedBytes, SealedMessage, encrypt_secret_bytes, encrypt_secret_message,
    hash_read_token,
};
use crate::encoding::{fill_random, random_string, to_base64url, to_hex};
use crate::error::{Error, Result};
use crate::link::{SHORT_KEY_LEN, expiry_code, is_short_token};
use crate::secret::SecretString;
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

fn require_short_token(token: &str) -> Result<()> {
    if is_short_token(token) {
        Ok(())
    } else {
        Err(Error::InvalidToken)
    }
}

pub(crate) fn full_key(token: &str, passphrase: &str) -> Zeroizing<String> {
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
    use crate::test_support::open_short_message;

    const TOKEN: &str = "AbCdEfGhIjKlMnOpQrStUvBa";

    #[test]
    fn spec_vector_v6_derivation() {
        let plain = encrypt_short_secret_message("x", TOKEN, "").unwrap();
        assert_eq!(plain.id, "Ba2PbF8oDTGswHDoAF9jkS-g");
        assert_eq!(
            plain.sealed.read_token.expose(),
            "93cd872a75f87f25e162e516b450e698381eb831ed5027f93069315c9baa2482"
        );
        let protected = encrypt_short_secret_message("x", TOKEN, "correct horse").unwrap();
        assert_eq!(protected.id, plain.id);
        assert_eq!(
            protected.sealed.read_token.expose(),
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
        let message = &sealed.sealed.encrypted_message;
        assert_eq!(
            open_short_message(message, TOKEN, "pass phrase").as_deref(),
            Some("héllo 🔐")
        );
        for wrong in ["", "pass", "Pass phrase"] {
            assert_eq!(open_short_message(message, TOKEN, wrong), None);
            let other = encrypt_short_secret_message("x", TOKEN, wrong).unwrap();
            assert_eq!(other.id, sealed.id);
            assert_ne!(
                other.sealed.read_token.expose(),
                sealed.sealed.read_token.expose()
            );
        }
        assert_eq!(
            encrypt_short_secret_message("x", TOKEN, "pass phrase")
                .unwrap()
                .sealed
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
            assert_eq!(short_id(bad).unwrap_err(), Error::InvalidToken, "{bad:?}");
            assert!(encrypt_short_secret_message("x", bad, "").is_err());
        }
    }

    #[test]
    fn created_tokens_are_short_tokens() {
        let now = 1_796_126_400_000;
        let token = create_short_token(3600, now).unwrap();
        assert_eq!(token.expose().len(), 24);
        assert_eq!(&token.expose()[22..], expiry_code(now, 3600));
        assert!(is_short_token(token.expose()));
        assert_ne!(
            create_short_token(3600, now).unwrap().expose(),
            token.expose()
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
