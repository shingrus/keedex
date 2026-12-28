//! For tests only (behind `test-vectors`): Keedex itself never reads a link. Just enough of the
//! reader's side to show that what was saved opens with the link's token and the passphrase.

use crate::crypto::{IV_LEN, SHORT_SALT, cipher};
use crate::short::full_key;
use aes_gcm::Nonce;
use aes_gcm::aead::Aead;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The text in a short link's `secretMessage`, or `None` when it does not open.
pub fn open_short_message(
    encrypted_message: &str,
    token: &str,
    passphrase: &str,
) -> Option<String> {
    let (iv, body) = encrypted_message.split_once('.')?;
    let iv: [u8; IV_LEN] = URL_SAFE_NO_PAD.decode(iv).ok()?.try_into().ok()?;
    let body = URL_SAFE_NO_PAD.decode(body).ok()?;
    let plain = cipher(&full_key(token, passphrase), SHORT_SALT)
        .decrypt(&Nonce::from(iv), body.as_slice())
        .ok()?;
    String::from_utf8(plain).ok()
}
