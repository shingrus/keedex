//! Alphabet, base64url, hex and random strings, as in `protocol.mjs`.

use crate::error::{Error, Result};
use crate::secret::SecretString;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

/// The 64-character alphabet of keys, tokens, markers and ids.
pub const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Bytes at or above this are discarded when drawing alphabet characters. With a 64-character
/// alphabet it is 256, so every byte is used and the draw is unbiased.
const RANDOM_CHAR_LIMIT: u16 = 256 - (256 % ALPHABET.len() as u16);

/// Fills `buf` from the operating system's random number generator.
pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::Rng)
}

/// `getRandomString`: `len` characters of the alphabet, drawn with rejection sampling.
pub fn random_string(len: usize) -> Result<SecretString> {
    // Both buffers are wiped on every path, including an early return on an RNG failure.
    let mut out = Zeroizing::new(String::with_capacity(len));
    let mut bytes = Zeroizing::new(vec![0u8; len.saturating_mul(2).max(16)]);
    while out.len() < len {
        fill_random(&mut bytes)?;
        for &byte in bytes.iter() {
            if u16::from(byte) >= RANDOM_CHAR_LIMIT {
                continue;
            }
            out.push(char::from(ALPHABET[usize::from(byte) % ALPHABET.len()]));
            if out.len() == len {
                break;
            }
        }
    }
    Ok(SecretString::new(std::mem::take(&mut *out)))
}

/// Index of an ASCII byte in the alphabet.
pub(crate) fn alphabet_index(byte: u8) -> Option<usize> {
    ALPHABET.iter().position(|&c| c == byte)
}

/// `toBase64Url`: URL-safe alphabet, no padding.
pub fn to_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Inverse of [`to_base64url`]. Stricter than the JavaScript `atob` path: padding, characters
/// outside the URL-safe alphabet and non-canonical trailing bits are rejected.
pub fn from_base64url(text: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| Error::MalformedPayload)
}

/// Lowercase hexadecimal.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_string_uses_only_the_alphabet() {
        let s = random_string(200).unwrap();
        assert_eq!(s.expose().len(), 200);
        assert!(s.expose().bytes().all(|b| alphabet_index(b).is_some()));
        assert_ne!(
            random_string(22).unwrap().expose(),
            random_string(22).unwrap().expose()
        );
    }

    #[test]
    fn base64url_round_trips_and_rejects_garbage() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len as u8).map(|b| b.wrapping_mul(37)).collect();
            assert_eq!(from_base64url(&to_base64url(&data)).unwrap(), data);
        }
        assert!(from_base64url("AAAA=").is_err());
        assert!(from_base64url("AA+/").is_err());
        assert!(from_base64url("A").is_err());
        assert!(from_base64url("A!AA").is_err());
    }

    #[test]
    fn hex_is_lowercase() {
        assert_eq!(to_hex(&[0, 1, 0xab, 0xff]), "0001abff");
    }
}
