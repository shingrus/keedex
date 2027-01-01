//! The pairing key: 32 random bytes made by the extension. It travels as standard base64 with
//! padding (44 characters), is zeroed on drop and is never printed. The app stores only its
//! hash ([`Key::hash_hex`]).

use std::fmt::{self, Write as _};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Serialize, Serializer};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// A 32-byte pairing key.
#[derive(Clone)]
pub struct Key(Zeroizing<[u8; 32]>);

impl Key {
    /// A key from its raw bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Key(Zeroizing::new(bytes))
    }

    /// Parses exactly 44 characters of standard base64 with padding that give 32 bytes.
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() != 44 {
            return None;
        }
        // 33: what 44 characters could decode to if they had no padding.
        let mut decoded = Zeroizing::new([0u8; 33]);
        let length = STANDARD.decode_slice(text, decoded.as_mut_slice()).ok()?;
        if length != 32 {
            return None;
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&decoded[..32]);
        Some(Key(key))
    }

    /// The key as it travels.
    pub fn to_base64(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::with_capacity(44));
        STANDARD.encode_string(self.0.as_slice(), &mut text);
        text
    }

    /// The lower-case hex SHA-256 of the 32 raw bytes.
    pub fn hash_hex(&self) -> String {
        let mut hex = String::with_capacity(64);
        for byte in Sha256::digest(self.0.as_slice()).as_slice() {
            // Writing to a `String` cannot fail.
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

impl Serialize for Key {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_base64())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZEROS: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn a_key_parses_from_44_characters_of_padded_base64() {
        let key = Key::from_bytes(std::array::from_fn(|i| (i * 8) as u8));
        let text = key.to_base64();
        assert_eq!(text.len(), 44);
        assert_eq!(Key::parse(&text).unwrap().hash_hex(), key.hash_hex());
        assert!(Key::parse(ZEROS).is_some());
    }

    #[test]
    fn wrong_length_bad_characters_and_missing_padding_are_refused() {
        let refused = [
            "",
            // 43: the padding is missing.
            &ZEROS[..43],
            // 45.
            &format!("{ZEROS}="),
            // 44 characters without padding: 33 bytes.
            &"A".repeat(44),
            // 44 characters with two padding characters: 31 bytes.
            &format!("{}==", "A".repeat(42)),
            // The URL-safe alphabet, spaces, and characters of more than one byte.
            &format!("-{}", &ZEROS[1..]),
            &format!("_{}", &ZEROS[1..]),
            &format!(" {}", &ZEROS[1..]),
            &format!("é{}", &ZEROS[2..]),
        ];
        for text in refused {
            assert!(Key::parse(text).is_none(), "{text:?} was accepted");
        }
    }

    #[test]
    fn the_hash_is_the_sha_256_of_the_raw_bytes_in_lower_case_hex() {
        assert_eq!(
            Key::from_bytes([0; 32]).hash_hex(),
            "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
        );
    }

    #[test]
    fn debug_output_shows_no_bytes_of_a_key() {
        let key = Key::from_bytes([0xab; 32]);
        assert_eq!(format!("{key:?}"), "Key(<redacted>)");
    }
}
