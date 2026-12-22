//! Time-based one-time passwords (RFC 6238) from the fields KeePass clients keep on an entry.
//!
//! The algorithm is written directly on RustCrypto's `hmac`, `sha1` and `sha2`. Base32, hex and
//! base64 decoders are small and local so that they can be lenient about what users paste
//! (lowercase, spaces of any kind, missing padding) and so that error values never contain
//! text taken from a field: every [`TotpError`] variant is payload-free or carries a
//! `&'static str` chosen by this code.
//!
//! Supported entry formats, in the order KeePassXC consults them (the first that is present
//! decides; if it is present but invalid that is an error, there is no fall-through):
//!
//! 1. Legacy KeePassXC / TrayTOTP, used only when a `TOTP Settings` field exists (`period;digits`,
//!    where digits `S` means Steam): `TOTP Seed` (base32) is its key. Settings without a seed
//!    are an error.
//! 2. `otp`, in one of these shapes:
//!    - an `otpauth://totp/...` URI (the label may be missing: `otpauth://totp?secret=...`);
//!    - Bitwarden's `steam://<base32 secret>` (Steam encoding, 30 second period);
//!    - the KeeOtp query string `key=<base32>&size=6&step=30&otpHashMode=Sha1`;
//!    - a bare base32 secret.
//! 3. KeePass 2 native: `TimeOtp-Secret-Base32` / `-Hex` / `-Base64` / `TimeOtp-Secret` (UTF-8
//!    text), with `TimeOtp-Length`, `TimeOtp-Period` and `TimeOtp-Algorithm`.
//! 4. As a last fallback, a lone `TOTP Seed` with the default settings (6 digits, 30 seconds).
//!
//! In `otpauth` and KeeOtp strings a parameter's value is percent-decoded only when we use the
//! parameter, so a malformed value in one we ignore (`issuer=%ZZ`) does not fail the entry.
//!
//! Digits may be 1 to 10 and the period 1 to 86400 seconds, as in KeePassXC.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";
const STEAM_DIGITS: u32 = 5;
const DEFAULT_DIGITS: u32 = 6;
const DEFAULT_PERIOD: u64 = 30;
const MAX_DIGITS: u32 = 10;
const MAX_PERIOD: u64 = 86_400;
const HOTP_DESCRIPTION: &str = "HOTP (counter-based)";

/// Why a one-time password could not be set up or computed. No variant holds text from a field:
/// a secret pasted into the wrong place never ends up in an error message or a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TotpError {
    #[error("the secret is not valid base32")]
    InvalidBase32,
    #[error("the secret is not valid hex")]
    InvalidHex,
    #[error("the secret is not valid base64")]
    InvalidBase64,
    #[error("the secret is empty")]
    EmptySecret,
    #[error("the one-time password configuration has no secret")]
    MissingSecret,
    #[error("digits must be between 1 and 10")]
    InvalidDigits,
    #[error("the period must be between 1 and 86400 seconds")]
    InvalidPeriod,
    #[error("`{0}` is not a number")]
    InvalidNumber(&'static str),
    #[error("unknown hash algorithm")]
    UnknownAlgorithm,
    #[error("not supported: {0}")]
    Unsupported(&'static str),
    #[error("malformed one-time password URI")]
    InvalidUri,
    #[error("the system clock is before 1970")]
    ClockBeforeEpoch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Encoding {
    /// Decimal digits, zero-padded.
    Standard,
    /// Steam Guard: five characters from a 26-letter alphabet.
    Steam,
}

/// Everything needed to compute codes for one entry. The fields are private so that the
/// invariants checked in [`TotpConfig::new`] always hold; the secret has no getter.
#[derive(Clone)]
pub struct TotpConfig {
    /// The shared key, wiped on drop.
    secret: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    /// Length of the code, 1 to 10. Always 5 for [`Encoding::Steam`].
    digits: u32,
    /// Seconds a code stays valid, 1 to 86400.
    period: u64,
    encoding: Encoding,
}

impl fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret", &"***")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("encoding", &self.encoding)
            .finish()
    }
}

/// A code and how long it stays valid. The code is held in a buffer that is wiped on drop, and
/// `Debug` never prints it.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpCode {
    code: Zeroizing<String>,
    digits: u32,
    period: u64,
    seconds_remaining: u64,
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCode")
            .field("code", &"***")
            .field("period", &self.period)
            .field("seconds_remaining", &self.seconds_remaining)
            .finish()
    }
}

impl TotpCode {
    /// Zero-padded decimal digits, or the Steam characters.
    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn digits(&self) -> u32 {
        self.digits
    }

    pub fn period(&self) -> u64 {
        self.period
    }

    /// Whole seconds until the next code; between 1 and `period`.
    pub fn seconds_remaining(&self) -> u64 {
        self.seconds_remaining
    }
}

impl TotpConfig {
    /// Validate and build a configuration. The secret is taken by value (and wiped on drop), so
    /// no extra copy is made. `digits` must be 1 to 10 and `period` 1 to 86400. For
    /// [`Encoding::Steam`] `digits` is ignored and set to 5.
    pub fn new(
        secret: Zeroizing<Vec<u8>>,
        algorithm: Algorithm,
        digits: u32,
        period: u64,
        encoding: Encoding,
    ) -> Result<Self, TotpError> {
        if secret.is_empty() {
            return Err(TotpError::EmptySecret);
        }
        if !(1..=MAX_PERIOD).contains(&period) {
            return Err(TotpError::InvalidPeriod);
        }
        let digits = match encoding {
            Encoding::Steam => STEAM_DIGITS,
            Encoding::Standard => {
                if !(1..=MAX_DIGITS).contains(&digits) {
                    return Err(TotpError::InvalidDigits);
                }
                digits
            }
        };
        Ok(Self {
            secret,
            algorithm,
            digits,
            period,
            encoding,
        })
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub fn digits(&self) -> u32 {
        self.digits
    }

    pub fn period(&self) -> u64 {
        self.period
    }

    pub fn encoding(&self) -> Encoding {
        self.encoding
    }

    /// Whether [`TotpConfig::from_fields`] would return `Ok(Some(_))` or `Err(_)` for these
    /// fields, that is, whether the entry has a one-time password configuration, valid or not.
    /// It follows the same field precedence but only looks at which fields are present: nothing
    /// is decoded, validated or copied, so it is cheap enough to run for every entry of a list.
    pub fn is_configured<'a>(lookup: impl Fn(&str) -> Option<&'a str>) -> bool {
        let present = |name: &str| lookup(name).is_some_and(|v| !v.trim().is_empty());
        // `TOTP Settings` counts even when blank, as in `from_fields`.
        lookup("TOTP Settings").is_some()
            || present("otp")
            || present("TimeOtp-Secret-Base32")
            || present("TimeOtp-Secret-Hex")
            || present("TimeOtp-Secret-Base64")
            || present("TimeOtp-Secret")
            || present("TOTP Seed")
    }

    /// Read the configuration from an entry's fields. `lookup` returns a field's value by its
    /// exact name. `Ok(None)` when the entry has no one-time password fields; see
    /// [`TotpConfig::is_configured`] for the cheap check of the same thing.
    pub fn from_fields<'a>(
        lookup: impl Fn(&str) -> Option<&'a str>,
    ) -> Result<Option<Self>, TotpError> {
        let get = |name: &str| lookup(name).map(str::trim).filter(|v| !v.is_empty());

        // Legacy KeePassXC / TrayTOTP, but only when `TOTP Settings` exists (even blank), as
        // in KeePassXC: the seed is then the key, and a missing seed is an error.
        if lookup("TOTP Settings").is_some() {
            let seed = get("TOTP Seed").ok_or(TotpError::MissingSecret)?;
            return legacy(seed, get("TOTP Settings")).map(Some);
        }

        if let Some(otp) = get("otp") {
            return from_otp_field(otp).map(Some);
        }

        // KeePass 2 native fields.
        let secret = if let Some(v) = get("TimeOtp-Secret-Base32") {
            Some(decode_base32(v)?)
        } else if let Some(v) = get("TimeOtp-Secret-Hex") {
            Some(decode_hex(v)?)
        } else if let Some(v) = get("TimeOtp-Secret-Base64") {
            Some(decode_base64(v)?)
        } else {
            // Plain text is taken as is, not trimmed.
            lookup("TimeOtp-Secret")
                .filter(|v| !v.trim().is_empty())
                .map(|v| Zeroizing::new(v.as_bytes().to_vec()))
        };
        if let Some(secret) = secret {
            let digits = match get("TimeOtp-Length") {
                Some(v) => parse_num(v, "TimeOtp-Length")?,
                None => DEFAULT_DIGITS,
            };
            let period = match get("TimeOtp-Period") {
                Some(v) => parse_num(v, "TimeOtp-Period")?,
                None => DEFAULT_PERIOD,
            };
            let algorithm = match get("TimeOtp-Algorithm") {
                Some(v) => parse_algorithm(v)?,
                None => Algorithm::Sha1,
            };
            return Self::new(secret, algorithm, digits, period, Encoding::Standard).map(Some);
        }

        // Last resort: a lone `TOTP Seed` with the default settings.
        if let Some(seed) = get("TOTP Seed") {
            return legacy(seed, None).map(Some);
        }

        Ok(None)
    }

    /// This configuration as a value for the `otp` field that reads back as the same
    /// configuration (an `otpauth://` URI with the key, the hash, the digits and the period, and
    /// `encoder=steam` for Steam Guard): what [`crate::NewEntry::with_totp`] takes to make an
    /// entry with the same codes from a configuration that was kept in other fields.
    pub(crate) fn to_otp_value(&self) -> Zeroizing<String> {
        use std::fmt::Write as _;
        const PREFIX: &str = "otpauth://totp/Keedex?secret=";
        // Everything after the key: the longest hash name, a number of digits and a period (each
        // at most 20 characters) and the encoder. The string is made at its full size, so that
        // it never grows, and growing never leaves a copy of part of the key in memory that is
        // freed without being wiped.
        const REST: usize = "&algorithm=SHA512&digits=&period=&encoder=steam".len() + 2 * 20;
        let key = encode_base32(&self.secret);
        let mut uri = Zeroizing::new(String::with_capacity(PREFIX.len() + key.len() + REST));
        uri.push_str(PREFIX);
        uri.push_str(&key);
        uri.push_str("&algorithm=");
        uri.push_str(match self.algorithm {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        });
        // Digits and period are not secret; writing them in place makes no copy of the rest.
        let _ = write!(uri, "&digits={}&period={}", self.digits, self.period);
        if self.encoding == Encoding::Steam {
            uri.push_str("&encoder=steam");
        }
        uri
    }

    /// The code for the time `unix_seconds` (seconds since 1970-01-01 UTC).
    pub fn code_at(&self, unix_seconds: u64) -> TotpCode {
        let counter = unix_seconds / self.period;
        let value = truncated_hotp(self.algorithm, &self.secret, counter);
        let code = match self.encoding {
            Encoding::Standard => {
                let modulus = 10u64.pow(self.digits);
                format!(
                    "{:0width$}",
                    u64::from(value) % modulus,
                    width = self.digits as usize
                )
            }
            Encoding::Steam => {
                let mut v = value;
                let mut out = String::with_capacity(STEAM_DIGITS as usize);
                for _ in 0..STEAM_DIGITS {
                    out.push(STEAM_ALPHABET[(v % 26) as usize] as char);
                    v /= 26;
                }
                out
            }
        };
        TotpCode {
            code: Zeroizing::new(code),
            digits: self.digits,
            period: self.period,
            seconds_remaining: self.period - unix_seconds % self.period,
        }
    }

    /// The code for `time`. An error if `time` is before 1970.
    pub fn code_at_system_time(&self, time: SystemTime) -> Result<TotpCode, TotpError> {
        let since = time
            .duration_since(UNIX_EPOCH)
            .map_err(|_| TotpError::ClockBeforeEpoch)?;
        Ok(self.code_at(since.as_secs()))
    }

    /// The code for the current system time. An error if the clock reads before 1970.
    pub fn code_now(&self) -> Result<TotpCode, TotpError> {
        self.code_at_system_time(SystemTime::now())
    }
}

/// The legacy KeePassXC / TrayTOTP format: a base32 `seed` and `settings` as `period;digits`
/// (digits `S` means Steam), with the defaults for whatever is missing.
fn legacy(seed: &str, settings: Option<&str>) -> Result<TotpConfig, TotpError> {
    let secret = decode_base32(seed)?;
    let mut period = DEFAULT_PERIOD;
    let mut digits = DEFAULT_DIGITS;
    let mut encoding = Encoding::Standard;
    if let Some(settings) = settings {
        let mut parts = settings.split(';').map(str::trim);
        if let Some(p) = parts.next().filter(|p| !p.is_empty()) {
            period = parse_num(p, "TOTP Settings")?;
        }
        if let Some(d) = parts.next().filter(|d| !d.is_empty()) {
            if d.eq_ignore_ascii_case("s") {
                encoding = Encoding::Steam;
            } else {
                digits = parse_num(d, "TOTP Settings")?;
            }
        }
    }
    TotpConfig::new(secret, Algorithm::Sha1, digits, period, encoding)
}

fn parse_num<T: std::str::FromStr>(v: &str, field: &'static str) -> Result<T, TotpError> {
    v.trim()
        .parse()
        .map_err(|_| TotpError::InvalidNumber(field))
}

fn parse_algorithm(v: &str) -> Result<Algorithm, TotpError> {
    match v.trim().to_ascii_uppercase().as_str() {
        "SHA1" | "SHA-1" | "HMAC-SHA-1" | "HMAC-SHA1" => Ok(Algorithm::Sha1),
        "SHA256" | "SHA-256" | "HMAC-SHA-256" | "HMAC-SHA256" => Ok(Algorithm::Sha256),
        "SHA512" | "SHA-512" | "HMAC-SHA-512" | "HMAC-SHA512" => Ok(Algorithm::Sha512),
        _ => Err(TotpError::UnknownAlgorithm),
    }
}

// ---------------------------------------------------------------------------------------------
// HOTP core (RFC 4226)

/// HMAC, dynamic truncation, and a wipe of the MAC output, all in one place.
fn hotp_with<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> u32 {
    // HMAC accepts keys of any length, so this cannot fail.
    let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(msg);
    let mut digest = mac.finalize().into_bytes();
    let value = truncate(&digest);
    digest.as_mut_slice().zeroize();
    value
}

/// Dynamic truncation (RFC 4226 section 5.3): the 31-bit integer selected by the low nibble of
/// the last byte.
fn truncate(digest: &[u8]) -> u32 {
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ])
}

fn truncated_hotp(algorithm: Algorithm, key: &[u8], counter: u64) -> u32 {
    let msg = counter.to_be_bytes();
    match algorithm {
        Algorithm::Sha1 => hotp_with::<Hmac<Sha1>>(key, &msg),
        Algorithm::Sha256 => hotp_with::<Hmac<Sha256>>(key, &msg),
        Algorithm::Sha512 => hotp_with::<Hmac<Sha512>>(key, &msg),
    }
}

// ---------------------------------------------------------------------------------------------
// The `otp` field: otpauth URIs, steam://, KeeOtp, bare base32

/// `s` without a leading `prefix`, compared ASCII case-insensitively. Never panics on non-ASCII.
fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

fn from_otp_field(otp: &str) -> Result<TotpConfig, TotpError> {
    if let Some(rest) = strip_prefix_ci(otp, "otpauth://") {
        return from_otpauth(rest);
    }
    if let Some(rest) = strip_prefix_ci(otp, "steam://") {
        // Bitwarden's form: only the secret, always Steam, 30 seconds.
        return TotpConfig::new(
            decode_base32(rest)?,
            Algorithm::Sha1,
            STEAM_DIGITS,
            DEFAULT_PERIOD,
            Encoding::Steam,
        );
    }
    if has_key_item(otp) {
        return from_keeotp(otp);
    }
    // A bare base32 secret.
    TotpConfig::new(
        decode_base32(otp)?,
        Algorithm::Sha1,
        DEFAULT_DIGITS,
        DEFAULT_PERIOD,
        Encoding::Standard,
    )
}

/// The canonical base32 form of `otp` (upper case, no spaces or padding) when it is a bare
/// secret, the last shape [`from_otp_field`] tries; `None` when it is an `otpauth://` URI, a
/// `steam://` secret or a KeeOtp query string, which are stored as they are.
pub(crate) fn canonical_bare_secret(otp: &str) -> Result<Option<Zeroizing<String>>, TotpError> {
    let otp = otp.trim();
    if strip_prefix_ci(otp, "otpauth://").is_some()
        || strip_prefix_ci(otp, "steam://").is_some()
        || has_key_item(otp)
    {
        return Ok(None);
    }
    Ok(Some(encode_base32(&decode_base32(otp)?)))
}

/// The URI KeePassXC 2.7 writes for an entry set up with default settings
/// (`otpauth://totp/%1:%2?secret=%3&period=%4&digits=%5&issuer=%1`, from its own binary), with
/// the hash algorithm spelled out: `otpauth://totp/<title>:<user name>?secret=<secret>&period=30&
/// digits=6&algorithm=SHA1&issuer=<title>`. Title and user name are percent-encoded; when empty,
/// KeePassXC's `KeePassXC` and `none` stand in. `secret` is canonical base32.
pub(crate) fn default_uri(secret: &str, title: &str, user_name: &str) -> Zeroizing<String> {
    let issuer = percent_encode(if title.is_empty() { "KeePassXC" } else { title });
    let account = percent_encode(if user_name.is_empty() {
        "none"
    } else {
        user_name
    });
    let mut uri = Zeroizing::new(String::new());
    uri.push_str("otpauth://totp/");
    uri.push_str(&issuer);
    uri.push(':');
    uri.push_str(&account);
    uri.push_str("?secret=");
    uri.push_str(secret);
    uri.push_str("&period=30&digits=6&algorithm=SHA1&issuer=");
    uri.push_str(&issuer);
    uri
}

/// Percent-encode everything but the unreserved characters of RFC 3986, as Qt's
/// `QUrl::toPercentEncoding` does. In a buffer that is wiped on drop: a title can be protected.
fn percent_encode(text: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(char::from(HEX[usize::from(byte >> 4)]));
                out.push(char::from(HEX[usize::from(byte & 15)]));
            }
        }
    }
    out
}

/// Base32 (RFC 4648 alphabet, upper case) without padding.
fn encode_base32(bytes: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 8 / 5 + 1));
    let mut acc: u32 = 0;
    let mut have: u32 = 0;
    for &byte in bytes {
        acc = (acc << 8) | u32::from(byte);
        have += 8;
        while have >= 5 {
            have -= 5;
            out.push(char::from(ALPHABET[((acc >> have) & 31) as usize]));
        }
        acc &= (1 << have) - 1;
    }
    if have > 0 {
        out.push(char::from(ALPHABET[((acc << (5 - have)) & 31) as usize]));
    }
    out
}

/// `rest` is everything after `otpauth://`: `totp/label?query`, or `totp?query`.
fn from_otpauth(rest: &str) -> Result<TotpConfig, TotpError> {
    // The type ends at the first `/` or `?`, whichever comes first.
    let sep = rest.find(['/', '?']).ok_or(TotpError::InvalidUri)?;
    let kind = &rest[..sep];
    match kind.to_ascii_lowercase().as_str() {
        "totp" => {}
        "hotp" => return Err(TotpError::Unsupported(HOTP_DESCRIPTION)),
        _ => return Err(TotpError::Unsupported("unknown otpauth type")),
    }
    // The query starts at the first `?` after the type; a `/` or `?` inside it is just text.
    let after = &rest[sep..];
    let query = after.split_once('?').map(|(_, q)| q).unwrap_or("");
    // Strip a fragment if present.
    let query = query.split('#').next().unwrap_or("");

    let mut secret = None;
    let mut algorithm = Algorithm::Sha1;
    let mut digits = DEFAULT_DIGITS;
    let mut period = DEFAULT_PERIOD;
    let mut encoding = Encoding::Standard;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, raw) = pair.split_once('=').unwrap_or((pair, ""));
        let key = key.to_ascii_lowercase();
        // Only the parameters we use are decoded: a malformed value in any other one
        // (`issuer=%ZZ`) must not fail the entry.
        if !matches!(
            key.as_str(),
            "secret" | "algorithm" | "digits" | "period" | "encoder"
        ) {
            continue;
        }
        let value = percent_decode(raw)?;
        match key.as_str() {
            "secret" => secret = Some(decode_base32(&value)?),
            "algorithm" => algorithm = parse_algorithm(&value)?,
            "digits" => digits = parse_num(&value, "digits")?,
            "period" => period = parse_num(&value, "period")?,
            "encoder" => {
                encoding = if value.is_empty() {
                    Encoding::Standard
                } else if value.eq_ignore_ascii_case("steam") {
                    Encoding::Steam
                } else {
                    return Err(TotpError::Unsupported("unknown encoder"));
                }
            }
            _ => {}
        }
    }
    let secret = secret.ok_or(TotpError::MissingSecret)?;
    TotpConfig::new(secret, algorithm, digits, period, encoding)
}

/// Does `s` look like a query string with a `key=` item (the KeeOtp format)?
fn has_key_item(s: &str) -> bool {
    s.split('&').any(|pair| {
        pair.split_once('=')
            .is_some_and(|(name, _)| name.eq_ignore_ascii_case("key"))
    })
}

/// KeeOtp: `key=<base32>&size=6&step=30&otpHashMode=Sha1&type=Totp`.
fn from_keeotp(query: &str) -> Result<TotpConfig, TotpError> {
    let mut secret = None;
    let mut algorithm = Algorithm::Sha1;
    let mut digits = DEFAULT_DIGITS;
    let mut period = DEFAULT_PERIOD;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (name, raw) = pair.split_once('=').unwrap_or((pair, ""));
        let name = name.to_ascii_lowercase();
        // Only the parameters we use are decoded, as in `from_otpauth`.
        if !matches!(
            name.as_str(),
            "key" | "size" | "step" | "otphashmode" | "type"
        ) {
            continue;
        }
        let value = percent_decode(raw)?;
        match name.as_str() {
            "key" => secret = Some(decode_base32(&value)?),
            "size" => digits = parse_num(&value, "size")?,
            "step" => period = parse_num(&value, "step")?,
            "otphashmode" => algorithm = parse_algorithm(&value)?,
            "type" => {
                if value.eq_ignore_ascii_case("hotp") {
                    return Err(TotpError::Unsupported(HOTP_DESCRIPTION));
                } else if !value.is_empty() && !value.eq_ignore_ascii_case("totp") {
                    return Err(TotpError::Unsupported("unknown KeeOtp type"));
                }
            }
            _ => {}
        }
    }
    let secret = secret.ok_or(TotpError::MissingSecret)?;
    TotpConfig::new(secret, algorithm, digits, period, Encoding::Standard)
}

fn percent_decode(s: &str) -> Result<Zeroizing<String>, TotpError> {
    let bytes = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = bytes.get(i + 1..i + 3).ok_or(TotpError::InvalidUri)?;
                let hi = hex_val(hex[0]).ok_or(TotpError::InvalidUri)?;
                let lo = hex_val(hex[1]).ok_or(TotpError::InvalidUri)?;
                out.push(hi << 4 | lo);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    match String::from_utf8(std::mem::take(&mut *out)) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(e) => {
            // The error owns the decoded bytes; wipe them before dropping it.
            let mut bytes = e.into_bytes();
            bytes.zeroize();
            Err(TotpError::InvalidUri)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Decoders. All are lenient about whitespace and padding and return wiped-on-drop buffers.

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(s: &str) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    // Never more than one byte per two input bytes (plus one), so the buffer cannot reallocate.
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() / 2 + 1));
    let mut high: Option<u8> = None;
    for c in s.chars() {
        if c.is_whitespace() {
            continue;
        }
        let v = u8::try_from(c)
            .ok()
            .and_then(hex_val)
            .ok_or(TotpError::InvalidHex)?;
        match high.take() {
            Some(hi) => out.push(hi << 4 | v),
            None => high = Some(v),
        }
    }
    if high.is_some() {
        return Err(TotpError::InvalidHex);
    }
    if out.is_empty() {
        return Err(TotpError::EmptySecret);
    }
    Ok(out)
}

/// Decode `bits`-per-symbol text (base32: 5, base64: 6) using `value` to map a symbol.
fn decode_bits(
    s: &str,
    bits: u32,
    value: impl Fn(u8) -> Option<u8>,
    invalid: TotpError,
) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() * bits as usize / 8 + 1));
    let mut acc: u32 = 0;
    let mut have: u32 = 0;
    let mut symbols = 0usize;
    for c in s.chars() {
        // Any Unicode whitespace (a pasted no-break space, say) is skipped.
        if c.is_whitespace() || c == '=' || (c == '-' && bits == 5) {
            continue;
        }
        let v = u8::try_from(c).ok().and_then(&value).ok_or(invalid)?;
        symbols += 1;
        acc = (acc << bits) | u32::from(v);
        have += bits;
        if have >= 8 {
            have -= 8;
            out.push((acc >> have) as u8);
            acc &= (1 << have) - 1;
        }
    }
    if symbols == 0 {
        return Err(TotpError::EmptySecret);
    }
    // A trailing group that cannot hold even one byte of data is a truncated paste.
    let leftover_ok = match bits {
        5 => matches!(symbols % 8, 0 | 2 | 4 | 5 | 7),
        _ => matches!(symbols % 4, 0 | 2 | 3),
    };
    if !leftover_ok {
        return Err(invalid);
    }
    if out.is_empty() {
        return Err(TotpError::EmptySecret);
    }
    Ok(out)
}

fn decode_base32(s: &str) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    decode_bits(
        s,
        5,
        |b| match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a'),
            b'2'..=b'7' => Some(b - b'2' + 26),
            _ => None,
        },
        TotpError::InvalidBase32,
    )
}

/// Standard and URL-safe alphabets are both accepted.
fn decode_base64(s: &str) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    decode_bits(
        s,
        6,
        |b| match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        },
        TotpError::InvalidBase64,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::Duration;

    const SEED_SHA1: &[u8] = b"12345678901234567890";
    const SEED_SHA256: &[u8] = b"12345678901234567890123456789012";
    const SEED_SHA512: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    fn z(secret: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(secret.to_vec())
    }

    fn cfg(secret: &[u8], algorithm: Algorithm, digits: u32) -> TotpConfig {
        TotpConfig::new(z(secret), algorithm, digits, 30, Encoding::Standard).unwrap()
    }

    #[test]
    fn the_otp_value_is_built_at_its_full_size_and_reads_back() {
        // The longest values: a 64-byte key, SHA-512, the Steam encoder, long numbers. The string
        // never grows (a growing string leaves freed, unwiped copies of part of the key).
        let longest = TotpConfig::new(
            z(SEED_SHA512),
            Algorithm::Sha512,
            10,
            86_400,
            Encoding::Steam,
        )
        .unwrap();
        for config in [
            longest,
            cfg(SEED_SHA1, Algorithm::Sha1, 6),
            cfg(SEED_SHA256, Algorithm::Sha256, 8),
        ] {
            let value = config.to_otp_value();
            let key = encode_base32(&config.secret);
            let initial = "otpauth://totp/Keedex?secret=".len()
                + key.len()
                + "&algorithm=SHA512&digits=&period=&encoder=steam".len()
                + 2 * 20;
            assert_eq!(value.capacity(), initial, "it grew: {}", value.len());
            let back = TotpConfig::from_fields(|name| (name == "otp").then_some(value.as_str()))
                .unwrap()
                .unwrap();
            assert_eq!(
                back.code_at(1_111_111_111).code.as_str(),
                config.code_at(1_111_111_111).code.as_str()
            );
        }
    }

    /// RFC 6238 Appendix B.
    #[test]
    fn rfc6238_vectors() {
        let times = [
            59u64,
            1_111_111_109,
            1_111_111_111,
            1_234_567_890,
            2_000_000_000,
            20_000_000_000,
        ];
        let table: [(&[u8], Algorithm, [&str; 6]); 3] = [
            (
                SEED_SHA1,
                Algorithm::Sha1,
                [
                    "94287082", "07081804", "14050471", "89005924", "69279037", "65353130",
                ],
            ),
            (
                SEED_SHA256,
                Algorithm::Sha256,
                [
                    "46119246", "68084774", "67062674", "91819424", "90698825", "77737706",
                ],
            ),
            (
                SEED_SHA512,
                Algorithm::Sha512,
                [
                    "90693936", "25091201", "99943326", "93441116", "38618901", "47863826",
                ],
            ),
        ];
        for (seed, algorithm, expected) in table {
            let c = cfg(seed, algorithm, 8);
            for (t, want) in times.iter().zip(expected) {
                assert_eq!(c.code_at(*t).code(), want, "{algorithm:?} at {t}");
            }
        }
    }

    /// RFC 4226 section 5.4: the worked truncation example.
    #[test]
    fn rfc4226_truncation() {
        let digest: Vec<u8> = (0..40)
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(&"1f8698690e02ca16618550ef7f19da8e945b555a"[i..i + 2], 16)
                    .unwrap()
            })
            .collect();
        assert_eq!(truncate(&digest), 0x50ef_7f19);
        assert_eq!(truncate(&digest) % 1_000_000, 872_921);
    }

    /// RFC 4226 Appendix D: HOTP values for counters 0..=9.
    #[test]
    fn rfc4226_hotp_values() {
        let want = [
            755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489,
        ];
        for (counter, want) in want.iter().enumerate() {
            let v = truncated_hotp(Algorithm::Sha1, SEED_SHA1, counter as u64);
            assert_eq!(v % 1_000_000, *want, "counter {counter}");
        }
    }

    #[test]
    fn six_digits_by_default_and_zero_padded() {
        let map = HashMap::from([(
            "otp".to_string(),
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string(),
        )]);
        let c = TotpConfig::from_fields(|k| map.get(k).map(String::as_str))
            .unwrap()
            .unwrap();
        assert_eq!(c.digits, 6);
        assert_eq!(c.period, 30);
        assert_eq!(c.algorithm, Algorithm::Sha1);
        // RFC 6238 SHA-1 seed at t=59: the 8-digit code 94287082 ends in the 6-digit 287082.
        assert_eq!(c.code_at(59).code(), "287082");
        // A leading zero is kept: t=1111111109 gives 07081804 in 8 digits, 081804 in 6.
        assert_eq!(c.code_at(1_111_111_109).code(), "081804");
    }

    fn fields(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn parse(pairs: &[(&str, &str)]) -> Result<Option<TotpConfig>, TotpError> {
        let map = fields(pairs);
        TotpConfig::from_fields(|k| map.get(k).map(String::as_str))
    }

    // base32 of "12345678901234567890"
    const B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn no_fields_means_none() {
        assert!(parse(&[]).unwrap().is_none());
        assert!(
            parse(&[("Title", "x"), ("Password", "y")])
                .unwrap()
                .is_none()
        );
        assert!(parse(&[("otp", "  ")]).unwrap().is_none());
    }

    #[test]
    fn otpauth_uri_with_every_parameter() {
        let uri = format!(
            "otpauth://totp/Example:alice@example.com?secret={B32}&issuer=Example&algorithm=SHA256&digits=8&period=60"
        );
        let c = parse(&[("otp", &uri)]).unwrap().unwrap();
        assert_eq!(c.secret.as_slice(), SEED_SHA1);
        assert_eq!(c.algorithm, Algorithm::Sha256);
        assert_eq!(c.digits, 8);
        assert_eq!(c.period, 60);
        assert_eq!(c.encoding, Encoding::Standard);
    }

    #[test]
    fn otpauth_uri_defaults_and_case() {
        let uri = format!("OTPAUTH://TOTP/a?SECRET={B32}");
        let c = parse(&[("otp", &uri)]).unwrap().unwrap();
        assert_eq!((c.digits, c.period, c.algorithm), (6, 30, Algorithm::Sha1));
    }

    #[test]
    fn otpauth_secret_is_lenient() {
        // lowercase, spaces (as %20 and +), dashes, missing padding
        for secret in [
            "gezdgnbvgy3tqojqgezdgnbvgy3tqojq",
            "GEZD%20GNBV%20GY3T%20QOJQ%20GEZD%20GNBV%20GY3T%20QOJQ",
            "GEZD+GNBV+GY3T+QOJQ+GEZD+GNBV+GY3T+QOJQ",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ====",
        ] {
            let uri = format!("otpauth://totp/a?secret={secret}");
            let c = parse(&[("otp", &uri)]).unwrap().unwrap();
            assert_eq!(c.secret.as_slice(), SEED_SHA1, "{secret}");
        }
    }

    #[test]
    fn otpauth_steam_encoder() {
        let uri = format!("otpauth://totp/Steam:bob?secret={B32}&issuer=Steam&encoder=steam");
        let c = parse(&[("otp", &uri)]).unwrap().unwrap();
        assert_eq!(c.encoding, Encoding::Steam);
        assert_eq!(c.digits, 5);
        // Independent derivation (python): counter 1, SHA-1, RFC seed.
        let code = c.code_at(59);
        assert_eq!(code.code(), "PV9M4");
        assert_eq!(code.digits, 5);
    }

    #[test]
    fn steam_codes_use_only_the_alphabet() {
        let c = TotpConfig::new(
            z(SEED_SHA1),
            Algorithm::Sha1,
            99, // ignored for Steam
            30,
            Encoding::Steam,
        )
        .unwrap();
        for t in (0..3000).step_by(30) {
            let code = c.code_at(t);
            let code = code.code();
            assert_eq!(code.len(), 5);
            assert!(code.bytes().all(|b| STEAM_ALPHABET.contains(&b)), "{code}");
        }
    }

    #[test]
    fn bare_base32_in_otp() {
        let c = parse(&[("otp", "gezd gnbv gy3t qojq gezd gnbv gy3t qojq")])
            .unwrap()
            .unwrap();
        assert_eq!(c.secret.as_slice(), SEED_SHA1);
        assert_eq!((c.digits, c.period), (6, 30));
    }

    #[test]
    fn hotp_is_unsupported() {
        let uri = format!("otpauth://hotp/a?secret={B32}&counter=1");
        assert!(matches!(
            parse(&[("otp", &uri)]),
            Err(TotpError::Unsupported(_))
        ));
        assert!(matches!(
            parse(&[("otp", "otpauth://foo/a?secret=AAAA")]),
            Err(TotpError::Unsupported(_))
        ));
    }

    #[test]
    fn keepass2_native_secret_encodings() {
        for (field, value) in [
            ("TimeOtp-Secret-Base32", B32.to_string()),
            (
                "TimeOtp-Secret-Hex",
                "3132333435363738393031323334353637383930".to_string(),
            ),
            (
                "TimeOtp-Secret-Hex",
                "31 32 33 34 35 36 37 38 39 30 31 32 33 34 35 36 37 38 39 30".to_string(),
            ),
            (
                "TimeOtp-Secret-Base64",
                "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=".to_string(),
            ),
            (
                "TimeOtp-Secret-Base64",
                "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA".to_string(),
            ),
            ("TimeOtp-Secret", "12345678901234567890".to_string()),
        ] {
            let c = parse(&[(field, &value)]).unwrap().unwrap();
            assert_eq!(c.secret.as_slice(), SEED_SHA1, "{field}");
            assert_eq!((c.digits, c.period, c.algorithm), (6, 30, Algorithm::Sha1));
        }
    }

    #[test]
    fn keepass2_native_options() {
        let c = parse(&[
            ("TimeOtp-Secret-Base32", B32),
            ("TimeOtp-Length", "8"),
            ("TimeOtp-Period", "45"),
            ("TimeOtp-Algorithm", "HMAC-SHA-512"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            (c.digits, c.period, c.algorithm),
            (8, 45, Algorithm::Sha512)
        );
        for (name, want) in [
            ("HMAC-SHA-1", Algorithm::Sha1),
            ("HMAC-SHA-256", Algorithm::Sha256),
            ("HMAC-SHA-512", Algorithm::Sha512),
        ] {
            let c = parse(&[("TimeOtp-Secret-Base32", B32), ("TimeOtp-Algorithm", name)])
                .unwrap()
                .unwrap();
            assert_eq!(c.algorithm, want);
        }
    }

    #[test]
    fn keepass2_secret_priority() {
        // Base32 beats hex beats base64 beats plain text.
        let c = parse(&[
            ("TimeOtp-Secret", "plain"),
            ("TimeOtp-Secret-Base64", "AAAA"),
            ("TimeOtp-Secret-Hex", "0102"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(c.secret.as_slice(), &[1, 2]);
        let c = parse(&[
            ("TimeOtp-Secret-Hex", "0102"),
            ("TimeOtp-Secret-Base32", B32),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(c.secret.as_slice(), SEED_SHA1);
    }

    #[test]
    fn legacy_seed_and_settings() {
        let c = parse(&[("TOTP Seed", B32)]).unwrap().unwrap();
        assert_eq!(c.secret.as_slice(), SEED_SHA1);
        assert_eq!(
            (c.digits, c.period, c.encoding),
            (6, 30, Encoding::Standard)
        );

        let c = parse(&[("TOTP Seed", B32), ("TOTP Settings", "60;8")])
            .unwrap()
            .unwrap();
        assert_eq!((c.digits, c.period), (8, 60));

        let c = parse(&[("TOTP Seed", B32), ("TOTP Settings", "30;S")])
            .unwrap()
            .unwrap();
        assert_eq!((c.digits, c.encoding), (5, Encoding::Steam));

        // Only a period.
        let c = parse(&[("TOTP Seed", B32), ("TOTP Settings", "15")])
            .unwrap()
            .unwrap();
        assert_eq!((c.digits, c.period), (6, 15));
    }

    #[test]
    fn format_priority() {
        // KeePassXC order: legacy (only with `TOTP Settings`), then `otp`, then KeePass 2
        // `TimeOtp-*`, then a lone `TOTP Seed`.
        let uri = format!("otpauth://totp/a?secret={B32}&digits=8");
        let all = [
            ("TOTP Settings", "30;6"),
            ("TOTP Seed", "MFRGG"),
            ("otp", uri.as_str()),
            ("TimeOtp-Secret-Hex", "0102"),
        ];
        // Legacy wins over everything once `TOTP Settings` is there.
        let c = parse(&all).unwrap().unwrap();
        assert_eq!((c.digits, c.secret.as_slice()), (6, b"abc".as_slice()));
        // Without `TOTP Settings`, `otp` beats a `TOTP Seed`.
        let c = parse(&all[1..]).unwrap().unwrap();
        assert_eq!((c.digits, c.secret.as_slice()), (8, SEED_SHA1));
        // `otp` wins over KeePass 2 native.
        let c = parse(&all[2..]).unwrap().unwrap();
        assert_eq!((c.digits, c.secret.as_slice()), (8, SEED_SHA1));
        // KeePass 2 native beats a lone `TOTP Seed`.
        let c = parse(&[all[1], all[3]]).unwrap().unwrap();
        assert_eq!(c.secret.as_slice(), &[1, 2]);
        // KeePass 2 native is used when it is alone.
        let c = parse(&all[3..]).unwrap().unwrap();
        assert_eq!(c.secret.as_slice(), &[1, 2]);
        // A lone `TOTP Seed` gets the defaults.
        let c = parse(&all[1..2]).unwrap().unwrap();
        assert_eq!(
            (c.digits, c.period, c.secret.as_slice()),
            (6, 30, b"abc".as_slice())
        );
        // A broken higher-priority field is an error, not a fall-through.
        assert!(parse(&[all[0], ("TOTP Seed", "!!!!"), all[2]]).is_err());
        assert!(parse(&[("otp", "otpauth://totp/a"), all[3]]).is_err());
        // A broken lone seed is an error too.
        assert!(parse(&[("TOTP Seed", "!!!!")]).is_err());
    }

    #[test]
    fn settings_without_a_seed_is_an_error() {
        let uri = format!("otpauth://totp/a?secret={B32}");
        assert_eq!(
            parse(&[("TOTP Settings", "30;6")]).unwrap_err(),
            TotpError::MissingSecret
        );
        // The legacy format is chosen by `TOTP Settings` alone, as in KeePassXC.
        assert_eq!(
            parse(&[("TOTP Settings", "30;6"), ("otp", uri.as_str())]).unwrap_err(),
            TotpError::MissingSecret
        );
        // A blank `TOTP Settings` still counts as present and means the defaults.
        let c = parse(&[("TOTP Settings", ""), ("TOTP Seed", B32)])
            .unwrap()
            .unwrap();
        assert_eq!((c.digits, c.period), (6, 30));
    }

    #[test]
    fn malformed_values_of_ignored_parameters_do_not_matter() {
        for ignored in ["issuer=%ZZ", "issuer=%", "foo=%E0%A4%A", "image=%FF%FE"] {
            let uri = format!("otpauth://totp/a?{ignored}&secret={B32}&digits=8");
            let c = parse(&[("otp", &uri)]).unwrap().unwrap();
            assert_eq!((c.digits, c.secret.as_slice()), (8, SEED_SHA1), "{ignored}");

            let keeotp = format!("{ignored}&key={B32}&size=7");
            let c = parse(&[("otp", &keeotp)]).unwrap().unwrap();
            assert_eq!((c.digits, c.secret.as_slice()), (7, SEED_SHA1), "{ignored}");
        }
        // Used parameters are still decoded strictly.
        for used in ["secret=%ZZ", "digits=%ZZ", "period=%"] {
            let uri = format!("otpauth://totp/a?{used}&secret={B32}");
            assert_eq!(
                parse(&[("otp", &uri)]).unwrap_err(),
                TotpError::InvalidUri,
                "{used}"
            );
        }
        let keeotp = format!("key={B32}&step=%ZZ");
        assert_eq!(
            parse(&[("otp", &keeotp)]).unwrap_err(),
            TotpError::InvalidUri
        );
    }

    #[test]
    fn seconds_remaining_at_boundaries() {
        let c = cfg(SEED_SHA1, Algorithm::Sha1, 6);
        assert_eq!(c.code_at(0).seconds_remaining, 30);
        assert_eq!(c.code_at(1).seconds_remaining, 29);
        assert_eq!(c.code_at(29).seconds_remaining, 1);
        assert_eq!(c.code_at(30).seconds_remaining, 30);
        assert_eq!(c.code_at(59).seconds_remaining, 1);
        assert_eq!(c.code_at(29).code, c.code_at(0).code);
        assert_ne!(c.code_at(29).code, c.code_at(30).code);
        let c = TotpConfig::new(z(SEED_SHA1), Algorithm::Sha1, 6, 7, Encoding::Standard).unwrap();
        assert_eq!(c.code_at(14).seconds_remaining, 7);
        assert_eq!(c.code_at(20).seconds_remaining, 1);
        assert_eq!(c.code_at(20).period, 7);
    }

    #[test]
    fn code_now_is_consistent() {
        let c = cfg(SEED_SHA1, Algorithm::Sha1, 6);
        let code = c.code_now().unwrap();
        assert_eq!(code.code().len(), 6);
        assert!((1..=30).contains(&code.seconds_remaining()));
    }

    #[test]
    fn errors() {
        assert_eq!(
            parse(&[("TOTP Seed", "!!!!")]).unwrap_err(),
            TotpError::InvalidBase32
        );
        assert_eq!(
            parse(&[("otp", "abc1")]).unwrap_err(),
            TotpError::InvalidBase32
        );
        assert_eq!(
            parse(&[("TimeOtp-Secret-Hex", "xyz1")]).unwrap_err(),
            TotpError::InvalidHex
        );
        assert_eq!(
            parse(&[("TimeOtp-Secret-Hex", "abc")]).unwrap_err(),
            TotpError::InvalidHex
        );
        assert_eq!(
            parse(&[("TimeOtp-Secret-Base64", "@@@@")]).unwrap_err(),
            TotpError::InvalidBase64
        );
        assert_eq!(
            parse(&[("TimeOtp-Secret-Base64", "A")]).unwrap_err(),
            TotpError::InvalidBase64
        );
        assert_eq!(
            parse(&[("TOTP Seed", "====")]).unwrap_err(),
            TotpError::EmptySecret
        );
        assert_eq!(
            parse(&[("otp", "otpauth://totp/a?issuer=x")]).unwrap_err(),
            TotpError::MissingSecret
        );
        assert_eq!(
            parse(&[("otp", "otpauth://totp-no-slash")]).unwrap_err(),
            TotpError::InvalidUri
        );
        assert_eq!(
            parse(&[("otp", "otpauth://totp/a?secret=%ZZ")]).unwrap_err(),
            TotpError::InvalidUri
        );
        for digits in ["11", "0", "20"] {
            let uri = format!("otpauth://totp/a?secret={B32}&digits={digits}");
            assert_eq!(
                parse(&[("otp", &uri)]).unwrap_err(),
                TotpError::InvalidDigits,
                "{digits}"
            );
        }
        let uri = format!("otpauth://totp/a?secret={B32}&digits=abc");
        assert_eq!(
            parse(&[("otp", &uri)]).unwrap_err(),
            TotpError::InvalidNumber("digits")
        );
        let uri = format!("otpauth://totp/a?secret={B32}&period=0");
        assert_eq!(
            parse(&[("otp", &uri)]).unwrap_err(),
            TotpError::InvalidPeriod
        );
        assert_eq!(
            parse(&[("TOTP Seed", B32), ("TOTP Settings", "0;6")]).unwrap_err(),
            TotpError::InvalidPeriod
        );
        assert_eq!(
            parse(&[("TOTP Seed", B32), ("TOTP Settings", "x;6")]).unwrap_err(),
            TotpError::InvalidNumber("TOTP Settings")
        );
        assert_eq!(
            parse(&[("TimeOtp-Secret-Base32", B32), ("TimeOtp-Length", "12")]).unwrap_err(),
            TotpError::InvalidDigits
        );
        assert_eq!(
            parse(&[("TimeOtp-Secret-Base32", B32), ("TimeOtp-Algorithm", "MD5")]).unwrap_err(),
            TotpError::UnknownAlgorithm
        );
        assert_eq!(
            TotpConfig::new(z(&[]), Algorithm::Sha1, 6, 30, Encoding::Standard).unwrap_err(),
            TotpError::EmptySecret
        );
    }

    /// Every error path, fed a marker secret and an issuer URL, must print neither.
    #[test]
    fn error_messages_do_not_contain_the_secret() {
        const M: &str = "JBSWY3DPEHPK3PXP";
        let cases: Vec<(&str, String)> = vec![
            ("TOTP Seed", format!("{M}!")),
            ("otp", format!("{M}!")),
            (
                "otp",
                format!("otpauth://hotp/a?secret={M}&issuer=https://example.com"),
            ),
            (
                "otp",
                format!("otpauth://{M}/a?secret={M}&issuer=https://example.com"),
            ),
            ("otp", format!("otpauth://{M}?secret={M}")),
            ("otp", format!("otpauth://{M}")),
            (
                "otp",
                format!("otpauth://totp/a?secret={M}&algorithm=SHA256?secret={M}"),
            ),
            ("otp", format!("otpauth://totp/a?secret={M}&algorithm={M}")),
            ("otp", format!("otpauth://totp/a?secret={M}&encoder={M}")),
            ("otp", format!("otpauth://totp/a?secret={M}&digits={M}")),
            ("otp", format!("otpauth://totp/a?secret={M}&digits=20")),
            ("otp", format!("otpauth://totp/a?secret={M}&period={M}")),
            ("otp", format!("otpauth://totp/a?secret={M}&period=0")),
            ("otp", format!("otpauth://totp/a?secret={M}%ZZ")),
            ("otp", format!("otpauth://totp/a?secret={M}%FF")),
            ("otp", format!("otpauth://totp/a?secret={M}%")),
            ("otp", format!("otpauth://totp/a?issuer={M}")),
            ("otp", format!("otpauth://totp/a?secret={M}1")),
            ("otp", format!("steam://{M}!")),
            ("otp", format!("key={M}!")),
            ("otp", format!("key={M}&type=hotp")),
            ("otp", format!("key={M}&type={M}")),
            ("otp", format!("key={M}&size={M}")),
            ("otp", format!("key={M}&step={M}")),
            ("otp", format!("key={M}&size=0")),
            ("otp", format!("key={M}&otpHashMode={M}")),
            ("otp", format!("key={M}%FF")),
            ("TimeOtp-Secret-Hex", M.to_string()),
            ("TimeOtp-Secret-Base64", format!("{M}@")),
            ("TimeOtp-Secret-Base32", format!("{M}!")),
        ];
        let mut errors: Vec<TotpError> = Vec::new();
        for (field, value) in &cases {
            errors.push(parse(&[(field, value)]).expect_err(&format!("{field}={value}")));
        }
        // Options next to a valid secret.
        for (field, value) in [
            ("TimeOtp-Length", M),
            ("TimeOtp-Period", M),
            ("TimeOtp-Algorithm", M),
        ] {
            errors.push(parse(&[("TimeOtp-Secret-Base32", M), (field, value)]).unwrap_err());
        }
        for settings in [M.to_string(), format!("30;{M}"), format!("0;{M}")] {
            errors.push(parse(&[("TOTP Seed", M), ("TOTP Settings", &settings)]).unwrap_err());
        }
        // Errors that do not depend on field text.
        errors
            .push(TotpConfig::new(z(&[]), Algorithm::Sha1, 6, 30, Encoding::Standard).unwrap_err());
        let c = cfg(SEED_SHA1, Algorithm::Sha1, 6);
        errors.push(
            c.code_at_system_time(UNIX_EPOCH - Duration::from_secs(1))
                .unwrap_err(),
        );
        for err in errors {
            for text in [err.to_string(), format!("{err:?}"), format!("{err:#?}")] {
                let lower = text.to_ascii_lowercase();
                assert!(!lower.contains("jbswy"), "{text}");
                assert!(!lower.contains("example"), "{text}");
                assert!(!lower.contains("3dpehpk"), "{text}");
            }
        }
    }

    #[test]
    fn debug_hides_the_secret() {
        let c = cfg(SEED_SHA1, Algorithm::Sha1, 6);
        let text = format!("{c:?} {c:#?}");
        assert!(text.contains("***"));
        assert!(!text.contains("12345"));
        assert!(!text.contains("49, 50"), "byte values leaked: {text}");
    }

    #[test]
    fn decoders_round_trip_known_values() {
        assert_eq!(decode_base32("MZXW6YTBOI").unwrap().as_slice(), b"foobar");
        assert_eq!(
            decode_base32("mzxw 6ytb oi======").unwrap().as_slice(),
            b"foobar"
        );
        assert_eq!(decode_base64("Zm9vYmFy").unwrap().as_slice(), b"foobar");
        assert_eq!(decode_base64("Zm9vYg==").unwrap().as_slice(), b"foob");
        assert_eq!(decode_base64("-_8").unwrap().as_slice(), &[0xfb, 0xff]);
        assert_eq!(
            decode_hex("DeadBEEF").unwrap().as_slice(),
            &[0xde, 0xad, 0xbe, 0xef]
        );
    }

    #[test]
    fn short_and_long_codes() {
        // RFC 4226 / 6238 SHA-1 seed at t=59: the 31-bit value is 1094287082.
        for (digits, want) in [
            (1, "2"),
            (5, "87082"),
            (6, "287082"),
            (7, "4287082"),
            (8, "94287082"),
            (9, "094287082"),
            (10, "1094287082"),
        ] {
            let c = cfg(SEED_SHA1, Algorithm::Sha1, digits);
            let code = c.code_at(59);
            assert_eq!(code.code(), want, "{digits} digits");
            assert_eq!(code.digits(), digits);
            assert_eq!(code.code().len(), digits as usize);
        }
        // Zero padding at 10 digits: t=1111111109 has value 0x...: 07081804 in 8 digits.
        let c = cfg(SEED_SHA1, Algorithm::Sha1, 10);
        assert!(c.code_at(1_111_111_109).code().ends_with("07081804"));
        // Via a URI and via the KeePass 2 field.
        let uri = format!("otpauth://totp/a?secret={B32}&digits=10");
        let c = parse(&[("otp", &uri)]).unwrap().unwrap();
        assert_eq!(c.code_at(59).code(), "1094287082");
        let c = parse(&[("TimeOtp-Secret-Base32", B32), ("TimeOtp-Length", "1")])
            .unwrap()
            .unwrap();
        assert_eq!(c.code_at(59).code(), "2");
    }

    #[test]
    fn digits_and_period_bounds() {
        let new = |digits, period| {
            TotpConfig::new(
                z(SEED_SHA1),
                Algorithm::Sha1,
                digits,
                period,
                Encoding::Standard,
            )
        };
        assert!(new(1, 30).is_ok());
        assert!(new(10, 30).is_ok());
        assert_eq!(new(0, 30).unwrap_err(), TotpError::InvalidDigits);
        assert_eq!(new(11, 30).unwrap_err(), TotpError::InvalidDigits);
        assert_eq!(new(20, 30).unwrap_err(), TotpError::InvalidDigits);
        assert_eq!(new(u32::MAX, 30).unwrap_err(), TotpError::InvalidDigits);
        assert!(new(6, 1).is_ok());
        assert!(new(6, 86_400).is_ok());
        assert_eq!(new(6, 0).unwrap_err(), TotpError::InvalidPeriod);
        assert_eq!(new(6, 86_401).unwrap_err(), TotpError::InvalidPeriod);
        assert_eq!(new(6, u64::MAX).unwrap_err(), TotpError::InvalidPeriod);
        // Steam ignores digits but not the period.
        let steam =
            |period| TotpConfig::new(z(SEED_SHA1), Algorithm::Sha1, 0, period, Encoding::Steam);
        assert_eq!(steam(30).unwrap().digits(), 5);
        assert_eq!(steam(0).unwrap_err(), TotpError::InvalidPeriod);
        // The same limits through every field kind.
        let uri = format!("otpauth://totp/a?secret={B32}&period=86401");
        assert_eq!(
            parse(&[("otp", &uri)]).unwrap_err(),
            TotpError::InvalidPeriod
        );
        assert_eq!(
            parse(&[("TimeOtp-Secret-Base32", B32), ("TimeOtp-Period", "86400")])
                .unwrap()
                .unwrap()
                .period(),
            86_400
        );
        assert_eq!(
            parse(&[("TOTP Seed", B32), ("TOTP Settings", "30;11")]).unwrap_err(),
            TotpError::InvalidDigits
        );
        // Period 1 never divides by zero or returns 0 remaining.
        let c = new(6, 1).unwrap();
        assert_eq!(c.code_at(12345).seconds_remaining(), 1);
    }

    #[test]
    fn getters_report_the_configuration() {
        let c =
            TotpConfig::new(z(SEED_SHA1), Algorithm::Sha256, 8, 45, Encoding::Standard).unwrap();
        assert_eq!(c.algorithm(), Algorithm::Sha256);
        assert_eq!(c.digits(), 8);
        assert_eq!(c.period(), 45);
        assert_eq!(c.encoding(), Encoding::Standard);
        let code = c.code_at(100);
        assert_eq!(code.period(), 45);
        assert_eq!(code.seconds_remaining(), 45 - 100 % 45);
    }

    #[test]
    fn otpauth_without_a_label() {
        for uri in [
            format!("otpauth://totp?secret={B32}"),
            format!("otpauth://totp/?secret={B32}"),
            format!("otpauth://TOTP?secret={B32}&issuer=https://example.com"),
            format!("otpauth://totp?issuer=https://example.com&secret={B32}&digits=8"),
        ] {
            let c = parse(&[("otp", &uri)]).unwrap().unwrap();
            assert_eq!(c.secret.as_slice(), SEED_SHA1, "{uri}");
        }
        let uri = format!("otpauth://totp?secret={B32}&issuer=https://example.com&digits=8");
        assert_eq!(parse(&[("otp", &uri)]).unwrap().unwrap().digits(), 8);
        // A `/` in the label or after the `?` is not a type separator.
        let uri = format!("otpauth://totp/a/b?secret={B32}&issuer=x/y");
        assert!(parse(&[("otp", &uri)]).unwrap().is_some());
        // Missing secret is still reported as such.
        assert_eq!(
            parse(&[("otp", "otpauth://totp?issuer=x")]).unwrap_err(),
            TotpError::MissingSecret
        );
    }

    #[test]
    fn keeotp_format() {
        let c = parse(&[(
            "otp",
            "key=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&size=6&step=30&otpHashMode=Sha256",
        )])
        .unwrap()
        .unwrap();
        assert_eq!(c.secret.as_slice(), SEED_SHA1);
        assert_eq!(
            (c.digits(), c.period(), c.algorithm(), c.encoding()),
            (6, 30, Algorithm::Sha256, Encoding::Standard)
        );
        // Defaults, and an explicit type.
        let c = parse(&[("otp", &format!("key={B32}"))]).unwrap().unwrap();
        assert_eq!(
            (c.digits(), c.period(), c.algorithm()),
            (6, 30, Algorithm::Sha1)
        );
        let c = parse(&[(
            "otp",
            &format!("type=Totp&key={B32}&size=8&step=60&otpHashMode=Sha512"),
        )])
        .unwrap()
        .unwrap();
        assert_eq!(
            (c.digits(), c.period(), c.algorithm()),
            (8, 60, Algorithm::Sha512)
        );
        // Produces the RFC code.
        let c = parse(&[("otp", &format!("key={B32}&size=8"))])
            .unwrap()
            .unwrap();
        assert_eq!(c.code_at(59).code(), "94287082");
        // HOTP and unknown types are unsupported; bad values are errors.
        assert!(matches!(
            parse(&[("otp", &format!("key={B32}&type=Hotp"))]),
            Err(TotpError::Unsupported(_))
        ));
        assert!(matches!(
            parse(&[("otp", &format!("key={B32}&type=Weird"))]),
            Err(TotpError::Unsupported(_))
        ));
        assert_eq!(
            parse(&[("otp", &format!("key={B32}&otpHashMode=Md5"))]).unwrap_err(),
            TotpError::UnknownAlgorithm
        );
        assert_eq!(
            parse(&[("otp", &format!("key={B32}&size=11"))]).unwrap_err(),
            TotpError::InvalidDigits
        );
        assert_eq!(
            parse(&[("otp", "key=")]).unwrap_err(),
            TotpError::EmptySecret
        );
        // A bare base32 secret with padding is not mistaken for KeeOtp.
        let c = parse(&[("otp", "MZXW6YTBOI======")]).unwrap().unwrap();
        assert_eq!(c.secret.as_slice(), b"foobar");
    }

    #[test]
    fn unknown_encoder_is_unsupported() {
        for encoder in ["foo", "STEAMY", "yandex"] {
            let uri = format!("otpauth://totp/a?secret={B32}&encoder={encoder}");
            assert!(
                matches!(parse(&[("otp", &uri)]), Err(TotpError::Unsupported(_))),
                "{encoder}"
            );
        }
        // Case-insensitive `steam`; an empty value means the default.
        let uri = format!("otpauth://totp/a?secret={B32}&encoder=STEAM");
        assert_eq!(
            parse(&[("otp", &uri)]).unwrap().unwrap().encoding(),
            Encoding::Steam
        );
        let uri = format!("otpauth://totp/a?secret={B32}&encoder=");
        assert_eq!(
            parse(&[("otp", &uri)]).unwrap().unwrap().encoding(),
            Encoding::Standard
        );
    }

    #[test]
    fn steam_uri_from_bitwarden() {
        let c = parse(&[("otp", &format!("steam://{B32}"))])
            .unwrap()
            .unwrap();
        assert_eq!(c.secret.as_slice(), SEED_SHA1);
        assert_eq!(
            (c.encoding(), c.digits(), c.period(), c.algorithm()),
            (Encoding::Steam, 5, 30, Algorithm::Sha1)
        );
        assert_eq!(c.code_at(59).code(), "PV9M4");
        // Prefix case and secret leniency.
        let c = parse(&[("otp", "STEAM://gezd gnbv gy3t qojq gezd gnbv gy3t qojq")])
            .unwrap()
            .unwrap();
        assert_eq!(c.encoding(), Encoding::Steam);
        assert_eq!(
            parse(&[("otp", "steam://")]).unwrap_err(),
            TotpError::EmptySecret
        );
        assert_eq!(
            parse(&[("otp", "steam://!!!!")]).unwrap_err(),
            TotpError::InvalidBase32
        );
    }

    #[test]
    fn invalid_utf8_after_percent_decoding_is_an_error() {
        // Invalid UTF-8 in a parameter we ignore is fine (see `malformed_values_of_ignored_parameters_do_not_matter`).
        let uri = format!("otpauth://totp/a?secret={B32}&issuer=%FF%FE");
        assert!(parse(&[("otp", &uri)]).unwrap().is_some());
        let uri = format!("otpauth://totp/a?secret={B32}&digits=%FF%FE");
        assert_eq!(parse(&[("otp", &uri)]).unwrap_err(), TotpError::InvalidUri);
        let uri = "otpauth://totp/a?secret=%C3%28";
        assert_eq!(parse(&[("otp", uri)]).unwrap_err(), TotpError::InvalidUri);
        assert_eq!(percent_decode("%FF").unwrap_err(), TotpError::InvalidUri);
        assert_eq!(percent_decode("a%20b+c").unwrap().as_str(), "a b c");
        assert_eq!(percent_decode("%C3%A9").unwrap().as_str(), "é");
    }

    #[test]
    fn unicode_whitespace_is_skipped_in_secrets() {
        let nbsp = "GEZDGNBV\u{a0}GY3TQOJQ\u{2003}GEZDGNBVGY3TQOJQ\u{3000}";
        assert_eq!(decode_base32(nbsp).unwrap().as_slice(), SEED_SHA1);
        let c = parse(&[("otp", nbsp)]).unwrap().unwrap();
        assert_eq!(c.secret.as_slice(), SEED_SHA1);
        assert_eq!(decode_hex("3132\u{a0}3334").unwrap().as_slice(), b"1234");
        assert_eq!(
            decode_base64("Zm9v\u{a0}YmFy").unwrap().as_slice(),
            b"foobar"
        );
        // Non-ASCII that is not whitespace is still invalid.
        assert_eq!(
            decode_base32("GEZDé").unwrap_err(),
            TotpError::InvalidBase32
        );
        assert_eq!(decode_hex("31é2").unwrap_err(), TotpError::InvalidHex);
    }

    #[test]
    fn hex_decoder_does_not_reallocate() {
        let text = "00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff";
        let out = decode_hex(text).unwrap();
        assert_eq!(out.len(), 16);
        assert_eq!(out.capacity(), text.len() / 2 + 1);
    }

    #[test]
    fn clock_before_1970_is_an_error() {
        let c = cfg(SEED_SHA1, Algorithm::Sha1, 6);
        assert_eq!(
            c.code_at_system_time(UNIX_EPOCH - Duration::from_secs(1))
                .unwrap_err(),
            TotpError::ClockBeforeEpoch
        );
        assert_eq!(
            c.code_at_system_time(UNIX_EPOCH + Duration::from_secs(59))
                .unwrap()
                .code(),
            "287082"
        );
    }

    /// xorshift64: small, deterministic, good enough to shake out panics.
    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// `from_fields` (and the codes it yields) must never panic, whatever the fields hold.
    #[test]
    fn from_fields_never_panics() {
        const NAMES: [&str; 10] = [
            "otp",
            "TOTP Seed",
            "TOTP Settings",
            "TimeOtp-Secret-Base32",
            "TimeOtp-Secret-Hex",
            "TimeOtp-Secret-Base64",
            "TimeOtp-Secret",
            "TimeOtp-Length",
            "TimeOtp-Period",
            "TimeOtp-Algorithm",
        ];
        const PIECES: [&str; 44] = [
            "otpauth://",
            "OTPAUTH://",
            "steam://",
            "totp",
            "hotp",
            "/",
            "?",
            "&",
            "=",
            "%",
            "%C3",
            "%A9",
            "%FF",
            "%ZZ",
            "%2",
            "+",
            "#",
            ";",
            "-",
            "secret=",
            "key=",
            "digits=",
            "period=",
            "size=",
            "step=",
            "algorithm=",
            "otpHashMode=",
            "encoder=",
            "steam",
            "SHA1",
            "Sha512",
            "GEZDGNBVGY3TQOJQ",
            "jbswy3dp",
            "====",
            "0",
            "6",
            "10",
            "86400",
            "99999999999999999999",
            "é",
            "\u{a0}",
            "😀",
            "\u{0}",
            " ",
        ];
        let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
        let mut produced = 0usize;
        for _ in 0..50_000 {
            let mut values: [Option<String>; 10] = Default::default();
            for slot in values.iter_mut() {
                if rng.below(3) == 0 {
                    let mut text = String::new();
                    for _ in 0..rng.below(9) {
                        text.push_str(PIECES[rng.below(PIECES.len())]);
                    }
                    *slot = Some(text);
                }
            }
            let lookup = |name: &str| {
                NAMES
                    .iter()
                    .position(|n| *n == name)
                    .and_then(|i| values[i].as_deref())
            };
            let parsed = TotpConfig::from_fields(lookup);
            assert_eq!(
                TotpConfig::is_configured(lookup),
                !matches!(parsed, Ok(None)),
                "{values:?}"
            );
            if let Ok(Some(config)) = parsed {
                produced += 1;
                let code = config.code_at(rng.next());
                assert!(code.seconds_remaining() >= 1);
                assert!(code.seconds_remaining() <= config.period());
                assert_eq!(code.code().chars().count(), config.digits() as usize);
            }
        }
        // The loop reaches the success paths too, not only the errors.
        assert!(produced > 100, "only {produced} configurations were valid");
    }

    #[test]
    fn is_configured_follows_from_fields_on_crafted_cases() {
        let cases: &[(&[(&str, &str)], bool)] = &[
            (&[], false),
            (&[("otp", "")], false),
            (&[("otp", "  \n")], false),
            (&[("TOTP Settings", "")], true),
            (&[("TOTP Settings", "30;6")], true),
            (
                &[("otp", "otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP&counter=1")],
                true,
            ),
            (&[("otp", "!!!!")], true),
            (&[("otp", "otpauth://totp/a")], true),
            (
                &[("HmacOtp-Secret", "abc"), ("HmacOtp-Counter", "0")],
                false,
            ),
            (&[("HmacOtp-Secret-Base32", "JBSWY3DPEHPK3PXP")], false),
            (&[("TimeOtp-Secret-Base32", "")], false),
            (&[("TimeOtp-Secret-Base32", "!!")], true),
            (&[("TimeOtp-Secret-Hex", "0102")], true),
            (&[("TimeOtp-Secret-Base64", "AQI=")], true),
            (&[("TimeOtp-Secret", "abc")], true),
            (&[("TimeOtp-Secret", "  ")], false),
            (&[("TOTP Seed", "MFRGG")], true),
            (&[("TOTP Seed", "")], false),
            (&[("TimeOtp-Length", "8"), ("TimeOtp-Period", "30")], false),
        ];
        for (fields, expected) in cases {
            let map: HashMap<String, String> = fields
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let lookup = |k: &str| map.get(k).map(String::as_str);
            assert_eq!(TotpConfig::is_configured(lookup), *expected, "{fields:?}");
            assert_eq!(
                !matches!(TotpConfig::from_fields(lookup), Ok(None)),
                *expected,
                "{fields:?}"
            );
        }
    }

    #[test]
    fn totp_code_debug_never_prints_the_digits() {
        let c = cfg(SEED_SHA1, Algorithm::Sha1, 8).code_at(59);
        assert_eq!(c.code(), "94287082");
        let printed = format!("{c:?} {c:#?}");
        assert!(!printed.contains("94287082"), "{printed}");
        assert!(printed.contains("period") && printed.contains("seconds_remaining"));
    }

    #[test]
    fn base32_encoding_matches_rfc_4648_without_padding() {
        for (plain, encoded) in [
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(encode_base32(plain.as_bytes()).as_str(), encoded);
            assert_eq!(decode_base32(encoded).unwrap().as_slice(), plain.as_bytes());
        }
        // Every length round-trips.
        let bytes: Vec<u8> = (0..40u8).map(|i| i.wrapping_mul(37)).collect();
        for n in 1..=bytes.len() {
            let encoded = encode_base32(&bytes[..n]);
            assert_eq!(decode_base32(&encoded).unwrap().as_slice(), &bytes[..n]);
        }
    }

    #[test]
    fn only_a_bare_secret_is_made_canonical() {
        let canonical = |text: &str| canonical_bare_secret(text).unwrap().map(|s| s.to_string());
        assert_eq!(
            canonical("jbsw y3dp-ehpk 3pxp==").as_deref(),
            Some("JBSWY3DPEHPK3PXP")
        );
        assert_eq!(
            canonical("  GEZDGNBVGY3Q====\n").as_deref(),
            Some("GEZDGNBVGY3Q")
        );
        for other in [
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
            "OTPAUTH://totp/x?secret=JBSWY3DPEHPK3PXP",
            "steam://JBSWY3DPEHPK3PXP",
            "key=JBSWY3DPEHPK3PXP&size=6",
        ] {
            assert_eq!(canonical(other), None, "{other}");
        }
        assert!(canonical_bare_secret("not base32 !").is_err());
        assert!(canonical_bare_secret("   ").is_err());
    }

    #[test]
    fn the_default_uri_reads_back_as_the_same_configuration() {
        let uri = default_uri("JBSWY3DPEHPK3PXP", "Ex ample/ü", "me@x");
        assert_eq!(
            uri.as_str(),
            "otpauth://totp/Ex%20ample%2F%C3%BC:me%40x?secret=JBSWY3DPEHPK3PXP&period=30&digits=6\
             &algorithm=SHA1&issuer=Ex%20ample%2F%C3%BC"
        );
        let read = TotpConfig::from_fields(|name| (name == "otp").then_some(uri.as_str()))
            .unwrap()
            .unwrap();
        let plain = TotpConfig::from_fields(|name| (name == "otp").then_some("JBSWY3DPEHPK3PXP"))
            .unwrap()
            .unwrap();
        assert_eq!(
            read.code_at(1_234_567_890).code(),
            plain.code_at(1_234_567_890).code()
        );
        assert_eq!(
            (read.digits(), read.period(), read.algorithm()),
            (6, 30, Algorithm::Sha1)
        );
    }
}
