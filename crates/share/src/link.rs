//! Hosts, expiry markers and links: `normalizeOrigin`, `buildApiUrl`, `expiryCode` and the
//! short link.

use crate::encoding::{ALPHABET, alphabet_index};
use crate::error::{Error, Result};
use crate::secret::SecretString;
use url::{Host, Url};

/// Random characters in a short link's key.
pub const SHORT_KEY_LEN: usize = 22;
/// Characters in a short link's token: key plus 2-character expiry marker.
pub const SHORT_TOKEN_LEN: usize = 24;
const DAY_MS: u64 = 86_400_000;
const EXPIRY_DAYS: u64 = 3968;
const EXPIRY_LOW_BASE: u64 = 62;

/// `String.prototype.trim` of JavaScript: strips the ECMAScript WhiteSpace and LineTerminator
/// characters. That is Rust's `White_Space` set minus U+0085 (which JavaScript keeps), plus the
/// byte order mark U+FEFF (which Rust does not count as whitespace).
pub(crate) fn js_trim(text: &str) -> &str {
    text.trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
}

fn is_loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(name) => *name == "localhost",
        Host::Ipv4(ip) => ip.octets() == [127, 0, 0, 1],
        Host::Ipv6(ip) => ip.is_loopback() && ip.segments() == [0, 0, 0, 0, 0, 0, 0, 1],
    }
}

/// `normalizeOrigin`: trims, adds `https://` when there is no scheme, accepts `https` and, for
/// loopback hosts only, `http`, and returns `scheme://host[:port]`.
pub fn normalize_origin(host_or_origin: &str) -> Result<String> {
    let trimmed = js_trim(host_or_origin);
    if trimmed.is_empty() {
        return Err(Error::InvalidOrigin("host is required".into()));
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    let parsed =
        Url::parse(&with_scheme).map_err(|_| Error::InvalidOrigin("not a valid URL".into()))?;
    match parsed.scheme() {
        "https" => {}
        "http" => {
            let loopback = parsed.host().as_ref().is_some_and(is_loopback);
            if !loopback {
                return Err(Error::InvalidOrigin(
                    "HTTP is only allowed for loopback hosts".into(),
                ));
            }
        }
        other => {
            return Err(Error::InvalidOrigin(format!(
                "unsupported protocol: {other}"
            )));
        }
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| Error::InvalidOrigin("no host".into()))?;
    Ok(match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    })
}

/// `buildApiUrl`: `{origin}/api/{path}`.
pub fn build_api_url(origin: &str, path: &str) -> Result<String> {
    Ok(format!(
        "{}/api/{}",
        normalize_origin(origin)?,
        path.trim_start_matches('/')
    ))
}

/// `expiryCode`: the day the link expires, `ceil((now + duration) / 1 day) mod 3968`, as two
/// alphabet characters (high, low), where the low one is always `A-Za-z0-9`.
pub fn expiry_code(now_ms: u64, duration_secs: u64) -> String {
    let end_ms = now_ms.saturating_add(duration_secs.saturating_mul(1000));
    let day = end_ms.div_ceil(DAY_MS) % EXPIRY_DAYS;
    let high = ALPHABET[(day / EXPIRY_LOW_BASE) as usize];
    let low = ALPHABET[(day % EXPIRY_LOW_BASE) as usize];
    format!("{}{}", char::from(high), char::from(low))
}

/// Day number encoded in an expiry code, or `None` when the code is malformed.
pub fn expiry_day_of(code: &str) -> Option<u64> {
    let &[high, low] = code.as_bytes() else {
        return None;
    };
    let high = alphabet_index(high)? as u64;
    let low = alphabet_index(low)? as u64;
    (low < EXPIRY_LOW_BASE).then_some(high * EXPIRY_LOW_BASE + low)
}

fn is_token_alphabet(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| alphabet_index(b).is_some())
}

/// A short link's token: 24 alphabet characters that end in a valid expiry marker.
pub(crate) fn is_short_token(token: &str) -> bool {
    is_token_alphabet(token)
        && token.len() == SHORT_TOKEN_LEN
        && expiry_day_of(&token[SHORT_KEY_LEN..]).is_some()
}

/// The link of a short text secret: `{origin}/v/#{token}`.
pub fn build_short_link(origin: &str, token: &str) -> Result<SecretString> {
    if !is_short_token(token) {
        return Err(Error::InvalidToken);
    }
    Ok(SecretString::new(format!(
        "{}/v/#{token}",
        normalize_origin(origin)?
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_796_126_400_000; // 2026-12-01T12:00:00Z-ish, spec vector

    #[test]
    fn expiry_code_spec_vector() {
        assert_eq!(expiry_code(NOW, 259_200), "PW");
        assert_eq!(expiry_code(0, 0), "AA");
        assert_eq!(expiry_day_of("PW"), Some(952));
    }

    #[test]
    fn expiry_code_second_character_is_never_dash_or_underscore() {
        for day in 0..EXPIRY_DAYS * 2 {
            let code = expiry_code(day * DAY_MS, 0);
            assert!(code.as_bytes()[1].is_ascii_alphanumeric(), "{code}");
        }
    }

    #[test]
    fn normalize_origin_rules() {
        assert_eq!(normalize_origin("1time.io").unwrap(), "https://1time.io");
        assert_eq!(
            normalize_origin("  HTTPS://1Time.io/anything?x#y ").unwrap(),
            "https://1time.io"
        );
        assert_eq!(
            normalize_origin("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            normalize_origin("http://localhost").unwrap(),
            "http://localhost"
        );
        assert_eq!(
            normalize_origin("http://[::1]:3000").unwrap(),
            "http://[::1]:3000"
        );
        assert_eq!(
            normalize_origin("https://example.com:443").unwrap(),
            "https://example.com"
        );
        for bad in [
            "",
            "   ",
            "http://example.com",
            "ftp://example.com",
            "https://",
            "http://127.0.0.2",
            "://",
        ] {
            assert!(normalize_origin(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn api_url() {
        assert_eq!(
            build_api_url("https://1time.io", "/saveSecret?src=testapp").unwrap(),
            "https://1time.io/api/saveSecret?src=testapp"
        );
    }

    #[test]
    fn short_tokens() {
        assert!(is_short_token("AbCdEfGhIjKlMnOpQrStUvBa"));
        for bad in [
            "",
            "AbCdEfGhIjKlMnOpQrStUvB",
            "AbCdEfGhIjKlMnOpQrStUvBaA",
            "kkkkkkkkkkkkkkkkkkkkkkA_",
            "kkkkkkkkkkkkkkkkkkkkkkA-",
            "kkkkkkkkkkkkkkkkkkkkkkk!",
            "K7bQ2mXp9vRt4nLw8zYcAbCdEfGhIjKlMnOpQrStUv",
            "ééééééééééééééééééééééééé",
        ] {
            assert!(!is_short_token(bad), "{bad:?}");
        }
    }

    #[test]
    fn build_a_link() {
        let link = build_short_link("https://1time.io", "AbCdEfGhIjKlMnOpQrStUvBa").unwrap();
        assert_eq!(
            link.expose(),
            "https://1time.io/v/#AbCdEfGhIjKlMnOpQrStUvBa"
        );
        assert!(build_short_link("https://1time.io", "short").is_err());
    }
}
