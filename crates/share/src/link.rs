//! Hosts, expiry markers and links: `normalizeOrigin`, `buildApiUrl`, `expiryCode`,
//! `isExpiryCodeInWindow`, `getLinkFormat`, `buildSecretLink` and `parseSecretLink`.

use crate::encoding::{ALPHABET, alphabet_index};
use crate::error::{Error, Result};
use crate::secret::SecretString;
use url::{Host, Url};
use zeroize::Zeroizing;

/// Random characters in a legacy link's key.
pub const LEGACY_KEY_LEN: usize = 20;
/// Characters in a legacy link's storage id.
pub const LEGACY_ID_LEN: usize = 22;
/// Random characters in a short link's key.
pub const SHORT_KEY_LEN: usize = 22;
/// Characters in a short link's token: key plus 2-character expiry marker.
pub const SHORT_TOKEN_LEN: usize = 24;
/// The host used when a link carries none.
pub const DEFAULT_HOST: &str = "1time.io";
/// How many days ahead of today a short link's marker may be and still be readable.
pub const SHORT_LINK_WINDOW_DAYS: u32 = 33;

const DAY_MS: u64 = 86_400_000;
const EXPIRY_DAYS: u64 = 3968;
const EXPIRY_LOW_BASE: u64 = 62;

/// The two link formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkFormat {
    /// 42 characters: 20-character key plus the server-chosen 22-character id. Read only.
    Legacy,
    /// 24 characters: 22-character key plus the 2-character expiry marker.
    Short,
}

/// Which page of the service a link points at, from its path (`/v/`, `/f/`, `/r/`).
///
/// This client reads only [`LinkKind::Text`] links. The path is not part of the secret, so the
/// kind is known without touching the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    /// A text secret: `/v/`, or any other path with the token in the fragment.
    Text,
    /// A file: `/f/`. Reading it as text would consume it, so [`Client::read_text`] refuses.
    ///
    /// [`Client::read_text`]: crate::Client::read_text
    File,
    /// A request link: `/r/`. It asks the opener to send a secret; there is nothing to read.
    Request,
}

/// A parsed secret link.
#[derive(Debug)]
pub enum ParsedLink {
    /// A short link; the id and keys are derived from the token.
    Short {
        /// Normalized origin, e.g. `https://1time.io`.
        origin: String,
        /// What the link's path says it is.
        kind: LinkKind,
        /// The 24-character fragment.
        token: SecretString,
    },
    /// A legacy link.
    Legacy {
        /// Normalized origin.
        origin: String,
        /// What the link's path says it is.
        kind: LinkKind,
        /// The 42-character fragment.
        token: SecretString,
        /// First 20 characters: the key.
        random_key: SecretString,
        /// Last 22 characters: the storage id (sent to the server, so not secret).
        id: String,
    },
}

impl ParsedLink {
    /// The link's origin.
    pub fn origin(&self) -> &str {
        match self {
            Self::Short { origin, .. } | Self::Legacy { origin, .. } => origin,
        }
    }

    /// Which format this is.
    pub fn format(&self) -> LinkFormat {
        match self {
            Self::Short { .. } => LinkFormat::Short,
            Self::Legacy { .. } => LinkFormat::Legacy,
        }
    }

    /// Text, file or request link, from the path.
    pub fn kind(&self) -> LinkKind {
        match self {
            Self::Short { kind, .. } | Self::Legacy { kind, .. } => *kind,
        }
    }
}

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

/// `isExpiryCodeInWindow`: true when the code's day is from today up to `window_days` ahead, or
/// exactly one day behind, counting modulo 3968.
pub fn is_expiry_code_in_window(code: &str, window_days: u32, now_ms: u64) -> bool {
    let Some(day) = expiry_day_of(code) else {
        return false;
    };
    let today = now_ms / DAY_MS;
    let distance = (day + EXPIRY_DAYS - today % EXPIRY_DAYS) % EXPIRY_DAYS;
    distance <= u64::from(window_days) || distance == EXPIRY_DAYS - 1
}

/// `isShortLinkInWindow`: [`is_expiry_code_in_window`] on the token's last two characters with the
/// 33-day window. A token shorter than two characters is outside it.
pub fn is_short_link_in_window(token: &str, now_ms: u64) -> bool {
    token
        .len()
        .checked_sub(2)
        .and_then(|at| token.get(at..))
        .is_some_and(|code| is_expiry_code_in_window(code, SHORT_LINK_WINDOW_DAYS, now_ms))
}

fn is_token_alphabet(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| alphabet_index(b).is_some())
}

/// `getLinkFormat`: `Some(Legacy)` for 42 alphabet characters, `Some(Short)` for 24 with a valid
/// expiry marker, `None` for anything else.
pub fn link_format(token: &str) -> Option<LinkFormat> {
    if !is_token_alphabet(token) {
        return None;
    }
    if token.len() == LEGACY_KEY_LEN + LEGACY_ID_LEN {
        return Some(LinkFormat::Legacy);
    }
    (token.len() == SHORT_TOKEN_LEN && expiry_day_of(&token[SHORT_KEY_LEN..]).is_some())
        .then_some(LinkFormat::Short)
}

/// `isValidLinkToken`.
pub fn is_valid_link_token(token: &str) -> bool {
    link_format(token).is_some()
}

/// `buildSecretLink` for the legacy format: `{origin}/v/#{random_key}{id}`. New links are short;
/// see [`build_short_link`].
pub fn build_secret_link(origin: &str, random_key: &str, id: &str) -> Result<SecretString> {
    Ok(SecretString::new(format!(
        "{}/v/#{random_key}{id}",
        normalize_origin(origin)?
    )))
}

/// The link of a short text secret: `{origin}/v/#{token}`.
pub fn build_short_link(origin: &str, token: &str) -> Result<SecretString> {
    if link_format(token) != Some(LinkFormat::Short) {
        return Err(Error::InvalidToken);
    }
    build_secret_link(origin, token, "")
}

/// What a link says, before it is tied to an origin.
struct LinkParts {
    /// The normalized origin, when the text names a host.
    origin: Option<String>,
    kind: LinkKind,
    format: LinkFormat,
    token: Zeroizing<String>,
}

fn kind_of_path(path: &str) -> LinkKind {
    if path.starts_with("/f/") {
        LinkKind::File
    } else if path.starts_with("/r/") {
        LinkKind::Request
    } else {
        LinkKind::Text
    }
}

fn split_link(link: &str) -> Result<LinkParts> {
    let trimmed = js_trim(link);
    if trimmed.is_empty() {
        return Err(Error::InvalidLink);
    }

    let mut origin = None;
    let mut kind = LinkKind::Text;
    let mut token = Zeroizing::new(String::new());

    if trimmed.contains("://") {
        let parsed = Url::parse(trimmed).map_err(|_| Error::InvalidLink)?;
        let host = parsed.host_str().ok_or(Error::InvalidLink)?;
        let host_with_port = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        origin = Some(normalize_origin(&format!(
            "{}://{host_with_port}",
            parsed.scheme()
        ))?);
        let path = parsed.path();
        kind = kind_of_path(path);
        match parsed.fragment() {
            Some(fragment) if !fragment.is_empty() => token.push_str(fragment),
            _ if path.starts_with("/v/") || path.starts_with("/f/") => {
                let rest = &path[3..];
                token.push_str(rest.strip_suffix('/').unwrap_or(rest));
            }
            _ => return Err(Error::InvalidLink),
        }
    } else if trimmed.starts_with("/v/") || trimmed.starts_with("/f/") {
        kind = kind_of_path(trimmed);
        let rest = &trimmed[3..];
        token.push_str(rest.strip_suffix('/').unwrap_or(rest));
    } else if let Some(rest) = trimmed.strip_prefix('#') {
        token.push_str(rest);
    } else {
        token.push_str(trimmed);
    }

    // The link of an answer to a request (`#r.` + three keys): not a secret that can be read here.
    if token.starts_with(ANSWER_PREFIX) {
        return Err(Error::AnswerLink);
    }
    let format = link_format(&token).ok_or(Error::InvalidLink)?;
    Ok(LinkParts {
        origin,
        kind,
        format,
        token,
    })
}

/// Fragment prefix of the link to an answer of a request.
const ANSWER_PREFIX: &str = "r.";

/// The normalized origin that `link` names (`https://host[:port]`), without any I/O, so a caller
/// can show the host to the user and, if they agree, build a [`Client`](crate::Client) for it on
/// purpose. The token is validated like [`parse_secret_link`] does.
///
/// Fails with [`Error::LinkHasNoHost`] for a bare token, `#token` or `/v/token`: those belong
/// to whichever origin the reading client has.
pub fn link_origin(link: &str) -> Result<String> {
    split_link(link)?.origin.ok_or(Error::LinkHasNoHost)
}

/// `parseSecretLink`. Accepts a full URL (token in the fragment, or in a `/v/` or `/f/` path), a
/// path, `#token`, or the bare token. `fallback_host` supplies the origin when the text has none.
///
/// The path kind is kept in the result ([`ParsedLink::kind`]); a link to an answer of a request
/// (`#r.…`) is [`Error::AnswerLink`].
pub fn parse_secret_link(link: &str, fallback_host: &str) -> Result<ParsedLink> {
    if js_trim(link).is_empty() {
        return Err(Error::InvalidLink);
    }
    let fallback = normalize_origin(fallback_host)?;
    let LinkParts {
        origin,
        kind,
        format,
        mut token,
    } = split_link(link)?;
    let origin = origin.unwrap_or(fallback);
    let token = std::mem::take(&mut *token);
    Ok(match format {
        LinkFormat::Short => ParsedLink::Short {
            origin,
            kind,
            token: SecretString::new(token),
        },
        LinkFormat::Legacy => ParsedLink::Legacy {
            origin,
            kind,
            random_key: SecretString::new(token[..LEGACY_KEY_LEN].to_owned()),
            id: token[LEGACY_KEY_LEN..].to_owned(),
            token: SecretString::new(token),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_796_126_400_000; // 2026-12-01T12:00:00Z-ish, spec vector
    const LEGACY: &str = "K7bQ2mXp9vRt4nLw8zYcAbCdEfGhIjKlMnOpQrStUv";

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
    fn link_formats() {
        assert_eq!(link_format(LEGACY), Some(LinkFormat::Legacy));
        assert_eq!(
            link_format("AbCdEfGhIjKlMnOpQrStUvBa"),
            Some(LinkFormat::Short)
        );
        for bad in [
            "",
            "AbCdEfGhIjKlMnOpQrStUvB",
            "AbCdEfGhIjKlMnOpQrStUvBaA",
            "kkkkkkkkkkkkkkkkkkkkkkA_",
            "kkkkkkkkkkkkkkkkkkkkkkA-",
            "kkkkkkkkkkkkkkkkkkkkkkk!",
            "ééééééééééééééééééééééééé",
        ] {
            assert_eq!(link_format(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn parse_links() {
        let short = parse_secret_link("https://1time.io/v/#AbCdEfGhIjKlMnOpQrStUvBa", DEFAULT_HOST)
            .unwrap();
        assert_eq!(short.origin(), "https://1time.io");
        assert_eq!(short.format(), LinkFormat::Short);
        assert!(!format!("{short:?}").contains("AbCdEf"));

        match parse_secret_link(
            &format!("https://self.example:8443/f/#{LEGACY}"),
            DEFAULT_HOST,
        )
        .unwrap()
        {
            ParsedLink::Legacy {
                origin,
                random_key,
                id,
                ..
            } => {
                assert_eq!(origin, "https://self.example:8443");
                assert_eq!(random_key.expose(), "K7bQ2mXp9vRt4nLw8zYc");
                assert_eq!(id, "AbCdEfGhIjKlMnOpQrStUv");
            }
            other => panic!("{other:?}"),
        }
        // path form, fragment form, bare token
        for text in [
            format!("https://1time.io/v/{LEGACY}"),
            format!("https://1time.io/v/{LEGACY}/"),
            format!("/v/{LEGACY}"),
            format!("#{LEGACY}"),
            LEGACY.to_owned(),
            format!("  {LEGACY}\n"),
        ] {
            assert_eq!(
                parse_secret_link(&text, DEFAULT_HOST).unwrap().format(),
                LinkFormat::Legacy,
                "{text}"
            );
        }
        assert_eq!(
            parse_secret_link(LEGACY, "https://other.example")
                .unwrap()
                .origin(),
            "https://other.example"
        );
    }

    #[test]
    fn malformed_links_are_errors() {
        for bad in [
            "",
            "   ",
            "https://1time.io/",
            "https://1time.io/v/",
            "https://1time.io/v/#",
            "https://1time.io/x/#AbCdEfGhIjKlMnOpQrStUvBa/",
            "https://1time.io/v/#AbCdEfGhIjKlMnOpQrStUv",
            "https://1time.io/v/#kkkkkkkkkkkkkkkkkkkkkkA_",
            "http://example.com/v/#AbCdEfGhIjKlMnOpQrStUvBa",
            "ftp://1time.io/v/#AbCdEfGhIjKlMnOpQrStUvBa",
            "https://1time.io/v/#AbCdEfGhIjKlMnOpQrStUvB%61",
            "not a link",
            "#",
            "/v/",
            "%%%%",
            "\u{0}",
            "https://[",
        ] {
            assert!(parse_secret_link(bad, DEFAULT_HOST).is_err(), "{bad:?}");
        }
        assert!(parse_secret_link("AbCdEfGhIjKlMnOpQrStUvBa", "http://example.com").is_err());
    }

    #[test]
    fn build_and_parse_round_trip() {
        let link = build_short_link("https://1time.io", "AbCdEfGhIjKlMnOpQrStUvBa").unwrap();
        assert_eq!(
            link.expose(),
            "https://1time.io/v/#AbCdEfGhIjKlMnOpQrStUvBa"
        );
        assert!(build_short_link("https://1time.io", "short").is_err());
        let legacy =
            build_secret_link("1time.io", "K7bQ2mXp9vRt4nLw8zYc", "AbCdEfGhIjKlMnOpQrStUv")
                .unwrap();
        assert_eq!(legacy.expose(), format!("https://1time.io/v/#{LEGACY}"));
    }

    #[test]
    fn window() {
        let today = NOW / DAY_MS;
        let token = |day: u64| format!("{}{}", "k".repeat(22), expiry_code(day * DAY_MS, 0));
        assert!(is_short_link_in_window(&token(today), NOW));
        assert!(is_short_link_in_window(&token(today + 33), NOW));
        assert!(!is_short_link_in_window(&token(today + 34), NOW));
        assert!(is_short_link_in_window(&token(today - 1), NOW));
        assert!(!is_short_link_in_window(&token(today - 2), NOW));
        assert!(!is_short_link_in_window(&token(today + 3000), NOW));
        assert!(is_short_link_in_window(&token(today + 3968 - 1), NOW));
        assert!(!is_short_link_in_window("", NOW));
        assert!(!is_short_link_in_window("é", NOW));
        assert!(!is_short_link_in_window("kkkkkkkkkkkkkkkkkkkkkkA_", NOW));
    }
}
