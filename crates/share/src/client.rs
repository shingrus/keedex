//! The network half of the protocol: save a short text secret.
//!
//! Everything goes through the [`Transport`] trait, so the request and response shapes can be
//! tested with a fake. With the default `ureq` feature, [`crate::UreqTransport`] is the real one.
//!
//! Rules from the protocol that this client enforces:
//! * a save counts as done only when the answer is `ok` and `newId` equals the id that was sent;
//! * the link, token, passphrase and plaintext never go in a URL or an error message.

use crate::error::{Error, Result};
use crate::link::{build_api_url, build_short_link, normalize_origin};
use crate::secret::SecretString;
use crate::short::{
    BurnToken, SHORT_SAVE_SCHEME_VERSION, create_burn_token, create_short_token,
    encrypt_short_secret_message,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Longest lifetime the server accepts, in seconds (30 days).
pub const MAX_DURATION_SECS: u64 = 2_592_000;
/// Most views a secret can have.
pub const MAX_VIEWS: u8 = 10;

/// One HTTP request, as handed to a [`Transport`]. Nothing here is owned, so the client can wipe
/// the body after the call.
///
/// `Debug` prints
/// only the method, the URL, the header names and the body length.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct HttpRequest<'a> {
    /// `POST`, `GET`, ...
    pub method: &'a str,
    /// Absolute URL, query string included.
    pub url: &'a str,
    /// Header name and value pairs, to be sent as given.
    pub headers: &'a [(&'a str, &'a str)],
    /// The request body (may be empty).
    pub body: &'a [u8],
}

impl<'a> HttpRequest<'a> {
    /// A request with the given parts. (The struct is `non_exhaustive` so that fields can be
    /// added without breaking transports; this is the way to build one.)
    pub fn new(
        method: &'a str,
        url: &'a str,
        headers: &'a [(&'a str, &'a str)],
        body: &'a [u8],
    ) -> Self {
        Self {
            method,
            url,
            headers,
            body,
        }
    }
}

impl fmt::Debug for HttpRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field(
                "headers",
                &self
                    .headers
                    .iter()
                    .map(|(name, _)| *name)
                    .collect::<Vec<_>>(),
            )
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// A response from the server, whatever its status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Header name and value pairs, in the order received.
    pub headers: Vec<(String, String)>,
    /// Response body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// The value of the first header called `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A request that did not complete (no response at all).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError(pub String);

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TransportError {}

/// Sends one HTTP request and returns whatever the server answered, whatever the status.
///
/// Implementations must not follow redirects and must not retry: whether to repeat a request is
/// the client's decision. They must send the headers as given and nothing that identifies the
/// user.
pub trait Transport {
    /// Performs `request`.
    fn send(&self, request: &HttpRequest<'_>) -> std::result::Result<HttpResponse, TransportError>;
}

/// Body of `POST /api/saveSecret` for a short link.
///
/// Holds ciphertext and hashes only, no key; `Debug` shows only the non-sensitive fields anyway.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SaveSecretRequest {
    /// `base64url(iv).base64url(ciphertext+tag)`.
    pub secret_message: String,
    /// SHA-256 hex of the read token's hex string.
    pub read_token_hash: String,
    /// Optional, makes the secret burnable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub burn_token_hash: Option<String>,
    /// The 24-character id derived from the token.
    pub id: String,
    /// Always 4.
    pub v: u32,
    /// Seconds, 1 to 2592000; the same number the marker was made from.
    pub duration: u64,
    /// Present only when more than 1 (the server default).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub views: Option<u8>,
}

impl fmt::Debug for SaveSecretRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveSecretRequest")
            .field("id", &self.id)
            .field("v", &self.v)
            .field("duration", &self.duration)
            .field("views", &self.views)
            .finish_non_exhaustive()
    }
}

/// A JSON string, or `None` for any other value.
fn lenient_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    Ok(match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(text) => Some(text),
        _ => None,
    })
}

/// Any `{"status": ...}` answer; unknown fields are ignored and the known ones are read
/// leniently.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApiAnswer {
    #[serde(default, deserialize_with = "lenient_string")]
    status: Option<String>,
    #[serde(default, deserialize_with = "lenient_string")]
    new_id: Option<String>,
}

impl ApiAnswer {
    fn status(&self) -> &str {
        self.status.as_deref().unwrap_or("")
    }
}

/// Options for creating a link.
#[derive(Debug, Clone)]
pub struct CreateOptions {
    /// Lifetime in seconds, 1 to 30 days. Default one day.
    pub duration_secs: u64,
    /// Views before the secret is deleted, 1 to 10. Default 1.
    pub views: u8,
    /// Also make a burn token so the sender can delete the secret early. Default false.
    pub burnable: bool,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            duration_secs: 86_400,
            views: 1,
            burnable: false,
        }
    }
}

/// A link that the server has stored.
#[derive(Debug)]
pub struct CreatedLink {
    /// The full link, key included. Treat it like the secret.
    pub link: SecretString,
    /// The server id (not secret).
    pub id: String,
    /// Present when [`CreateOptions::burnable`] was set.
    pub burn_token: Option<BurnToken>,
}

/// Talks to **one** 1time.io server (its origin) through a [`Transport`].
pub struct Client<T: Transport> {
    transport: T,
    origin: String,
    src: String,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
}

impl<T: Transport> fmt::Debug for Client<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("origin", &self.origin)
            .field("src", &self.src)
            .finish_non_exhaustive()
    }
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Counts the bytes written, so the real buffer can be allocated once at its final size.
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serialises `body` into a buffer that is wiped on drop. The size is measured first so the
/// buffer never grows, because a grown buffer would leave an unwiped copy behind.
fn json_bytes<B: Serialize>(body: &B) -> Result<Zeroizing<Vec<u8>>> {
    let encode_error = || Error::InvalidInput("request could not be encoded");
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, body).map_err(|_| encode_error())?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *bytes, body).map_err(|_| encode_error())?;
    Ok(bytes)
}

impl<T: Transport> Client<T> {
    /// A client for `base_url` (`1time.io`, `https://host[:port]`, or `http://localhost:port`).
    /// Links it creates point at this origin.
    ///
    /// `src` is the attribution name sent as `?src=` on every call: your app's registered name,
    /// 1 to 32 characters of `a-z0-9`. There is deliberately no default.
    pub fn new(transport: T, base_url: &str, src: &str) -> Result<Self> {
        let ok = !src.is_empty()
            && src.len() <= 32
            && src
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !ok {
            return Err(Error::InvalidInput(
                "src must be 1 to 32 characters of a-z0-9",
            ));
        }
        Ok(Self {
            transport,
            origin: normalize_origin(base_url)?,
            src: src.to_owned(),
            clock: Box::new(system_now_ms),
        })
    }

    /// Replaces the clock (milliseconds since the Unix epoch). The closure may capture state.
    pub fn with_clock(mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.clock = Box::new(clock);
        self
    }

    /// The normalized origin this client talks to and creates links on.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    fn url(&self, endpoint: &str) -> Result<String> {
        build_api_url(&self.origin, &format!("{endpoint}?src={}", self.src))
    }

    fn send(&self, url: &str, body: &[u8]) -> Result<HttpResponse> {
        let request = HttpRequest {
            method: "POST",
            url,
            headers: &[("Content-Type", "application/json")],
            body,
        };
        self.transport
            .send(&request)
            .map_err(|e| Error::Transport(e.0))
    }

    /// Creates a short one-time link for `text`, optionally protected by `passphrase` (empty for
    /// none; the passphrase never leaves this process and must reach the reader another way).
    ///
    /// A save is not repeated on any failure, including `503 retry`: make a new link instead.
    pub fn create_text(
        &self,
        text: &str,
        passphrase: &str,
        options: &CreateOptions,
    ) -> Result<CreatedLink> {
        if text.is_empty() {
            return Err(Error::InvalidInput("secret text is required"));
        }
        if options.duration_secs == 0 || options.duration_secs > MAX_DURATION_SECS {
            return Err(Error::InvalidInput("duration must be 1 to 2592000 seconds"));
        }
        if options.views == 0 || options.views > MAX_VIEWS {
            return Err(Error::InvalidInput("views must be 1 to 10"));
        }

        let token = create_short_token(options.duration_secs, (self.clock)())?;
        let sealed = encrypt_short_secret_message(text, token.expose(), passphrase)?;
        let burn_token = options.burnable.then(create_burn_token).transpose()?;

        let request = SaveSecretRequest {
            secret_message: sealed.sealed.encrypted_message,
            read_token_hash: sealed.sealed.read_token_hash,
            burn_token_hash: burn_token.as_ref().map(|b| b.hash.clone()),
            id: sealed.id.clone(),
            v: SHORT_SAVE_SCHEME_VERSION,
            duration: options.duration_secs,
            views: (options.views != 1).then_some(options.views),
        };
        let body = json_bytes(&request)?;
        let response = self.send(&self.url("saveSecret")?, &body)?;
        interpret_save(&response, &sealed.id)?;

        Ok(CreatedLink {
            link: build_short_link(&self.origin, token.expose())?,
            id: sealed.id,
            burn_token,
        })
    }
}

fn is_retry_body(body: &[u8]) -> bool {
    serde_json::from_slice::<ApiAnswer>(body).is_ok_and(|a| a.status() == "retry")
}

fn http_failure(status: u16) -> Error {
    match status {
        413 => Error::TooLarge,
        429 => Error::RateLimited,
        other => Error::Http(other),
    }
}

fn parse_answer(response: &HttpResponse) -> Result<ApiAnswer> {
    if !(200..300).contains(&response.status) {
        return Err(http_failure(response.status));
    }
    serde_json::from_slice(&response.body).map_err(|_| Error::BadResponse)
}

fn interpret_save(response: &HttpResponse, id: &str) -> Result<()> {
    if response.status == 503 && is_retry_body(&response.body) {
        return Err(Error::Busy);
    }
    let answer = parse_answer(response)?;
    match answer.status() {
        "ok" if answer.new_id.as_deref() == Some(id) => Ok(()),
        "clock" => Err(Error::ClockOff),
        "exists" => Err(Error::IdTaken),
        "error" => Err(Error::Refused),
        _ => Err(Error::Rejected),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "tok-0123456789abcdef-must-not-print";

    #[test]
    fn debug_of_the_save_request_hides_the_message_and_the_hashes() {
        let save = SaveSecretRequest {
            secret_message: "SEALEDMSG".into(),
            read_token_hash: "READHASHVALUE".into(),
            burn_token_hash: Some("BURNHASHVALUE".into()),
            id: "Ba2PbF8oDTGswHDoAF9jkS-g".into(),
            v: 4,
            duration: 60,
            views: None,
        };
        for shown in [format!("{save:?}"), format!("{save:#?}")] {
            assert!(!shown.contains(SECRET), "{shown}");
            assert!(
                !["SEALEDMSG", "READHASHVALUE", "BURNHASHVALUE"]
                    .iter()
                    .any(|v| shown.contains(v)),
                "{shown}"
            );
        }
        assert!(format!("{save:?}").contains("Ba2PbF8oDTGswHDoAF9jkS-g"));
    }

    #[test]
    fn http_request_debug_has_no_body() {
        let request = HttpRequest {
            method: "POST",
            url: "https://1time.io/api/get?src=app",
            headers: &[("Content-Type", "application/json")],
            body: SECRET.as_bytes(),
        };
        let shown = format!("{request:?}");
        assert!(!shown.contains(SECRET) && !shown.contains("116"), "{shown}");
        assert!(shown.contains("body_len"));
    }
}
