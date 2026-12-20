//! The network half of the protocol: save a short text secret, read a link, burn a secret.
//!
//! Everything goes through the [`Transport`] trait, so the request and response shapes can be
//! tested with a fake. With the default `ureq` feature, [`crate::UreqTransport`] is the real one.
//!
//! Rules from the protocol that this client enforces:
//! * reads are destructive: they are repeated only on `503 {"status":"retry"}`, never after a
//!   timeout, a network error or any other status;
//! * a save counts as done only when the answer is `ok` and `newId` equals the id that was sent;
//! * the link, token, passphrase and plaintext never go in a URL or an error message.

use crate::error::{Error, Result};
use crate::link::{
    LinkKind, ParsedLink, build_api_url, build_short_link, is_short_link_in_window,
    normalize_origin, parse_secret_link,
};
use crate::secret::SecretString;
use crate::short::{
    BurnToken, SHORT_SAVE_SCHEME_VERSION, create_burn_token, create_short_token,
    decrypt_legacy_secret_message, decrypt_short_secret_message, derive_legacy_read_token,
    derive_short_link, encrypt_short_secret_message,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Longest lifetime the server accepts, in seconds (30 days).
pub const MAX_DURATION_SECS: u64 = 2_592_000;
/// Most views a secret can have.
pub const MAX_VIEWS: u8 = 10;

/// One HTTP request, as handed to a [`Transport`]. Nothing here is owned, so the client can wipe
/// the body after the call.
///
/// The body of a read or burn contains the read or burn token: do not log it. `Debug` prints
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
/// Implementations must not follow redirects (a redirect would carry the read token to another
/// host) and must not retry: whether to repeat a request is the client's decision, because a
/// read is destructive. They must send the headers as given and nothing that identifies the
/// user.
pub trait Transport {
    /// Performs `request`.
    fn send(&self, request: &HttpRequest<'_>) -> std::result::Result<HttpResponse, TransportError>;
}

/// Writes a secret string as its plain value (the only place a token is turned into JSON).
fn expose_secret<S: Serializer>(
    value: &&SecretString,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(value.expose())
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

/// Body of `POST /api/get`. The read token is borrowed, so no second copy of it exists.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GetRequest<'a> {
    /// 22 or 24 characters.
    pub id: &'a str,
    /// The read token (historical field name).
    #[serde(serialize_with = "expose_secret")]
    pub hashed_key: &'a SecretString,
}

impl fmt::Debug for GetRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetRequest")
            .field("id", &self.id)
            .field("hashed_key", &"<redacted>")
            .finish()
    }
}

/// Body of `POST /api/burn`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BurnRequest<'a> {
    /// The id of the secret.
    pub id: &'a str,
    /// The 64-hex burn token.
    #[serde(serialize_with = "expose_secret")]
    pub burn_token: &'a SecretString,
    /// `message` for `/v/` links.
    pub kind: &'a str,
}

impl fmt::Debug for BurnRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BurnRequest")
            .field("id", &self.id)
            .field("burn_token", &"<redacted>")
            .field("kind", &self.kind)
            .finish()
    }
}

/// A JSON value that is a non-negative whole number, or `None` for anything else (absent, null,
/// negative, fractional, a string, ...): "the server did not tell us".
fn lenient_u64<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error> {
    Ok(serde_json::Value::deserialize(deserializer)?.as_u64())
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

/// Any `{"status": ...}` answer; unknown fields are ignored. Everything except `status` and
/// `cryptedMessage` is optional and read leniently: after an `ok` read the view is spent, so a
/// strange `viewsLeft` must not turn the answer into a failure.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApiAnswer {
    #[serde(default, deserialize_with = "lenient_string")]
    status: Option<String>,
    #[serde(default, deserialize_with = "lenient_string")]
    new_id: Option<String>,
    #[serde(default, deserialize_with = "lenient_string")]
    crypted_message: Option<String>,
    #[serde(default, deserialize_with = "lenient_u64")]
    views_left: Option<u64>,
    #[serde(default, deserialize_with = "lenient_u64")]
    expires_in: Option<u64>,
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
    /// The server id (not secret; used for status and burn).
    pub id: String,
    /// Present when [`CreateOptions::burnable`] was set.
    pub burn_token: Option<BurnToken>,
}

/// A secret read from a link.
#[derive(Debug)]
pub struct RevealedText {
    /// The decrypted text.
    pub text: SecretString,
    /// Views left after this read, when the server said (and said something sensible). `Some(0)`
    /// means the secret is now deleted; `None` means the server did not tell us, not that none
    /// are left.
    pub views_left: Option<u64>,
    /// Seconds until expiry, when the server said.
    pub expires_in: Option<u64>,
}

/// Talks to **one** 1time.io server (its origin) through a [`Transport`].
///
/// # A client only talks to its own origin
///
/// [`Client::read_text`] and [`Client::burn`] send a token derived from `link token + passphrase`
/// to the server. A link is text that anybody can hand you; if the client followed the host
/// written in it, an attacker could pass a link to `https://attacker.example/…` for a token they
/// chose, receive `HKDF(token + passphrase)` for a passphrase the user typed, and then guess
/// passphrases offline against it. The same trick would make the client POST to internal
/// services (`http://localhost:6379/…`) or hide a host behind userinfo
/// (`https://1time.io@evil.example/…`).
///
/// So a link whose normalised origin is not exactly this client's origin is refused with
/// [`Error::ForeignHost`] **before any request is made**. Plain-`http` loopback origins work only
/// when the client itself was built with that exact origin.
///
/// Reading from another server, for example a self-hosted one, is a deliberate act: call
/// [`link_origin`](crate::link::link_origin) to learn the host a pasted link names, show it to
/// the user, and only if they agree build a second `Client::new(transport, that_origin, src)`.
pub struct Client<T: Transport> {
    transport: T,
    origin: String,
    src: String,
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
    retry_attempts: u32,
    retry_delay: Duration,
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

/// `host[:port]` of a normalised origin, for [`Error::ForeignHost`].
fn host_of(origin: &str) -> String {
    origin
        .split_once("://")
        .map_or(origin, |(_, host)| host)
        .to_owned()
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
    /// Links it creates point at this origin, and it reads and burns only there (see the type
    /// documentation).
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
            retry_attempts: 3,
            retry_delay: Duration::from_millis(250),
        })
    }

    /// Replaces the clock (milliseconds since the Unix epoch). The closure may capture state.
    pub fn with_clock(mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.clock = Box::new(clock);
        self
    }

    /// How many times a `503 {"status":"retry"}` read or burn is attempted, and the pause between.
    pub fn with_retry(mut self, attempts: u32, delay: Duration) -> Self {
        self.retry_attempts = attempts.max(1);
        self.retry_delay = delay;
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

    /// Reads a text secret from `link` (a full URL, or a bare token, which is then looked up on
    /// this client's origin). **This uses up a view.** An empty `passphrase` means none; on
    /// [`Error::WrongKey`] ask for the passphrase and call again (no view is used).
    ///
    /// Nothing is sent, and the server is not contacted at all, when:
    /// * the link names another host than this client's: [`Error::ForeignHost`];
    /// * it is a file link ([`Error::FileLink`]), a request link ([`Error::RequestLink`]) or the
    ///   link to an answer ([`Error::AnswerLink`]);
    /// * it is malformed or outside its expiry window.
    pub fn read_text(&self, link: &str, passphrase: &str) -> Result<RevealedText> {
        let parsed = parse_secret_link(link, &self.origin)?;
        if parsed.origin() != self.origin {
            return Err(Error::ForeignHost {
                host: host_of(parsed.origin()),
            });
        }
        match parsed.kind() {
            LinkKind::Text => {}
            LinkKind::File => return Err(Error::FileLink),
            LinkKind::Request => return Err(Error::RequestLink),
        }
        let now = (self.clock)();

        let (id, read_token) = match &parsed {
            ParsedLink::Short { token, .. } => {
                if !is_short_link_in_window(token.expose(), now) {
                    return Err(Error::LinkExpired);
                }
                let derived = derive_short_link(token.expose(), passphrase)?;
                (derived.id, derived.read_token)
            }
            ParsedLink::Legacy { random_key, id, .. } => (
                id.clone(),
                derive_legacy_read_token(random_key.expose(), passphrase),
            ),
        };

        let body = json_bytes(&GetRequest {
            id: &id,
            hashed_key: &read_token,
        })?;
        let answer = self.post_with_retry(&self.url("get")?, &body)?;

        match answer.status() {
            "ok" => {}
            "wrong key" => return Err(Error::WrongKey),
            "no message" => return Err(Error::NotFound),
            "error" => return Err(Error::Refused),
            _ => return Err(Error::BadResponse),
        }
        // The view is spent: of everything else in the answer only the ciphertext is required.
        let crypted = answer
            .crypted_message
            .as_deref()
            .ok_or(Error::BadResponse)?;
        let text = match &parsed {
            ParsedLink::Short { token, .. } => {
                decrypt_short_secret_message(crypted, token.expose(), passphrase)?
            }
            ParsedLink::Legacy { random_key, .. } => {
                decrypt_legacy_secret_message(crypted, random_key.expose(), passphrase)?
            }
        };
        Ok(RevealedText {
            text,
            views_left: answer.views_left,
            expires_in: answer.expires_in,
        })
    }

    /// Deletes a secret that was created with [`CreateOptions::burnable`], for every remaining
    /// view. Only the holder of the burn token can do it. Goes to this client's origin only.
    pub fn burn(&self, id: &str, burn_token: &BurnToken) -> Result<()> {
        if !(id.len() == 22 || id.len() == 24)
            || !id
                .bytes()
                .all(|b| crate::encoding::alphabet_index(b).is_some())
        {
            return Err(Error::InvalidInput("id must be 22 or 24 link characters"));
        }
        let body = json_bytes(&BurnRequest {
            id,
            burn_token: &burn_token.token,
            kind: "message",
        })?;
        let answer = self.post_with_retry(&self.url("burn")?, &body)?;
        match answer.status() {
            "ok" => Ok(()),
            "wrong key" => Err(Error::WrongKey),
            "no message" => Err(Error::NotFound),
            "error" => Err(Error::Refused),
            _ => Err(Error::BadResponse),
        }
    }

    /// POSTs and repeats only on `503` with `{"status":"retry"}`; every other failure ends it.
    fn post_with_retry(&self, url: &str, body: &[u8]) -> Result<ApiAnswer> {
        for attempt in 1..=self.retry_attempts {
            let response = self.send(url, body)?;
            if response.status == 503 && is_retry_body(&response.body) {
                if attempt < self.retry_attempts {
                    std::thread::sleep(self.retry_delay);
                    continue;
                }
                return Err(Error::Busy);
            }
            return parse_answer(&response);
        }
        Err(Error::Busy)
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
    fn debug_of_every_request_struct_hides_the_tokens() {
        let token = SecretString::new(SECRET.to_owned());
        let get = GetRequest {
            id: "Ba2PbF8oDTGswHDoAF9jkS-g",
            hashed_key: &token,
        };
        let burn = BurnRequest {
            id: "Ba2PbF8oDTGswHDoAF9jkS-g",
            burn_token: &token,
            kind: "message",
        };
        let save = SaveSecretRequest {
            secret_message: "SEALEDMSG".into(),
            read_token_hash: "READHASHVALUE".into(),
            burn_token_hash: Some("BURNHASHVALUE".into()),
            id: "Ba2PbF8oDTGswHDoAF9jkS-g".into(),
            v: 4,
            duration: 60,
            views: None,
        };
        for shown in [
            format!("{get:?}"),
            format!("{get:#?}"),
            format!("{burn:?}"),
            format!("{burn:#?}"),
            format!("{save:?}"),
            format!("{save:#?}"),
        ] {
            assert!(!shown.contains(SECRET), "{shown}");
            assert!(
                !["SEALEDMSG", "READHASHVALUE", "BURNHASHVALUE"]
                    .iter()
                    .any(|v| shown.contains(v)),
                "{shown}"
            );
        }
        assert!(format!("{get:?}").contains("Ba2PbF8oDTGswHDoAF9jkS-g"));
        // ...while the wire form carries the exposed value.
        let wire = String::from_utf8(json_bytes(&get).unwrap().to_vec()).unwrap();
        assert_eq!(
            wire,
            format!(r#"{{"id":"Ba2PbF8oDTGswHDoAF9jkS-g","hashedKey":"{SECRET}"}}"#)
        );
        let wire = String::from_utf8(json_bytes(&burn).unwrap().to_vec()).unwrap();
        assert_eq!(
            wire,
            format!(
                r#"{{"id":"Ba2PbF8oDTGswHDoAF9jkS-g","burnToken":"{SECRET}","kind":"message"}}"#
            )
        );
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

    #[test]
    fn lenient_numbers_become_unknown() {
        let parse = |json: &str| serde_json::from_str::<ApiAnswer>(json).unwrap();
        for bad in [
            r#"{"viewsLeft":-1}"#,
            r#"{"viewsLeft":1.5}"#,
            r#"{"viewsLeft":"2"}"#,
            r#"{"viewsLeft":null}"#,
            r#"{"viewsLeft":[1]}"#,
            r#"{}"#,
        ] {
            assert_eq!(parse(bad).views_left, None, "{bad}");
        }
        assert_eq!(parse(r#"{"viewsLeft":3}"#).views_left, Some(3));
        assert_eq!(parse(r#"{"expiresIn":0}"#).expires_in, Some(0));
    }
}
