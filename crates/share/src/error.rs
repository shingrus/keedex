//! Error type. No variant carries a key, token, passphrase or plaintext.

use thiserror::Error;

/// Everything that can go wrong, from parsing a link to talking to the server.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// The operating system could not provide random bytes.
    #[error("the system random number generator is unavailable")]
    Rng,
    /// The host or origin is empty, unparseable, not http(s), or plain http to a non-loopback host.
    #[error("invalid host: {0}")]
    InvalidOrigin(String),
    /// The text is not a 1time.io secret link or token.
    #[error("invalid secret link")]
    InvalidLink,
    /// The text is a link to the answer of a request (`#r.` followed by three keys), which this
    /// client does not read.
    #[error("this is the link to an answer of a request, which cannot be read here")]
    AnswerLink,
    /// The text names no host (a bare token, `#token` or `/v/token`), but the caller asked for one.
    #[error("the link names no host")]
    LinkHasNoHost,
    /// A short-link token is not 22 key characters plus a valid 2-character expiry marker.
    #[error("invalid short link token")]
    InvalidToken,
    /// A caller-supplied value is out of range (empty secret, bad duration, bad view count, ...).
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    /// The payload is too short, is not valid base64url, or lacks the `iv.ciphertext` shape.
    #[error("unsupported encrypted payload format")]
    MalformedPayload,
    /// The authentication tag did not verify: wrong key, wrong passphrase or tampered data.
    #[error("decryption failed: wrong key or corrupted data")]
    DecryptionFailed,
    /// The plaintext decrypted fine but is not UTF-8 text.
    #[error("the decrypted secret is not valid UTF-8 text")]
    InvalidUtf8,

    /// The link's expiry marker is outside the readable window; no request was sent.
    #[error("this link has expired or is not valid yet")]
    LinkExpired,
    /// The link points at a host other than the one this client is configured for. Nothing was
    /// sent. The host is not secret; show it and, if the user agrees, make a client for it.
    #[error("this link is for another host ({host}); this client only talks to its own server")]
    ForeignHost {
        /// `host[:port]` named by the link.
        host: String,
    },
    /// The link is a file link (`/f/`). Nothing was sent, so the file is still there.
    #[error("this is a file link, not a text secret")]
    FileLink,
    /// The link is a request link (`/r/`): it asks you to send a secret, there is nothing to read.
    #[error("this is a request link: it asks for a secret, there is nothing to read")]
    RequestLink,
    /// HTTP 413.
    #[error("the secret is too large")]
    TooLarge,
    /// HTTP 429.
    #[error("too many requests, try again later")]
    RateLimited,
    /// Any other HTTP failure status.
    #[error("the server answered HTTP {0}")]
    Http(u16),
    /// The server answered `503 {"status":"retry"}` and the retry budget was spent.
    #[error("the server is busy, try again")]
    Busy,
    /// The save answered `clock`: the device clock disagrees with the server.
    #[error("the device clock seems off")]
    ClockOff,
    /// The save answered `exists`: the id is taken. Make a new link and try again.
    #[error("could not create the link, try again")]
    IdTaken,
    /// The save or read answered `error`.
    #[error(
        "the server refused the request (it may be too large, or a self-hosted server may not support short links)"
    )]
    Refused,
    /// The save answered `ok` with a different id, or an unknown status.
    #[error("the server rejected the secret")]
    Rejected,
    /// The server answered `wrong key`: the passphrase is missing or wrong.
    #[error("wrong key: the passphrase is missing or wrong")]
    WrongKey,
    /// The server answered `no message`: already read, burned, expired or never existed.
    #[error("no message: already read, expired or never existed")]
    NotFound,
    /// The response was not the JSON the protocol describes.
    #[error("unexpected response from the server")]
    BadResponse,
    /// The request never completed (connection, TLS, timeout). The server may or may not have acted.
    #[error("network error: {0}")]
    Transport(String),
}

/// `Result` with this crate's [`Error`](enum@Error).
pub type Result<T> = std::result::Result<T, Error>;
