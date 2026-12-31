//! Error type. No variant carries a key, token, passphrase or plaintext.

use thiserror::Error;

/// Everything that can go wrong, from making a link to talking to the server.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// The operating system could not provide random bytes.
    #[error("the system random number generator is unavailable")]
    Rng,
    /// The host or origin is empty, unparseable, not http(s), or plain http to a non-loopback host.
    #[error("invalid host: {0}")]
    InvalidOrigin(String),
    /// A short-link token is not 22 key characters plus a valid 2-character expiry marker.
    #[error("invalid short link token")]
    InvalidToken,
    /// A caller-supplied value is out of range (empty secret, bad duration, bad view count, ...).
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    /// HTTP 413.
    #[error("the secret is too large")]
    TooLarge,
    /// HTTP 429.
    #[error("too many requests, try again later")]
    RateLimited,
    /// Any other HTTP failure status.
    #[error("the server answered HTTP {0}")]
    Http(u16),
    /// The server answered `503 {"status":"retry"}`.
    #[error("the server is busy, try again")]
    Busy,
    /// The save answered `clock`: the device clock disagrees with the server.
    #[error("the device clock seems off")]
    ClockOff,
    /// The save answered `exists`: the id is taken. Make a new link and try again.
    #[error("could not create the link, try again")]
    IdTaken,
    /// The save answered `error`.
    #[error(
        "the server refused the request (it may be too large, or a self-hosted server may not support short links)"
    )]
    Refused,
    /// The save answered `ok` with a different id, or an unknown status.
    #[error("the server rejected the secret")]
    Rejected,
    /// The response was not the JSON the protocol describes.
    #[error("unexpected response from the server")]
    BadResponse,
    /// The request never completed (connection, TLS, timeout). The server may or may not have acted.
    #[error("network error: {0}")]
    Transport(String),
}

/// `Result` with this crate's [`Error`](enum@Error).
pub type Result<T> = std::result::Result<T, Error>;
