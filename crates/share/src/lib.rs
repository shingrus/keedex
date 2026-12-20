//! Client for the [1time.io](https://1time.io) one-time secret protocol: a Rust port of
//! `frontend/src/lib/protocol.mjs`, byte-compatible with it.
//!
//! * **Pure part** ([`crypto`], [`short`], [`link`], [`encoding`]): key derivation (HKDF-SHA256),
//!   AES-256-GCM, base64url, expiry markers, link building and parsing. No I/O.
//! * **Network part** ([`client`]): create and read links, burn secrets, behind the
//!   [`Transport`] trait. [`UreqTransport`] is the real one (default feature `ureq`).
//!
//! The key lives only in the link's fragment, which is never sent anywhere. Keys, tokens and
//! plaintext are held in types that zeroize on drop and print as `<redacted>`.
//!
//! A [`Client`] talks only to the origin it was built with: a link for another host is refused
//! before anything is sent (see its documentation). With the default `ureq` feature,
//! `UreqTransport::new("MyApp/1.0 (+https://myapp.example)")` is the real transport. There is no
//! default attribution name or user agent; the caller supplies both:
//!
//! ```no_run
//! use share::{Client, CreateOptions, Transport};
//!
//! fn share_secret<T: Transport>(transport: T) -> Result<(), share::Error> {
//!     let client = Client::new(transport, "https://1time.io", "myapp")?;
//!     let created = client.create_text("s3cret", "", &CreateOptions::default())?;
//!     // hand created.link.expose() to the recipient; they open it once
//!     # let _ = created;
//!     Ok(())
//! }
//! ```

pub mod client;
pub mod crypto;
pub mod encoding;
pub mod error;
pub mod link;
pub mod secret;
pub mod short;
#[cfg(feature = "ureq")]
mod ureq_transport;

pub use client::{
    Client, CreateOptions, CreatedLink, HttpRequest, HttpResponse, RevealedText, Transport,
    TransportError,
};
pub use error::{Error, Result};
pub use link::{LinkFormat, LinkKind, ParsedLink, link_origin};
pub use secret::{SecretBytes, SecretString};
pub use short::BurnToken;
#[cfg(feature = "ureq")]
pub use ureq_transport::UreqTransport;
