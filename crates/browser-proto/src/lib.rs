//! Keedex browser protocol, version 1. This page is its authoritative description.
//!
//! Three parties: the extension's service worker (Chrome) ⇄ the helper `keedex-browser-host`
//! (stdin/stdout, Chrome native messaging) ⇄ the running Keedex app (Unix domain socket). This
//! crate is what the helper and the app share: [`read_frame`]/[`write_frame`], [`Hello`],
//! [`Request`], [`Response`] and [`Key`].
//!
//! # Constants
//!
//! * The native messaging host is [`HOST_NAME`], the extension [`EXTENSION_ID`] with the origin
//!   [`EXTENSION_ORIGIN`], the app [`APP_BUNDLE_ID`].
//! * The socket is `<app data folder>/browser/keedex-browser.sock` ([`SOCKET_DIR`],
//!   [`SOCKET_FILE`]), where the app data folder is `dirs::config_dir()` + `Keedex` (macOS:
//!   `~/Library/Application Support/Keedex`). The folder `browser/` is 0700, the socket 0600. The
//!   whole path must stay under the 104-byte `sun_path` limit of macOS; if it does not fit, the
//!   app does not listen and the helper says not running.
//!
//! # Frames
//!
//! On both hops: a 4-byte length in **native** byte order (`u32`), then that many bytes of UTF-8
//! JSON (one JSON object). Length 0 is invalid. At most [`MAX_REQUEST`] bytes are accepted from
//! the extension (the helper's stdin, and what the app accepts from the socket); at most
//! [`MAX_RESPONSE`] bytes are sent by the app and relayed to Chrome.
//!
//! # Socket hop
//!
//! The helper's first frame on a new socket connection is the [`Hello`]:
//! `{"type":"hello","version":1,"origin":"chrome-extension://<id>/"}`. The app answers nothing to
//! a good hello. A bad hello (not first, wrong version, an origin other than the one known
//! extension origin, unparsable) closes the connection without an answer. After the hello the
//! helper relays every extension request frame unchanged (the same bytes) and every app response
//! frame unchanged back to Chrome. Requests on one connection are answered one at a time, in order.
//!
//! # Requests (extension → app)
//!
//! Every request has `"id"`, an unsigned integer that the response echoes. Unknown fields are
//! ignored. Every request except `open` carries `"key"`.
//!
//! | request | fields | responses |
//! |---|---|---|
//! | `open` | – | answered **by the helper**, never relayed: starts the app (the bundle the helper is in, else by bundle id), answers `opened` (or `error` `open_failed`) |
//! | `status` | key | `status` with `"state"`: `"not_paired"`, `"locked"` or `"open"` |
//! | `pair` | key, `browser` (a name, cosmetic) | the app comes forward and asks; then `pair` with `"result"`: `"paired"`, `"refused"` or `"unavailable"` (the app cannot ask now: another question or sheet is up, a previous question for another browser is still open, or a pause after a question that did not end in "Connect": 10 s, 1 min, then 10 min). An already paired key: `"paired"` at once, no question |
//! | `logins` | key, `url` | `logins`, or `locked`, or `not_paired` |
//! | `login` | key, `url`, `entry` (the entry id from `logins`, a UUID string) | `login` with `"user"`, `"password"`, `"kind"`; or `no_match` (unknown id, or the entry does not match the page), `locked`, `not_paired` |
//! | `unlock` | key | the app's window comes forward on its unlock screen; answered `unlocked` when the database is open (at once if it already is), or `not_paired`. No answer while it stays locked; after 5 minutes the app answers `error` `timeout` |
//!
//! The `logins` response:
//!
//! ```text
//! {"id":7,"type":"logins","host":"login.github.com","site":"github.com",
//!  "matches":[{"entry":"<uuid>","title":"GitHub","user":"me","kind":"exact"}]}
//! ```
//!
//! * `host` is the page's host as the app normalised it; `site` is the page's registrable domain,
//!   or `null` when there is none (IP address, single label, unknown suffix).
//! * `kind` is `"exact"` (the same host) or `"site"` (another host of the same site).
//! * Exact matches come first. At most [`MAX_MATCHES`] matches; title and user are cut to
//!   [`MAX_TEXT`] characters each (by the app). A URL the vault does not accept gives
//!   `host: null`, `site: null`, `matches: []`.
//!
//! # Other responses
//!
//! * `{"id":N,"type":"error","code":"…"}` with the codes `bad_request` (not a JSON object, no id
//!   or type, unknown type, missing or malformed field, key not 32 bytes), `url_too_long`,
//!   `timeout`, `open_failed`. A frame that is not valid JSON or has no usable `id` is answered
//!   with `"id":0`.
//! * `{"id":N,"type":"not_running"}`, made by the helper when it cannot reach the app's socket
//!   (the app is not running, or browser integration is off). The helper tries to connect again on
//!   each later request. If the connection breaks while a request waits, that request is answered
//!   `not_running` too.
//! * `{"id":N,"type":"opened"}`, by the helper, after starting the app (it does not wait for it).
//!
//! # Rules the app keeps
//!
//! * Only connections from the same user id (peer credentials) are served; others are closed at
//!   once.
//! * While locked nothing about entries is answered: `logins` and `login` give `locked`.
//! * A key that is not paired gets `not_paired` for everything but `pair` (and `status`).
//! * The app stores only [`Key::hash_hex`], never the key.
//! * Requests never count as user activity for auto-lock.
//! * At most 8 connections at once (a 9th is closed at once); the hello must arrive within 5
//!   seconds; a connection with no request for 120 seconds is closed; a frame over the cap closes
//!   it.
//! * When browser integration is switched off, or the app quits, every connection is closed (a
//!   waiting request gets no answer; the helper turns that into `not_running`).
//! * A lock while a `pair` question is open answers `"unavailable"`. A lock while an `unlock`
//!   waits changes nothing (it goes on waiting).
//!
//! # Helper rules
//!
//! * `argv[1]` must be exactly an extension origin `chrome-extension://<32 letters a–p>/`;
//!   anything else: exit with a non-zero status, nothing written. Further arguments are ignored.
//!   Nothing from argv or from a message ever becomes part of a command line.
//! * A bad frame (length 0, over [`MAX_REQUEST`], end of input inside a frame) ends the helper
//!   (exit 0 at a clean end of input, non-zero otherwise); nothing is logged, nothing goes to
//!   stderr.
//! * A response from the app over [`MAX_RESPONSE`] is not relayed: the helper ends.
//! * Buffers that held a frame are zeroed after use.

mod frame;
mod key;
mod message;

pub use frame::{FrameError, read_frame, write_frame};
pub use key::Key;
pub use message::{
    ErrorCode, Hello, Kind, Match, PairResult, ParseError, Peek, Request, Response, Secret, State,
    peek, sanitise_browser_name,
};

/// The native messaging host name.
pub const HOST_NAME: &str = "app.keedex.browser";
/// The id of the one extension the app serves.
pub const EXTENSION_ID: &str = "oiokonpeaacicididojjmcliiicbjegn";
/// That extension's origin, as Chrome passes it to the helper and the helper to the app.
pub const EXTENSION_ORIGIN: &str = "chrome-extension://oiokonpeaacicididojjmcliiicbjegn/";
/// The app's bundle id (macOS).
pub const APP_BUNDLE_ID: &str = "app.keedex.desktop";
/// The folder of the socket, inside the app data folder.
pub const SOCKET_DIR: &str = "browser";
/// The socket's file name.
pub const SOCKET_FILE: &str = "keedex-browser.sock";
/// The protocol version the [`Hello`] carries.
pub const VERSION: u32 = 1;
/// The largest request frame, in bytes of JSON.
pub const MAX_REQUEST: usize = 65536;
/// The largest response frame, in bytes of JSON.
pub const MAX_RESPONSE: usize = 262_144;
/// The longest page address, in bytes.
pub const MAX_URL: usize = 2048;
/// The longest browser name, in characters.
pub const MAX_BROWSER_NAME: usize = 32;
/// The most matches in a `logins` response.
pub const MAX_MATCHES: usize = 50;
/// The longest title or user name in a match, in characters.
pub const MAX_TEXT: usize = 200;
