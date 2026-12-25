//! The typed messages (see the crate documentation for what they mean).
//!
//! Requests are read with [`Request::parse`] only, which checks every field and says what to
//! answer when one is wrong. No `Debug` output shows a key or a password.

use std::borrow::Cow;
use std::fmt;
use std::io;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;
use zeroize::{Zeroize, Zeroizing};

use crate::{EXTENSION_ORIGIN, Key, MAX_BROWSER_NAME, MAX_URL, VERSION};

/// The longest entry id of a `login` request, in characters.
const MAX_ENTRY: usize = 64;
/// What a browser is called when its name has nothing to show.
const UNNAMED_BROWSER: &str = "Browser";

/// The first frame of a socket connection, from the helper to the app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename = "hello")]
pub struct Hello {
    pub version: u32,
    pub origin: String,
}

impl Hello {
    /// A hello of this protocol version.
    pub fn new(origin: impl Into<String>) -> Self {
        Hello {
            version: VERSION,
            origin: origin.into(),
        }
    }

    /// Reads a hello. It says nothing about whether it is a good one: see
    /// [`Hello::is_acceptable`].
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        struct Tag {
            r#type: String,
        }
        let text = object_text(bytes)?;
        let tag: Tag = serde_json::from_str(text).ok()?;
        if tag.r#type != "hello" {
            return None;
        }
        serde_json::from_str(text).ok()
    }

    /// Whether the app serves this connection: this protocol version and the one known extension.
    pub fn is_acceptable(&self) -> bool {
        self.version == VERSION && self.origin == EXTENSION_ORIGIN
    }

    /// The frame's JSON.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        to_json(self)
    }
}

/// A request from the extension.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Open {
        id: u64,
    },
    Status {
        id: u64,
        key: Key,
    },
    Pair {
        id: u64,
        key: Key,
        /// Already sanitised when the request was parsed.
        browser: String,
    },
    Logins {
        id: u64,
        key: Key,
        url: String,
    },
    Login {
        id: u64,
        key: Key,
        url: String,
        entry: String,
    },
    Unlock {
        id: u64,
        key: Key,
    },
}

/// Why a request was refused, and what to answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("request refused: {code:?}")]
pub struct ParseError {
    /// The id to answer with: the request's, or 0 when it has none that can be used.
    pub id: u64,
    pub code: ErrorCode,
}

impl ParseError {
    /// The error response for this refusal.
    pub fn response(&self) -> Response {
        Response::Error {
            id: self.id,
            code: self.code,
        }
    }
}

/// What the helper needs to know about a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peek {
    pub id: u64,
    /// `open`, which the helper answers itself.
    pub is_open: bool,
}

/// The fields of a request, each still as it came: nothing is copied until it is asked for.
#[derive(Deserialize)]
struct Fields<'a> {
    #[serde(borrow)]
    id: Option<&'a RawValue>,
    #[serde(borrow)]
    r#type: Option<&'a RawValue>,
    #[serde(borrow)]
    key: Option<&'a RawValue>,
    #[serde(borrow)]
    browser: Option<&'a RawValue>,
    #[serde(borrow)]
    url: Option<&'a RawValue>,
    #[serde(borrow)]
    entry: Option<&'a RawValue>,
}

/// A JSON string, borrowed from the frame unless it has escapes.
#[derive(Deserialize)]
struct Text<'a>(#[serde(borrow)] Cow<'a, str>);

/// The frame as text, if it looks like an object. (Serde would also take an array for a struct.)
fn object_text(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    text.trim_ascii_start().starts_with('{').then_some(text)
}

/// The fields of a request with its id and type, which every request has.
fn head(bytes: &[u8]) -> Result<(u64, Cow<'_, str>, Fields<'_>), ParseError> {
    let unusable = ParseError {
        id: 0,
        code: ErrorCode::BadRequest,
    };
    let fields: Fields = object_text(bytes)
        .and_then(|text| serde_json::from_str(text).ok())
        .ok_or(unusable)?;
    let id: u64 = fields
        .id
        .and_then(|raw| serde_json::from_str(raw.get()).ok())
        .ok_or(unusable)?;
    let kind = string(fields.r#type).ok_or(ParseError {
        id,
        code: ErrorCode::BadRequest,
    })?;
    Ok((id, kind, fields))
}

fn string(raw: Option<&RawValue>) -> Option<Cow<'_, str>> {
    serde_json::from_str::<Text>(raw?.get())
        .ok()
        .map(|text| text.0)
}

/// Reads no more than a request's id and type. The helper relays everything that passes this,
/// unchanged, and leaves the rest of the checks to the app.
pub fn peek(bytes: &[u8]) -> Result<Peek, ParseError> {
    let (id, kind, _) = head(bytes)?;
    Ok(Peek {
        id,
        is_open: kind == "open",
    })
}

impl Request {
    /// Reads and checks a request. Unknown fields are ignored.
    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        let (id, kind, fields) = head(bytes)?;
        let bad = ParseError {
            id,
            code: ErrorCode::BadRequest,
        };
        let key = || {
            let mut text = string(fields.key).ok_or(bad)?;
            let key = Key::parse(&text);
            // A copy exists only if the string had escapes.
            if let Cow::Owned(copy) = &mut text {
                copy.zeroize();
            }
            key.ok_or(bad)
        };
        let url = || {
            let url = string(fields.url).ok_or(bad)?;
            if url.len() > MAX_URL {
                return Err(ParseError {
                    id,
                    code: ErrorCode::UrlTooLong,
                });
            }
            Ok(url.into_owned())
        };
        Ok(match &*kind {
            "open" => Request::Open { id },
            "status" => Request::Status { id, key: key()? },
            "pair" => Request::Pair {
                id,
                key: key()?,
                browser: sanitise_browser_name(&string(fields.browser).ok_or(bad)?),
            },
            "logins" => Request::Logins {
                id,
                key: key()?,
                url: url()?,
            },
            "login" => {
                let key = key()?;
                let url = url()?;
                let entry = string(fields.entry).ok_or(bad)?;
                if entry.is_empty() || entry.chars().count() > MAX_ENTRY {
                    return Err(bad);
                }
                Request::Login {
                    id,
                    key,
                    url,
                    entry: entry.into_owned(),
                }
            }
            "unlock" => Request::Unlock { id, key: key()? },
            _ => return Err(bad),
        })
    }

    /// The id a response echoes.
    pub fn id(&self) -> u64 {
        match self {
            Request::Open { id }
            | Request::Status { id, .. }
            | Request::Pair { id, .. }
            | Request::Logins { id, .. }
            | Request::Login { id, .. }
            | Request::Unlock { id, .. } => *id,
        }
    }

    /// The frame's JSON, as the extension sends it. It holds the key.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        to_json(self)
    }
}

/// Makes a browser's own name fit to show: control, formatting and direction characters are
/// removed, white space is trimmed and collapsed to single spaces, and at most
/// [`MAX_BROWSER_NAME`] characters are kept. A name with nothing left is "Browser".
pub fn sanitise_browser_name(name: &str) -> String {
    let words: Vec<String> = name
        .split_whitespace()
        .map(|word| word.chars().filter(|&c| is_visible(c)).collect::<String>())
        .filter(|word| !word.is_empty())
        .collect();
    let cut: String = words.join(" ").chars().take(MAX_BROWSER_NAME).collect();
    match cut.trim_end() {
        "" => UNNAMED_BROWSER.to_owned(),
        name => name.to_owned(),
    }
}

fn is_visible(c: char) -> bool {
    !c.is_control()
        && !matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                // Letters and signs that show as a blank.
                | '\u{115F}'
                | '\u{1160}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{FFA0}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// What the app answers to `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    NotPaired,
    Locked,
    Open,
}

/// How a `pair` ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairResult {
    Paired,
    Refused,
    Unavailable,
}

/// How an entry matches a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The same host.
    Exact,
    /// Another host of the same site.
    Site,
}

/// The code of an error response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    UrlTooLong,
    Timeout,
    OpenFailed,
}

/// One entry in a `logins` response. The app cuts `title` and `user` to
/// [`MAX_TEXT`](crate::MAX_TEXT) characters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Match {
    /// The entry's id (a UUID).
    pub entry: String,
    pub title: String,
    pub user: String,
    pub kind: Kind,
}

/// A password: zeroed on drop, printed as `<redacted>`.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: Zeroizing<String>) -> Self {
        Secret(value)
    }

    /// The value itself.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Secret(Zeroizing::new(value))
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Secret::from)
    }
}

/// A response to the extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Status {
        id: u64,
        state: State,
    },
    Pair {
        id: u64,
        result: PairResult,
    },
    Logins {
        id: u64,
        /// `None` (`null`) for a URL the vault does not accept.
        host: Option<String>,
        /// The registrable domain, if there is one.
        site: Option<String>,
        matches: Vec<Match>,
    },
    Login {
        id: u64,
        user: String,
        password: Secret,
        kind: Kind,
    },
    NoMatch {
        id: u64,
    },
    Locked {
        id: u64,
    },
    NotPaired {
        id: u64,
    },
    Unlocked {
        id: u64,
    },
    Error {
        id: u64,
        code: ErrorCode,
    },
    NotRunning {
        id: u64,
    },
    Opened {
        id: u64,
    },
}

impl Response {
    /// The id of the request this answers.
    pub fn id(&self) -> u64 {
        match self {
            Response::Status { id, .. }
            | Response::Pair { id, .. }
            | Response::Logins { id, .. }
            | Response::Login { id, .. }
            | Response::NoMatch { id }
            | Response::Locked { id }
            | Response::NotPaired { id }
            | Response::Unlocked { id }
            | Response::Error { id, .. }
            | Response::NotRunning { id }
            | Response::Opened { id } => *id,
        }
    }

    /// The frame's JSON. It may be over [`MAX_RESPONSE`](crate::MAX_RESPONSE), which
    /// [`write_frame`](crate::write_frame) refuses.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        to_json(self)
    }

    /// Reads a response.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        parse_object(bytes)
    }
}

fn parse_object<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    serde_json::from_str(object_text(bytes)?).ok()
}

/// Counts what would be written.
struct Length(usize);

impl io::Write for Length {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// JSON in a buffer of exactly its size: a buffer that grew would leave copies of a secret
/// behind.
fn to_json(message: &impl Serialize) -> Zeroizing<Vec<u8>> {
    // Serialising these types cannot fail: no maps, no fallible `Serialize`, and neither writer
    // fails.
    let mut length = Length(0);
    let _ = serde_json::to_writer(&mut length, message);
    let mut bytes = Zeroizing::new(Vec::with_capacity(length.0));
    let _ = serde_json::to_writer(&mut *bytes, message);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Key {
        Key::from_bytes([7; 32])
    }

    fn key_text() -> String {
        key().to_base64().to_string()
    }

    fn text(bytes: &[u8]) -> &str {
        std::str::from_utf8(bytes).unwrap()
    }

    fn parse(json: &str) -> Result<Request, ParseError> {
        Request::parse(json.as_bytes())
    }

    fn refused(json: &str) -> (u64, ErrorCode) {
        let error = parse(json).unwrap_err();
        (error.id, error.code)
    }

    #[test]
    fn every_request_round_trips() {
        let url = "https://github.com/login".to_owned();
        let requests = [
            Request::Open { id: 1 },
            Request::Status { id: 2, key: key() },
            Request::Pair {
                id: 3,
                key: key(),
                browser: "Chrome".into(),
            },
            Request::Logins {
                id: 4,
                key: key(),
                url: url.clone(),
            },
            Request::Login {
                id: 5,
                key: key(),
                url,
                entry: "9d8f0a52-6f2e-4c55-9a43-0f6d4f0a9b11".into(),
            },
            Request::Unlock {
                id: u64::MAX,
                key: key(),
            },
        ];
        for request in requests {
            let bytes = request.to_bytes();
            let parsed = Request::parse(&bytes).unwrap();
            assert_eq!(parsed.id(), request.id());
            assert_eq!(parsed.to_bytes(), bytes);
            let peeked = peek(&bytes).unwrap();
            assert_eq!(peeked.id, request.id());
            assert_eq!(peeked.is_open, matches!(request, Request::Open { .. }));
        }
    }

    #[test]
    fn requests_are_spelled_as_the_protocol_names_them() {
        assert_eq!(
            text(&Request::Open { id: 1 }.to_bytes()),
            r#"{"type":"open","id":1}"#
        );
        let login = Request::Login {
            id: 5,
            key: key(),
            url: "https://a.example/".into(),
            entry: "e".into(),
        };
        assert_eq!(
            text(&login.to_bytes()),
            format!(
                r#"{{"type":"login","id":5,"key":"{}","url":"https://a.example/","entry":"e"}}"#,
                key_text()
            )
        );
    }

    #[test]
    fn field_order_unknown_fields_and_escapes_do_not_matter() {
        let escaped = key_text().replace('B', "\\u0042");
        let json = format!(r#" {{"extra":[1,{{}}],"key":"{escaped}","type":"status","id":9}} "#);
        assert!(matches!(parse(&json), Ok(Request::Status { id: 9, .. })));
    }

    #[test]
    fn a_frame_without_a_usable_id_is_answered_with_id_0() {
        for json in [
            "",
            "nonsense",
            "[]",
            r#"[1,"open"]"#,
            "null",
            "{}",
            r#"{"type":"open"}"#,
            r#"{"id":"1","type":"open"}"#,
            r#"{"id":-1,"type":"open"}"#,
            r#"{"id":1.5,"type":"open"}"#,
            r#"{"id":null,"type":"open"}"#,
            r#"{"id":1,"id":2,"type":"open"}"#,
            r#"{"id":1,"type":"open"} trailing"#,
        ] {
            assert_eq!(refused(json), (0, ErrorCode::BadRequest), "{json}");
            assert!(peek(json.as_bytes()).is_err(), "{json}");
        }
        assert!(Request::parse(b"{\"id\":1,\"type\":\"open\",\"x\":\"\xff\"}").is_err());
    }

    #[test]
    fn a_missing_or_malformed_field_is_a_bad_request_with_the_id() {
        let key = key_text();
        for json in [
            r#"{"id":4}"#.to_owned(),
            r#"{"id":4,"type":7}"#.to_owned(),
            r#"{"id":4,"type":"logout"}"#.to_owned(),
            r#"{"id":4,"type":"status"}"#.to_owned(),
            r#"{"id":4,"type":"status","key":5}"#.to_owned(),
            r#"{"id":4,"type":"status","key":"short"}"#.to_owned(),
            format!(r#"{{"id":4,"type":"pair","key":"{key}"}}"#),
            format!(r#"{{"id":4,"type":"pair","key":"{key}","browser":1}}"#),
            format!(r#"{{"id":4,"type":"logins","key":"{key}"}}"#),
            format!(r#"{{"id":4,"type":"logins","key":"{key}","url":null}}"#),
            format!(r#"{{"id":4,"type":"login","key":"{key}","url":"u"}}"#),
            format!(r#"{{"id":4,"type":"login","key":"{key}","url":"u","entry":""}}"#),
            format!(
                r#"{{"id":4,"type":"login","key":"{key}","url":"u","entry":"{}"}}"#,
                "e".repeat(65)
            ),
        ] {
            assert_eq!(refused(&json), (4, ErrorCode::BadRequest), "{json}");
        }
    }

    #[test]
    fn an_entry_id_of_64_characters_is_accepted() {
        let json = format!(
            r#"{{"id":4,"type":"login","key":"{}","url":"u","entry":"{}"}}"#,
            key_text(),
            "é".repeat(64)
        );
        assert!(parse(&json).is_ok());
    }

    #[test]
    fn a_url_over_2048_bytes_is_too_long() {
        let key = key_text();
        let logins =
            |url: &str| format!(r#"{{"id":6,"type":"logins","key":"{key}","url":"{url}"}}"#);
        assert!(parse(&logins(&"a".repeat(MAX_URL))).is_ok());
        assert_eq!(
            refused(&logins(&"a".repeat(MAX_URL + 1))),
            (6, ErrorCode::UrlTooLong)
        );
        // Bytes, not characters.
        assert_eq!(
            refused(&logins(&"é".repeat(MAX_URL / 2 + 1))),
            (6, ErrorCode::UrlTooLong)
        );
        let login = format!(
            r#"{{"id":6,"type":"login","key":"{key}","url":"{}","entry":"e"}}"#,
            "a".repeat(MAX_URL + 1)
        );
        assert_eq!(refused(&login), (6, ErrorCode::UrlTooLong));
    }

    #[test]
    fn a_refusal_becomes_an_error_response() {
        let response = parse("{}").unwrap_err().response();
        assert_eq!(
            text(&response.to_bytes()),
            r#"{"type":"error","id":0,"code":"bad_request"}"#
        );
    }

    #[test]
    fn browser_names_are_sanitised() {
        let cases = [
            ("Chrome", "Chrome"),
            ("  Google \t\n  Chrome  ", "Google Chrome"),
            ("Ch\u{0}ro\u{7}me\u{9f}", "Chrome"),
            ("\u{202E}emorhC\u{2066}\u{200B}\u{FEFF}\u{200F}", "emorhC"),
            ("a \u{200B} b", "a b"),
            ("", "Browser"),
            (" \u{1}\u{202A} ", "Browser"),
        ];
        for (given, shown) in cases {
            assert_eq!(sanitise_browser_name(given), shown, "{given:?}");
        }
        assert_eq!(sanitise_browser_name(&"é".repeat(100)), "é".repeat(32));
        let cut_at_a_space = format!("{} tail", "a".repeat(31));
        assert_eq!(sanitise_browser_name(&cut_at_a_space), "a".repeat(31));
    }

    #[test]
    fn glyphs_that_show_as_a_blank_are_dropped_from_a_name() {
        let blank = "\u{3164}\u{115F}\u{1160}\u{2800}\u{FFA0}";
        assert_eq!(sanitise_browser_name(blank), UNNAMED_BROWSER);
        assert_eq!(
            sanitise_browser_name(&format!("Chr{blank}ome {blank} x")),
            "Chrome x"
        );
    }

    #[test]
    fn a_parsed_pair_request_carries_the_sanitised_name() {
        let json = format!(
            r#"{{"id":3,"type":"pair","key":"{}","browser":"  My\u202e  Browser "}}"#,
            key_text()
        );
        match parse(&json).unwrap() {
            Request::Pair { browser, .. } => assert_eq!(browser, "My Browser"),
            other => panic!("{other:?}"),
        }
    }

    fn login_response() -> Response {
        Response::Login {
            id: 8,
            user: "me".into(),
            password: Secret::from("hunter2 \"quoted\"".to_owned()),
            kind: Kind::Site,
        }
    }

    #[test]
    fn every_response_round_trips() {
        let responses = [
            Response::Status {
                id: 1,
                state: State::NotPaired,
            },
            Response::Pair {
                id: 2,
                result: PairResult::Unavailable,
            },
            Response::Logins {
                id: 3,
                host: None,
                site: None,
                matches: Vec::new(),
            },
            login_response(),
            Response::NoMatch { id: 4 },
            Response::Locked { id: 5 },
            Response::NotPaired { id: 6 },
            Response::Unlocked { id: 7 },
            Response::Error {
                id: 0,
                code: ErrorCode::Timeout,
            },
            Response::NotRunning { id: 9 },
            Response::Opened { id: 10 },
        ];
        for response in responses {
            assert_eq!(Response::parse(&response.to_bytes()).unwrap(), response);
        }
    }

    #[test]
    fn responses_are_spelled_as_the_protocol_names_them() {
        let logins = Response::Logins {
            id: 7,
            host: Some("login.github.com".into()),
            site: None,
            matches: vec![Match {
                entry: "u".into(),
                title: "GitHub".into(),
                user: "me".into(),
                kind: Kind::Exact,
            }],
        };
        assert_eq!(
            text(&logins.to_bytes()),
            r#"{"type":"logins","id":7,"host":"login.github.com","site":null,"matches":[{"entry":"u","title":"GitHub","user":"me","kind":"exact"}]}"#
        );
        assert_eq!(
            text(&login_response().to_bytes()),
            r#"{"type":"login","id":8,"user":"me","password":"hunter2 \"quoted\"","kind":"site"}"#
        );
        for (response, json) in [
            (
                Response::Status {
                    id: 1,
                    state: State::NotPaired,
                },
                r#"{"type":"status","id":1,"state":"not_paired"}"#,
            ),
            (
                Response::Pair {
                    id: 1,
                    result: PairResult::Refused,
                },
                r#"{"type":"pair","id":1,"result":"refused"}"#,
            ),
            (Response::NoMatch { id: 1 }, r#"{"type":"no_match","id":1}"#),
            (
                Response::NotPaired { id: 1 },
                r#"{"type":"not_paired","id":1}"#,
            ),
            (
                Response::NotRunning { id: 1 },
                r#"{"type":"not_running","id":1}"#,
            ),
            (
                Response::Error {
                    id: 1,
                    code: ErrorCode::UrlTooLong,
                },
                r#"{"type":"error","id":1,"code":"url_too_long"}"#,
            ),
            (
                Response::Error {
                    id: 1,
                    code: ErrorCode::OpenFailed,
                },
                r#"{"type":"error","id":1,"code":"open_failed"}"#,
            ),
        ] {
            assert_eq!(text(&response.to_bytes()), json);
        }
    }

    #[test]
    fn debug_output_shows_no_password_and_no_key() {
        let response = format!("{:?}", login_response());
        assert!(response.contains("<redacted>"), "{response}");
        assert!(!response.contains("hunter2"), "{response}");

        let request = format!("{:?}", Request::Status { id: 1, key: key() });
        assert!(request.contains("<redacted>"), "{request}");
        assert!(!request.contains(&key_text()), "{request}");
        assert!(!request.contains("7, 7"), "{request}");
    }

    #[test]
    fn only_a_hello_with_this_version_and_extension_is_acceptable() {
        let hello = Hello::new(EXTENSION_ORIGIN);
        let bytes = hello.to_bytes();
        assert_eq!(
            text(&bytes),
            format!(r#"{{"type":"hello","version":1,"origin":"{EXTENSION_ORIGIN}"}}"#)
        );
        assert_eq!(Hello::parse(&bytes), Some(hello.clone()));
        assert!(hello.is_acceptable());
        assert!(!Hello::new("chrome-extension://aaaa/").is_acceptable());
        let old = Hello {
            version: 0,
            ..hello
        };
        assert!(!old.is_acceptable());
        assert_eq!(
            Hello::parse(br#"{"type":"open","version":1,"origin":"o"}"#),
            None
        );
        assert_eq!(Hello::parse(br#"{"version":1,"origin":"o"}"#), None);
        assert_eq!(Hello::parse(br#"["hello",1,"o"]"#), None);
    }

    #[test]
    fn the_origin_constant_is_made_of_the_extension_id() {
        assert_eq!(
            EXTENSION_ORIGIN,
            format!("chrome-extension://{}/", crate::EXTENSION_ID)
        );
    }
}
