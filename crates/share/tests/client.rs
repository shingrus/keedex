//! Request and response shapes of the network half, through a fake `Transport`. No sockets.

use serde_json::{Value, json};
use share::crypto::hash_read_token;
use share::short::encrypt_short_secret_message;
use share::test_support::open_short_message;
use share::{Client, CreateOptions, Error, HttpRequest, HttpResponse, Transport, TransportError};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const NOW: u64 = 1_796_126_400_000;
const SRC: &str = "testapp";

/// One request as the transport saw it.
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Seen {
    fn of(request: &HttpRequest<'_>) -> Self {
        Self {
            method: request.method.to_owned(),
            url: request.url.to_owned(),
            headers: request
                .headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
            body: request.body.to_vec(),
        }
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

#[derive(Clone, Default)]
struct Fake {
    log: Rc<RefCell<Vec<Seen>>>,
    answers: Rc<RefCell<VecDeque<Result<HttpResponse, TransportError>>>>,
}

impl Fake {
    fn answering(answers: Vec<Result<HttpResponse, TransportError>>) -> Self {
        Self {
            answers: Rc::new(RefCell::new(answers.into())),
            ..Self::default()
        }
    }
    fn calls(&self) -> usize {
        self.log.borrow().len()
    }
}

impl Transport for Fake {
    fn send(&self, request: &HttpRequest<'_>) -> Result<HttpResponse, TransportError> {
        self.log.borrow_mut().push(Seen::of(request));
        self.answers
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| Err(TransportError("no more answers".into())))
    }
}

fn raw(status: u16, body: &str) -> Result<HttpResponse, TransportError> {
    Ok(HttpResponse {
        status,
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.as_bytes().to_vec(),
    })
}

fn resp(status: u16, body: Value) -> Result<HttpResponse, TransportError> {
    raw(status, &body.to_string())
}

fn client(fake: &Fake) -> Client<Fake> {
    Client::new(fake.clone(), "https://1time.io", SRC)
        .unwrap()
        .with_clock(|| NOW)
}

/// Answers a save with `ok` and the id it was sent, and records the request.
struct Echo(Rc<RefCell<Vec<Seen>>>);
impl Transport for Echo {
    fn send(&self, request: &HttpRequest<'_>) -> Result<HttpResponse, TransportError> {
        let seen = Seen::of(request);
        let sent = seen.json();
        self.0.borrow_mut().push(seen);
        resp(200, json!({"status": "ok", "newId": sent["id"]}))
    }
}

fn echo_client() -> (Client<Echo>, Rc<RefCell<Vec<Seen>>>) {
    let log = Rc::new(RefCell::new(Vec::new()));
    let client = Client::new(Echo(log.clone()), "https://1time.io", SRC)
        .unwrap()
        .with_clock(|| NOW);
    (client, log)
}

#[test]
fn create_sends_exactly_the_documented_fields_and_the_link_opens_it() {
    let (client, log) = echo_client();
    let created = client
        .create_text(
            "with pass",
            "pass",
            &CreateOptions {
                duration_secs: 3600,
                ..Default::default()
            },
        )
        .unwrap();

    let seen = log.borrow()[0].clone();
    assert_eq!(seen.method, "POST");
    assert_eq!(seen.url, "https://1time.io/api/saveSecret?src=testapp");
    assert_eq!(
        seen.headers,
        [("Content-Type".to_owned(), "application/json".to_owned())]
    );
    let body = seen.json();
    let mut keys: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        ["duration", "id", "readTokenHash", "secretMessage", "v"]
    );
    assert_eq!(body["v"], 4);
    assert_eq!(body["duration"], 3600);
    assert_eq!(body["id"].as_str().unwrap().len(), 24);

    let link = created.link.expose();
    let token = link.strip_prefix("https://1time.io/v/#").unwrap();
    assert_eq!(token.len(), 24);
    assert_eq!(created.id, body["id"].as_str().unwrap());
    // the server never sees key material
    assert!(!body.to_string().contains(&token[..22]));
    assert!(!body.to_string().contains("pass\""));
    // the sent ciphertext opens with token + passphrase only
    let msg = body["secretMessage"].as_str().unwrap();
    assert_eq!(
        open_short_message(msg, token, "pass").as_deref(),
        Some("with pass")
    );
    assert_eq!(open_short_message(msg, token, ""), None);
    assert_eq!(open_short_message(msg, token, "wrong"), None);
    // the hash on the wire is the hash of the read token of that link
    let d = encrypt_short_secret_message("x", token, "pass").unwrap();
    assert_eq!(
        body["readTokenHash"],
        hash_read_token(d.sealed.read_token.expose())
    );
    assert_eq!(body["id"], d.id);
    assert!(created.burn_token.is_none());
    // the marker is the expiry day of now + duration
    assert_eq!(&token[22..], share::link::expiry_code(NOW, 3600));
}

#[test]
fn create_with_views_and_burn_token() {
    let (client, log) = echo_client();
    let created = client
        .create_text(
            "x",
            "",
            &CreateOptions {
                duration_secs: 86_400,
                views: 3,
                burnable: true,
            },
        )
        .unwrap();
    let seen = log.borrow()[0].clone();
    let body = seen.json();
    assert_eq!(body["views"], 3);
    let burn = created.burn_token.as_ref().unwrap();
    assert_eq!(body["burnTokenHash"], burn.hash.as_str());
    assert_eq!(burn.hash, hash_read_token(burn.token.expose()));
    assert!(!String::from_utf8_lossy(&seen.body).contains(burn.token.expose()));
}

#[test]
fn save_failures_map_to_errors_and_are_never_repeated() {
    let cases: Vec<(Result<HttpResponse, TransportError>, Error)> = vec![
        (raw(503, ""), Error::Http(503)),
        (
            resp(503, json!({"status": "retry", "newId": "0"})),
            Error::Busy,
        ),
        (
            resp(200, json!({"status": "exists", "newId": "0"})),
            Error::IdTaken,
        ),
        (
            resp(200, json!({"status": "clock", "newId": "0"})),
            Error::ClockOff,
        ),
        (
            resp(200, json!({"status": "error", "newId": "0"})),
            Error::Refused,
        ),
        (
            resp(200, json!({"status": "ok", "newId": "x".repeat(24)})),
            Error::Rejected,
        ),
        (resp(200, json!({"status": "ok"})), Error::Rejected),
        // newId stays strict on a save: a number or null is not the id we sent
        (
            resp(200, json!({"status": "ok", "newId": 7})),
            Error::Rejected,
        ),
        (
            resp(200, json!({"status": "ok", "newId": null})),
            Error::Rejected,
        ),
        (resp(200, json!({"status": "surprise"})), Error::Rejected),
        (resp(413, json!({})), Error::TooLarge),
        (resp(429, json!({})), Error::RateLimited),
        (resp(500, json!({"status": "error"})), Error::Http(500)),
        (raw(200, "<html>proxy</html>"), Error::BadResponse),
        (raw(200, ""), Error::BadResponse),
        (
            Err(TransportError("timed out".into())),
            Error::Transport("timed out".into()),
        ),
    ];
    for (answer, want) in cases {
        let fake = Fake::answering(vec![answer]);
        let got = client(&fake)
            .create_text("secret", "", &CreateOptions::default())
            .unwrap_err();
        assert_eq!(got, want);
        assert_eq!(fake.calls(), 1, "a save must not be repeated ({want})");
    }
}

#[test]
fn bad_input_sends_nothing() {
    let fake = Fake::default();
    let c = client(&fake);
    let opts = CreateOptions::default();
    assert!(matches!(
        c.create_text("", "", &opts),
        Err(Error::InvalidInput(_))
    ));
    for duration_secs in [0, 2_592_001, u64::MAX] {
        assert!(matches!(
            c.create_text(
                "x",
                "",
                &CreateOptions {
                    duration_secs,
                    ..opts.clone()
                }
            ),
            Err(Error::InvalidInput(_))
        ));
    }
    for views in [0, 11, 255] {
        assert!(matches!(
            c.create_text(
                "x",
                "",
                &CreateOptions {
                    views,
                    ..opts.clone()
                }
            ),
            Err(Error::InvalidInput(_))
        ));
    }
    assert_eq!(fake.calls(), 0);
}

#[test]
fn client_construction_needs_a_valid_origin_and_src() {
    assert!(Client::new(Fake::default(), "http://example.com", SRC).is_err());
    assert!(Client::new(Fake::default(), "", SRC).is_err());
    for bad in ["", "Bad Name", "UPPER", "has-dash", &"a".repeat(33)] {
        assert!(
            matches!(
                Client::new(Fake::default(), "https://1time.io", bad),
                Err(Error::InvalidInput(_))
            ),
            "{bad:?}"
        );
    }
    assert!(Client::new(Fake::default(), "https://1time.io", "keedex1").is_ok());
    assert!(Client::new(Fake::default(), "https://1time.io", &"a".repeat(32)).is_ok());
}

#[test]
fn the_clock_can_capture_state() {
    let ticks = Arc::new(AtomicU64::new(NOW));
    let seen = ticks.clone();
    let log = Rc::new(RefCell::new(Vec::new()));
    let client = Client::new(Echo(log.clone()), "https://1time.io", SRC)
        .unwrap()
        .with_clock(move || seen.load(Ordering::SeqCst));
    let a = client
        .create_text("x", "", &CreateOptions::default())
        .unwrap();
    ticks.store(NOW + 40 * 86_400_000, Ordering::SeqCst);
    let b = client
        .create_text("x", "", &CreateOptions::default())
        .unwrap();
    let marker = |link: &share::SecretString| link.expose()[link.expose().len() - 2..].to_owned();
    assert_eq!(marker(&a.link), share::link::expiry_code(NOW, 86_400));
    assert_eq!(
        marker(&b.link),
        share::link::expiry_code(NOW + 40 * 86_400_000, 86_400)
    );
}

#[test]
fn debug_output_has_no_secrets() {
    let (client, _log) = echo_client();
    let created = client
        .create_text(
            "plaintext-marker",
            "pw",
            &CreateOptions {
                burnable: true,
                ..Default::default()
            },
        )
        .unwrap();
    let token = created.link.expose().rsplit('#').next().unwrap().to_owned();
    let burn = created
        .burn_token
        .as_ref()
        .unwrap()
        .token
        .expose()
        .to_owned();
    let shown = format!("{created:?} {client:?}");
    assert!(!shown.contains(&token));
    assert!(!shown.contains(&burn));
    assert!(!shown.contains("plaintext-marker"));

    assert!(!format!("{client:#?}").contains(&token));
}
