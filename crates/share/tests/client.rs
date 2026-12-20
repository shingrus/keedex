//! Request and response shapes of the network half, through a fake `Transport`. No sockets.

use serde_json::{Value, json};
use share::crypto::hash_read_token;
use share::short::{
    create_burn_token, decrypt_short_secret_message, derive_short_link,
    encrypt_short_secret_message,
};
use share::{
    Client, CreateOptions, Error, HttpRequest, HttpResponse, Transport, TransportError, link_origin,
};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const NOW: u64 = 1_796_126_400_000;
const TOKEN: &str = "AbCdEfGhIjKlMnOpQrStUvBa"; // marker "Ba" = day 88, so use a clock near it
const TOKEN_NOW: u64 = 88 * 86_400_000; // 1970-03-30: the marker's own day
const SRC: &str = "testapp";
const LEGACY_KEY: &str = "K7bQ2mXp9vRt4nLw8zYc";
const LEGACY_ID: &str = "AbCdEfGhIjKlMnOpQrStUv";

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
    fn seen(&self, i: usize) -> Seen {
        self.log.borrow()[i].clone()
    }
    fn request(&self, i: usize) -> (String, Value) {
        let seen = self.seen(i);
        let body = seen.json();
        (seen.url, body)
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
        .with_retry(3, Duration::ZERO)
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
        decrypt_short_secret_message(msg, token, "pass")
            .unwrap()
            .expose(),
        "with pass"
    );
    assert!(decrypt_short_secret_message(msg, token, "").is_err());
    // the hash on the wire is the hash of the read token of that link
    let d = derive_short_link(token, "pass").unwrap();
    assert_eq!(
        body["readTokenHash"],
        hash_read_token(d.read_token.expose())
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

fn short_reply(
    plain: &str,
    passphrase: &str,
    views_left: u64,
) -> Result<HttpResponse, TransportError> {
    let sealed = encrypt_short_secret_message(plain, TOKEN, passphrase).unwrap();
    resp(
        200,
        json!({"status": "ok", "cryptedMessage": sealed.sealed.encrypted_message, "viewsLeft": views_left, "expiresIn": 1234}),
    )
}

fn reader(fake: &Fake) -> Client<Fake> {
    Client::new(fake.clone(), "https://1time.io", SRC)
        .unwrap()
        .with_clock(|| TOKEN_NOW)
        .with_retry(3, Duration::ZERO)
}

#[test]
fn read_short_link_request_and_answer() {
    let fake = Fake::answering(vec![short_reply("the secret", "pw", 0)]);
    let got = reader(&fake)
        .read_text(&format!("https://1time.io/v/#{TOKEN}"), "pw")
        .unwrap();
    assert_eq!(got.text.expose(), "the secret");
    assert_eq!(got.views_left, Some(0));
    assert_eq!(got.expires_in, Some(1234));

    // the transport got exactly: method, URL, headers, and these body bytes
    let d = derive_short_link(TOKEN, "pw").unwrap();
    let seen = fake.seen(0);
    assert_eq!(seen.method, "POST");
    assert_eq!(seen.url, "https://1time.io/api/get?src=testapp");
    assert_eq!(
        seen.headers,
        [("Content-Type".to_owned(), "application/json".to_owned())]
    );
    assert_eq!(
        String::from_utf8(seen.body.clone()).unwrap(),
        format!(
            r#"{{"id":"{}","hashedKey":"{}"}}"#,
            d.id,
            d.read_token.expose()
        )
    );
    // the link itself and the passphrase are never sent
    let text = String::from_utf8_lossy(&seen.body);
    assert!(!text.contains(&TOKEN[..22]));
    assert!(!text.contains("\"pw\""));
    assert_eq!(seen.json()["id"].as_str().unwrap().len(), 24);
}

#[test]
fn ok_answers_with_odd_views_and_expiry_still_return_the_text() {
    let sealed = encrypt_short_secret_message("kept", TOKEN, "")
        .unwrap()
        .sealed
        .encrypted_message;
    let odd: Vec<(Value, Option<u64>, Option<u64>)> = vec![
        (json!({}), None, None),
        (json!({"viewsLeft": -1, "expiresIn": -5}), None, None),
        (json!({"viewsLeft": 1.5, "expiresIn": 0.25}), None, None),
        (json!({"viewsLeft": "2", "expiresIn": "60"}), None, None),
        (json!({"viewsLeft": null, "expiresIn": null}), None, None),
        (json!({"viewsLeft": [1], "expiresIn": {"a": 1}}), None, None),
        (json!({"viewsLeft": true, "expiresIn": false}), None, None),
        (json!({"viewsLeft": 2, "expiresIn": null}), Some(2), None),
        (json!({"viewsLeft": 0, "expiresIn": 60}), Some(0), Some(60)),
        (json!({"newId": 12345}), None, None),
        (json!({"newId": null, "viewsLeft": 1}), Some(1), None),
    ];
    for (extra, views_left, expires_in) in odd {
        let mut answer = json!({"status": "ok", "cryptedMessage": sealed});
        answer
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let fake = Fake::answering(vec![resp(200, answer)]);
        let got = reader(&fake)
            .read_text(TOKEN, "")
            .unwrap_or_else(|e| panic!("{extra}: {e}"));
        assert_eq!(got.text.expose(), "kept", "{extra}");
        assert_eq!(got.views_left, views_left, "{extra}");
        assert_eq!(got.expires_in, expires_in, "{extra}");
    }
}

#[test]
fn foreign_hosts_are_rejected_before_any_request() {
    let attacker_links = [
        format!("https://attacker.example/v/#{TOKEN}"),
        format!("https://attacker.example:8443/v/#{TOKEN}"),
        format!("http://localhost:6379/v/#{TOKEN}"),
        format!("http://127.0.0.1:8080/v/#{TOKEN}"),
        format!("http://[::1]/v/#{TOKEN}"),
        // userinfo: the host is what comes after the @
        format!("https://1time.io@evil.example/v/#{TOKEN}"),
        format!("https://1time.io:secret@evil.example/v/#{TOKEN}"),
        // backslash is a path separator for https, so the host is evil.example
        format!("https://evil.example\\@1time.io/v/#{TOKEN}"),
        format!("https://evil.example\\.1time.io/v/#{TOKEN}"),
        // look-alikes
        format!("https://1time.io.evil.example/v/#{TOKEN}"),
        format!("https://evil-1time.io/v/#{TOKEN}"),
        format!("https://1time.io:8443/v/#{TOKEN}"),
        format!("HTTPS://EVIL.example/f/#{TOKEN}"),
        // the same, written with surrounding junk
        format!("  \u{feff}https://attacker.example/v/#{TOKEN}\n"),
    ];
    for link in attacker_links {
        let fake = Fake::answering(vec![short_reply("never read", "", 0)]);
        let got = reader(&fake).read_text(&link, "pass").unwrap_err();
        assert!(
            matches!(got, Error::ForeignHost { .. }),
            "{link:?} -> {got:?}"
        );
        assert_eq!(fake.calls(), 0, "{link:?} reached the transport");
    }

    // the host is reported (it is not secret), with its port
    let fake = Fake::default();
    assert_eq!(
        reader(&fake)
            .read_text(&format!("https://attacker.example:8443/v/#{TOKEN}"), "")
            .unwrap_err(),
        Error::ForeignHost {
            host: "attacker.example:8443".into()
        }
    );
    assert_eq!(
        reader(&fake)
            .read_text(&format!("https://1time.io@evil.example/v/#{TOKEN}"), "")
            .unwrap_err(),
        Error::ForeignHost {
            host: "evil.example".into()
        }
    );
    assert_eq!(fake.calls(), 0);
}

#[test]
fn a_link_that_merely_looks_foreign_but_names_our_host_goes_to_our_host() {
    // backslash before the @ ends the authority at 1time.io; the request still goes to 1time.io
    // because the URL is built from the client's origin, never from the link.
    for link in [
        format!("https://1time.io\\@evil.example/v/#{TOKEN}"),
        format!("https://1time.io:443/v/#{TOKEN}"),
        format!("HTTPS://1TIME.IO/v/#{TOKEN}"),
        format!("https://user:pw@1time.io/v/#{TOKEN}"),
        format!("  \u{feff}https://1time.io/v/#{TOKEN}\u{3000}"),
    ] {
        let fake = Fake::answering(vec![short_reply("ok", "", 0)]);
        reader(&fake).read_text(&link, "").unwrap();
        assert_eq!(
            fake.seen(0).url,
            "https://1time.io/api/get?src=testapp",
            "{link:?}"
        );
    }
}

#[test]
fn loopback_is_accepted_only_for_a_client_built_with_that_exact_origin() {
    let local = |fake: &Fake| {
        Client::new(fake.clone(), "http://127.0.0.1:8080", SRC)
            .unwrap()
            .with_clock(|| TOKEN_NOW)
    };
    let fake = Fake::answering(vec![short_reply("local", "", 0)]);
    local(&fake)
        .read_text(&format!("http://127.0.0.1:8080/v/#{TOKEN}"), "")
        .unwrap();
    assert_eq!(
        fake.seen(0).url,
        "http://127.0.0.1:8080/api/get?src=testapp"
    );

    for link in [
        format!("http://127.0.0.1:9090/v/#{TOKEN}"), // other port
        format!("http://127.0.0.1/v/#{TOKEN}"),
        format!("http://localhost:8080/v/#{TOKEN}"), // same machine, different origin string
        format!("https://127.0.0.1:8080/v/#{TOKEN}"), // other scheme
        format!("https://1time.io/v/#{TOKEN}"),
    ] {
        let fake = Fake::default();
        assert!(
            matches!(
                local(&fake).read_text(&link, ""),
                Err(Error::ForeignHost { .. })
            ),
            "{link:?}"
        );
        assert_eq!(fake.calls(), 0, "{link:?}");
    }
    // a bare token goes to the client's own origin
    let fake = Fake::answering(vec![short_reply("local", "", 0)]);
    local(&fake).read_text(TOKEN, "").unwrap();
    assert_eq!(
        fake.seen(0).url,
        "http://127.0.0.1:8080/api/get?src=testapp"
    );
}

#[test]
fn burn_goes_only_to_the_clients_origin() {
    let burn = create_burn_token().unwrap();
    let fake = Fake::answering(vec![resp(200, json!({"status": "ok"}))]);
    Client::new(fake.clone(), "https://self.example:8443", SRC)
        .unwrap()
        .burn("Ba2PbF8oDTGswHDoAF9jkS-g", &burn)
        .unwrap();
    assert_eq!(
        fake.seen(0).url,
        "https://self.example:8443/api/burn?src=testapp"
    );
}

#[test]
fn file_request_and_answer_links_are_refused_without_a_request() {
    let legacy = format!("{LEGACY_KEY}{LEGACY_ID}");
    let cases = [
        (format!("https://1time.io/f/#{TOKEN}"), Error::FileLink),
        (format!("https://1time.io/f/#{legacy}"), Error::FileLink),
        (format!("https://1time.io/f/{TOKEN}"), Error::FileLink),
        (format!("https://1time.io/f/{TOKEN}/"), Error::FileLink),
        (format!("/f/{TOKEN}"), Error::FileLink),
        (
            format!("  \u{feff}https://1time.io/f/#{TOKEN} "),
            Error::FileLink,
        ),
        (format!("https://1time.io/r/#{TOKEN}"), Error::RequestLink),
        (format!("https://1time.io/r/#{legacy}"), Error::RequestLink),
        (format!("https://1time.io/v/#r.{TOKEN}"), Error::AnswerLink),
        (format!("#r.{TOKEN}"), Error::AnswerLink),
        (format!("r.{TOKEN}"), Error::AnswerLink),
    ];
    for (link, want) in cases {
        let fake = Fake::answering(vec![short_reply("never", "", 0)]);
        assert_eq!(
            reader(&fake).read_text(&link, "").unwrap_err(),
            want,
            "{link:?}"
        );
        assert_eq!(fake.calls(), 0, "{link:?}");
    }
    // a file link on another host is still a refusal, and still silent
    let fake = Fake::default();
    assert!(
        reader(&fake)
            .read_text(&format!("https://evil.example/f/#{TOKEN}"), "")
            .is_err()
    );
    assert_eq!(fake.calls(), 0);
    // an ordinary text link is still read
    let fake = Fake::answering(vec![short_reply("text", "", 0)]);
    reader(&fake)
        .read_text(&format!("https://1time.io/v/#{TOKEN}"), "")
        .unwrap();
}

#[test]
fn link_origin_names_the_host_without_io() {
    assert_eq!(
        link_origin(&format!("https://Self.Example:8443/v/#{TOKEN}")).unwrap(),
        "https://self.example:8443"
    );
    assert_eq!(
        link_origin(&format!("https://1time.io@evil.example/v/#{TOKEN}")).unwrap(),
        "https://evil.example"
    );
    assert_eq!(
        link_origin(&format!("  \u{feff}http://localhost:3000/f/#{TOKEN}\n")).unwrap(),
        "http://localhost:3000"
    );
    for bare in [TOKEN.to_owned(), format!("#{TOKEN}"), format!("/v/{TOKEN}")] {
        assert_eq!(link_origin(&bare).unwrap_err(), Error::LinkHasNoHost);
    }
    for bad in [
        "",
        "garbage",
        "http://example.com/v/#x",
        "https://1time.io/v/#abc",
    ] {
        assert!(link_origin(bad).is_err(), "{bad:?}");
    }
    // a caller opts in on purpose: show the host, then build a client for it
    let link = format!("https://self.example:8443/v/#{TOKEN}");
    let origin = link_origin(&link).unwrap();
    let fake = Fake::answering(vec![short_reply("self-hosted", "", 0)]);
    let deliberate = Client::new(fake.clone(), &origin, SRC)
        .unwrap()
        .with_clock(|| TOKEN_NOW);
    assert_eq!(
        deliberate.read_text(&link, "").unwrap().text.expose(),
        "self-hosted"
    );
    assert_eq!(
        fake.seen(0).url,
        "https://self.example:8443/api/get?src=testapp"
    );
}

#[test]
fn bom_and_unicode_whitespace_around_a_link_are_trimmed_like_javascript() {
    // everything JavaScript's trim() removes
    let js_space = [
        '\u{9}', '\u{a}', '\u{b}', '\u{c}', '\u{d}', '\u{20}', '\u{a0}', '\u{1680}', '\u{2000}',
        '\u{2005}', '\u{200a}', '\u{2028}', '\u{2029}', '\u{202f}', '\u{205f}', '\u{3000}',
        '\u{feff}',
    ];
    for c in js_space {
        let fake = Fake::answering(vec![short_reply("trimmed", "", 0)]);
        let link = format!("{c}{c}https://1time.io/v/#{TOKEN}{c}");
        assert_eq!(
            reader(&fake).read_text(&link, "").unwrap().text.expose(),
            "trimmed",
            "U+{:04X}",
            c as u32
        );
        let bare = format!("{c}{TOKEN}{c}");
        let fake = Fake::answering(vec![short_reply("trimmed", "", 0)]);
        reader(&fake).read_text(&bare, "").unwrap();
    }
    // JavaScript does not trim U+0085 or U+200B or U+180E, so they leave the link invalid
    for c in ['\u{85}', '\u{200b}', '\u{180e}'] {
        let fake = Fake::default();
        assert!(
            reader(&fake).read_text(&format!("{c}{TOKEN}"), "").is_err(),
            "U+{:04X}",
            c as u32
        );
        assert_eq!(fake.calls(), 0);
    }
}

#[test]
fn read_uses_the_clients_own_origin_for_a_self_hosted_client() {
    let fake = Fake::answering(vec![short_reply("x", "", 0)]);
    Client::new(fake.clone(), "https://self.example:8443", SRC)
        .unwrap()
        .with_clock(|| TOKEN_NOW)
        .read_text(&format!("https://self.example:8443/v/#{TOKEN}"), "")
        .unwrap();
    assert_eq!(
        fake.request(0).0,
        "https://self.example:8443/api/get?src=testapp"
    );
}

#[test]
fn read_answers() {
    for (answer, want) in [
        (resp(200, json!({"status": "wrong key"})), Error::WrongKey),
        (resp(200, json!({"status": "no message"})), Error::NotFound),
        (resp(200, json!({"status": "error"})), Error::Refused),
        (resp(200, json!({"status": "ok"})), Error::BadResponse),
        (
            resp(200, json!({"status": "ok", "cryptedMessage": null})),
            Error::BadResponse,
        ),
        (resp(200, json!({"status": "wat"})), Error::BadResponse),
        (resp(200, json!({"status": 5})), Error::BadResponse),
        (resp(200, json!([1, 2])), Error::BadResponse),
        (resp(429, json!({})), Error::RateLimited),
        (resp(500, json!({"status": "error"})), Error::Http(500)),
        (resp(400, json!({})), Error::Http(400)),
    ] {
        let fake = Fake::answering(vec![answer]);
        assert_eq!(reader(&fake).read_text(TOKEN, "").unwrap_err(), want);
        assert_eq!(fake.calls(), 1, "{want}: a read must not be repeated");
    }
}

#[test]
fn read_retries_only_on_503_retry() {
    // 503 {"status":"retry"} twice, then the secret
    let fake = Fake::answering(vec![
        resp(503, json!({"status": "retry"})),
        resp(503, json!({"status": "retry"})),
        short_reply("late", "", 0),
    ]);
    assert_eq!(
        reader(&fake).read_text(TOKEN, "").unwrap().text.expose(),
        "late"
    );
    assert_eq!(fake.calls(), 3);
    assert_eq!(fake.seen(0).body, fake.seen(2).body);

    // budget spent
    let fake = Fake::answering(vec![resp(503, json!({"status": "retry"})); 5]);
    assert_eq!(reader(&fake).read_text(TOKEN, "").unwrap_err(), Error::Busy);
    assert_eq!(fake.calls(), 3);

    // a bare 503 (a proxy), a timeout and a 502 are never repeated: the view may be gone
    for answer in [
        raw(503, ""),
        resp(503, json!({"status": "other"})),
        raw(502, "bad gateway"),
        Err(TransportError("timed out".into())),
    ] {
        let fake = Fake::answering(vec![answer, short_reply("never", "", 0)]);
        assert!(reader(&fake).read_text(TOKEN, "").is_err());
        assert_eq!(fake.calls(), 1);
    }
}

#[test]
fn expired_and_broken_links_send_nothing() {
    let fake = Fake::default();
    // marker is day 88; "today" is the real-looking NOW, far outside the window
    let c = client(&fake);
    assert_eq!(c.read_text(TOKEN, "").unwrap_err(), Error::LinkExpired);
    for bad in [
        "",
        "garbage",
        "https://1time.io/v/#",
        "https://1time.io/v/#AbCdEfGhIjKlMnOpQrStUv",
        &TOKEN[..23],
    ] {
        assert_eq!(
            c.read_text(bad, "").unwrap_err(),
            Error::InvalidLink,
            "{bad:?}"
        );
    }
    assert_eq!(
        c.read_text("https://1time.io/ftp", "").unwrap_err(),
        Error::InvalidLink
    );
    assert!(c.read_text("http://example.com/v/#x", "").is_err());
    assert_eq!(fake.calls(), 0);
}

#[test]
fn server_sending_tampered_or_foreign_ciphertext_is_an_error() {
    let sealed = encrypt_short_secret_message("s", TOKEN, "")
        .unwrap()
        .sealed
        .encrypted_message;
    let (iv, body) = sealed.split_once('.').unwrap();
    let mut flipped = body.to_owned();
    flipped.replace_range(0..1, if body.starts_with('A') { "B" } else { "A" });
    for crypted in [
        format!("{iv}.{flipped}"),
        "AAAA".into(),
        String::new(),
        format!("{sealed}.x"),
    ] {
        let fake = Fake::answering(vec![resp(
            200,
            json!({"status": "ok", "cryptedMessage": crypted, "viewsLeft": 0}),
        )]);
        assert!(reader(&fake).read_text(TOKEN, "").is_err());
    }
    // right ciphertext, wrong passphrase on our side
    let fake = Fake::answering(vec![short_reply("s", "right", 0)]);
    assert_eq!(
        reader(&fake).read_text(TOKEN, "wrong").unwrap_err(),
        Error::DecryptionFailed
    );
}

#[test]
fn read_legacy_link() {
    use share::crypto::{LEGACY_SALT, encrypt_secret_message};
    let key = LEGACY_KEY;
    let id = LEGACY_ID;
    let sealed = encrypt_secret_message("old link", &format!("pw{key}"), LEGACY_SALT).unwrap();
    let fake = Fake::answering(vec![resp(
        200,
        json!({"status": "ok", "cryptedMessage": sealed.encrypted_message, "viewsLeft": 2}),
    )]);
    let got = client(&fake)
        .read_text(&format!("https://1time.io/v/#{key}{id}"), "pw")
        .unwrap();
    assert_eq!(got.text.expose(), "old link");
    assert_eq!(got.views_left, Some(2));
    assert_eq!(got.expires_in, None);
    assert_eq!(
        fake.request(0).1,
        json!({"id": id, "hashedKey": sealed.read_token.expose()})
    );
}

#[test]
fn burn_request_and_answers() {
    let burn = create_burn_token().unwrap();
    let id = "Ba2PbF8oDTGswHDoAF9jkS-g";
    let fake = Fake::answering(vec![resp(200, json!({"status": "ok"}))]);
    client(&fake).burn(id, &burn).unwrap();
    let seen = fake.seen(0);
    assert_eq!(seen.method, "POST");
    assert_eq!(seen.url, "https://1time.io/api/burn?src=testapp");
    assert_eq!(
        String::from_utf8(seen.body).unwrap(),
        format!(
            r#"{{"id":"{id}","burnToken":"{}","kind":"message"}}"#,
            burn.token.expose()
        )
    );

    for (answer, want) in [
        (resp(200, json!({"status": "wrong key"})), Error::WrongKey),
        (resp(200, json!({"status": "no message"})), Error::NotFound),
        (resp(200, json!({"status": "error"})), Error::Refused),
        (resp(400, json!({})), Error::Http(400)),
    ] {
        let fake = Fake::answering(vec![answer]);
        assert_eq!(client(&fake).burn(id, &burn).unwrap_err(), want);
    }
    let fake = Fake::default();
    assert!(matches!(
        client(&fake).burn("short", &burn),
        Err(Error::InvalidInput(_))
    ));
    assert_eq!(fake.calls(), 0);
    // contention is retried: nothing was deleted
    let fake = Fake::answering(vec![
        resp(503, json!({"status": "retry"})),
        resp(200, json!({"status": "ok"})),
    ]);
    client(&fake).burn(id, &burn).unwrap();
    assert_eq!(fake.calls(), 2);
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

    let fake = Fake::answering(vec![short_reply("plaintext-marker", "", 0)]);
    let c = reader(&fake);
    let revealed = c.read_text(TOKEN, "").unwrap();
    assert!(!format!("{revealed:?}").contains("plaintext-marker"));
    let shown = format!("{c:?} {c:#?}");
    assert!(!shown.contains(TOKEN) && !shown.contains(&TOKEN[..22]));
    let d = derive_short_link(TOKEN, "").unwrap();
    assert!(!shown.contains(d.read_token.expose()));
}
