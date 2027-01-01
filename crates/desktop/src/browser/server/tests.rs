//! The listener with a backend that is made up, over a real socket in a scratch folder.

use std::io::Write as _;
use std::sync::atomic::AtomicUsize;

use keedex_browser_proto::{EXTENSION_ORIGIN, Kind};
use serde_json::{Value, json};

use super::*;
use crate::browser::scratch::Scratch;

fn key() -> Key {
    Key::from_bytes([7; 32])
}

fn stranger() -> Key {
    Key::from_bytes([8; 32])
}

/// Paired with [`key`]; `unlock` waits for `open`, `pair` until it is told to stop.
#[derive(Default)]
struct Fake {
    open: AtomicBool,
    waiting: AtomicUsize,
    given_up: AtomicUsize,
}

impl Fake {
    fn wait(&self, stop: &StopSignal, until: impl Fn() -> bool, timeout: Duration) -> bool {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if until() {
                return true;
            }
            if stop.is_set() {
                self.given_up.fetch_add(1, Ordering::SeqCst);
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        false
    }
}

impl Backend for Fake {
    fn is_paired(&self, asked: &Key) -> bool {
        asked.hash_hex() == key().hash_hex()
    }

    fn state(&self) -> VaultState {
        if self.open.load(Ordering::SeqCst) {
            VaultState::Open
        } else {
            VaultState::Locked
        }
    }

    fn logins(&self, url: &str) -> Option<Logins> {
        if self.state() == VaultState::Locked {
            return None;
        }
        let entry = |n: usize, title: String, user: String| Match {
            entry: format!("e{n}"),
            title,
            user,
            kind: Kind::Exact,
        };
        let matches = if url == "https://many.example/" {
            (0..MAX_MATCHES + 5)
                .map(|n| entry(n, "é".repeat(MAX_TEXT + 1), "u".repeat(MAX_TEXT + 9)))
                .collect()
        } else {
            vec![entry(0, "Title".into(), "me".into())]
        };
        Some(Logins {
            host: Some("a.example".into()),
            site: None,
            matches,
        })
    }

    fn login(&self, _url: &str, entry: &str) -> LoginAnswer {
        let found = |password: String| LoginAnswer::Found {
            user: "me".into(),
            password: Secret::from(password),
            kind: Kind::Site,
        };
        match entry {
            _ if self.state() == VaultState::Locked => LoginAnswer::Locked,
            "e0" => found("pw".into()),
            "huge" => found("p".repeat(MAX_RESPONSE)),
            _ => LoginAnswer::NoMatch,
        }
    }

    fn pair(&self, _key: &Key, browser: &str, stop: &StopSignal) -> PairResult {
        if browser == "refuse" {
            return PairResult::Refused;
        }
        self.wait(stop, || false, Duration::from_secs(30));
        PairResult::Unavailable
    }

    fn unlock(&self, stop: &StopSignal, timeout: Duration) -> bool {
        self.wait(stop, || self.open.load(Ordering::SeqCst), timeout)
    }
}

struct Rig {
    server: Option<Server>,
    fake: Arc<Fake>,
    path: PathBuf,
    _dir: Scratch,
}

fn rig_with(limits: Limits) -> Rig {
    let dir = Scratch::new("v");
    let path = socket::socket_path(&dir);
    let fake = Arc::new(Fake::default());
    let listener = socket::bind(&path).unwrap();
    let server = Server::start(listener, fake.clone(), limits).unwrap();
    Rig {
        server: Some(server),
        fake,
        path,
        _dir: dir,
    }
}

fn rig() -> Rig {
    rig_with(Limits::default())
}

struct Client(UnixStream);

impl Client {
    fn connect(rig: &Rig) -> Client {
        let stream = UnixStream::connect(&rig.path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        Client(stream)
    }

    fn greeted(rig: &Rig) -> Client {
        let mut client = Client::connect(rig);
        client.send(&Hello::new(EXTENSION_ORIGIN).to_bytes());
        client
    }

    fn send(&mut self, bytes: &[u8]) {
        // The other end may have closed already.
        let _ = write_frame(&mut self.0, bytes, usize::MAX);
    }

    fn read(&mut self) -> Value {
        let frame = read_frame(&mut self.0, MAX_RESPONSE).unwrap().unwrap();
        serde_json::from_slice(&frame).unwrap()
    }

    fn ask(&mut self, request: Request) -> Value {
        self.send(&request.to_bytes());
        self.read()
    }

    /// The server closed the connection and sent nothing before it did.
    fn assert_closed(&mut self) {
        let mut byte = [0];
        match self.0.read(&mut byte) {
            Ok(0) => {}
            Ok(_) => panic!("an answer"),
            Err(e) => assert!(
                !matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ),
                "still open"
            ),
        }
    }
}

fn status(id: u64, key: Key) -> Request {
    Request::Status { id, key }
}

fn until(mut what: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !what() {
        assert!(Instant::now() < deadline, "it did not happen");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_bad_hello_closes_the_connection_without_an_answer() {
    let rig = rig();
    let status = status(1, key()).to_bytes().to_vec();
    let bad: [&[u8]; 6] = [
        br#"{"type":"hello","version":1,"origin":"chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"}"#,
        br#"{"type":"hello","version":2,"origin":"chrome-extension://oiokonpeaacicididojjmcliiicbjegn/"}"#,
        br#"{"type":"hello","version":1}"#,
        br#"{"version":1,"origin":"chrome-extension://oiokonpeaacicididojjmcliiicbjegn/"}"#,
        b"garbage",
        &status,
    ];
    for hello in bad {
        let mut client = Client::connect(&rig);
        client.send(hello);
        client.send(&status);
        client.assert_closed();
    }
}

#[test]
fn a_hello_that_is_late_or_only_partly_there_closes_the_connection() {
    let rig = rig_with(Limits {
        hello_timeout: Duration::from_millis(100),
        ..Limits::default()
    });
    Client::connect(&rig).assert_closed();
    let mut part = Client::connect(&rig);
    part.0.write_all(&100u32.to_ne_bytes()).unwrap();
    part.0.write_all(b"{").unwrap();
    part.assert_closed();
}

#[test]
fn a_connection_from_another_user_is_closed_without_an_answer() {
    let rig = rig_with(Limits {
        uid: Some(socket::own_uid() + 1),
        ..Limits::default()
    });
    let mut client = Client::greeted(&rig);
    client.send(&status(1, key()).to_bytes());
    client.assert_closed();
}

#[test]
fn an_unpaired_key_learns_only_that_it_is_not_paired() {
    let rig = rig();
    rig.fake.open.store(true, Ordering::SeqCst);
    let mut client = Client::greeted(&rig);
    assert_eq!(
        client.ask(status(1, stranger())),
        json!({"type":"status","id":1,"state":"not_paired"})
    );
    let url = "https://a.example/".to_owned();
    for request in [
        Request::Logins {
            id: 2,
            key: stranger(),
            url: url.clone(),
        },
        Request::Login {
            id: 2,
            key: stranger(),
            url,
            entry: "e0".into(),
        },
        Request::Unlock {
            id: 2,
            key: stranger(),
        },
    ] {
        assert_eq!(client.ask(request), json!({"type":"not_paired","id":2}));
    }
    assert_eq!(rig.fake.waiting.load(Ordering::SeqCst), 0);
}

#[test]
fn a_paired_browser_is_told_locked_and_when_open_gets_logins_and_a_password() {
    let rig = rig();
    let mut client = Client::greeted(&rig);
    let url = "https://a.example/".to_owned();
    let logins = |id| Request::Logins {
        id,
        key: key(),
        url: url.clone(),
    };
    let login = |id, entry: &str| Request::Login {
        id,
        key: key(),
        url: url.clone(),
        entry: entry.into(),
    };
    assert_eq!(
        client.ask(status(1, key())),
        json!({"type":"status","id":1,"state":"locked"})
    );
    assert_eq!(client.ask(logins(2)), json!({"type":"locked","id":2}));
    assert_eq!(client.ask(login(3, "e0")), json!({"type":"locked","id":3}));

    rig.fake.open.store(true, Ordering::SeqCst);
    assert_eq!(
        client.ask(status(4, key())),
        json!({"type":"status","id":4,"state":"open"})
    );
    assert_eq!(
        client.ask(logins(5)),
        json!({"type":"logins","id":5,"host":"a.example","site":null,
               "matches":[{"entry":"e0","title":"Title","user":"me","kind":"exact"}]})
    );
    assert_eq!(
        client.ask(login(6, "e0")),
        json!({"type":"login","id":6,"user":"me","password":"pw","kind":"site"})
    );
    assert_eq!(client.ask(login(7, "x")), json!({"type":"no_match","id":7}));
    assert_eq!(
        client.ask(login(8, "huge")),
        json!({"type":"no_match","id":8})
    );
    assert_eq!(
        client.ask(Request::Unlock { id: 9, key: key() }),
        json!({"type":"unlocked","id":9})
    );
    assert_eq!(
        client.ask(Request::Pair {
            id: 10,
            key: key(),
            browser: "Chrome".into()
        }),
        json!({"type":"pair","id":10,"result":"paired"})
    );
    assert_eq!(
        client.ask(Request::Pair {
            id: 11,
            key: stranger(),
            browser: "refuse".into()
        }),
        json!({"type":"pair","id":11,"result":"refused"})
    );
}

#[test]
fn texts_and_the_number_of_matches_are_cut() {
    let rig = rig();
    rig.fake.open.store(true, Ordering::SeqCst);
    let mut client = Client::greeted(&rig);
    let answer = client.ask(Request::Logins {
        id: 1,
        key: key(),
        url: "https://many.example/".into(),
    });
    let matches = answer["matches"].as_array().unwrap();
    assert_eq!(matches.len(), MAX_MATCHES);
    assert_eq!(matches[0]["title"], "é".repeat(MAX_TEXT));
    assert_eq!(matches[0]["user"], "u".repeat(MAX_TEXT));
}

#[test]
fn a_bad_request_is_answered_and_the_connection_goes_on() {
    let rig = rig();
    let mut client = Client::greeted(&rig);
    let bad = |id| json!({"type":"error","id":id,"code":"bad_request"});
    client.send(b"nonsense");
    assert_eq!(client.read(), bad(0));
    client.send(br#"{"id":3,"type":"logout"}"#);
    assert_eq!(client.read(), bad(3));
    assert_eq!(client.ask(Request::Open { id: 4 }), bad(4));
    assert_eq!(client.ask(status(5, key()))["state"], "locked");
}

#[test]
fn a_frame_over_the_cap_or_of_no_length_closes_the_connection() {
    let rig = rig();
    for length in [MAX_REQUEST as u32 + 1, u32::MAX, 0] {
        let mut client = Client::greeted(&rig);
        client.0.write_all(&length.to_ne_bytes()).unwrap();
        client.assert_closed();
    }
}

#[test]
fn a_silent_connection_is_dropped_and_holds_up_nobody() {
    let rig = rig_with(Limits {
        idle_timeout: Duration::from_millis(300),
        ..Limits::default()
    });
    let mut silent = Client::greeted(&rig);
    let mut busy = Client::greeted(&rig);
    let started = Instant::now();
    assert_eq!(busy.ask(status(1, key()))["state"], "locked");
    silent.assert_closed();
    assert!(started.elapsed() >= Duration::from_millis(250));
}

#[test]
fn a_ninth_connection_is_closed_while_eight_are_held() {
    let rig = rig();
    let mut held: Vec<Client> = (0..8).map(|_| Client::greeted(&rig)).collect();
    for client in &mut held {
        assert_eq!(client.ask(status(1, key()))["state"], "locked");
    }
    Client::greeted(&rig).assert_closed();
    // A place that is given up is taken again.
    held.pop();
    until(|| {
        let mut next = Client::greeted(&rig);
        next.send(&status(2, key()).to_bytes());
        matches!(read_frame(&mut next.0, MAX_RESPONSE), Ok(Some(_)))
    });
}

#[test]
fn an_unlock_is_answered_when_the_database_opens() {
    let rig = rig();
    let mut client = Client::greeted(&rig);
    client.send(&Request::Unlock { id: 1, key: key() }.to_bytes());
    until(|| rig.fake.waiting.load(Ordering::SeqCst) == 1);
    rig.fake.open.store(true, Ordering::SeqCst);
    assert_eq!(client.read(), json!({"type":"unlocked","id":1}));
}

#[test]
fn an_unlock_that_waits_too_long_is_a_timeout() {
    let rig = rig_with(Limits {
        unlock_timeout: Duration::from_millis(100),
        ..Limits::default()
    });
    let mut client = Client::greeted(&rig);
    assert_eq!(
        client.ask(Request::Unlock { id: 1, key: key() }),
        json!({"type":"error","id":1,"code":"timeout"})
    );
}

#[test]
fn a_browser_that_goes_away_ends_the_wait_also_after_sending_more() {
    let rig = rig();
    let pair = Request::Pair {
        id: 1,
        key: stranger(),
        browser: "Chrome".into(),
    };
    let mut client = Client::greeted(&rig);
    client.send(&pair.to_bytes());
    until(|| rig.fake.waiting.load(Ordering::SeqCst) == 1);
    assert_eq!(rig.fake.given_up.load(Ordering::SeqCst), 0);
    drop(client);
    until(|| rig.fake.given_up.load(Ordering::SeqCst) == 1);

    let mut client = Client::greeted(&rig);
    client.send(&Request::Unlock { id: 1, key: key() }.to_bytes());
    client.send(&status(2, key()).to_bytes());
    until(|| rig.fake.waiting.load(Ordering::SeqCst) == 2);
    drop(client);
    until(|| rig.fake.given_up.load(Ordering::SeqCst) == 2);
}

#[test]
fn stop_is_quick_closes_every_connection_and_removes_the_socket() {
    let mut rig = rig();
    let mut idle = Client::greeted(&rig);
    let mut unlocking = Client::greeted(&rig);
    unlocking.send(&Request::Unlock { id: 1, key: key() }.to_bytes());
    let mut pairing = Client::greeted(&rig);
    pairing.send(
        &Request::Pair {
            id: 2,
            key: stranger(),
            browser: "Chrome".into(),
        }
        .to_bytes(),
    );
    until(|| rig.fake.waiting.load(Ordering::SeqCst) == 2);
    assert_eq!(idle.ask(status(3, key()))["state"], "locked");
    let started = Instant::now();
    rig.server.take().unwrap().stop();
    assert!(started.elapsed() < Duration::from_millis(500));
    for client in [&mut idle, &mut unlocking, &mut pairing] {
        client.assert_closed();
    }
    until(|| rig.fake.given_up.load(Ordering::SeqCst) == 2);
    assert!(!rig.path.exists());
    assert!(UnixStream::connect(&rig.path).is_err());
}

#[test]
fn stop_leaves_a_socket_that_is_not_its_own() {
    let mut rig = rig();
    std::fs::remove_file(&rig.path).unwrap();
    let _other = UnixListener::bind(&rig.path).unwrap();
    rig.server.take();
    assert!(rig.path.exists());
}
