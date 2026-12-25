//! The service with a real worker and a throwaway database, a window that is made up, and
//! browsers' folders that are scratch folders.

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use keedex_browser_proto::{
    EXTENSION_ORIGIN, Hello, Key, MAX_RESPONSE, Request, read_frame, write_frame,
};
use serde_json::{Value, json};
use vault::{Credentials, NewEntry, Vault};
use zeroize::Zeroizing;

use super::scratch::Scratch;
use super::*;
use crate::clipboard::fake::FakeBoard;
use crate::worker::{Command, Session, UnlockRequest, Worker};

#[derive(Default)]
struct Window {
    asked: Mutex<Vec<(String, PairAnswer)>>,
    withdrawn: AtomicUsize,
    forward: AtomicUsize,
    changed: AtomicUsize,
    busy: AtomicBool,
    /// The window says it cannot show the question now.
    occupied: AtomicBool,
}

impl Ui for Window {
    fn ask_pair(&self, name: String, answer: PairAnswer) -> bool {
        if self.busy.load(Ordering::SeqCst) {
            return false;
        }
        if self.occupied.load(Ordering::SeqCst) {
            answer.not_shown();
            return true;
        }
        lock(&self.asked).push((name, answer));
        true
    }
    fn withdraw_pair(&self) {
        self.withdrawn.fetch_add(1, Ordering::SeqCst);
    }
    fn bring_forward(&self) {
        self.forward.fetch_add(1, Ordering::SeqCst);
    }
    fn paired_changed(&self) {
        self.changed.fetch_add(1, Ordering::SeqCst);
    }
}

impl Window {
    fn question(&self) -> (String, PairAnswer) {
        until(|| !lock(&self.asked).is_empty());
        lock(&self.asked).remove(0)
    }
}

fn until(mut what: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !what() {
        assert!(Instant::now() < deadline, "it did not happen");
        std::thread::sleep(Duration::from_millis(5));
    }
}

struct Rig {
    service: BrowserService,
    window: Arc<Window>,
    worker: Worker,
    paths: Paths,
    database: PathBuf,
    dir: Scratch,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.service.shutdown();
        self.worker.shutdown(Duration::from_secs(10));
    }
}

const PAUSE: Duration = Duration::from_millis(300);
const LONG_PAUSE: Duration = Duration::from_secs(2);

fn rig() -> Rig {
    let dir = Scratch::new("w");
    let database = dir.join("t.kdbx");
    let mut vault = Vault::create(&Credentials::password("made up"), "Test").unwrap();
    let root = vault.groups().root.id;
    let entry = NewEntry::new("Site")
        .with_user_name("ann")
        .with_url("https://a.example")
        .with_password("made-up-for-this-test");
    vault.add_entry(root, entry).unwrap();
    vault.save_as(&database).unwrap();
    let worker = crate::worker::spawn_with(
        |_| {},
        || Session::with_board(Box::new(FakeBoard::default())),
    );
    let browser = BrowserDir {
        name: "Test",
        root: dir.join("browser-profile"),
    };
    std::fs::create_dir(&browser.root).unwrap();
    let paths = Paths {
        config_dir: Some(dir.join("c")),
        browsers: vec![browser],
        helper: Some(dir.join("keedex-browser-host")),
    };
    let window = Arc::new(Window::default());
    let service = service(&paths, &worker, &window);
    Rig {
        service,
        window,
        worker,
        paths,
        database,
        dir,
    }
}

fn service(paths: &Paths, worker: &Worker, window: &Arc<Window>) -> BrowserService {
    let limits = Limits {
        pair_pauses: [PAUSE, LONG_PAUSE, LONG_PAUSE],
        ..Limits::default()
    };
    BrowserService::with_paths(
        paths.clone(),
        worker.browser_handle(),
        window.clone(),
        limits,
    )
}

impl Rig {
    fn manifest(&self) -> PathBuf {
        self.paths.browsers[0]
            .root
            .join("NativeMessagingHosts/app.keedex.browser.json")
    }

    fn socket(&self) -> PathBuf {
        socket::socket_path(&self.dir.join("c"))
    }

    fn setting(&self) -> BrowserSettings {
        BrowserSettings::load(&self.dir.join("c"))
    }

    fn open(&self) {
        self.worker.send(Command::Unlock(UnlockRequest {
            id: 1,
            path: self.database.clone(),
            password: Zeroizing::new("made up".to_owned()),
            key_file: None,
            allow_kdf: None,
            cancel: Arc::new(AtomicBool::new(false)),
        }));
        assert!(self.worker.browser_handle().is_open());
        assert!(self.service.visibility().set_hidden(false));
        self.service.visibility().vault_opened();
    }
}

struct Client(UnixStream);

impl Client {
    fn connect(path: &Path) -> Client {
        let mut stream = UnixStream::connect(path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        write_frame(&mut stream, &Hello::new(EXTENSION_ORIGIN).to_bytes(), 1000).unwrap();
        Client(stream)
    }

    fn send(&mut self, request: &Request) {
        write_frame(&mut self.0, &request.to_bytes(), 65536).unwrap();
    }

    fn read(&mut self) -> Value {
        let frame = read_frame(&mut self.0, MAX_RESPONSE).unwrap().unwrap();
        serde_json::from_slice(&frame).unwrap()
    }

    fn ask(&mut self, request: Request) -> Value {
        self.send(&request);
        self.read()
    }
}

fn key(byte: u8) -> Key {
    Key::from_bytes([byte; 32])
}

fn pair(byte: u8) -> Request {
    Request::Pair {
        id: 1,
        key: key(byte),
        browser: "Chrome".into(),
    }
}

fn result(answer: &Value) -> &str {
    answer["result"].as_str().unwrap()
}

#[test]
fn switching_on_and_off_writes_and_removes_and_quitting_keeps() {
    let mut rig = rig();
    assert!(!rig.service.enabled() && !rig.service.listening());
    assert_eq!(rig.service.enable(), Ok(Report::default()));
    assert!(rig.service.enabled() && rig.service.listening());
    assert!(rig.manifest().exists() && rig.socket().exists());
    assert!(rig.setting().enabled);
    assert_eq!(rig.service.enable(), Ok(Report::default()));

    // A second Keedex does not take the socket.
    let mut second = service(&rig.paths, &rig.worker, &rig.window);
    assert!(second.enabled());
    assert_eq!(second.enable(), Err(EnableError::InUse));
    second.shutdown();
    assert!(rig.socket().exists());

    rig.service.shutdown();
    assert!(!rig.service.listening() && !rig.socket().exists());
    assert!(rig.manifest().exists() && rig.setting().enabled);

    rig.service.enable().unwrap();
    assert_eq!(rig.service.disable(), Report::default());
    assert!(!rig.service.enabled() && !rig.service.listening());
    assert!(!rig.manifest().exists() && !rig.socket().exists());
    assert!(!rig.setting().enabled);
}

#[test]
fn without_the_helper_or_a_folder_nothing_is_switched_on() {
    let rig = rig();
    let mut paths = rig.paths.clone();
    paths.helper = None;
    let mut without = service(&paths, &rig.worker, &rig.window);
    assert_eq!(without.enable(), Err(EnableError::HelperMissing));
    paths.config_dir = None;
    let mut without = service(&paths, &rig.worker, &rig.window);
    assert_eq!(without.enable(), Err(EnableError::NoFolder));
    assert!(!without.enabled() && !rig.manifest().exists() && !rig.socket().exists());
}

#[test]
fn a_browser_that_is_allowed_is_stored_by_its_hash_and_can_be_disconnected() {
    let mut rig = rig();
    rig.service.enable().unwrap();
    let mut client = Client::connect(&rig.socket());
    client.send(&pair(1));
    let (name, answer) = rig.window.question();
    assert_eq!(name, "Chrome");

    // One question at a time.
    let mut other = Client::connect(&rig.socket());
    assert_eq!(result(&other.ask(pair(2))), "unavailable");

    answer.answer(true);
    assert_eq!(result(&client.read()), "paired");
    assert_eq!(rig.window.changed.load(Ordering::SeqCst), 1);
    let stored = rig.setting().paired;
    assert_eq!(stored, rig.service.paired());
    assert_eq!(stored[0].hash, key(1).hash_hex());
    let file = std::fs::read_to_string(rig.dir.join("c/settings.txt")).unwrap();
    assert!(!file.contains(key(1).to_base64().as_str()));

    // Paired: at once, with no question; and locked until a database is open.
    assert_eq!(result(&client.ask(pair(1))), "paired");
    assert!(lock(&rig.window.asked).is_empty());
    let logins = || Request::Logins {
        id: 2,
        key: key(1),
        url: "https://a.example/x".into(),
    };
    assert_eq!(client.ask(logins()), json!({"type":"locked","id":2}));
    rig.open();
    let found = client.ask(logins());
    assert_eq!(found["host"], "a.example");
    let entry = found["matches"][0]["entry"].as_str().unwrap().to_owned();
    let login = client.ask(Request::Login {
        id: 3,
        key: key(1),
        url: "https://a.example/".into(),
        entry,
    });
    assert_eq!(
        login,
        json!({"type":"login","id":3,"user":"ann","password":"made-up-for-this-test","kind":"exact"})
    );

    // A new service (the next start) knows it.
    assert_eq!(
        service(&rig.paths, &rig.worker, &rig.window).paired(),
        stored
    );

    rig.service.disconnect(&stored[0].hash).unwrap();
    assert!(rig.service.paired().is_empty() && rig.setting().paired.is_empty());
    assert_eq!(client.ask(logins()), json!({"type":"not_paired","id":2}));
}

#[test]
fn a_refusal_is_not_stored_and_nothing_is_asked_for_a_while() {
    let mut rig = rig();
    rig.service.enable().unwrap();
    let mut client = Client::connect(&rig.socket());
    client.send(&pair(1));
    rig.window.question().1.answer(false);
    assert_eq!(result(&client.read()), "refused");
    assert_eq!(result(&client.ask(pair(1))), "unavailable");
    assert_eq!(result(&client.ask(pair(2))), "unavailable");
    assert!(lock(&rig.window.asked).is_empty());
    assert!(rig.service.paired().is_empty() && rig.setting().paired.is_empty());
    std::thread::sleep(PAUSE);
    client.send(&pair(1));
    // Dropped unanswered.
    drop(rig.window.question());
    assert_eq!(result(&client.read()), "unavailable");
    rig.window.busy.store(true, Ordering::SeqCst);
    assert_eq!(result(&client.ask(pair(1))), "unavailable");
}

#[test]
fn a_question_is_withdrawn_when_its_browser_goes_or_the_integration_stops() {
    let mut rig = rig();
    rig.service.enable().unwrap();
    let mut client = Client::connect(&rig.socket());
    client.send(&pair(1));
    let (_, answer) = rig.window.question();
    drop(client);
    until(|| rig.window.withdrawn.load(Ordering::SeqCst) == 1);
    answer.answer(true);

    // And the next one can be asked.
    let mut client = Client::connect(&rig.socket());
    until(|| {
        client.send(&pair(2));
        std::thread::sleep(Duration::from_millis(100));
        !lock(&rig.window.asked).is_empty()
    });
    let (_, answer) = rig.window.question();
    rig.service.disable();
    until(|| rig.window.withdrawn.load(Ordering::SeqCst) == 2);
    answer.answer(true);
    assert!(rig.service.paired().is_empty());
}

#[test]
fn an_unlock_brings_the_window_forward_and_is_answered_when_a_database_opens() {
    let mut rig = rig();
    rig.service.enable().unwrap();
    let mut client = Client::connect(&rig.socket());
    client.send(&pair(1));
    rig.window.question().1.answer(true);
    client.read();
    client.send(&Request::Unlock { id: 2, key: key(1) });
    until(|| rig.window.forward.load(Ordering::SeqCst) == 1);
    rig.open();
    assert_eq!(client.read(), json!({"type":"unlocked","id":2}));
    // Open already: at once, and the window stays where it is.
    assert_eq!(
        client.ask(Request::Unlock { id: 3, key: key(1) }),
        json!({"type":"unlocked","id":3})
    );
    assert_eq!(rig.window.forward.load(Ordering::SeqCst), 1);
}

#[test]
fn a_hidden_database_is_answered_as_a_locked_one_until_it_is_shown_again() {
    let mut rig = rig();
    rig.service.enable().unwrap();
    let mut client = Client::connect(&rig.socket());
    client.send(&pair(1));
    rig.window.question().1.answer(true);
    client.read();
    rig.open();
    let status = || Request::Status { id: 2, key: key(1) };
    let logins = || Request::Logins {
        id: 3,
        key: key(1),
        url: "https://a.example/".into(),
    };
    let entry = client.ask(logins())["matches"][0]["entry"]
        .as_str()
        .unwrap()
        .to_owned();
    let login = || Request::Login {
        id: 4,
        key: key(1),
        url: "https://a.example/".into(),
        entry: entry.clone(),
    };

    let visibility = rig.service.visibility();
    assert!(visibility.set_hidden(true));
    assert!(!visibility.set_hidden(true));
    // The worker still holds the database.
    assert!(rig.worker.browser_handle().is_open());
    assert_eq!(client.ask(status())["state"], "locked");
    assert_eq!(client.ask(logins()), json!({"type":"locked","id":3}));
    assert_eq!(client.ask(login()), json!({"type":"locked","id":4}));
    client.send(&Request::Unlock { id: 5, key: key(1) });
    until(|| rig.window.forward.load(Ordering::SeqCst) == 1);

    assert!(visibility.set_hidden(false));
    visibility.vault_opened();
    assert_eq!(client.read(), json!({"type":"unlocked","id":5}));
    assert_eq!(client.ask(status())["state"], "open");
    assert_eq!(client.ask(login())["type"], "login");
}

#[test]
fn the_pause_grows_with_each_question_that_does_not_end_in_connect() {
    let pauses = [10, 60, 600].map(Duration::from_secs);
    let start = Instant::now();
    let mut question = Question::default();
    let mut now = start;
    for pause in [10, 60, 600, 600].map(Duration::from_secs) {
        question.ended(&pauses, now);
        assert!(question.paused(now + pause - Duration::from_millis(1)));
        now += pause;
        assert!(!question.paused(now));
    }
    // Not shown: the first step, and nothing is counted.
    question.connected();
    for _ in 0..3 {
        question.not_shown(&pauses, start);
        assert!(!question.paused(start + pauses[0]));
    }
    assert_eq!(question.endings, 0);
    // It does not cut a longer pause short.
    question.ended(&pauses, start);
    question.ended(&pauses, start);
    question.not_shown(&pauses, start);
    assert!(question.paused(start + pauses[1] - Duration::from_millis(1)));
    // "Connect" and switching off both start over.
    question.connected();
    assert!(!question.paused(start) && question.endings == 0);
    question.ended(&pauses, start);
    question.switched_off();
    assert!(!question.paused(start) && question.endings == 0);
}

#[test]
fn a_dropped_question_pauses_longer_and_switching_off_and_on_starts_over() {
    let mut rig = rig();
    rig.service.enable().unwrap();
    let mut client = Client::connect(&rig.socket());
    for _ in 0..2 {
        client.send(&pair(1));
        drop(rig.window.question());
        assert_eq!(result(&client.read()), "unavailable");
        std::thread::sleep(PAUSE);
    }
    // The second ending in a row: the first step has passed, the pause has not.
    let forward = rig.window.forward.load(Ordering::SeqCst);
    assert_eq!(result(&client.ask(pair(1))), "unavailable");
    assert!(lock(&rig.window.asked).is_empty());
    assert_eq!(rig.window.forward.load(Ordering::SeqCst), forward);

    rig.service.disable();
    rig.service.enable().unwrap();
    let mut client = Client::connect(&rig.socket());
    client.send(&pair(1));
    rig.window.question().1.answer(true);
    assert_eq!(result(&client.read()), "paired");
}

#[test]
fn a_question_that_could_not_be_shown_pauses_only_briefly() {
    let mut rig = rig();
    rig.service.enable().unwrap();
    let mut client = Client::connect(&rig.socket());
    rig.window.occupied.store(true, Ordering::SeqCst);
    for _ in 0..3 {
        assert_eq!(result(&client.ask(pair(1))), "unavailable");
        std::thread::sleep(PAUSE);
    }
    rig.window.occupied.store(false, Ordering::SeqCst);
    client.send(&pair(1));
    rig.window.question().1.answer(true);
    assert_eq!(result(&client.read()), "paired");
}

#[test]
fn an_unlock_asks_the_worker_again_when_it_did_not_say_open_at_first() {
    let dir = Scratch::new("wf");
    let (tx, commands) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let mut asked = 0;
        for command in commands {
            if let Command::BrowserState { reply } = command {
                asked += 1;
                let _ = reply.send(asked > 1);
            }
        }
        asked
    });
    let window = Arc::new(Window::default());
    let paths = Paths {
        config_dir: Some(dir.join("c")),
        browsers: Vec::new(),
        helper: Some(dir.join("keedex-browser-host")),
    };
    let mut service = BrowserService::with_paths(
        paths,
        BrowserHandle::fake(tx),
        window.clone(),
        Limits::default(),
    );
    service.enable().unwrap();
    assert!(service.visibility().set_hidden(false));
    let mut client = Client::connect(&socket::socket_path(&dir.join("c")));
    client.send(&pair(1));
    window.question().1.answer(true);
    client.read();
    assert_eq!(
        client.ask(Request::Unlock { id: 2, key: key(1) }),
        json!({"type":"unlocked","id":2})
    );
    assert_eq!(window.forward.load(Ordering::SeqCst), 1);
    drop(service);
    drop(client);
    assert_eq!(worker.join().unwrap(), 2);
}

#[test]
fn changes_of_the_pairings_from_several_threads_leave_the_file_as_the_list() {
    let rig = rig();
    let inner = &rig.service.inner;
    std::thread::scope(|scope| {
        for byte in 0..8 {
            scope.spawn(move || {
                inner
                    .change_paired(|store| store.add(&key(byte), "b"))
                    .unwrap();
                if byte % 2 == 0 {
                    inner
                        .change_paired(|store| store.remove(&key(byte).hash_hex()))
                        .unwrap();
                }
            });
        }
    });
    assert_eq!(rig.service.paired().len(), 4);
    assert_eq!(rig.setting().paired, rig.service.paired());
}
