//! The helper against pipes in memory and a fake app on a socket in a temporary folder. Nothing
//! here starts a program or touches the real app data folder.

use std::io;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use keedex_browser_proto::EXTENSION_ORIGIN;

use super::*;

const PATIENCE: Duration = Duration::from_secs(10);

#[test]
fn only_a_well_formed_extension_origin_is_accepted() {
    assert!(is_extension_origin(EXTENSION_ORIGIN));
    let id = "abcdefghijklmnopabcdefghijklmnop";
    assert!(is_extension_origin(&format!("chrome-extension://{id}/")));
    for bad in [
        String::new(),
        id.to_owned(),
        format!("https://{id}/"),
        format!("moz-extension://{id}/"),
        format!("chrome-extension://{id}"),
        format!("chrome-extension://{}/", &id[1..]),
        format!("chrome-extension://{id}a/"),
        format!("chrome-extension://{}/", id.to_uppercase()),
        format!("chrome-extension://{}q/", &id[1..]),
        format!("chrome-extension://{id}/page.html"),
        format!("chrome-extension://{id}//"),
        format!(" chrome-extension://{id}/"),
        "--parent-window=0".to_owned(),
    ] {
        assert!(!is_extension_origin(&bad), "{bad:?}");
    }
}

/// Chrome's end of the input: ends when the sender is dropped.
struct Input {
    bytes: Receiver<Vec<u8>>,
    left: Vec<u8>,
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left.is_empty() {
            match self.bytes.recv() {
                Ok(bytes) => self.left = bytes,
                Err(_) => return Ok(0),
            }
        }
        let n = buf.len().min(self.left.len());
        buf[..n].copy_from_slice(&self.left[..n]);
        self.left.drain(..n);
        Ok(n)
    }
}

/// Chrome's end of the output: hands over what was written at each flush.
struct Output {
    flushed: Sender<Vec<u8>>,
    pending: Vec<u8>,
}

impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.pending.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = self.flushed.send(std::mem::take(&mut self.pending));
        Ok(())
    }
}

/// A running helper, seen from Chrome.
struct Chrome {
    input: Option<Sender<Vec<u8>>>,
    output: Receiver<Vec<u8>>,
    ended: Receiver<ExitKind>,
    launches: Receiver<()>,
}

impl Chrome {
    fn start(connect: impl FnMut() -> Option<Conn> + Send + 'static, launch_works: bool) -> Chrome {
        let (input, bytes) = channel();
        let (flushed, output) = channel();
        let (end, ended) = channel();
        let (launched, launches) = channel();
        thread::spawn(move || {
            let stdin = Input {
                bytes,
                left: Vec::new(),
            };
            let stdout = Output {
                flushed,
                pending: Vec::new(),
            };
            let launch = move || {
                let _ = launched.send(());
                launch_works
            };
            let _ = end.send(run(stdin, stdout, connect, launch, EXTENSION_ORIGIN));
        });
        Chrome {
            input: Some(input),
            output,
            ended,
            launches,
        }
    }

    fn send_bytes(&self, bytes: Vec<u8>) {
        self.input.as_ref().unwrap().send(bytes).unwrap();
    }

    fn send(&self, json: &str) {
        let mut wire = Vec::new();
        write_frame(&mut wire, json.as_bytes(), usize::MAX).unwrap();
        self.send_bytes(wire);
    }

    fn answer(&self) -> String {
        let wire = self.output.recv_timeout(PATIENCE).expect("no answer");
        let body = read_frame(&mut &wire[..], MAX_RESPONSE).unwrap().unwrap();
        assert_eq!(wire.len(), body.len() + 4);
        String::from_utf8(body.to_vec()).unwrap()
    }

    fn close(&mut self) {
        self.input = None;
    }

    fn end(&self) -> ExitKind {
        self.ended.recv_timeout(PATIENCE).expect("still running")
    }

    /// Call after the end: the output then holds all there will ever be.
    fn assert_silent(&self) {
        assert!(matches!(
            self.output.recv_timeout(PATIENCE),
            Err(RecvTimeoutError::Disconnected)
        ));
    }
}

fn unreachable_app() -> Option<Conn> {
    None
}

#[test]
fn open_is_answered_by_the_helper_and_nothing_is_relayed() {
    let mut chrome = Chrome::start(|| panic!("connected for an open"), true);
    chrome.send(r#"{"id":4,"type":"open","url":"; rm -rf /"}"#);
    assert_eq!(chrome.answer(), r#"{"type":"opened","id":4}"#);
    chrome.close();
    assert_eq!(chrome.end(), ExitKind::Clean);
    // Exactly once. The launcher takes no arguments, so there is nothing else to check.
    assert_eq!(chrome.launches.iter().count(), 1);
}

#[test]
fn an_app_that_cannot_be_started_is_open_failed() {
    let chrome = Chrome::start(unreachable_app, false);
    chrome.send(r#"{"id":4,"type":"open"}"#);
    assert_eq!(
        chrome.answer(),
        r#"{"type":"error","id":4,"code":"open_failed"}"#
    );
}

#[test]
fn an_unreachable_app_is_not_running_with_the_same_id() {
    let mut chrome = Chrome::start(unreachable_app, true);
    for id in [11, 12] {
        chrome.send(&format!(r#"{{"id":{id},"type":"status"}}"#));
        assert_eq!(
            chrome.answer(),
            format!(r#"{{"type":"not_running","id":{id}}}"#)
        );
    }
    chrome.close();
    assert_eq!(chrome.end(), ExitKind::Clean);
    assert_eq!(chrome.launches.iter().count(), 0);
}

#[test]
fn a_frame_that_is_no_request_is_answered_and_not_relayed() {
    let chrome = Chrome::start(|| panic!("connected for garbage"), true);
    for (sent, id) in [("garbage", 0), (r#"[1,"open"]"#, 0), (r#"{"id":3}"#, 3)] {
        chrome.send(sent);
        assert_eq!(
            chrome.answer(),
            format!(r#"{{"type":"error","id":{id},"code":"bad_request"}}"#)
        );
    }
}

#[test]
fn an_empty_oversized_or_cut_off_input_frame_ends_the_run() {
    let oversized = u32::try_from(MAX_REQUEST + 1).unwrap().to_ne_bytes();
    for wire in [oversized.to_vec(), 0u32.to_ne_bytes().to_vec(), vec![9, 9]] {
        let mut chrome = Chrome::start(unreachable_app, true);
        chrome.send_bytes(wire);
        chrome.close();
        assert_eq!(chrome.end(), ExitKind::BadInput);
        chrome.assert_silent();
    }
}

#[cfg(unix)]
mod with_an_app {
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use crate::transport::connect_unix;

    /// A temporary folder with a short name (socket paths are limited to about 100 bytes).
    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Folder {
            static NUMBER: AtomicU32 = AtomicU32::new(0);
            let number = NUMBER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("kbh-{}-{number}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir(&path).unwrap();
            Folder(path)
        }

        fn socket(&self) -> PathBuf {
            self.0.join("s")
        }

        fn chrome(&self) -> Chrome {
            let socket = self.socket();
            Chrome::start(move || connect_unix(&socket), true)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn receive(app: &mut UnixStream) -> Option<Vec<u8>> {
        read_frame(app, MAX_REQUEST)
            .unwrap()
            .map(|frame| frame.to_vec())
    }

    /// Takes the helper's connection and checks that the hello comes first.
    fn accept(listener: &UnixListener) -> UnixStream {
        let (mut app, _) = listener.accept().unwrap();
        app.set_read_timeout(Some(PATIENCE)).unwrap();
        let hello = Hello::parse(&receive(&mut app).unwrap()).expect("no hello first");
        assert_eq!(hello, Hello::new(EXTENSION_ORIGIN));
        app
    }

    fn reply(app: &mut UnixStream, json: &str) {
        write_frame(app, json.as_bytes(), MAX_RESPONSE).unwrap();
    }

    #[test]
    fn requests_and_responses_pass_through_unchanged_on_one_connection() {
        let folder = Folder::new();
        let listener = UnixListener::bind(folder.socket()).unwrap();
        let mut chrome = folder.chrome();
        // Unusual spacing and order, and a key the app would refuse: none of it is the helper's
        // business.
        let first = r#"{ "type" : "logins", "key":"bad", "id": 1, "more": [null] }"#;
        chrome.send(first);
        let mut app = accept(&listener);
        assert_eq!(receive(&mut app).unwrap(), first.as_bytes());
        let response = r#"{ "id":1, "type":"locked" }"#;
        reply(&mut app, response);
        assert_eq!(chrome.answer(), response);

        chrome.send(r#"{"id":2,"type":"status"}"#);
        assert_eq!(receive(&mut app).unwrap(), br#"{"id":2,"type":"status"}"#);
        reply(&mut app, r#"{"id":2}"#);
        assert_eq!(chrome.answer(), r#"{"id":2}"#);

        chrome.close();
        assert_eq!(chrome.end(), ExitKind::Clean);
        assert_eq!(receive(&mut app), None, "the connection was left open");
    }

    #[test]
    fn a_request_sent_while_another_waits_is_kept() {
        let folder = Folder::new();
        let listener = UnixListener::bind(folder.socket()).unwrap();
        let chrome = folder.chrome();
        chrome.send(r#"{"id":1,"type":"unlock"}"#);
        chrome.send(r#"{"id":2,"type":"status"}"#);
        let mut app = accept(&listener);
        for id in [1, 2] {
            let request = receive(&mut app).unwrap();
            assert_eq!(peek(&request).unwrap().id, id);
            reply(&mut app, &format!(r#"{{"id":{id}}}"#));
            assert_eq!(chrome.answer(), format!(r#"{{"id":{id}}}"#));
        }
    }

    #[test]
    fn a_later_request_connects_once_the_app_is_there() {
        let folder = Folder::new();
        let chrome = folder.chrome();
        chrome.send(r#"{"id":1,"type":"status"}"#);
        assert_eq!(chrome.answer(), r#"{"type":"not_running","id":1}"#);

        let listener = UnixListener::bind(folder.socket()).unwrap();
        chrome.send(r#"{"id":2,"type":"status"}"#);
        let mut app = accept(&listener);
        receive(&mut app).unwrap();
        reply(&mut app, r#"{"id":2}"#);
        assert_eq!(chrome.answer(), r#"{"id":2}"#);
    }

    #[test]
    fn a_connection_the_app_closes_while_waiting_is_not_running() {
        let folder = Folder::new();
        let listener = UnixListener::bind(folder.socket()).unwrap();
        let chrome = folder.chrome();
        chrome.send(r#"{"id":5,"type":"unlock"}"#);
        let mut app = accept(&listener);
        receive(&mut app).unwrap();
        drop(app);
        assert_eq!(chrome.answer(), r#"{"type":"not_running","id":5}"#);

        // And the next request makes a new connection.
        chrome.send(r#"{"id":6,"type":"status"}"#);
        let mut app = accept(&listener);
        receive(&mut app).unwrap();
        reply(&mut app, r#"{"id":6}"#);
        assert_eq!(chrome.answer(), r#"{"id":6}"#);
    }

    #[test]
    fn an_oversized_response_ends_the_run_and_is_not_relayed() {
        let folder = Folder::new();
        let listener = UnixListener::bind(folder.socket()).unwrap();
        let chrome = folder.chrome();
        chrome.send(r#"{"id":1,"type":"status"}"#);
        let mut app = accept(&listener);
        receive(&mut app).unwrap();
        let length = u32::try_from(MAX_RESPONSE + 1).unwrap();
        app.write_all(&length.to_ne_bytes()).unwrap();
        assert_eq!(chrome.end(), ExitKind::BadResponse);
        chrome.assert_silent();
    }

    #[test]
    fn the_end_of_input_while_the_app_is_silent_ends_the_run_and_closes_the_socket() {
        let folder = Folder::new();
        let listener = UnixListener::bind(folder.socket()).unwrap();
        let mut chrome = folder.chrome();
        chrome.send(r#"{"id":1,"type":"unlock"}"#);
        let mut app = accept(&listener);
        receive(&mut app).unwrap();
        chrome.close();
        assert_eq!(chrome.end(), ExitKind::Clean);
        chrome.assert_silent();
        assert_eq!(receive(&mut app), None);
    }
}
