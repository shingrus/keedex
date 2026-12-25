//! The listener: connections and the protocol's rules (`keedex_browser_proto` describes them).
//! Everything that is the app's is behind [`Backend`]; this part only decides who is let in,
//! what is a request, and what may be asked without a pairing.
//!
//! One thread accepts, and one serves each connection. [`Server::stop`] does not wait for those:
//! a serving thread may be waiting for a person. It closes their sockets, raises the flag that
//! their [`StopSignal`]s carry, and leaves them to end by themselves.
//!
//! Nothing is logged. The buffers of a request (it holds the key) and of a response are zeroed.

use std::collections::HashMap;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use keedex_browser_proto::{
    ErrorCode, Hello, Key, MAX_MATCHES, MAX_REQUEST, MAX_RESPONSE, MAX_TEXT, Match, PairResult,
    Request, Response, Secret, State, read_frame, write_frame,
};
use zeroize::Zeroizing;

use super::{Limits, socket};

/// Whether a database is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultState {
    Locked,
    Open,
}

/// The entries of a page, their texts not yet cut to what is sent.
pub struct Logins {
    pub host: Option<String>,
    pub site: Option<String>,
    /// Exact hosts first.
    pub matches: Vec<Match>,
}

/// The answer to a question for one password.
pub enum LoginAnswer {
    Locked,
    NoMatch,
    Found {
        user: String,
        password: Secret,
        kind: keedex_browser_proto::Kind,
    },
}

/// Why a waiting call should give up: the listener was stopped, or the browser that asked has
/// gone. A waiting call has to look ([`StopSignal::is_set`]) a few times a second.
pub struct StopSignal {
    stopping: Arc<AtomicBool>,
    peer: UnixStream,
}

impl StopSignal {
    pub fn is_set(&self) -> bool {
        self.stopping.load(Ordering::SeqCst) || socket::peer_gone(&self.peer)
    }
}

/// What the listener needs from the rest of the app. All methods are called on listener threads
/// and may block.
pub trait Backend: Send + Sync + 'static {
    fn is_paired(&self, key: &Key) -> bool;
    fn state(&self) -> VaultState;
    /// `None` while locked.
    fn logins(&self, url: &str) -> Option<Logins>;
    fn login(&self, url: &str, entry: &str) -> LoginAnswer;
    /// Ask the person whether this browser may connect. Returns when it is answered, or when
    /// `stop` is set (and then the question is withdrawn).
    fn pair(&self, key: &Key, browser: &str, stop: &StopSignal) -> PairResult;
    /// Bring the window forward and wait until a database is open (`true`), or `stop` is set or
    /// `timeout` has passed (`false`).
    fn unlock(&self, stop: &StopSignal, timeout: Duration) -> bool;
}

struct Shared {
    backend: Arc<dyn Backend>,
    limits: Limits,
    stopping: Arc<AtomicBool>,
    /// A second handle on each open connection, to shut it down with.
    connections: Mutex<HashMap<u64, UnixStream>>,
}

impl Shared {
    fn connections(&self) -> MutexGuard<'_, HashMap<u64, UnixStream>> {
        self.connections.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A running listener. Dropping it stops it.
pub struct Server {
    shared: Arc<Shared>,
    accept: Option<JoinHandle<()>>,
    /// Closing it wakes the accepting thread.
    wake: Option<UnixStream>,
    /// The socket file and which file it is (device, inode).
    file: Option<(PathBuf, (u64, u64))>,
}

fn identity(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

impl Server {
    /// Serve the connections of `listener` (see [`socket::bind`]).
    pub fn start(
        listener: UnixListener,
        backend: Arc<dyn Backend>,
        limits: Limits,
    ) -> io::Result<Server> {
        let file = listener
            .local_addr()?
            .as_pathname()
            .and_then(|path| Some((path.to_path_buf(), identity(path)?)));
        listener.set_nonblocking(true)?;
        let (wake, woken) = UnixStream::pair()?;
        let shared = Arc::new(Shared {
            backend,
            limits,
            stopping: Arc::new(AtomicBool::new(false)),
            connections: Mutex::new(HashMap::new()),
        });
        let accept = thread::Builder::new()
            .name("browser-accept".into())
            .spawn({
                let shared = shared.clone();
                move || accept(&listener, &woken, &shared)
            })?;
        Ok(Server {
            shared,
            accept: Some(accept),
            wake: Some(wake),
            file,
        })
    }

    /// Stop listening, close every connection and remove the socket file. Returns at once.
    pub fn stop(self) {}
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shared.stopping.store(true, Ordering::SeqCst);
        drop(self.wake.take());
        // The accepting thread never waits for the backend: it ends at once, and the listener
        // is closed when it has.
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
        for stream in self.shared.connections().values() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        // Only the file that was made here: another Keedex may have put its own since.
        if let Some((path, ours)) = self.file.take()
            && identity(&path) == Some(ours)
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn accept(listener: &UnixListener, woken: &UnixStream, shared: &Arc<Shared>) {
    let mut next = 0u64;
    loop {
        socket::wait_readable(listener, woken);
        if shared.stopping.load(Ordering::SeqCst) {
            return;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                next += 1;
                start_connection(shared, next, stream);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            // Out of descriptors, say: not to be asked again at once, over and over.
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// A connection's place among the open ones, given up when its thread ends, however it ends.
struct Slot {
    shared: Arc<Shared>,
    id: u64,
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(stream) = self.shared.connections().remove(&self.id) {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

fn start_connection(shared: &Arc<Shared>, id: u64, stream: UnixStream) {
    // An accepted socket takes over the listener's non-blocking mode on some systems.
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let Ok(clone) = stream.try_clone() else {
        return;
    };
    {
        let mut connections = shared.connections();
        // One over the limit is dropped, which closes it.
        if connections.len() >= shared.limits.max_connections {
            return;
        }
        connections.insert(id, clone);
    }
    let slot = Slot {
        shared: shared.clone(),
        id,
    };
    // A thread that cannot be started drops the closure, and with it the slot.
    let _ = thread::Builder::new()
        .name("browser-connection".into())
        .spawn(move || serve(&slot.shared, &stream));
}

/// Reads that must all be done by one moment.
struct Until<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // This fails on macOS once the other end has closed, and then a read does not wait.
        let _ = self.stream.set_read_timeout(Some(left));
        let mut stream = self.stream;
        stream.read(buf)
    }
}

/// The next frame, if it all arrives within `wait`. `None` ends the connection.
fn next_frame(stream: &UnixStream, wait: Duration) -> Option<Zeroizing<Vec<u8>>> {
    let mut reader = Until {
        stream,
        deadline: Instant::now() + wait,
    };
    read_frame(&mut reader, MAX_REQUEST).ok().flatten()
}

fn serve(shared: &Shared, stream: &UnixStream) {
    let limits = &shared.limits;
    let expected = limits.uid.unwrap_or_else(socket::own_uid);
    if !socket::peer_uid(stream).is_ok_and(|uid| uid == expected) {
        return;
    }
    if stream
        .set_write_timeout(Some(limits.write_timeout))
        .is_err()
    {
        return;
    }
    let greeted = next_frame(stream, limits.hello_timeout)
        .and_then(|frame| Hello::parse(&frame))
        .is_some_and(|hello| hello.is_acceptable());
    if !greeted {
        return;
    }
    while !shared.stopping.load(Ordering::SeqCst) {
        let Some(frame) = next_frame(stream, limits.idle_timeout) else {
            return;
        };
        let response = match Request::parse(&frame) {
            Err(refused) => refused.response(),
            Ok(request) => {
                let Ok(peer) = stream.try_clone() else {
                    return;
                };
                let stop = StopSignal {
                    stopping: shared.stopping.clone(),
                    peer,
                };
                match answer(shared, request, &stop) {
                    Some(response) => response,
                    None => return,
                }
            }
        };
        if !send(stream, &response) {
            return;
        }
    }
}

fn send(mut stream: &UnixStream, response: &Response) -> bool {
    let mut bytes = response.to_bytes();
    // Only a password could be this long, and one that long is not a web login.
    if bytes.len() > MAX_RESPONSE {
        bytes = Response::NoMatch { id: response.id() }.to_bytes();
    }
    write_frame(&mut stream, &bytes, MAX_RESPONSE).is_ok()
}

/// What to answer; `None` closes the connection without an answer (a wait that was given up).
fn answer(shared: &Shared, request: Request, stop: &StopSignal) -> Option<Response> {
    let backend = &shared.backend;
    let id = request.id();
    let not_paired = Response::NotPaired { id };
    Some(match request {
        // The helper's to answer.
        Request::Open { .. } => Response::Error {
            id,
            code: ErrorCode::BadRequest,
        },
        Request::Status { key, .. } => {
            let state = if !backend.is_paired(&key) {
                State::NotPaired
            } else {
                match backend.state() {
                    VaultState::Locked => State::Locked,
                    VaultState::Open => State::Open,
                }
            };
            Response::Status { id, state }
        }
        Request::Pair { key, browser, .. } => {
            let result = if backend.is_paired(&key) {
                PairResult::Paired
            } else {
                backend.pair(&key, &browser, stop)
            };
            if stop.is_set() {
                return None;
            }
            Response::Pair { id, result }
        }
        Request::Logins { key, url, .. } => {
            if !backend.is_paired(&key) {
                return Some(not_paired);
            }
            match backend.logins(&url) {
                None => Response::Locked { id },
                Some(logins) => logins_response(id, logins),
            }
        }
        Request::Login {
            key, url, entry, ..
        } => {
            if !backend.is_paired(&key) {
                return Some(not_paired);
            }
            match backend.login(&url, &entry) {
                LoginAnswer::Locked => Response::Locked { id },
                LoginAnswer::NoMatch => Response::NoMatch { id },
                LoginAnswer::Found {
                    user,
                    password,
                    kind,
                } => Response::Login {
                    id,
                    user,
                    password,
                    kind,
                },
            }
        }
        Request::Unlock { key, .. } => {
            if !backend.is_paired(&key) {
                return Some(not_paired);
            }
            let open = backend.unlock(stop, shared.limits.unlock_timeout);
            if stop.is_set() {
                return None;
            }
            // It may have been disconnected while it waited.
            if !backend.is_paired(&key) {
                not_paired
            } else if open {
                Response::Unlocked { id }
            } else {
                Response::Error {
                    id,
                    code: ErrorCode::Timeout,
                }
            }
        }
    })
}

fn logins_response(id: u64, mut logins: Logins) -> Response {
    logins.matches.truncate(MAX_MATCHES);
    for found in &mut logins.matches {
        cut(&mut found.title);
        cut(&mut found.user);
    }
    Response::Logins {
        id,
        host: logins.host,
        site: logins.site,
        matches: logins.matches,
    }
}

fn cut(text: &mut String) {
    if let Some((end, _)) = text.char_indices().nth(MAX_TEXT) {
        text.truncate(end);
    }
}

#[cfg(test)]
mod tests;
