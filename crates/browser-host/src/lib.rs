//! The native-messaging host Chrome starts for the Keedex extension. The protocol and the
//! helper's rules are in [`keedex_browser_proto`].
//!
//! It answers `open` and `not_running` itself and relays everything else, byte for byte, between
//! Chrome and the running app. It logs nothing, writes nothing to stderr and keeps nothing.
//!
//! [`run`] is the whole of it, with the input, the output, the way to reach the app and the way
//! to start it passed in. One thread reads Chrome's input and one per connection reads the app's;
//! both feed one channel, so the end of Chrome's input is noticed while the app's answer is
//! awaited. Returning from [`run`] closes the connection.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;

use keedex_browser_proto::{
    ErrorCode, FrameError, Hello, MAX_REQUEST, MAX_RESPONSE, Response, peek, read_frame,
    write_frame,
};
use zeroize::Zeroizing;

pub mod launch;
#[cfg(unix)]
pub mod paths;
pub mod transport;

pub use transport::Conn;

/// Requests that may wait behind the one being answered. The protocol is one at a time; more
/// than this is not the extension.
const MAX_WAITING: usize = 16;

/// Why the helper ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitKind {
    /// Chrome closed the input between frames.
    Clean,
    /// Chrome's input held a bad frame, or far more requests than were answered.
    BadInput,
    /// The app sent a response over the limit.
    BadResponse,
    /// Chrome's end of the output is gone.
    OutputFailed,
}

/// Whether `argument` is an extension origin: `chrome-extension://`, 32 letters a to p, `/`.
/// Which extension it is, is for the app to judge.
pub fn is_extension_origin(argument: &str) -> bool {
    argument
        .strip_prefix("chrome-extension://")
        .and_then(|rest| rest.strip_suffix('/'))
        .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b)))
}

type Frame = Zeroizing<Vec<u8>>;

enum Event {
    Request(Frame),
    InputEnded(ExitKind),
    /// From the connection with this number: a response, or why there will be no more.
    App(u64, Result<Frame, FrameError>),
}

/// The connection to the app, if any, and what Chrome has sent meanwhile.
struct Helper<C> {
    events: Receiver<Event>,
    sender: Sender<Event>,
    waiting: VecDeque<Frame>,
    app: Option<(u64, Conn)>,
    connections: u64,
    connect: C,
    hello: Frame,
}

/// Serves Chrome until its input ends. `connect` reaches the app, `launch` starts it.
pub fn run(
    stdin: impl Read + Send + 'static,
    mut stdout: impl Write,
    connect: impl FnMut() -> Option<Conn>,
    mut launch: impl FnMut() -> bool,
    origin: &str,
) -> ExitKind {
    let (sender, events) = channel();
    let input = sender.clone();
    let reader = thread::Builder::new().spawn(move || read_input(stdin, &input));
    if reader.is_err() {
        return ExitKind::BadInput;
    }
    let mut helper = Helper {
        events,
        sender,
        waiting: VecDeque::new(),
        app: None,
        connections: 0,
        connect,
        hello: Hello::new(origin).to_bytes(),
    };
    loop {
        let request = match helper.next_request() {
            Ok(request) => request,
            Err(end) => return end,
        };
        let answer = match peek(&request) {
            Err(refusal) => refusal.response().to_bytes(),
            Ok(peeked) if peeked.is_open => {
                let id = peeked.id;
                let response = if launch() {
                    Response::Opened { id }
                } else {
                    Response::Error {
                        id,
                        code: ErrorCode::OpenFailed,
                    }
                };
                response.to_bytes()
            }
            Ok(peeked) => match helper.relay(&request) {
                Ok(Some(response)) => response,
                Ok(None) => Response::NotRunning { id: peeked.id }.to_bytes(),
                Err(end) => return end,
            },
        };
        if write_frame(&mut stdout, &answer, MAX_RESPONSE).is_err() {
            return ExitKind::OutputFailed;
        }
    }
}

impl<C: FnMut() -> Option<Conn>> Helper<C> {
    /// The next thing to answer. While there is none, a connection that the app closes is
    /// dropped, so the request after it makes a new one.
    fn next_request(&mut self) -> Result<Frame, ExitKind> {
        loop {
            if let Some(request) = self.waiting.pop_front() {
                return Ok(request);
            }
            match self.events.recv() {
                Ok(Event::Request(request)) => return Ok(request),
                Ok(Event::InputEnded(end)) => return Err(end),
                Ok(Event::App(number, response)) if self.is_current(number) => {
                    if matches!(response, Err(FrameError::TooLarge { .. })) {
                        return Err(ExitKind::BadResponse);
                    }
                    // Closed, broken, or an answer nobody asked for.
                    self.app = None;
                }
                Ok(Event::App(..)) => {}
                // Not reachable: `self` holds a sender.
                Err(_) => return Err(ExitKind::BadInput),
            }
        }
    }

    /// Sends the request on and waits, however long, for the response. `Ok(None)`: the app
    /// cannot be reached, or the connection broke.
    fn relay(&mut self, request: &[u8]) -> Result<Option<Frame>, ExitKind> {
        if self.app.is_none() {
            self.app = self.open_connection();
        }
        let Some((number, conn)) = &mut self.app else {
            return Ok(None);
        };
        let number = *number;
        if write_frame(conn.writer(), request, MAX_REQUEST).is_err() {
            self.app = None;
            return Ok(None);
        }
        loop {
            match self.events.recv() {
                Ok(Event::App(from, response)) if from == number => {
                    return match response {
                        Ok(response) => Ok(Some(response)),
                        Err(FrameError::TooLarge { .. }) => Err(ExitKind::BadResponse),
                        Err(_) => {
                            self.app = None;
                            Ok(None)
                        }
                    };
                }
                Ok(Event::App(..)) => {}
                Ok(Event::Request(later)) if self.waiting.len() < MAX_WAITING => {
                    self.waiting.push_back(later);
                }
                Ok(Event::Request(_)) => return Err(ExitKind::BadInput),
                Ok(Event::InputEnded(end)) => return Err(end),
                Err(_) => return Err(ExitKind::BadInput),
            }
        }
    }

    fn is_current(&self, number: u64) -> bool {
        self.app
            .as_ref()
            .is_some_and(|(current, _)| *current == number)
    }

    /// A new connection, with the hello sent and a thread reading it.
    fn open_connection(&mut self) -> Option<(u64, Conn)> {
        let mut conn = (self.connect)()?;
        write_frame(conn.writer(), &self.hello, MAX_REQUEST).ok()?;
        let mut reader = conn.take_reader()?;
        self.connections += 1;
        let number = self.connections;
        let sender = self.sender.clone();
        thread::Builder::new()
            .spawn(move || {
                loop {
                    let response = match read_frame(&mut reader, MAX_RESPONSE) {
                        Ok(Some(response)) => Ok(response),
                        Ok(None) => Err(FrameError::Truncated),
                        Err(error) => Err(error),
                    };
                    let last = response.is_err();
                    if sender.send(Event::App(number, response)).is_err() || last {
                        break;
                    }
                }
            })
            .ok()?;
        Some((number, conn))
    }
}

fn read_input(mut stdin: impl Read, events: &Sender<Event>) {
    loop {
        let (event, last) = match read_frame(&mut stdin, MAX_REQUEST) {
            Ok(Some(request)) => (Event::Request(request), false),
            Ok(None) => (Event::InputEnded(ExitKind::Clean), true),
            Err(_) => (Event::InputEnded(ExitKind::BadInput), true),
        };
        if events.send(event).is_err() || last {
            break;
        }
    }
}

#[cfg(test)]
mod tests;
