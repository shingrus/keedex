//! A connection to the app. Only this module knows it is a Unix domain socket, so that a Windows
//! named pipe can be added beside it; on other systems there is no way to connect yet.

use std::io::{Read, Write};

/// One connection to the app. Dropping it closes it, for the thread that reads it too.
pub struct Conn {
    reader: Option<Box<dyn Read + Send>>,
    writer: Box<dyn Write + Send>,
    close: Box<dyn FnMut() + Send>,
}

impl Conn {
    /// `close` must end the connection so that a blocked read of `reader` returns.
    pub fn new(
        reader: impl Read + Send + 'static,
        writer: impl Write + Send + 'static,
        close: impl FnMut() + Send + 'static,
    ) -> Self {
        Conn {
            reader: Some(Box::new(reader)),
            writer: Box::new(writer),
            close: Box::new(close),
        }
    }

    pub(crate) fn writer(&mut self) -> &mut Box<dyn Write + Send> {
        &mut self.writer
    }

    /// The reading side, once.
    pub(crate) fn take_reader(&mut self) -> Option<Box<dyn Read + Send>> {
        self.reader.take()
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        (self.close)();
    }
}

/// Connects to the app's socket at `path`. There is no read timeout: `pair` and `unlock` wait for
/// the user. Writing does time out, so an app that stopped reading cannot hold the helper.
#[cfg(unix)]
pub fn connect_unix(path: &std::path::Path) -> Option<Conn> {
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let stream = UnixStream::connect(path).ok()?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    let reader = stream.try_clone().ok()?;
    let closer = stream.try_clone().ok()?;
    Some(Conn::new(reader, stream, move || {
        // An error means it is closed already.
        let _ = closer.shutdown(Shutdown::Both);
    }))
}

/// Connects to the running app, if it is listening.
#[cfg(unix)]
pub fn connect_app() -> Option<Conn> {
    connect_unix(&crate::paths::socket_path()?)
}

/// Connects to the running app, if it is listening.
#[cfg(not(unix))]
pub fn connect_app() -> Option<Conn> {
    None
}
