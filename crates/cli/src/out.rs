//! Writing secrets to standard output.
//!
//! A secret is put into one wiped buffer together with its line break and written with a
//! single unbuffered `write`, on a duplicate of the stdout descriptor. That way the only
//! copies are the vault's own `Secret` and this buffer, both wiped when dropped; `std`'s
//! stdout buffer (a plain `LineWriter`, never wiped) never sees the value. Standard output is
//! locked for the duration, so nothing else is written in between.

use std::fs::File;
use std::io::{self, Write};

use zeroize::Zeroizing;

use crate::text::{ESCAPE_EXPANSION, escape_into, needs_escape};

/// The warning printed when a value shown on a terminal had to be escaped.
pub const ESCAPED_WARNING: &str = "the value contains control or invisible characters and is shown escaped; \
     pipe the output to get the exact bytes";

/// The bytes to write for a secret, and whether they are the escaped form.
pub struct SecretLine {
    /// The value and a line feed.
    pub bytes: Zeroizing<Vec<u8>>,
    /// The value was escaped (so `bytes` differ from the stored value); only ever true for a
    /// terminal.
    pub escaped: bool,
}

/// The bytes to write for a secret: the value and a line feed.
///
/// Anything but a terminal (a pipe, a file) gets the value exactly as stored. A terminal gets it
/// verbatim too, unless it holds a character that could act on the terminal or be mistaken for
/// something else (a control character, an invisible or text-direction character: the ones
/// `escape_text` writes as escapes, a backslash apart). Then it gets the value escaped with the
/// command's one escaping scheme, backslashes included, and `escaped` is set so that the caller
/// can say so. A value without such characters is shown as is, so what is read off the screen
/// is the value, backslashes and all.
pub fn secret_line(value: &str, terminal: bool) -> SecretLine {
    if terminal && needs_escape(value) {
        let mut line = Zeroizing::new(Vec::with_capacity(value.len() * ESCAPE_EXPANSION + 1));
        escape_into(value, &mut line);
        line.push(b'\n');
        SecretLine {
            bytes: line,
            escaped: true,
        }
    } else {
        let mut line = Zeroizing::new(Vec::with_capacity(value.len() + 1));
        line.extend_from_slice(value.as_bytes());
        line.push(b'\n');
        SecretLine {
            bytes: line,
            escaped: false,
        }
    }
}

/// How much non-secret text is gathered before it is written: `list` writes in chunks of this
/// size, not line by line, and `show` (a few hundred bytes) in one write.
const TEXT_CHUNK: usize = 16 * 1024;

/// A failure to write the output, with how many complete lines had been delivered before it.
/// That count decides what a closed pipe means: a reader that took some lines and then went
/// away (`| head -1`) is no failure, one that took nothing (`| true`) is.
#[derive(Debug)]
pub struct OutError {
    pub error: io::Error,
    pub delivered_lines: u64,
}

/// Write all of `bytes`, adding to `lines` the line feeds of what was accepted, also when the
/// write fails part of the way. A line feed in the bytes the writer took is a line it holds.
fn write_counting<W: Write>(writer: &mut W, bytes: &[u8], lines: &mut u64) -> io::Result<()> {
    let mut rest = bytes;
    while !rest.is_empty() {
        match writer.write(rest) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                *lines += rest[..n].iter().filter(|&&b| b == b'\n').count() as u64;
                rest = &rest[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Standard output, locked, for writing secret lines and text. Every write is fallible and
/// counts the complete lines that went through, so that a reader that closes the pipe early
/// (`| head -1`) can be told from one that never read anything (see [`OutError`]).
///
/// Both kinds of output go to the same duplicate of the descriptor, in the order they were given:
/// text is gathered in a buffer that is written out in chunks (and before any secret line, and
/// by [`SecretOut::finish`]); a secret line is written at once and never enters the buffer.
pub struct SecretOut<W: Write = File> {
    // Held to keep other writers out of standard output (none when testing).
    _lock: Option<io::StdoutLock<'static>>,
    raw: W,
    /// Non-secret text not yet written.
    buffer: Vec<u8>,
    /// Complete lines (line feeds) written to `raw` without an error.
    lines: u64,
    terminal: bool,
    warned: bool,
}

impl SecretOut {
    pub fn open() -> Result<Self, OutError> {
        use std::io::IsTerminal;
        let fail = |error| OutError {
            error,
            delivered_lines: 0,
        };
        let mut lock = io::stdout().lock();
        // Anything written earlier through `std` must come out first.
        lock.flush().map_err(fail)?;
        let terminal = lock.is_terminal();
        let raw = duplicate(&lock).map_err(fail)?;
        let mut out = Self::over(raw, terminal);
        out._lock = Some(lock);
        Ok(out)
    }
}

impl<W: Write> SecretOut<W> {
    /// Output to `raw`, with nothing held.
    fn over(raw: W, terminal: bool) -> Self {
        Self {
            _lock: None,
            raw,
            buffer: Vec::new(),
            lines: 0,
            terminal,
            warned: false,
        }
    }

    /// Write `value` and a line feed, after any text that is waiting. When a terminal gets the
    /// value escaped, a one-line warning goes to standard error (once per run).
    pub fn secret_line(&mut self, value: &str) -> Result<(), OutError> {
        // The text came first and must stay first: it goes out before the raw write.
        self.flush_buffer()?;
        let line = secret_line(value, self.terminal);
        write_counting(&mut self.raw, &line.bytes, &mut self.lines).map_err(|e| self.fail(e))?;
        if line.escaped && !self.warned {
            self.warned = true;
            let _ = writeln!(io::stderr(), "keedex: warning: {ESCAPED_WARNING}");
        }
        Ok(())
    }

    /// Write non-secret text. It is gathered and written out in chunks of about 16 KiB, so a
    /// long listing is not one write per line; [`SecretOut::finish`] writes the rest.
    pub fn text(&mut self, text: &str) -> Result<(), OutError> {
        self.buffer.extend_from_slice(text.as_bytes());
        if self.buffer.len() >= TEXT_CHUNK {
            self.flush_buffer()?;
        }
        Ok(())
    }

    /// Write what is left and report whether that worked. Call it at the end.
    pub fn finish(mut self) -> Result<(), OutError> {
        self.flush_buffer()
    }

    fn flush_buffer(&mut self) -> Result<(), OutError> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        let result = write_counting(&mut self.raw, &self.buffer, &mut self.lines);
        // After a failure nothing more is written, so what is left is not kept.
        self.buffer.clear();
        result.map_err(|e| self.fail(e))
    }

    fn fail(&self, error: io::Error) -> OutError {
        OutError {
            error,
            delivered_lines: self.lines,
        }
    }
}

#[cfg(unix)]
fn duplicate(lock: &io::StdoutLock<'_>) -> io::Result<File> {
    use std::os::fd::AsFd;
    Ok(File::from(lock.as_fd().try_clone_to_owned()?))
}

#[cfg(windows)]
fn duplicate(lock: &io::StdoutLock<'_>) -> io::Result<File> {
    use std::os::windows::io::AsHandle;
    Ok(File::from(lock.as_handle().try_clone_to_owned()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pipe_gets_the_value_raw() {
        let value = "p\u{1B}[31m\tw\\d\n";
        let line = secret_line(value, false);
        assert_eq!(&**line.bytes, format!("{value}\n").as_bytes());
        assert!(!line.escaped);
        assert_eq!(&**secret_line("", false).bytes, b"\n");
    }

    #[test]
    fn a_terminal_gets_a_plain_value_verbatim_backslashes_included() {
        let line = secret_line("a\\b", true);
        assert_eq!(&**line.bytes, b"a\\b\n".as_slice());
        assert!(!line.escaped);
        let line = secret_line("plain ünï \\n \\\\ 😀", true);
        assert_eq!(&**line.bytes, "plain ünï \\n \\\\ 😀\n".as_bytes());
        assert!(!line.escaped);
        assert_eq!(&**secret_line("", true).bytes, b"\n");
    }

    #[test]
    fn a_terminal_gets_a_value_with_control_characters_escaped_and_flagged() {
        let line = secret_line("a\u{1B}]0;owned\u{7}\tb\\c\u{202E}", true);
        assert_eq!(
            &**line.bytes,
            b"a\\u{1B}]0;owned\\u{7}\\tb\\\\c\\u{202E}\n".as_slice()
        );
        assert!(line.escaped);
        assert!(
            !line.bytes[..line.bytes.len() - 1]
                .iter()
                .any(|b| b.is_ascii_control())
        );
        // Just an escape character is enough, and so is an invisible one.
        assert!(secret_line("x\u{1B}", true).escaped);
        assert!(secret_line("x\u{200B}", true).escaped);
        assert_eq!(
            &**secret_line("a\\b\u{FEFF}", true).bytes,
            b"a\\\\b\\u{FEFF}\n".as_slice()
        );
    }

    #[test]
    fn the_buffer_is_sized_up_front() {
        let value = "\u{7F}\u{9B}x".repeat(40);
        let line = secret_line(&value, true);
        assert!(line.bytes.capacity() >= line.bytes.len());
        assert_eq!(line.bytes.capacity(), value.len() * ESCAPE_EXPANSION + 1);
        let plain = secret_line("abc", true);
        assert_eq!(plain.bytes.capacity(), 4);
    }

    /// A writer that takes `room` bytes and then fails with a broken pipe, a few at a time.
    struct Closing {
        room: usize,
        taken: Vec<u8>,
        step: usize,
    }

    impl Write for Closing {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let n = bytes.len().min(self.room).min(self.step);
            self.taken.extend_from_slice(&bytes[..n]);
            self.room -= n;
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Shares what a [`SecretOut`] over it wrote, to look at it afterwards.
    #[derive(Clone, Default)]
    struct Shared(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_secret_line_comes_after_the_text_that_was_given_before_it() {
        let shared = Shared::default();
        let mut out = SecretOut::over(shared.clone(), false);
        out.text("one\ntwo\n").unwrap();
        // The text is still waiting (it is written in chunks), and the secret must not overtake it.
        assert!(shared.0.borrow().is_empty());
        out.secret_line("s3cret").unwrap();
        out.text("three\n").unwrap();
        out.secret_line("again").unwrap();
        out.text("four\n").unwrap();
        out.finish().unwrap();
        assert_eq!(
            String::from_utf8(shared.0.borrow().clone()).unwrap(),
            "one\ntwo\ns3cret\nthree\nagain\nfour\n"
        );
    }

    #[test]
    fn long_text_is_written_in_chunks_and_every_line_is_counted() {
        let shared = Shared::default();
        let mut out = SecretOut::over(shared.clone(), false);
        let line = format!("{}\n", "x".repeat(99));
        for _ in 0..500 {
            out.text(&line).unwrap();
        }
        // About 50 KB was given: most of it is out already, in chunks, not line by line.
        let written = shared.0.borrow().len();
        assert!(
            written >= TEXT_CHUNK && written < 500 * line.len(),
            "{written}"
        );
        assert_eq!(written % line.len(), 0);
        out.finish().unwrap();
        assert_eq!(shared.0.borrow().len(), 500 * line.len());
    }

    #[test]
    fn a_failure_reports_the_lines_delivered_before_it() {
        let failing = Closing {
            room: 12,
            taken: Vec::new(),
            step: 4,
        };
        let mut out = SecretOut::over(failing, false);
        out.secret_line("abcde").unwrap(); // 6 bytes, 1 line
        out.secret_line("fghi").unwrap(); // 5 bytes, 2 lines in all
        let error = out.secret_line("jklmno").unwrap_err(); // room for one byte more
        assert_eq!(error.error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(error.delivered_lines, 2);

        let mut nothing = SecretOut::over(
            Closing {
                room: 0,
                taken: Vec::new(),
                step: 4,
            },
            false,
        );
        nothing.text("a\nb\n").unwrap();
        let error = nothing.finish().unwrap_err();
        assert_eq!(error.delivered_lines, 0);
    }

    #[test]
    fn lines_are_counted_as_they_are_accepted() {
        let mut lines = 0;
        let mut open = Closing {
            room: usize::MAX,
            taken: Vec::new(),
            step: 3,
        };
        write_counting(&mut open, b"ab\ncd\nef\n", &mut lines).unwrap();
        assert_eq!(
            (lines, open.taken.as_slice()),
            (3, b"ab\ncd\nef\n".as_slice())
        );

        // Closed after the second line feed: two lines, and the error.
        let (mut lines, mut closing) = (
            0,
            Closing {
                room: 6,
                taken: Vec::new(),
                step: 2,
            },
        );
        let error = write_counting(&mut closing, b"ab\ncd\nef\n", &mut lines).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(lines, 2);

        // Closed in the middle of the first line: nothing was delivered.
        let (mut lines, mut closing) = (
            0,
            Closing {
                room: 2,
                taken: Vec::new(),
                step: 2,
            },
        );
        assert!(write_counting(&mut closing, b"abcd\n", &mut lines).is_err());
        assert_eq!(lines, 0);

        // A value with line breaks in it counts them all; an empty write counts nothing.
        let mut lines = 0;
        let mut open = Closing {
            room: usize::MAX,
            taken: Vec::new(),
            step: 100,
        };
        write_counting(&mut open, b"1111-2222\n3333-4444\n", &mut lines).unwrap();
        write_counting(&mut open, b"", &mut lines).unwrap();
        assert_eq!(lines, 2);
    }
}
