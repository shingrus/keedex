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

use crate::text::{ESCAPE_EXPANSION, escape_into};

/// The bytes to write for a secret: the value and a line feed. A terminal gets the value
/// escaped with the command's one escaping scheme, so that a value holding terminal control
/// sequences cannot act on it; anything else (a pipe, a file) gets the value as it is.
pub fn secret_line(value: &str, terminal: bool) -> Zeroizing<Vec<u8>> {
    if terminal {
        let mut line = Zeroizing::new(Vec::with_capacity(value.len() * ESCAPE_EXPANSION + 1));
        escape_into(value, &mut line);
        line.push(b'\n');
        line
    } else {
        let mut line = Zeroizing::new(Vec::with_capacity(value.len() + 1));
        line.extend_from_slice(value.as_bytes());
        line.push(b'\n');
        line
    }
}

/// Standard output, locked, for writing secret lines.
pub struct SecretOut {
    // Held to keep other writers out; also gives the descriptor.
    lock: io::StdoutLock<'static>,
    raw: File,
    terminal: bool,
}

impl SecretOut {
    pub fn open() -> io::Result<Self> {
        use std::io::IsTerminal;
        let mut lock = io::stdout().lock();
        // Anything written earlier through `std` must come out first.
        lock.flush()?;
        let terminal = lock.is_terminal();
        let raw = duplicate(&lock)?;
        Ok(Self {
            lock,
            raw,
            terminal,
        })
    }

    /// Write `value` and a line feed.
    pub fn secret_line(&mut self, value: &str) -> io::Result<()> {
        let line = secret_line(value, self.terminal);
        self.raw.write_all(&line)
    }

    /// Write non-secret text through the locked, buffered stream.
    pub fn text(&mut self, text: &str) -> io::Result<()> {
        self.lock.write_all(text.as_bytes())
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
        assert_eq!(
            &**secret_line(value, false),
            format!("{value}\n").as_bytes()
        );
        assert_eq!(&**secret_line("", false), b"\n");
    }

    #[test]
    fn a_terminal_gets_the_value_escaped() {
        let line = secret_line("a\u{1B}]0;owned\u{7}\tb\\c\u{202E}", true);
        assert_eq!(
            &**line,
            b"a\\u{1B}]0;owned\\u{7}\\tb\\\\c\\u{202E}\n".as_slice()
        );
        assert!(!line[..line.len() - 1].iter().any(|b| b.is_ascii_control()));
        assert_eq!(&**secret_line("plain ünï", true), "plain ünï\n".as_bytes());
    }

    #[test]
    fn the_buffer_is_sized_up_front() {
        let value = "\u{7F}\u{9B}x".repeat(40);
        let line = secret_line(&value, true);
        assert!(line.capacity() >= line.len());
        assert_eq!(line.capacity(), value.len() * ESCAPE_EXPANSION + 1);
    }
}
