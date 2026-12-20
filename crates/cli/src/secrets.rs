//! Reading the secrets of the writing commands: an entry's password, its protected fields and
//! one-time password, a new master password, a share passphrase.
//!
//! A secret is never an argument: it would show in process lists and in shell history. Each one
//! has an environment variable of its own, and when that is not set it comes from the terminal
//! (asked for twice, nothing echoed) or, when standard input is not a terminal, from one line of
//! standard input. The lines are read in the order the command asks for the secrets (its
//! `--help` says which), and a secret that has its environment variable does not use up a line.
//!
//! When at least one secret came from standard input, the input must end right after the last
//! one ([`expect_end_of_input`]): lines that nobody asked for would otherwise be a sign that
//! the values were meant for other fields, and are refused before anything is saved or sent.
//!
//! Every buffer that held a secret is wiped when dropped. Standard input is read from a
//! duplicate of its descriptor, one byte at a time and without `std`'s buffer (which is never
//! wiped), so a line is consumed exactly and no other copy of it exists.

use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

use crate::{Failure, exit};

/// Whether a secret was asked of standard input in this run (see [`expect_end_of_input`]).
static STDIN_USED: AtomicBool = AtomicBool::new(false);

/// The longest line of standard input that is taken as a secret, in bytes.
pub const MAX_LINE: usize = 64 * 1024;

/// Why a line could not be read.
#[derive(Debug)]
pub enum LineError {
    /// Standard input ended before a single byte of the line.
    Empty,
    /// The line is longer than [`MAX_LINE`].
    TooLong,
    NotUtf8,
    Io(io::Error),
}

/// One line from `reader`, without its line feed (and the carriage return before it). The last
/// line may lack the line feed; an input that ends at once is [`LineError::Empty`]. The reader is
/// asked for one byte at a time, so it is left just after the line.
pub fn read_line(reader: &mut impl Read) -> Result<Zeroizing<String>, LineError> {
    // Sized once: a growing buffer would leave unwiped copies behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_LINE));
    let mut one = Zeroizing::new([0u8; 1]);
    let mut any = false;
    loop {
        match reader.read(&mut *one) {
            Ok(0) => break,
            Ok(_) => {
                any = true;
                if one[0] == b'\n' {
                    break;
                }
                if bytes.len() == MAX_LINE {
                    return Err(LineError::TooLong);
                }
                bytes.push(one[0]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(LineError::Io(e)),
        }
    }
    if !any {
        return Err(LineError::Empty);
    }
    if bytes.last() == Some(&b'\r') {
        // The buffer is wiped whole when it is dropped, so the byte left past the length goes too.
        bytes.pop();
    }
    if std::str::from_utf8(&bytes).is_err() {
        return Err(LineError::NotUtf8);
    }
    let text =
        String::from_utf8(std::mem::take(&mut *bytes)).expect("the bytes were checked to be UTF-8");
    Ok(Zeroizing::new(text))
}

/// A duplicate of the standard input descriptor, so that nothing `std` buffers is involved.
#[cfg(unix)]
fn stdin_file() -> io::Result<File> {
    use std::os::fd::AsFd;
    Ok(File::from(io::stdin().as_fd().try_clone_to_owned()?))
}

#[cfg(windows)]
fn stdin_file() -> io::Result<File> {
    use std::os::windows::io::AsHandle;
    Ok(File::from(io::stdin().as_handle().try_clone_to_owned()?))
}

/// One line of standard input, for a secret named `what` (used only in the error message).
pub fn stdin_line(what: &str, var: Option<&str>) -> Result<Zeroizing<String>, Failure> {
    STDIN_USED.store(true, Ordering::SeqCst);
    let mut stdin = stdin_file()
        .map_err(|e| Failure::new(exit::OTHER, format!("cannot read standard input: {e}")))?;
    read_line(&mut stdin).map_err(|error| {
        let hint = match var {
            Some(var) => format!(
                "set {var}, or pipe the secrets in, one line each, in the order the command's \
                 --help gives"
            ),
            None => "pipe it in as one line".to_string(),
        };
        match error {
            LineError::Empty => Failure::new(
                exit::USAGE,
                format!("no line was left on standard input for {what}: {hint}"),
            ),
            LineError::TooLong => Failure::new(
                exit::USAGE,
                format!(
                    "the line on standard input for {what} is longer than {MAX_LINE} bytes; set \
                     the environment variable for a value that long"
                ),
            ),
            LineError::NotUtf8 => Failure::new(
                exit::USAGE,
                format!("the line on standard input for {what} is not valid UTF-8"),
            ),
            LineError::Io(e) => Failure::new(
                exit::OTHER,
                format!("cannot read standard input for {what}: {e}"),
            ),
        }
    })
}

/// Whether `reader` is at its end, asking for one byte into a wiped buffer (what that byte is
/// is never looked at, kept or printed).
fn at_end(reader: &mut impl Read) -> io::Result<bool> {
    let mut one = Zeroizing::new([0u8; 1]);
    loop {
        match reader.read(&mut *one) {
            Ok(n) => return Ok(n == 0),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Call this when every secret of the command has been read: if any of them came from standard
/// input, nothing may follow the last one, or the command is refused (a usage error, so that
/// nothing is saved or sent). A run that read nothing from standard input does not look at it
/// (which also means a terminal is never waited on), and the data that follows is never read
/// beyond its first byte.
pub fn expect_end_of_input() -> Result<(), Failure> {
    if !STDIN_USED.load(Ordering::SeqCst) {
        return Ok(());
    }
    let mut stdin = stdin_file()
        .map_err(|e| Failure::new(exit::OTHER, format!("cannot read standard input: {e}")))?;
    match at_end(&mut stdin) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Failure::new(exit::USAGE, EXTRA_INPUT)),
        Err(e) => Err(Failure::new(
            exit::OTHER,
            format!("cannot read standard input: {e}"),
        )),
    }
}

/// The message of [`expect_end_of_input`].
const EXTRA_INPUT: &str = "unexpected extra input after the last secret on standard input (a \
     secret that has its environment variable uses no line, so check that none is set that \
     should not be); nothing was changed or sent";

/// The value of an environment variable, if set, in a buffer that is wiped when dropped. A value
/// that is not UTF-8 is an error and does not quietly turn into a prompt.
pub fn env_secret(var: &str) -> Result<Option<Zeroizing<String>>, Failure> {
    match std::env::var(var) {
        Ok(value) => Ok(Some(Zeroizing::new(value))),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(Failure::new(
            exit::USAGE,
            format!("{var} is not valid UTF-8"),
        )),
    }
}

/// The secret `what` ("the password of the entry"): from the environment variable `var` when it
/// is set (an empty value is an empty secret, not a missing one), otherwise typed twice on the
/// terminal when standard input is one, otherwise one line of standard input.
pub fn read_secret(what: &str, var: &str) -> Result<Zeroizing<String>, Failure> {
    read_secret_with(what, var, "nothing was changed")
}

/// [`read_secret`] for a secret that is about to be sent away: a mismatch says that nothing was
/// sent.
pub fn read_secret_to_send(what: &str, var: &str) -> Result<Zeroizing<String>, Failure> {
    read_secret_with(what, var, "nothing was sent")
}

fn read_secret_with(what: &str, var: &str, outcome: &str) -> Result<Zeroizing<String>, Failure> {
    if let Some(value) = env_secret(var)? {
        return Ok(value);
    }
    if io::stdin().is_terminal() {
        prompt_twice(what, outcome)
    } else {
        stdin_line(what, Some(var))
    }
}

/// The failure of two typings that differ.
fn mismatch(what: &str, outcome: &str) -> Failure {
    Failure::new(
        exit::USAGE,
        format!("the two times {what} was typed differ; {outcome}"),
    )
}

fn prompt_twice(what: &str, outcome: &str) -> Result<Zeroizing<String>, Failure> {
    let ask = |text: String| {
        rpassword::prompt_password(text)
            .map(Zeroizing::new)
            .map_err(|e| Failure::new(exit::OTHER, format!("cannot read {what}: {e}")))
    };
    let first = ask(format!("Enter {what}: "))?;
    let second = ask(format!("Repeat {what}: "))?;
    if *first != *second {
        return Err(mismatch(what, outcome));
    }
    Ok(first)
}

/// A secret that is moved into a vault type: the buffer itself, so no copy is left behind.
pub fn into_secret(mut text: Zeroizing<String>) -> vault::Secret {
    vault::Secret::new(std::mem::take(&mut *text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn line(input: &[u8]) -> Result<String, LineError> {
        read_line(&mut Cursor::new(input.to_vec())).map(|s| s.to_string())
    }

    #[test]
    fn a_line_ends_at_the_line_feed_or_the_end_of_the_input() {
        assert_eq!(line(b"secret\n").unwrap(), "secret");
        assert_eq!(line(b"secret").unwrap(), "secret");
        assert_eq!(line(b"secret\r\n").unwrap(), "secret");
        assert_eq!(line(b"a b\tc\n").unwrap(), "a b\tc");
        // An empty line is an empty secret; no input at all is not a line.
        assert_eq!(line(b"\n").unwrap(), "");
        assert!(matches!(line(b""), Err(LineError::Empty)));
        // Only one carriage return goes, and only before the line feed.
        assert_eq!(line(b"a\r\r\n").unwrap(), "a\r");
        assert_eq!(line(b"a\rb\n").unwrap(), "a\rb");
    }

    #[test]
    fn lines_are_taken_one_at_a_time_and_the_rest_stays() {
        let mut input = Cursor::new(b"one\ntwo\r\nthree".to_vec());
        assert_eq!(&*read_line(&mut input).unwrap(), "one");
        assert_eq!(&*read_line(&mut input).unwrap(), "two");
        assert_eq!(&*read_line(&mut input).unwrap(), "three");
        assert!(matches!(read_line(&mut input), Err(LineError::Empty)));
    }

    #[test]
    fn a_line_must_be_utf8_and_not_too_long() {
        assert!(matches!(line(b"a\xFFb\n"), Err(LineError::NotUtf8)));
        let mut long = vec![b'x'; MAX_LINE];
        long.push(b'\n');
        assert_eq!(line(&long).unwrap().len(), MAX_LINE);
        let mut too_long = vec![b'x'; MAX_LINE + 1];
        too_long.push(b'\n');
        assert!(matches!(line(&too_long), Err(LineError::TooLong)));
        assert_eq!(line("pässwörd 日本\n".as_bytes()).unwrap(), "pässwörd 日本");
    }

    #[test]
    fn the_end_of_the_input_is_told_from_more_data() {
        assert!(at_end(&mut Cursor::new(Vec::new())).unwrap());
        assert!(!at_end(&mut Cursor::new(b"\n".to_vec())).unwrap());
        assert!(!at_end(&mut Cursor::new(b"x".to_vec())).unwrap());
        // Only one byte is taken, and only when asked.
        let mut input = Cursor::new(b"ab".to_vec());
        assert!(!at_end(&mut input).unwrap());
        assert_eq!(input.position(), 1);
    }

    #[test]
    fn two_typings_that_differ_say_what_was_not_done() {
        let changed = mismatch("the new master password", "nothing was changed");
        assert_eq!(changed.code, exit::USAGE);
        assert!(changed.message.ends_with("nothing was changed"));
        let sent = mismatch("the passphrase of the link", "nothing was sent");
        assert!(
            sent.message.ends_with("nothing was sent"),
            "{}",
            sent.message
        );
    }

    #[test]
    fn the_buffer_never_grows() {
        let secret = read_line(&mut Cursor::new(b"abc\n".to_vec())).unwrap();
        assert_eq!(secret.capacity(), MAX_LINE);
    }
}
