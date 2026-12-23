//! The clipboard: put a secret there, and take it away again, but only if it is still ours.
//!
//! The text goes to the system clipboard marked "do not keep a history of this" where the system
//! has a way to say so (macOS: `org.nspasteboard.ConcealedType`; Windows: the history, cloud and
//! monitoring exclusion formats; Linux: the exclusion hint). What is remembered of it is only a
//! keyed hash, SHA-256 over a fresh random key and the text (a new key for every copy, kept in
//! memory only), to recognise the text later without keeping it or a hash that could be tried
//! against guesses. After the time set ([`CLEAR_AFTER`] unless changed) the clipboard is cleared
//! if, and only if, it still holds that text: something the user copied in the meantime is theirs
//! and stays.
//!
//! # When the clipboard cannot be read
//!
//! "Cannot be read" is not "holds something else": another program may have the clipboard open
//! for a moment (Windows does this). At the deadline an unreadable clipboard is tried again every
//! [`RETRY_EVERY`] for up to [`RETRY_FOR`], and only then is it given up, with
//! [`Cleared::GaveUp`] so that the shell can say so. On lock and on quit there is no time to
//! wait: [`Clip::clear_now`] clears the clipboard even when it cannot be read to compare. That
//! can empty a clipboard that holds something of the user's, which is the lesser harm next to
//! leaving a password there.

use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// How long a copied secret stays on the clipboard, unless the settings say otherwise.
pub const CLEAR_AFTER: Duration = Duration::from_secs(30);
/// How soon an unreadable clipboard is looked at again.
pub const RETRY_EVERY: Duration = Duration::from_secs(1);
/// How long to keep trying before giving up.
pub const RETRY_FOR: Duration = Duration::from_secs(30);

/// What reading the clipboard gave.
pub enum Read {
    Text(Zeroizing<String>),
    /// It is readable and holds no text (empty, an image, files).
    NoText,
    /// It could not be read (busy, no connection): we do not know what it holds.
    Failed,
}

/// The system clipboard, or a stand-in for it in tests.
pub trait Board {
    /// Replace the clipboard with `text`, excluded from clipboard histories where possible.
    fn put_concealed(&mut self, text: &str) -> Result<(), String>;
    fn read(&mut self) -> Read;
    fn clear(&mut self) -> Result<(), String>;
}

/// What happened when the clipboard was asked to let go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cleared {
    /// It held our text (or could not be read and was cleared anyway); it is empty now.
    Yes,
    /// It holds something else; left alone.
    NotOurs,
    /// We had put nothing there.
    Nothing,
    /// It could not be read for [`RETRY_FOR`] after the deadline, or could not be cleared; the
    /// secret may still be there.
    GaveUp,
}

struct Held {
    key: [u8; 16],
    digest: [u8; 32],
}

pub struct Clip {
    board: Box<dyn Board>,
    held: Option<Held>,
    clear_after: Duration,
    /// When what is held was put there.
    put_at: Option<Instant>,
    clear_at: Option<Instant>,
    /// Set at the first failed read after the deadline; the retries stop at it.
    give_up_at: Option<Instant>,
}

fn keyed(key: &[u8; 16], text: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(key);
    hash.update(text.as_bytes());
    hash.finalize().into()
}

impl Clip {
    pub fn new(board: Box<dyn Board>) -> Self {
        Self {
            board,
            held: None,
            clear_after: CLEAR_AFTER,
            put_at: None,
            clear_at: None,
            give_up_at: None,
        }
    }

    /// How long what is put from now on stays. What is there already is cleared sooner if the new
    /// time asks for it, and never later than it was going to be.
    pub fn set_clear_after(&mut self, clear_after: Duration) {
        self.clear_after = clear_after;
        if let (Some(put_at), Some(clear_at)) = (self.put_at, self.clear_at) {
            self.clear_at = Some(clear_at.min(put_at + clear_after));
        }
    }

    pub fn clear_after(&self) -> Duration {
        self.clear_after
    }

    /// Put `text` on the clipboard; it is to be cleared at `now + clear_after`.
    ///
    /// The digest and the deadline are kept before the write is tried, and a write that fails is
    /// followed by an attempt to clear: a write can fail half-way (the text set, the exclusion
    /// formats not), and then the text must not be left behind unmanaged.
    pub fn put(&mut self, text: &str, now: Instant) -> Result<(), String> {
        let mut key = [0u8; 16];
        getrandom::fill(&mut key).map_err(|e| e.to_string())?;
        self.held = Some(Held {
            key,
            digest: keyed(&key, text),
        });
        self.put_at = Some(now);
        self.clear_at = Some(now + self.clear_after);
        self.give_up_at = None;
        match self.board.put_concealed(text) {
            Ok(()) => Ok(()),
            Err(error) => {
                let _ = self.clear_now();
                Err(error)
            }
        }
    }

    /// When the clipboard is next to be looked at, if we put something there.
    pub fn deadline(&self) -> Option<Instant> {
        self.clear_at
    }

    pub fn is_holding(&self) -> bool {
        self.held.is_some()
    }

    fn forget(&mut self) {
        self.held = None;
        self.put_at = None;
        self.clear_at = None;
        self.give_up_at = None;
    }

    /// Clear the clipboard if it holds what we put there, now. A clipboard that cannot be read
    /// is cleared anyway (see the module documentation): use this on lock and on quit.
    pub fn clear_now(&mut self) -> Cleared {
        let Some(held) = self.held.take() else {
            self.forget();
            return Cleared::Nothing;
        };
        self.forget();
        match self.board.read() {
            Read::Text(current) if keyed(&held.key, &current) == held.digest => self.wipe(),
            Read::Text(_) | Read::NoText => Cleared::NotOurs,
            Read::Failed => self.wipe(),
        }
    }

    fn wipe(&mut self) -> Cleared {
        if self.board.clear().is_ok() {
            Cleared::Yes
        } else {
            Cleared::GaveUp
        }
    }

    /// At the deadline: clear if it still holds our text. `None` when the time has not come, or
    /// when the clipboard could not be read and the next try is scheduled ([`Clip::deadline`]).
    pub fn clear_if_due(&mut self, now: Instant) -> Option<Cleared> {
        match self.clear_at {
            Some(at) if now >= at => {}
            _ => return None,
        }
        let Some(held) = self.held.as_ref() else {
            self.forget();
            return Some(Cleared::Nothing);
        };
        match self.board.read() {
            Read::Text(current) if keyed(&held.key, &current) == held.digest => {
                self.forget();
                Some(self.wipe())
            }
            Read::Text(_) | Read::NoText => {
                self.forget();
                Some(Cleared::NotOurs)
            }
            Read::Failed => {
                let give_up_at = *self.give_up_at.get_or_insert(now + RETRY_FOR);
                if now >= give_up_at {
                    self.forget();
                    Some(Cleared::GaveUp)
                } else {
                    self.clear_at = Some(now + RETRY_EVERY);
                    None
                }
            }
        }
    }
}

/// The real clipboard. The connection is made on first use, on the thread that uses it.
#[derive(Default)]
pub struct SystemBoard {
    inner: Option<arboard::Clipboard>,
}

impl SystemBoard {
    fn open(&mut self) -> Result<&mut arboard::Clipboard, String> {
        if self.inner.is_none() {
            self.inner = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
        }
        Ok(self.inner.as_mut().expect("just set"))
    }
}

impl Board for SystemBoard {
    fn put_concealed(&mut self, text: &str) -> Result<(), String> {
        let board = self.open()?;
        let set = board.set();
        #[cfg(target_os = "macos")]
        let set = arboard::SetExtApple::exclude_from_history(set);
        #[cfg(target_os = "windows")]
        let set = {
            use arboard::SetExtWindows;
            set.exclude_from_cloud()
                .exclude_from_history()
                .exclude_from_monitoring()
        };
        #[cfg(target_os = "linux")]
        let set = arboard::SetExtLinux::exclude_from_history(set);
        set.text(text.to_owned()).map_err(|e| e.to_string())
    }

    fn read(&mut self) -> Read {
        let board = match self.open() {
            Ok(board) => board,
            Err(_) => return Read::Failed,
        };
        match board.get_text() {
            Ok(text) => Read::Text(Zeroizing::new(text)),
            Err(arboard::Error::ContentNotAvailable | arboard::Error::ConversionFailure) => {
                Read::NoText
            }
            Err(_) => Read::Failed,
        }
    }

    fn clear(&mut self) -> Result<(), String> {
        self.open()?.clear().map_err(|e| e.to_string())
    }
}

#[cfg(test)]
pub mod fake {
    //! A clipboard in memory, shared so a test can look at it and change it behind the app's back.
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Default)]
    pub struct State {
        pub text: Option<String>,
        pub concealed: bool,
        pub fail: bool,
        /// Reads fail this many more times (another program has the clipboard open).
        pub busy_reads: u32,
        /// A put writes the text and then fails (as the exclusion formats can on Windows).
        pub half_put: bool,
        pub clear_fails: bool,
        pub reads: u32,
    }

    #[derive(Clone, Default)]
    pub struct FakeBoard(pub Rc<RefCell<State>>);

    impl Board for FakeBoard {
        fn put_concealed(&mut self, text: &str) -> Result<(), String> {
            let mut state = self.0.borrow_mut();
            if state.fail {
                return Err("no clipboard".into());
            }
            state.text = Some(text.to_owned());
            if state.half_put {
                return Err("could not exclude from history".into());
            }
            state.concealed = true;
            Ok(())
        }
        fn read(&mut self) -> Read {
            let mut state = self.0.borrow_mut();
            state.reads += 1;
            if state.busy_reads > 0 {
                state.busy_reads -= 1;
                return Read::Failed;
            }
            match state.text.clone() {
                Some(text) => Read::Text(Zeroizing::new(text)),
                None => Read::NoText,
            }
        }
        fn clear(&mut self) -> Result<(), String> {
            let mut state = self.0.borrow_mut();
            if state.clear_fails {
                return Err("busy".into());
            }
            state.text = None;
            state.concealed = false;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeBoard;
    use super::*;

    fn clip() -> (Clip, FakeBoard) {
        let board = FakeBoard::default();
        (Clip::new(Box::new(board.clone())), board)
    }

    #[test]
    fn a_secret_is_put_concealed_and_cleared_when_due() {
        let (mut clip, board) = clip();
        let t0 = Instant::now();
        clip.put("s3cret", t0).unwrap();
        assert_eq!(board.0.borrow().text.as_deref(), Some("s3cret"));
        assert!(board.0.borrow().concealed);
        assert_eq!(clip.deadline(), Some(t0 + CLEAR_AFTER));
        assert_eq!(clip.clear_if_due(t0 + Duration::from_secs(29)), None);
        assert_eq!(clip.clear_if_due(t0 + CLEAR_AFTER), Some(Cleared::Yes));
        assert_eq!(board.0.borrow().text, None);
        assert_eq!(clip.deadline(), None);
        assert!(!clip.is_holding());
    }

    #[test]
    fn something_else_copied_meanwhile_is_left_alone() {
        let (mut clip, board) = clip();
        let t0 = Instant::now();
        clip.put("s3cret", t0).unwrap();
        board.0.borrow_mut().text = Some("the user's own text".into());
        assert_eq!(clip.clear_if_due(t0 + CLEAR_AFTER), Some(Cleared::NotOurs));
        assert_eq!(
            board.0.borrow().text.as_deref(),
            Some("the user's own text")
        );
        // And it does not look again.
        assert_eq!(clip.deadline(), None);
    }

    #[test]
    fn a_clipboard_with_no_text_is_not_ours_and_is_left_alone() {
        let (mut clip, board) = clip();
        clip.put("s3cret", Instant::now()).unwrap();
        board.0.borrow_mut().text = None; // e.g. an image was copied
        assert_eq!(clip.clear_now(), Cleared::NotOurs);
    }

    #[test]
    fn a_second_copy_replaces_the_first_and_restarts_the_clock() {
        let (mut clip, board) = clip();
        let t0 = Instant::now();
        clip.put("one", t0).unwrap();
        let later = t0 + Duration::from_secs(20);
        clip.put("two", later).unwrap();
        assert_eq!(clip.clear_if_due(t0 + CLEAR_AFTER), None);
        assert_eq!(clip.clear_if_due(later + CLEAR_AFTER), Some(Cleared::Yes));
        assert_eq!(board.0.borrow().text, None);
    }

    #[test]
    fn nothing_put_means_nothing_cleared_and_a_failed_put_leaves_nothing() {
        let (mut clip, board) = clip();
        assert_eq!(clip.clear_now(), Cleared::Nothing);
        board.0.borrow_mut().fail = true;
        assert!(clip.put("x", Instant::now()).is_err());
        assert!(!clip.is_holding());
        assert_eq!(clip.deadline(), None);
    }

    #[test]
    fn a_put_that_fails_after_writing_is_cleared_at_once() {
        // The text was set, the exclusion formats were not (arboard on Windows).
        let (mut clip, board) = clip();
        board.0.borrow_mut().half_put = true;
        assert!(clip.put("s3cret", Instant::now()).is_err());
        assert_eq!(board.0.borrow().text, None, "the secret is not left behind");
        assert!(!clip.is_holding());
        assert_eq!(clip.deadline(), None);
    }

    #[test]
    fn a_changed_time_is_used_from_the_next_copy() {
        let (mut clip, _board) = clip();
        let t0 = Instant::now();
        clip.put("one", t0).unwrap();
        // A shorter time counts from the copy, for what is there too.
        clip.set_clear_after(Duration::from_secs(10));
        assert_eq!(clip.deadline(), Some(t0 + Duration::from_secs(10)));
        // A longer one does not put off what is there, only what comes next.
        clip.set_clear_after(Duration::from_secs(90));
        assert_eq!(clip.deadline(), Some(t0 + Duration::from_secs(10)));
        clip.put("two", t0).unwrap();
        assert_eq!(clip.deadline(), Some(t0 + Duration::from_secs(90)));
    }

    #[test]
    fn locking_clears_at_once() {
        let (mut clip, board) = clip();
        clip.put("s3cret", Instant::now()).unwrap();
        assert_eq!(clip.clear_now(), Cleared::Yes);
        assert_eq!(board.0.borrow().text, None);
    }

    #[test]
    fn an_unreadable_clipboard_at_the_deadline_is_tried_again() {
        let (mut clip, board) = clip();
        let t0 = Instant::now();
        clip.put("s3cret", t0).unwrap();
        board.0.borrow_mut().busy_reads = 2;
        let due = t0 + CLEAR_AFTER;
        assert_eq!(clip.clear_if_due(due), None, "first read fails: try again");
        assert!(clip.is_holding(), "the secret is still remembered");
        assert_eq!(clip.deadline(), Some(due + RETRY_EVERY));
        assert_eq!(clip.clear_if_due(due + Duration::from_millis(500)), None);
        let second = due + RETRY_EVERY;
        assert_eq!(clip.clear_if_due(second), None, "second read fails too");
        assert_eq!(
            clip.clear_if_due(second + RETRY_EVERY),
            Some(Cleared::Yes),
            "the third read works and the secret is cleared"
        );
        assert_eq!(board.0.borrow().text, None);
        assert!(!clip.is_holding());
    }

    #[test]
    fn a_clipboard_that_stays_unreadable_is_given_up_after_a_while_with_a_report() {
        let (mut clip, board) = clip();
        let t0 = Instant::now();
        clip.put("s3cret", t0).unwrap();
        board.0.borrow_mut().busy_reads = u32::MAX;
        let due = t0 + CLEAR_AFTER;
        let mut now = due;
        let mut outcome = None;
        for _ in 0..100 {
            outcome = clip.clear_if_due(now);
            if outcome.is_some() {
                break;
            }
            now = clip.deadline().expect("a retry is scheduled");
        }
        assert_eq!(outcome, Some(Cleared::GaveUp));
        assert!(now >= due + RETRY_FOR);
        assert!(now <= due + RETRY_FOR + RETRY_EVERY);
        assert!(!clip.is_holding());
        assert_eq!(clip.deadline(), None);
    }

    #[test]
    fn on_lock_and_quit_an_unreadable_clipboard_is_cleared_anyway() {
        let (mut clip, board) = clip();
        clip.put("s3cret", Instant::now()).unwrap();
        board.0.borrow_mut().busy_reads = 1;
        assert_eq!(clip.clear_now(), Cleared::Yes);
        assert_eq!(board.0.borrow().text, None);
        // ... and when even clearing fails, that is reported.
        clip.put("s3cret", Instant::now()).unwrap();
        board.0.borrow_mut().busy_reads = 1;
        board.0.borrow_mut().clear_fails = true;
        assert_eq!(clip.clear_now(), Cleared::GaveUp);
    }

    #[test]
    fn the_remembered_hash_is_keyed_afresh_for_every_copy() {
        let (mut clip, _board) = clip();
        clip.put("same", Instant::now()).unwrap();
        let first = clip.held.as_ref().map(|h| (h.key, h.digest)).unwrap();
        clip.put("same", Instant::now()).unwrap();
        let second = clip.held.as_ref().map(|h| (h.key, h.digest)).unwrap();
        assert_ne!(first.0, second.0);
        assert_ne!(first.1, second.1, "the same text gives another hash");
        assert_ne!(
            first.1,
            Sha256::digest(b"same").as_slice(),
            "not a bare SHA-256"
        );
    }
}
