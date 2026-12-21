//! The clipboard: put a secret there, and take it away again, but only if it is still ours.
//!
//! The text goes to the system clipboard marked "do not keep a history of this" where the system
//! has a way to say so (macOS: `org.nspasteboard.ConcealedType`; Windows: the history, cloud and
//! monitoring exclusion formats; Linux: the exclusion hint), and what is remembered of it is only
//! a SHA-256 of the text, to recognise it later. After [`CLEAR_AFTER`] (and on lock and on quit)
//! the clipboard is cleared if, and only if, it still holds that text: something the user copied
//! in the meantime is theirs and stays.

use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// How long a copied secret stays on the clipboard.
pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

/// The system clipboard, or a stand-in for it in tests.
pub trait Board {
    /// Replace the clipboard with `text`, excluded from clipboard histories where possible.
    fn put_concealed(&mut self, text: &str) -> Result<(), String>;
    /// The clipboard's text, if it holds text.
    fn text(&mut self) -> Option<Zeroizing<String>>;
    fn clear(&mut self) -> Result<(), String>;
}

/// What happened when the clipboard was asked to let go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cleared {
    /// It held our text; it is empty now.
    Yes,
    /// It holds something else (or nothing we can read); left alone.
    NotOurs,
    /// We had put nothing there.
    Nothing,
}

pub struct Clip {
    board: Box<dyn Board>,
    held: Option<[u8; 32]>,
    clear_at: Option<Instant>,
}

fn digest(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

impl Clip {
    pub fn new(board: Box<dyn Board>) -> Self {
        Self {
            board,
            held: None,
            clear_at: None,
        }
    }

    /// Put `text` on the clipboard; it is to be cleared at `now + CLEAR_AFTER`.
    pub fn put(&mut self, text: &str, now: Instant) -> Result<(), String> {
        self.board.put_concealed(text)?;
        self.held = Some(digest(text));
        self.clear_at = Some(now + CLEAR_AFTER);
        Ok(())
    }

    /// When the clipboard is next to be looked at, if we put something there.
    pub fn deadline(&self) -> Option<Instant> {
        self.clear_at
    }

    pub fn is_holding(&self) -> bool {
        self.held.is_some()
    }

    /// Clear the clipboard if it still holds what we put there.
    pub fn clear_if_ours(&mut self) -> Cleared {
        self.clear_at = None;
        let Some(held) = self.held.take() else {
            return Cleared::Nothing;
        };
        match self.board.text() {
            Some(current) if digest(&current) == held => {
                let _ = self.board.clear();
                Cleared::Yes
            }
            _ => Cleared::NotOurs,
        }
    }

    /// Clear if the time has come. `None` when it has not.
    pub fn clear_if_due(&mut self, now: Instant) -> Option<Cleared> {
        match self.clear_at {
            Some(at) if now >= at => Some(self.clear_if_ours()),
            _ => None,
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

    fn text(&mut self) -> Option<Zeroizing<String>> {
        self.open().ok()?.get_text().ok().map(Zeroizing::new)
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
            state.concealed = true;
            Ok(())
        }
        fn text(&mut self) -> Option<Zeroizing<String>> {
            self.0.borrow().text.clone().map(Zeroizing::new)
        }
        fn clear(&mut self) -> Result<(), String> {
            let mut state = self.0.borrow_mut();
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
    fn a_clipboard_that_cannot_be_read_is_not_cleared() {
        let (mut clip, board) = clip();
        clip.put("s3cret", Instant::now()).unwrap();
        board.0.borrow_mut().text = None; // e.g. an image was copied
        assert_eq!(clip.clear_if_ours(), Cleared::NotOurs);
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
    fn nothing_put_means_nothing_cleared_and_a_failed_put_remembers_nothing() {
        let (mut clip, board) = clip();
        assert_eq!(clip.clear_if_ours(), Cleared::Nothing);
        board.0.borrow_mut().fail = true;
        assert!(clip.put("x", Instant::now()).is_err());
        assert!(!clip.is_holding());
        assert_eq!(clip.deadline(), None);
    }

    #[test]
    fn locking_clears_at_once() {
        let (mut clip, board) = clip();
        clip.put("s3cret", Instant::now()).unwrap();
        assert_eq!(clip.clear_if_ours(), Cleared::Yes);
        assert_eq!(board.0.borrow().text, None);
    }
}
