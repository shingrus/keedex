//! What the master password fields show about the keyboard (see `crate::keyboard`): the badge of
//! the layout in use and Caps Lock. The unlock and create screens read them from the window's
//! `keyboard-badge` and `caps-lock`, as does the change of the master password; they are brought
//! up to date when the keyboard module says something changed, and when one of them is shown.

use super::*;
use crate::keyboard::{self, Keyboard};

/// What the keyboard module calls (on the main thread). Nothing may unwind out of it: the system
/// is on the other side.
pub fn keyboard_notice(state: Keyboard) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Some(app) = current() {
            app.show_keyboard(&state);
        }
    }));
}

impl App {
    /// Put the state into the window.
    pub(super) fn show_keyboard(&self, state: &Keyboard) {
        let Some(ui) = self.ui.upgrade() else { return };
        ui.set_keyboard_badge(state.badge.as_str().into());
        ui.set_caps_lock(state.caps_lock);
    }

    /// Read the keyboard again and show it: when a password screen comes up, Caps Lock may have
    /// changed while another program was in front.
    pub(super) fn refresh_keyboard(&self) {
        self.show_keyboard(&keyboard::current());
    }

    /// For the self-test: the keyboard says this, whatever the machine's is.
    #[cfg(feature = "selftest")]
    pub fn test_set_keyboard(&self, badge: &str, caps_lock: bool) {
        let state = Keyboard {
            badge: badge.to_owned(),
            caps_lock,
        };
        keyboard::set_fake(state.clone());
        self.show_keyboard(&state);
    }

    /// For the self-test: whether the badge is on show, and whether Caps Lock is (never which
    /// layout it is).
    #[cfg(feature = "selftest")]
    pub fn test_keyboard_shown(&self) -> (bool, bool) {
        self.ui
            .upgrade()
            .map(|ui| (!ui.get_keyboard_badge().is_empty(), ui.get_caps_lock()))
            .unwrap_or_default()
    }

    /// The first master password of the create screen changed: how strong it looks. The text is
    /// looked at and let go; nothing of it is kept.
    pub(super) fn create_password_edited(&self, text: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        let (level, words) = editing::strength_of(text);
        ui.set_create_strength_level(level);
        ui.set_create_strength_text(words.as_str().into());
    }
}
