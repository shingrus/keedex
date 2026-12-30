//! "Change master password" (File menu): the controller of the `ChangePasswordDialog` of
//! `overlays.slint`.
//!
//! - It opens over the main screen, with no form, question or other dialog in the way.
//! - The window checks what it can see (a new password, typed twice the same); the worker checks
//!   the current one against the vault, which never shows it, and saves (see
//!   `Command::ChangePassword`). While it does, the dialog takes nothing. A refusal is said in
//!   the dialog and what was typed stays.
//! - A lock, a quit and a question close it, and what was typed goes with it: passwords are never
//!   kept as a draft. If the worker answers after that, the answer is still said (on the unlock
//!   screen after a lock), so that nobody has to guess which password is the one.

use zeroize::Zeroizing;

use super::editing::{bump_refocus, strength_of};
use super::*;
use crate::PasswordChangeFields;
use crate::worker::PasswordRefusal;

/// The fields of the dialog, as `password-change-error-field` numbers them.
const CURRENT: i32 = 1;
const NEW: i32 = 2;
const AGAIN: i32 = 3;

/// What is said of a change that was answered after its dialog was gone.
pub(super) fn outcome_line(changed: bool) -> &'static str {
    if changed {
        "Master password changed"
    } else {
        "The master password was not changed"
    }
}

/// Why the two new passwords cannot be taken, and the field that is about.
fn refusal_of(new: &str, again: &str) -> Option<(i32, &'static str)> {
    if new.is_empty() {
        Some((NEW, "Type a new password."))
    } else if new != again {
        Some((AGAIN, "The two passwords are not the same."))
    } else {
        None
    }
}

/// Empty the dialog: the three fields, and what tells of them (the strength line gives away how
/// long and strong the new password is).
fn reset_dialog(ui: &MainWindow) {
    ui.set_password_change_busy(false);
    ui.set_password_change_error(SharedString::new());
    ui.set_password_change_error_field(0);
    ui.set_password_change_strength_level(0);
    ui.set_password_change_strength_text(SharedString::new());
    let fields = ui.global::<PasswordChangeFields>();
    fields.set_current_password(SharedString::new());
    fields.set_new_password(SharedString::new());
    fields.set_repeated(SharedString::new());
}

impl App {
    pub(super) fn open_password_change(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_screen() != Screen::Main
            || !matches!(*self.phase.borrow(), Phase::Open)
            || ui.get_editing()
            || ui.get_has_confirm()
            || ui.get_has_settings()
            || ui.get_has_shortcuts()
            || ui.get_generator().open
            || ui.get_has_password_change()
            || !self.can_ask()
        {
            return;
        }
        self.drop_move();
        self.drop_group_edit();
        self.drop_undo();
        // A copy key of the list that was waiting for a listing is not carried out behind it.
        self.list_sync.borrow_mut().drop_pending();
        reset_dialog(&ui);
        self.refresh_keyboard();
        ui.set_has_password_change(true);
    }

    /// Close the dialog because something else takes the screen: what was typed goes, and the
    /// focus is that something's to give.
    pub(super) fn close_password_change_quietly(&self, ui: &MainWindow) {
        if ui.get_has_password_change() {
            ui.set_has_password_change(false);
        }
        reset_dialog(ui);
    }

    /// Cancel or Esc. Not while the change is being made.
    pub(super) fn cancel_password_change(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_has_password_change() && !ui.get_password_change_busy() {
            self.close_password_change_quietly(&ui);
            bump_refocus(&ui);
        }
    }

    /// The new password changed: how strong it looks. Nothing of the text is kept.
    pub(super) fn password_change_edited(&self, text: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        let (level, words) = strength_of(text);
        ui.set_password_change_strength_level(level);
        ui.set_password_change_strength_text(words.as_str().into());
    }

    pub(super) fn submit_password_change(&self, current: &str, new: &str, again: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !ui.get_has_password_change() || ui.get_password_change_busy() {
            return;
        }
        if let Some((field, message)) = refusal_of(new, again) {
            refuse(&ui, field, message);
            return;
        }
        ui.set_password_change_error(SharedString::new());
        ui.set_password_change_error_field(0);
        ui.set_password_change_busy(true);
        let sent = self.worker.send(Command::ChangePassword {
            current: Zeroizing::new(current.to_owned()),
            new: Zeroizing::new(new.to_owned()),
        });
        if !sent {
            // The worker is gone: no answer will come.
            ui.set_password_change_busy(false);
            refuse(
                &ui,
                0,
                "The password could not be changed. Quit Keedex and open it again.",
            );
        }
    }

    pub(super) fn apply_password_changed(&self, ui: &MainWindow) {
        if ui.get_has_password_change() {
            self.close_password_change_quietly(ui);
            bump_refocus(ui);
        }
        self.say_password_outcome(true, outcome_line(true));
    }

    pub(super) fn apply_password_not_changed(&self, ui: &MainWindow, why: PasswordRefusal) {
        let (field, message) = match why {
            PasswordRefusal::WrongPassword => {
                (CURRENT, "Wrong current password. Try again.".into())
            }
            PasswordRefusal::Failed(message) => (0, message),
        };
        if ui.get_has_password_change() {
            ui.set_password_change_busy(false);
            refuse(ui, field, &message);
        } else {
            let line = format!("{}: {message}", outcome_line(false));
            self.say_password_outcome(false, &line);
        }
    }

    /// Say it now, or keep it while a lock or quit is on its way (the screen is about to go).
    fn say_password_outcome(&self, changed: bool, line: &str) {
        if self.closing() {
            self.editing.borrow_mut().held_password = Some(changed);
        } else {
            self.toast(line);
        }
    }
}

/// Say why in the dialog, frame the field and go there.
fn refuse(ui: &MainWindow, field: i32, message: &str) {
    ui.set_password_change_error(message.into());
    ui.set_password_change_error_field(field);
    ui.set_password_change_focus_ticket(ui.get_password_change_focus_ticket().wrapping_add(1));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_new_password_is_typed_and_typed_the_same_twice() {
        assert_eq!(refusal_of("", "").map(|r| r.0), Some(NEW));
        assert_eq!(refusal_of("", "x").map(|r| r.0), Some(NEW));
        assert_eq!(
            refusal_of("abc", "abd"),
            Some((AGAIN, "The two passwords are not the same."))
        );
        assert_eq!(refusal_of("abc", "").map(|r| r.0), Some(AGAIN));
        assert_eq!(refusal_of("abc", "abc"), None);
    }
}
