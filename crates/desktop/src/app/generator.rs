//! The password generator: one dialog (the `GeneratorDialog` of `overlays.slint`) for the
//! sidebar's dice, which belongs to no entry and copies, and for the dice of the entry form's
//! password and custom fields, which puts the password in that field. One set of settings for all
//! of them; they last while the app runs and are not written anywhere. The preview is a password,
//! so it is emptied when the dialog closes. It closes when its owner says so, on a lock or quit,
//! when a question is asked or the settings open, when the window's secrets are masked, and when
//! the form it was opened from goes.

use super::editing::{bump_refocus, preview_of};
use super::*;
use crate::GeneratorData;
use crate::form::GeneratorSettings;

/// The dialog's `target` for the sidebar's dice. 0 is the form's password, 1 + n its field n.
const SIDEBAR: i32 = -1;

/// The window's dialog, open, for these settings.
fn generator_data(settings: &GeneratorSettings, target: i32) -> GeneratorData {
    let (preview, strength_level, info) = preview_of(settings);
    GeneratorData {
        open: true,
        target,
        length: settings.length as i32,
        min_length: GeneratorSettings::MIN_LENGTH as i32,
        max_length: GeneratorSettings::MAX_LENGTH as i32,
        lower: settings.lowercase,
        upper: settings.uppercase,
        digits: settings.digits,
        symbols: settings.symbols,
        avoid: settings.avoid_look_alikes,
        preview,
        info,
        strength_level,
    }
}

impl App {
    /// A dice: the dialog opens with a new preview. Not over the settings or a question, and a
    /// form's dice only while its form takes edits.
    pub(super) fn generator_open(&self, target: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let for_form = target != SIDEBAR;
        if !matches!(*self.phase.borrow(), Phase::Open)
            || ui.get_generator().open
            || ui.get_has_settings()
            || ui.get_has_shortcuts()
            || ui.get_has_confirm()
            || ui.get_has_password_change()
            || (for_form && (!self.form_is_open() || ui.get_form_busy()))
        {
            return;
        }
        self.drop_group_edit();
        self.drop_undo();
        ui.set_generator(generator_data(&self.generator_settings.borrow(), target));
        // A copy key of the list that was waiting for a listing is not carried out behind it.
        self.list_sync.borrow_mut().drop_pending();
    }

    /// A control of the dialog (see `GeneratorSettings::change`): a new preview follows.
    pub(super) fn generator_changed(&self, what: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let shown = ui.get_generator();
        if !shown.open {
            return;
        }
        self.generator_settings.borrow_mut().change(what);
        ui.set_generator(generator_data(
            &self.generator_settings.borrow(),
            shown.target,
        ));
    }

    /// The dialog's slider: a new preview follows when the length changed.
    pub(super) fn generator_length(&self, length: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let shown = ui.get_generator();
        if !shown.open || !self.generator_settings.borrow_mut().set_length(length) {
            return;
        }
        ui.set_generator(generator_data(
            &self.generator_settings.borrow(),
            shown.target,
        ));
    }

    /// The primary button: the password shown goes to the clipboard as a copied password does
    /// ("Copy"), or into the form's field it was opened from ("Accept"), and the dialog closes.
    pub(super) fn generator_accept(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let shown = ui.get_generator();
        if !shown.open || shown.preview.is_empty() {
            return;
        }
        if shown.target == SIDEBAR {
            // A copy key of the list that was waiting for a listing must not replace this copy.
            self.list_sync.borrow_mut().drop_pending();
            self.worker.send(Command::CopyGenerated(vault::Secret::from(
                shown.preview.as_str(),
            )));
        } else if self.form_is_open() {
            self.use_generated(&ui, shown.target, &shown.preview);
        }
        self.generator_close();
    }

    /// The person closed the dialog: the keys go back to the screen, or to the field of the form's
    /// dice that opened it. Only this sets the window's `refocus-target`.
    pub(super) fn generator_close(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let shown = ui.get_generator();
        if shown.open {
            self.shut_generator(&ui);
            // After `shut_generator`, which clears it.
            if shown.target != SIDEBAR {
                ui.set_refocus_target(shown.target);
            }
            bump_refocus(&ui);
        }
    }

    /// The dialog is gone, and with it the password it was showing. The focus is left alone: a
    /// question or another screen may be on its way.
    pub(super) fn shut_generator(&self, ui: &MainWindow) {
        ui.set_generator(GeneratorData::default());
        ui.set_refocus_target(-1);
    }

    /// The form is going: a generator opened from one of its fields has nowhere to put its
    /// password.
    pub(super) fn shut_form_generator(&self, ui: &MainWindow) {
        if ui.get_generator().target != SIDEBAR {
            self.shut_generator(ui);
        }
    }
}
