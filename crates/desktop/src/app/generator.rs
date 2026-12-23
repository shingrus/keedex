//! The password generator of the main screen: the dice button and the dialog it opens (the
//! `GeneratorDialog` of `overlays.slint`), which belong to no entry. The dialog's body is the
//! entry form's `GeneratorPanel`, but its settings and what it shows are its own. The settings
//! last while the app runs and are not written anywhere; the preview is a password, so it is
//! emptied when the dialog closes. It closes when its owner says so, on a lock or quit, when a
//! question is asked or the settings open, and when the window's secrets are masked.

use super::editing::{bump_refocus, preview_of};
use super::*;
use crate::GeneratorData;
use crate::form::GeneratorSettings;

/// The window's dialog, open, for these settings.
fn generator_data(settings: &GeneratorSettings) -> GeneratorData {
    let (preview, info) = preview_of(settings);
    GeneratorData {
        open: true,
        length: settings.length as i32,
        lower: settings.lowercase,
        upper: settings.uppercase,
        digits: settings.digits,
        symbols: settings.symbols,
        avoid: settings.avoid_look_alikes,
        preview,
        info,
    }
}

impl App {
    /// The dice: the dialog opens with a new preview. Not over the settings or a question.
    pub(super) fn generator_open(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if matches!(*self.phase.borrow(), Phase::Open)
            && !ui.get_generator().open
            && !ui.get_has_settings()
            && !ui.get_has_confirm()
        {
            ui.set_generator(generator_data(&self.main_generator.borrow()));
            // A copy key of the list that was waiting for a listing is not carried out behind it.
            self.list_sync.borrow_mut().drop_pending();
        }
    }

    /// A control of the dialog (see `GeneratorSettings::change`): a new preview follows.
    pub(super) fn generator_changed(&self, what: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !ui.get_generator().open {
            return;
        }
        self.main_generator.borrow_mut().change(what);
        ui.set_generator(generator_data(&self.main_generator.borrow()));
    }

    /// "Copy": the password shown goes to the clipboard as a copied password does, and the dialog
    /// closes.
    pub(super) fn generator_copy(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let shown = ui.get_generator().preview;
        if shown.is_empty() {
            return;
        }
        // A copy key of the list that was waiting for a listing must not replace this copy.
        self.list_sync.borrow_mut().drop_pending();
        self.worker
            .send(Command::CopyGenerated(vault::Secret::from(shown.as_str())));
        self.generator_close();
    }

    /// The person closed the dialog: the keys go back to the screen.
    pub(super) fn generator_close(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_generator().open {
            self.shut_main_generator(&ui);
            bump_refocus(&ui);
        }
    }

    /// The dialog is gone, and with it the password it was showing. The focus is left alone: a
    /// question or another screen may be on its way.
    pub(super) fn shut_main_generator(&self, ui: &MainWindow) {
        ui.set_generator(GeneratorData::default());
    }
}
