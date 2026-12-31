//! `KEEDEX_DESKTOP_SELFTEST=password-change` (on macOS it asks the Edit menu as well): the "Change
//! master password" dialog. The order of Tab, what the fields refuse to copy, the three refusals,
//! Esc, a real change, and a lock with the dialog filled in. The harness (see `tests/selftest.rs`)
//! looks at the file afterwards.
//!
//! Where the focus is cannot be read from the window: it is found by what the keys do there (a
//! typed letter lands in one field, Space presses the button that has the focus).

use super::*;
use crate::PasswordChangeFields;

/// The password the database gets: `tests/selftest.rs` opens the file with the same text.
const NEW_PASSWORD: &str = super::passwordview::STRONG;

const WRONG: &str = "Wrong current password. Try again.";
const NOTHING_NEW: &str = "Type a new password.";
const DIFFERENT: &str = "The two passwords are not the same.";

impl Runner {
    /// What is in the three fields: current, new, again.
    fn change_fields(&self) -> [String; 3] {
        let ui = self.ui();
        let fields = ui.global::<PasswordChangeFields>();
        [
            fields.get_current_password().into(),
            fields.get_new_password().into(),
            fields.get_repeated().into(),
        ]
    }

    /// The dialog is up with nothing in it and nothing said.
    pub(super) fn change_dialog_is_new(&self) -> bool {
        let ui = self.ui();
        ui.get_has_password_change()
            && !ui.get_password_change_busy()
            && !ui.get_password_change_revealed()
            && self.change_fields().iter().all(String::is_empty)
            && ui.get_password_change_error().is_empty()
            && ui.get_password_change_strength_level() == 0
    }

    /// Open the dialog anew (closing it first, if it is up), as the menu item does.
    async fn change_dialog(&self) -> bool {
        let ui = self.ui();
        if ui.get_has_password_change() {
            self.press(Key::Escape);
        }
        // The screen under it takes the focus back a moment after a dialog closes.
        sleep(Duration::from_millis(200)).await;
        self.settle().await;
        ui.invoke_menu_change_password();
        self.settle().await;
        ui.get_has_password_change()
    }

    /// Type into the three fields, from the current password, where the focus is at the start.
    async fn fill_change(&self, current: &str, new: &str, again: &str) {
        self.type_text(current);
        self.press(Key::Tab);
        self.type_text(new);
        // (The eye is between the two new fields.)
        self.press(Key::Tab);
        self.press(Key::Tab);
        self.type_text(again);
        self.settle().await;
    }

    /// Type a letter and say which field took it: 1 to 3, 0 for none. The letter is to be one
    /// that the field does not hold alone, so that replacing a selection is seen too.
    pub(super) async fn typed_into(&self, letter: &str) -> usize {
        let before = self.change_fields();
        self.type_text(letter);
        self.settle().await;
        let after = self.change_fields();
        let changed: Vec<usize> = (0..3).filter(|&i| before[i] != after[i]).collect();
        match changed[..] {
            [] => 0,
            [i] => i + 1,
            _ => usize::MAX,
        }
    }

    /// Whether the focus is on the eye: Space shows the new password, and hides it again.
    async fn on_the_eye(&self) -> bool {
        let ui = self.ui();
        let before = self.change_fields();
        key(ui.window(), " ");
        self.settle().await;
        let shown = ui.get_password_change_revealed();
        key(ui.window(), " ");
        self.settle().await;
        shown && !ui.get_password_change_revealed() && self.change_fields() == before
    }

    /// Whether Space presses a button that answers with this line.
    async fn space_says(&self, line: &str) -> bool {
        let ui = self.ui();
        key(ui.window(), " ");
        self.settle().await;
        ui.get_has_password_change() && ui.get_password_change_error() == line
    }

    /// Whether Space closes the dialog (it is on "Cancel").
    async fn space_closes(&self) -> bool {
        key(self.ui().window(), " ");
        self.settle().await;
        !self.ui().get_has_password_change()
    }

    async fn tab_order(&self) {
        self.check("the dialog opens for Tab", self.change_dialog().await);
        self.check(
            "Tab: starts in Current password",
            self.typed_into("a").await == 1,
        );
        self.press(Key::Tab);
        self.check("Tab: then New password", self.typed_into("b").await == 2);
        self.press(Key::Tab);
        self.check("Tab: then the eye", self.on_the_eye().await);
        self.press(Key::Tab);
        // (Two letters: the two new passwords differ, so that "Change" derives no key.)
        self.check(
            "Tab: then New password, again",
            self.typed_into("c").await == 3 && self.typed_into("d").await == 3,
        );
        self.press(Key::Tab);
        self.check(
            "Tab: then a button (Cancel)",
            self.typed_into("e").await == 0,
        );
        self.press(Key::Tab);
        self.check(
            "Tab: then another (Change)",
            self.typed_into("f").await == 0,
        );
        self.press(Key::Tab);
        self.check(
            "Tab: from Change back to Current password",
            self.typed_into("g").await == 1,
        );
        // Which button is which: Space on the second says, on the first closes.
        self.press(Key::Backtab);
        self.check(
            "the button before Current password is Change",
            self.space_says(DIFFERENT).await,
        );
        // (The refusal put the focus in the repeat.)
        self.press(Key::Tab);
        self.check(
            "the button after the repeat is Cancel",
            self.space_closes().await,
        );

        self.check("the dialog opens for Shift+Tab", self.change_dialog().await);
        self.press(Key::Backtab);
        self.check(
            "Shift+Tab: from Current to Change",
            self.typed_into("a").await == 0,
        );
        self.press(Key::Backtab);
        self.check("Shift+Tab: then Cancel", self.typed_into("b").await == 0);
        self.press(Key::Backtab);
        self.check(
            "Shift+Tab: then New password, again",
            self.typed_into("c").await == 3 && self.typed_into("d").await == 3,
        );
        self.press(Key::Backtab);
        self.check("Shift+Tab: then the eye", self.on_the_eye().await);
        self.press(Key::Backtab);
        self.check(
            "Shift+Tab: then New password",
            self.typed_into("e").await == 2,
        );
        self.press(Key::Backtab);
        self.check(
            "Shift+Tab: then Current password",
            self.typed_into("f").await == 1,
        );
        self.press(Key::Backtab);
        self.check(
            "Shift+Tab: and round to Change",
            self.space_says(DIFFERENT).await,
        );
        self.check("the dialog opens for Cancel", self.change_dialog().await);
        self.press(Key::Backtab);
        self.press(Key::Backtab);
        self.check("two Shift+Tab reach Cancel", self.space_closes().await);
    }

    async fn change_fields_keep_the_clipboard(&self) {
        let ui = self.ui();
        self.check(
            "the dialog opens for Copy and Cut",
            self.change_dialog().await,
        );
        self.fill_change("current-text", "new-text", "again-text")
            .await;
        let typed = self.change_fields();
        let kept = || self.change_fields() == typed;
        self.check(
            "the three fields hold what was typed",
            typed == ["current-text", "new-text", "again-text"],
        );
        // The focus is in the repeat.
        self.password_field_keeps_clipboard("masked, New password, again", kept)
            .await;
        self.press(Key::Backtab);
        self.press(Key::Backtab);
        self.password_field_keeps_clipboard("masked, New password", kept)
            .await;
        self.press(Key::Backtab);
        self.password_field_keeps_clipboard("masked, Current password", kept)
            .await;
        self.press(Key::Tab);
        self.press(Key::Tab);
        key(ui.window(), " ");
        self.settle().await;
        self.check(
            "the eye shows for the check",
            ui.get_password_change_revealed(),
        );
        self.press(Key::Tab);
        self.password_field_keeps_clipboard("shown, New password, again", kept)
            .await;
        self.press(Key::Backtab);
        self.press(Key::Backtab);
        self.password_field_keeps_clipboard("shown, New password", kept)
            .await;
        self.press(Key::Backtab);
        self.password_field_keeps_clipboard("shown, Current password", kept)
            .await;
    }

    pub(super) async fn password_change_scenario(self: &Rc<Self>) {
        let ui = self.ui();
        let old = self.plan.password.clone();
        self.check("unlocks", self.open_database().await);
        let entries = self.app.rows().len();

        // ---- the dialog ------------------------------------------------------------------------
        self.check("the dialog opens", self.change_dialog().await);
        self.check(
            "it opens with three empty fields, no error and no strength line",
            self.change_dialog_is_new(),
        );
        self.check(
            "the file it names is the open one",
            self.app
                .current_path()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .is_some_and(|name| ui.get_file_name() == name.as_str()),
        );
        self.check(
            "the focus is in Current password",
            self.typed_into("a").await == 1,
        );
        self.snap("80-change-password-empty").await;

        self.tab_order().await;

        // ---- the strength line and the eye -----------------------------------------------------
        self.check("the dialog opens for the eye", self.change_dialog().await);
        self.type_text("abc");
        self.press(Key::Tab);
        self.type_text(NEW_PASSWORD);
        self.settle().await;
        self.check(
            "typing a new password shows the strength line",
            ui.get_password_change_strength_level() == 4
                && !ui.get_password_change_strength_text().is_empty(),
        );
        self.press(Key::Tab);
        key(ui.window(), " ");
        self.settle().await;
        self.check(
            "the eye shows the new password",
            ui.get_password_change_revealed(),
        );
        self.snap("81-change-password-revealed").await;
        key(ui.window(), " ");
        self.settle().await;
        self.check(
            "and hides it again, the text as it was",
            !ui.get_password_change_revealed() && self.change_fields() == ["abc", NEW_PASSWORD, ""],
        );

        self.change_fields_keep_the_clipboard().await;

        // ---- the refusals ----------------------------------------------------------------------
        self.check(
            "the dialog opens for an empty new one",
            self.change_dialog().await,
        );
        self.type_text("abc");
        self.press(Key::Return);
        self.settle().await;
        self.check(
            "Enter with no new password says so and keeps the text",
            ui.get_has_password_change()
                && ui.get_password_change_error() == NOTHING_NEW
                && self.change_fields() == ["abc", "", ""],
        );
        self.check("and goes to New password", self.typed_into("n").await == 2);
        self.press(Key::Tab);
        self.press(Key::Tab);
        self.type_text("m");
        self.press(Key::Return);
        self.settle().await;
        self.check(
            "two different new passwords are refused and the text is kept",
            ui.get_has_password_change()
                && ui.get_password_change_error() == DIFFERENT
                && self.change_fields() == ["abc", "n", "m"],
        );
        self.snap("82-change-password-differ").await;

        self.check(
            "the dialog opens for a wrong one",
            self.change_dialog().await,
        );
        self.fill_change("not-the-password", NEW_PASSWORD, NEW_PASSWORD)
            .await;
        self.press(Key::Return);
        let answered = self
            .until(Duration::from_secs(60) + slack(), || {
                !ui.get_password_change_busy() && !ui.get_password_change_error().is_empty()
            })
            .await;
        self.settle().await;
        self.check(
            "a wrong current password is refused and the text is kept",
            answered
                && ui.get_has_password_change()
                && ui.get_password_change_error() == WRONG
                && self.change_fields() == ["not-the-password", NEW_PASSWORD, NEW_PASSWORD],
        );
        self.snap("83-change-password-wrong").await;
        self.check(
            "the focus is in Current password, its text selected",
            self.typed_into("z").await == 1 && self.change_fields()[0] == "z",
        );

        // ---- Esc -------------------------------------------------------------------------------
        self.press(Key::Escape);
        self.settle().await;
        self.check(
            "Esc closes the dialog and empties the fields",
            !ui.get_has_password_change() && self.change_fields().iter().all(String::is_empty),
        );
        ui.invoke_menu_change_password();
        self.settle().await;
        self.check("opened again, it is as new", self.change_dialog_is_new());

        // ---- the change ------------------------------------------------------------------------
        self.fill_change(&old, NEW_PASSWORD, NEW_PASSWORD).await;
        self.press(Key::Return);
        let closed = self
            .until(Duration::from_secs(60) + slack(), || {
                !ui.get_has_password_change()
            })
            .await;
        self.check("the change is made and the dialog closes", closed);
        self.check(
            "the notice says so",
            ui.get_toast() == "Master password changed",
        );
        self.settle().await;
        self.check(
            "the database is still open",
            ui.get_screen() == Screen::Main && self.app.rows().len() == entries,
        );

        // ---- a lock with the dialog filled in --------------------------------------------------
        self.check("the dialog opens for the lock", self.change_dialog().await);
        self.fill_change("one", "two", "three").await;
        self.check(
            "the three fields are filled before the lock",
            self.change_fields() == ["one", "two", "three"],
        );
        self.forget_seen();
        self.chord("l");
        let locked = self.locks_within(Duration::from_secs(5)).await;
        self.settle().await;
        self.check(
            "Cmd+L locks from the dialog",
            locked.is_some() && ui.get_screen() == Screen::Unlock,
        );
        self.check(
            "the dialog is gone and its fields are empty",
            !ui.get_has_password_change() && self.change_fields().iter().all(String::is_empty),
        );
        self.check(
            "the compact window is back",
            self.window_is(window_mode::compact_size(&ui)).await,
        );
        self.settle().await;
        self.forget_seen();
        self.type_text(NEW_PASSWORD);
        self.press(Key::Return);
        let opened = self
            .observed_must(Duration::from_secs(60), |o| {
                matches!(o, Observed::Unlocked { .. }).then_some(())
            })
            .await;
        self.settle().await;
        self.check(
            "the new password unlocks",
            opened.is_some() && ui.get_screen() == Screen::Main,
        );
    }
}
