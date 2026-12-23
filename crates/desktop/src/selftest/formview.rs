//! The edit form as pictures (`KEEDEX_DESKTOP_SELFTEST=formview`, with the database that
//! `examples/make_mockup_vault.rs` makes with `form`): every state of the mockup's screens 4, 10,
//! 12i, 12j and 15b, with the mockup's own data, so that the pictures can be laid over the
//! mockup's and measured. The window is 860 pt wide (the entry pane, 636 pt, is the width the
//! mockup's pictures of the form are drawn at); the states of screens 4 and 10 are shown in a
//! window tall enough for the whole form, the mockup draws those with Save and Cancel under the
//! last row, the app keeps them in the bar at the bottom of the window (screen 15b).

use super::*;
use crate::worker::Stale;

impl Runner {
    async fn form_at(&self, width: f64, height: f64) {
        self.ui()
            .window()
            .set_size(slint::LogicalSize::new(width as f32, height as f32));
        self.check(
            &format!("the main window is {width} x {height}"),
            self.window_is((width, height)).await,
        );
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
    }

    /// The form as it is: a new entry has the title focused, editing an entry has nothing
    /// focused, as the mockup's pictures show.
    async fn form_snap(&self, name: &str) {
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        self.snap(name).await;
    }

    async fn form_open(&self, title: &str) -> bool {
        let found = self.select_title(title).await;
        sleep(Duration::from_millis(300)).await;
        found && self.open_edit().await
    }

    async fn form_close(&self) {
        let ui = self.ui();
        // Whatever was changed is thrown away: Esc, and "Discard" if it asks.
        for _ in 0..3 {
            if !ui.get_editing() {
                break;
            }
            if ui.get_has_confirm() {
                ui.invoke_confirm_answer(1);
            } else {
                self.press(Key::Escape);
            }
            self.settle().await;
            sleep(Duration::from_millis(300)).await;
        }
        self.check("the form is closed", !ui.get_editing());
    }

    async fn form_reveal_password(&self) {
        self.ui().invoke_form_toggle_reveal(1);
        let got = self
            .until(Duration::from_secs(5), || self.form().password_loaded)
            .await;
        self.check("the password was fetched to be shown", got);
        self.settle().await;
    }

    pub(super) async fn formview_scenario(self: &Rc<Self>) {
        let ui = self.ui();
        let opened = self.unlock_now().await;
        self.check("unlocks", opened);
        self.lists().await;
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        self.form_at(860.0, 520.0).await;

        // 15b: the form in the window at its minimum size.
        self.check(
            "opens the Production database",
            self.form_open("Production database").await,
        );
        self.form_snap("60-form-15b-minimum-size").await;
        // Nothing is focused when an entry's form opens: a letter typed goes nowhere.
        self.type_text("Q");
        self.settle().await;
        self.check(
            "nothing is focused when an entry's form opens",
            ui.get_editing() && ui.get_form().title == "Production database",
        );
        // Tab goes to the title first.
        self.press(Key::Tab);
        self.form_snap("60-form-15b-minimum-size-focus").await;
        self.type_text("Z");
        self.settle().await;
        self.check(
            "Tab goes to the title",
            ui.get_form().title.contains('Z') && ui.get_form().username == "admin",
        );
        self.form_close().await;

        // 4 and 10d: the whole form of the Production database, in a window that holds it.
        self.form_at(860.0, 660.0).await;
        self.check(
            "opens it again",
            self.form_open("Production database").await,
        );
        // A stored password that is still masked and not in the window: the line says the level
        // only (the worker does not send the length).
        self.check(
            "a masked stored password has its level only on the strength line",
            ui.get_form().strength_level == 4 && ui.get_form().strength_text == "Strong",
        );
        self.form_reveal_password().await;
        self.check(
            "a password that is in the window has its length on the strength line too",
            ui.get_form().strength_text.ends_with(" characters")
                && ui.get_form().strength_text.starts_with("Strong · "),
        );
        self.form_snap("61-form-4-password-shown").await;
        ui.invoke_form_toggle_reveal(1);
        self.settle().await;
        self.check(
            "masked again, the line is the level only again",
            ui.get_form().strength_text == "Strong",
        );
        self.form_snap("61-form-4-password-masked").await;
        self.form_close().await;

        // 10a: a new entry, in the group that is open.
        self.click_side("Servers").await;
        self.check("Cmd+N opens a new form", self.open_new().await);
        self.form_snap("62-form-10a-new").await;
        // A new entry has the title focused: a letter typed lands in it.
        self.type_text("Q");
        self.settle().await;
        self.check(
            "a new entry has the title focused",
            ui.get_form().title == "Q",
        );
        self.set_form(|d| d.title = "".into());
        // A password typed into the new entry, masked.
        self.set_form(|d| d.password = "k9#Tq2-mWz8!rLw4@Yc7".into());
        self.settle().await;
        self.form_snap("62-form-10a-new-typed-password").await;
        self.form_close().await;
        self.click_side("All entries").await;

        // 10b: the generator's dialog over the form.
        self.form_at(860.0, 600.0).await;
        self.check(
            "opens it for the generator",
            self.form_open("Production database").await,
        );
        ui.invoke_generator_open(0);
        self.settle().await;
        // The mockup shows the look-alike pill off (the app has it on until it is told otherwise).
        ui.invoke_generator_changed(7);
        self.settle().await;
        self.form_snap("63-form-10b-generator").await;
        ui.invoke_generator_accept();
        self.settle().await;
        self.form_snap("63-form-10b-accept").await;
        self.form_close().await;

        // 10c and 10c': the one-time code row in its states.
        self.form_at(860.0, 700.0).await;
        self.check(
            "opens it for the code",
            self.form_open("Production database").await,
        );
        self.forget_seen();
        let ticked = self
            .saw(Duration::from_secs(5), |o| matches!(o, Observed::FormCode))
            .await;
        self.check("the code in the form keeps being refreshed", ticked);
        self.check(
            "the row shows the entry's code",
            self.ui().get_form_code_text().len() == 7,
        );
        self.form_snap("64-form-10cr-set-up").await;
        // The sidebar can be clicked while the form is open: a group that does not hold the
        // entry takes the entry pane away (and its code timer), and the form's code must go on
        // being refreshed, never frozen.
        self.check(
            "clicks another group while the form is open",
            self.click_side("Personal").await && ui.get_editing(),
        );
        self.check(
            "the entry pane is gone, the form stays",
            !ui.get_has_detail() && ui.get_editing(),
        );
        self.forget_seen();
        let ticked = self
            .saw(Duration::from_secs(5), |o| matches!(o, Observed::FormCode))
            .await;
        self.check(
            "the form's code is still refreshed with the entry pane gone",
            ticked && ui.get_form_code_text().len() == 7,
        );
        self.forget_seen();
        let again = self
            .saw(Duration::from_secs(5), |o| matches!(o, Observed::FormCode))
            .await;
        self.check(
            "and again a second later (it is not a frozen code)",
            again && ui.get_form_code_text().len() == 7,
        );
        self.click_side("All entries").await;
        ui.invoke_form_otp_action(2);
        self.settle().await;
        self.form_snap("64-form-10cr-will-be-removed").await;
        ui.invoke_form_otp_action(3);
        ui.invoke_form_otp_action(1);
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        // The secret's field has the focus as soon as it is there: a letter typed lands in it.
        self.type_text("Z");
        self.settle().await;
        self.check(
            "the secret's field has the focus as soon as it is there",
            ui.get_form().otp_text == "Z",
        );
        self.set_form(|d| d.otp_text = "".into());
        self.settle().await;
        self.form_snap("64-form-10c-setting-up").await;
        // A secret typed into the code's field is masked like a password.
        self.set_form(|d| d.otp_text = "JBSWY3DPEHPK3PXP".into());
        self.settle().await;
        self.form_snap("64-form-10c-secret-typed").await;
        self.form_close().await;

        // 10d: custom fields, attachments, tags.
        self.form_at(860.0, 1020.0).await;
        self.check(
            "opens it for the fields",
            self.form_open("Production database").await,
        );
        let attach = self.dir_of_database().join("id_ed25519.pub");
        std::fs::write(&attach, [b'k'; 600]).expect("a file to attach");
        self.app.attachment_chosen(attach);
        self.check(
            "the chosen file is listed",
            self.until(Duration::from_secs(5), || {
                self.form().attachments.row_count() == 3
            })
            .await,
        );
        // The attachment the mockup has marked for removal.
        if let Some(at) = self
            .form()
            .attachments
            .iter()
            .position(|a| a.name == "old-notes.txt")
        {
            ui.invoke_form_attachment_action(at as i32);
        }
        self.settle().await;
        self.form_snap("65-form-10d-fields-and-files").await;
        // A protected field's value typed in is masked like a password.
        self.set_form(|d| {
            if let Some(mut f) = d.fields.row_data(0) {
                f.value = "k9#Tq2-mWz8!rLw4@Yc7".into();
                f.loaded = true;
                f.shown = false;
                d.fields.set_row_data(0, f);
            }
        });
        self.settle().await;
        self.form_snap("65-form-10d-protected-typed").await;

        // 10e: the vault's refusal at its field.
        ui.invoke_form_add_field();
        self.set_form(|d| {
            let last = d.fields.row_count() - 1;
            if let Some(mut f) = d.fields.row_data(last) {
                f.name = "Password".into();
                f.value = "Letmein".into();
                d.fields.set_row_data(last, f);
            }
        });
        self.forget_seen();
        self.chord("s");
        let rejected = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::EntryRejected)
            })
            .await;
        self.settle().await;
        self.check(
            "the vault refuses the field name",
            rejected && ui.get_editing(),
        );
        self.form_snap("66-form-10e-error-at-field").await;
        self.form_close().await;

        // 10f: the group picker, open, with the keyboard on Globex and a check on Clients.
        self.form_at(860.0, 600.0).await;
        self.check(
            "opens it for the groups",
            self.form_open("Production database").await,
        );
        let clients = self
            .form()
            .group_names
            .iter()
            .position(|g| g == "Clients")
            .unwrap_or(0) as i32;
        self.set_form(|d| d.group_index = clients);
        self.settle().await;
        // Nothing is focused when an entry's form opens: Tab goes to the title, the next one to
        // the group.
        self.press(Key::Tab);
        self.press(Key::Tab);
        self.type_text(" ");
        // Down to Globex scrolls the list by a row, as in the mockup.
        self.press(Key::DownArrow);
        self.press(Key::DownArrow);
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        self.form_snap("67-form-10f-group-picker").await;
        self.press(Key::Escape);
        self.settle().await;
        self.form_close().await;

        // The toast over the form (screens 12g, 12h): a long one, in the smallest window.
        self.form_at(860.0, 520.0).await;
        self.check(
            "opens it for a toast",
            self.form_open("Production database").await,
        );
        ui.set_toast("Could not clear the clipboard. Copy something else to replace it.".into());
        self.settle().await;
        self.form_snap("68-form-toast-long").await;
        ui.set_toast("Finish editing this entry first.".into());
        self.settle().await;
        self.form_snap("68-form-toast-short").await;
        ui.set_toast("".into());
        self.form_close().await;

        // 12i: changed by another program while the form is open.
        self.check(
            "opens it for the question",
            self.form_open("Production database").await,
        );
        self.set_form(|d| d.title = "Production database (typed)".into());
        ui.invoke_form_typed(1);
        self.other_program_renames("Production database", "Production database (theirs)");
        self.forget_seen();
        self.app.check_file();
        let told = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::FormStale(Stale::Changed { .. }))
            })
            .await;
        self.check(
            "the form says the entry was changed",
            told && ui.get_form().stale_choice,
        );
        self.settle().await;
        self.form_snap("69-form-12i-changed").await;
        // "Discard my changes" starts the form again from the entry as it is now.
        self.forget_seen();
        ui.invoke_form_stale_answer(2);
        self.saw(Duration::from_secs(10), |o| {
            matches!(o, Observed::FormOpened)
        })
        .await;
        self.settle().await;
        self.form_close().await;

        // 12j: deleted by another program.
        self.lists().await;
        self.check(
            "opens it once more",
            self.form_open("Production database (theirs)").await,
        );
        self.set_form(|d| d.title = "Production database (typed)".into());
        ui.invoke_form_typed(1);
        self.other_program(|other| {
            let id = other
                .entries(vault::Filter::All)
                .into_iter()
                .find(|e| e.title == "Production database (theirs)")
                .expect("the entry is there")
                .id;
            other
                .delete_entry_permanently(id)
                .expect("the entry is deleted");
        });
        self.forget_seen();
        self.app.check_file();
        let told = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::FormStale(Stale::Deleted))
            })
            .await;
        self.check(
            "the form says the entry was deleted",
            told && !ui.get_form().stale_choice,
        );
        self.settle().await;
        self.form_snap("69-form-12j-deleted").await;
        ui.invoke_form_stale_answer(2);
        self.settle().await;
        self.check("Discard closes the form", !ui.get_editing());
    }
}
