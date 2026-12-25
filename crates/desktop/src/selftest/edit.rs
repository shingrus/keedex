//! The editing scenario (`KEEDEX_DESKTOP_SELFTEST=edit`): makes an entry with the form, edits it,
//! deletes and restores, and goes through every way saving can fail. The file that is left is
//! looked at from outside (see `tests/selftest.rs`): with a fresh vault, and with KeePassXC.
//!
//! Text is typed with real key events where the focus decides where it goes (the title); the other
//! fields are set the way typing sets them (the property, and then the callback that typing calls),
//! because the order of Tab stops is the form's own business and is looked at separately.

use super::*;
use crate::FormData;

const LONG: &str = "A very long title that goes on and on, to see how the form and the list deal \
    with a value that does not fit in one line of the window, whatever size the window has";

impl Runner {
    pub(super) async fn until(&self, limit: Duration, ok: impl Fn() -> bool) -> bool {
        let started = Instant::now();
        while !ok() {
            if started.elapsed() > limit {
                return false;
            }
            sleep(Duration::from_millis(10)).await;
        }
        true
    }

    pub(super) fn forget_seen(&self) {
        self.seen.borrow_mut().clear();
    }

    pub(super) async fn saw(&self, limit: Duration, wanted: fn(&Observed) -> bool) -> bool {
        self.observed_must(limit, |o| wanted(o).then_some(()))
            .await
            .is_some()
    }

    fn titles(&self) -> Vec<String> {
        self.ui()
            .get_entries()
            .iter()
            .map(|r| r.title.to_string())
            .collect()
    }

    /// Search for a title and select the first row.
    pub(super) async fn select_title(&self, query: &str) -> bool {
        let ui = self.ui();
        self.forget_seen();
        ui.invoke_query_edited(query.into());
        self.lists().await;
        // The row with exactly this title if there is one, else the first that has it in it.
        let titles = self.titles();
        let row = titles
            .iter()
            .position(|t| t == query)
            .or_else(|| titles.iter().position(|t| t.contains(query)));
        let found = row.is_some();
        if let Some(row) = row {
            ui.set_current_row(row as i32);
            ui.invoke_row_selected(row as i32);
            let _ = self
                .observed(Duration::from_secs(5), |o| {
                    matches!(o, Observed::Detailed).then_some(())
                })
                .await;
        }
        self.settle().await;
        found
    }

    pub(super) fn form(&self) -> FormData {
        self.ui().get_form()
    }

    pub(super) fn set_form(&self, change: impl FnOnce(&mut FormData)) {
        self.app.test_edit_form(change);
    }

    /// Everything the form window holds that could be a secret or a value, as one string.
    fn form_dump(&self) -> String {
        let d = self.form();
        let mut all = vec![
            d.title.to_string(),
            d.username.to_string(),
            d.password.to_string(),
            d.url.to_string(),
            d.notes.to_string(),
            d.otp_text.to_string(),
            d.tag_draft.to_string(),
        ];
        all.extend(d.tags.iter().map(|t| t.to_string()));
        all.extend(d.groups.iter().map(|t| t.to_string()));
        for f in d.fields.iter() {
            all.push(f.name.to_string());
            all.push(f.value.to_string());
        }
        for a in d.attachments.iter() {
            all.push(a.name.to_string());
            all.push(a.source.to_string());
        }
        all.join("\u{1}")
    }

    pub(super) fn form_is_empty(&self) -> bool {
        let d = self.form();
        self.form_dump().chars().all(|c| c == '\u{1}')
            && d.fields.row_count() == 0
            && d.attachments.row_count() == 0
            && d.tags.row_count() == 0
            && !d.password_loaded
            && !d.password_stored
    }

    /// Open the form for a new entry with Cmd+N and wait for it.
    pub(super) async fn open_new(&self) -> bool {
        self.forget_seen();
        self.chord("n");
        let opened = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::FormOpened)
            })
            .await;
        self.settle().await;
        opened && self.ui().get_editing()
    }

    /// Open the form for the entry that is shown with Cmd+E.
    pub(super) async fn open_edit(&self) -> bool {
        self.forget_seen();
        self.chord("e");
        let opened = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::FormOpened)
            })
            .await;
        self.settle().await;
        opened && self.ui().get_editing()
    }

    /// Cmd+S, and wait for the answer and for the save to the file.
    async fn save_form(&self) -> bool {
        self.forget_seen();
        self.chord("s");
        let taken = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::EntrySaved)
            })
            .await;
        let saved = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Saved))
            .await;
        self.settle().await;
        taken && saved
    }

    pub(super) fn dir_of_database(&self) -> std::path::PathBuf {
        self.app
            .current_path()
            .and_then(|p| p.parent().map(Into::into))
            .expect("the database has a folder")
    }

    fn make_read_only(&self, on: bool) {
        set_writable(&self.dir_of_database(), !on);
    }

    /// Another program changes the file: a second vault (opened with `password`) is changed by
    /// `change` and saves. A save of that vault merges nothing: it is the one that was last.
    pub(super) fn other_program_with(
        &self,
        password: &str,
        change: impl FnOnce(&mut vault::Vault),
    ) {
        let path = self.app.current_path().expect("a database is open");
        let mut other = vault::Vault::open(&path, &vault::Credentials::password(password))
            .expect("the file opens in the test");
        change(&mut other);
        other.save().expect("the other program saves");
    }

    pub(super) fn other_program(&self, change: impl FnOnce(&mut vault::Vault)) {
        self.other_program_with(self.plan.password.as_str(), change);
    }

    pub(super) fn other_program_adds(&self, title: &str) {
        self.other_program(|other| {
            let root = other.groups().root.id;
            other
                .add_entry(root, vault::NewEntry::new(title))
                .expect("the entry is added");
        });
    }

    pub(super) fn other_program_renames(&self, from: &str, to: &str) {
        self.other_program(|other| {
            let id = other
                .entries(vault::Filter::All)
                .into_iter()
                .find(|e| e.title == from)
                .expect("the entry is there")
                .id;
            other
                .update_entry(id, vault::EntryChanges::new().with_title(to))
                .expect("the entry is renamed");
        });
    }

    /// The file as it is now, read by a vault of its own.
    pub(super) fn file_now(&self) -> vault::Vault {
        let path = self.app.current_path().expect("a database is open");
        vault::Vault::open(
            &path,
            &vault::Credentials::password(self.plan.password.as_str()),
        )
        .expect("the file opens in the test")
    }

    pub(super) async fn edit_scenario(self: &Rc<Self>) {
        let ui = self.ui();
        if !self.unlock_now().await {
            return self.fail("unlocks");
        }
        self.lists().await;
        self.settle().await;
        self.snap("30-browser-with-new-button").await;

        // ---- a new entry, made in the form -------------------------------------------------
        self.check(
            "Cmd+N opens the form for a new entry",
            self.open_new().await,
        );
        self.check(
            "the form starts with a generated password (masked), no code, and an empty title",
            self.form().title.is_empty()
                && self.form().password_loaded
                && !self.form().password_shown
                && self.form().password.chars().count() == 20
                && self.form().otp_state == 0
                && self.form().is_new,
        );
        self.snap("31-form-new-empty").await;
        // Nothing was touched: Esc closes it without asking.
        self.press(Key::Escape);
        self.settle().await;
        self.check(
            "Esc on a new form that was not touched closes it without a question",
            !ui.get_has_confirm() && !ui.get_editing() && self.form_is_empty(),
        );
        self.check("Cmd+N opens it again", self.open_new().await);
        // The keys go where the focus is: the title.
        self.type_text("Router login");
        self.check(
            "typing goes into the title",
            self.form().title == "Router login",
        );
        self.check(
            "Esc with the title changed asks before it throws it away",
            {
                self.press(Key::Escape);
                self.settle().await;
                ui.get_has_confirm() && ui.get_editing()
            },
        );
        self.snap("32-confirm-discard-changes").await;
        ui.invoke_confirm_answer(0);
        self.settle().await;
        self.check(
            "Keep editing keeps the form and its text",
            !ui.get_has_confirm() && ui.get_editing() && self.form().title == "Router login",
        );
        self.type_text(" ");
        self.press(Key::Backspace);
        let work = self
            .form()
            .groups
            .iter()
            .position(|g| g.trim() == "Work")
            .unwrap_or(0) as i32;
        self.set_form(|d| {
            d.username = "admin".into();
            d.url = "https://router.local/admin".into();
            d.notes = "first line\nsecond line".into();
            d.group_index = work;
        });
        ui.invoke_form_typed(2);
        ui.invoke_form_add_tag("home".into());
        ui.invoke_form_add_tag("  network ".into());
        ui.invoke_form_add_tag("HOME".into());
        self.check(
            "tags are added trimmed and once",
            self.form()
                .tags
                .iter()
                .map(|t| t.to_string())
                .collect::<Vec<_>>()
                == ["home", "network"],
        );
        // The generator's dialog, from the password's dice: open it, change it, accept what it
        // shows.
        ui.invoke_generator_open(0);
        self.settle().await;
        let preview = ui.get_generator().preview.to_string();
        self.check(
            "the generator shows a password of the default length, and says how strong it is",
            ui.get_generator().open
                && preview.chars().count() == 20
                && ui.get_generator().info.starts_with("Strong"),
        );
        ui.invoke_generator_length(22);
        ui.invoke_generator_changed(7);
        self.check(
            "the generator follows its settings",
            ui.get_generator().length == 22
                && !ui.get_generator().avoid
                && ui.get_generator().strength_level == 4
                && ui.get_generator().preview.chars().count() == 22,
        );
        self.snap("33-form-generator-open").await;
        // All four kinds off: the vault's words, no password.
        for what in [3, 4, 5, 6] {
            ui.invoke_generator_changed(what);
        }
        self.check(
            "with no kind of character the vault's message is shown and there is no preview",
            ui.get_generator().preview.is_empty()
                && ui.get_generator().strength_level == 0
                && !ui.get_generator().info.is_empty(),
        );
        for what in [3, 4, 5, 6] {
            ui.invoke_generator_changed(what);
        }
        ui.invoke_generator_length(20);
        ui.invoke_generator_accept();
        self.settle().await;
        let generated = self.form().password.to_string();
        self.check(
            "accepting the generated password puts it in the field, shown, with its strength",
            generated.chars().count() == 20
                && self.form().password_loaded
                && self.form().password_shown
                && !ui.get_generator().open
                && ui.get_generator().preview.is_empty()
                && self.form().strength_text.starts_with("Strong"),
        );
        // A custom field, protected, and a one-time code.
        ui.invoke_form_add_field();
        self.set_form(|d| {
            if let Some(mut f) = d.fields.row_data(0) {
                f.name = "Serial".into();
                f.value = "SN-001".into();
                f.protected = true;
                d.fields.set_row_data(0, f);
            }
        });
        ui.invoke_form_field_edited(0, "SN-001".into());
        ui.invoke_form_add_field();
        self.set_form(|d| {
            if let Some(mut f) = d.fields.row_data(1) {
                f.name = "Spare".into();
                f.value = "to be removed".into();
                d.fields.set_row_data(1, f);
            }
        });
        // The generator from a custom field's dice: Accept fills that value.
        ui.invoke_generator_open(1);
        let offered = ui.get_generator().preview.to_string();
        self.check(
            "the dice of a protected field opens the generator for it",
            ui.get_generator().open && ui.get_generator().target == 1 && !offered.is_empty(),
        );
        ui.invoke_generator_accept();
        self.check(
            "Accept puts the preview in that field's value, shown",
            !ui.get_generator().open
                && self
                    .form()
                    .fields
                    .row_data(0)
                    .is_some_and(|f| f.value == offered.as_str() && f.loaded && f.shown),
        );
        // Masked again, with the value the rest of the scenario expects.
        ui.invoke_form_toggle_reveal(100);
        self.set_form(|d| {
            if let Some(mut f) = d.fields.row_data(0) {
                f.value = "SN-001".into();
                d.fields.set_row_data(0, f);
            }
        });
        ui.invoke_generator_open(1);
        ui.invoke_generator_close();
        self.check(
            "closing the generator without Accept changes nothing",
            !ui.get_generator().open
                && ui.get_generator().preview.is_empty()
                && self
                    .form()
                    .fields
                    .row_data(0)
                    .is_some_and(|f| f.value == "SN-001"),
        );
        ui.invoke_generator_open(2);
        let offered = ui.get_generator().preview.to_string();
        ui.invoke_generator_accept();
        self.check(
            "Accept puts the preview in a plain field's value, as typed text",
            !ui.get_generator().open
                && self.form().fields.row_data(1).is_some_and(|f| {
                    !f.protected && f.value == offered.as_str() && f.loaded && !f.shown
                }),
        );
        ui.invoke_form_remove_field(1);
        self.check(
            "a field that was added and removed is gone",
            self.form().fields.row_count() == 1,
        );
        ui.invoke_form_otp_action(1);
        self.set_form(|d| d.otp_text = "JBSWY3DPEHPK3PXP".into());
        ui.invoke_form_otp_edited("JBSWY3DPEHPK3PXP".into());
        // An attachment.
        let attach = self.dir_of_database().join("attach.txt");
        std::fs::write(&attach, b"attached by the self-test").expect("a file to attach");
        self.app.attachment_chosen(attach.clone());
        self.check(
            "a chosen file appears in the form with its size",
            self.until(Duration::from_secs(5), || {
                self.form().attachments.row_count() == 1
            })
            .await,
        );
        self.settle().await;
        self.snap("34-form-filled").await;
        self.check(
            "the form is saved with Cmd+S and closes",
            self.save_form().await && !ui.get_editing(),
        );
        self.check(
            "after the form closes the window holds none of what was typed",
            self.form_is_empty(),
        );
        self.check(
            "the saved entry is shown, and the sidebar says it is saved",
            self.titles().contains(&"Router login".to_owned()) && ui.get_save_text() == "Saved",
        );

        // ---- lock, unlock: what was saved is what comes back --------------------------------
        self.check("locks", {
            self.lock_now().await;
            ui.get_screen() == Screen::Unlock
        });
        self.check(
            "after the lock the window holds no form, no banner, no question",
            self.form_is_empty() && ui.get_banner().kind == 0 && !ui.get_has_confirm(),
        );
        self.check("unlocks again", self.unlock_now().await);
        self.lists().await;
        self.check("finds the entry", self.select_title("Router login").await);
        self.check("Cmd+E opens the form for it", self.open_edit().await);
        let d = self.form();
        self.check(
            "the form has the saved text, tags, group, field, code and attachment",
            d.title == "Router login"
                && d.username == "admin"
                && d.url == "https://router.local/admin"
                && d.notes == "first line\nsecond line"
                && d.tags.iter().map(|t| t.to_string()).collect::<Vec<_>>() == ["home", "network"]
                && d.groups
                    .row_data(d.group_index as usize)
                    .is_some_and(|g| g.trim() == "Work")
                && d.otp_state == 1
                && d.fields.row_count() == 1
                && d.attachments.row_count() == 1
                && !d.is_new,
        );
        self.check(
            "the password and the protected value are not in the window until asked for",
            d.password.is_empty()
                && d.password_stored
                && !d.password_loaded
                && d.fields.row_data(0).is_some_and(|f| {
                    f.protected && !f.loaded && f.value.is_empty() && f.name == "Serial"
                })
                && !self.form_dump().contains(&generated)
                && !self.form_dump().contains("SN-001")
                && !self.form_dump().contains("JBSWY3"),
        );
        self.snap("35-form-edit-secrets-hidden").await;
        ui.invoke_form_toggle_reveal(1);
        let got = self
            .until(Duration::from_secs(5), || self.form().password_loaded)
            .await;
        self.check(
            "the eye asks for the password alone: it is the one that was saved, and shown",
            got && self.form().password == generated.as_str() && self.form().password_shown,
        );
        ui.invoke_form_toggle_reveal(100);
        let got = self
            .until(Duration::from_secs(5), || {
                self.form().fields.row_data(0).is_some_and(|f| f.loaded)
            })
            .await;
        self.check(
            "likewise the protected value",
            got && self
                .form()
                .fields
                .row_data(0)
                .is_some_and(|f| f.value == "SN-001" && f.shown),
        );
        self.snap("36-form-edit-secrets-shown").await;
        self.check("revealing changes nothing: Esc closes without asking", {
            self.press(Key::Escape);
            self.settle().await;
            !ui.get_has_confirm() && !ui.get_editing()
        });
        self.check(
            "closing the form wipes the revealed secrets from the window",
            self.form_is_empty() && !self.form_dump().contains(&generated),
        );

        // ---- an edit: every kind of field -----------------------------------------------------
        self.check("opens the form again", self.open_edit().await);
        ui.invoke_form_toggle_reveal(1);
        let _ = self
            .until(Duration::from_secs(5), || self.form().password_loaded)
            .await;
        // Hiding again takes a password that was only fetched out of the window.
        ui.invoke_form_toggle_reveal(1);
        self.settle().await;
        self.check(
            "hiding a password that was only fetched takes it out of the window again",
            self.form().password.is_empty() && !self.form().password_loaded,
        );
        self.set_form(|d| {
            d.title = "Router login 2".into();
            d.notes = "only line".into();
        });
        ui.invoke_form_typed(1);
        ui.invoke_form_remove_tag(0);
        ui.invoke_form_otp_action(2);
        self.check("the code is marked for removal", self.form().otp_state == 3);
        ui.invoke_form_otp_action(3);
        self.check("and the removal can be undone", self.form().otp_state == 1);
        // A new password typed.
        self.set_form(|d| d.password = "typed-by-the-selftest-1".into());
        ui.invoke_form_password_edited("typed-by-the-selftest-1".into());
        self.check(
            "a typed password has its strength shown",
            self.form().password_loaded && self.form().strength_level > 0,
        );
        self.check(
            "the form is saved again",
            self.save_form().await && !ui.get_editing(),
        );
        self.check(
            "the list and the detail show the new title",
            self.titles().contains(&"Router login 2".to_owned())
                && ui.get_detail().title == "Router login 2",
        );

        // ---- a refusal is shown at its field ---------------------------------------------------
        self.check("opens the form once more", self.open_edit().await);
        ui.invoke_form_otp_action(1);
        self.set_form(|d| d.otp_text = "not a valid code!!".into());
        ui.invoke_form_otp_edited("not a valid code!!".into());
        self.forget_seen();
        self.chord("s");
        let rejected = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::EntryRejected)
            })
            .await;
        self.settle().await;
        self.check(
            "the vault's refusal of the code is shown at the code, and the form stays",
            rejected
                && !self.form().otp_error.is_empty()
                && ui.get_editing()
                && !ui.get_form_busy(),
        );
        self.snap("37-form-error-at-field").await;
        ui.invoke_form_otp_action(4);
        // The field that had the keys is gone; they go back to the form (Esc and Cmd+S work).
        self.settle().await;
        self.check(
            "and the code is the saved one again",
            self.form().otp_state == 1,
        );
        self.check("closes the form without a change", {
            self.press(Key::Escape);
            self.settle().await;
            !ui.get_editing()
        });

        // ---- long values ---------------------------------------------------------------------
        self.check("opens a form for another new entry", self.open_new().await);
        self.set_form(|d| {
            d.title = LONG.into();
            d.username = "a-user-name-that-is-also-long-enough-to-cause-trouble@example.organization.invalid".into();
            d.url = format!("https://example.org/{}", "path/".repeat(30)).as_str().into();
            d.notes = (1..=14).map(|i| format!("Note line {i} with some words in it")).collect::<Vec<_>>().join("\n").into();
            d.password = "p".repeat(60).as_str().into();
        });
        ui.invoke_form_typed(1);
        ui.invoke_form_password_edited("p".repeat(60).as_str().into());
        for (i, tag) in ["alpha", "beta", "gamma", "delta", "a-rather-long-tag-name"]
            .iter()
            .enumerate()
        {
            let _ = i;
            ui.invoke_form_add_tag((*tag).into());
        }
        for i in 0..3 {
            ui.invoke_form_add_field();
            self.set_form(|d| {
                if let Some(mut f) = d.fields.row_data(i) {
                    f.name = format!("Field number {i} with a long name {}", "x".repeat(40))
                        .as_str()
                        .into();
                    f.value = "v".repeat(120).as_str().into();
                    f.protected = i == 1;
                    d.fields.set_row_data(i, f);
                }
            });
        }
        self.settle().await;
        self.snap("38-form-long-values").await;
        self.check("it saves", self.save_form().await);
        ui.invoke_query_edited("A very long".into());
        self.lists().await;
        self.check(
            "the long entry is in the list (its title is cut short on screen)",
            self.titles()
                .iter()
                .any(|t| t.starts_with("A very long title")),
        );
        self.snap("39-browser-long-entry").await;

        // ---- delete, bin, restore, delete for good ---------------------------------------------------------
        self.check(
            "selects the long entry",
            self.select_title("A very long title").await,
        );
        self.forget_seen();
        // Two presses before the window has seen the answer to the first: the second must not
        // delete what the first put in the bin.
        self.chord_backspace();
        self.chord_backspace();
        let asked = self
            .until(Duration::from_secs(5), || ui.get_has_confirm())
            .await;
        self.check(
            "Cmd+Backspace asks before it moves the entry to the bin",
            asked
                && self
                    .app
                    .test_pending_confirm()
                    .is_some_and(|c| c.contains("DeleteToBin")),
        );
        ui.invoke_confirm_answer(1);
        // And an edit before the worker's answer is in: the entry is not edited (it is going to
        // the bin).
        ui.invoke_edit_entry();
        let moved = self
            .saw(Duration::from_secs(5), |o| matches!(o, Observed::Mutated))
            .await;
        self.lists().await;
        self.settle().await;
        self.check(
            "Cmd+Backspace moves the entry to the bin and says so",
            moved
                && ui.get_toast().contains("Recycle Bin")
                && !self.titles().iter().any(|t| t.starts_with("A very long")),
        );
        self.check(
            "an edit asked for while the delete was on its way did not open a form",
            !ui.get_editing(),
        );
        self.snap("40-after-delete-toast").await;
        ui.invoke_query_edited("".into());
        self.lists().await;
        let bin = self.click_side("Recycle Bin").await;
        self.check("opens the Recycle Bin", bin);
        self.check(
            "the bin lists it (the second Cmd+Backspace did not delete it for good) and offers to empty it",
            self.titles().iter().any(|t| t.starts_with("A very long"))
                && ui.get_in_bin_list()
                && ui.get_bin_has_entries(),
        );
        ui.set_current_row(0);
        ui.invoke_row_selected(0);
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Detailed).then_some(())
            })
            .await;
        self.settle().await;
        self.check(
            "an entry in the bin is not edited: Restore and Delete permanently are offered",
            ui.get_detail().in_bin,
        );
        self.snap("41-bin-entry").await;
        self.forget_seen();
        self.chord("e");
        self.settle().await;
        self.check("Cmd+E does nothing there", !ui.get_editing());
        ui.invoke_restore_entry();
        let restored = self
            .saw(Duration::from_secs(5), |o| matches!(o, Observed::Mutated))
            .await;
        self.settle().await;
        self.check(
            "Restore puts it back and says where",
            restored && ui.get_toast().contains("restored"),
        );
        ui.invoke_query_edited("".into());
        self.lists().await;
        self.check(
            "it is in All entries again",
            self.click_side("All entries").await && self.select_title("A very long title").await,
        );
        self.forget_seen();
        ui.invoke_delete_entry();
        ui.invoke_confirm_answer(1);
        let _ = self
            .saw(Duration::from_secs(5), |o| matches!(o, Observed::Mutated))
            .await;
        ui.invoke_query_edited("".into());
        self.lists().await;
        self.click_side("Recycle Bin").await;
        ui.set_current_row(0);
        ui.invoke_row_selected(0);
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Detailed).then_some(())
            })
            .await;
        self.settle().await;
        self.forget_seen();
        self.chord_backspace();
        self.settle().await;
        self.check(
            "Cmd+Backspace on an entry in the bin asks before it deletes for good",
            ui.get_has_confirm()
                && self
                    .app
                    .test_pending_confirm()
                    .is_some_and(|c| c.contains("DeleteForever")),
        );
        self.snap("42-confirm-delete-forever").await;
        ui.invoke_confirm_answer(0);
        self.settle().await;
        self.check(
            "Cancel leaves it there",
            !ui.get_has_confirm() && !self.titles().is_empty(),
        );
        ui.invoke_delete_forever();
        self.settle().await;
        ui.invoke_confirm_answer(1);
        let gone = self
            .saw(Duration::from_secs(5), |o| matches!(o, Observed::Mutated))
            .await;
        self.lists().await;
        self.settle().await;
        self.check(
            "Delete permanently removes it",
            gone && !self.titles().iter().any(|t| t.starts_with("A very long")),
        );
        self.check("the bin is emptied after a question", {
            ui.invoke_empty_bin();
            self.settle().await;
            let asked = ui.get_has_confirm();
            self.snap("43-confirm-empty-bin").await;
            ui.invoke_confirm_answer(1);
            let done = self
                .saw(Duration::from_secs(5), |o| matches!(o, Observed::Mutated))
                .await;
            self.lists().await;
            asked && done && self.titles().is_empty() && !ui.get_bin_has_entries()
        });
        self.snap("44-empty-bin").await;
        ui.invoke_query_edited("".into());
        self.click_side("All entries").await;

        // ---- typing, as a person does -------------------------------------------------------------------
        self.typing_checks().await;

        // ---- saving that fails -------------------------------------------------------------------------
        self.save_failure_checks().await;
        self.file_changed_checks().await;
        self.no_recycle_bin_checks().await;
        self.close_blocked_checks().await;
        self.recovery_notice_checks().await;
        self.lock_now().await;
    }

    /// The character that is typed to see where the focus is.
    const PROBE: char = '\u{b7}';

    /// Press Tab, like a person, until what is typed next lands in the field that `lands` looks
    /// at; the probe is taken out again. Returns how many presses it took (None if never).
    fn tab_until(&self, lands: impl Fn(&FormData) -> bool) -> Option<usize> {
        self.keys_until(Key::Tab, lands)
    }

    /// The same, going backwards (Shift+Tab).
    fn back_tab_until(&self, lands: impl Fn(&FormData) -> bool) -> Option<usize> {
        self.keys_until(Key::Backtab, lands)
    }

    fn keys_until(&self, key: Key, lands: impl Fn(&FormData) -> bool) -> Option<usize> {
        for n in 1..=60 {
            self.press(key);
            // Outside macOS Tab selects the text of the field it reaches, and the probe would
            // take its place. The right arrow drops the selection (End would move the group list).
            if !cfg!(target_os = "macos") {
                self.press(Key::RightArrow);
            }
            self.type_text(&Self::PROBE.to_string());
            let found = lands(&self.form());
            self.press(Key::Backspace);
            if found {
                return Some(n);
            }
        }
        None
    }

    fn field_value_has_probe(d: &FormData, row: usize) -> bool {
        d.fields
            .row_data(row)
            .is_some_and(|f| f.value.contains(Self::PROBE))
    }

    fn field_name_has_probe(d: &FormData, row: usize) -> bool {
        d.fields
            .row_data(row)
            .is_some_and(|f| f.name.contains(Self::PROBE))
    }

    /// Typing with real key events into every kind of field of the form: the password, a custom
    /// field's name and value (a new one, and a protected one that is already there), the
    /// one-time code and the tag box, with the focus moved by Tab. What is typed must be in the
    /// file (looked at from outside, in `tests/selftest.rs`): this is what proves the bindings
    /// between the text boxes and the form, and the form and the vault.
    async fn typing_checks(self: &Rc<Self>) {
        let ui = self.ui();
        ui.invoke_query_edited("".into());
        self.lists().await;
        self.check("Cmd+N opens the form for typing", self.open_new().await);
        self.type_text("Typed entry");
        self.check(
            "the title takes the keys",
            self.form().title == "Typed entry",
        );
        self.check(
            "Tab reaches the username",
            self.tab_until(|d| d.username.contains(Self::PROBE))
                .is_some(),
        );
        self.type_text("typed-user");
        let found = self
            .tab_until(|d| d.password.contains(Self::PROBE))
            .is_some();
        self.chord("a");
        // (On macOS Select All comes from the menu bar, which acts a turn later.)
        self.settle().await;
        self.type_text("typed-secret-2");
        self.check(
            "Tab reaches the password; select all and typing replaces the generated one",
            found
                && self.form().password == "typed-secret-2"
                && self.form().password_loaded
                && self.form().strength_level > 0,
        );
        ui.invoke_form_otp_action(1);
        self.settle().await;
        // The code's field has the keys as soon as it is there (no Tab is needed to reach it).
        self.check(
            "the one-time code's field has the keys when it opens, and typing goes into it",
            {
                self.type_text("JBSWY3DPEHPK3PXP");
                self.form().otp_text == "JBSWY3DPEHPK3PXP"
            },
        );
        self.check(
            "Tab reaches the tag box; Return adds the tag, and a second one stays unconfirmed",
            {
                let found = self
                    .tab_until(|d| d.tag_draft.contains(Self::PROBE))
                    .is_some();
                self.type_text("typed-tag");
                self.press(Key::Return);
                self.type_text("unconfirmed");
                found
                    && self
                        .form()
                        .tags
                        .iter()
                        .map(|t| t.to_string())
                        .collect::<Vec<_>>()
                        == ["typed-tag"]
                    && self.form().tag_draft == "unconfirmed"
            },
        );
        // The code's field is reached with the keys as well: Shift+Tab back from the tag box
        // passes the notes and comes to it, and what is typed lands in it.
        self.check(
            "Shift+Tab from the tag box reaches the one-time code's field, and typing goes into it",
            self.back_tab_until(|d| d.otp_text.contains(Self::PROBE))
                .is_some(),
        );
        self.check(
            "and the code that was typed is still there",
            self.form().otp_text == "JBSWY3DPEHPK3PXP",
        );
        // Forward again: Tab from the code's field reaches the notes and then the tag box.
        self.check(
            "Tab from the one-time code's field goes on to the tag box",
            self.tab_until(|d| d.tag_draft.contains(Self::PROBE))
                .is_some()
                && self.form().tag_draft == "unconfirmed",
        );
        ui.invoke_form_add_field();
        ui.invoke_form_add_field();
        ui.invoke_form_field_protect(1);
        self.settle().await;
        self.check(
            "Tab reaches the name and the value of a new custom field, and typing goes into them",
            {
                let a = self
                    .tab_until(|d| Self::field_name_has_probe(d, 0))
                    .is_some();
                self.type_text("Kind");
                let b = self
                    .tab_until(|d| Self::field_value_has_probe(d, 0))
                    .is_some();
                self.type_text("plain-value");
                let c = self
                    .tab_until(|d| Self::field_name_has_probe(d, 1))
                    .is_some();
                self.type_text("Token");
                let d = self
                    .tab_until(|d| Self::field_value_has_probe(d, 1))
                    .is_some();
                self.type_text("tok-123");
                let form = self.form();
                let f0 = form.fields.row_data(0).unwrap();
                let f1 = form.fields.row_data(1).unwrap();
                a && b
                    && c
                    && d
                    && f0.name == "Kind"
                    && f0.value == "plain-value"
                    && !f0.protected
                    && f1.name == "Token"
                    && f1.value == "tok-123"
                    && f1.protected
            },
        );
        self.snap("37-form-typed").await;
        self.check(
            "the typed form is saved (the tag that was not confirmed with Return too)",
            self.save_form().await && !ui.get_editing(),
        );

        // ---- a protected value that is already there, typed over
        self.check(
            "selects the typed entry",
            self.select_title("Typed entry").await,
        );
        self.check("opens it for editing", self.open_edit().await);
        // First find out how many presses of Tab the value of "Token" is away (the probes that
        // land in the wrong places are thrown away with this form), then do it again for real.
        let presses = self.tab_until(|d| Self::field_value_has_probe(d, 1));
        self.check(
            "Tab reaches the protected value that was saved",
            presses.is_some(),
        );
        self.press(Key::Escape);
        self.settle().await;
        if ui.get_has_confirm() {
            ui.invoke_confirm_answer(1);
            self.settle().await;
        }
        self.check("opens it for editing again", self.open_edit().await);
        for _ in 0..presses.unwrap_or(0) {
            self.press(Key::Tab);
        }
        self.type_text("tok-456");
        self.check(
            "typing over the protected value that was saved makes it the value",
            {
                let f = self.form().fields.row_data(1).unwrap();
                f.value == "tok-456" && f.loaded && f.protected
            },
        );
        self.check("it is saved", self.save_form().await && !ui.get_editing());
    }

    /// The database has no recycle bin: Delete asks, and deletes nothing until it is answered.
    async fn no_recycle_bin_checks(self: &Rc<Self>) {
        let ui = self.ui();
        // Another program switches the bin off.
        {
            let path = self.app.current_path().expect("a database is open");
            let mut other = vault::Vault::open(
                &path,
                &vault::Credentials::password(self.plan.password.as_str()),
            )
            .expect("the file opens in the test");
            other.set_recycle_bin_enabled(false);
            other.save().expect("the other program saves");
        }
        self.forget_seen();
        self.app.check_file();
        let merged = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Merged))
            .await;
        self.lists().await;
        self.settle().await;
        self.check("the file without a recycle bin is merged", merged);
        self.check("an entry is selected", self.select_title("Mailbox 5").await);
        self.forget_seen();
        self.chord_backspace();
        self.chord_backspace();
        let asked = self
            .until(Duration::from_secs(5), || ui.get_has_confirm())
            .await;
        self.settle().await;
        self.check(
            "Delete in a database with no recycle bin asks first, and says so",
            asked
                && self
                    .app
                    .test_pending_confirm()
                    .is_some_and(|c| c.contains("DeleteNoBin")),
        );
        self.snap("43b-confirm-no-recycle-bin").await;
        ui.invoke_confirm_answer(0);
        self.settle().await;
        ui.invoke_query_edited("Mailbox 5".into());
        self.lists().await;
        self.check(
            "Cancel deletes nothing",
            !ui.get_has_confirm() && self.titles().iter().any(|t| t == "Mailbox 5"),
        );
        ui.invoke_query_edited("".into());
        self.lists().await;
    }

    fn chord_backspace(&self) {
        let ui = self.ui();
        let window = ui.window();
        window.dispatch_event(WindowEvent::KeyPressed {
            text: special(Key::Control).into(),
        });
        key(window, &special(Key::Backspace));
        window.dispatch_event(WindowEvent::KeyReleased {
            text: special(Key::Control).into(),
        });
    }

    /// Edit the first entry that the query finds, to the given title, and press Save.
    pub(super) async fn rename(&self, query: &str, to: &str) -> bool {
        if !self.select_title(query).await || !self.open_edit().await {
            return false;
        }
        self.set_form(|d| d.title = to.into());
        self.ui().invoke_form_typed(1);
        self.forget_seen();
        self.chord("s");
        self.saw(Duration::from_secs(10), |o| {
            matches!(o, Observed::EntrySaved)
        })
        .await
    }

    async fn save_failure_checks(self: &Rc<Self>) {
        let ui = self.ui();
        self.make_read_only(true);
        // A folder that cannot be written (not for root, which this does not run as).
        let probe = self.dir_of_database().join(".probe");
        if std::fs::File::create(&probe).is_ok() {
            let _ = std::fs::remove_file(&probe);
            self.make_read_only(false);
            eprintln!("selftest: read-only steps skipped");
            return self.check("(the folder cannot be made read-only here: skipped)", true);
        }
        eprintln!("selftest: read-only steps ran");
        let taken = self.rename("Mailbox 3", "Mailbox 3 (unsaved)").await;
        let failed = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::SaveFailed { key_changed: false })
            })
            .await;
        self.settle().await;
        self.check(
            "the form closes when the vault takes the entry, and the failed save is a banner that stays",
            taken && failed && !ui.get_editing() && ui.get_banner().kind == 2 && ui.get_banner().action1 == "Retry",
        );
        self.check(
            "the sidebar says the changes are not saved, and the vault stays usable",
            ui.get_save_text() == "Not saved"
                && ui.get_save_problem()
                && self.titles().iter().any(|t| t.contains("(unsaved)")),
        );
        self.check(
            "the failed-save banner says which folder, in plain words, and names no temporary file",
            {
                let message = ui.get_banner().message.to_string();
                message.contains("Cannot write to the folder")
                    && !message.contains(".keedex-")
                    && !message.contains(".tmp")
                    && !message.contains("os error")
            },
        );
        self.snap("45-banner-save-failed").await;
        self.forget_seen();
        ui.invoke_banner_action(1);
        let again = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::SaveFailed { .. })
            })
            .await;
        self.check(
            "Retry while the folder is still read-only fails again, with the banner kept",
            again && ui.get_banner().kind == 2,
        );
        self.make_read_only(false);
        self.forget_seen();
        ui.invoke_banner_action(1);
        let saved = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Saved))
            .await;
        self.settle().await;
        self.check(
            "Retry saves when the folder works again, and the banner goes",
            saved && ui.get_banner().kind == 0 && ui.get_save_text() == "Saved",
        );
    }

    /// The file is changed by another program: the vault merges it, and nobody is asked.
    async fn file_changed_checks(self: &Rc<Self>) {
        let ui = self.ui();
        // The window looks at the file every few seconds: not while this is going on, because a
        // change that has to be found by a save would be merged by the look first.
        self.app.pause_file_checks();
        // ---- an entry from elsewhere, and a change here: merged at the save, told by a toast
        self.other_program_adds("External one");
        self.forget_seen();
        let taken = self.rename("Mailbox 1", "Mailbox 1 (edited)").await;
        let merged = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Merged))
            .await;
        let toast = ui.get_toast().to_string();
        let saved = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Saved))
            .await;
        self.lists().await;
        ui.invoke_query_edited("".into());
        self.lists().await;
        self.settle().await;
        self.check(
            "a file changed by another program is merged at the save, and nothing is asked",
            taken
                && merged
                && saved
                && !ui.get_has_confirm()
                && ui.get_banner().kind == 0
                && ui.get_save_text() == "Saved",
        );
        self.check(
            "a quiet toast says what came from the other program",
            toast == "Merged changes from another program: 1 entry added",
        );
        self.snap("46-toast-merged").await;
        self.check(
            "the list has the other program's entry and this change",
            self.titles().iter().any(|t| t == "External one")
                && self.titles().iter().any(|t| t == "Mailbox 1 (edited)"),
        );
        {
            let file = self.file_now();
            let all = file.entries(vault::Filter::All);
            self.check(
                "the file has both: the other program's entry and this change",
                all.iter().any(|e| e.title == "External one")
                    && all.iter().any(|e| e.title == "Mailbox 1 (edited)"),
            );
        }

        // ---- an entry changed here and elsewhere: both versions kept, a notice with Show
        self.other_program_renames("Mailbox 2", "Mailbox 2 (theirs)");
        // The times of the file have a resolution of a second: this change is the later one.
        sleep(Duration::from_millis(1100)).await;
        self.forget_seen();
        let taken = self.rename("Mailbox 2", "Mailbox 2 (mine)").await;
        let merged = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Merged))
            .await;
        let saved = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Saved))
            .await;
        self.lists().await;
        self.settle().await;
        let banner = ui.get_banner();
        self.check(
            "an entry changed here and in another program is a notice, and nothing is asked",
            taken
                && merged
                && saved
                && !ui.get_has_confirm()
                && banner.kind == 1
                && banner.message.starts_with(
                    "1 entry was changed here and in another program. The newer version was kept; \
                     the other is in its history.",
                )
                && banner.action1 == "Show"
                && banner.action2 == "Dismiss",
        );
        self.snap("47-banner-conflict").await;
        {
            let file = self.file_now();
            let entry = file
                .entries(vault::Filter::All)
                .into_iter()
                .find(|e| e.title == "Mailbox 2 (mine)");
            let history: Vec<String> = entry
                .as_ref()
                .and_then(|e| file.entry(e.id).ok())
                .map(|v| v.history.into_iter().map(|h| h.title).collect())
                .unwrap_or_default();
            self.check(
                "the newer version is the entry, and the other one is in its history, in the file",
                entry.is_some() && history.iter().any(|t| t == "Mailbox 2 (theirs)"),
            );
        }
        self.forget_seen();
        ui.invoke_banner_action(1);
        let shown = self
            .saw(Duration::from_secs(5), |o| matches!(o, Observed::Detailed))
            .await;
        self.lists().await;
        self.settle().await;
        self.check(
            "Show goes to the entry that was changed on both sides",
            shown && ui.get_has_detail() && ui.get_detail().title == "Mailbox 2 (mine)",
        );
        ui.invoke_banner_action(2);
        self.settle().await;
        self.check("Dismiss takes the notice away", ui.get_banner().kind == 0);

        // ---- nothing unsaved: the file is looked at, merged, and what is open is refreshed
        self.check(
            "an entry is open",
            self.select_title("Mailbox 7").await && ui.get_detail().title == "Mailbox 7",
        );
        self.other_program_renames("Mailbox 7", "Mailbox 7 (elsewhere)");
        self.other_program(|other| {
            let id = other
                .entries(vault::Filter::All)
                .into_iter()
                .find(|e| e.title == "Mailbox 8")
                .expect("the entry is there")
                .id;
            other
                .delete_entry_permanently(id)
                .expect("the entry is deleted");
        });
        self.forget_seen();
        self.app.check_file();
        let merged = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Merged))
            .await;
        let toast = ui.get_toast().to_string();
        self.lists().await;
        self.settle().await;
        self.check(
            "a changed file with nothing unsaved is merged by itself, and nothing is asked",
            merged && !ui.get_has_confirm() && ui.get_banner().kind == 0,
        );
        self.check(
            "the toast counts what the other program did",
            toast == "Merged changes from another program: 1 entry updated, 1 entry deleted",
        );
        self.snap("48-toast-merged-clean").await;
        self.check(
            "the entry that was open is shown as it is now",
            ui.get_has_detail() && ui.get_detail().title == "Mailbox 7 (elsewhere)",
        );
        ui.invoke_query_edited("Mailbox 8".into());
        self.lists().await;
        let gone = !self.titles().iter().any(|t| t == "Mailbox 8");
        ui.invoke_query_edited("".into());
        self.lists().await;
        self.check("an entry that the other program deleted is gone", gone);
        self.check(
            "nothing was saved for a merge that left nothing to write",
            ui.get_save_text() == "Saved",
        );
        self.stale_form_checks().await;
        self.key_changed_clean_checks().await;
        self.key_changed_checks().await;
        self.app.resume_file_checks();
    }

    /// The entry that a form is open for is changed, or taken away, by another program: the form
    /// says so at once, keeps what was typed, and asks what to do before anything is written.
    async fn stale_form_checks(self: &Rc<Self>) {
        use crate::worker::Stale;
        let ui = self.ui();
        // ---- changed elsewhere, and "Save mine anyway"
        let opened = self.select_title("Mailbox 11").await && self.open_edit().await;
        self.set_form(|d| d.title = "Mailbox 11 (typed)".into());
        ui.invoke_form_typed(1);
        self.other_program_renames("Mailbox 11", "Mailbox 11 (theirs)");
        self.forget_seen();
        self.app.check_file();
        let told = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::FormStale(Stale::Changed { .. }))
            })
            .await;
        self.settle().await;
        let form = ui.get_form();
        self.check(
            "an entry that another program changed under the open form is said in the form, \
             with both ways out, and what was typed stays",
            opened
                && told
                && ui.get_editing()
                && form.stale.starts_with(
                    "This entry was changed by another program while you were editing it.",
                )
                && form.stale_choice
                && form.title == "Mailbox 11 (typed)",
        );
        self.snap("53-form-stale-changed").await;
        // The same, in the smallest the main window can be, for a picture (the banner above the
        // form with the title row and the group select under it, all in the window): the layout
        // is looked at in that picture, not here. What is checked is that the window can be made
        // that small with the question up, and that the question and the form are still there.
        let normal = ui.window().size();
        ui.window().set_size(slint::LogicalSize::new(860.0, 520.0));
        let small = self.window_is((860.0, 520.0)).await;
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        self.snap("53-form-stale-changed-at-minimum-size").await;
        let still_asked = ui.get_editing() && ui.get_form().stale_choice;
        ui.window().set_size(normal);
        self.settle().await;
        self.check(
            "with the question about a changed entry up, the main window can be made as small as \
             its minimum, and the form and the question are still there",
            small && still_asked,
        );
        // The form takes no Save until it is answered.
        self.forget_seen();
        ui.invoke_form_save();
        self.settle().await;
        self.check(
            "Save does nothing while the question is up",
            ui.get_editing() && !ui.get_form_busy() && ui.get_form().title == "Mailbox 11 (typed)",
        );
        self.forget_seen();
        ui.invoke_form_stale_answer(1);
        let taken = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::EntrySaved)
            })
            .await;
        let saved = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Saved))
            .await;
        self.settle().await;
        {
            let file = self.file_now();
            let entry = file
                .entries(vault::Filter::All)
                .into_iter()
                .find(|e| e.title == "Mailbox 11 (typed)");
            let history: Vec<String> = entry
                .as_ref()
                .and_then(|e| file.entry(e.id).ok())
                .map(|v| v.history.into_iter().map(|h| h.title).collect())
                .unwrap_or_default();
            self.check(
                "Save mine anyway writes the form, and the other version is in the history",
                taken
                    && saved
                    && !ui.get_editing()
                    && entry.is_some()
                    && history.iter().any(|t| t == "Mailbox 11 (theirs)"),
            );
        }

        // ---- changed elsewhere, and "Discard my changes"
        let opened = self.select_title("Mailbox 13").await && self.open_edit().await;
        self.set_form(|d| d.title = "Mailbox 13 (typed)".into());
        ui.invoke_form_typed(1);
        self.other_program_renames("Mailbox 13", "Mailbox 13 (theirs)");
        self.forget_seen();
        self.app.check_file();
        let told = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::FormStale(Stale::Changed { .. }))
            })
            .await;
        self.forget_seen();
        ui.invoke_form_stale_answer(2);
        let reopened = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::FormOpened)
            })
            .await;
        self.settle().await;
        let form = ui.get_form();
        self.check(
            "Discard my changes starts the form again from the entry as it is now",
            opened
                && told
                && reopened
                && ui.get_editing()
                && form.title == "Mailbox 13 (theirs)"
                && form.stale.is_empty(),
        );
        ui.invoke_form_cancel();
        self.settle().await;
        self.check("the untouched form closes", !ui.get_editing());

        // ---- changed elsewhere, and then taken away while the question is up
        let opened = self.select_title("Mailbox 14").await && self.open_edit().await;
        self.set_form(|d| d.title = "Mailbox 14 (typed)".into());
        ui.invoke_form_typed(1);
        self.other_program_renames("Mailbox 14", "Mailbox 14 (theirs)");
        self.forget_seen();
        self.app.check_file();
        let told = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::FormStale(Stale::Changed { .. }))
            })
            .await;
        self.other_program(|other| {
            let id = other
                .entries(vault::Filter::All)
                .into_iter()
                .find(|e| e.title == "Mailbox 14 (theirs)")
                .expect("the entry is there")
                .id;
            other
                .delete_entry_permanently(id)
                .expect("the entry is deleted");
        });
        self.forget_seen();
        self.app.check_file();
        let gone = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::FormStale(Stale::Deleted))
            })
            .await;
        self.settle().await;
        let form = ui.get_form();
        self.check(
            "an entry that is taken away while the form already says it changed is said again, \
             with only Discard, and what was typed stays",
            opened
                && told
                && gone
                && form.stale.contains("was deleted by another program")
                && !form.stale_choice
                && form.title == "Mailbox 14 (typed)",
        );
        ui.invoke_form_stale_answer(2);
        self.settle().await;
        self.lists().await;
        self.check("Discard closes the form", !ui.get_editing());

        // ---- a database that keeps no history says that the other version is lost
        let original = std::cell::Cell::new(None);
        self.other_program(|other| {
            original.set(Some(other.history_limits()));
            other.set_history_limits(vault::HistoryLimits::new(Some(0), None));
        });
        self.forget_seen();
        self.app.check_file();
        self.saw(Duration::from_secs(10), |o| matches!(o, Observed::Merged))
            .await;
        self.lists().await;
        let opened = self.select_title("Mailbox 15").await && self.open_edit().await;
        self.set_form(|d| d.title = "Mailbox 15 (typed)".into());
        ui.invoke_form_typed(1);
        self.other_program_renames("Mailbox 15", "Mailbox 15 (theirs)");
        self.forget_seen();
        self.app.check_file();
        let told = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::FormStale(Stale::Changed { .. }))
            })
            .await;
        self.settle().await;
        self.check(
            "in a database that keeps no history the form says that the other version will be lost",
            opened
                && told
                && ui
                    .get_form()
                    .stale
                    .contains("This database keeps no history, so the other version will be lost."),
        );
        self.snap("55-form-stale-no-history").await;
        ui.invoke_form_stale_answer(2);
        self.settle().await;
        ui.invoke_form_cancel();
        self.settle().await;
        // The limits are put back for what follows.
        self.other_program(|other| {
            other.set_history_limits(original.get().expect("the limits were read"));
        });
        self.forget_seen();
        self.app.check_file();
        self.saw(Duration::from_secs(10), |o| matches!(o, Observed::Merged))
            .await;

        // ---- taken away: the only way out is to discard
        self.other_program_adds("Doomed");
        self.forget_seen();
        self.app.check_file();
        let merged = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Merged))
            .await;
        self.lists().await;
        let opened = self.select_title("Doomed").await && self.open_edit().await;
        self.set_form(|d| d.title = "Doomed (typed)".into());
        ui.invoke_form_typed(1);
        self.other_program(|other| {
            let id = other
                .entries(vault::Filter::All)
                .into_iter()
                .find(|e| e.title == "Doomed")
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
        self.settle().await;
        let form = ui.get_form();
        self.check(
            "an entry that another program deleted is said in the form, with only Discard",
            merged
                && opened
                && told
                && form.stale.starts_with(
                    "This entry was deleted by another program while you were editing it",
                )
                && !form.stale_choice
                && form.title == "Doomed (typed)",
        );
        self.snap("54-form-stale-deleted").await;
        ui.invoke_form_save();
        self.settle().await;
        self.check("Save does nothing for it either", ui.get_editing());
        ui.invoke_form_stale_answer(2);
        self.settle().await;
        self.check("Discard closes the form", !ui.get_editing());
        ui.invoke_query_edited("".into());
        self.lists().await;
    }

    /// The master key is changed by another program and nothing is unsaved: the file cannot be
    /// merged. A banner says so and stays, and the file is not read again at every look; when the
    /// key is as it was, the banner goes.
    async fn key_changed_clean_checks(self: &Rc<Self>) {
        use crate::worker::FileState;
        let ui = self.ui();
        let password = self.plan.password.to_string();
        self.other_program(|other| {
            other
                .set_credentials(vault::Credentials::password("a key nobody told us"))
                .expect("the key is changed");
        });
        self.forget_seen();
        self.app.check_file();
        let told = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::DiskKeyChanged)
            })
            .await;
        self.settle().await;
        let banner = ui.get_banner();
        self.check(
            "a master key changed elsewhere with nothing unsaved is a banner that stays, with Lock",
            told && banner.kind == 2
                && banner.message
                    == "The master key of this database was changed by another program. Lock the \
                        database and unlock it again with the new key."
                && banner.action1 == "Lock"
                && banner.action2.is_empty()
                && !ui.get_has_confirm(),
        );
        self.snap("52-banner-key-changed-clean").await;
        self.forget_seen();
        self.app.check_file();
        let again = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::FileState(FileState::Changed))
            })
            .await;
        self.settle().await;
        self.check(
            "the next look at the same file says nothing new, and the banner stays",
            again
                && ui.get_banner().kind == 2
                && !self
                    .seen
                    .borrow()
                    .iter()
                    .any(|o| matches!(o, Observed::DiskKeyChanged)),
        );
        self.other_program_with("a key nobody told us", |other| {
            other
                .set_credentials(vault::Credentials::password(&password))
                .expect("the key is changed back");
        });
        self.forget_seen();
        self.app.check_file();
        let same = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::FileState(FileState::Same))
            })
            .await;
        self.settle().await;
        self.check(
            "with the key as it was, the banner goes",
            same && ui.get_banner().kind == 0,
        );
    }

    /// The master key is changed by another program: the file is never overwritten, and a copy of
    /// what is unsaved can be kept. When the key is as it was, saving goes on.
    async fn key_changed_checks(self: &Rc<Self>) {
        let ui = self.ui();
        let password = self.plan.password.to_string();
        let path = self.app.current_path().expect("a database is open");
        self.other_program(|other| {
            other
                .set_credentials(vault::Credentials::password("another master key"))
                .expect("the key is changed");
        });
        let before = std::fs::read(&path).expect("the file is read");
        self.forget_seen();
        let taken = self.rename("Mailbox 9", "Mailbox 9 (kept)").await;
        let failed = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::SaveFailed { key_changed: true })
            })
            .await;
        self.settle().await;
        let banner = ui.get_banner();
        self.check(
            "a changed master key is a banner that offers a copy or another try, and nothing is asked",
            taken
                && failed
                && banner.kind == 2
                && banner.message.contains("master key")
                && banner.action1 == "Save a copy…"
                && banner.action2 == "Try again"
                && !ui.get_has_confirm(),
        );
        self.snap("49-banner-key-changed").await;
        self.check(
            "the file was not overwritten",
            std::fs::read(&path).expect("the file is read") == before,
        );
        self.forget_seen();
        ui.invoke_banner_action(1);
        let kept = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::CopySaved)
            })
            .await;
        let toast = ui.get_toast().to_string();
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        let copies: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .expect("the folder is read")
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name().is_some_and(|n| {
                    n.to_string_lossy()
                        .starts_with(&format!("{stem}.recovered-"))
                })
            })
            .collect();
        let copy_has_it = copies.len() == 1
            && vault::Vault::open(&copies[0], &vault::Credentials::password(&password))
                .map(|v| {
                    v.entries(vault::Filter::All)
                        .iter()
                        .any(|e| e.title == "Mailbox 9 (kept)")
                })
                .unwrap_or(false);
        self.check(
            "Save a copy keeps what is unsaved in a file of its own, next to the database",
            kept && copy_has_it && toast.contains(".recovered-") && ui.get_banner().kind == 2,
        );
        self.check(
            "the toast says which master key opens the copy",
            toast.contains("It opens with the master key you used here (the old one)."),
        );
        for copy in copies {
            let _ = std::fs::remove_file(copy);
        }
        // "Try again" with the key still changed fails the same way, and the banner stays.
        self.forget_seen();
        ui.invoke_banner_action(2);
        let failed_again = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::SaveFailed { key_changed: true })
            })
            .await;
        self.settle().await;
        self.check(
            "Try again with the key still changed fails the same way",
            failed_again && ui.get_banner().kind == 2 && ui.get_banner().action2 == "Try again",
        );
        // The other program puts the key back: the next change is saved, with this one in it.
        self.other_program_with("another master key", |other| {
            other
                .set_credentials(vault::Credentials::password(&password))
                .expect("the key is changed back");
        });
        self.forget_seen();
        ui.invoke_banner_action(2);
        let retried = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Saved))
            .await;
        self.settle().await;
        self.check(
            "Try again with the key as it was saves, and the banner goes",
            retried && ui.get_banner().kind == 0,
        );
        self.forget_seen();
        let taken = self.rename("Mailbox 10", "Mailbox 10 (after)").await;
        let saved = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Saved))
            .await;
        self.settle().await;
        let file = self.file_now();
        let all = file.entries(vault::Filter::All);
        self.check(
            "with the key as it was, the save goes through and the banner goes",
            taken
                && saved
                && ui.get_banner().kind == 0
                && all.iter().any(|e| e.title == "Mailbox 9 (kept)")
                && all.iter().any(|e| e.title == "Mailbox 10 (after)"),
        );
    }

    /// A copy that an earlier session kept is there when the database is opened: the person is told
    /// once, can dismiss it, and it stays dismissed for the run.
    async fn recovery_notice_checks(self: &Rc<Self>) {
        let ui = self.ui();
        let path = self.app.current_path().expect("a database is open");
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        let name = format!("{stem}.recovered-1700000000.kdbx");
        std::fs::copy(&path, path.with_file_name(&name)).expect("a copy is made");
        self.lock_now().await;
        self.check(
            "unlocks with a kept copy beside the file",
            self.unlock_now().await,
        );
        self.settle().await;
        let banner = ui.get_banner();
        self.check(
            "the person is told about the kept copy, with a Dismiss button",
            banner.kind == 1
                && banner.action1 == "Dismiss"
                && banner.message.contains(&name)
                && banner.message.contains("next to the database"),
        );
        self.snap("51-banner-recovered-copy").await;
        ui.invoke_banner_action(1);
        self.settle().await;
        self.check("Dismiss takes the banner away", ui.get_banner().kind == 0);
        self.lock_now().await;
        self.unlock_now().await;
        self.settle().await;
        self.check(
            "and it stays away for the rest of the run",
            ui.get_banner().kind == 0,
        );
        // The copy is not touched, and it is not one of the entries of the test's file.
        self.check(
            "the file is still there (nothing deletes it)",
            path.with_file_name(&name).exists(),
        );
    }

    async fn close_blocked_checks(self: &Rc<Self>) {
        let ui = self.ui();
        self.make_read_only(true);
        let probe = self.dir_of_database().join(".probe");
        if std::fs::File::create(&probe).is_ok() {
            let _ = std::fs::remove_file(&probe);
            self.make_read_only(false);
            eprintln!("selftest: read-only steps skipped");
            return;
        }
        let _ = self.rename("Mailbox 4", "Mailbox 4 (kept)").await;
        let _ = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::SaveFailed { .. })
            })
            .await;
        // Another program changes the file (the folder is writable for a moment), and the lock
        // that follows merges it before it finds that it cannot write.
        self.make_read_only(false);
        self.other_program_renames("Mailbox 12", "Mailbox 12 (elsewhere)");
        self.make_read_only(true);
        self.forget_seen();
        self.chord("l");
        let blocked = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::CloseBlocked)
            })
            .await;
        self.settle().await;
        self.check(
            "lock with unsaved changes that cannot be saved does not lock, and asks",
            blocked && ui.get_screen() == Screen::Main && ui.get_has_confirm(),
        );
        self.check(
            "what was merged while the lock was under way is told once it is blocked",
            ui.get_toast() == "Merged changes from another program: 1 entry updated",
        );
        self.snap("50-confirm-lock-not-saved").await;
        ui.invoke_confirm_answer(0);
        self.settle().await;
        self.check(
            "Cancel stays, with the vault open and the banner up",
            ui.get_screen() == Screen::Main && ui.get_banner().kind == 2,
        );
        self.make_read_only(false);
        self.forget_seen();
        self.chord("l");
        let blocked_again = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::Locked | Observed::CloseBlocked)
            })
            .await;
        self.settle().await;
        self.check(
            "with the folder working again the lock saves and locks",
            blocked_again && ui.get_screen() == Screen::Unlock,
        );
        self.check(
            "what was kept is in the file (checked from outside)",
            self.unlock_now().await,
        );
        self.settle().await;
    }
}
