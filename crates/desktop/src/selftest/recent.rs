//! `KEEDEX_DESKTOP_SELFTEST=recent`: group editing in the sidebar, Undo of a delete, the place of
//! the short notice, the File menu (Save, Save As) and the focus around the password generator.
//!
//! The harness (`tests/selftest.rs`) makes the database: the groups `Alpha` (the entries
//! `Alpha one` and `Alpha two`) and `Beta` (`Beta one`), no entry at the top. What is left in the
//! files is looked at from there.
//!
//! Not driven here: Open… and Save As… themselves (native file panels; Save As is sent to the
//! worker as the panel's answer would be) and Shift+Cmd+O (it would open a browser).

use super::nativemenu;
use super::*;
use crate::SideRow;

/// The wait for something the worker answers.
const ANSWER: Duration = Duration::from_secs(10);

impl Runner {
    /// A check that says what it got when it fails.
    fn expect(&self, what: &str, ok: bool, got: impl Fn() -> String) {
        if !ok {
            eprintln!("selftest: {what}: got {}", got());
        }
        self.check(what, ok);
    }

    /// Wait (on a busy machine longer) until `ok` holds.
    async fn comes(&self, ok: impl Fn() -> bool) -> bool {
        self.until(ANSWER + slack(), ok).await
    }

    async fn pause(&self, ms: u64) {
        self.settle().await;
        sleep(Duration::from_millis(ms)).await;
    }

    // ---- what the window says ------------------------------------------------------------

    fn side_row(&self, label: &str) -> Option<SideRow> {
        let i = self.side_index(label)?;
        self.ui().get_side().row_data(i as usize)
    }

    fn side_text(&self) -> String {
        self.ui()
            .get_side()
            .iter()
            .filter(|r| r.kind == 1)
            .map(|r| {
                format!(
                    "{}{} ({}, menu {})",
                    ">".repeat(r.depth.max(0) as usize),
                    r.label,
                    r.count,
                    r.menu
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// A group of the tree (not of the recycle bin) at this depth.
    fn in_tree(&self, label: &str, depth: i32) -> bool {
        self.side_row(label)
            .is_some_and(|r| r.depth == depth && r.menu == 2)
    }

    fn titles_shown(&self) -> Vec<String> {
        self.ui()
            .get_entries()
            .iter()
            .map(|r| r.title.to_string())
            .collect()
    }

    /// The entry is the selected row of the list and is shown, outside the recycle bin.
    fn selected_is(&self, title: &str, in_bin: bool) -> bool {
        let ui = self.ui();
        let row = usize::try_from(ui.get_current_row()).ok();
        ui.get_has_detail()
            && ui.get_detail().title == title
            && ui.get_detail().in_bin == in_bin
            && row
                .and_then(|row| ui.get_entries().row_data(row))
                .is_some_and(|r| r.title == title)
    }

    fn selection_text(&self) -> String {
        let ui = self.ui();
        format!(
            "row {} of {:?}, detail {:?} (in bin {}), toast {:?}, undo {}",
            ui.get_current_row(),
            self.titles_shown(),
            ui.get_detail().title,
            ui.get_detail().in_bin,
            ui.get_toast(),
            ui.get_toast_undo()
        )
    }

    /// Choose the row with this title in the list that is shown (no search, so that nothing of
    /// an Undo is touched).
    async fn choose_row(&self, title: &str) -> bool {
        let ui = self.ui();
        if !self
            .comes(|| self.titles_shown().iter().any(|t| t == title))
            .await
        {
            return false;
        }
        let Some(row) = self.titles_shown().iter().position(|t| t == title) else {
            return false;
        };
        ui.set_current_row(row as i32);
        ui.invoke_row_selected(row as i32);
        let shown = self
            .comes(|| ui.get_has_detail() && ui.get_detail().title == title)
            .await;
        self.pause(100).await;
        shown
    }

    // ---- group editing -------------------------------------------------------------------

    /// Choose row `what` of the menu of the group `label`, which must be the menu `kind`.
    async fn group_menu_of(&self, label: &str, kind: i32, what: i32) -> bool {
        let ui = self.ui();
        let Some(line) = self.side_index(label) else {
            eprintln!("selftest: no row {label:?} in {}", self.side_text());
            return false;
        };
        let got = ui.invoke_group_menu(line);
        if got != kind {
            eprintln!("selftest: the menu of {label:?} is {got}, expected {kind}");
            return false;
        }
        ui.invoke_group_menu_chosen(what);
        self.pause(50).await;
        true
    }

    /// Type a name into the field that has just come up, and press Return.
    async fn type_group_name(&self, name: &str) {
        let ui = self.ui();
        let up = self.comes(|| ui.get_group_editing()).await;
        // The field takes the keys from a timer, and selects what is in it.
        self.pause(500).await;
        self.type_text(name);
        let typed = self.comes(|| ui.get_group_name() == name).await;
        self.expect(
            &format!("group editing: {name:?} is typed in place"),
            up && typed,
            || format!("field up {up}, text {:?}", ui.get_group_name()),
        );
        self.press(Key::Return);
    }

    async fn group_editing(&self) {
        let ui = self.ui();

        // ---- add a group and a subgroup -----------------------------------------------------
        ui.invoke_group_new();
        self.type_group_name("Gamma").await;
        let added = self
            .comes(|| self.in_tree("Gamma", 0) && !ui.get_group_editing())
            .await;
        self.expect("group editing: a new group is added", added, || {
            self.side_text()
        });
        self.pause(300).await;

        let chosen = self.group_menu_of("Gamma", 2, 0).await;
        self.expect("group editing: New subgroup is in the menu", chosen, || {
            self.side_text()
        });
        self.type_group_name("Delta").await;
        let added = self.comes(|| self.in_tree("Delta", 1)).await;
        self.expect(
            "group editing: a subgroup is added under its parent",
            added,
            || self.side_text(),
        );
        self.pause(300).await;

        // ---- rename ----------------------------------------------------------------------------
        let chosen = self.group_menu_of("Delta", 2, 1).await;
        self.expect("group editing: Rename is in the menu", chosen, || {
            self.side_text()
        });
        self.type_group_name("Epsilon").await;
        let renamed = self
            .comes(|| self.in_tree("Epsilon", 1) && self.side_row("Delta").is_none())
            .await;
        self.expect("group editing: the group is renamed", renamed, || {
            self.side_text()
        });
        self.pause(300).await;

        // ---- delete, see it in the bin, restore ---------------------------------------------
        let chosen = self.group_menu_of("Beta", 2, 3).await;
        let asked = chosen
            && self
                .comes(|| ui.get_has_confirm() && ui.get_confirm().title.contains("Beta"))
                .await;
        self.expect("group editing: Delete asks first", asked, || {
            format!("{:?}", ui.get_confirm().title)
        });
        ui.invoke_confirm_answer(1);
        let gone = self
            .comes(|| !self.in_tree("Beta", 0) && self.side_index("Recycle Bin").is_some())
            .await;
        self.expect("group editing: the group leaves the tree", gone, || {
            self.side_text()
        });
        self.pause(300).await;
        if self.side_row("Beta").is_none()
            && let Some(bin) = self.side_index("Recycle Bin")
        {
            ui.invoke_side_toggled(bin);
        }
        let binned = self
            .comes(|| self.side_row("Beta").is_some_and(|r| r.menu == 4))
            .await;
        self.expect(
            "group editing: the deleted group is in the Recycle Bin",
            binned,
            || self.side_text(),
        );
        let chosen = self.group_menu_of("Beta", 4, 0).await;
        let back = chosen && self.comes(|| self.in_tree("Beta", 0)).await;
        self.expect(
            "group editing: Restore brings the group back from the bin",
            back,
            || self.side_text(),
        );
        self.pause(300).await;

        // ---- a move that Esc cancels --------------------------------------------------------
        let before = self.side_text();
        let chosen = self.group_menu_of("Gamma", 2, 2).await;
        let moving = chosen
            && self
                .comes(|| ui.get_group_move_title().contains("Gamma"))
                .await;
        self.expect(
            "group editing: Move waits for the destination",
            moving,
            || format!("{:?}", ui.get_group_move_title()),
        );
        // Esc needs the focus, which the screen takes back from a timer.
        self.pause(500).await;
        self.press(Key::Escape);
        let cancelled = self.comes(|| ui.get_group_move_title().is_empty()).await;
        self.pause(300).await;
        self.expect(
            "group editing: Esc cancels a pending move and nothing moves",
            cancelled && self.in_tree("Gamma", 0),
            || format!("before {before}; now {}", self.side_text()),
        );

        // ---- a move by a click on the destination ------------------------------------------------
        let chosen = self.group_menu_of("Beta", 2, 2).await;
        let moving = chosen
            && self
                .comes(|| ui.get_group_move_title().contains("Beta"))
                .await;
        self.expect(
            "group editing: Move of another group starts",
            moving,
            || format!("{:?}", ui.get_group_move_title()),
        );
        if let Some(line) = self.side_index("Alpha") {
            ui.invoke_side_clicked(line);
        }
        let moved = self
            .comes(|| ui.get_group_move_title().is_empty() && self.in_tree("Beta", 1))
            .await;
        self.expect(
            "group editing: a click on the destination moves the group into it",
            moved,
            || self.side_text(),
        );
        // A click right after the one that picked is taken for the rest of a double click.
        self.pause(700).await;
    }

    // ---- Undo ----------------------------------------------------------------------------

    /// Delete the entry that is shown, answer the question, and wait for the notice with Undo.
    async fn delete_shown(&self, what: &str) {
        let ui = self.ui();
        ui.invoke_delete_entry();
        let asked = self.comes(|| ui.get_has_confirm()).await;
        ui.invoke_confirm_answer(1);
        let offered = self
            .comes(|| ui.get_toast_undo() && ui.get_undo_key())
            .await;
        self.expect(
            &format!("undo: the notice of deleting {what} has Undo"),
            asked && offered && ui.get_toast().contains("moved to the Recycle Bin"),
            || format!("asked {asked}, {}", self.selection_text()),
        );
        // The list and the focus follow.
        let left = self
            .comes(|| !self.titles_shown().iter().any(|t| t == what))
            .await;
        self.expect(
            &format!("undo: {what} leaves its group's list"),
            left,
            || self.selection_text(),
        );
        self.pause(400).await;
    }

    async fn restored(&self, what: &str, how: &str) {
        let back = self
            .comes(|| self.selected_is(what, false) && self.side_count("Recycle Bin") == Some(0))
            .await;
        self.expect(
            &format!("undo: {how} brings {what} back to its group, selected, and out of the bin"),
            back,
            || {
                format!(
                    "{}, bin count {:?}",
                    self.selection_text(),
                    self.side_count("Recycle Bin")
                )
            },
        );
        self.pause(300).await;
    }

    async fn undo(&self) {
        let ui = self.ui();
        self.check(
            "undo: opens the group Alpha",
            self.click_side("Alpha").await,
        );

        // ---- the button -----------------------------------------------------------------------
        let chosen = self.choose_row("Alpha one").await;
        self.expect("undo: Alpha one is shown", chosen, || self.selection_text());
        self.delete_shown("Alpha one").await;
        ui.invoke_undo_delete();
        self.restored("Alpha one", "the notice's Undo").await;

        // ---- Cmd+Z ----------------------------------------------------------------------------------
        let chosen = self.choose_row("Alpha two").await;
        self.expect("undo: Alpha two is shown", chosen, || self.selection_text());
        self.delete_shown("Alpha two").await;
        self.chord("z");
        self.restored("Alpha two", "Cmd+Z").await;

        // ---- a group ----------------------------------------------------------------------------------
        let chosen = self.group_menu_of("Gamma", 2, 3).await;
        let asked = chosen && self.comes(|| ui.get_has_confirm()).await;
        self.expect("undo: deleting a group asks", asked, || self.side_text());
        ui.invoke_confirm_answer(1);
        let offered = self
            .comes(|| ui.get_toast_undo() && !self.in_tree("Gamma", 0))
            .await;
        self.expect(
            "undo: the notice of deleting a group has Undo",
            offered,
            || format!("{}; {}", ui.get_toast(), self.side_text()),
        );
        self.pause(300).await;
        ui.invoke_undo_delete();
        let back = self
            .comes(|| {
                self.in_tree("Gamma", 0) && self.side_row("Gamma").is_some_and(|r| r.selected)
            })
            .await;
        self.expect(
            "undo: the group is back in the tree, selected",
            back,
            || self.side_text(),
        );
        self.pause(300).await;

        // ---- Settings end the offer --------------------------------------------------------------
        self.click_side("Alpha").await;
        let chosen = self.choose_row("Alpha one").await;
        self.expect("undo: Alpha one is shown again", chosen, || {
            self.selection_text()
        });
        self.delete_shown("Alpha one").await;
        ui.invoke_open_settings();
        let removed = self
            .comes(|| ui.get_has_settings() && !ui.get_toast_undo() && !ui.get_undo_key())
            .await;
        self.expect(
            "undo: opening Settings removes the Undo button",
            removed,
            || {
                format!(
                    "settings {}, button {}, Cmd+Z {}",
                    ui.get_has_settings(),
                    ui.get_toast_undo(),
                    ui.get_undo_key()
                )
            },
        );
        self.press(Key::Escape);
        let closed = self.comes(|| !ui.get_has_settings()).await;
        self.check("undo: Esc closes the settings", closed);
        self.pause(300).await;

        // ---- a permanent delete -----------------------------------------------------------------
        self.click_side("Recycle Bin").await;
        let chosen = self.choose_row("Alpha one").await;
        self.expect("undo: Alpha one is shown in the bin", chosen, || {
            self.selection_text()
        });
        ui.invoke_delete_forever();
        let asked = self.comes(|| ui.get_has_confirm()).await;
        self.forget_seen();
        ui.invoke_confirm_answer(1);
        let done = self.saw(ANSWER, |o| matches!(o, Observed::Mutated)).await;
        self.pause(300).await;
        self.expect(
            "undo: a permanent delete offers no Undo",
            asked
                && done
                && !ui.get_toast_undo()
                && !ui.get_undo_key()
                && self.side_count("Recycle Bin") == Some(0),
            || format!("asked {asked}, done {done}, {}", self.selection_text()),
        );
        self.click_side("All entries").await;
    }

    // ---- the notice --------------------------------------------------------------------------

    /// The pill is where the window's picture changes when a notice is put up: looked at in a
    /// narrow column in the middle of the window, where nothing else moves (no entry is chosen,
    /// and the search field's caret is far from it).
    async fn notice_in_the_middle(&self) {
        let ui = self.ui();
        let main = window_mode::main_default_size(&ui);
        self.check(
            "notice: the main window has its size",
            self.window_is(main).await,
        );
        self.pause(800).await;
        let without = ui.window().take_snapshot();
        ui.set_toast("A notice that is in the middle of the window".into());
        self.pause(300).await;
        let with = ui.window().take_snapshot();
        ui.set_toast("".into());
        self.pause(100).await;
        let (Ok(without), Ok(with)) = (without, with) else {
            return self.fail("notice: the window can be pictured");
        };
        if without.width() != with.width() || without.height() != with.height() {
            return self.fail("notice: the two pictures have one size");
        }
        let (width, height) = (with.width() as usize, with.height() as usize);
        let scale = f64::from(ui.window().scale_factor());
        let half = (20.0 * scale) as usize;
        let columns = (width / 2).saturating_sub(half)..(width / 2 + half).min(width);
        let changed: Vec<usize> = (0..height)
            .filter(|y| {
                columns
                    .clone()
                    .any(|x| without.as_slice()[y * width + x] != with.as_slice()[y * width + x])
            })
            .collect();
        let (Some(&top), Some(&bottom)) = (changed.first(), changed.last()) else {
            return self.fail("notice: a notice shows in the middle column of the window");
        };
        let centre = (top + bottom + 1) as f64 / 2.0 / scale;
        let tall = (bottom + 1 - top) as f64 / scale;
        let want = height as f64 / 2.0 / scale;
        self.expect(
            "notice: it is vertically centred in the window",
            (centre - want).abs() <= 2.0 && (30.0..=38.0).contains(&tall),
            || {
                format!(
                    "centre {centre:.1} pt, expected {want:.1}; height {tall:.1} pt, expected 34"
                )
            },
        );
    }

    // ---- the generator's focus ----------------------------------------------------------------

    /// From the password field: Tab to the eye, Tab to the dice, Space. So the dialog opens only
    /// if the keys were in that field. Then Space on the control that has the focus makes another
    /// password, which only the round arrow does.
    async fn open_by_dice(&self, after: &str) {
        let ui = self.ui();
        self.press(Key::Tab);
        self.press(Key::Tab);
        self.type_text(" ");
        let open = self
            .comes(|| ui.get_generator().open && !ui.get_generator().preview.is_empty())
            .await;
        self.expect(
            &format!("generator: {after}, Tab Tab Space presses the password's dice"),
            open,
            || format!("open {}", ui.get_generator().open),
        );
        self.pause(400).await;
        let first = ui.get_generator().preview;
        self.type_text(" ");
        let another = self
            .comes(|| ui.get_generator().open && ui.get_generator().preview != first)
            .await;
        self.expect(
            "generator: it opens with the focus on the control that makes another password",
            another,
            || {
                format!(
                    "open {}, preview changed {}",
                    ui.get_generator().open,
                    ui.get_generator().preview != first
                )
            },
        );
        self.pause(200).await;
    }

    /// A letter typed after the dialog closed lands in the password field.
    async fn keys_are_in_the_password(&self, how: &str) {
        let ui = self.ui();
        let closed = self.comes(|| !ui.get_generator().open).await;
        self.pause(400).await;
        let before = self.form();
        self.type_text("Q");
        self.pause(200).await;
        let now = self.form();
        let typed = now.password.chars().count() == before.password.chars().count() + 1
            && now.title == before.title
            && now.username == before.username;
        self.expect(
            &format!("generator: after {how} the focus is back in the password field"),
            closed && typed,
            || {
                format!(
                    "closed {closed}, password {} -> {} characters, title {:?}",
                    before.password.chars().count(),
                    now.password.chars().count(),
                    now.title
                )
            },
        );
    }

    async fn generator_focus(&self) {
        let ui = self.ui();
        self.check("generator: Cmd+N opens a form", self.open_new().await);
        self.pause(300).await;
        // Title, group, username, password.
        for _ in 0..3 {
            self.press(Key::Tab);
        }
        self.pause(100).await;
        let before = self.form().password.chars().count();
        self.type_text("Q");
        self.pause(200).await;
        // Outside macOS, Tab selects what is in the field it comes to, and the letter replaces it.
        let after = if cfg!(target_os = "macos") {
            before + 1
        } else {
            1
        };
        self.expect(
            "generator: Tab reaches the password field",
            self.form().password.chars().count() == after,
            || format!("{before} -> {}", self.form().password.chars().count()),
        );

        self.open_by_dice("from the password field").await;
        ui.invoke_generator_accept();
        self.keys_are_in_the_password("Accept").await;

        self.open_by_dice("after Accept").await;
        ui.invoke_generator_close();
        self.keys_are_in_the_password("Done").await;

        self.open_by_dice("after Done").await;
        self.press(Key::Escape);
        self.keys_are_in_the_password("Esc").await;
        self.check("generator: Esc left the form open", ui.get_editing());

        // The form is given up.
        self.press(Key::Escape);
        self.pause(200).await;
        if ui.get_has_confirm() {
            ui.invoke_confirm_answer(1);
        }
        let closed = self.comes(|| !ui.get_editing()).await;
        self.check("generator: the form is closed", closed);
        self.pause(300).await;
    }

    // ---- the File menu ------------------------------------------------------------------------

    /// Open…, Save and Save As… are on or off as given (macOS; there is no menu bar elsewhere).
    async fn file_menu(&self, state: &str, want: [bool; 3]) {
        if !cfg!(target_os = "macos") {
            return;
        }
        let read = || {
            let bar = nativemenu::bar();
            ["Open…", "Save", "Save As…"]
                .map(|title| nativemenu::find(&bar, &["File", title]).is_some_and(|i| i.enabled))
        };
        // The menu bar follows a turn after the window.
        let ok = self.comes(|| read() == want).await;
        self.expect(
            &format!("File menu, {state}: Open, Save, Save As are {want:?}"),
            ok,
            || format!("{:?}", read()),
        );
    }

    /// Edit the entry `Beta one` and give it this user name; the form stays open.
    async fn edit_beta(&self, user: &str) {
        let chosen = self.choose_row("Beta one").await && self.open_edit().await;
        self.expect("File menu: the form of Beta one opens", chosen, || {
            self.selection_text()
        });
        self.set_form(|d| d.username = user.into());
        self.ui().invoke_form_typed(2);
        self.pause(200).await;
    }

    /// Wait for the form to be taken and for the change to reach the file.
    async fn saved(&self) -> (bool, bool) {
        let taken = self
            .saw(ANSWER, |o| matches!(o, Observed::EntrySaved))
            .await;
        let written = self.saw(ANSWER, |o| matches!(o, Observed::Saved)).await;
        self.pause(300).await;
        (taken, written)
    }

    async fn save_and_save_as(&self) {
        let ui = self.ui();
        self.click_side("All entries").await;
        self.file_menu("browsing", [true, false, true]).await;

        self.edit_beta("saved-by-cmd-s").await;
        self.file_menu("in the form", [true, true, false]).await;
        self.forget_seen();
        // A typed Cmd+S: on macOS the menu bar takes it first.
        if cfg!(target_os = "macos") {
            nativemenu::key_down('s');
        } else {
            self.chord("s");
        }
        let (taken, written) = self.saved().await;
        self.expect(
            "File menu: Cmd+S saves the entry and closes the form",
            taken && written && !ui.get_editing(),
            || {
                format!(
                    "taken {taken}, written {written}, editing {}",
                    ui.get_editing()
                )
            },
        );

        // What the Save As panel's answer does.
        let new = self.dir_of_database().join("copy.kdbx");
        self.forget_seen();
        self.app.test_save_as(new.clone());
        let followed = self
            .comes(|| {
                self.app.current_path().as_deref() == Some(new.as_path())
                    && ui.get_file_name() == "copy.kdbx"
            })
            .await;
        let written = self.saw(ANSWER, |o| matches!(o, Observed::Saved)).await;
        self.expect(
            "Save As: the window goes on in the new file",
            followed && written,
            || format!("name {:?}, written {written}", ui.get_file_name()),
        );
        self.pause(300).await;

        self.edit_beta("after-save-as").await;
        self.forget_seen();
        ui.invoke_form_save();
        let (taken, written) = self.saved().await;
        self.check("Save As: a later edit is saved", taken && written);
    }

    pub(super) async fn recent_scenario(self: &Rc<Self>) {
        self.file_menu("on the unlock screen", [true, false, false])
            .await;
        if !self.open_database().await {
            return self.fail("unlocks");
        }
        self.notice_in_the_middle().await;
        self.group_editing().await;
        self.undo().await;
        self.generator_focus().await;
        self.save_and_save_as().await;
    }
}
