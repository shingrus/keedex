//! What sits over the main window, as pictures (`KEEDEX_DESKTOP_SELFTEST=overlayview`, with the
//! database of `examples/make_mockup_vault.rs`): every state of the mockups' screens 11 (the
//! questions), 12 (banners and toasts), 13 (the settings sheet) and 14 (the draft banner), with
//! the mockups' own words, so that the pictures can be laid over the mockups' and measured. The
//! window is 860 x 520 pt (the settings sheet's states, 860 x 640, as the mockup's 13a). The
//! states that need a real event (a save that failed, a master key changed by another program, a
//! merge, a copy kept by an earlier session, a draft) are put on the window by
//! `App::test_show_state`, which builds them with the functions the real events use; the
//! questions are not answered.

use super::*;

/// A banner as the mockup words it, and the buttons it has.
struct Banner {
    state: &'static str,
    name: &'static str,
    message: &'static str,
    buttons: [&'static str; 2],
}

const BANNERS: [Banner; 5] = [
    Banner {
        state: "banner-save-failed",
        name: "72-banner-12a-save-failed",
        message: "Your changes are not saved. The file keeps being changed by another program.",
        buttons: ["Retry", ""],
    },
    Banner {
        state: "banner-merge-conflict",
        name: "72-banner-12b-merge-conflict",
        message: "1 entry was changed here and in another program. The newer version was kept; \
                  the other is in its history.",
        buttons: ["Show", "Dismiss"],
    },
    Banner {
        state: "banner-key-changed",
        name: "72-banner-12d-key-changed-unsaved",
        message: "The master key of this database was changed by another program, so your \
                  changes cannot be saved in it. Keedex does not overwrite it.",
        buttons: ["Save a copy…", "Try again"],
    },
    Banner {
        state: "banner-key-changed-clean",
        name: "72-banner-12e-key-changed-clean",
        message: "The master key of this database was changed by another program. Lock the \
                  database and unlock it again with the new key.",
        buttons: ["Lock", ""],
    },
    Banner {
        state: "banner-recovered",
        name: "72-banner-12f-copy-kept",
        message: "Unsaved changes from an earlier session were kept in \
                  Work.recovered-1797893119.kdbx, next to the database. The copy opens with the \
                  master key you used then (the old one, if it was changed since).",
        buttons: ["Dismiss", ""],
    },
];

impl Runner {
    async fn overlay_at(&self, width: f64, height: f64) {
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

    async fn overlay_snap(&self, name: &str) {
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        self.snap(name).await;
    }

    /// A question, as the mockup words it.
    async fn question(
        &self,
        state: &str,
        name: &str,
        title: &str,
        message: &str,
        buttons: &[&str],
    ) {
        let ui = self.ui();
        self.app.test_show_state(state);
        self.settle().await;
        let data = ui.get_confirm();
        let mut shown = vec![data.cancel.to_string()];
        if !data.secondary.is_empty() {
            shown.push(data.secondary.to_string());
        }
        shown.push(data.primary.to_string());
        self.check(
            &format!("{name}: the question says what the mockup says"),
            ui.get_has_confirm()
                && data.title == title
                && data.message == message
                && shown == buttons,
        );
        self.overlay_snap(name).await;
        self.app.test_show_state("none");
        // The window gives the focus back to the search field a moment after a question is answered.
        sleep(Duration::from_millis(700)).await;
        self.check(&format!("{name}: it is answered"), !ui.get_has_confirm());
    }

    /// `KEEDEX_DESKTOP_OVERLAY_GROUPS=confirm,banner,toast,settings` runs only those groups (to
    /// measure one after a change); without it all four run.
    fn overlay_group(&self, group: &str) -> bool {
        std::env::var("KEEDEX_DESKTOP_OVERLAY_GROUPS")
            .map(|only| only.split(',').any(|g| g == group))
            .unwrap_or(true)
    }

    pub(super) async fn overlayview_scenario(self: &Rc<Self>) {
        let ui = self.ui();
        let opened = self.unlock_now().await;
        self.check("unlocks", opened);
        self.lists().await;
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        // The window looks at the file by itself every few seconds, and takes a banner that the
        // file no longer warrants away (the master key): not while the pictures are taken.
        self.app.pause_file_checks();
        self.overlay_at(860.0, 520.0).await;

        // 11: the questions.
        if self.overlay_group("confirm") {
            // The questions of the hooks are about the list's first entry.
            let first = ui.get_entries().row_data(0).map(|row| row.title);
            let for_good = format!("Delete “{}” for good?", first.unwrap_or_default());
            self.question(
                "confirm-bin",
                "70-confirm-11a-delete-in-bin",
                &for_good,
                "It is removed from the Recycle Bin and cannot be brought back.",
                &["Cancel", "Delete permanently"],
            )
            .await;
            self.question(
            "confirm-no-bin",
            "70-confirm-11b-delete-no-bin",
            &for_good,
            "This database has no recycle bin, so the entry would be deleted for good and cannot \
             be brought back.",
            &["Cancel", "Delete permanently"],
        )
        .await;
            self.question(
                "confirm-empty-bin",
                "70-confirm-11c-empty-bin",
                "Empty the Recycle Bin?",
                "Everything in it is deleted for good and cannot be brought back.",
                &["Cancel", "Empty the bin"],
            )
            .await;
            self.question(
                "confirm-discard",
                "70-confirm-11d-discard",
                "Discard your changes?",
                "The changes to this entry have not been saved.",
                &["Keep editing", "Discard changes"],
            )
            .await;
            self.question(
                "confirm-discard-lock",
                "70-confirm-11e-discard-lock",
                "Discard your changes and lock?",
                "The changes to the entry you are editing have not been saved.",
                &["Keep editing", "Discard and lock"],
            )
            .await;
            self.question(
                "confirm-blocked",
                "70-confirm-11f-not-saved",
                "Your changes are not saved",
                "The file keeps being changed by another program.",
                &["Cancel", "Discard and lock", "Save again"],
            )
            .await;
            self.question(
                "confirm-blocked-key",
                "70-confirm-11g-key-changed",
                "Your changes are not saved",
                "The master key of this database was changed by another program, so your changes \
             cannot be saved in it. Keedex does not overwrite it.",
                &["Cancel", "Discard and lock", "Save a copy and lock"],
            )
            .await;
            self.question(
            "confirm-blocked-owed",
            "70-confirm-11h-versions-owed",
            "Some versions are not saved yet",
            "Versions of entries from this device that the file lacks are not written to it yet. \
             The file keeps being changed by another program. If you discard and lock, those \
             versions are lost.",
            &["Cancel", "Discard and lock", "Save again"],
        )
        .await;
        }

        // 12: the banners.
        if self.overlay_group("banner") {
            for b in BANNERS {
                self.app.test_show_state(b.state);
                self.settle().await;
                let data = ui.get_banner();
                self.check(
                    &format!("{}: the banner says what the mockup says", b.name),
                    data.kind != 0
                        && data.message == b.message
                        && data.action1 == b.buttons[0]
                        && data.action2 == b.buttons[1],
                );
                if b.state == "banner-key-changed-clean" {
                    // The sidebar says the file changed (what the window's look at the file says).
                    ui.set_status_text("File changed on disk".into());
                }
                if b.state == "banner-save-failed" {
                    self.check(
                        "the sidebar says the changes are not saved",
                        ui.get_save_text() == "Not saved" && ui.get_save_problem(),
                    );
                }
                self.overlay_snap(b.name).await;
            }
            // 14: the draft banner (the app's words are its own: they say why).
            self.app.test_show_state("banner-draft");
            self.settle().await;
            self.check(
                "the draft banner names the draft",
                ui.get_banner().kind == 1
                    && ui
                        .get_banner()
                        .message
                        .contains("“Production database (draft)”"),
            );
            self.overlay_snap("73-banner-14-draft").await;
            self.app.test_show_state("none");
            self.settle().await;
            self.check("no banner is left", ui.get_banner().kind == 0);
        }

        // 12c, 12g, 12h: the toasts, on the plain window.
        if self.overlay_group("toast") {
            let toasts = [
                (
                    "74-toast-12c-merged",
                    "Merged changes from another program: 1 entry updated, 1 entry added",
                ),
                ("74-toast-12g-password", "Password copied · clears in 30 s"),
                ("74-toast-12h-username", "Username copied · clears in 30 s"),
                ("74-toast-12h-code", "Code copied · clears in 30 s"),
                (
                    "74-toast-12h-not-cleared",
                    "Could not clear the clipboard. Copy something else to replace it.",
                ),
                (
                    "74-toast-12h-binned",
                    "“Production database” moved to the Recycle Bin",
                ),
                ("74-toast-12h-emptied", "The Recycle Bin was emptied"),
                ("74-toast-12h-finish", "Finish editing this entry first."),
            ];
            self.app.test_show_state("saved");
            ui.set_status_text("File unchanged".into());
            for (name, text) in toasts {
                ui.set_toast(text.into());
                self.overlay_snap(name).await;
            }
            ui.set_toast("".into());
        }

        // 13: the settings sheet, in a window as tall as the mockup's 13a.
        if !self.overlay_group("settings") {
            return;
        }
        self.overlay_at(860.0, 640.0).await;
        self.app.test_set_idle(Some(Duration::from_secs(5 * 60)));
        ui.invoke_open_settings();
        self.settle().await;
        self.check("the settings open", ui.get_has_settings());
        self.check(
            "the choices are the mockup's 13a",
            ui.get_idle_selected() == 1
                && self.idle_label_list()
                    == [
                        "1 minute",
                        "5 minutes",
                        "15 minutes",
                        "30 minutes",
                        "1 hour",
                        "Never",
                    ],
        );
        self.overlay_snap("75-settings-13a-choices").await;
        ui.invoke_close_settings();
        self.settle().await;
        self.app.test_set_idle(Some(Duration::from_secs(20 * 60)));
        ui.invoke_open_settings();
        self.settle().await;
        self.check(
            "the file's own time is listed and chosen (13b)",
            ui.get_has_settings()
                && ui.get_idle_selected() == 3
                && self.idle_label_list()[3] == "Custom (20 minutes)",
        );
        self.overlay_snap("75-settings-13b-custom").await;
        ui.invoke_close_settings();
        self.settle().await;
    }

    fn idle_label_list(&self) -> Vec<String> {
        let model = self.ui().get_idle_labels();
        (0..model.row_count())
            .filter_map(|i| model.row_data(i))
            .map(|s| s.to_string())
            .collect()
    }
}
