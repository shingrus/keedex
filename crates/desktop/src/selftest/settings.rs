//! The settings sheet in the real window (`KEEDEX_DESKTOP_SELFTEST=settings`): opened with the
//! keyboard, a choice made in a select's list with the keys and with a click's callback, the file that the
//! choice is written to, Tab staying inside the sheet, Esc and "Done", the moments when it does
//! not open, the automatic lock closing it, and a file that cannot be written.
//!
//! Not driven here: the application menu's "Settings…" (a native menu, not part of the window the
//! script can reach) and the gear in the sidebar (the same callback as the key; its look is in
//! the snapshots).

use super::*;
use crate::Theme;

impl Runner {
    fn settings_file(&self) -> String {
        let dir = std::env::var_os("KEEDEX_DESKTOP_CONFIG_DIR").expect("the harness names it");
        std::fs::read_to_string(std::path::Path::new(&dir).join("settings.txt")).unwrap_or_default()
    }

    fn idle_labels(&self) -> Vec<String> {
        let model = self.ui().get_idle_labels();
        (0..model.row_count())
            .filter_map(|i| model.row_data(i))
            .map(|s| s.to_string())
            .collect()
    }

    async fn written(&self) -> bool {
        self.saw(Duration::from_secs(5), |o| {
            matches!(o, Observed::SettingsSaved)
        })
        .await
    }

    pub(super) async fn settings_scenario(self: &Rc<Self>) {
        let ui = self.ui();
        let minutes = |n: u64| Some(Duration::from_secs(n * 60));

        // ---- the sheet over the unlock screen (the file says 20 minutes: not one of the choices) ----
        self.check(
            "the idle time is read from the settings file (20 minutes)",
            self.until(Duration::from_secs(5), || {
                self.app.test_idle() == minutes(20)
            })
            .await,
        );
        self.chord(",");
        self.settle().await;
        self.check(
            "Cmd+, opens the settings over the unlock screen",
            ui.get_has_settings() && ui.get_screen() == Screen::Unlock,
        );
        self.press(Key::Escape);
        self.settle().await;
        self.check(
            "Esc closes it",
            !ui.get_has_settings() && ui.get_screen() == Screen::Unlock,
        );
        self.check("the password can still be typed after it", {
            self.type_text("x");
            self.settle().await;
            ui.get_unlock_typed() == 1
        });

        // ---- over the main screen ---------------------------------------------------------------
        self.check("unlocks", self.open_database().await);
        self.chord(",");
        self.settle().await;
        self.check("Cmd+, opens the settings", ui.get_has_settings());
        self.check(
            "the choices are the seven and the file's own time, which is shown as chosen",
            self.idle_labels()
                == [
                    "1 minute",
                    "3 minutes",
                    "5 minutes",
                    "15 minutes",
                    "Custom (20 minutes)",
                    "30 minutes",
                    "1 hour",
                    "Never",
                ]
                && ui.get_idle_selected() == 4,
        );
        self.snap("43-settings").await;
        // The theme select has the opening focus; the idle one is next.
        self.press(Key::Tab);
        self.settle().await;

        // ---- a choice applies at once and is written ----------------------------------------------
        self.press(Key::Return);
        self.settle().await;
        let opened = ui.global::<SelectProbe>().get_open();
        self.press(Key::Escape);
        self.settle().await;
        self.check(
            "Return opens the list and Esc closes the list only",
            opened && !ui.global::<SelectProbe>().get_open() && ui.get_has_settings(),
        );
        self.forget_seen();
        // Up opens the list on the chosen row, Up again moves to the one above, Return takes it.
        self.press(Key::UpArrow);
        self.settle().await;
        self.press(Key::UpArrow);
        self.press(Key::Return);
        let saved = self.written().await;
        self.check(
            "the keys choose 15 minutes in the list: it applies at once and is written to the file",
            ui.get_idle_selected() == 3
                && self.app.test_idle() == minutes(15)
                && saved
                && self.settings_file() == "# mine\nidle_minutes = 15\n",
        );
        self.check(
            "the custom time stays on the list while the sheet is open",
            self.idle_labels().len() == 8,
        );
        self.forget_seen();
        ui.invoke_choose_idle(0);
        let saved = self.written().await;
        self.check(
            "1 minute is chosen, applied and written",
            ui.get_idle_selected() == 0
                && self.app.test_idle() == minutes(1)
                && saved
                && self.settings_file() == "# mine\nidle_minutes = 1\n",
        );
        self.forget_seen();
        ui.invoke_choose_idle(7);
        let saved = self.written().await;
        self.check(
            "Never is chosen, applied and written as 0",
            self.app.test_idle().is_none()
                && saved
                && self.settings_file() == "# mine\nidle_minutes = 0\n",
        );
        self.forget_seen();
        ui.invoke_choose_idle(2);
        let saved = self.written().await;
        self.check(
            "5 minutes is chosen again",
            self.app.test_idle() == minutes(5)
                && saved
                && self.settings_file() == "# mine\nidle_minutes = 5\n",
        );

        // ---- the theme -------------------------------------------------------------------------------
        // Nothing was chosen yet (the file has no theme line), so this is the system's look.
        let system_dark = ui.global::<Theme>().get_dark();
        self.forget_seen();
        ui.invoke_choose_theme(2);
        let saved = self.written().await;
        self.settle().await;
        self.check(
            "Dark is chosen, applied and written",
            ui.get_theme_selected() == 2
                && ui.get_force_scheme() == 2
                && ui.global::<Theme>().get_dark()
                && saved
                && self.settings_file() == "# mine\nidle_minutes = 5\ntheme = dark\n",
        );
        self.forget_seen();
        ui.invoke_choose_theme(1);
        let saved = self.written().await;
        self.settle().await;
        self.check(
            "Light is chosen, applied and written",
            ui.get_theme_selected() == 1
                && ui.get_force_scheme() == 1
                && !ui.global::<Theme>().get_dark()
                && saved
                && self.settings_file() == "# mine\nidle_minutes = 5\ntheme = light\n",
        );
        self.forget_seen();
        ui.invoke_choose_theme(0);
        let saved = self.written().await;
        self.settle().await;
        self.check(
            "System is chosen again, with the system's look",
            ui.get_theme_selected() == 0
                && ui.get_force_scheme() == 0
                && ui.global::<Theme>().get_dark() == system_dark
                && saved
                && self.settings_file() == "# mine\nidle_minutes = 5\ntheme = system\n",
        );

        // ---- Tab stays inside the sheet --------------------------------------------------------
        // Clipboard select, the browser switch, Done, the theme, idle and clipboard selects, the
        // switch, Done. (Where the sheet has no browser section, no switch.)
        let tabs = if ui.get_browser_available() { 8 } else { 6 };
        for _ in 0..tabs {
            self.press(Key::Tab);
        }
        self.press(Key::Return);
        self.settle().await;
        self.check(
            "Tab goes from the choices to Done and round again, never out of the sheet: Return on it closes",
            !ui.get_has_settings(),
        );
        self.check(
            "the screen behind is as it was",
            ui.get_screen() == Screen::Main && !ui.get_editing(),
        );

        // ---- not over a form with changes, nor over a question --------------------------------------
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Half typed");
        self.chord(",");
        self.settle().await;
        self.check(
            "the settings do not open over a form with changes",
            !ui.get_has_settings() && ui.get_editing(),
        );
        self.press(Key::Escape);
        self.settle().await;
        self.check("closing the form asks", ui.get_has_confirm());
        self.chord(",");
        self.settle().await;
        self.check(
            "nor over a question",
            !ui.get_has_settings() && ui.get_has_confirm(),
        );
        ui.invoke_confirm_answer(1);
        self.settle().await;
        self.check("the form is given up", !ui.get_editing());

        // ---- a time that is not on the list is kept until another is chosen ----------------------------
        self.chord(",");
        self.settle().await;
        self.check(
            "reopened: 5 minutes is chosen and there is no custom time any more",
            ui.get_has_settings() && ui.get_idle_selected() == 2 && self.idle_labels().len() == 7,
        );
        self.press(Key::Escape);
        self.settle().await;

        // ---- the automatic lock closes the sheet and goes on ---------------------------------------------
        self.app.test_set_idle(Some(Duration::from_secs(4)));
        self.chord(",");
        self.settle().await;
        self.check("the sheet is open", ui.get_has_settings());
        self.forget_seen();
        let locked = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Locked))
            .await;
        self.settle().await;
        self.check(
            "the lock closes the sheet and goes on",
            locked && !ui.get_has_settings() && ui.get_screen() == Screen::Unlock,
        );

        // ---- a file that cannot be written ---------------------------------------------------------------
        let dir = std::path::PathBuf::from(
            std::env::var_os("KEEDEX_DESKTOP_CONFIG_DIR").expect("the harness names it"),
        );
        let file = dir.join("settings.txt");
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::create_dir(&file);
        self.app.test_set_idle(minutes(5));
        self.check("unlocks", self.open_database().await);
        self.chord(",");
        self.settle().await;
        self.forget_seen();
        ui.invoke_choose_idle(3);
        let failed = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::SettingsNotSaved)
            })
            .await;
        self.settle().await;
        self.check(
            "a file that cannot be written says so, and the choice stays for this run",
            failed
                && ui.get_toast().starts_with("Could not save the setting")
                && self.app.test_idle() == minutes(15)
                && ui.get_idle_selected() == 3,
        );
        self.snap("44-settings-not-saved").await;
        let _ = std::fs::remove_dir(&file);
        self.press(Key::Escape);
    }
}
