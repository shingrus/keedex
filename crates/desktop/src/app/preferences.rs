//! The settings screen's controller: a sheet over the window (the `SettingsDialog` of
//! `overlays.slint`) with "Theme", "Lock after inactivity" and "Clear the clipboard after".
//!
//! - It opens with Cmd+, (Ctrl+, off macOS), from the app menu on macOS, and from the gear at the
//!   bottom of the sidebar, while a database is open or the unlock screen is up. It does not open
//!   over a question, over a form with changes, or while a lock or quit is on its way.
//! - A choice applies at once (the idle clock takes the new time, counted from the last activity)
//!   and is written to the settings file right away, on a thread of its own, one write after the
//!   other. If the write fails a notice says so and the choice stays for this run.
//! - The theme goes to the window at once. It is also read before the window is first shown (see
//!   `App::install`), so that the first frame has it.
//! - The clipboard time goes to the worker, which uses it for the next copy, and at once for a
//!   secret already there if it is shorter.
//! - A time in the file that is none of the choices is listed as "Custom (N minutes)" for as long
//!   as the sheet is open, and stays in the file until another one is chosen.
//! - The automatic lock, a question, a lock or a quit close the sheet first (it counts like an
//!   open question). The focus goes back to the screen's own place (the search field, the
//!   password field) when it closes.
//!
//! More sections and rows are added in `SettingsDialog` with `SettingsSection` and
//! `SettingsChoice`, and their own `Settings` fields and a line here.

use std::sync::mpsc;

use super::editing::bump_refocus;
use super::*;
use crate::autolock::FormStatus;
use crate::settings::{self, Settings};

/// Where the settings are written, and the thread that writes them.
pub(super) struct SettingsWriter {
    send: mpsc::Sender<Change>,
}

/// One setting to write.
#[derive(Clone, Copy)]
enum Change {
    Idle(Option<Duration>),
    Clipboard(Duration),
    Theme(settings::Theme),
}

impl SettingsWriter {
    fn start() -> Option<Self> {
        let (send, receive) = mpsc::channel::<Change>();
        std::thread::Builder::new()
            .name("settings-write".into())
            .spawn(move || {
                for change in receive {
                    let result = match recent::config_dir() {
                        Some(dir) => match change {
                            Change::Idle(idle) => settings::save_idle(&dir, idle),
                            Change::Clipboard(time) => settings::save_clipboard(&dir, time),
                            Change::Theme(theme) => settings::save_theme(&dir, theme),
                        }
                        .map_err(|e| e.to_string()),
                        None => Err("there is no folder for the settings".to_owned()),
                    };
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = current() {
                            app.settings_written(result);
                        }
                    });
                }
            })
            .ok()?;
        Some(Self { send })
    }
}

impl App {
    /// Open the settings, if this is a moment for it (see the module docs).
    pub(super) fn open_settings(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_has_settings() || ui.get_has_password_change() {
            return;
        }
        match ui.get_screen() {
            Screen::Main => {
                if !matches!(*self.phase.borrow(), Phase::Open)
                    || self.leaving_or_asking()
                    || matches!(
                        self.auto_situation(&ui).form,
                        FormStatus::Changed | FormStatus::Saving
                    )
                {
                    return;
                }
            }
            Screen::Unlock if !ui.get_busy() => {}
            _ => return,
        }
        let current = self.auto.borrow().idle();
        let choices = settings::idle_choices(current);
        self.show_idle_choices(&ui, choices, current);
        self.show_clipboard_choices(&ui);
        self.show_theme_choices(&ui);
        self.shut_generator(&ui);
        self.drop_group_edit();
        self.drop_undo();
        ui.set_has_settings(true);
        // A copy key of the list that was waiting for a listing is not carried out behind it.
        self.list_sync.borrow_mut().drop_pending();
        self.observe(Observed::SettingsOpened);
    }

    /// The labels of the choices, and which one is chosen.
    fn show_idle_choices(
        &self,
        ui: &MainWindow,
        choices: Vec<Option<Duration>>,
        current: Option<Duration>,
    ) {
        let labels: Vec<SharedString> = choices
            .iter()
            .map(|choice| {
                let standard = settings::idle_choices(None).contains(choice);
                settings::idle_label(*choice, !standard).as_str().into()
            })
            .collect();
        let selected = choices.iter().position(|c| *c == current).unwrap_or(0);
        *self.settings_choices.borrow_mut() = choices;
        ui.set_idle_labels(ModelRc::new(VecModel::from(labels)));
        ui.set_idle_selected(selected as i32);
    }

    fn show_clipboard_choices(&self, ui: &MainWindow) {
        let choices = settings::clipboard_choices();
        let labels: Vec<SharedString> = choices
            .iter()
            .map(|choice| settings::clipboard_label(*choice).as_str().into())
            .collect();
        let current = self.clipboard_time.get();
        let selected = choices.iter().position(|c| *c == current).unwrap_or(0);
        ui.set_clipboard_labels(ModelRc::new(VecModel::from(labels)));
        ui.set_clipboard_selected(selected as i32);
    }

    fn show_theme_choices(&self, ui: &MainWindow) {
        let choices = settings::theme_choices();
        let labels: Vec<SharedString> = choices
            .iter()
            .map(|choice| settings::theme_label(*choice).into())
            .collect();
        let current = self.theme.get();
        let selected = choices.iter().position(|c| *c == current).unwrap_or(0);
        ui.set_theme_labels(ModelRc::new(VecModel::from(labels)));
        ui.set_theme_selected(selected as i32);
    }

    /// Close the sheet and give the focus back.
    pub(super) fn close_settings(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !ui.get_has_settings() {
            return;
        }
        self.close_settings_quietly(&ui);
        bump_refocus(&ui);
        self.observe(Observed::SettingsClosed);
    }

    /// Close the sheet because something else is about to take the screen (a question, a lock, a
    /// quit): the focus is that something's to give.
    pub(super) fn close_settings_quietly(&self, ui: &MainWindow) {
        if ui.get_has_settings() {
            ui.set_has_settings(false);
        }
    }

    /// A choice was made: the position in the list shown.
    pub(super) fn choose_idle(&self, index: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(choice) = usize::try_from(index)
            .ok()
            .and_then(|i| self.settings_choices.borrow().get(i).copied())
        else {
            return;
        };
        if self.auto.borrow().idle() == choice {
            return;
        }
        ui.set_idle_selected(index);
        self.idle_touched.set(true);
        self.set_idle(choice);
        self.write_setting(Change::Idle(choice));
    }

    /// The same for the clipboard time.
    pub(super) fn choose_clipboard(&self, index: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(choice) = usize::try_from(index)
            .ok()
            .and_then(|i| settings::clipboard_choices().get(i).copied())
        else {
            return;
        };
        if self.clipboard_time.get() == choice {
            return;
        }
        ui.set_clipboard_selected(index);
        self.clipboard_touched.set(true);
        self.set_clipboard_time(choice);
        self.write_setting(Change::Clipboard(choice));
    }

    /// The same for the theme.
    pub(super) fn choose_theme(&self, index: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(choice) = usize::try_from(index)
            .ok()
            .and_then(|i| settings::theme_choices().get(i).copied())
        else {
            return;
        };
        if self.theme.get() == choice {
            return;
        }
        ui.set_theme_selected(index);
        self.theme_touched.set(true);
        self.set_theme(choice);
        self.write_setting(Change::Theme(choice));
    }

    pub(super) fn set_theme(&self, theme: settings::Theme) {
        self.theme.set(theme);
        if let Some(ui) = self.ui.upgrade() {
            ui.set_force_scheme(theme.force_scheme());
        }
    }

    fn set_clipboard_time(&self, time: Duration) {
        self.clipboard_time.set(time);
        self.worker.send(Command::SetClipboardTime(time));
    }

    fn write_setting(&self, change: Change) {
        let mut writer = self.settings_writer.borrow_mut();
        if writer.is_none() {
            *writer = SettingsWriter::start();
        }
        let sent = writer.as_ref().is_some_and(|w| w.send.send(change).is_ok());
        drop(writer);
        if !sent {
            self.settings_written(Err("the writer could not be started".to_owned()));
        }
    }

    /// The settings file was written, or not.
    fn settings_written(&self, result: Result<(), String>) {
        match result {
            Ok(()) => self.observe(Observed::SettingsSaved),
            Err(error) => {
                self.toast(&format!(
                    "Could not save the setting ({error}). It is used until Keedex is closed."
                ));
                self.observe(Observed::SettingsNotSaved);
            }
        }
    }

    /// What the file said at the start, unless a choice was made since.
    pub(super) fn settings_read(&self, settings: Settings) {
        if !self.idle_touched.get() {
            self.set_idle(settings.idle);
        }
        if !self.clipboard_touched.get() {
            self.set_clipboard_time(settings.clipboard);
        }
        if !self.theme_touched.get() {
            self.set_theme(settings.theme);
        }
    }
}
