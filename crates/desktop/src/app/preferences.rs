//! The settings screen's controller: a sheet over the window (the `SettingsDialog` of
//! `overlays.slint`) with "Theme", "Lock after inactivity" and "Clear the clipboard after".
//!
//! - It opens with Cmd+, (Ctrl+, off macOS), from the app menu on macOS, and from the gear at the
//!   bottom of the sidebar, while a database is open or the unlock screen is up. It does not open
//!   over a question, over a form with changes, or while a lock or quit is on its way.
//! - A choice applies at once (the idle clock takes the new time, counted from the last activity)
//!   and is written to the settings file right away, on a thread of its own, one write after the
//!   other. If the write fails a notice says so and the choice stays for this run.
//! - The theme goes to the window at once. At the start the file is read once, before the window
//!   is first shown (see `App::install`), so that the first frame has the theme.
//! - A forced Light or Dark is also given to the native window, for its title bar (see
//!   `App::apply_native_theme`). While it is forced the window system may not say that the
//!   system's look changed, so choosing System asks for it again and keeps
//!   the answer in `system-scheme`.
//! - The widths of the sidebar and of the entry list are not on the sheet: they are read with the
//!   theme, and one is written when a drag of that pane's edge ends (or a double click puts the
//!   start width back).
//! - "Browser integration" and the connected browsers are `browsers`'.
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

use slint::winit_030::winit::window::Theme as WinitTheme;

use super::editing::bump_refocus;
use super::*;
use crate::autolock::FormStatus;
use crate::panes::Pane;
use crate::settings;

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
    Width(Pane, u32),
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
                            Change::Width(pane, width) => settings::save_width(&dir, pane, width),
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
    /// Whether this is a moment for the settings or the list of shortcuts.
    fn can_open_sheet(&self, ui: &MainWindow) -> bool {
        // A question has the keys (the unlock screen's shortcut still reaches here).
        if ui.get_has_password_change() || ui.get_has_confirm() {
            return false;
        }
        match ui.get_screen() {
            Screen::Main => {
                matches!(*self.phase.borrow(), Phase::Open)
                    && !self.leaving_or_asking()
                    && !matches!(
                        self.auto_situation(ui).form,
                        FormStatus::Changed | FormStatus::Saving
                    )
            }
            Screen::Unlock => !ui.get_busy(),
            _ => false,
        }
    }

    /// What goes before a sheet comes up: the other one, the generator, what was half done.
    fn clear_for_sheet(&self, ui: &MainWindow) {
        self.close_settings_quietly(ui);
        self.shut_generator(ui);
        self.drop_group_edit();
        self.drop_undo();
        // A copy key of the list that was waiting for a listing is not carried out behind it.
        self.list_sync.borrow_mut().drop_pending();
    }

    /// Help > Shortcuts: at the moments the settings can open.
    pub(super) fn open_shortcuts(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_has_shortcuts() || !self.can_open_sheet(&ui) {
            return;
        }
        self.clear_for_sheet(&ui);
        ui.set_has_shortcuts(true);
    }

    pub(super) fn close_shortcuts(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_has_shortcuts() {
            ui.set_has_shortcuts(false);
            bump_refocus(&ui);
        }
    }

    /// Open the settings, if this is a moment for it (see the module docs).
    pub(super) fn open_settings(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_has_settings() || !self.can_open_sheet(&ui) {
            return;
        }
        let current = self.auto.borrow().idle();
        let choices = settings::idle_choices(current);
        self.show_idle_choices(&ui, choices, current);
        self.show_clipboard_choices(&ui);
        self.show_theme_choices(&ui);
        self.show_browsers();
        self.clear_for_sheet(&ui);
        ui.set_has_settings(true);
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

    /// Close the sheet (the settings, or the list of shortcuts) because something else is about to
    /// take the screen (a question, a lock, a quit): the focus is that something's to give.
    pub(super) fn close_settings_quietly(&self, ui: &MainWindow) {
        if ui.get_has_settings() {
            ui.set_has_settings(false);
        }
        if ui.get_has_shortcuts() {
            ui.set_has_shortcuts(false);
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
        self.set_theme(choice);
        self.write_setting(Change::Theme(choice));
    }

    /// The width the file has for a pane, given to the window.
    pub(super) fn set_pane_width(&self, pane: Pane, width: u32) {
        self.width_saved(pane).set(width);
        if let Some(ui) = self.ui.upgrade() {
            set_wished(&ui, pane, width as f32);
        }
    }

    /// A pane may have a new width: write it if it is not the one in the file.
    pub(super) fn pane_resized(&self, pane: Pane) {
        let Some(ui) = self.ui.upgrade() else { return };
        let wished = match pane {
            Pane::Sidebar => ui.get_sidebar_wished(),
            Pane::List => ui.get_list_wished(),
        };
        let width = pane.within(wished.round() as u32);
        if width == self.width_saved(pane).get() {
            return;
        }
        self.width_saved(pane).set(width);
        self.write_setting(Change::Width(pane, width));
    }

    /// Put a pane's start width back.
    pub(super) fn reset_pane(&self, pane: Pane) {
        let Some(ui) = self.ui.upgrade() else { return };
        set_wished(&ui, pane, pane.limits().start as f32);
        self.pane_resized(pane);
    }

    fn width_saved(&self, pane: Pane) -> &Cell<u32> {
        match pane {
            Pane::Sidebar => &self.sidebar_saved,
            Pane::List => &self.list_saved,
        }
    }

    pub(super) fn set_theme(&self, theme: settings::Theme) {
        self.theme.set(theme);
        if let Some(ui) = self.ui.upgrade() {
            ui.set_force_scheme(theme.force_scheme());
            self.apply_native_theme(&ui);
        }
    }

    /// Force the chosen look on the native window (title bar included), or give the window back to
    /// the system and learn the system's look, which Slint may no longer know. Nothing happens
    /// while there is no native window yet (see `theme_new_window`).
    fn apply_native_theme(&self, ui: &MainWindow) {
        use slint::winit_030::WinitWindowAccessor;

        let theme = self.theme.get();
        ui.window().with_winit_window(|w| {
            w.set_theme(native_theme(theme));
            if theme == settings::Theme::System
                && let Some(system) = w.theme()
            {
                ui.set_system_scheme(system_scheme(system));
            }
        });
    }

    /// At the start the theme is applied before there is a native window: force a saved Light or
    /// Dark on it as soon as it exists. (System needs nothing.)
    pub(super) fn theme_new_window(&self) {
        use slint::winit_030::WinitWindowAccessor;

        if self.theme.get() == settings::Theme::System {
            return;
        }
        let Some(ui) = self.ui.upgrade() else { return };
        // It fails only without an event loop or a winit window, and then there is no title
        // bar to colour.
        let _ = slint::spawn_local(async move {
            if ui.window().winit_window().await.is_ok()
                && let Some(app) = current()
            {
                app.apply_native_theme(&ui);
            }
        });
    }

    /// The window system says the system's look changed.
    pub(crate) fn system_theme_changed(&self, theme: WinitTheme) {
        if self.theme.get() == settings::Theme::System {
            if let Some(ui) = self.ui.upgrade() {
                ui.set_system_scheme(system_scheme(theme));
            }
        } else {
            // Windows has just put the system's look on the title bar, over the forced one.
            self.restore_native_theme();
        }
    }

    /// Windows only: put a forced look back on the title bar. winit's `set_theme` there does not
    /// remember the choice, so any "settings changed" message of the system puts the system's look
    /// back, with no event if that look did not change.
    pub(crate) fn restore_native_theme(&self) {
        if cfg!(windows)
            && self.theme.get() != settings::Theme::System
            && let Some(ui) = self.ui.upgrade()
        {
            self.apply_native_theme(&ui);
        }
    }

    pub(super) fn set_clipboard_time(&self, time: Duration) {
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
}

/// The width the window is to want for a pane.
fn set_wished(ui: &MainWindow, pane: Pane, width: f32) {
    match pane {
        Pane::Sidebar => ui.set_sidebar_wished(width),
        Pane::List => ui.set_list_wished(width),
    }
}

/// What the native window is told: a forced look, or `None` for the system's.
fn native_theme(theme: settings::Theme) -> Option<WinitTheme> {
    match theme {
        settings::Theme::System => None,
        settings::Theme::Light => Some(WinitTheme::Light),
        settings::Theme::Dark => Some(WinitTheme::Dark),
    }
}

/// The value of `system-scheme` for a look the window system reports.
fn system_scheme(theme: WinitTheme) -> i32 {
    match theme {
        WinitTheme::Light => 1,
        WinitTheme::Dark => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_forced_theme_is_given_to_the_native_window() {
        assert_eq!(native_theme(settings::Theme::System), None);
        assert_eq!(
            native_theme(settings::Theme::Light),
            Some(WinitTheme::Light)
        );
        assert_eq!(native_theme(settings::Theme::Dark), Some(WinitTheme::Dark));
    }

    #[test]
    fn the_system_scheme_uses_the_numbers_of_the_forced_one() {
        for (theme, choice) in [
            (WinitTheme::Light, settings::Theme::Light),
            (WinitTheme::Dark, settings::Theme::Dark),
        ] {
            assert_eq!(system_scheme(theme), choice.force_scheme());
        }
    }
}
