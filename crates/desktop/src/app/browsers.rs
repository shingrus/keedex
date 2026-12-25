//! The window's end of the browser integration (`crate::browser`): the settings' switch and
//! rows, the "Connect … to Keedex?" question, and telling the service when there is no open
//! database on the screen.
//!
//! The worker may hold a database that the window no longer shows (a lock on its way, an
//! automatic lock that waits or could not drop the vault), so browsers are answered from it only
//! while [`App::database_shown`] says so. [`App::sync_browser_state`] is the one place that
//! tells the service that it is so; it is called after every answer of the worker, when a close
//! is asked for, when the automatic lock masks the screen, when a lock is put off for a save,
//! and when the person is back.

use std::sync::Arc;

use super::editing::Confirm;
use super::*;
use crate::browser::{EnableError, PairAnswer, Report, Ui};
use crate::foreground;

/// What the service asks of the window, on its listener threads: each call hops to the UI
/// thread. (A question whose hop is never run is dropped, which answers "unavailable".)
struct WindowUi;

fn on_app(what: impl FnOnce(&App) + Send + 'static) -> bool {
    slint::invoke_from_event_loop(move || {
        if let Some(app) = current() {
            what(&app);
        }
    })
    .is_ok()
}

impl Ui for WindowUi {
    fn ask_pair(&self, name: String, answer: PairAnswer) -> bool {
        on_app(move |app| app.ask_to_connect(name, answer))
    }

    fn withdraw_pair(&self) {
        on_app(App::drop_connect_question);
    }

    fn bring_forward(&self) {
        on_app(App::bring_forward);
    }

    fn paired_changed(&self) {
        on_app(App::show_browsers);
    }
}

/// The notice when the integration cannot be switched on.
fn enable_notice(error: &EnableError) -> &'static str {
    match error {
        EnableError::HelperMissing => {
            "Browser integration could not be switched on: its helper program is missing."
        }
        EnableError::NoFolder => {
            "Browser integration could not be switched on: there is no folder for the settings."
        }
        EnableError::InUse => {
            "Browser integration could not be switched on: another Keedex is already running."
        }
        EnableError::Socket => {
            "Browser integration could not be switched on: browsers cannot be listened for."
        }
        EnableError::Unsupported => {
            "Browser integration could not be switched on: it does not work on this system yet."
        }
    }
}

/// The notice for what could not be done while switching on (`on`) or off, if anything.
fn report_notice(report: &Report, on: bool) -> Option<String> {
    let mut said = Vec::new();
    if let Some((last, rest)) = report.failed_browsers.split_last() {
        let names = if rest.is_empty() {
            (*last).to_owned()
        } else {
            format!("{} and {last}", rest.join(", "))
        };
        said.push(if on {
            format!("Could not set up {names}.")
        } else {
            format!("Could not remove the setup of {names}.")
        });
    }
    if report.not_saved {
        said.push("Could not save the setting. It is used until Keedex is closed.".to_owned());
    }
    (!said.is_empty()).then(|| said.join(" "))
}

const DISCONNECT_NOT_SAVED: &str =
    "Could not save the setting. The browser is disconnected until Keedex is closed.";

impl App {
    /// Make the service and wire the settings' callbacks. Nothing is listened for yet: see
    /// [`App::start_browsers`].
    pub(super) fn wire_browsers(ui: &MainWindow, app: &Rc<App>) {
        let service = BrowserService::new(
            recent::config_dir(),
            app.worker.browser_handle(),
            Arc::new(WindowUi),
        );
        *app.browser.borrow_mut() = Some(service);
        ui.on_toggle_browser({
            let app = app.clone();
            move || app.toggle_browser()
        });
        ui.on_disconnect_browser({
            let app = app.clone();
            move |index| app.disconnect_browser(index)
        });
    }

    /// At the start of the app, if the person has the integration on: listen, and write the
    /// manifests again (the app may have been moved). Quietly: the switch shows how it went.
    pub(super) fn start_browsers(&self) {
        if let Some(service) = self.browser.borrow_mut().as_mut()
            && service.enabled()
        {
            let _ = service.enable();
        }
        self.show_browsers();
    }

    /// Quit: stop listening.
    pub(crate) fn stop_browsers(&self) {
        if let Ok(mut browser) = self.browser.try_borrow_mut()
            && let Some(service) = browser.as_mut()
        {
            service.shutdown();
        }
    }

    /// Put the integration's state into the settings: the switch and the connected browsers.
    pub(super) fn show_browsers(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let (on, paired) = match self.browser.borrow().as_ref() {
            Some(service) if service.listening() => (true, service.paired()),
            _ => (false, Vec::new()),
        };
        let (hashes, names): (Vec<String>, Vec<SharedString>) = paired
            .into_iter()
            .map(|paired| (paired.hash, SharedString::from(paired.name.as_str())))
            .unzip();
        *self.browser_rows.borrow_mut() = hashes;
        ui.set_browser_on(on);
        ui.set_browser_names(ModelRc::new(VecModel::from(names)));
    }

    fn toggle_browser(&self) {
        let notice = {
            let mut browser = self.browser.borrow_mut();
            let Some(service) = browser.as_mut() else {
                return;
            };
            if service.listening() {
                report_notice(&service.disable(), false)
            } else {
                match service.enable() {
                    Ok(report) => report_notice(&report, true),
                    Err(error) => Some(enable_notice(&error).to_owned()),
                }
            }
        };
        // Switched off: a question of a browser goes with it.
        if !self.listening_for_browsers() {
            self.drop_connect_question();
        }
        self.show_browsers();
        if let Some(notice) = notice {
            self.toast(&notice);
        }
    }

    fn disconnect_browser(&self, index: i32) {
        let hash = usize::try_from(index)
            .ok()
            .and_then(|i| self.browser_rows.borrow().get(i).cloned());
        let Some(hash) = hash else { return };
        let written = self
            .browser
            .borrow_mut()
            .as_mut()
            .map(|service| service.disconnect(&hash));
        self.show_browsers();
        if matches!(written, Some(Err(_))) {
            self.toast(DISCONNECT_NOT_SAVED);
        }
    }

    fn listening_for_browsers(&self) -> bool {
        self.browser
            .borrow()
            .as_ref()
            .is_some_and(BrowserService::listening)
    }

    /// A browser asks to be connected. If this is no moment to ask, `answer` is dropped here,
    /// which tells the browser "unavailable".
    fn ask_to_connect(&self, name: String, answer: PairAnswer) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !self.listening_for_browsers() || !self.can_ask_to_connect(&ui) {
            return;
        }
        foreground::bring_forward(&ui);
        self.ask(Confirm::ConnectBrowser {
            name,
            answer: Some(answer),
        });
    }

    /// A browser waits for the database to be unlocked: only the window comes forward.
    fn bring_forward(&self) {
        if let Some(ui) = self.ui.upgrade() {
            foreground::bring_forward(&ui);
        }
    }

    /// Browsers are answered as if the database were locked, from now on.
    pub(super) fn hide_from_browsers(&self) {
        if let Ok(browser) = self.browser.try_borrow()
            && let Some(service) = browser.as_ref()
        {
            service.set_hidden(true);
        }
    }

    /// Tell the service whether the open database is on the screen (see the module docs).
    pub(super) fn sync_browser_state(&self) {
        let Ok(browser) = self.browser.try_borrow() else {
            return;
        };
        let Some(service) = browser.as_ref() else {
            return;
        };
        let shown = self.database_shown();
        // Those who wait for an unlock are told when it has become theirs.
        if service.set_hidden(!shown) && shown {
            service.vault_opened();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_reason_has_its_own_plain_notice() {
        let notices = [
            EnableError::HelperMissing,
            EnableError::NoFolder,
            EnableError::InUse,
            EnableError::Socket,
            EnableError::Unsupported,
        ]
        .map(|error| enable_notice(&error));
        for (at, notice) in notices.iter().enumerate() {
            assert!(notice.starts_with("Browser integration could not be switched on: "));
            assert!(!notices[..at].contains(notice));
        }
    }

    #[test]
    fn what_could_not_be_done_names_the_browsers() {
        let report = |failed: &[&'static str], not_saved| Report {
            failed_browsers: failed.to_vec(),
            not_saved,
        };
        assert_eq!(report_notice(&report(&[], false), true), None);
        assert_eq!(
            report_notice(&report(&["Brave"], false), true).as_deref(),
            Some("Could not set up Brave.")
        );
        assert_eq!(
            report_notice(&report(&["Chromium", "Brave", "Vivaldi"], false), false).as_deref(),
            Some("Could not remove the setup of Chromium, Brave and Vivaldi.")
        );
        assert_eq!(
            report_notice(&report(&["Brave"], true), true).as_deref(),
            Some(
                "Could not set up Brave. Could not save the setting. It is used until Keedex is \
                 closed."
            )
        );
    }
}
