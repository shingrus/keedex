//! The window's end of the browser integration (`crate::browser`): the settings' switch and
//! rows, the "Connect … to Keedex?" question, and telling the service when there is no open
//! database on the screen.
//!
//! The worker may hold a database that the window no longer shows (a lock on its way, an
//! automatic lock that waits or could not drop the vault), so browsers are answered from it only
//! while [`App::database_shown`] says so. [`App::sync_browser_state`] is the one place that
//! tells the service that it is so; it is called after every answer of the worker, when a close
//! is asked for, when the automatic lock masks the screen, when a lock is put off for a save or
//! for the Save panel of "Save a copy" (and when that panel is answered), and when the person is
//! back.

use std::cell::OnceCell;
use std::sync::Arc;

use super::editing::Confirm;
use super::*;
use crate::browser::{BrowserService, EnableError, PairAnswer, Report, Ui, Visibility};
use crate::foreground;

/// What `App` holds of the integration.
#[derive(Default)]
pub(super) struct State {
    service: RefCell<Option<BrowserService>>,
    /// The service's handle on "is the database on the screen", outside the `RefCell`.
    visibility: OnceCell<Visibility>,
    /// The key hashes of the rows the settings list, in their order.
    rows: RefCell<Vec<String>>,
}

/// Whether the integration can work in this build at all: not in the Mac App Store's sandbox (no
/// helper, and no browser can be set up) and not without Unix sockets. Where it cannot, the
/// settings have no "Browser" section.
fn browser_available(sandboxed: bool, unix: bool) -> bool {
    unix && !sandboxed
}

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
        EnableError::Temporary => {
            "Browser integration could not be switched on: move Keedex to the Applications folder \
             first."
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

/// The quiet line under the switch.
fn quiet_line(enabled: bool, listening: bool) -> &'static str {
    if enabled && !listening {
        "On, but not working now. Switch it off and on to try again."
    } else {
        "Lets the Keedex extension fill logins"
    }
}

/// What "is the open database on the screen" is decided from.
#[derive(Debug, Clone, Copy)]
pub(super) struct Shown {
    pub main_screen: bool,
    pub phase_open: bool,
    /// The registry of closes can be read.
    pub closes_known: bool,
    /// A lock or quit is on its way.
    pub leaving: bool,
    /// A lock or quit waits for the form's save or a Save panel (or that cannot be told).
    pub deferred: bool,
    /// A due automatic lock waits behind a form's save.
    pub auto_masked: bool,
    /// The automatic lock could not drop the vault.
    pub lock_blocked: bool,
    /// The person did something in the window since.
    pub person_back: bool,
}

/// An automatic lock waits (activity does not cancel a due one), or one could not drop the
/// vault and nobody has been at the window since.
pub(super) fn lock_pending(auto_masked: bool, lock_blocked: bool, person_back: bool) -> bool {
    auto_masked || (lock_blocked && !person_back)
}

/// Whether browsers may be answered from the open database. Any doubt is a no.
pub(super) fn is_shown(s: Shown) -> bool {
    s.main_screen
        && s.phase_open
        && s.closes_known
        && !s.leaving
        && !s.deferred
        && !lock_pending(s.auto_masked, s.lock_blocked, s.person_back)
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
        let _ = app.browsers.visibility.set(service.visibility());
        *app.browsers.service.borrow_mut() = Some(service);
        ui.set_browser_available(browser_available(bookmark::sandboxed(), cfg!(unix)));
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
        let available = self
            .ui
            .upgrade()
            .is_some_and(|ui| ui.get_browser_available());
        if available
            && let Some(service) = self.browsers.service.borrow_mut().as_mut()
            && service.enabled()
        {
            let _ = service.enable();
        }
        self.show_browsers();
    }

    /// Quit: stop listening.
    pub(crate) fn stop_browsers(&self) {
        if let Ok(mut browser) = self.browsers.service.try_borrow_mut()
            && let Some(service) = browser.as_mut()
        {
            service.shutdown();
        }
    }

    /// Put the integration's state into the settings: the switch and the connected browsers.
    pub(super) fn show_browsers(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let (on, listening, paired) = match self.browsers.service.borrow().as_ref() {
            Some(service) if service.listening() => (service.enabled(), true, service.paired()),
            Some(service) => (service.enabled(), false, Vec::new()),
            None => (false, false, Vec::new()),
        };
        let (hashes, names): (Vec<String>, Vec<SharedString>) = paired
            .into_iter()
            .map(|paired| (paired.hash, SharedString::from(paired.name.as_str())))
            .unzip();
        *self.browsers.rows.borrow_mut() = hashes;
        ui.set_browser_on(on);
        ui.set_browser_line(quiet_line(on, listening).into());
        ui.set_browser_names(ModelRc::new(VecModel::from(names)));
    }

    fn toggle_browser(&self) {
        let notice = {
            let mut browser = self.browsers.service.borrow_mut();
            let Some(service) = browser.as_mut() else {
                return;
            };
            if service.enabled() {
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
            .and_then(|i| self.browsers.rows.borrow().get(i).cloned());
        let Some(hash) = hash else { return };
        let written = self
            .browsers
            .service
            .borrow_mut()
            .as_mut()
            .map(|service| service.disconnect(&hash));
        self.show_browsers();
        if matches!(written, Some(Err(_))) {
            self.toast(DISCONNECT_NOT_SAVED);
        }
    }

    fn listening_for_browsers(&self) -> bool {
        self.browsers
            .service
            .borrow()
            .as_ref()
            .is_some_and(BrowserService::listening)
    }

    /// A browser asks to be connected. If this is no moment to ask, the browser is told
    /// "unavailable".
    fn ask_to_connect(&self, name: String, answer: PairAnswer) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !self.listening_for_browsers() || !self.can_ask_to_connect(&ui) {
            answer.not_shown();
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

    /// Browsers are answered as if the database were locked, from now on. It takes no borrow,
    /// so it always happens.
    pub(super) fn hide_from_browsers(&self) {
        if let Some(visibility) = self.browsers.visibility.get() {
            visibility.set_hidden(true);
        }
    }

    /// Tell the service whether the open database is on the screen (see the module docs).
    pub(super) fn sync_browser_state(&self) {
        let Some(visibility) = self.browsers.visibility.get() else {
            return;
        };
        let shown = self.database_shown();
        // Those who wait for an unlock are told when it has become theirs.
        if visibility.set_hidden(!shown) && shown {
            visibility.vault_opened();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_unsandboxed_unix_build_has_the_integration() {
        assert!(browser_available(false, true));
        assert!(!browser_available(true, true));
        assert!(!browser_available(false, false));
        assert!(!browser_available(true, false));
    }

    #[test]
    fn each_reason_has_its_own_plain_notice() {
        let notices = [
            EnableError::HelperMissing,
            EnableError::NoFolder,
            EnableError::InUse,
            EnableError::Socket,
            EnableError::Temporary,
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

    #[test]
    fn the_line_says_when_the_integration_is_on_but_not_working() {
        let usual = "Lets the Keedex extension fill logins";
        assert_eq!(quiet_line(false, false), usual);
        assert_eq!(quiet_line(true, true), usual);
        assert_eq!(
            quiet_line(true, false),
            "On, but not working now. Switch it off and on to try again."
        );
    }

    #[test]
    fn every_single_condition_hides_the_database() {
        let shown = Shown {
            main_screen: true,
            phase_open: true,
            closes_known: true,
            leaving: false,
            deferred: false,
            auto_masked: false,
            lock_blocked: false,
            person_back: false,
        };
        assert!(is_shown(shown));
        let flips: [fn(&mut Shown); 7] = [
            |s| s.main_screen = false,
            |s| s.phase_open = false,
            |s| s.closes_known = false,
            |s| s.leaving = true,
            |s| s.deferred = true,
            |s| s.auto_masked = true,
            |s| s.lock_blocked = true,
        ];
        for (at, flip) in flips.iter().enumerate() {
            let mut hidden = shown;
            flip(&mut hidden);
            assert!(!is_shown(hidden), "{at}");
        }
        // The person coming back ends a blocked lock's hiding, never a waiting lock's.
        let back = |auto_masked, lock_blocked| {
            is_shown(Shown {
                auto_masked,
                lock_blocked,
                person_back: true,
                ..shown
            })
        };
        assert!(back(false, true));
        assert!(!back(true, false));
        assert!(!back(true, true));
    }
}
