//! Where there is no browser integration (it needs Unix sockets): what the rest of the window
//! calls of it does nothing. The settings have no "Browser" section (`browser-available` stays
//! false).

use super::*;

impl App {
    pub(super) fn wire_browsers(_ui: &MainWindow, _app: &Rc<App>) {}

    pub(super) fn start_browsers(&self) {}

    pub(crate) fn stop_browsers(&self) {}

    pub(super) fn show_browsers(&self) {}

    pub(super) fn hide_from_browsers(&self) {}

    pub(super) fn sync_browser_state(&self) {}

    pub(super) fn drop_connect_question(&self) {}
}
