//! `KEEDEX_DESKTOP_SELFTEST=generator-lock`: the lock fires while the main screen's password
//! generator is open. The dialog and the password it shows are gone after it, and a password that
//! was copied from it is taken off the clipboard.

use super::autolock::{IDLE, IDLE_NOTE, TEST_NAMES};
use super::*;
use crate::system_events::{self, Posted};

impl Runner {
    /// The dice: whether the dialog is open and shows a password.
    fn open_generator(&self) -> bool {
        let ui = self.ui();
        ui.invoke_generator_open(-1);
        let panel = ui.get_generator();
        panel.open && !panel.preview.is_empty()
    }

    /// Locked, on the unlock screen, with no dialog and no password of it left.
    fn locked_without_generator(&self) -> bool {
        let ui = self.ui();
        let panel = ui.get_generator();
        ui.get_screen() == Screen::Unlock && !panel.open && panel.preview.is_empty()
    }

    pub(super) async fn generator_lock_scenario(self: &Rc<Self>) {
        let ui = self.ui();
        system_events::watch_with(TEST_NAMES, crate::app::system_notice);

        self.check("unlocks", self.open_database().await);
        self.check("the dice opens the generator", self.open_generator());
        self.forget_seen();
        system_events::post_for_test(Posted::WillSleep, TEST_NAMES);
        let locked = self.locks_within(Duration::from_secs(5)).await;
        self.settle().await;
        self.check(
            "a sleep locks, and the generator and its password are gone",
            locked.is_some() && self.locked_without_generator(),
        );

        self.check("unlocks again", self.open_database().await);
        self.check("the dice opens the generator again", self.open_generator());
        let shown = ui.get_generator().preview;
        self.forget_seen();
        ui.invoke_generator_accept();
        let copied = self.saw(Duration::from_secs(5), |o| matches!(o, Observed::Copied));
        self.check(
            "Copy puts the generated password on the clipboard",
            copied.await && clipboard_text().as_deref() == Some(shown.as_str()),
        );
        // (Copy closed the dialog: opened again, so that the lock finds it open.)
        self.check("the generator opens after a copy", self.open_generator());
        self.forget_seen();
        system_events::post_for_test(Posted::WillSleep, TEST_NAMES);
        let locked = self.locks_within(Duration::from_secs(5)).await;
        let cleared = self.cleared_the_clipboard().await;
        self.settle().await;
        self.check(
            "the lock takes the copied password off the clipboard",
            cleared && clipboard_text().as_deref() != Some(shown.as_str()),
        );
        self.check(
            "that lock closes the generator too",
            locked.is_some() && self.locked_without_generator(),
        );

        self.check("unlocks for the idle lock", self.open_database().await);
        self.check("the dice opens the generator", self.open_generator());
        // The idle time is set only now: a slow unlock on a busy machine must not use it up.
        self.app.test_set_idle(Some(IDLE));
        self.forget_seen();
        let locked = self.locks_within(Duration::from_secs(4 + 20)).await;
        self.app.test_set_idle(None);
        self.settle().await;
        self.check(
            "the idle lock closes the generator too",
            locked.is_some() && ui.get_lock_note() == IDLE_NOTE && self.locked_without_generator(),
        );
    }
}
