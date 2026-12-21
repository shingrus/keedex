//! The automatic lock in the real window (`KEEDEX_DESKTOP_SELFTEST=autolock`): the idle time is
//! read from the settings file (the harness writes `idle_minutes = 7` into the scratch settings
//! folder) and then made a few seconds, as the settings file would say if it could say seconds.
//!
//! What is driven and what is not: keys go through the window the way every key of the self-test
//! does (so through the focus scope that tells the idle clock). Mouse moves, which a person
//! makes, come from the window system and cannot be made here; `main.rs` tests which window
//! events count. The system's sleep and screen-lock notices are posted by this process, to its own
//! notification centre (the workspace's) or on names of its own (the distributed one), so that
//! nothing else on the machine hears of a screen lock that did not happen. Real sleep and a real
//! locked screen are not made here.

use super::*;
use crate::clipboard::Cleared;
use crate::system_events::{self, Names, Posted};

const TEST_NAMES: Names = Names {
    screen_locked: "keedex.selftest.screenIsLocked",
    screensaver_started: "keedex.selftest.screensaver.didstart",
};

const IDLE: Duration = Duration::from_secs(4);
const SLEEP_NOTE: &str = "Locked when the computer went to sleep";
const SCREEN_NOTE: &str = "Locked when the screen was locked";
const IDLE_NOTE: &str = "Locked after 4 seconds without activity";

impl Runner {
    /// Wait for the screen to lock; the time it took.
    async fn locks_within(&self, limit: Duration) -> Option<Duration> {
        let started = Instant::now();
        self.observed(limit, |o| matches!(o, Observed::Locked).then_some(()))
            .await?;
        Some(started.elapsed())
    }

    async fn cleared_the_clipboard(&self) -> bool {
        self.observed(Duration::from_secs(3), |o| {
            matches!(o, Observed::ClipboardCleared(Cleared::Yes)).then_some(())
        })
        .await
        .is_some()
    }

    /// Unlock and wait for the list.
    pub(super) async fn open_database(&self) -> bool {
        self.forget_seen();
        let opened = self.unlock_now().await;
        self.lists().await;
        self.settle().await;
        opened
    }

    pub(super) async fn autolock_scenario(self: &Rc<Self>) {
        let ui = self.ui();
        self.check(
            "the idle time is read from the settings file (7 minutes)",
            self.until(Duration::from_secs(5), || {
                self.app.test_idle() == Some(Duration::from_secs(7 * 60))
            })
            .await,
        );
        self.app.test_set_idle(Some(IDLE));
        system_events::watch_with(TEST_NAMES, |reason| {
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = crate::app::current() {
                    app.system_event(reason);
                }
            });
        });

        // ---- idle: it locks by itself, a key press postpones it ---------------------------------
        if !self.open_database().await {
            return self.fail("unlocks");
        }
        self.check(
            "no line about a lock is on the screen while the database is open",
            self.app.test_lock_note().is_empty(),
        );
        self.check(
            "an entry is chosen, its password shown, and copied",
            self.select_title("Mailbox 1").await && {
                self.forget_seen();
                ui.invoke_toggle_reveal(1);
                let shown = self.saw(Duration::from_secs(5), |o| matches!(o, Observed::Revealed));
                let shown = shown.await;
                ui.invoke_copy(1);
                let copied = self.saw(Duration::from_secs(5), |o| matches!(o, Observed::Copied));
                shown && copied.await && ui.get_detail().password_shown
            },
        );
        self.forget_seen();
        self.press(Key::Shift);
        sleep(Duration::from_millis(2500)).await;
        self.check(
            "still open 2.5 s after a key (the idle time is 4 s)",
            ui.get_screen() == Screen::Main,
        );
        self.press(Key::Shift);
        let last_key = Instant::now();
        sleep(Duration::from_millis(2500)).await;
        self.check(
            "a key press postponed the lock: still open 5 s after the first key",
            ui.get_screen() == Screen::Main,
        );
        let locked = self.locks_within(Duration::from_secs(8)).await;
        let after_key = last_key.elapsed().as_secs_f64();
        self.settle().await;
        eprintln!("selftest: locked {after_key:.1} s after the last key");
        self.check(
            "the window locks by itself, about the idle time after the last key",
            locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && (3.8..6.5).contains(&after_key),
        );
        self.check(
            "the unlock screen says why, in one line",
            ui.get_lock_note() == IDLE_NOTE,
        );
        self.check(
            "our text was taken off the clipboard by it",
            self.cleared_the_clipboard().await,
        );
        self.check(
            "nothing of the database is left in the window",
            self.app.rows().is_empty()
                && !ui.get_has_detail()
                && ui.get_detail().password_text.is_empty()
                && !ui.get_detail().password_shown,
        );
        self.snap("40-unlock-locked-by-itself").await;

        // ---- the line goes with the next unlock, and a lock by hand has none ----------------------
        self.check("unlocks again", self.open_database().await);
        self.check(
            "the line is gone after the unlock",
            ui.get_lock_note().is_empty(),
        );
        self.lock_now().await;
        self.check(
            "a lock by hand says nothing about itself",
            ui.get_screen() == Screen::Unlock && ui.get_lock_note().is_empty(),
        );

        // ---- the system's notices: sleep, screen lock, fast user switch, screen saver -------------
        self.app.test_set_idle(None);
        for (what, note) in [
            (Posted::WillSleep, SLEEP_NOTE),
            (Posted::SessionResigned, SCREEN_NOTE),
            (Posted::ScreenLocked, SCREEN_NOTE),
            (Posted::ScreensaverStarted, SCREEN_NOTE),
        ] {
            self.check("unlocks", self.open_database().await);
            self.forget_seen();
            system_events::post_for_test(what, TEST_NAMES);
            let locked = self.locks_within(Duration::from_secs(5)).await;
            self.settle().await;
            self.check(
                &format!("{what:?} locks at once and the unlock screen says why"),
                locked.is_some() && ui.get_screen() == Screen::Unlock && ui.get_lock_note() == note,
            );
        }

        // ---- a form without changes is closed, with no question -----------------------------------
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.forget_seen();
        system_events::post_for_test(Posted::WillSleep, TEST_NAMES);
        let locked = self.locks_within(Duration::from_secs(5)).await;
        self.settle().await;
        self.check(
            "a form with no changes is closed by the lock, and nobody is asked",
            locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && !ui.get_editing()
                && !ui.get_has_confirm()
                && self.form_is_empty(),
        );

        // ---- a form with changes holds it back; its secrets are masked ----------------------------
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Half typed");
        ui.invoke_form_toggle_reveal(1);
        ui.invoke_form_toggle_generator();
        self.settle().await;
        self.check(
            "the form shows its password and the generator's preview",
            self.form().password_shown
                && self.form().gen_open
                && !self.form().gen_preview.is_empty(),
        );
        self.forget_seen();
        system_events::post_for_test(Posted::WillSleep, TEST_NAMES);
        let deferred = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::AutoLockDeferred)
            })
            .await;
        self.settle().await;
        let d = self.form();
        self.check(
            "with changes in the form nothing locks; the secrets are masked and the generator is closed",
            deferred
                && ui.get_screen() == Screen::Main
                && ui.get_editing()
                && !d.password_shown
                && d.password_loaded
                && !d.gen_open
                && d.gen_preview.is_empty()
                && d.title == "Half typed",
        );
        self.snap("41-form-masked-by-the-lock").await;
        sleep(Duration::from_millis(1200)).await;
        self.check(
            "it stays held back (no question, no lock) while the form is open",
            ui.get_screen() == Screen::Main && ui.get_editing() && !ui.get_has_confirm(),
        );
        self.forget_seen();
        ui.invoke_form_cancel();
        self.settle().await;
        self.check("Cancel asks about the changes", ui.get_has_confirm());
        ui.invoke_confirm_answer(1);
        let locked = self.locks_within(Duration::from_secs(5)).await;
        self.settle().await;
        self.check(
            "the lock comes as soon as the form is given up",
            locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE,
        );

        // ---- the idle lock too waits for a changed form, and a key cancels it ----------------------
        self.app.test_set_idle(Some(IDLE));
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Idle with a form");
        self.forget_seen();
        let deferred = self
            .saw(Duration::from_secs(IDLE.as_secs() + 3), |o| {
                matches!(o, Observed::AutoLockDeferred)
            })
            .await;
        self.check(
            "the idle lock is held back by a form with changes",
            deferred && ui.get_screen() == Screen::Main && ui.get_editing(),
        );
        // Someone is there again: the lock is not due any more once the form is over.
        self.press(Key::Shift);
        ui.invoke_form_cancel();
        self.settle().await;
        ui.invoke_confirm_answer(1);
        sleep(Duration::from_millis(2500)).await;
        self.check(
            "a key press while it was held back cancelled it: the form closed and nothing locked",
            ui.get_screen() == Screen::Main && !ui.get_editing(),
        );
        self.forget_seen();
        self.check(
            "and it locks after the idle time from that key",
            self.locks_within(Duration::from_secs(6)).await.is_some()
                && ui.get_lock_note() == IDLE_NOTE,
        );

        // ---- changes that cannot be saved: the vault stays, nothing is overwritten -----------------
        self.check("unlocks", self.open_database().await);
        let path = self.app.current_path().expect("a database is open");
        self.other_program_adds("External one");
        let theirs = std::fs::read(&path).expect("the file can be read");
        let taken = self.rename("Mailbox 1", "Mailbox 1 (blocked)").await;
        let failed = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::SaveFailed { file_changed: true })
            })
            .await;
        self.settle().await;
        self.check(
            "a file changed by another program leaves changes that cannot be saved, with a banner",
            taken && failed && ui.get_banner().kind == 2,
        );
        self.check(
            "an entry is chosen, its password shown, copied; a question is up",
            self.select_title("Mailbox 2").await && {
                self.forget_seen();
                ui.invoke_toggle_reveal(1);
                let shown = self
                    .saw(Duration::from_secs(5), |o| matches!(o, Observed::Revealed))
                    .await;
                ui.invoke_copy(1);
                let copied = self
                    .saw(Duration::from_secs(5), |o| matches!(o, Observed::Copied))
                    .await;
                ui.invoke_banner_action(1);
                self.settle().await;
                shown && copied && ui.get_detail().password_shown && ui.get_has_confirm()
            },
        );
        let rows = self.app.rows().len();
        self.forget_seen();
        self.press(Key::Shift);
        let blocked = self
            .saw(Duration::from_secs(IDLE.as_secs() + 3), |o| {
                matches!(o, Observed::AutoLockBlocked)
            })
            .await;
        self.settle().await;
        let banner = ui.get_banner();
        self.check(
            "the lock could not save: the vault stays open, the question was dismissed, the banner stays",
            blocked
                && ui.get_screen() == Screen::Main
                && !ui.get_has_confirm()
                && banner.kind == 2
                && banner.action1 == "Reload from disk",
        );
        self.check(
            "the entry view is empty, nothing is revealed, no row is chosen",
            !ui.get_has_detail()
                && !ui.get_detail().password_shown
                && ui.get_detail().password_text.is_empty()
                && ui.get_current_row() == -1,
        );
        self.check(
            "our text was taken off the clipboard",
            self.cleared_the_clipboard().await,
        );
        self.check(
            "the list of titles, the sidebar and the search text are what is still on view",
            self.app.rows().len() == rows && rows > 0,
        );
        self.check(
            "the other program's file was not overwritten",
            std::fs::read(&path).is_ok_and(|now| now == theirs),
        );
        self.snap("42-autolock-blocked-banner").await;
        // One idle interval later it tries again, and is refused again.
        self.forget_seen();
        let again = self
            .saw(Duration::from_secs(IDLE.as_secs() + 3), |o| {
                matches!(o, Observed::AutoLockBlocked)
            })
            .await;
        self.check(
            "it tries again one idle interval later, and the file is still not overwritten",
            again
                && ui.get_screen() == Screen::Main
                && std::fs::read(&path).is_ok_and(|now| now == theirs),
        );
        // The person reads the file again (a click on the banner and an answer: neither is a
        // key or a mouse move to the idle clock here), and the next try locks.
        self.forget_seen();
        ui.invoke_banner_action(1);
        self.settle().await;
        ui.invoke_confirm_answer(1);
        let reloaded = self
            .saw(Duration::from_secs(5), |o| matches!(o, Observed::Reloaded))
            .await;
        self.check("Reload from disk drops the changes", reloaded);
        let locked = self
            .locks_within(Duration::from_secs(IDLE.as_secs() + 4))
            .await;
        self.settle().await;
        self.check(
            "the next try locks, and says why",
            locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == IDLE_NOTE,
        );
    }
}
