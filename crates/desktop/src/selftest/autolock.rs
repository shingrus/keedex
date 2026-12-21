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
use crate::autolock::Reason;
use crate::clipboard::Cleared;
use crate::system_events::{self, Names, Posted};

const TEST_NAMES: Names = Names {
    screen_locked: "keedex.selftest.screenIsLocked",
    screensaver_started: "keedex.selftest.screensaver.didstart",
};

const IDLE: Duration = Duration::from_secs(4);
/// The longest to wait for an automatic lock (or the answer that it cannot happen) after the idle
/// time: the worker saves, and a save derives the key again, twice when a copy is made. The wait
/// ends when the lock comes; this is only how long the self-test is patient.
const LOCKED_BY: Duration = Duration::from_secs(4 + 20);
const SLEEP_NOTE: &str = "Locked when the computer went to sleep";
const SCREEN_NOTE: &str = "Locked when the screen was locked";
const SCREEN_SLEPT_NOTE: &str = "Locked when the screen went to sleep";
const USER_NOTE: &str = "Locked when you switched user";
const IDLE_NOTE: &str = "Locked after 4 seconds without activity";

impl Runner {
    /// Wait for the screen to lock; the time it took.
    async fn locks_within(&self, limit: Duration) -> Option<Duration> {
        let started = Instant::now();
        self.observed_must(limit, |o| matches!(o, Observed::Locked).then_some(()))
            .await?;
        Some(started.elapsed())
    }

    async fn cleared_the_clipboard(&self) -> bool {
        let cleared = self
            .observed(Duration::from_secs(3), |o| {
                matches!(o, Observed::ClipboardCleared(Cleared::Yes)).then_some(())
            })
            .await
            .is_some();
        if !cleared {
            // Said plainly: the app leaves a clipboard alone that holds something else, so a
            // program that copied something in between shows up here and not as a bug.
            let other = self.seen.borrow().iter().find_map(|o| match o {
                Observed::ClipboardCleared(c) => Some(*c),
                _ => None,
            });
            eprintln!("selftest: the clipboard was not cleared by us; the app saw: {other:?}");
        }
        cleared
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
            (Posted::ScreensSlept, SCREEN_SLEPT_NOTE),
            (Posted::SessionResigned, USER_NOTE),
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

        // ---- a form with changes is applied as Save would, and then the lock goes on --------------
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Applied by the lock");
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
        let applying = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::AutoLockApplyingForm)
            })
            .await;
        let locked = self.locks_within(Duration::from_secs(8)).await;
        self.settle().await;
        self.check(
            "the lock applied the form first, locked, and has nothing more to say than why",
            applying
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE
                && !ui.get_editing()
                && self.form_is_empty(),
        );
        self.check("unlocks", self.open_database().await);
        self.check(
            "the entry the form held is there, saved",
            self.select_title("Applied by the lock").await,
        );
        self.lock_now().await;

        // ---- a form the vault refuses is saved without what it refused ----------------------------
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Refused one");
        ui.invoke_form_otp_action(1);
        self.set_form(|d| d.otp_text = "not a valid code!!".into());
        ui.invoke_form_otp_edited("not a valid code!!".into());
        self.forget_seen();
        system_events::post_for_test(Posted::WillSleep, TEST_NAMES);
        let retried = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::AutoLockRetriedForm)
            })
            .await;
        let locked = self.locks_within(Duration::from_secs(8)).await;
        self.settle().await;
        let note = ui.get_lock_note().to_string();
        self.check(
            "the vault refused the code: the form went once more without it, and a second line says what was left out",
            retried
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && note
                    == format!(
                        "{SLEEP_NOTE}\nChanges to \"Refused one\" were saved, except: the one-time code."
                    ),
        );
        self.snap("46-unlock-form-left-out").await;
        self.check("unlocks", self.open_database().await);
        self.check(
            "the line is gone, and the entry is in the list",
            ui.get_lock_note().is_empty() && self.select_title("Refused one").await,
        );
        self.lock_now().await;

        // ---- a form the vault refuses again is dropped, and the unlock screen says so ---------------
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Refused twice");
        self.set_form(|d| d.username = "bad\u{1}name".into());
        ui.invoke_form_typed(2);
        self.forget_seen();
        system_events::post_for_test(Posted::WillSleep, TEST_NAMES);
        let dropped = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::AutoLockDroppedForm)
            })
            .await;
        let locked = self.locks_within(Duration::from_secs(8)).await;
        self.settle().await;
        let note = ui.get_lock_note().to_string();
        self.check(
            "the vault refused the form again: it was dropped, the lock went on, a second line says so",
            dropped
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && note
                    == format!(
                        "{SLEEP_NOTE}\nUnsaved changes to \"Refused twice\" were not valid and were not kept."
                    ),
        );
        self.snap("41-unlock-form-not-kept").await;
        self.check("unlocks", self.open_database().await);
        self.check(
            "the line is gone, and the refused entry is not in the list",
            ui.get_lock_note().is_empty() && !self.select_title("Refused twice").await,
        );
        self.lock_now().await;

        // ---- the idle lock applies a changed form too -------------------------------------------------
        self.app.test_set_idle(Some(IDLE));
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Idle with a form");
        self.forget_seen();
        let locked = self.locks_within(LOCKED_BY).await;
        self.settle().await;
        self.check(
            "the idle lock applied the form and locked",
            locked.is_some() && ui.get_lock_note() == IDLE_NOTE && !ui.get_editing(),
        );
        self.app.test_set_idle(None);
        self.check("unlocks", self.open_database().await);
        self.check(
            "that entry is saved",
            self.select_title("Idle with a form").await,
        );
        self.lock_now().await;

        // ---- the session says it is locked, and no notice came --------------------------------------
        self.app.test_set_idle(Some(Duration::from_secs(8)));
        // (A switch of user is the workspace's notice, tried above; the session's own state is
        // asked for the screen lock only.)
        self.check("unlocks", self.open_database().await);
        self.forget_seen();
        system_events::fake_session_state(Some(Reason::ScreenLocked));
        let locked = self.locks_within(Duration::from_secs(6)).await;
        system_events::fake_session_state(None);
        self.settle().await;
        self.check(
            "a tick finds the session ScreenLocked and locks, with the note",
            locked.is_some() && ui.get_lock_note() == SCREEN_NOTE,
        );
        self.app.test_set_idle(None);

        // ---- a sleep that comes while an unlock is running is applied when it is open ---------------
        self.forget_seen();
        if let Some(key_file) = &self.plan.key_file {
            self.app.set_key_file(key_file.clone());
        }
        ui.invoke_unlock(self.plan.password.as_str().into(), false);
        self.app.system_event(Reason::Sleep);
        let opened = self
            .observed(Duration::from_secs(60), |o| {
                matches!(o, Observed::Unlocked { .. }).then_some(())
            })
            .await
            .is_some();
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "it was opened and then locked at once, with the note",
            opened
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE,
        );

        // ---- changes that cannot be saved: a copy is kept, the vault is locked, nothing is overwritten ---
        self.app.test_set_idle(Some(IDLE));
        self.check("unlocks", self.open_database().await);
        let path = self.app.current_path().expect("a database is open");
        self.other_program_adds("External one");
        let theirs = std::fs::read(&path).expect("the file can be read");
        let taken = self.rename("Mailbox 1", "Mailbox 1 (kept)").await;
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
        self.forget_seen();
        self.press(Key::Shift);
        let locked = self.locks_within(LOCKED_BY).await;
        self.settle().await;
        let note = ui.get_lock_note().to_string();
        let copies: Vec<String> = std::fs::read_dir(path.parent().expect("a folder"))
            .expect("the folder can be read")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".recovered-") && !n.ends_with(".lock"))
            .collect();
        self.check(
            "the lock kept a copy of what it could not save, and locked; the note names the copy",
            locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && copies.len() == 1
                && note
                    == format!(
                        "{IDLE_NOTE}\nUnsaved changes were kept in a copy: {}",
                        copies.first().map_or("", String::as_str)
                    ),
        );
        self.check(
            "our text was taken off the clipboard",
            self.cleared_the_clipboard().await,
        );
        self.snap("42-unlock-copy-kept").await;
        self.check(
            "the other program's file was not overwritten",
            std::fs::read(&path).is_ok_and(|now| now == theirs),
        );
        self.check("unlocks", self.open_database().await);
        self.settle().await;
        let banner = ui.get_banner();
        self.check(
            "the kept copy is announced at the next unlock, as any kept copy is",
            !copies.is_empty() && banner.kind == 1 && banner.message.contains(&copies[0]),
        );
        ui.invoke_banner_action(1);
        self.settle().await;

        // ---- not even a copy can be written: the vault stays, the screen is emptied of secrets -------
        self.other_program_adds("External two");
        let theirs = std::fs::read(&path).expect("the file can be read");
        let taken = self.rename("Mailbox 3", "Mailbox 3 (blocked)").await;
        let failed = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::SaveFailed { file_changed: true })
            })
            .await;
        self.settle().await;
        self.check(
            "changes that cannot be saved again",
            taken && failed && ui.get_banner().kind == 2,
        );
        // The folder cannot take a copy, and neither can the app's own place for copies.
        let folder = path.parent().expect("a folder").to_path_buf();
        let config = std::path::PathBuf::from(
            std::env::var_os("KEEDEX_DESKTOP_CONFIG_DIR").expect("the harness names it"),
        );
        let _restore = Restore {
            folder: folder.clone(),
            blocker: config.join("recovered"),
        };
        let _ = std::fs::remove_dir_all(config.join("recovered"));
        std::fs::write(config.join("recovered"), b"in the way").expect("a file is put there");
        set_writable(&folder, false);
        let before_copies = copies.len();
        self.check(
            "an entry is chosen, its password shown, copied; a question is up",
            self.select_title("Mailbox 4").await && {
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
            .saw(LOCKED_BY, |o| matches!(o, Observed::AutoLockBlocked))
            .await;
        self.settle().await;
        let banner = ui.get_banner();
        self.check(
            "no copy either: the vault stays open, the question was dismissed, the banner stays",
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
            "the other program's file was not overwritten, and no copy was made",
            std::fs::read(&path).is_ok_and(|now| now == theirs) && {
                let now = std::fs::read_dir(&folder)
                    .map(|d| {
                        d.flatten()
                            .filter(|e| {
                                let n = e.file_name().to_string_lossy().into_owned();
                                n.contains(".recovered-") && !n.ends_with(".lock")
                            })
                            .count()
                    })
                    .unwrap_or(0);
                now == before_copies
            },
        );
        self.snap("45-autolock-blocked-banner").await;
        // One idle interval later it tries again, and is refused again.
        self.forget_seen();
        let again = self
            .saw(LOCKED_BY, |o| matches!(o, Observed::AutoLockBlocked))
            .await;
        self.check(
            "it tries again one idle interval later, and the file is still not overwritten",
            again
                && ui.get_screen() == Screen::Main
                && std::fs::read(&path).is_ok_and(|now| now == theirs),
        );
        // The person comes back: a key press cancels the retries, and nothing locks behind them.
        self.forget_seen();
        self.press(Key::Shift);
        sleep(Duration::from_millis(1500)).await;
        self.check(
            "a person who is back stops the retries (the vault stays open, the banner too)",
            ui.get_screen() == Screen::Main && ui.get_banner().kind == 2,
        );
        // A quit asked for while the lock is on its way is not lost: the lock cannot happen, so the
        // quit takes the usual way, which asks.
        self.forget_seen();
        self.app.system_event(Reason::Sleep);
        self.app.test_quit();
        let blocked = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::AutoLockBlocked)
            })
            .await;
        let asked = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::CloseBlocked)
            })
            .await;
        self.settle().await;
        self.check(
            "a quit asked for during the lock is carried out when it answers: it asks, and the window stays",
            blocked && asked && ui.get_has_confirm() && ui.get_screen() == Screen::Main,
        );
        ui.invoke_confirm_answer(0);
        self.settle().await;
        // The person is there (they pressed Cmd+Q): the sleep that was pretended is over.
        self.press(Key::Shift);
        self.settle().await;
        self.check(
            "Cancel leaves the vault open, with the banner",
            !ui.get_has_confirm() && ui.get_screen() == Screen::Main && ui.get_banner().kind == 2,
        );
        // The folder can be written again; the person reloads, and the next idle lock is a plain one.
        set_writable(&folder, true);
        let _ = std::fs::remove_file(config.join("recovered"));
        self.forget_seen();
        ui.invoke_banner_action(1);
        self.settle().await;
        ui.invoke_confirm_answer(1);
        let reloaded = self
            .saw(Duration::from_secs(5), |o| matches!(o, Observed::Reloaded))
            .await;
        self.check("Reload from disk drops the changes", reloaded);
        let locked = self.locks_within(LOCKED_BY).await;
        self.settle().await;
        if locked.is_none() || ui.get_lock_note() != IDLE_NOTE {
            eprintln!(
                "selftest: locked within the time: {}; screen locked: {}; the line: {:?}",
                locked.is_some(),
                ui.get_screen() == Screen::Unlock,
                ui.get_lock_note()
            );
        }
        self.check(
            "the idle lock then locks, with one line",
            locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == IDLE_NOTE,
        );
    }
}

/// Puts the folder back (writable) and takes the file away that stood in for the app's folder of
/// copies, however the scenario ends: a check that failed must not leave a read-only folder.
struct Restore {
    folder: std::path::PathBuf,
    blocker: std::path::PathBuf,
}

impl Drop for Restore {
    fn drop(&mut self) {
        set_writable(&self.folder, true);
        if self.blocker.is_file() {
            let _ = std::fs::remove_file(&self.blocker);
        }
    }
}

/// Let a folder be written, or not (a read-only folder is how a copy is made impossible).
fn set_writable(dir: &std::path::Path, writable: bool) {
    use std::os::unix::fs::PermissionsExt;
    let mode = if writable { 0o700 } else { 0o500 };
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode));
}
