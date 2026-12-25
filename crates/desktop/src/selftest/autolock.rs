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
use crate::app::QueuedWhy;
use crate::autolock::Reason;
use crate::clipboard::Cleared;
use crate::system_events::{self, Names, Posted};
use crate::worker::LockOutcome;

pub(super) const TEST_NAMES: Names = Names {
    screen_locked: "keedex.selftest.screenIsLocked",
    screensaver_started: "keedex.selftest.screensaver.didstart",
};

pub(super) const IDLE: Duration = Duration::from_secs(4);
/// The longest to wait for an automatic lock (or the answer that it cannot happen) after the idle
/// time: the worker saves, and a save derives the key again, twice when a copy is made. The wait
/// ends when the lock comes; this is only how long the self-test is patient.
const LOCKED_BY: Duration = Duration::from_secs(4 + 20);
const SLEEP_NOTE: &str = "Locked when the computer went to sleep";
const SCREEN_NOTE: &str = "Locked when the screen was locked";
const SCREEN_SLEPT_NOTE: &str = "Locked when the screen went to sleep";
const USER_NOTE: &str = "Locked when you switched user";
const DRAFT_LINE: &str = "One entry you were editing could not be saved as it was. What you typed was kept as a separate draft entry.";
const FORM_LOST_LINE: &str = "What you were typing in one entry could not be kept.";
pub(super) const IDLE_NOTE: &str = "Locked after 4 seconds without activity";

/// What the answer to a sleep notice said, and whether it came before the window heard of the lock.
struct SleepAnswer {
    waited: bool,
    outcome: Option<LockOutcome>,
    /// No `Locked` was observed before it (the window had not heard of the lock yet when the
    /// notice was answered, which is how it is when the answer waited for the worker).
    before_lock: bool,
    /// What locks were sent behind queued commands before it was answered, and why.
    queued: Vec<QueuedWhy>,
    /// The notice went the way of a window in use: `Some(false)`, straight to the fallback;
    /// `Some(true)`, the window's part panicked and the fallback took over; `None`, the window
    /// handled it.
    fallback: Option<bool>,
}

impl SleepAnswer {
    fn queued_for(&self, why: QueuedWhy) -> bool {
        self.queued.contains(&why)
    }

    /// The notice waited for a lock, the vault was dropped by it, and the window's own news of
    /// the lock came after.
    fn waited_for_the_drop(&self) -> bool {
        self.waited && self.outcome == Some(LockOutcome::Dropped) && self.before_lock
    }
}

impl Runner {
    /// The answer to the sleep notice, when it comes; what was observed up to it is dropped.
    async fn sleep_answer(&self, limit: Duration) -> Option<SleepAnswer> {
        let started = Instant::now();
        loop {
            {
                let mut seen = self.seen.borrow_mut();
                let at = seen
                    .iter()
                    .position(|o| matches!(o, Observed::SleepNoticeAnswered { .. }));
                if let Some(at) = at {
                    let before_lock = !seen[..at].iter().any(|o| matches!(o, Observed::Locked));
                    let queued = seen[..at]
                        .iter()
                        .filter_map(|o| match o {
                            Observed::LockQueued { why } => Some(*why),
                            _ => None,
                        })
                        .collect();
                    let fallback = seen[..at].iter().find_map(|o| match o {
                        Observed::NoticeWithoutWindow { panicked } => Some(*panicked),
                        _ => None,
                    });
                    let Observed::SleepNoticeAnswered { waited, outcome } = seen[at].clone() else {
                        unreachable!()
                    };
                    seen.drain(..=at);
                    return Some(SleepAnswer {
                        waited,
                        outcome,
                        before_lock,
                        queued,
                        fallback,
                    });
                }
            }
            if started.elapsed() > limit + slack() {
                return None;
            }
            sleep(Duration::from_millis(5)).await;
        }
    }

    /// Wait for the screen to lock; the time it took.
    pub(super) async fn locks_within(&self, limit: Duration) -> Option<Duration> {
        let started = Instant::now();
        self.observed_must(limit, |o| matches!(o, Observed::Locked).then_some(()))
            .await?;
        Some(started.elapsed())
    }

    pub(super) async fn cleared_the_clipboard(&self) -> bool {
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
        // The same function as the real watch calls, so that the real path is what is seen.
        system_events::watch_with(TEST_NAMES, crate::app::system_notice);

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
        let activity_at_last_key = self.app.test_activity_count();
        sleep(Duration::from_millis(2500)).await;
        self.check(
            "a key press postponed the lock: still open 5 s after the first key",
            ui.get_screen() == Screen::Main,
        );
        let locked = self.locks_within(Duration::from_secs(8)).await;
        let after_key = last_key.elapsed().as_secs_f64();
        let activity_since = self.app.test_activity_count() - activity_at_last_key;
        self.settle().await;
        eprintln!(
            "selftest: locked {after_key:.1} s after the last key (activity counted since: \
             {activity_since})"
        );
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
            let before = (ui.get_screen() == Screen::Main, ui.get_lock_note());
            system_events::post_for_test(what, TEST_NAMES);
            let locked = self.locks_within(Duration::from_secs(5)).await;
            self.settle().await;
            if locked.is_none() || ui.get_lock_note() != note {
                eprintln!(
                    "selftest: {what:?}: before (main, note) {before:?}, locked {}, note {:?}, screen unlock {}, seen {:?}",
                    locked.is_some(),
                    ui.get_lock_note(),
                    ui.get_screen() == Screen::Unlock,
                    self.seen.borrow()
                );
            }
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
        ui.invoke_generator_open(0);
        self.settle().await;
        self.check(
            "the form shows its password and the generator's preview",
            self.form().password_shown
                && ui.get_generator().open
                && !ui.get_generator().preview.is_empty(),
        );
        self.forget_seen();
        system_events::post_for_test(Posted::WillSleep, TEST_NAMES);
        // The notice was answered only when the vault was gone: the window has not even heard of
        // it yet (its events come through the event loop, which was not running).
        let answered = self
            .sleep_answer(Duration::from_secs(25))
            .await
            .is_some_and(|a| a.waited_for_the_drop());
        let applying = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::AutoLockFormTaken { draft: false })
            })
            .await;
        let locked = self.locks_within(Duration::from_secs(8)).await;
        self.settle().await;
        self.check(
            "the notice of the sleep was answered only after the vault was dropped (a form was open)",
            answered,
        );
        self.check(
            "the lock applied the form first, locked, and has nothing more to say than why",
            applying
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE
                && !ui.get_editing()
                && self.form_is_empty(),
        );
        self.check(
            "the lock closed the generator and left no preview in it",
            !ui.get_generator().open && ui.get_generator().preview.is_empty(),
        );
        self.check("unlocks", self.open_database().await);
        self.check(
            "the entry the form held is there, saved",
            self.select_title("Applied by the lock").await,
        );
        self.lock_now().await;

        // ---- a form the vault refuses is kept as a draft, and the lock goes on ---------------------
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Refused one");
        ui.invoke_form_otp_action(1);
        self.set_form(|d| d.otp_text = "not a valid code!!".into());
        ui.invoke_form_otp_edited("not a valid code!!".into());
        self.forget_seen();
        system_events::post_for_test(Posted::WillSleep, TEST_NAMES);
        let kept = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::AutoLockFormTaken { draft: true })
            })
            .await;
        let locked = self.locks_within(Duration::from_secs(8)).await;
        self.settle().await;
        let note = ui.get_lock_note().to_string();
        self.check(
            "the vault refused the code: what was typed became a draft, the lock went on, and the unlock screen says so with no title",
            kept && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && note == format!("{SLEEP_NOTE}\n{DRAFT_LINE}")
                && !note.contains("Refused"),
        );
        self.snap("59-unlock-draft").await;
        {
            let file = self.file_now();
            let all = file.entries(vault::Filter::All);
            self.check(
                "the file has the draft, and no entry of the plain title",
                all.iter().any(|e| e.title == "Refused one (unsaved draft)")
                    && !all.iter().any(|e| e.title == "Refused one"),
            );
        }
        self.check("unlocks", self.open_database().await);
        // (Said by the app after the unlock, when the worker has found the draft: the list may
        // have been rebuilt since, so this waits for what is on the screen, not for the news.)
        let told = self
            .until(Duration::from_secs(15), || {
                ui.get_has_detail() && ui.get_detail().title == "Refused one (unsaved draft)"
            })
            .await;
        self.settle().await;
        let banner = ui.get_banner();
        self.check(
            "after the unlock the draft is chosen in All entries and a banner names it and says why",
            told && ui.get_lock_note().is_empty()
                && ui.get_has_detail()
                && ui.get_detail().title == "Refused one (unsaved draft)"
                && banner.kind == 1
                && banner.message.contains("Refused one (unsaved draft)")
                && banner.message.contains("one-time code")
                && banner.action1 == "Show"
                && banner.action2 == "Dismiss",
        );
        self.snap("60-draft-announced").await;
        ui.invoke_banner_action(2);
        self.settle().await;
        self.check(
            "Dismiss takes the banner away",
            ui.get_banner().message.is_empty(),
        );
        // Two drafts that two locks made before either was told: both are kept and both told.
        let (first, second) = (self.app.rows().id_at(0), self.app.rows().id_at(1));
        if let (Some(first), Some(second)) = (first, second) {
            for entry in [first, second] {
                self.app.test_apply(crate::worker::Event::AutoLockForm(
                    crate::worker::Origin::automatic(0, Reason::Sleep),
                    Some(crate::worker::Draft {
                        entry,
                        reason: crate::worker::DraftReason::Changed,
                        skipped_attachments: 0,
                        entry_files_left: 0,
                        fields_in_notes: 0,
                        fields_renamed: 0,
                        fields_dropped: 0,
                        code_dropped: None,
                    }),
                ));
            }
            let kept = self.app.test_pending_drafts() == 2;
            self.forget_seen();
            self.app.test_announce_drafts();
            let both = self
                .until(Duration::from_secs(15), || {
                    self.app.test_pending_drafts() == 0
                        && ui
                            .get_banner()
                            .message
                            .contains("1 more draft like it is waiting")
                })
                .await;
            self.check(
                "two drafts that were not told yet are both kept, both told, and the banner says that one more waits",
                kept && both,
            );
            ui.invoke_banner_action(2);
            self.settle().await;
            self.check(
                "Dismiss shows the other draft, and then the banner goes",
                !ui.get_banner().message.is_empty()
                    && !ui.get_banner().message.contains("more draft"),
            );
            ui.invoke_banner_action(2);
            self.settle().await;
            self.check(
                "the banner is gone with the last draft",
                ui.get_banner().message.is_empty(),
            );
        } else {
            self.fail("two entries are listed");
        }
        // The answer of a lock that the window does not know leaves the form where it is; the
        // answer of one that it knows lets go of it.
        self.check("Cmd+N opens a form", self.open_new().await);
        self.app.test_apply(crate::worker::Event::AutoLockForm(
            crate::worker::Origin::automatic(9999, Reason::Sleep),
            None,
        ));
        self.settle().await;
        self.check(
            "an answer of a lock that is not known leaves the form in the window",
            ui.get_editing(),
        );
        let known = self.app.test_ask_auto_close();
        self.app
            .test_apply(crate::worker::Event::AutoLockForm(known, None));
        self.settle().await;
        self.check(
            "the answer of a lock that is known lets go of the form",
            !ui.get_editing(),
        );
        self.app.test_end_session();
        self.lock_now().await;

        // ---- a text with a character that cannot be stored: the character goes, the rest is kept ---
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Refused twice");
        self.set_form(|d| d.username = "bad\u{1}name".into());
        ui.invoke_form_typed(2);
        self.forget_seen();
        system_events::post_for_test(Posted::WillSleep, TEST_NAMES);
        let kept = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::AutoLockFormTaken { draft: true })
            })
            .await;
        let locked = self.locks_within(Duration::from_secs(8)).await;
        self.settle().await;
        self.check(
            "a user name with a character that cannot be stored: a draft, the lock went on, one line",
            kept && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == format!("{SLEEP_NOTE}\n{DRAFT_LINE}"),
        );
        {
            let file = self.file_now();
            let id = file
                .entries(vault::Filter::All)
                .into_iter()
                .find(|e| e.title == "Refused twice (unsaved draft)")
                .map(|e| e.id);
            let user = id
                .and_then(|id| file.reveal(id, &vault::FieldRef::UserName).ok())
                .map(|u| u.expose().to_owned());
            self.check(
                "the draft has the user name without the character",
                user.as_deref() == Some("badname"),
            );
        }
        self.check("unlocks", self.open_database().await);
        // (Said by the app after the unlock, when the worker has found the draft: the list may
        // have been rebuilt since, so this waits for what is on the screen, not for the news.)
        let told = self
            .until(Duration::from_secs(15), || {
                ui.get_has_detail() && ui.get_detail().title == "Refused twice (unsaved draft)"
            })
            .await;
        self.settle().await;
        self.check(
            "the banner says the user name had characters that cannot be stored",
            told && ui.get_banner().message.contains("user name")
                && ui.get_detail().title == "Refused twice (unsaved draft)",
        );
        self.lock_now().await;

        // ---- the idle lock applies a changed form too -------------------------------------------------
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Idle with a form");
        // The idle time is set only now: a slow unlock on a busy machine must not use it up.
        self.app.test_set_idle(Some(IDLE));
        self.forget_seen();
        let locked = self.locks_within(LOCKED_BY).await;
        self.settle().await;
        if locked.is_none() || ui.get_lock_note() != IDLE_NOTE || ui.get_editing() {
            eprintln!(
                "selftest: idle lock with a form: locked {:?}, note {:?}, editing {}",
                locked.is_some(),
                ui.get_lock_note(),
                ui.get_editing()
            );
        }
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
        // The unlock has not been heard of yet (this turn is not over): the lock for the sleep is
        // sent behind it, and the notice is answered when the worker has dropped the vault.
        self.app.system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let queued = answer
            .as_ref()
            .is_some_and(|a| a.queued_for(QueuedWhy::Opening));
        let opened = self
            .observed(Duration::from_secs(60), |o| {
                matches!(o, Observed::Unlocked { .. }).then_some(())
            })
            .await
            .is_some();
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "it was opened and then locked at once, with the note; the notice of the sleep was answered when the vault was dropped, though the window had not heard of the unlock",
            opened
                && queued
                && answer.is_some_and(|a| a.waited_for_the_drop())
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE,
        );

        // The same with the window in use (the fallback): the lock is made known to the window as
        // for any other, so the database is not shown open before the lock that waits behind
        // the unlock has answered.
        self.forget_seen();
        ui.invoke_unlock(self.plan.password.as_str().into(), false);
        {
            let _held = self.app.test_hold_state();
            crate::app::system_notice(Reason::Sleep);
        }
        let answer = self.sleep_answer(Duration::from_secs(25)).await;
        let straight = answer.as_ref().and_then(|a| a.fallback);
        let locked = self.locks_within(Duration::from_secs(60)).await;
        self.settle().await;
        self.check(
            "a sleep that comes while an unlock runs and the window is in use: straight to the fallback, answered after the drop, and the window follows with the note",
            straight == Some(false)
                && answer.is_some_and(|a| a.waited_for_the_drop())
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE,
        );

        // ---- the form's own Save is on its way when the computer goes to sleep ----------------------
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Saved by its own Save");
        self.forget_seen();
        ui.invoke_form_save();
        // The Save is queued; the lock for the sleep goes behind it, with the form, and the
        // notice is answered when the vault is gone.
        self.app.system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let queued = answer
            .as_ref()
            .is_some_and(|a| a.queued_for(QueuedWhy::AfterSave));
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "a sleep while the form's Save is on its way: the notice waited for the lock, which ran behind the Save, and the window is locked with the note",
            queued
                && answer.is_some_and(|a| a.waited_for_the_drop())
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE
                && !ui.get_editing(),
        );
        {
            let all = self.file_now().entries(vault::Filter::All);
            self.check(
                "the entry was saved once, and no draft was made of the form that was saved",
                all.iter()
                    .filter(|e| e.title == "Saved by its own Save")
                    .count()
                    == 1
                    && !all.iter().any(|e| {
                        e.title.contains("(unsaved draft)")
                            && e.title.starts_with("Saved by its own Save")
                    }),
            );
        }
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Refused by its own Save");
        self.set_form(|d| d.username = "bad\u{1}name".into());
        ui.invoke_form_typed(2);
        self.forget_seen();
        ui.invoke_form_save();
        self.app.system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        // The refusal of the Save reaches the window while the lock is on its way: the form is not
        // given back to the person (what they typed now would be lost with it).
        let busy = self
            .observed(Duration::from_secs(10), |o| match o {
                Observed::FormBusy { busy } => Some(*busy),
                _ => None,
            })
            .await;
        let kept = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::AutoLockFormTaken { draft: true })
            })
            .await;
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "a sleep while the form's Save is on its way and refused: the form is kept as a draft by the lock behind it, once",
            kept && busy == Some(true)
                && answer.is_some_and(|a| a.waited_for_the_drop())
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == format!("{SLEEP_NOTE}\n{DRAFT_LINE}"),
        );
        {
            let all = self.file_now().entries(vault::Filter::All);
            self.check(
                "the file has the one draft and not the entry",
                all.iter()
                    .filter(|e| e.title == "Refused by its own Save (unsaved draft)")
                    .count()
                    == 1
                    && !all.iter().any(|e| e.title == "Refused by its own Save"),
            );
        }

        // ---- a lock by hand is on its way when the computer goes to sleep -------------------------
        self.check("unlocks", self.open_database().await);
        self.forget_seen();
        ui.invoke_lock();
        self.app.system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let queued = answer
            .as_ref()
            .is_some_and(|a| a.queued_for(QueuedWhy::BehindClose));
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "a sleep while a lock by hand is on its way: another lock goes behind it and the notice waits for both",
            queued
                && answer.is_some_and(|a| {
                    a.waited && a.before_lock && a.outcome == Some(LockOutcome::NoVault)
                })
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock,
        );

        // ---- the lid is closed: the display's sleep comes first, the computer's after it ---------------
        // (The clock keeps the first reason, the display's; what a sleep does must not go by it.)
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Lid closed during Save");
        self.forget_seen();
        ui.invoke_form_save();
        self.app.system_event(Reason::ScreenSlept);
        self.app.system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let queued = answer
            .as_ref()
            .is_some_and(|a| a.queued_for(QueuedWhy::AfterSave));
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "the display's sleep, then the computer's, with the form's Save on its way: the lock went behind the Save, the notice waited for the drop, and the note names the sleep",
            queued
                && answer.is_some_and(|a| a.waited_for_the_drop())
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE,
        );
        self.check("unlocks", self.open_database().await);
        self.forget_seen();
        ui.invoke_lock();
        self.app.system_event(Reason::ScreenSlept);
        self.app.system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let queued = answer
            .as_ref()
            .is_some_and(|a| a.queued_for(QueuedWhy::BehindClose));
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "the display's sleep, then the computer's, with a lock by hand on its way: a lock went behind it, and the notice waited for both",
            queued
                && answer.is_some_and(|a| {
                    a.waited && a.before_lock && a.outcome == Some(LockOutcome::NoVault)
                })
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock,
        );
        self.check("unlocks", self.open_database().await);
        self.app.test_keep_window_on_quit();
        self.forget_seen();
        self.app.test_quit();
        self.app.system_event(Reason::ScreenSlept);
        self.app.system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let queued = answer
            .as_ref()
            .is_some_and(|a| a.queued_for(QueuedWhy::BehindClose));
        let quit = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::QuitCarriedOut)
            })
            .await;
        self.settle().await;
        self.check(
            "the display's sleep, then the computer's, with a quit by hand on its way: the vault was gone before the notice was answered, and the quit was carried out",
            queued
                && answer.is_some_and(|a| {
                    a.waited && a.before_lock && a.outcome == Some(LockOutcome::NoVault)
                })
                && quit
                && ui.get_screen() == Screen::Unlock,
        );

        // ---- a form whose Save is on its way and that cannot be made into something to take along ----
        // Whether the unlock screen says that what was typed could not be kept depends on what the
        // form's own Save did, and the worker says it.
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Form without a group list");
        self.forget_seen();
        ui.invoke_form_save();
        self.app.test_forget_form_groups();
        self.app.system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "the form's Save took the form: the lock behind it goes on without it, and the unlock screen does not say that anything was lost",
            answer.is_some_and(|a| a.waited_for_the_drop())
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE,
        );
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Refused and without a group list");
        self.set_form(|d| d.username = "bad\u{1}name".into());
        ui.invoke_form_typed(2);
        self.forget_seen();
        ui.invoke_form_save();
        self.app.test_forget_form_groups();
        self.app.system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "the form's Save refused the form and it could not be taken along: the unlock screen says in its fixed line that what was typed could not be kept",
            answer.is_some_and(|a| a.waited_for_the_drop())
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == format!("{SLEEP_NOTE}\n{FORM_LOST_LINE}"),
        );
        {
            let all = self.file_now().entries(vault::Filter::All);
            self.check(
                "nothing of that form is in the file",
                !all.iter()
                    .any(|e| e.title.starts_with("Refused and without a group list")),
            );
        }

        // ---- the notice comes while the app is in the middle of a callback of its own -------------------
        self.check("unlocks", self.open_database().await);
        self.forget_seen();
        {
            // The editing state is in use: the window is not touched, the lock goes to the worker
            // straight, and the notice is answered when the vault is gone. No panic reaches the
            // caller (the system's callback).
            let _held = self.app.test_hold_state();
            crate::app::system_notice(Reason::Sleep);
        }
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let straight = answer.as_ref().and_then(|a| a.fallback);
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "a notice that comes while the state is in use goes straight to the fallback (it did not panic): answered after the drop, and the window catches up with the lock and the note",
            answer.is_some_and(|a| a.waited_for_the_drop())
                && straight == Some(false)
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE,
        );
        // The registry of closes is in use too: the lock goes with an origin that nobody knows, is
        // always sent, and the window catches up through the notice that follows.
        self.check("unlocks", self.open_database().await);
        self.forget_seen();
        {
            let _held = self.app.test_hold_state_and_closes();
            crate::app::system_notice(Reason::Sleep);
        }
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let straight = answer.as_ref().and_then(|a| a.fallback);
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "a notice that comes while the registry of closes is in use: the lock was sent all the same (the vault was gone before the answer), and the window caught up with the note",
            answer.is_some_and(|a| a.waited_for_the_drop())
                && straight == Some(false)
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE,
        );
        // A form that has no changes, and the state can be read (not written): it goes with
        // nothing, and the unlock screen does not say that anything was lost.
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.forget_seen();
        {
            let _held = self.app.test_hold_state_shared();
            crate::app::system_notice(Reason::Sleep);
        }
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "a form without changes, the state read-only: the lock was sent without it, and the unlock screen says nothing of a lost form",
            answer.is_some_and(|a| a.waited_for_the_drop() && a.fallback == Some(false))
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE,
        );
        // A form with changes, the same: it is read, and goes with the lock.
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Typed while the state was read-only");
        self.forget_seen();
        {
            let _held = self.app.test_hold_state_shared();
            crate::app::system_notice(Reason::Sleep);
        }
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "a form with changes, the state read-only: it went with the lock and was applied, and nothing is said to be lost",
            answer.is_some_and(|a| a.waited_for_the_drop() && a.fallback == Some(false))
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE
                && self
                    .file_now()
                    .entries(vault::Filter::All)
                    .iter()
                    .any(|e| e.title == "Typed while the state was read-only"),
        );
        // With a form open that cannot be read (the state is in use), the lock goes on all the
        // same, and the unlock screen says that what was typed could not be kept.
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Typed while the state was in use");
        self.forget_seen();
        {
            let _held = self.app.test_hold_state();
            crate::app::system_notice(Reason::Sleep);
        }
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "a notice that comes while the state is in use, with a form open: the vault is gone before the answer, and the line says that what was typed could not be kept",
            answer.is_some_and(|a| a.waited_for_the_drop() && a.fallback == Some(false))
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == format!("{SLEEP_NOTE}\n{FORM_LOST_LINE}"),
        );
        // The window's part of the notice panics: nothing unwinds into the system, the lock goes
        // to the worker all the same, and the form that can be read goes along with it.
        self.check("unlocks", self.open_database().await);
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Typed while the notice panicked");
        self.forget_seen();
        self.app.test_panic_in_next_notice();
        crate::app::system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let panicked = answer.as_ref().and_then(|a| a.fallback);
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "a notice whose window part panics: caught, recovered through the fallback (it says so), the vault is gone before the answer, and the form that could be read was applied",
            answer.is_some_and(|a| a.waited_for_the_drop())
                && panicked == Some(true)
                && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE
                && self
                    .file_now()
                    .entries(vault::Filter::All)
                    .iter()
                    .any(|e| e.title == "Typed while the notice panicked"),
        );

        // ---- a sleep with the window in use and nothing open: it is not an automatic close of anything -----
        // (The unlock screen is up from the step before.)
        self.forget_seen();
        {
            let _held = self.app.test_hold_state();
            crate::app::system_notice(Reason::Sleep);
        }
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        self.settle().await;
        self.check(
            "a sleep in the fallback with nothing open: the lock found no vault, and the screen is as it was",
            answer.is_some_and(|a| {
                a.fallback == Some(false) && a.waited && a.outcome == Some(LockOutcome::NoVault)
            }) && ui.get_screen() == Screen::Unlock,
        );

        // ---- a sleep with nothing open in the window: the rule sends a lock all the same -----------------
        self.forget_seen();
        self.app.system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        self.settle().await;
        self.check(
            "a sleep while the unlock screen is up: a lock was sent by the rule (it found nothing to lock), the notice waited for it, and the screen is as it was",
            answer.is_some_and(|a| {
                a.queued_for(QueuedWhy::Backstop)
                    && a.waited
                    && a.outcome == Some(LockOutcome::NoVault)
            }) && ui.get_screen() == Screen::Unlock
                && ui.get_lock_note() == SLEEP_NOTE,
        );
        // What that lock answered changes nothing, and a lock by hand after it is a plain lock.
        self.check("unlocks", self.open_database().await);
        self.forget_seen();
        ui.invoke_lock();
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "a lock by hand after it says nothing about a sleep",
            locked.is_some() && ui.get_screen() == Screen::Unlock && ui.get_lock_note().is_empty(),
        );
        self.check("unlocks", self.open_database().await);
        self.app.test_keep_window_on_quit();
        self.forget_seen();
        self.app.test_quit();
        let quit = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::QuitCarriedOut)
            })
            .await;
        self.settle().await;
        self.check(
            "and a quit by hand after it is carried out",
            quit && ui.get_screen() == Screen::Unlock,
        );

        // ---- a file that another program changed is merged by the lock, and saved: no copy ---------
        // (The vault holds an unsaved change because its folder could not be written; then the
        // folder is fine, and the other program saves its changes, one of them to the same entry.)
        self.app.test_set_idle(None);
        self.check("unlocks", self.open_database().await);
        let path = self.app.current_path().expect("a database is open");
        let folder = path.parent().expect("a folder").to_path_buf();
        let config = std::path::PathBuf::from(
            std::env::var_os("KEEDEX_DESKTOP_CONFIG_DIR").expect("the harness names it"),
        );
        self.app.pause_file_checks();
        {
            let _restore = Restore {
                folder: folder.clone(),
                blocker: config.join("recovered"),
            };
            set_writable(&folder, false);
            let taken = self.rename("Mailbox 5", "Mailbox 5 (mine)").await;
            let failed = self
                .saw(Duration::from_secs(10), |o| {
                    matches!(o, Observed::SaveFailed { key_changed: false })
                })
                .await;
            set_writable(&folder, true);
            self.settle().await;
            self.check(
                "a folder that cannot be written leaves a change unsaved, with a banner",
                taken && failed && ui.get_banner().kind == 2,
            );
        }
        // The times of the file have a resolution of a second: their change is the later one.
        sleep(Duration::from_millis(1100)).await;
        self.other_program_adds("External one");
        self.other_program_renames("Mailbox 5", "Mailbox 5 (theirs)");
        self.forget_seen();
        self.app.test_set_idle(Some(IDLE));
        self.press(Key::Shift);
        let locked = self.locks_within(LOCKED_BY).await;
        self.settle().await;
        let note = ui.get_lock_note().to_string();
        let merge_line = "Changes from another program were merged before locking; 1 entry was \
                          changed in both places. The newer version was kept; the other is in \
                          its history.";
        self.check(
            "the lock merged the other program's file, saved, and locked; the note says what was decided, with no title",
            locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && note == format!("{IDLE_NOTE}\n{merge_line}"),
        );
        self.snap("57-unlock-merged").await;
        {
            let file = self.file_now();
            let all = file.entries(vault::Filter::All);
            let theirs = all.iter().find(|e| e.title == "Mailbox 5 (theirs)");
            let history: Vec<String> = theirs
                .and_then(|e| file.entry(e.id).ok())
                .map(|v| v.history.into_iter().map(|h| h.title).collect())
                .unwrap_or_default();
            self.check(
                "the file has the other program's entry, the newer version of the entry that both changed, and the other in its history",
                all.iter().any(|e| e.title == "External one")
                    && theirs.is_some()
                    && history.iter().any(|t| t == "Mailbox 5 (mine)"),
            );
        }
        self.check(
            "no copy was kept for a file that only had to be merged",
            recovered_copies(&folder).is_empty(),
        );

        // ---- a form whose entry another program changed: not applied over it, kept as a draft ------
        self.app.test_set_idle(None);
        self.check("unlocks", self.open_database().await);
        let opened = self.select_title("Mailbox 6").await && self.open_edit().await;
        self.set_form(|d| d.title = "Mailbox 6 (typed)".into());
        ui.invoke_form_typed(1);
        self.other_program_renames("Mailbox 6", "Mailbox 6 (theirs)");
        self.forget_seen();
        self.app.check_file();
        let told = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::FormStale(crate::worker::Stale::Changed { .. }))
            })
            .await;
        self.settle().await;
        self.check(
            "the form was told that the entry changed, and keeps what was typed",
            opened
                && told
                && ui.get_form().stale_choice
                && ui.get_form().title == "Mailbox 6 (typed)",
        );
        self.forget_seen();
        system_events::post_for_test(Posted::WillSleep, TEST_NAMES);
        let answered = self
            .sleep_answer(Duration::from_secs(25))
            .await
            .is_some_and(|a| a.waited_for_the_drop());
        let kept = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::AutoLockFormTaken { draft: true })
            })
            .await;
        let locked = self.locks_within(Duration::from_secs(8)).await;
        self.settle().await;
        self.check(
            "a system event with a form that asks about a changed entry locks at once and keeps the form as a draft; the sleep notice was answered after the vault was dropped",
            kept && answered && locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && !ui.get_editing()
                && ui.get_lock_note() == format!("{SLEEP_NOTE}\n{DRAFT_LINE}"),
        );
        self.snap("61-unlock-draft-after-stale").await;
        self.check(
            "the file has the other program's version, and the typed one as a draft",
            {
                let all = self.file_now().entries(vault::Filter::All);
                all.iter().any(|e| e.title == "Mailbox 6 (theirs)")
                    && all
                        .iter()
                        .any(|e| e.title == "Mailbox 6 (typed) (unsaved draft)")
                    && !all.iter().any(|e| e.title == "Mailbox 6 (typed)")
            },
        );
        self.check("unlocks", self.open_database().await);
        // (Said by the app after the unlock, when the worker has found the draft: the list may
        // have been rebuilt since, so this waits for what is on the screen, not for the news.)
        let told = self
            .until(Duration::from_secs(15), || {
                ui.get_has_detail() && ui.get_detail().title == "Mailbox 6 (typed) (unsaved draft)"
            })
            .await;
        self.settle().await;
        self.check(
            "after the unlock the draft is chosen and the banner says the entry was changed by another program",
            told && ui.get_detail().title == "Mailbox 6 (typed) (unsaved draft)"
                && ui.get_banner().message.contains("changed by another program"),
        );
        self.snap("62-draft-after-stale").await;
        self.lock_now().await;

        // ---- an entry that another program deleted: the same ----------------------------------------
        self.check("unlocks", self.open_database().await);
        let opened = self.select_title("Mailbox 7").await && self.open_edit().await;
        self.set_form(|d| d.title = "Mailbox 7 (typed)".into());
        ui.invoke_form_typed(1);
        self.other_program(|other| {
            let id = other
                .entries(vault::Filter::All)
                .into_iter()
                .find(|e| e.title == "Mailbox 7")
                .expect("the entry is there")
                .id;
            other
                .delete_entry_permanently(id)
                .expect("the entry is deleted");
        });
        self.forget_seen();
        self.app.check_file();
        let told = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::FormStale(crate::worker::Stale::Deleted))
            })
            .await;
        self.settle().await;
        self.forget_seen();
        system_events::post_for_test(Posted::WillSleep, TEST_NAMES);
        let kept = self
            .saw(Duration::from_secs(5), |o| {
                matches!(o, Observed::AutoLockFormTaken { draft: true })
            })
            .await;
        let locked = self.locks_within(Duration::from_secs(8)).await;
        self.settle().await;
        self.check(
            "an entry deleted elsewhere: the form is kept as a draft and the lock goes on",
            opened && told && kept && locked.is_some() && ui.get_screen() == Screen::Unlock,
        );
        self.check("unlocks", self.open_database().await);
        // (Said by the app after the unlock, when the worker has found the draft: the list may
        // have been rebuilt since, so this waits for what is on the screen, not for the news.)
        let told = self
            .until(Duration::from_secs(15), || {
                ui.get_has_detail() && ui.get_detail().title == "Mailbox 7 (typed) (unsaved draft)"
            })
            .await;
        self.settle().await;
        self.check(
            "the banner says the entry was deleted by another program",
            told && ui.get_detail().title == "Mailbox 7 (typed) (unsaved draft)"
                && ui
                    .get_banner()
                    .message
                    .contains("deleted by another program"),
        );
        self.lock_now().await;

        // ---- a master key changed by another program: a copy is kept, the file is left alone ------
        self.app.test_set_idle(None);
        self.check("unlocks", self.open_database().await);
        self.other_program(|other| {
            other
                .set_credentials(vault::Credentials::password(NEW_KEY))
                .expect("the key is changed");
        });
        let theirs = std::fs::read(&path).expect("the file can be read");
        let taken = self.rename("Mailbox 1", "Mailbox 1 (kept)").await;
        let failed = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::SaveFailed { key_changed: true })
            })
            .await;
        self.settle().await;
        self.check(
            "a master key changed by another program leaves changes that cannot be saved, with a banner",
            taken
                && failed
                && ui.get_banner().kind == 2
                && ui.get_banner().action1 == "Save a copy…",
        );
        self.check(
            "an entry is chosen, its password shown, copied; a question is up",
            self.select_title("Mailbox 2").await && self.question_with_a_copied_password().await,
        );
        self.forget_seen();
        self.app.test_set_idle(Some(IDLE));
        self.press(Key::Shift);
        let locked = self.locks_within(LOCKED_BY).await;
        self.settle().await;
        let note = ui.get_lock_note().to_string();
        let copies = recovered_copies(&folder);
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
        // The other program puts the key back, so that the database can be opened again.
        self.other_program_with(NEW_KEY, |other| {
            other
                .set_credentials(vault::Credentials::password(self.plan.password.as_str()))
                .expect("the key is changed back");
        });
        self.app.test_set_idle(None);
        self.check("unlocks", self.open_database().await);
        self.settle().await;
        let banner = ui.get_banner();
        self.check(
            "the kept copy is announced at the next unlock, as any kept copy is",
            !copies.is_empty() && banner.kind == 1 && banner.message.contains(&copies[0]),
        );
        ui.invoke_banner_action(1);
        self.settle().await;

        // ---- a lock or quit by hand that cannot save, and the computer goes to sleep behind it ---------
        // The lock behind it keeps the copy and drops the vault; the question that the lock or
        // quit by hand would have put up is moot, and a quit that was asked for is carried out.
        for quit in [false, true] {
            let what = if quit { "quit" } else { "lock" };
            self.other_program(|other| {
                other
                    .set_credentials(vault::Credentials::password(NEW_KEY))
                    .expect("the key is changed");
            });
            let before = recovered_copies(&folder);
            let taken = self.rename("Mailbox 2", "Mailbox 2 (lid)").await;
            let failed = self
                .saw(Duration::from_secs(10), |o| {
                    matches!(o, Observed::SaveFailed { key_changed: true })
                })
                .await;
            self.settle().await;
            self.forget_seen();
            if quit {
                self.app.test_keep_window_on_quit();
                self.app.test_quit();
            } else {
                ui.invoke_lock();
            }
            self.app.system_notice(Reason::Sleep);
            let answer = self.sleep_answer(Duration::from_secs(5)).await;
            let held = self
                .saw(Duration::from_secs(10), |o| {
                    matches!(o, Observed::CloseBlockedHeld)
                })
                .await;
            let locked = self.locks_within(Duration::from_secs(10)).await;
            let carried = !quit
                || self
                    .saw(Duration::from_secs(10), |o| {
                        matches!(o, Observed::QuitCarriedOut)
                    })
                    .await;
            self.settle().await;
            let now = recovered_copies(&folder);
            let new: Vec<_> = now.iter().filter(|n| !before.contains(n)).collect();
            self.check(
                &format!(
                    "a {what} by hand that cannot save, then a sleep: no question was asked, the lock behind it kept a copy and dropped the vault before the notice was answered, and the unlock screen names the sleep and the copy{}",
                    if quit { "; the quit was carried out" } else { "" }
                ),
                taken
                    && failed
                    && held
                    && locked.is_some()
                    && carried
                    && answer.is_some_and(|a| a.waited_for_the_drop())
                    && !ui.get_has_confirm()
                    && ui.get_screen() == Screen::Unlock
                    && new.len() == 1
                    && ui.get_lock_note()
                        == format!(
                            "{SLEEP_NOTE}\nUnsaved changes were kept in a copy: {}",
                            new.first().map_or("", |n| n.as_str())
                        ),
            );
            self.other_program_with(NEW_KEY, |other| {
                other
                    .set_credentials(vault::Credentials::password(self.plan.password.as_str()))
                    .expect("the key is changed back");
            });
            self.check("unlocks", self.open_database().await);
            self.settle().await;
            if ui.get_banner().kind == 1 {
                ui.invoke_banner_action(1);
                self.settle().await;
            }
        }

        // ---- a held lock by hand that ended blocked, and a sleep later in the same open session -----
        // The sleep's lock is told apart by its origin, not by what happened before: a manual lock
        // that was held and then asked (the lock behind it blocked too) leaves nothing behind
        // that would make the later sleep wait or make its lock a question.
        self.other_program(|other| {
            other
                .set_credentials(vault::Credentials::password(NEW_KEY))
                .expect("the key is changed");
        });
        let taken = self.rename("Mailbox 2", "Mailbox 2 (held)").await;
        let failed = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::SaveFailed { key_changed: true })
            })
            .await;
        self.settle().await;
        self.check(
            "changes that cannot be saved (the key changed), for the held-and-blocked sequence",
            taken && failed,
        );
        {
            // No copy can be made: the folder is not writable and the app's own place is a file.
            let _restore = Restore {
                folder: folder.clone(),
                blocker: config.join("recovered"),
            };
            let _ = std::fs::remove_dir_all(config.join("recovered"));
            std::fs::write(config.join("recovered"), b"in the way").expect("a file is put there");
            set_writable(&folder, false);
            self.forget_seen();
            ui.invoke_lock();
            self.app.system_notice(Reason::Sleep);
            let answer = self.sleep_answer(Duration::from_secs(25)).await;
            let asked = self
                .until(Duration::from_secs(25), || {
                    self.seen
                        .borrow()
                        .iter()
                        .any(|o| matches!(o, Observed::CloseBlocked))
                })
                .await;
            self.settle().await;
            // (Questions put to the person since the lock by hand: counted, not guessed.)
            let questions = self
                .seen
                .borrow()
                .iter()
                .filter(|o| matches!(o, Observed::Asked))
                .count();
            self.check(
                "a lock by hand and a sleep behind it that both end blocked: the notice was answered with the lock blocked, and the person is asked once about the lock by hand (the window stays)",
                answer.is_some_and(|a| {
                    a.queued_for(QueuedWhy::BehindClose) && a.outcome == Some(LockOutcome::Blocked)
                }) && asked
                    && questions == 1
                    && ui.get_has_confirm()
                    && ui.get_screen() == Screen::Main,
            );
            ui.invoke_confirm_answer(0);
            self.settle().await;
            self.check(
                "Cancel: the vault stays open, nothing is closing, the banner is there",
                !ui.get_has_confirm()
                    && ui.get_screen() == Screen::Main
                    && !self.app.test_closing()
                    && ui.get_banner().kind == 2
                    && !ui.get_form_busy(),
            );
        }
        // The folder can be written again (the key is still the other program's): a quit by hand
        // and a sleep behind it, in the same session, is the lock behind: the copy is kept, the
        // vault is dropped, the quit is carried out, and the note names the sleep and the copy.
        let before = recovered_copies(&folder);
        self.forget_seen();
        self.app.test_keep_window_on_quit();
        self.app.test_quit();
        self.app.system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(25)).await;
        let held = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::CloseBlockedHeld)
            })
            .await;
        let locked = self.locks_within(Duration::from_secs(10)).await;
        let carried = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::QuitCarriedOut)
            })
            .await;
        self.settle().await;
        let now = recovered_copies(&folder);
        let new: Vec<_> = now.iter().filter(|n| !before.contains(n)).collect();
        self.check(
            "after that, a sleep during a quit by hand in the same session is the lock behind it: the copy was kept, the vault dropped before the notice was answered, the quit carried out, the note names the sleep and the copy",
            answer.is_some_and(|a| a.queued_for(QueuedWhy::BehindClose) && a.waited_for_the_drop())
                && held
                && locked.is_some()
                && carried
                && !ui.get_has_confirm()
                && ui.get_screen() == Screen::Unlock
                && new.len() == 1
                && ui.get_lock_note()
                    == format!(
                        "{SLEEP_NOTE}\nUnsaved changes were kept in a copy: {}",
                        new.first().map_or("", |n| n.as_str())
                    ),
        );
        // And a lock by hand after it says nothing about a sleep (nothing was left behind).
        self.other_program_with(NEW_KEY, |other| {
            other
                .set_credentials(vault::Credentials::password(self.plan.password.as_str()))
                .expect("the key is changed back");
        });
        self.check("unlocks", self.open_database().await);
        self.settle().await;
        if ui.get_banner().kind == 1 {
            ui.invoke_banner_action(1);
            self.settle().await;
        }
        self.forget_seen();
        ui.invoke_lock();
        let locked = self.locks_within(Duration::from_secs(10)).await;
        self.settle().await;
        self.check(
            "a lock by hand after it shows no sleep note",
            locked.is_some() && ui.get_screen() == Screen::Unlock && ui.get_lock_note().is_empty(),
        );
        self.check("unlocks", self.open_database().await);
        self.settle().await;

        // ---- a quit asked for while a lock by hand is on its way -----------------------------------
        self.app.test_keep_window_on_quit();
        self.forget_seen();
        ui.invoke_lock();
        self.app.test_quit();
        let quit = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::QuitCarriedOut)
            })
            .await;
        self.settle().await;
        self.check(
            "Cmd+Q asked while Cmd+L is on its way: the vault is locked and the quit is carried out",
            quit && ui.get_screen() == Screen::Unlock && ui.get_lock_note().is_empty(),
        );
        // The same when the lock cannot save: the question is the quit's.
        self.check("unlocks", self.open_database().await);
        self.other_program(|other| {
            other
                .set_credentials(vault::Credentials::password(NEW_KEY))
                .expect("the key is changed");
        });
        let taken = self.rename("Mailbox 2", "Mailbox 2 (quit wanted)").await;
        let failed = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::SaveFailed { key_changed: true })
            })
            .await;
        self.settle().await;
        self.app.test_keep_window_on_quit();
        self.forget_seen();
        ui.invoke_lock();
        self.app.test_quit();
        let asked = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::CloseBlocked)
            })
            .await;
        self.settle().await;
        let confirm = ui.get_confirm();
        self.check(
            "Cmd+Q asked while Cmd+L is on its way and cannot save: one question, and it is the quit's",
            taken
                && failed
                && asked
                && ui.get_has_confirm()
                && confirm.primary == "Save a copy and quit"
                && confirm.secondary == "Discard and quit",
        );
        self.forget_seen();
        ui.invoke_confirm_answer(2);
        let quit = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::QuitCarriedOut)
            })
            .await;
        self.settle().await;
        self.check(
            "\"Discard and quit\" quits",
            quit && ui.get_screen() == Screen::Unlock && !ui.get_has_confirm(),
        );
        self.other_program_with(NEW_KEY, |other| {
            other
                .set_credentials(vault::Credentials::password(self.plan.password.as_str()))
                .expect("the key is changed back");
        });
        self.check("unlocks", self.open_database().await);
        self.settle().await;
        if ui.get_banner().kind == 1 {
            ui.invoke_banner_action(1);
            self.settle().await;
        }

        // ---- a question for a quit is dismissed by an automatic lock: the quit is not forgotten ----------
        self.other_program(|other| {
            other
                .set_credentials(vault::Credentials::password(NEW_KEY))
                .expect("the key is changed");
        });
        let taken = self.rename("Mailbox 2", "Mailbox 2 (dismissed)").await;
        let failed = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::SaveFailed { key_changed: true })
            })
            .await;
        self.settle().await;
        {
            // The lock cannot keep a copy: it ends blocked, and the quit asks again.
            let _restore = Restore {
                folder: folder.clone(),
                blocker: config.join("recovered"),
            };
            let _ = std::fs::remove_dir_all(config.join("recovered"));
            std::fs::write(config.join("recovered"), b"in the way").expect("a file is put there");
            set_writable(&folder, false);
            self.app.test_keep_window_on_quit();
            self.forget_seen();
            self.app.test_quit();
            let asked = self
                .saw(Duration::from_secs(10), |o| {
                    matches!(o, Observed::CloseBlocked)
                })
                .await;
            self.settle().await;
            self.forget_seen();
            self.app.system_notice(Reason::Sleep);
            let answer = self.sleep_answer(Duration::from_secs(25)).await;
            let again = self
                .saw(Duration::from_secs(25), |o| {
                    matches!(o, Observed::CloseBlocked)
                })
                .await;
            self.settle().await;
            self.check(
                "a question for a quit that a sleep's lock dismissed, and the lock ends blocked: the quit asks again (once), and the window stays",
                taken
                    && failed
                    && asked
                    && answer.is_some_and(|a| a.outcome == Some(LockOutcome::Blocked))
                    && again
                    && ui.get_has_confirm()
                    && ui.get_confirm().secondary == "Discard and quit"
                    && ui.get_screen() == Screen::Main
                    && !self.app.test_closing(),
            );
            ui.invoke_confirm_answer(0);
            self.settle().await;
        }
        // The folder can be written again: the same question, and this time the lock keeps a copy
        // and drops the vault, and the quit is carried out.
        let before = recovered_copies(&folder);
        self.app.test_keep_window_on_quit();
        self.forget_seen();
        self.app.test_quit();
        let asked = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::CloseBlocked)
            })
            .await;
        self.settle().await;
        self.forget_seen();
        self.app.system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(25)).await;
        let quit = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::QuitCarriedOut)
            })
            .await;
        self.settle().await;
        let now = recovered_copies(&folder);
        let new: Vec<_> = now.iter().filter(|n| !before.contains(n)).collect();
        self.check(
            "a question for a quit that a sleep's lock dismissed, and the lock drops the vault: the quit is carried out, and the note names the sleep and the copy",
            asked
                && quit
                && answer.is_some_and(|a| a.waited_for_the_drop())
                && !ui.get_has_confirm()
                && ui.get_screen() == Screen::Unlock
                && new.len() == 1
                && ui.get_lock_note()
                    == format!(
                        "{SLEEP_NOTE}\nUnsaved changes were kept in a copy: {}",
                        new.first().map_or("", |n| n.as_str())
                    ),
        );
        self.other_program_with(NEW_KEY, |other| {
            other
                .set_credentials(vault::Credentials::password(self.plan.password.as_str()))
                .expect("the key is changed back");
        });
        self.check("unlocks", self.open_database().await);
        self.settle().await;
        if ui.get_banner().kind == 1 {
            ui.invoke_banner_action(1);
            self.settle().await;
        }

        // ---- a copy that cannot be made for a lock by hand, and the lid is closed behind it -----------
        // "Save a copy and lock" is on its way when the sleep comes. The copy fails; the lock
        // behind (the sleep's) is a lock like any other: when it ends blocked too, the window is
        // as after any blocked automatic lock (the banner; nothing is closing; Cmd+Q asks), and
        // when it succeeds the note names the sleep and the copy.
        {
            // The mild variant: the copy of the lock by hand is refused (a switch of the
            // self-test), the lock behind makes its own copy and drops the vault.
            self.other_program(|other| {
                other
                    .set_credentials(vault::Credentials::password(NEW_KEY))
                    .expect("the key is changed");
            });
            let before = recovered_copies(&folder);
            let taken = self.rename("Mailbox 2", "Mailbox 2 (copy refused)").await;
            let failed = self
                .saw(Duration::from_secs(10), |o| {
                    matches!(o, Observed::SaveFailed { key_changed: true })
                })
                .await;
            self.settle().await;
            self.forget_seen();
            ui.invoke_lock();
            let asked = self
                .saw(Duration::from_secs(10), |o| {
                    matches!(o, Observed::CloseBlocked)
                })
                .await;
            self.settle().await;
            crate::worker::refuse_save_copy_for_selftest(true);
            self.forget_seen();
            ui.invoke_confirm_answer(1);
            self.app.system_notice(Reason::Sleep);
            let answer = self.sleep_answer(Duration::from_secs(25)).await;
            let locked = self.locks_within(Duration::from_secs(10)).await;
            self.settle().await;
            crate::worker::refuse_save_copy_for_selftest(false);
            let now = recovered_copies(&folder);
            let new: Vec<_> = now.iter().filter(|n| !before.contains(n)).collect();
            self.check(
                "\"Save a copy and lock\" whose copy fails, and a sleep behind it: the lock behind keeps its own copy and drops the vault before the notice is answered; the unlock screen names the sleep and the copy",
                taken
                    && failed
                    && asked
                    && locked.is_some()
                    && answer.is_some_and(|a| a.waited_for_the_drop())
                    && ui.get_screen() == Screen::Unlock
                    && new.len() == 1
                    && ui.get_lock_note()
                        == format!(
                            "{SLEEP_NOTE}\nUnsaved changes were kept in a copy: {}",
                            new.first().map_or("", |n| n.as_str())
                        ),
            );
            self.other_program_with(NEW_KEY, |other| {
                other
                    .set_credentials(vault::Credentials::password(self.plan.password.as_str()))
                    .expect("the key is changed back");
            });
            self.check("unlocks", self.open_database().await);
            self.settle().await;
            if ui.get_banner().kind == 1 {
                ui.invoke_banner_action(1);
                self.settle().await;
            }
        }
        {
            // The severe variant: no copy can be written anywhere. The copy fails, the lock
            // behind it is blocked too, and what is left is a vault that is open, with the banner.
            self.other_program(|other| {
                other
                    .set_credentials(vault::Credentials::password(NEW_KEY))
                    .expect("the key is changed");
            });
            let taken = self.rename("Mailbox 2", "Mailbox 2 (nothing works)").await;
            let failed = self
                .saw(Duration::from_secs(10), |o| {
                    matches!(o, Observed::SaveFailed { key_changed: true })
                })
                .await;
            self.settle().await;
            let _restore = Restore {
                folder: folder.clone(),
                blocker: config.join("recovered"),
            };
            let _ = std::fs::remove_dir_all(config.join("recovered"));
            std::fs::write(config.join("recovered"), b"in the way").expect("a file is put there");
            set_writable(&folder, false);
            self.forget_seen();
            ui.invoke_lock();
            let asked = self
                .saw(Duration::from_secs(10), |o| {
                    matches!(o, Observed::CloseBlocked)
                })
                .await;
            self.settle().await;
            self.forget_seen();
            ui.invoke_confirm_answer(1);
            self.app.system_notice(Reason::Sleep);
            let answer = self.sleep_answer(Duration::from_secs(25)).await;
            let quiet = self
                .until(Duration::from_secs(15), || !self.app.test_closing())
                .await;
            self.settle().await;
            let banner = ui.get_banner();
            self.check(
                "\"Save a copy and lock\" whose copy fails, the lock behind it blocked too: the banner says the database could not be locked, nothing is closing, no question is up, the form side is free",
                taken
                    && failed
                    && asked
                    && quiet
                    && answer.is_some_and(|a| a.outcome == Some(LockOutcome::Blocked))
                    && ui.get_screen() == Screen::Main
                    && !ui.get_has_confirm()
                    && banner.kind == 2
                    && banner.message.starts_with("Keedex could not lock the database.")
                    && !ui.get_form_busy(),
            );
            // Cmd+Q asks as usual (the window is not stuck).
            self.forget_seen();
            self.app.test_quit();
            let asked = self
                .saw(Duration::from_secs(10), |o| {
                    matches!(o, Observed::CloseBlocked)
                })
                .await;
            self.settle().await;
            self.check(
                "Cmd+Q after that asks as usual, and the window stays",
                asked && ui.get_has_confirm() && ui.get_screen() == Screen::Main,
            );
            ui.invoke_confirm_answer(0);
            self.settle().await;
            // Put everything back: the folder can be written, and the key is the person's.
            set_writable(&folder, true);
            let _ = std::fs::remove_file(config.join("recovered"));
            self.other_program_with(NEW_KEY, |other| {
                other
                    .set_credentials(vault::Credentials::password(self.plan.password.as_str()))
                    .expect("the key is changed back");
            });
            self.forget_seen();
            ui.invoke_banner_action(2);
            let saved = self
                .saw(Duration::from_secs(10), |o| matches!(o, Observed::Saved))
                .await;
            self.check("Try again with the key as it was saves", saved);
            self.settle().await;
            if ui.get_banner().kind == 1 {
                ui.invoke_banner_action(1);
                self.settle().await;
            }
        }

        // ---- not even a copy can be written: the vault stays, the screen is emptied of secrets -------
        self.other_program(|other| {
            other
                .set_credentials(vault::Credentials::password(NEW_KEY))
                .expect("the key is changed");
        });
        let theirs = std::fs::read(&path).expect("the file can be read");
        let taken = self.rename("Mailbox 3", "Mailbox 3 (blocked)").await;
        let failed = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::SaveFailed { key_changed: true })
            })
            .await;
        self.settle().await;
        self.check(
            "changes that cannot be saved again",
            taken && failed && ui.get_banner().kind == 2,
        );
        // The folder cannot take a copy, and neither can the app's own place for copies.
        let _restore = Restore {
            folder: folder.clone(),
            blocker: config.join("recovered"),
        };
        let _ = std::fs::remove_dir_all(config.join("recovered"));
        std::fs::write(config.join("recovered"), b"in the way").expect("a file is put there");
        set_writable(&folder, false);
        let before_copies = recovered_copies(&folder).len();
        self.check(
            "an entry is chosen, its password shown, copied; a question is up",
            self.select_title("Mailbox 4").await && self.question_with_a_copied_password().await,
        );
        let rows = self.app.rows().len();
        self.forget_seen();
        self.app.test_set_idle(Some(IDLE));
        self.press(Key::Shift);
        let blocked = self
            .saw(LOCKED_BY, |o| matches!(o, Observed::AutoLockBlocked))
            .await;
        let blocked_at = Instant::now();
        self.settle().await;
        let banner = ui.get_banner();
        self.check(
            "no copy either: the vault stays open, the question was dismissed, the banner says the database could not be locked and why",
            blocked
                && ui.get_screen() == Screen::Main
                && !ui.get_has_confirm()
                && banner.kind == 2
                && banner.message.starts_with("Keedex could not lock the database.")
                && !self.app.test_auto_masked()
                && banner.action1 == "Save a copy…"
                && banner.action2 == "Try again",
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
            std::fs::read(&path).is_ok_and(|now| now == theirs)
                && recovered_copies(&folder).len() == before_copies,
        );
        self.snap("45-autolock-blocked-banner").await;
        // One idle interval later it tries again, and is refused again.
        self.forget_seen();
        let again = self
            .saw(LOCKED_BY, |o| matches!(o, Observed::AutoLockBlocked))
            .await;
        let waited = blocked_at.elapsed();
        self.check(
            "it tries again one idle interval later (not at once), and the file is still not overwritten",
            again
                && waited >= IDLE.saturating_sub(Duration::from_millis(1000))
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
        // A lock by hand (Cmd+L) asked for while the automatic lock is on its way is not lost
        // either: the lock cannot happen, so the usual way follows, which asks.
        self.forget_seen();
        self.app.system_event(Reason::Sleep);
        ui.invoke_lock();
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
            "a lock by hand asked for during the automatic lock is not dropped when that ends blocked: it asks",
            blocked && asked && ui.get_has_confirm() && ui.get_screen() == Screen::Main,
        );
        ui.invoke_confirm_answer(0);
        self.settle().await;
        self.press(Key::Shift);
        self.settle().await;

        // A second automatic lock (the rule's own, sent behind the first when the notice finds
        // nothing to send) that ends blocked after the first ended blocked is automatic by its
        // origin: the banner, never a question. The first answer is kept waiting while the
        // notice is made (the worker has finished it, the window has not seen it).
        self.forget_seen();
        self.app.system_event(Reason::Sleep);
        let first_done = self.app.test_wait_for_locks();
        self.app.system_notice(Reason::Sleep);
        let answer = self.sleep_answer(Duration::from_secs(5)).await;
        let quiet = self
            .until(Duration::from_secs(15), || !self.app.test_closing())
            .await;
        self.settle().await;
        self.check(
            "a second automatic lock (the backstop, behind a first that the window had not seen answered) that also ends blocked: the notice waited and was told it was blocked, no question was asked, the banner is there, nothing is closing, the form side is free",
            first_done
                && answer.is_some_and(|a| {
                    a.queued_for(QueuedWhy::Backstop)
                        && a.waited
                        && a.outcome == Some(LockOutcome::Blocked)
                })
                && quiet
                && !ui.get_has_confirm()
                && ui.get_screen() == Screen::Main
                && ui.get_banner().kind == 2
                && !ui.get_form_busy(),
        );
        // The person is there again.
        self.press(Key::Shift);
        self.settle().await;

        // A form that the blocked lock made a draft of is told at once (the vault is open), and
        // is not on the line of the next lock that succeeds.
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Draft while blocked");
        self.set_form(|d| d.username = "bad\u{1}name".into());
        ui.invoke_form_typed(2);
        self.forget_seen();
        self.app.system_event(Reason::Sleep);
        let kept = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::AutoLockFormTaken { draft: true })
            })
            .await;
        let blocked = self
            .saw(Duration::from_secs(25), |o| {
                matches!(o, Observed::AutoLockBlocked)
            })
            .await;
        let told = self
            .until(Duration::from_secs(15), || {
                ui.get_has_detail()
                    && ui.get_detail().title == "Draft while blocked (unsaved draft)"
            })
            .await;
        self.settle().await;
        self.check(
            "the lock was blocked after a draft was made: the vault is open, the draft is chosen at once",
            kept && blocked && told && ui.get_screen() == Screen::Main && !ui.get_editing(),
        );
        self.press(Key::Shift);
        self.settle().await;
        // A form that cannot be kept, not even as a draft, and a lock that cannot happen: the vault
        // is open, and the form is still in the window with what was typed.
        self.check("Cmd+N opens a form", self.open_new().await);
        self.type_text("Lost while blocked");
        self.set_form(|d| d.username = "bad\u{1}name".into());
        ui.invoke_form_typed(2);
        self.forget_seen();
        // The form has no custom fields and nothing of an entry: the whole draft and the typed
        // texts alone are the two that are tried, and both are refused.
        crate::worker::refuse_next_drafts_for_selftest(2);
        self.app.system_event(Reason::Sleep);
        let lost = self
            .saw(Duration::from_secs(25), |o| {
                matches!(o, Observed::AutoLockFormLost)
            })
            .await;
        let blocked = self
            .saw(Duration::from_secs(25), |o| {
                matches!(o, Observed::AutoLockBlocked)
            })
            .await;
        self.settle().await;
        self.check(
            "the lock was blocked and the form could not be kept: the vault is open and the form is still there, with what was typed; both refusals that were set were used, not one more",
            lost && blocked
                && crate::worker::refusals_left_for_selftest() == 0
                && ui.get_screen() == Screen::Main
                && ui.get_editing()
                && ui.get_form().title == "Lost while blocked"
                && ui.get_form().username == "bad\u{1}name",
        );
        self.press(Key::Shift);
        self.settle().await;
        ui.invoke_form_cancel();
        self.settle().await;
        if ui.get_has_confirm() {
            ui.invoke_confirm_answer(1);
            self.settle().await;
        }
        self.check(
            "the form is given up",
            !ui.get_editing() && !ui.get_has_confirm(),
        );

        // The form of an entry with a one-time code, and a lock that ends blocked (nothing can be
        // kept): the code goes off the screen with the other secrets, stays off while no one is
        // there, and is there again when the person is.
        let opened = self.select_title("Mailbox with a code").await && {
            self.forget_seen();
            self.open_edit().await
        };
        let shown = self
            .until(Duration::from_secs(5), || {
                ui.get_form_code_text()
                    .chars()
                    .filter(|c| c.is_ascii_digit())
                    .count()
                    == 6
            })
            .await;
        self.check(
            "the form of an entry with a code shows the code",
            opened && shown,
        );
        self.set_form(|d| d.username = "bad\u{1}name".into());
        ui.invoke_form_typed(2);
        self.forget_seen();
        crate::worker::refuse_next_drafts_for_selftest(2);
        self.app.system_event(Reason::Sleep);
        let at_once = ui.get_form_code_text().is_empty();
        let lost = self
            .saw(Duration::from_secs(25), |o| {
                matches!(o, Observed::AutoLockFormLost)
            })
            .await;
        let blocked = self
            .saw(Duration::from_secs(25), |o| {
                matches!(o, Observed::AutoLockBlocked)
            })
            .await;
        self.settle().await;
        // Two ticks of the form's timer, with the lock given up and no one there.
        self.forget_seen();
        sleep(Duration::from_millis(2500)).await;
        // A look without the slack that `saw` adds on a busy machine: this is something that must
        // not have come, so there is nothing to wait for, and the wait itself would let the
        // blocked automatic lock try again and close the form.
        let no_code_back = self
            .observed(Duration::from_millis(1), |o| {
                matches!(o, Observed::FormCode).then_some(())
            })
            .await
            .is_none();
        self.check(
            "the lock ended blocked with the form of an entry with a code open: the form is still there, and no code is on view, at once and 2.5 s later, with no one there",
            lost && blocked
                && ui.get_editing()
                && at_once
                && no_code_back
                && ui.get_form_code_text().is_empty(),
        );
        self.forget_seen();
        self.press(Key::Shift);
        let back = self
            .saw(Duration::from_secs(5), |o| matches!(o, Observed::FormCode))
            .await;
        self.check(
            "the person is back: the form shows a code again",
            back && ui
                .get_form_code_text()
                .chars()
                .filter(|c| c.is_ascii_digit())
                .count()
                == 6,
        );
        ui.invoke_form_cancel();
        self.settle().await;
        if ui.get_has_confirm() {
            ui.invoke_confirm_answer(1);
            self.settle().await;
        }
        self.check(
            "the form with a code is given up",
            !ui.get_editing() && !ui.get_has_confirm(),
        );
        // The folder can be written again and the other program puts the key back: Try again saves,
        // and the next idle lock is a plain one.
        set_writable(&folder, true);
        let _ = std::fs::remove_file(config.join("recovered"));
        self.other_program_with(NEW_KEY, |other| {
            other
                .set_credentials(vault::Credentials::password(self.plan.password.as_str()))
                .expect("the key is changed back");
        });
        self.forget_seen();
        ui.invoke_banner_action(2);
        let saved = self
            .saw(Duration::from_secs(10), |o| matches!(o, Observed::Saved))
            .await;
        self.check("Try again with the key as it was saves", saved);
        self.forget_seen();
        self.press(Key::Shift);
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

        // ---- a quit asked for while the lock is on its way is carried out when the lock succeeds ---
        self.app.test_set_idle(None);
        self.check("unlocks", self.open_database().await);
        self.app.test_keep_window_on_quit();
        self.forget_seen();
        self.app.system_event(Reason::Sleep);
        self.app.test_quit();
        let quit = self
            .saw(Duration::from_secs(15), |o| {
                matches!(o, Observed::QuitCarriedOut)
            })
            .await;
        self.settle().await;
        self.check(
            "the quit that came during the lock was not lost: the lock succeeded, and then the quit was carried out",
            quit && ui.get_screen() == Screen::Unlock && ui.get_lock_note() == SLEEP_NOTE,
        );
    }

    /// An entry is chosen: show its password, copy it, and raise a question (a lock by hand that
    /// cannot save asks). Whether all that happened.
    async fn question_with_a_copied_password(&self) -> bool {
        let ui = self.ui();
        self.forget_seen();
        ui.invoke_toggle_reveal(1);
        let shown = self
            .saw(Duration::from_secs(5), |o| matches!(o, Observed::Revealed))
            .await;
        ui.invoke_copy(1);
        let copied = self
            .saw(Duration::from_secs(5), |o| matches!(o, Observed::Copied))
            .await;
        ui.invoke_lock();
        let asked = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::CloseBlocked)
            })
            .await;
        self.settle().await;
        shown && copied && asked && ui.get_detail().password_shown && ui.get_has_confirm()
    }
}

/// A master key that the other program gives the file.
const NEW_KEY: &str = "a key nobody told us";

/// The copies of a database that a lock kept, by name, in its folder.
fn recovered_copies(folder: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(folder)
        .map(|d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.contains(".recovered-") && !n.ends_with(".lock"))
                .collect()
        })
        .unwrap_or_default()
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
#[cfg(unix)]
fn set_writable(dir: &std::path::Path, writable: bool) {
    use std::os::unix::fs::PermissionsExt;
    let mode = if writable { 0o700 } else { 0o500 };
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode));
}

/// The same with an entry in the folder's ACL (see `read_only` in the tests of `worker.rs`).
#[cfg(windows)]
fn set_writable(dir: &std::path::Path, writable: bool) {
    let change = if writable {
        ["/remove:d", "*S-1-1-0"]
    } else {
        ["/deny", "*S-1-1-0:(WD,AD)"]
    };
    let _ = std::process::Command::new("icacls")
        .arg(dir)
        .args(change)
        .output();
}
