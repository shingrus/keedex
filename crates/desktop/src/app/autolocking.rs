//! The controller's half of the automatic lock: it feeds `autolock::AutoLock` with what happens
//! (activity, ticks, the system's sleep and screen-lock notices, and on every tick the session's
//! own state) and does what it decides.
//!
//! The lock is `Command::AutoLock`: the worker saves what is unsaved, drops the vault, and clears
//! our text off the clipboard, and the unlock screen follows. Nobody is there to answer a
//! question, so what is in the way is dealt with by `autolock::plan`:
//!
//! - A question that is up is answered "Cancel", the settings sheet is closed, a form that has
//!   been asked for is given up, and a form without changes is closed.
//! - A form with changes goes along with the lock (`Command::AutoLock { form }`), and the lock
//!   always happens. The worker applies the form as its Save button would (one history version)
//!   when it can be applied as it is. When it cannot, for any reason (another program changed,
//!   binned or deleted the entry; a text the vault refuses; a bad code, group or field name; a
//!   file that cannot be read), what was typed is saved as a new entry, a draft, with the lock
//!   (see `worker::draft`); the entry itself is not touched. A form that is still asking about an
//!   entry that another program changed is never applied over it. A form is never the reason
//!   for the lock not to happen: if the vault takes no draft, the lock goes on, the form
//!   stays in the window until the lock is done, and the unlock screen says in one fixed line
//!   that what was typed could not be kept.
//! - A form whose save is already on its way is waited for; its secrets are masked and our text
//!   taken off the clipboard meanwhile (once).
//! - The draft is told twice, and nothing of the entry is on the unlock screen: one line there
//!   ("One entry you were editing could not be saved as it was. What you typed was kept as a
//!   separate draft entry.") and, after the next unlock, a banner that names the draft and says
//!   why, with the draft chosen in All entries. What is kept meanwhile is an entry id, a reason
//!   and a count; nothing decrypted.
//! - The save of the lock is the ordinary one: a file that another program changed is merged and
//!   written, and the vault is locked; nothing about it stays on the unlock screen except one
//!   line when entries were changed in both places (counted, with no title). If the changes
//!   cannot be saved (the folder cannot be written) the worker keeps a copy of them (a draft
//!   included) in Keedex's own folder, drops the vault all the same, and says nothing: the next
//!   unlock takes the copy into the database (see `Vault::take_in_waiting_copies`). A master key
//!   that another program changed keeps no copy (the next unlock could not open it): the vault
//!   is dropped and the unlock screen says that the key was changed, that the last change was
//!   not saved and, if a form was typed, that it could not be kept. When the change of the key
//!   is noticed with nothing unsaved, the app locks at once (`Reason::KeyChanged`,
//!   `locks_for_changed_key`); with unsaved changes the banner stays. Only if not even the copy can be
//!   written does the vault stay open: the banner says that the database could not be locked and
//!   why, the secrets are taken off the screen (reveals, the entry view, our clipboard text) and
//!   the lock is tried again one idle interval later, unless the person comes back first. What
//!   merges told meanwhile is said when the vault stays open, and not at all on the unlock
//!   screen.
//! - A quit that is asked for while the lock is on its way is done when the lock has answered
//!   (locked: the window closes; blocked: the usual way out, which asks). The entry view, the
//!   selection and the reveals are emptied the moment the lock is sent.
//! - A sleep or a screen lock that comes while an unlock is running is remembered and applied as
//!   soon as the database is open. A sleep does not wait for that: the lock is sent to the worker
//!   at once and runs right after the unlock (see `system_notice`); so it does for a form's Save
//!   and for a lock or quit by hand that are on their way (`autolock::plan_for_sleep`).
//!   Whatever the plan did, a sleep is never answered without a lock having been sent to the
//!   worker since the notice came, or being on its way (`App::notice_event`: one rule, in one
//!   place, which no state of the window can get round). The plan is chosen by the notice, not
//!   by the reason of the clock's decision (the display's sleep may have come first).
//! - A lock or quit by hand that cannot save, with a sleep's lock behind it: the question it
//!   would put up is moot (the lock behind it answers next), so it is held; the window goes on
//!   as for an automatic lock, which saves or keeps the copy (or, for a changed master key,
//!   neither) and names the sleep on the unlock screen, and a quit that was asked for is carried
//!   out.
//! - A notice that comes while the app is in the middle of a callback (its state is borrowed), or
//!   that panics on its way, never unwinds into the system: the lock goes to the worker straight
//!   and the notice waits for it (`App::notice_without_window`).
//! - After the lock the unlock screen says why, in a line, until the next unlock.

use super::closes::Report;
use super::*;
use crate::autolock::{self, Decision, KEY_CHANGED_NOTE, Reason, Step};
use crate::system_events;
use crate::worker::{Intent, LockForm, MergeNotice};

/// Now, as the idle clock counts it: time since an arbitrary point, on a clock that keeps running
/// while the computer sleeps (`CLOCK_MONOTONIC` on macOS, `CLOCK_BOOTTIME` on Linux), so that a
/// lid closed for an hour counts as an hour. Where there is no such clock the wall clock is the
/// fallback (`autolock` copes with it stepping backwards).
fn clock() -> Duration {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        #[cfg(target_os = "macos")]
        const WHICH: libc::clockid_t = libc::CLOCK_MONOTONIC;
        #[cfg(target_os = "linux")]
        const WHICH: libc::clockid_t = libc::CLOCK_BOOTTIME;
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `now` is a valid timespec for the call to fill in.
        if unsafe { libc::clock_gettime(WHICH, &mut now) } == 0 {
            return Duration::new(
                now.tv_sec.max(0) as u64,
                now.tv_nsec.clamp(0, 999_999_999) as u32,
            );
        }
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

impl App {
    // ---- what the idle clock is told ----------------------------------------------------------

    /// The person did something in the window (a key, a mouse button, a scroll, a touch or a menu
    /// item; not the pointer moving). Called for every key and every step of a scroll, so it does
    /// as little as it can, and does nothing if the clock is in use at this very moment.
    pub fn activity(&self) {
        #[cfg(feature = "selftest")]
        self.activity_count.set(self.activity_count.get() + 1);
        self.person_back.set(true);
        // Back after an automatic lock that could not drop the vault: it is in use again.
        self.sync_browser_state();
        if let Ok(mut auto) = self.auto.try_borrow_mut() {
            auto.activity(clock());
        }
    }

    /// The person leaves (the application stops being the active one, the window is hidden, the
    /// screen is locked, the computer sleeps): a master password that is shown on the unlock
    /// screen, the two on the create screen, or the new one of the change of the master password,
    /// are hidden again. The text stays in the field.
    pub fn hide_unlock_reveal(&self) {
        if let Some(ui) = self.ui.upgrade()
            && (ui.get_unlock_revealed()
                || ui.get_create_revealed()
                || ui.get_password_change_revealed())
        {
            ui.set_hide_reveal_ticket(ui.get_hide_reveal_ticket().wrapping_add(1));
        }
    }

    /// The computer is going to sleep, or the screen was locked: lock at once if a database is
    /// open (see the module docs for what is in the way).
    pub fn system_event(&self, reason: Reason) {
        self.notice_event(reason);
    }

    /// What a system notice does, short of waiting. For a sleep this is the one place of the rule
    /// that a sleep is never answered without a lock: whatever the plan did, if no lock was sent
    /// since the notice came and none is on its way, one is sent now (behind whatever is queued
    /// at the worker). Nothing about the window decides it, so no state of the window can leave
    /// a sleep with the vault open. Whether a lock was sent or is pending.
    fn notice_event(&self, reason: Reason) -> bool {
        let signal = self.worker.lock_signal();
        let before = signal.asked_total();
        self.apply_notice(reason);
        if reason != Reason::Sleep {
            return false;
        }
        if signal.asked_total() == before && !signal.pending() {
            self.send_backstop();
        }
        signal.asked_total() != before || signal.pending()
    }

    /// The lock that the rule of a sleep sends when the plan sent none. It is known to the window
    /// (and answered like any other) if a database is open or being opened; with nothing open
    /// its answers change nothing.
    fn send_backstop(&self) {
        let open = matches!(*self.phase.borrow(), Phase::Open | Phase::Opening { .. });
        let origin = if open {
            let origin = self.ask_close(Intent::Lock, Some(Reason::Sleep));
            self.close_sent();
            origin
        } else {
            self.closes.borrow_mut().ask_unanswered(Reason::Sleep)
        };
        if open {
            self.send_close(
                origin,
                Command::AutoLock {
                    origin,
                    form: LockForm::None,
                },
            );
        } else {
            self.worker.send(Command::AutoLock {
                origin,
                form: LockForm::None,
            });
        }
        self.observe(Observed::LockQueued {
            why: QueuedWhy::Backstop,
        });
    }

    /// The window's part of a system notice: the plan for what is on the screen.
    pub(super) fn apply_notice(&self, reason: Reason) {
        #[cfg(feature = "selftest")]
        if self.panic_in_notice.replace(false) {
            panic!("self-test: the window's part of a system notice panics");
        }
        let Some(ui) = self.ui.upgrade() else { return };
        // The person has left: a browser is not connected behind their back.
        self.drop_connect_question();
        match *self.phase.borrow() {
            Phase::Open => {}
            // An unlock is running: the database is locked as soon as it is open. For a sleep
            // the worker is asked at once: its lock runs right after the unlock, and the notice
            // can be answered when the vault is gone (the worker has the vault open meanwhile,
            // whatever the window shows).
            Phase::Opening { .. } => {
                if reason == Reason::Sleep {
                    self.opening_system.set(Some(reason));
                    if self.auto_closing().is_none() {
                        let origin = self.ask_close(Intent::Lock, Some(reason));
                        self.send_close(
                            origin,
                            Command::AutoLock {
                                origin,
                                form: LockForm::None,
                            },
                        );
                        self.observe(Observed::LockQueued {
                            why: QueuedWhy::Opening,
                        });
                    }
                } else if self.opening_system.get().is_none() {
                    self.opening_system.set(Some(reason));
                }
                return;
            }
            // Nothing is open in the window; a sleep is still answered with a lock (see
            // `notice_event`), for an unlock that was given up may have finished in the worker.
            Phase::Closed => return,
        }
        let decision =
            autolock::notice_decision(self.auto.borrow_mut().system_event(clock(), reason), reason);
        self.act_on(&ui, decision, reason == Reason::Sleep);
    }

    /// The worker was asked to lock while the database was being unlocked, and the unlock is
    /// over: the window waits for the lock as for any other.
    pub(super) fn auto_lock_sent_already(&self, ui: &MainWindow, reason: Reason) {
        let _ = self.auto.borrow_mut().system_event(clock(), reason);
        self.auto_empty_entry_view(ui);
        self.close_sent();
    }

    /// The system's notice that the computer is going to sleep or the screen was locked, on the
    /// main thread (see `system_events`). A sleep is not answered before the vault is gone: the
    /// computer sleeps when the notice is answered, and a vault that was still open then would
    /// be decrypted in memory all the time it sleeps. A lock is sent to the worker (behind
    /// whatever is queued already: an unlock, the form's Save, a lock or quit by hand), and this
    /// waits for the worker to say that it has finished (dropped the vault, or could not), at
    /// most [`SLEEP_WAIT`] in all; the worker's events reach the window through the event loop,
    /// which does not run meanwhile, so it says so through [`crate::worker::LockSignal`], and the
    /// window catches up with the ordinary events afterwards. If the time is up, the notice is
    /// answered and the ordinary path finishes the lock. A screen lock, a sleeping display and a
    /// switch of user do not wait: they do not make the memory of the machine reachable.
    pub fn system_notice(&self, reason: Reason) {
        let waited = self.notice_event(reason);
        if reason != Reason::Sleep {
            return;
        }
        let signal = self.worker.lock_signal();
        if waited {
            signal.wait_idle(SLEEP_WAIT);
        }
        self.observe(Observed::SleepNoticeAnswered {
            waited,
            outcome: if signal.pending() {
                None
            } else {
                signal.last_outcome()
            },
        });
    }

    /// Whether the state that a system notice looks at and changes is free: none of the cells is
    /// borrowed by a callback of the app that this notice came in the middle of.
    pub(super) fn state_is_free(&self) -> bool {
        self.phase.try_borrow_mut().is_ok()
            && self.auto.try_borrow_mut().is_ok()
            && self.editing.try_borrow_mut().is_ok()
            && self.panel.try_borrow_mut().is_ok()
            && self.browsing.try_borrow_mut().is_ok()
            && self.path.try_borrow_mut().is_ok()
            && self.closes.try_borrow_mut().is_ok()
            && self.pending_draft.try_borrow_mut().is_ok()
            && self.observer.try_borrow_mut().is_ok()
    }

    /// A system notice that does not touch the window's state (it is in use, or its part
    /// panicked: `panicked`): a sleep is answered by a lock that goes to the worker (unless one
    /// was sent since `since`, or is on its way), and is waited for; the window is told in its
    /// own time, from the event loop, where it applies the notice as usual (which finds the
    /// vault gone).
    ///
    /// A form with changes goes with the lock if it can be read: if the editing state is in use
    /// it cannot, and the lock goes on all the same (a sleep is never answered with the vault
    /// open); the unlock screen then says that what was typed could not be kept.
    pub(super) fn notice_without_window(&self, reason: Reason, since: Option<u64>, panicked: bool) {
        // The window's state is not to be touched: browsers are just told "locked".
        self.hide_from_browsers();
        let signal = self.worker.lock_signal();
        if reason == Reason::Sleep {
            let sent = since.is_some_and(|since| signal.asked_total() != since);
            if !sent && !signal.pending() {
                self.send_lock_without_window();
            }
            signal.wait_idle(SLEEP_WAIT);
            // (Only when nothing holds the observer: this is the path of a window in use.)
            if self.observer.try_borrow_mut().is_ok() {
                self.observe(Observed::NoticeWithoutWindow { panicked });
                self.observe(Observed::SleepNoticeAnswered {
                    waited: true,
                    outcome: if signal.pending() {
                        None
                    } else {
                        signal.last_outcome()
                    },
                });
            }
        }
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = current() {
                app.apply_notice(reason);
            }
        });
    }

    /// The lock of [`Self::notice_without_window`]: made known to the window if a database is open
    /// or being opened (so that its answers are the window's to apply), not otherwise. The
    /// registry may be in use too (this is the path of a window in use): then the lock goes with
    /// an origin that nobody knows, and the window catches up through the notice that follows.
    fn send_lock_without_window(&self) {
        let phase = self.phase.try_borrow().ok().map(|phase| match &*phase {
            Phase::Closed => 0,
            Phase::Opening { .. } => 1,
            Phase::Open => 2,
        });
        let known = |known: bool| match self.closes.try_borrow_mut() {
            Ok(mut closes) if known => closes.ask(Intent::Lock, Some(Reason::Sleep)),
            Ok(mut closes) => closes.ask_unanswered(Reason::Sleep),
            Err(_) => unregistered_lock(Reason::Sleep),
        };
        let (origin, form) = match phase {
            Some(0) => (known(false), LockForm::None),
            Some(1) => {
                // The database must not be shown open before the lock that is queued behind its
                // unlock has answered.
                self.opening_system.set(Some(Reason::Sleep));
                (known(true), LockForm::None)
            }
            _ => (known(true), self.form_without_window()),
        };
        self.send_close(origin, Command::AutoLock { origin, form });
    }

    /// The form with changes that goes with a lock sent without the window's state: taken if
    /// it can be read with shared borrows alone, `Unreadable` if there is a form and even that
    /// fails (a callback holds the editing state for writing).
    fn form_without_window(&self) -> LockForm {
        let Some(ui) = self.ui.upgrade() else {
            return LockForm::None;
        };
        if !ui.get_editing() {
            return LockForm::None;
        }
        let Some((open, saving)) = self.form_and_saving() else {
            return LockForm::Unreadable { after_save: None };
        };
        if !open {
            return LockForm::None;
        }
        let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if saving.is_some() || self.form_is_changed() {
                Some(self.auto_form(&ui))
            } else {
                None
            }
        }));
        match read {
            // A form without changes goes with nothing.
            Ok(None) => LockForm::None,
            Ok(Some(Some(form))) => LockForm::Form(form),
            Ok(Some(None)) | Err(_) => LockForm::Unreadable { after_save: saving },
        }
    }

    /// A tick of the timer that runs while a database is open.
    fn auto_tick(&self) {
        self.auto_check();
    }

    /// Ask the idle clock what is due now, and do it. The session's own state is looked at too:
    /// a screen lock whose notice did not arrive is found here.
    pub(super) fn auto_check(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !matches!(*self.phase.borrow(), Phase::Open) {
            return;
        }
        if self.lock_if_key_changed() {
            return;
        }
        let decision = match system_events::session_state() {
            Some(reason) => self.auto.borrow_mut().session_locked(clock(), reason),
            None => self.auto.borrow_mut().tick(clock()),
        };
        // Nothing is due, so no lock waits behind the mask (the idle time may have been changed
        // while a save was waited for).
        if decision == Decision::Wait && self.auto_masked.replace(false) {
            self.sync_browser_state();
        }
        self.act_on(&ui, decision, false);
    }

    /// Lock now if the master key of the file was changed and nothing stands in the way;
    /// whether it did. While the worker is still at something (the batch that told of the key
    /// may not be over) this is looked at again shortly, not at the next tick.
    pub(super) fn lock_if_key_changed(&self) -> bool {
        let Some(ui) = self.ui.upgrade() else {
            return false;
        };
        if !matches!(*self.phase.borrow(), Phase::Open) {
            return false;
        }
        if self.key_change_is_due() {
            self.act_on(&ui, Decision::Lock(Reason::KeyChanged), false);
            return true;
        }
        if self.editing.borrow().disk_key_changed() && self.worker.has_queued() {
            self.key_lock_after(KEY_LOCK_AGAIN);
        }
        false
    }

    /// [`Self::lock_if_key_changed`] after `delay`, once however often it is asked for.
    pub(super) fn key_lock_after(&self, delay: Duration) {
        if !self.editing.borrow_mut().schedule_key_lock() {
            return;
        }
        Timer::single_shot(delay, || {
            if let Some(app) = current() {
                app.editing.borrow_mut().key_lock_looked_at();
                app.lock_if_key_changed();
            }
        });
    }

    /// Look again after the current handler has finished (a form was closed).
    pub(super) fn auto_soon(&self) {
        if !matches!(*self.phase.borrow(), Phase::Open) {
            return;
        }
        Timer::single_shot(Duration::ZERO, || {
            if let Some(app) = current() {
                app.auto_check();
            }
        });
    }

    /// Do what a decision says. `sleep`: the decision is for the notice that the computer is
    /// going to sleep. It is passed down from the notice itself and not taken from the
    /// decision's reason (which is the first system reason the clock heard, the display's sleep
    /// when the lid was closed).
    fn act_on(&self, ui: &MainWindow, decision: Decision, sleep: bool) {
        let Decision::Lock(reason) = decision else {
            return;
        };
        let situation = self.auto_situation(ui);
        let plan = if sleep {
            autolock::plan_for_sleep(situation, self.auto_closing().is_some())
        } else {
            autolock::plan(situation)
        };
        if plan.hide_secrets && !self.auto_masked.get() {
            self.auto_masked.set(true);
            self.person_back.set(false);
            self.mask_form_secrets(ui);
            self.worker.send(Command::ClearClipboard);
            self.sync_browser_state();
        }
        match plan.step {
            Step::Wait => {}
            Step::Lock => {
                let quit = self.clear_for_auto_lock(ui, &plan, false);
                self.auto_start_lock(ui, reason, LockForm::None, quit);
            }
            Step::CloseFormThenLock => {
                let quit = self.clear_for_auto_lock(ui, &plan, true);
                self.auto_start_lock(ui, reason, LockForm::None, quit);
            }
            Step::LockWithForm => {
                let quit = self.clear_for_auto_lock(ui, &plan, false);
                // The form goes along with the lock: the worker applies it or keeps it as a draft
                // (see `worker::draft`). Nothing typed is lost, and the lock always happens. If
                // nothing could be made of the form, the lock goes on and says so.
                let form = self.lock_form(ui);
                self.mask_form_secrets(ui);
                self.auto_start_lock(ui, reason, form, quit);
            }
            Step::LockAfterSave => {
                let quit = self.clear_for_auto_lock(ui, &plan, false);
                // The form's Save is queued before this lock. The form goes along, to be kept
                // as a draft if that Save is refused; if it worked it is not applied again.
                let form = self.lock_form(ui);
                self.mask_form_secrets(ui);
                self.observe(Observed::LockQueued {
                    why: QueuedWhy::AfterSave,
                });
                self.auto_start_lock(ui, reason, form, quit);
            }
            Step::LockBehind => {
                // A lock or quit by hand is on its way: the lock goes behind it. Which answer
                // is whose is told by the origin in each.
                let origin = self.ask_close(Intent::Lock, Some(reason));
                self.send_close(
                    origin,
                    Command::AutoLock {
                        origin,
                        form: LockForm::None,
                    },
                );
                self.observe(Observed::LockQueued {
                    why: QueuedWhy::BehindClose,
                });
            }
        }
    }

    /// The form with changes, for the lock to take along: the form, or, if it cannot be made of
    /// the window, a note that it could not, with the number of the form's own Save if one is on
    /// its way (the worker tells whether that Save took the form: then nothing is lost).
    fn lock_form(&self, ui: &MainWindow) -> LockForm {
        match self.auto_form(ui) {
            Some(form) => LockForm::Form(form),
            None => LockForm::Unreadable {
                after_save: self.saving_request(),
            },
        }
    }

    /// `quit_dismissed`: the question that this lock took off the screen was a quit's: the lock
    /// carries the quit out if it drops the vault, and if it ends blocked the usual way asks again.
    fn auto_start_lock(
        &self,
        ui: &MainWindow,
        reason: Reason,
        form: LockForm,
        quit_dismissed: bool,
    ) {
        // No entry stays on view while the worker saves (which may take a while, or hang).
        self.auto_empty_entry_view(ui);
        self.begin_auto_close(reason, form);
        if quit_dismissed {
            self.closes.borrow_mut().wants(Intent::Quit);
        }
    }

    /// Nothing of an entry stays in the window: no selection, no entry view, nothing revealed.
    /// What is left on view: the lists (titles of entries, groups, tags, the search text).
    pub(super) fn auto_empty_entry_view(&self, ui: &MainWindow) {
        // A copy key that was waiting for a listing must not put a password on the clipboard after
        // the lock took everything off the screen.
        self.list_sync.borrow_mut().drop_pending();
        self.shut_generator(ui);
        self.close_password_change_quietly(ui);
        self.set_selected(None);
        self.panel.borrow_mut().nothing_shown();
        self.reveal_timer.stop();
        self.code_timer.stop();
        ui.set_current_row(-1);
        ui.set_has_detail(false);
        ui.set_detail(DetailData::default());
    }

    /// The worker could not drop the vault: not even a copy of what is unsaved could be kept (see
    /// the module docs).
    pub(super) fn auto_lock_blocked(&self, ui: &MainWindow, reason: Reason) {
        // What is left on view: the lists and the banner that says what is wrong.
        self.auto_empty_entry_view(ui);
        self.worker.send(Command::ClearClipboard);
        // The next lock (the retry) takes the secrets off the screen again, whatever is there.
        self.auto_masked.set(false);
        // The form's code (if one was held back) waits for the person to do something now.
        self.person_back.set(false);
        self.auto.borrow_mut().blocked(clock(), reason);
        self.observe(Observed::AutoLockBlocked);
    }

    // ---- the idle time, the timer ---------------------------------------------------------------

    /// The idle clock starts, with a tick that suits the idle time.
    pub(super) fn auto_opened(&self) {
        self.auto_masked.set(false);
        self.form_code_held.set(false);
        system_events::begin_open_activity();
        self.auto.borrow_mut().opened(clock());
        self.start_auto_timer();
    }

    /// The database is gone: nothing is due, nothing ticks.
    pub(super) fn auto_closed(&self) {
        self.auto.borrow_mut().closed();
        system_events::end_open_activity();
        self.auto_masked.set(false);
        self.form_code_held.set(false);
        self.closes.borrow_mut().end_session();
        self.auto_timer.stop();
    }

    fn start_auto_timer(&self) {
        let every = self.auto.borrow().tick_every();
        self.auto_timer.start(TimerMode::Repeated, every, || {
            if let Some(app) = current() {
                app.auto_tick();
            }
        });
    }

    pub(super) fn set_idle(&self, idle: Option<Duration>) {
        self.auto.borrow_mut().set_idle(idle);
        // A database that is open already gets the tick that suits its idle time.
        if matches!(*self.phase.borrow(), Phase::Open) {
            self.start_auto_timer();
        }
    }

    // ---- for the self-test ----------------------------------------------------------------------

    /// The idle time in force.
    #[cfg(feature = "selftest")]
    pub fn test_idle(&self) -> Option<Duration> {
        self.auto.borrow().idle()
    }

    /// Set the idle time, as the settings file would (the self-test uses a few seconds).
    #[cfg(feature = "selftest")]
    pub fn test_set_idle(&self, idle: Option<Duration>) {
        self.set_idle(idle);
    }

    /// Whether the secrets on the screen were masked for a lock that is on its way.
    #[cfg(feature = "selftest")]
    pub fn test_auto_masked(&self) -> bool {
        self.auto_masked.get()
    }

    /// Puts a note on the unlock screen to look at, made by the same function as the real ones: 1 =
    /// the one line of a lock after inactivity, 2 = that line and the draft line; 0 takes the note
    /// away.
    #[cfg(feature = "selftest")]
    pub fn test_show_lock_note(&self, which: u8) {
        let Some(ui) = self.ui.upgrade() else { return };
        let reason = Reason::Idle(Duration::from_secs(180));
        let note = match which {
            1 => lock_note(reason, None, &Report::default()),
            // (No draft is at hand here: its line is put under, as `lock_note` puts it.)
            2 => format!(
                "{}\n{DRAFT_LINE}",
                lock_note(reason, None, &Report::default())
            ),
            _ => String::new(),
        };
        show_lock_note(&ui, &note);
    }

    /// What the unlock screen says about the last lock.
    #[cfg(feature = "selftest")]
    pub fn test_lock_note(&self) -> String {
        self.ui
            .upgrade()
            .map(|ui| ui.get_lock_note().to_string())
            .unwrap_or_default()
    }
}

/// How soon a lock for a changed master key is looked at again while the worker is busy.
const KEY_LOCK_AGAIN: Duration = Duration::from_millis(20);

/// The longest a sleep notice waits for the lock.
const SLEEP_WAIT: Duration = Duration::from_secs(20);

/// The one line of the unlock screen about a draft: nothing of the entry in it.
pub(super) const DRAFT_LINE: &str = "One entry you were editing could not be saved as it was. \
                                     What you typed was kept as a separate draft entry.";

/// The line of the unlock screen when not even a draft of a form could be kept.
pub(super) const FORM_LOST_LINE: &str = "What you were typing in one entry could not be kept.";

/// The line of the unlock screen when unsaved changes were dropped with the lock.
const NOT_SAVED_LINE: &str = "Your last change was not saved.";

/// Whether the app locks at once because the file has another master key (`changed`): only with
/// nothing `unsaved` (then the banner of the failed save stays, and the person decides) and
/// nothing `under_way` to the worker that could make something unsaved, or close the vault.
pub(super) fn locks_for_changed_key(changed: bool, unsaved: bool, under_way: bool) -> bool {
    changed && !unsaved && !under_way
}

/// What the unlock screen says about a lock that was not asked for. It is made of fixed words and
/// a count: no title, user name or any other text of the database goes into it (the unlock screen
/// shows nothing of what is inside).
pub(super) fn lock_note(reason: Reason, merged: Option<&MergeNotice>, report: &Report) -> String {
    let mut note = reason.note();
    if let Some(line) = merged.and_then(MergeNotice::lock_note) {
        note.push('\n');
        note.push_str(&line);
    }
    // The reason of a lock made for the changed key says it already.
    if report.key_changed && reason != Reason::KeyChanged {
        note.push('\n');
        note.push_str(KEY_CHANGED_NOTE);
    }
    if report.not_saved {
        note.push('\n');
        note.push_str(NOT_SAVED_LINE);
    }
    if report.draft.is_some() {
        note.push('\n');
        note.push_str(DRAFT_LINE);
    }
    if report.form_lost {
        note.push('\n');
        note.push_str(FORM_LOST_LINE);
    }
    note
}

/// Puts what the unlock screen says about the last lock on the window: the whole note (what a
/// screen reader and the self-test read) and its lines, which the screen sets out one under the
/// other (see `UnlockView`). An empty note clears both.
pub(super) fn show_lock_note(ui: &crate::MainWindow, note: &str) {
    use slint::{ModelRc, SharedString, VecModel};
    let lines: Vec<SharedString> = note.lines().map(SharedString::from).collect();
    ui.set_lock_note(note.into());
    ui.set_lock_note_lines(ModelRc::new(VecModel::from(lines)));
}

/// A lock that no registry knows (the registry was in use when it was sent): its serial is taken
/// from a range that the registry never reaches, so that nothing it answers is mistaken for a
/// close that is known.
fn unregistered_lock(reason: Reason) -> crate::worker::Origin {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(u64::MAX / 2);
    crate::worker::Origin::automatic(NEXT.fetch_add(1, Ordering::Relaxed), reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lock_note_is_fixed_words_and_a_count_and_never_a_title() {
        // Everything the note is made of is given to it here; titles are not among it. The test
        // makes every part present and says what the whole note is.
        let merged = MergeNotice {
            conflict_ids: vec![vault::EntryId::from_uuid(uuid::Uuid::from_bytes([1; 16]))],
            ..MergeNotice::default()
        };
        let draft = Report {
            draft: Some(EntryId::from_uuid(uuid::Uuid::from_bytes([2; 16]))),
            ..Report::default()
        };
        let both = Report {
            form_lost: true,
            ..draft.clone()
        };
        let note = lock_note(Reason::Sleep, Some(&merged), &both);
        assert_eq!(
            note,
            "Locked when the computer went to sleep\n\
             Changes from another program were merged before locking; 1 entry was changed in \
             both places. The newer version was kept; the other is in its history.\n\
             One entry you were editing could not be saved as it was. What you typed was kept \
             as a separate draft entry.\n\
             What you were typing in one entry could not be kept."
        );
        // The draft line is the same whatever the draft was: it has no variable part.
        assert_eq!(lock_note(Reason::Sleep, None, &draft).lines().count(), 2);
    }

    #[test]
    fn a_lock_note_about_a_changed_master_key_says_it_once_and_what_was_not_saved() {
        const KEY: &str = "The master key was changed by another program. Unlock with the new one.";
        const UNSAVED: &str = "Your last change was not saved.";
        const LOST: &str = "What you were typing in one entry could not be kept.";
        // The report as a lock's answers make it: whether the save found the key changed (and
        // whether only owed versions were unsaved), and whether the form was lost.
        let note = |reason, dropped: Option<bool>, form_lost| {
            let mut report = Report::default();
            if form_lost {
                report.lose_form();
            }
            if let Some(owed_only) = dropped {
                report.dropped_for_key(owed_only);
            }
            lock_note(reason, None, &report)
        };
        // Nothing unsaved at the lock (also with a banner of an older failed save): no line.
        let sleep = "Locked when the computer went to sleep";
        assert_eq!(note(Reason::Sleep, None, false), sleep);
        assert_eq!(note(Reason::Sleep, None, true), format!("{sleep}\n{LOST}"));
        // Changes of the person were dropped.
        assert_eq!(
            note(Reason::Sleep, Some(false), false),
            format!("{sleep}\n{KEY}\n{UNSAVED}")
        );
        assert_eq!(
            note(Reason::Sleep, Some(false), true),
            format!("{sleep}\n{KEY}\n{UNSAVED}\n{LOST}")
        );
        // Only owed versions: the key, and nothing about a change of the person.
        assert_eq!(
            note(Reason::Sleep, Some(true), false),
            format!("{sleep}\n{KEY}")
        );
        assert_eq!(
            note(Reason::Sleep, Some(true), true),
            format!("{sleep}\n{KEY}\n{LOST}")
        );
        // The lock made for the key says it once.
        assert_eq!(note(Reason::KeyChanged, None, false), KEY);
        assert_eq!(
            note(Reason::KeyChanged, None, true),
            format!("{KEY}\n{LOST}")
        );
        assert_eq!(note(Reason::KeyChanged, Some(true), false), KEY);
        assert_eq!(
            note(Reason::KeyChanged, Some(true), true),
            format!("{KEY}\n{LOST}")
        );
        assert_eq!(
            note(Reason::KeyChanged, Some(false), false),
            format!("{KEY}\n{UNSAVED}")
        );
        assert_eq!(
            note(Reason::KeyChanged, Some(false), true),
            format!("{KEY}\n{UNSAVED}\n{LOST}")
        );
    }

    #[test]
    fn a_form_reported_lost_after_it_was_reported_taken_leaves_no_draft_to_tell() {
        let entry = EntryId::from_uuid(uuid::Uuid::from_bytes([3; 16]));
        let mut report = Report {
            draft: Some(entry),
            ..Report::default()
        };
        assert_eq!(report.lose_form(), Some(entry));
        assert!(report.form_lost && report.draft.is_none());
        assert_eq!(report.lose_form(), None);
    }

    #[test]
    fn a_changed_master_key_locks_at_once_only_with_nothing_unsaved_or_under_way() {
        assert!(locks_for_changed_key(true, false, false));
        assert!(!locks_for_changed_key(false, false, false));
        assert!(!locks_for_changed_key(true, true, false));
        assert!(!locks_for_changed_key(true, false, true));
    }

    #[test]
    fn the_clock_keeps_running_and_never_goes_back() {
        let first = clock();
        std::thread::sleep(Duration::from_millis(20));
        let second = clock();
        assert!(
            second >= first + Duration::from_millis(15),
            "{first:?} {second:?}"
        );
    }
}
