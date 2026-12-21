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
//! - A form with changes is applied first, through the same `SaveEntry` as its Save button (one
//!   history version), and the lock follows. If the vault refuses the form it is sent once more
//!   without what was refused (a file that cannot be read, a code that is not valid, a field
//!   without a name, a title or group that cannot be used), and the unlock screen says in a
//!   second line what was left out, by kind. If the vault refuses that too, the form is dropped,
//!   and the line says so, with the entry's title.
//! - A form whose save is already on its way is waited for; its secrets are masked and our text
//!   taken off the clipboard meanwhile (once).
//! - A form with changes is applied for an entry that exists as the form saw it. If the entry is
//!   not that any more (another program changed, binned or deleted it, and the merge of its file
//!   told the form, which asks what to do), the form is not applied over what the other program
//!   did and is not dropped either: the lock does not happen, the vault stays open with the form
//!   and its question, and the lock is tried again one idle interval later (a retry never
//!   touches a form). The person answers when they are back.
//! - The save of the lock is the ordinary one: a file that another program changed is merged and
//!   written, and the vault is locked; nothing about it stays on the unlock screen except one
//!   line when entries were changed in both places (counted, with no title). If the changes
//!   cannot be saved (the folder cannot be written, the master key was changed by another
//!   program) the worker keeps a copy of them beside the file (or in the app's folder), drops the
//!   vault all the same, and the unlock screen names the copy in a second line; the "kept copy"
//!   banner follows at the next unlock. Only if not even the copy can be written does the vault
//!   stay open: the banner says what is wrong (as for any failed save), the secrets are taken off
//!   the screen (reveals, the entry view, our clipboard text) and the lock is tried again one
//!   idle interval later, unless the person comes back first. A retry never touches a question, a
//!   form or the sheet. What merges told meanwhile is said when the vault stays open, and not at
//!   all on the unlock screen.
//! - A quit that is asked for while the lock is on its way is done when the lock has answered
//!   (locked: the window closes; blocked: the usual way out, which asks). The entry view, the
//!   selection and the reveals are emptied the moment the lock is sent.
//! - A sleep or a screen lock that comes while an unlock is running is remembered and applied as
//!   soon as the database is open.
//! - After the lock the unlock screen says why, in a line, until the next unlock.

use super::*;
use crate::autolock::{self, Decision, Reason, Step};
use crate::settings::Settings;
use crate::system_events;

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

    /// The person did something in the window (a key, the mouse). Called for every mouse move, so
    /// it does as little as it can, and does nothing if the clock is in use at this very moment.
    pub fn activity(&self) {
        if let Ok(mut auto) = self.auto.try_borrow_mut() {
            auto.activity(clock());
        }
    }

    /// The computer is going to sleep, or the screen was locked: lock at once if a database is
    /// open (see the module docs for what is in the way).
    pub fn system_event(&self, reason: Reason) {
        let Some(ui) = self.ui.upgrade() else { return };
        match *self.phase.borrow() {
            Phase::Open => {}
            // An unlock is running: the database is locked as soon as it is open.
            Phase::Opening { .. } => {
                if self.opening_system.get().is_none() {
                    self.opening_system.set(Some(reason));
                }
                return;
            }
            Phase::Closed => return,
        }
        let decision = self.auto.borrow_mut().system_event(clock(), reason);
        self.act_on(&ui, decision);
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
        let decision = match system_events::session_state() {
            Some(reason) => self.auto.borrow_mut().session_locked(clock(), reason),
            None => self.auto.borrow_mut().tick(clock()),
        };
        self.act_on(&ui, decision);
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

    fn act_on(&self, ui: &MainWindow, decision: Decision) {
        let Decision::Lock(reason) = decision else {
            return;
        };
        let retry = self.auto.borrow().retrying();
        let situation = self.auto_situation(ui, retry);
        let plan = autolock::plan(situation);
        if plan.hide_secrets && !self.auto_masked.get() {
            self.auto_masked.set(true);
            self.mask_form_secrets(ui);
            self.worker.send(Command::ClearClipboard);
        }
        match plan.step {
            Step::Wait => {}
            Step::Lock => {
                self.clear_for_auto_lock(ui, &plan, false);
                self.auto_start_lock(ui, reason);
            }
            Step::CloseFormThenLock => {
                self.clear_for_auto_lock(ui, &plan, true);
                self.auto_start_lock(ui, reason);
            }
            Step::ApplyFormThenLock => {
                self.clear_for_auto_lock(ui, &plan, false);
                // The answer of the vault ends in a tick that locks (see `editing`).
                if self.auto_apply.get().is_none() {
                    self.auto_apply_form(ui, reason);
                }
            }
        }
    }

    fn auto_start_lock(&self, ui: &MainWindow, reason: Reason) {
        self.auto_closing.set(Some(reason));
        // No entry stays on view while the worker saves (which may take a while, or hang).
        self.auto_empty_entry_view(ui);
        self.begin_auto_close();
    }

    /// Nothing of an entry stays in the window: no selection, no entry view, nothing revealed.
    /// What is left on view: the lists (titles of entries, groups, tags, the search text).
    fn auto_empty_entry_view(&self, ui: &MainWindow) {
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
        self.auto.borrow_mut().blocked(clock(), reason);
        self.observe(Observed::AutoLockBlocked);
    }

    // ---- the idle time, the timer ---------------------------------------------------------------

    /// The idle clock starts, with a tick that suits the idle time.
    pub(super) fn auto_opened(&self) {
        self.auto_masked.set(false);
        self.auto.borrow_mut().opened(clock());
        self.start_auto_timer();
    }

    /// The database is gone: nothing is due, nothing ticks.
    pub(super) fn auto_closed(&self) {
        self.auto.borrow_mut().closed();
        self.auto_closing.set(None);
        self.auto_apply.set(None);
        self.auto_apply_reason.set(None);
        self.auto_masked.set(false);
        self.quit_after_auto.set(false);
        *self.auto_kept.borrow_mut() = None;
        *self.auto_dropped.borrow_mut() = None;
        *self.auto_left_out.borrow_mut() = None;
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

    /// Read the settings file on a helper thread and hand what it says to the UI thread.
    pub(super) fn load_settings(&self) {
        let Some(dir) = recent::config_dir() else {
            return;
        };
        let _ = std::thread::Builder::new()
            .name("settings-load".into())
            .spawn(move || {
                let settings = Settings::load(&dir);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = current() {
                        app.settings_loaded(settings);
                    }
                });
            });
    }

    fn settings_loaded(&self, settings: Settings) {
        self.settings_read(settings);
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

    /// What the unlock screen says about the last lock.
    #[cfg(feature = "selftest")]
    pub fn test_lock_note(&self) -> String {
        self.ui
            .upgrade()
            .map(|ui| ui.get_lock_note().to_string())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
