//! The controller's half of the automatic lock: it feeds `autolock::AutoLock` with what happens
//! (activity, ticks, the system's sleep and screen-lock notices) and does what it decides.
//!
//! "Lock" is what Cmd+L does (`Command::Close(Intent::Lock)`: the worker saves what is unsaved,
//! drops the vault, clears our text off the clipboard, and the unlock screen follows), with
//! differences, because nobody is there to answer a question:
//!
//! - A question that is up is answered "Cancel" and the lock goes on.
//! - A form without changes is closed. A form with changes holds the lock back (the decision is
//!   [`Decision::Defer`]): its secrets are masked again and its generator closed, and the lock
//!   comes after the form is saved or cancelled, if it is still due (`close_form` looks again).
//! - If the changes cannot be saved (the save failed, or the file was changed by another
//!   program) the vault is not dropped and nothing is overwritten. The sidebar's banner says what
//!   is wrong, as it does after any failed save, and the secrets are taken off the screen: reveals
//!   closed, the entry view emptied, our text taken off the clipboard. The lock is tried again one
//!   idle interval later.
//! - After the lock the unlock screen says why, in one line, until the next unlock.

use super::*;
use crate::autolock::{Decision, Reason};
use crate::settings::Settings;

/// Now, as the idle clock counts it: time since the Unix epoch (see `autolock` for why not a
/// monotonic clock).
fn clock() -> Duration {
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
    /// open (a form with changes holds it back, see the module docs).
    pub fn system_event(&self, reason: Reason) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !matches!(*self.phase.borrow(), Phase::Open) {
            return;
        }
        let changed = self.form_holds_changes();
        let decision = self
            .auto
            .borrow_mut()
            .system_event(clock(), reason, changed);
        self.act_on(&ui, decision);
    }

    /// A tick of the timer that runs while a database is open.
    fn auto_tick(&self) {
        self.auto_check();
    }

    /// Ask the idle clock what is due now, and do it.
    pub(super) fn auto_check(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !matches!(*self.phase.borrow(), Phase::Open) {
            return;
        }
        let changed = self.form_holds_changes();
        let decision = self.auto.borrow_mut().tick(clock(), changed);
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
        match decision {
            Decision::Wait => {}
            Decision::Defer(_) => {
                self.mask_form_secrets(ui);
                self.observe(Observed::AutoLockDeferred);
            }
            Decision::Lock(reason) => {
                if self.prepare_auto_close(ui) {
                    self.auto_closing.set(Some(reason));
                    self.begin_close(Intent::Lock);
                }
            }
        }
    }

    /// The worker could not drop the vault because it could not save (see the module docs).
    pub(super) fn auto_lock_blocked(&self, ui: &MainWindow, reason: Reason) {
        // Nothing of an entry stays in the window. What is left on view: the lists (titles of
        // entries, groups, tags, the search text) and the banner that says what is wrong.
        self.set_selected(None);
        self.panel.borrow_mut().nothing_shown();
        self.reveal_timer.stop();
        self.code_timer.stop();
        ui.set_current_row(-1);
        ui.set_has_detail(false);
        ui.set_detail(DetailData::default());
        self.worker.send(Command::ClearClipboard);
        self.auto.borrow_mut().blocked(clock(), reason);
        self.observe(Observed::AutoLockBlocked);
    }

    // ---- the idle time, the timer ---------------------------------------------------------------

    /// The idle clock starts, with a tick that suits the idle time.
    pub(super) fn auto_opened(&self) {
        self.auto.borrow_mut().opened(clock());
        self.start_auto_timer();
    }

    /// The database is gone: nothing is due, nothing ticks.
    pub(super) fn auto_closed(&self) {
        self.auto.borrow_mut().closed();
        self.auto_closing.set(None);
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
    fn the_clock_is_the_wall_clock_in_time_since_the_epoch() {
        let now = clock();
        assert!(now > Duration::from_secs(1_700_000_000));
        assert!(clock() >= now);
    }
}
