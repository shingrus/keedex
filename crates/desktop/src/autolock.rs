//! When the open database locks by itself: the idle clock and the decisions, without a window.
//!
//! Nothing here knows about Slint, winit or the worker. The shell feeds [`AutoLock`] what
//! happened ("the person did something at `t`", "a tick at `t`", "the computer is going to
//! sleep") and gets back one of two answers: wait, or lock now (and why). [`plan`] then says what
//! the shell is to do first, given what is on the screen (a form, a question, the settings).
//!
//! Times are a [`Duration`] since an origin the caller chooses. The shell uses a clock that keeps
//! running while the computer sleeps (`CLOCK_MONOTONIC` on macOS, `CLOCK_BOOTTIME` on Linux; the
//! wall clock elsewhere), so that a lid closed for an hour counts as an hour. Even so a clock
//! can step backwards (the wall clock, when it is the fallback); [`AutoLock`] then moves its marks
//! back by the same amount, so the idle time that had passed is kept and nothing becomes due
//! early or is postponed for ever.
//!
//! What it decides:
//!
//! - **Idle.** [`AutoLock::activity`] notes the moment the person last did something. A tick at
//!   or after `last activity + idle` locks (exactly at, not after one more tick of grace). Later
//!   activity cancels an idle lock that is not yet due, but never one that already is: if the
//!   idle time was up when the key was pressed (the timer did not run, the computer was
//!   asleep), the next tick locks. `idle == None` (the setting 0) never locks on idle.
//! - **System events** (sleep, screen lock, display sleep, user switching) are due at once and
//!   stay due until the database is locked: activity does not cancel them, because the person who
//!   pressed a key after waking the computer did not ask for the database to stay open.
//! - **A lock that could not happen** (not even a waiting copy could be kept; the shell reports
//!   it with [`AutoLock::blocked`]) is tried again one idle interval later (five minutes when idle
//!   locking is off), as long as it is still due. A person who comes back (any activity) cancels
//!   it: they see the banner and decide.

use std::time::Duration;

/// The idle time when the settings say nothing.
pub const DEFAULT_IDLE: Duration = Duration::from_secs(3 * 60);

/// How long a lock that could not happen waits to be tried again when idle locking is off.
const RETRY_WHEN_IDLE_OFF: Duration = Duration::from_secs(5 * 60);

/// The longest the shell waits between ticks, however long the idle time.
const MAX_TICK: Duration = Duration::from_secs(5);
/// The shortest tick (only an idle time of a few seconds, as the self-test uses, gets near it).
const MIN_TICK: Duration = Duration::from_millis(100);

/// Why the database locks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Nothing was done for this long (the idle time that was set).
    Idle(Duration),
    /// The computer went to sleep.
    Sleep,
    /// The screen was locked or the screen saver started.
    ScreenLocked,
    /// The display went to sleep.
    ScreenSlept,
    /// Another user's session came forward (fast user switching).
    UserSwitched,
    /// Another program changed the master key of the open file and nothing was unsaved (the
    /// shell's own reason: no system notice and no idle clock gives it).
    KeyChanged,
}

/// What the unlock screen says about a master key that another program changed.
pub const KEY_CHANGED_NOTE: &str =
    "The master key was changed by another program. Unlock with the new one.";

impl Reason {
    /// The one quiet line of the unlock screen.
    pub fn note(&self) -> String {
        match self {
            Reason::Idle(idle) => format!("Locked after {} without activity", words(*idle)),
            Reason::Sleep => "Locked when the computer went to sleep".into(),
            Reason::ScreenLocked => "Locked when the screen was locked".into(),
            Reason::ScreenSlept => "Locked when the screen went to sleep".into(),
            Reason::UserSwitched => "Locked when you switched user".into(),
            Reason::KeyChanged => KEY_CHANGED_NOTE.into(),
        }
    }
}

/// "5 minutes", "1 minute"; seconds only for what is not whole minutes (a self-test's idle time).
fn words(idle: Duration) -> String {
    let secs = idle.as_secs();
    let (n, unit) = if secs >= 60 && secs.is_multiple_of(60) {
        (secs / 60, "minute")
    } else {
        (secs.max(1), "second")
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// What the shell is to do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Nothing is due (or a retry is not yet due).
    Wait,
    /// Lock now, for this reason.
    Lock(Reason),
}

#[derive(Debug, Clone)]
pub struct AutoLock {
    /// `None`: never lock on idle.
    idle: Option<Duration>,
    open: bool,
    last_activity: Duration,
    last_seen: Duration,
    /// A system event that is waiting for the lock to happen.
    system: Option<Reason>,
    /// When, and for what reason, a lock could not be done.
    blocked: Option<(Duration, Reason)>,
}

impl AutoLock {
    pub fn new(idle: Option<Duration>) -> Self {
        Self {
            idle,
            open: false,
            last_activity: Duration::ZERO,
            last_seen: Duration::ZERO,
            system: None,
            blocked: None,
        }
    }

    pub fn idle(&self) -> Option<Duration> {
        self.idle
    }

    pub fn set_idle(&mut self, idle: Option<Duration>) {
        self.idle = idle;
    }

    /// How often the shell is to tick while a database is open: often enough that the lock is at
    /// most a quarter of the idle time late, never more than five seconds apart, so that nothing
    /// wakes up every frame.
    pub fn tick_every(&self) -> Duration {
        self.idle
            .map_or(MAX_TICK, |idle| (idle / 4).clamp(MIN_TICK, MAX_TICK))
    }

    /// A database was opened at `at`: the idle clock starts.
    pub fn opened(&mut self, at: Duration) {
        self.open = true;
        self.last_activity = at;
        self.last_seen = at;
        self.system = None;
        self.blocked = None;
    }

    /// The database is closed (locked, or gone): nothing is due any more.
    pub fn closed(&mut self) {
        self.open = false;
        self.system = None;
        self.blocked = None;
    }

    /// Move the marks back with the clock if it went backwards.
    fn rebase(&mut self, at: Duration) {
        if at < self.last_seen {
            let back = self.last_seen - at;
            self.last_activity = self.last_activity.saturating_sub(back);
            if let Some((when, _)) = &mut self.blocked {
                *when = when.saturating_sub(back);
            }
        }
        self.last_seen = at;
    }

    /// The person pressed a key, pressed a mouse button, touched or scrolled, at `at`.
    pub fn activity(&mut self, at: Duration) {
        if !self.open {
            return;
        }
        self.rebase(at);
        // A lock that failed and waits for its retry: the person is here, and sees the banner.
        // Nothing is retried behind their back.
        if self.blocked.take().is_some() {
            self.system = None;
            self.last_activity = at;
            return;
        }
        // A lock that is due already stays due: the activity came too late (the timer did not
        // run, the computer was asleep).
        if self
            .idle
            .is_some_and(|idle| at.saturating_sub(self.last_activity) >= idle)
        {
            return;
        }
        self.last_activity = at;
    }

    /// The computer is going to sleep, or the screen was locked, or similar.
    pub fn system_event(&mut self, at: Duration, reason: Reason) -> Decision {
        if !self.open {
            return Decision::Wait;
        }
        // The first reason is the one the unlock screen names; a new event does not reset it.
        if self.system.is_none() {
            self.system = Some(reason);
        }
        // A new reason is a new chance: a retry that was waiting for its time is not waited for.
        self.blocked = None;
        self.decide(at)
    }

    /// The session itself says it is locked (or not ours) at `at`: the shell looks every tick,
    /// in case a notice did not arrive. As [`AutoLock::system_event`], except that a retry that
    /// waits for its time still waits (the state is the same on every tick).
    pub fn session_locked(&mut self, at: Duration, reason: Reason) -> Decision {
        if !self.open {
            return Decision::Wait;
        }
        if self.system.is_none() {
            self.system = Some(reason);
        }
        self.decide(at)
    }

    /// A tick at `at` (also to be called when something that held the lock back is over).
    pub fn tick(&mut self, at: Duration) -> Decision {
        if !self.open {
            return Decision::Wait;
        }
        self.decide(at)
    }

    /// The lock that was asked for could not happen. It is tried again one idle interval after
    /// `at`, if it is still due.
    ///
    /// Except when a system event (sleep, a screen lock) came while that lock was on its way, for
    /// a reason of its own: that is a new chance, and it is not made to wait an idle interval.
    pub fn blocked(&mut self, at: Duration, reason: Reason) {
        if self.open {
            self.rebase(at);
            self.blocked = if self.system.is_some_and(|system| system != reason) {
                None
            } else {
                Some((at, reason))
            };
        }
    }

    fn retry_after(&self) -> Duration {
        self.idle.unwrap_or(RETRY_WHEN_IDLE_OFF)
    }

    fn decide(&mut self, at: Duration) -> Decision {
        self.rebase(at);
        let due = self.system.or_else(|| {
            self.idle
                .filter(|idle| at.saturating_sub(self.last_activity) >= *idle)
                .map(Reason::Idle)
        });
        let Some(reason) = due else {
            return Decision::Wait;
        };
        match self.blocked {
            Some((when, _)) if at.saturating_sub(when) < self.retry_after() => Decision::Wait,
            _ => Decision::Lock(reason),
        }
    }
}

/// What the window shows that an automatic lock has to deal with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormStatus {
    /// No form is open.
    None,
    /// A form is open and nothing was changed in it.
    Unchanged,
    /// A form is open with changes in it, and nothing is being saved.
    Changed,
    /// A form's Save is on its way to the worker.
    Saving,
}

/// Everything about the window that [`plan`] looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Situation {
    pub form: FormStatus,
    /// A question (discard, overwrite) is up.
    pub question: bool,
    /// The settings sheet or the password generator's dialog is up.
    pub sheet: bool,
    /// A form has been asked for and has not come yet.
    pub form_requested: bool,
    /// A lock or quit has been asked of the worker and is not answered yet.
    pub closing: bool,
}

/// What comes after the side effects of a [`Plan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Do nothing now; the next tick looks again.
    Wait,
    /// Ask the worker to lock.
    Lock,
    /// Close the (unchanged) form, then lock.
    CloseFormThenLock,
    /// Lock, with the form that has changes: the worker applies it as a Save would, or, when it
    /// cannot, keeps what was typed as a draft entry. The lock always happens.
    LockWithForm,
    /// A sleep, while the form's own Save is on its way: lock at once, behind that Save in the
    /// worker's queue, with the form (kept as a draft if the Save is refused; not applied again
    /// if it worked).
    LockAfterSave,
    /// A sleep, while a lock or quit by hand is on its way: another lock goes behind it, so that
    /// the vault is gone even if that one is not carried out.
    LockBehind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    pub step: Step,
    /// Answer the question that is up as "Cancel".
    pub dismiss_question: bool,
    /// Close the settings sheet or the generator.
    pub close_sheet: bool,
    /// Give up the form that has been asked for.
    pub drop_form_request: bool,
    /// While waiting (a save is on its way), the form's secrets are masked and our text taken
    /// off the clipboard, once.
    pub hide_secrets: bool,
}

/// What an automatic lock that is due does, given what is on the screen. Nobody is asked
/// anything, and nothing a person has typed is thrown away.
///
/// - A lock or quit already on its way, or a form's save on its way: wait for the answer (the
///   next tick locks).
/// - Otherwise the sheet is closed, a question is answered "Cancel", a pending form request is
///   dropped, an unchanged form is closed, and a form with changes goes along with the lock (the
///   worker applies it or keeps it as a draft). A retry of a lock that failed is no different:
///   a person who is there ends the retries by their first key, click or scroll, so what is on
///   the screen at a retry is what nobody is looking at.
pub fn plan(s: Situation) -> Plan {
    let nothing = Plan {
        step: Step::Wait,
        dismiss_question: false,
        close_sheet: false,
        drop_form_request: false,
        hide_secrets: false,
    };
    if s.closing {
        return nothing;
    }
    if s.form == FormStatus::Saving {
        return Plan {
            hide_secrets: true,
            ..nothing
        };
    }
    Plan {
        step: match s.form {
            FormStatus::None => Step::Lock,
            FormStatus::Unchanged => Step::CloseFormThenLock,
            FormStatus::Changed => Step::LockWithForm,
            FormStatus::Saving => Step::Wait,
        },
        dismiss_question: s.question,
        close_sheet: s.sheet,
        drop_form_request: s.form_requested,
        hide_secrets: false,
    }
}

/// What a system notice makes of the decision that the idle clock gave for it. A notice that the
/// computer is going to sleep is always a lock, and it is the sleep that is named: the clock
/// keeps the FIRST system reason that came (the display sleeping before the computer does, when
/// the lid is closed), and the decision's reason must not choose what is done, or what the
/// unlock screen says. Every other notice is the decision as it is.
pub fn notice_decision(decision: Decision, reason: Reason) -> Decision {
    if reason == Reason::Sleep {
        Decision::Lock(Reason::Sleep)
    } else {
        decision
    }
}

/// What a sleep does, given what is on the screen. The computer sleeps when the notice is
/// answered, so nothing is waited for in the window: what is on its way to the worker (the form's
/// Save, a lock or quit by hand) is there before the lock that is sent now, and the worker runs
/// them in order. Otherwise as [`plan`].
///
/// `auto_closing`: the lock on its way is an automatic one (it needs no other behind it).
pub fn plan_for_sleep(s: Situation, auto_closing: bool) -> Plan {
    let nothing = Plan {
        step: Step::Wait,
        dismiss_question: false,
        close_sheet: false,
        drop_form_request: false,
        hide_secrets: false,
    };
    if s.closing {
        return if auto_closing {
            nothing
        } else {
            Plan {
                step: Step::LockBehind,
                ..nothing
            }
        };
    }
    if s.form == FormStatus::Saving {
        return Plan {
            step: Step::LockAfterSave,
            dismiss_question: s.question,
            close_sheet: s.sheet,
            drop_form_request: s.form_requested,
            hide_secrets: true,
        };
    }
    plan(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: u64 = 60;

    fn t(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    fn five() -> AutoLock {
        let mut lock = AutoLock::new(Some(t(5 * MIN)));
        lock.opened(t(1000));
        lock
    }

    fn idle(minutes: u64) -> Reason {
        Reason::Idle(t(minutes * MIN))
    }

    #[test]
    fn nothing_locks_before_a_database_is_open_or_after_it_is_closed() {
        let mut lock = AutoLock::new(Some(t(60)));
        assert_eq!(lock.tick(t(10_000)), Decision::Wait);
        assert_eq!(lock.system_event(t(10_000), Reason::Sleep), Decision::Wait);
        lock.opened(t(10_000));
        assert_eq!(lock.tick(t(10_061)), Decision::Lock(Reason::Idle(t(60))));
        lock.closed();
        assert_eq!(lock.tick(t(20_000)), Decision::Wait);
    }

    #[test]
    fn it_locks_at_exactly_the_idle_time_and_not_a_moment_before() {
        let mut lock = five();
        assert_eq!(lock.tick(t(1000 + 5 * MIN - 1)), Decision::Wait);
        assert_eq!(lock.tick(t(1000 + 5 * MIN)), Decision::Lock(idle(5)));
        let mut lock = five();
        assert_eq!(
            lock.tick(Duration::from_millis(1_000_000 + 5 * 60_000 - 1)),
            Decision::Wait
        );
        assert_eq!(
            lock.tick(Duration::from_millis(1_000_000 + 5 * 60_000)),
            Decision::Lock(idle(5))
        );
    }

    #[test]
    fn activity_starts_the_time_again() {
        let mut lock = five();
        lock.activity(t(1000 + 4 * MIN));
        assert_eq!(lock.tick(t(1000 + 5 * MIN)), Decision::Wait);
        assert_eq!(
            lock.tick(t(1000 + 9 * MIN - 1)),
            Decision::Wait,
            "five minutes from the activity, not from the start"
        );
        assert_eq!(lock.tick(t(1000 + 9 * MIN)), Decision::Lock(idle(5)));
    }

    #[test]
    fn activity_does_not_cancel_a_lock_that_is_already_due() {
        // The idle time was up (the timer did not run, or the computer slept) when the key came:
        // the next tick locks.
        let mut lock = five();
        lock.activity(t(1000 + 6 * MIN));
        assert_eq!(lock.tick(t(1000 + 6 * MIN)), Decision::Lock(idle(5)));
        // Exactly at the idle time counts as due.
        let mut lock = five();
        lock.activity(t(1000 + 5 * MIN));
        assert_eq!(lock.tick(t(1000 + 5 * MIN + 1)), Decision::Lock(idle(5)));
        // One second before it, the activity is in time.
        let mut lock = five();
        lock.activity(t(1000 + 5 * MIN - 1));
        assert_eq!(lock.tick(t(1000 + 5 * MIN)), Decision::Wait);
        // After a wake from sleep, a key is not enough.
        let mut lock = five();
        lock.activity(t(1100));
        lock.activity(t(1100 + 8 * 3600));
        assert_eq!(lock.tick(t(1100 + 8 * 3600)), Decision::Lock(idle(5)));
    }

    #[test]
    fn a_new_idle_time_mid_run_counts_from_the_last_activity() {
        let mut lock = five();
        lock.activity(t(1000 + 2 * MIN));
        // Made shorter: one minute from that activity, which is already behind.
        lock.set_idle(Some(Duration::from_secs(MIN)));
        assert_eq!(lock.tick(t(1000 + 3 * MIN - 1)), Decision::Wait);
        assert_eq!(lock.tick(t(1000 + 3 * MIN)), Decision::Lock(idle(1)));
        // Made longer: the minutes that went by count.
        let mut lock = five();
        lock.activity(t(1000 + MIN));
        lock.set_idle(Some(Duration::from_secs(15 * MIN)));
        assert_eq!(lock.tick(t(1000 + 15 * MIN)), Decision::Wait);
        assert_eq!(lock.tick(t(1000 + 16 * MIN)), Decision::Lock(idle(15)));
        // Never: nothing is due, whatever went by; and a time again is counted from the activity.
        let mut lock = five();
        lock.set_idle(None);
        assert_eq!(lock.tick(t(1000 + 60 * MIN)), Decision::Wait);
        lock.set_idle(Some(Duration::from_secs(5 * MIN)));
        assert_eq!(lock.tick(t(1000 + 60 * MIN)), Decision::Lock(idle(5)));
    }

    #[test]
    fn idle_zero_never_locks_on_idle_but_system_events_still_lock() {
        let mut lock = AutoLock::new(None);
        lock.opened(t(0));
        lock.activity(t(100 * 3600));
        assert_eq!(lock.tick(t(200 * 3600)), Decision::Wait);
        assert_eq!(
            lock.system_event(t(200 * 3600), Reason::Sleep),
            Decision::Lock(Reason::Sleep)
        );
        let mut lock = AutoLock::new(None);
        lock.opened(t(0));
        assert_eq!(
            lock.system_event(t(5), Reason::ScreenLocked),
            Decision::Lock(Reason::ScreenLocked)
        );
    }

    #[test]
    fn a_system_event_locks_at_once_and_activity_does_not_cancel_it() {
        let mut lock = five();
        lock.activity(t(1100));
        assert_eq!(
            lock.system_event(t(1101), Reason::Sleep),
            Decision::Lock(Reason::Sleep)
        );
        // It was not done (say the shell was busy): still due after the person pressed a key.
        lock.activity(t(1102));
        assert_eq!(lock.tick(t(1103)), Decision::Lock(Reason::Sleep));
        // Every kind of system reason is a reason.
        for reason in [Reason::ScreenSlept, Reason::UserSwitched] {
            let mut lock = five();
            assert_eq!(lock.system_event(t(1100), reason), Decision::Lock(reason));
        }
    }

    #[test]
    fn a_locked_session_found_on_a_tick_locks_and_waits_for_a_retry_like_any_lock() {
        let mut lock = five();
        assert_eq!(
            lock.session_locked(t(1100), Reason::ScreenLocked),
            Decision::Lock(Reason::ScreenLocked)
        );
        lock.blocked(t(1100), Reason::ScreenLocked);
        // The same state on the next tick does not make a new chance of it.
        assert_eq!(
            lock.session_locked(t(1105), Reason::ScreenLocked),
            Decision::Wait
        );
        assert_eq!(
            lock.session_locked(t(1100 + 5 * MIN), Reason::ScreenLocked),
            Decision::Lock(Reason::ScreenLocked)
        );
    }

    #[test]
    fn the_first_system_reason_is_the_one_kept() {
        let mut lock = five();
        lock.system_event(t(1100), Reason::ScreenLocked);
        assert_eq!(
            lock.system_event(t(1101), Reason::Sleep),
            Decision::Lock(Reason::ScreenLocked)
        );
        assert_eq!(lock.tick(t(1102)), Decision::Lock(Reason::ScreenLocked));
    }

    #[test]
    fn a_lock_that_could_not_happen_is_tried_again_one_idle_interval_later() {
        let mut lock = five();
        let at = t(1000 + 5 * MIN);
        assert_eq!(lock.tick(at), Decision::Lock(idle(5)));
        lock.blocked(at, idle(5));
        assert_eq!(lock.tick(at + t(5)), Decision::Wait);
        assert_eq!(lock.tick(at + t(5 * MIN - 1)), Decision::Wait);
        assert_eq!(lock.tick(at + t(5 * MIN)), Decision::Lock(idle(5)));
        // And again, and again.
        lock.blocked(at + t(5 * MIN), idle(5));
        assert_eq!(lock.tick(at + t(9 * MIN)), Decision::Wait);
        assert_eq!(lock.tick(at + t(10 * MIN)), Decision::Lock(idle(5)));
    }

    #[test]
    fn a_system_event_during_a_lock_that_ends_blocked_is_not_made_to_wait() {
        let mut lock = five();
        let at = t(1000 + 5 * MIN);
        assert_eq!(lock.tick(at), Decision::Lock(idle(5)));
        // The computer goes to sleep while the idle lock is on its way; the lock is refused.
        assert_eq!(
            lock.system_event(at + t(1), Reason::Sleep),
            Decision::Lock(Reason::Sleep)
        );
        lock.blocked(at + t(2), idle(5));
        assert_eq!(lock.tick(at + t(3)), Decision::Lock(Reason::Sleep));
        // A lock for the system's own reason that is refused is retried after the interval.
        lock.blocked(at + t(4), Reason::Sleep);
        assert_eq!(lock.tick(at + t(5)), Decision::Wait);
        assert_eq!(
            lock.tick(at + t(4 + 5 * MIN)),
            Decision::Lock(Reason::Sleep)
        );
    }

    #[test]
    fn a_person_who_comes_back_cancels_the_retry_of_any_lock() {
        let mut lock = five();
        let at = t(1000 + 5 * MIN);
        lock.blocked(at, idle(5));
        lock.activity(at + t(30));
        assert_eq!(lock.tick(at + t(5 * MIN)), Decision::Wait);
        // ... and the idle clock runs from their activity again.
        assert_eq!(lock.tick(at + t(30 + 5 * MIN)), Decision::Lock(idle(5)));
        // A lock for a system reason is cancelled as well: the person sees the banner.
        let mut lock = AutoLock::new(None);
        lock.opened(t(0));
        assert_eq!(
            lock.system_event(t(100), Reason::Sleep),
            Decision::Lock(Reason::Sleep)
        );
        lock.blocked(t(100), Reason::Sleep);
        lock.activity(t(110));
        assert_eq!(lock.tick(t(100 + 5 * MIN)), Decision::Wait);
        assert_eq!(lock.tick(t(100 + 50 * MIN)), Decision::Wait);
    }

    #[test]
    fn a_retry_of_a_system_lock_waits_five_minutes_without_idle_and_a_new_event_is_at_once() {
        let mut lock = AutoLock::new(None);
        lock.opened(t(0));
        lock.system_event(t(100), Reason::Sleep);
        lock.blocked(t(100), Reason::Sleep);
        assert_eq!(lock.tick(t(100 + 5 * MIN - 1)), Decision::Wait);
        assert_eq!(lock.tick(t(100 + 5 * MIN)), Decision::Lock(Reason::Sleep));
        // A new system event is tried at once.
        lock.blocked(t(500), Reason::Sleep);
        assert_eq!(
            lock.system_event(t(501), Reason::ScreenLocked),
            Decision::Lock(Reason::Sleep)
        );
    }

    #[test]
    fn a_clock_that_goes_backwards_keeps_the_idle_time_that_had_passed() {
        let mut lock = AutoLock::new(Some(t(5 * MIN)));
        lock.opened(t(100_000));
        // Four minutes idle, then the clock steps back an hour.
        assert_eq!(lock.tick(t(100_000 + 4 * MIN)), Decision::Wait);
        let back = t(100_000 + 4 * MIN - 3600);
        assert_eq!(lock.tick(back), Decision::Wait);
        // Another minute of real time passes: five in all.
        assert_eq!(lock.tick(back + t(MIN - 1)), Decision::Wait);
        assert_eq!(lock.tick(back + t(MIN)), Decision::Lock(idle(5)));
        // Stepping back past the origin does not underflow.
        let mut lock = AutoLock::new(Some(t(5 * MIN)));
        lock.opened(t(100));
        lock.tick(t(100 + MIN));
        assert_eq!(lock.tick(t(10)), Decision::Wait);
        assert_eq!(lock.tick(t(5 * MIN)), Decision::Lock(idle(5)));
        // Activity right after a step back counts from the new time.
        let mut lock = five();
        lock.tick(t(1000 + MIN));
        lock.activity(t(100));
        assert_eq!(lock.tick(t(100 + 5 * MIN - 1)), Decision::Wait);
        assert_eq!(lock.tick(t(100 + 5 * MIN)), Decision::Lock(idle(5)));
    }

    #[test]
    fn a_big_jump_forward_such_as_a_wake_from_sleep_locks() {
        let mut lock = five();
        lock.activity(t(1100));
        // Eight hours later, the first tick after waking.
        assert_eq!(lock.tick(t(1100 + 8 * 3600)), Decision::Lock(idle(5)));
    }

    #[test]
    fn the_tick_is_coarse_and_never_longer_than_a_quarter_of_the_idle_time() {
        assert_eq!(AutoLock::new(Some(t(5 * MIN))).tick_every(), t(5));
        assert_eq!(AutoLock::new(Some(t(24 * 3600))).tick_every(), t(5));
        assert_eq!(AutoLock::new(None).tick_every(), t(5));
        assert_eq!(AutoLock::new(Some(t(8))).tick_every(), t(2));
        assert_eq!(
            AutoLock::new(Some(Duration::from_millis(100))).tick_every(),
            Duration::from_millis(100)
        );
    }

    #[test]
    fn the_unlock_screen_line() {
        assert_eq!(
            Reason::Idle(t(5 * MIN)).note(),
            "Locked after 5 minutes without activity"
        );
        assert_eq!(
            Reason::Idle(t(MIN)).note(),
            "Locked after 1 minute without activity"
        );
        assert_eq!(
            Reason::Idle(t(3)).note(),
            "Locked after 3 seconds without activity"
        );
        assert_eq!(
            Reason::Sleep.note(),
            "Locked when the computer went to sleep"
        );
        assert_eq!(
            Reason::ScreenLocked.note(),
            "Locked when the screen was locked"
        );
        assert_eq!(
            Reason::ScreenSlept.note(),
            "Locked when the screen went to sleep"
        );
        assert_eq!(Reason::UserSwitched.note(), "Locked when you switched user");
    }

    // ---- what an automatic lock does with what is on the screen ---------------------------------

    const QUIET: Situation = Situation {
        form: FormStatus::None,
        question: false,
        sheet: false,
        form_requested: false,
        closing: false,
    };

    fn plan_for(change: impl FnOnce(&mut Situation)) -> Plan {
        let mut s = QUIET;
        change(&mut s);
        plan(s)
    }

    #[test]
    fn with_nothing_in_the_way_it_just_locks() {
        let p = plan(QUIET);
        assert_eq!(p.step, Step::Lock);
        assert!(!p.dismiss_question && !p.close_sheet && !p.drop_form_request && !p.hide_secrets);
    }

    #[test]
    fn the_form_decides_the_step() {
        assert_eq!(
            plan_for(|s| s.form = FormStatus::Unchanged).step,
            Step::CloseFormThenLock
        );
        assert_eq!(
            plan_for(|s| s.form = FormStatus::Changed).step,
            Step::LockWithForm
        );
        let saving = plan_for(|s| s.form = FormStatus::Saving);
        assert_eq!(saving.step, Step::Wait);
        assert!(saving.hide_secrets, "secrets are masked while it waits");
    }

    #[test]
    fn a_question_the_sheet_and_a_form_request_are_cleared_on_the_way() {
        let p = plan_for(|s| {
            s.question = true;
            s.sheet = true;
            s.form_requested = true;
        });
        assert_eq!(p.step, Step::Lock);
        assert!(p.dismiss_question && p.close_sheet && p.drop_form_request);
        // With a changed form, the form is applied and the rest is cleared too.
        let p = plan_for(|s| {
            s.form = FormStatus::Changed;
            s.question = true;
        });
        assert_eq!(p.step, Step::LockWithForm);
        assert!(p.dismiss_question);
    }

    #[test]
    fn a_lock_or_quit_on_its_way_is_waited_for_and_nothing_is_touched() {
        for form in [
            FormStatus::None,
            FormStatus::Unchanged,
            FormStatus::Changed,
            FormStatus::Saving,
        ] {
            let p = plan_for(|s| {
                s.closing = true;
                s.form = form;
                s.question = true;
                s.sheet = true;
            });
            assert_eq!(p.step, Step::Wait, "{form:?}");
            assert!(!p.dismiss_question && !p.close_sheet && !p.hide_secrets);
        }
    }

    #[test]
    fn a_sleep_does_not_wait_for_what_is_on_its_way_to_the_worker() {
        let sleep = |change: &dyn Fn(&mut Situation), auto: bool| {
            let mut s = QUIET;
            change(&mut s);
            plan_for_sleep(s, auto)
        };
        // The form's Save on its way: the lock goes behind it, with the form; the rest is cleared.
        let p = sleep(
            &|s| {
                s.form = FormStatus::Saving;
                s.question = true;
                s.sheet = true;
            },
            false,
        );
        assert_eq!(p.step, Step::LockAfterSave);
        assert!(p.hide_secrets && p.dismiss_question && p.close_sheet);
        // A lock or quit by hand on its way: another lock goes behind it, whatever the form.
        for form in [FormStatus::None, FormStatus::Changed, FormStatus::Saving] {
            let p = sleep(
                &|s| {
                    s.closing = true;
                    s.form = form;
                },
                false,
            );
            assert_eq!(p.step, Step::LockBehind, "{form:?}");
            assert!(!p.hide_secrets && !p.dismiss_question);
        }
        // An automatic lock on its way is the lock: nothing more is sent.
        let p = sleep(&|s| s.closing = true, true);
        assert_eq!(p.step, Step::Wait);
        // Anything else is as for any automatic lock.
        assert_eq!(sleep(&|_| {}, false).step, Step::Lock);
        assert_eq!(
            sleep(&|s| s.form = FormStatus::Changed, false).step,
            Step::LockWithForm
        );
    }

    #[test]
    fn a_sleep_notice_is_a_sleep_whatever_system_reason_came_first() {
        // The lid is closed: the display's sleep comes first, the computer's sleep after it.
        let mut lock = five();
        let first = lock.system_event(t(1010), Reason::ScreenSlept);
        assert_eq!(first, Decision::Lock(Reason::ScreenSlept));
        // The clock keeps the first reason, so its decision for the sleep names the display...
        let second = lock.system_event(t(1011), Reason::Sleep);
        assert_eq!(second, Decision::Lock(Reason::ScreenSlept));
        // ...and the notice makes it the sleep, which is what the plan and the note go by.
        assert_eq!(
            notice_decision(second, Reason::Sleep),
            Decision::Lock(Reason::Sleep)
        );
        // Even a decision that waits (a retry that is not due) is a lock for a sleep.
        assert_eq!(
            notice_decision(Decision::Wait, Reason::Sleep),
            Decision::Lock(Reason::Sleep)
        );
        // Other notices are as the clock decided.
        assert_eq!(
            notice_decision(Decision::Wait, Reason::ScreenLocked),
            Decision::Wait
        );
        assert_eq!(
            notice_decision(first, Reason::ScreenSlept),
            Decision::Lock(Reason::ScreenSlept)
        );
        // With the form's Save on its way, the plan for that sleep puts the lock behind it.
        let mut s = QUIET;
        s.form = FormStatus::Saving;
        assert_eq!(plan_for_sleep(s, false).step, Step::LockAfterSave);
        assert_eq!(plan(s).step, Step::Wait);
    }
}
