//! When the open database locks by itself: the idle clock and the decision, without a window.
//!
//! Nothing here knows about Slint, winit or the worker. The shell feeds it what happened ("the
//! person did something at `t`", "a tick at `t`", "the computer is going to sleep") together with
//! one fact it alone can see (is there an entry form open with changes in it?), and gets back one
//! of three answers: wait, lock now, or "due, but not while a changed form is open".
//!
//! Times are a [`Duration`] since an origin the caller chooses. The shell uses the wall clock
//! (time since the Unix epoch) and not a monotonic one on purpose: on macOS a monotonic clock does
//! not run while the computer sleeps, so a lid closed for an hour would count as a minute. A wall
//! clock can also step backwards (a time-zone-free correction by the network time service, a
//! changed clock); [`AutoLock`] then moves its marks back by the same amount, so the idle time
//! that had passed is kept and nothing becomes due early or is postponed for ever.
//!
//! What it decides:
//!
//! - **Idle.** [`AutoLock::activity`] notes the moment the person last did something. A tick at
//!   or after `last activity + idle` locks (exactly at, not after one more tick of grace). Any
//!   later activity cancels an idle lock that was waiting. `idle == None` (the setting 0) never
//!   locks on idle.
//! - **System events** (sleep, screen lock) are due at once and stay due until the database is
//!   locked: activity does not cancel them, because the person who moved the mouse after waking
//!   the computer did not ask for the database to stay open.
//! - **A changed form.** While an entry form with changes is open nothing locks. The answer is
//!   [`Decision::Defer`] on every call, for the shell to hide the form's secrets; the lock comes
//!   at the first call after the form is saved or cancelled, if it is still due.
//! - **A lock that could not happen** (the save failed or the file changed on disk; the shell
//!   reports it with [`AutoLock::blocked`]) is tried again one idle interval later (five minutes
//!   when idle locking is off), as long as it is still due.

use std::time::Duration;

/// The idle time when the settings say nothing.
pub const DEFAULT_IDLE: Duration = Duration::from_secs(5 * 60);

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
    /// The screen was locked, the screen saver started, or another user's session came forward.
    ScreenLocked,
}

impl Reason {
    /// The one quiet line of the unlock screen.
    pub fn note(&self) -> String {
        match self {
            Reason::Idle(idle) => format!("Locked after {} without activity", words(*idle)),
            Reason::Sleep => "Locked when the computer went to sleep".into(),
            Reason::ScreenLocked => "Locked when the screen was locked".into(),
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
    /// A lock is due but a form with changes is open: hide its secrets, do not lock.
    Defer(Reason),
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

    /// The person pressed a key, pressed a mouse button, moved the mouse or scrolled, at `at`.
    pub fn activity(&mut self, at: Duration) {
        if !self.open {
            return;
        }
        self.rebase(at);
        self.last_activity = at;
        // A lock that was held back for idleness is not wanted now that the person is here.
        if matches!(self.blocked, Some((_, Reason::Idle(_)))) {
            self.blocked = None;
        }
    }

    /// The computer is going to sleep, or the screen was locked.
    pub fn system_event(&mut self, at: Duration, reason: Reason, form_changed: bool) -> Decision {
        if !self.open {
            return Decision::Wait;
        }
        // The first reason is the one the unlock screen names; a new event does not reset it.
        if self.system.is_none() {
            self.system = Some(reason);
        }
        // A new reason is a new chance: a retry that was waiting for its time is not waited for.
        self.blocked = None;
        self.decide(at, form_changed)
    }

    /// A tick at `at` (also to be called when something that held the lock back is over, such as
    /// a form that was closed).
    pub fn tick(&mut self, at: Duration, form_changed: bool) -> Decision {
        if !self.open {
            return Decision::Wait;
        }
        self.decide(at, form_changed)
    }

    /// The lock that was asked for could not happen (the changes could not be saved). It is tried
    /// again one idle interval after `at`, if it is still due.
    pub fn blocked(&mut self, at: Duration, reason: Reason) {
        if self.open {
            self.rebase(at);
            self.blocked = Some((at, reason));
        }
    }

    fn retry_after(&self) -> Duration {
        self.idle.unwrap_or(DEFAULT_IDLE)
    }

    fn decide(&mut self, at: Duration, form_changed: bool) -> Decision {
        self.rebase(at);
        let due = self.system.or_else(|| {
            self.idle
                .filter(|idle| at.saturating_sub(self.last_activity) >= *idle)
                .map(Reason::Idle)
        });
        let Some(reason) = due else {
            return Decision::Wait;
        };
        if form_changed {
            return Decision::Defer(reason);
        }
        match self.blocked {
            Some((when, _)) if at.saturating_sub(when) < self.retry_after() => Decision::Wait,
            _ => Decision::Lock(reason),
        }
    }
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
        assert_eq!(lock.tick(t(10_000), false), Decision::Wait);
        assert_eq!(
            lock.system_event(t(10_000), Reason::Sleep, false),
            Decision::Wait
        );
        lock.opened(t(10_000));
        assert_eq!(
            lock.tick(t(10_061), false),
            Decision::Lock(Reason::Idle(t(60)))
        );
        lock.closed();
        assert_eq!(lock.tick(t(20_000), false), Decision::Wait);
    }

    #[test]
    fn it_locks_at_exactly_the_idle_time_and_not_a_moment_before() {
        let mut lock = five();
        assert_eq!(lock.tick(t(1000 + 5 * MIN - 1), false), Decision::Wait);
        assert_eq!(lock.tick(t(1000 + 5 * MIN), false), Decision::Lock(idle(5)));
        let mut lock = five();
        assert_eq!(
            lock.tick(Duration::from_millis(1_000_000 + 5 * 60_000 - 1), false),
            Decision::Wait
        );
        assert_eq!(
            lock.tick(Duration::from_millis(1_000_000 + 5 * 60_000), false),
            Decision::Lock(idle(5))
        );
    }

    #[test]
    fn activity_starts_the_time_again() {
        let mut lock = five();
        lock.activity(t(1000 + 4 * MIN));
        assert_eq!(lock.tick(t(1000 + 5 * MIN), false), Decision::Wait);
        assert_eq!(
            lock.tick(t(1000 + 9 * MIN - 1), false),
            Decision::Wait,
            "five minutes from the activity, not from the start"
        );
        assert_eq!(lock.tick(t(1000 + 9 * MIN), false), Decision::Lock(idle(5)));
        // Activity that arrives after the time is up, before the tick that would have seen it,
        // still wins: the person was there.
        let mut lock = five();
        lock.activity(t(1000 + 6 * MIN));
        assert_eq!(lock.tick(t(1000 + 6 * MIN), false), Decision::Wait);
    }

    #[test]
    fn a_new_idle_time_mid_run_counts_from_the_last_activity() {
        let mut lock = five();
        lock.activity(t(1000 + 2 * MIN));
        // Made shorter: one minute from that activity, which is already behind.
        lock.set_idle(Some(Duration::from_secs(MIN)));
        assert_eq!(lock.tick(t(1000 + 3 * MIN - 1), false), Decision::Wait);
        assert_eq!(lock.tick(t(1000 + 3 * MIN), false), Decision::Lock(idle(1)));
        // Made longer: the minutes that went by count.
        let mut lock = five();
        lock.activity(t(1000 + MIN));
        lock.set_idle(Some(Duration::from_secs(15 * MIN)));
        assert_eq!(lock.tick(t(1000 + 15 * MIN), false), Decision::Wait);
        assert_eq!(
            lock.tick(t(1000 + 16 * MIN), false),
            Decision::Lock(idle(15))
        );
        // Never: nothing is due, whatever went by; and a time again is counted from the activity.
        let mut lock = five();
        lock.set_idle(None);
        assert_eq!(lock.tick(t(1000 + 60 * MIN), false), Decision::Wait);
        lock.set_idle(Some(Duration::from_secs(5 * MIN)));
        assert_eq!(
            lock.tick(t(1000 + 60 * MIN), false),
            Decision::Lock(idle(5))
        );
    }

    #[test]
    fn idle_zero_never_locks_on_idle_but_system_events_still_lock() {
        let mut lock = AutoLock::new(None);
        lock.opened(t(0));
        assert_eq!(lock.tick(t(100 * 3600), false), Decision::Wait);
        assert_eq!(
            lock.system_event(t(100 * 3600), Reason::Sleep, false),
            Decision::Lock(Reason::Sleep)
        );
        let mut lock = AutoLock::new(None);
        lock.opened(t(0));
        assert_eq!(
            lock.system_event(t(5), Reason::ScreenLocked, false),
            Decision::Lock(Reason::ScreenLocked)
        );
    }

    #[test]
    fn a_system_event_locks_at_once_and_activity_does_not_cancel_it() {
        let mut lock = five();
        lock.activity(t(1100));
        assert_eq!(
            lock.system_event(t(1101), Reason::Sleep, false),
            Decision::Lock(Reason::Sleep)
        );
        // It was not done (say the shell was busy): still due after the person moved the mouse.
        lock.activity(t(1102));
        assert_eq!(lock.tick(t(1103), false), Decision::Lock(Reason::Sleep));
    }

    #[test]
    fn the_first_system_reason_is_the_one_kept() {
        let mut lock = five();
        lock.system_event(t(1100), Reason::ScreenLocked, true);
        assert_eq!(
            lock.system_event(t(1101), Reason::Sleep, true),
            Decision::Defer(Reason::ScreenLocked)
        );
        assert_eq!(
            lock.tick(t(1102), false),
            Decision::Lock(Reason::ScreenLocked)
        );
    }

    #[test]
    fn a_changed_form_defers_and_the_lock_comes_when_the_form_is_over() {
        let mut lock = five();
        // Idle time up while a changed form is open: deferred, on every tick.
        assert_eq!(lock.tick(t(1000 + 5 * MIN), true), Decision::Defer(idle(5)));
        assert_eq!(
            lock.tick(t(1000 + 5 * MIN + 5), true),
            Decision::Defer(idle(5))
        );
        // The form was saved or cancelled; still due: lock.
        assert_eq!(
            lock.tick(t(1000 + 5 * MIN + 6), false),
            Decision::Lock(idle(5))
        );
        // Not due any more once the person worked in the form: activity cancels an idle lock.
        let mut lock = five();
        assert_eq!(lock.tick(t(1000 + 5 * MIN), true), Decision::Defer(idle(5)));
        lock.activity(t(1000 + 5 * MIN + 1));
        assert_eq!(lock.tick(t(1000 + 5 * MIN + 2), true), Decision::Wait);
        assert_eq!(lock.tick(t(1000 + 5 * MIN + 3), false), Decision::Wait);
        // A system event waits for the form, and comes after it.
        let mut lock = five();
        assert_eq!(
            lock.system_event(t(1100), Reason::ScreenLocked, true),
            Decision::Defer(Reason::ScreenLocked)
        );
        lock.activity(t(1101));
        assert_eq!(
            lock.tick(t(1102), false),
            Decision::Lock(Reason::ScreenLocked)
        );
    }

    #[test]
    fn a_form_with_nothing_due_is_no_business_of_the_lock() {
        let mut lock = five();
        assert_eq!(lock.tick(t(1100), true), Decision::Wait);
    }

    #[test]
    fn a_lock_that_could_not_happen_is_tried_again_one_idle_interval_later() {
        let mut lock = five();
        let at = t(1000 + 5 * MIN);
        assert_eq!(lock.tick(at, false), Decision::Lock(idle(5)));
        lock.blocked(at, idle(5));
        assert_eq!(lock.tick(at + t(5), false), Decision::Wait);
        assert_eq!(lock.tick(at + t(5 * MIN - 1), false), Decision::Wait);
        assert_eq!(lock.tick(at + t(5 * MIN), false), Decision::Lock(idle(5)));
        // And again, and again.
        lock.blocked(at + t(5 * MIN), idle(5));
        assert_eq!(lock.tick(at + t(9 * MIN), false), Decision::Wait);
        assert_eq!(lock.tick(at + t(10 * MIN), false), Decision::Lock(idle(5)));
    }

    #[test]
    fn a_person_who_comes_back_cancels_the_retry_of_an_idle_lock() {
        let mut lock = five();
        let at = t(1000 + 5 * MIN);
        lock.blocked(at, idle(5));
        lock.activity(at + t(30));
        assert_eq!(lock.tick(at + t(5 * MIN), false), Decision::Wait);
        // ... and the idle clock runs from their activity again.
        assert_eq!(
            lock.tick(at + t(30 + 5 * MIN), false),
            Decision::Lock(idle(5))
        );
    }

    #[test]
    fn the_retry_of_a_system_lock_survives_activity_and_waits_five_minutes_without_idle() {
        let mut lock = AutoLock::new(None);
        lock.opened(t(0));
        assert_eq!(
            lock.system_event(t(100), Reason::Sleep, false),
            Decision::Lock(Reason::Sleep)
        );
        lock.blocked(t(100), Reason::Sleep);
        lock.activity(t(110));
        assert_eq!(lock.tick(t(100 + 5 * MIN - 1), false), Decision::Wait);
        assert_eq!(
            lock.tick(t(100 + 5 * MIN), false),
            Decision::Lock(Reason::Sleep)
        );
        // A new system event is tried at once.
        lock.blocked(t(500), Reason::Sleep);
        assert_eq!(
            lock.system_event(t(501), Reason::ScreenLocked, false),
            Decision::Lock(Reason::Sleep)
        );
    }

    #[test]
    fn a_changed_form_is_deferred_even_while_a_retry_waits() {
        let mut lock = five();
        let at = t(1000 + 5 * MIN);
        lock.blocked(at, idle(5));
        assert_eq!(lock.tick(at + t(1), true), Decision::Defer(idle(5)));
    }

    #[test]
    fn a_clock_that_goes_backwards_keeps_the_idle_time_that_had_passed() {
        let mut lock = AutoLock::new(Some(t(5 * MIN)));
        lock.opened(t(100_000));
        // Four minutes idle, then the clock steps back an hour.
        assert_eq!(lock.tick(t(100_000 + 4 * MIN), false), Decision::Wait);
        let back = t(100_000 + 4 * MIN - 3600);
        assert_eq!(lock.tick(back, false), Decision::Wait);
        // Another minute of real time passes: five in all.
        assert_eq!(lock.tick(back + t(MIN - 1), false), Decision::Wait);
        assert_eq!(lock.tick(back + t(MIN), false), Decision::Lock(idle(5)));
        // Stepping back past the origin does not underflow (and errs on the side of locking).
        let mut lock = AutoLock::new(Some(t(5 * MIN)));
        lock.opened(t(100));
        lock.tick(t(100 + MIN), false);
        assert_eq!(lock.tick(t(10), false), Decision::Wait);
        assert_eq!(lock.tick(t(5 * MIN), false), Decision::Lock(idle(5)));
        // Activity right after a step back counts from the new time.
        let mut lock = five();
        lock.tick(t(1000 + MIN), false);
        lock.activity(t(100));
        assert_eq!(lock.tick(t(100 + 5 * MIN - 1), false), Decision::Wait);
        assert_eq!(lock.tick(t(100 + 5 * MIN), false), Decision::Lock(idle(5)));
    }

    #[test]
    fn a_big_jump_forward_such_as_a_wake_from_sleep_locks() {
        let mut lock = five();
        lock.activity(t(1100));
        // Eight hours later, the first tick after waking.
        assert_eq!(
            lock.tick(t(1100 + 8 * 3600), false),
            Decision::Lock(idle(5))
        );
        // A jump of exactly the idle time locks; a smaller one does not.
        let mut lock = five();
        assert_eq!(lock.tick(t(1000 + 5 * MIN - 1), false), Decision::Wait);
        assert_eq!(lock.tick(t(1000 + 5 * MIN), false), Decision::Lock(idle(5)));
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
    }
}
