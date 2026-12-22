//! What the window has asked the worker to close the vault with, and has not seen answered.
//!
//! Every close the window asks for (a lock or quit by hand, "save a copy and lock", the automatic
//! lock, the lock that a sleep puts behind one of the others) carries an [`Origin`]: a serial
//! number, what it is for, and, for an automatic one, why. The worker carries it back in every
//! answer to that close, and the window acts on an answer by what is IN it:
//!
//! - An answer whose serial is not in the list changes nothing (it is stale, or it is a lock that
//!   found nothing to lock because an earlier close had ended the session).
//! - A close by hand that ends blocked asks its question only if no automatic close that was
//!   asked after it is still unanswered (the lock behind it answers next, and may make the
//!   question moot): otherwise it is held, and the question is put up when that one ends
//!   blocked too.
//! - An automatic close that ends blocked is told by a banner, never by a question, whatever
//!   came before it.
//! - A close that drops the vault builds the unlock screen's note with the reason and the copy of
//!   ITS answers.
//!
//! The person's wishes are not closes: a quit (or a lock) asked for while an automatic close is
//! on its way is remembered, and done when the vault is gone, or asked in the usual way when the
//! automatic close ends blocked.
//!
//! This is plain state with no window in it, so that its rules are tested alone (see the tests).

use super::*;
use crate::worker::{Intent, Origin};

/// What the answers of one automatic close said, for the unlock screen.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Report {
    /// The copy that kept what could not be saved.
    pub kept: Option<AutoKept>,
    /// A draft was made of the form.
    pub draft: bool,
    /// What was typed in the form could not be kept.
    pub form_lost: bool,
}

/// What to do with a close that ended blocked.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Blocked {
    /// Not a close this window knows of: nothing changes.
    Unknown,
    /// A close by hand, with an automatic one behind it that is not answered yet: the question
    /// waits for it.
    Hold,
    /// A close by hand: ask.
    Question,
    /// An automatic close: say it in the banner. `then`: what the person asked for meanwhile (or
    /// what was held), to be taken the usual way now that nothing else is on its way.
    Auto {
        reason: Reason,
        then: Option<Intent>,
    },
}

/// A close that dropped the vault.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Done {
    /// The reason of an automatic one.
    pub reason: Option<Reason>,
    pub report: Report,
    /// A quit was asked for (or held) meanwhile: it is carried out now.
    pub quit: bool,
}

#[derive(Debug, Default)]
pub(super) struct Closes {
    /// The last serial given: serials are never used twice, whatever happens to the session.
    last: u64,
    /// Asked and not answered, oldest first.
    asked: Vec<Origin>,
    /// A close by hand that ended blocked while an automatic one was behind it.
    held: Option<Origin>,
    /// What the answers of the automatic closes said.
    reports: Vec<(u64, Report)>,
    quit_wanted: bool,
    lock_wanted: bool,
}

impl Closes {
    fn serial(&mut self) -> u64 {
        self.last += 1;
        self.last
    }

    /// A close that is asked for now, and is to be answered.
    pub fn ask(&mut self, intent: Intent, auto: Option<Reason>) -> Origin {
        let serial = self.serial();
        let origin = match auto {
            Some(reason) => Origin::automatic(serial, reason),
            None => Origin::manual(serial, intent),
        };
        self.asked.push(origin);
        origin
    }

    /// A lock that nobody waits for an answer to (nothing is open in the window): its answers
    /// are not known when they come, so they change nothing.
    pub fn ask_unanswered(&mut self, reason: Reason) -> Origin {
        let serial = self.serial();
        Origin::automatic(serial, reason)
    }

    /// Something is on its way to the worker that will drop the vault or say why not.
    pub fn is_closing(&self) -> bool {
        !self.asked.is_empty()
    }

    /// The reason of the automatic close that is on its way, if there is one.
    pub fn auto_reason(&self) -> Option<Reason> {
        self.asked.iter().find_map(|origin| origin.auto)
    }

    /// The person asked for `intent` while a close was on its way: if that is an automatic one,
    /// it is remembered. A close by hand that is on its way answers for itself.
    pub fn wants(&mut self, intent: Intent) {
        if self.auto_reason().is_none() {
            return;
        }
        match intent {
            Intent::Quit => self.quit_wanted = true,
            Intent::Lock => self.lock_wanted = true,
        }
    }

    /// What an automatic close's answers say, for the close with this serial (if it is known).
    pub fn report(&mut self, serial: u64) -> Option<&mut Report> {
        if !self.asked.iter().any(|origin| origin.serial == serial) {
            return None;
        }
        let at = match self.reports.iter().position(|(s, _)| *s == serial) {
            Some(at) => at,
            None => {
                self.reports.push((serial, Report::default()));
                self.reports.len() - 1
            }
        };
        Some(&mut self.reports[at].1)
    }

    /// The vault is gone, by this close. `None`: not a close that is known (nothing changes).
    /// Otherwise what the unlock screen is made of; and everything that belongs to the session
    /// is forgotten.
    pub fn closed(&mut self, origin: Origin) -> Option<Done> {
        if !self.asked.iter().any(|o| o.serial == origin.serial) {
            return None;
        }
        let report = self
            .reports
            .iter()
            .find(|(serial, _)| *serial == origin.serial)
            .map(|(_, report)| report.clone())
            .unwrap_or_default();
        let quit = self.quit_wanted || self.held.is_some_and(|held| held.intent == Intent::Quit);
        self.end_session();
        Some(Done {
            reason: origin.auto,
            report,
            quit,
        })
    }

    /// This close could not drop the vault.
    pub fn blocked(&mut self, origin: Origin) -> Blocked {
        let Some(at) = self.asked.iter().position(|o| o.serial == origin.serial) else {
            return Blocked::Unknown;
        };
        self.asked.remove(at);
        self.reports.retain(|(serial, _)| *serial != origin.serial);
        if let Some(reason) = origin.auto {
            // Nothing else on its way: what was asked for or held meanwhile is taken the usual
            // way now (and asks).
            let then = if self.asked.is_empty() {
                let held = self.held.take().map(|held| held.intent);
                let quit = std::mem::take(&mut self.quit_wanted) || held == Some(Intent::Quit);
                let lock = std::mem::take(&mut self.lock_wanted) || held == Some(Intent::Lock);
                if quit {
                    Some(Intent::Quit)
                } else if lock {
                    Some(Intent::Lock)
                } else {
                    None
                }
            } else {
                None
            };
            return Blocked::Auto { reason, then };
        }
        if self.asked.iter().any(|o| o.auto.is_some()) {
            self.held = Some(origin);
            return Blocked::Hold;
        }
        Blocked::Question
    }

    /// The copy that a close by hand waited for was not made: that close is off. Whether it was
    /// one that is known.
    pub fn copy_failed(&mut self, origin: Origin) -> bool {
        let Some(at) = self.asked.iter().position(|o| o.serial == origin.serial) else {
            return false;
        };
        self.asked.remove(at);
        true
    }

    /// The session is over (the vault is gone, or an unlock was given up): nothing about it is
    /// kept, and what is answered later is not known.
    pub fn end_session(&mut self) {
        self.asked.clear();
        self.held = None;
        self.reports.clear();
        self.quit_wanted = false;
        self.lock_wanted = false;
    }
}

impl App {
    /// Something is on its way to the worker that will drop the vault or say why not.
    pub(super) fn closing(&self) -> bool {
        self.closes.borrow().is_closing()
    }

    /// The reason of the automatic lock that is on its way, if there is one.
    pub(super) fn auto_closing(&self) -> Option<Reason> {
        self.closes.borrow().auto_reason()
    }

    /// A close that is going to be sent to the worker: it is known from now until it is answered.
    pub(super) fn ask_close(&self, intent: Intent, auto: Option<Reason>) -> Origin {
        self.closes.borrow_mut().ask(intent, auto)
    }

    /// What the answers of an automatic close say, if it is a close that is known.
    pub(super) fn report_of(&self, origin: Origin, change: impl FnOnce(&mut Report)) {
        if let Some(report) = self.closes.borrow_mut().report(origin.serial) {
            change(report);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sleep() -> Option<Reason> {
        Some(Reason::Sleep)
    }

    #[test]
    fn an_answer_that_is_not_known_changes_nothing() {
        let mut closes = Closes::default();
        let other = Origin::manual(77, Intent::Lock);
        assert_eq!(closes.closed(other), None);
        assert_eq!(closes.blocked(other), Blocked::Unknown);
        assert!(!closes.copy_failed(other));
        assert!(closes.report(77).is_none());
        // A lock that nobody waits for is not known when it answers.
        let unanswered = closes.ask_unanswered(Reason::Sleep);
        assert_eq!(closes.closed(unanswered), None);
        assert!(!closes.is_closing());
    }

    #[test]
    fn the_answer_that_drops_the_vault_ends_the_session_and_later_answers_are_not_known() {
        let mut closes = Closes::default();
        let manual = closes.ask(Intent::Lock, None);
        let behind = closes.ask(Intent::Lock, sleep());
        let done = closes.closed(manual).unwrap();
        assert_eq!(done.reason, None);
        assert!(!done.quit);
        // The lock that found nothing to lock answers after the session is over.
        assert_eq!(closes.closed(behind), None);
        assert!(!closes.is_closing());
    }

    #[test]
    fn a_close_by_hand_that_is_blocked_asks_unless_an_automatic_one_is_behind_it() {
        let mut closes = Closes::default();
        let manual = closes.ask(Intent::Quit, None);
        assert_eq!(closes.blocked(manual), Blocked::Question);
        assert!(!closes.is_closing());
        // With a lock behind it the question waits.
        let manual = closes.ask(Intent::Quit, None);
        let behind = closes.ask(Intent::Lock, sleep());
        assert_eq!(closes.blocked(manual), Blocked::Hold);
        assert!(closes.is_closing());
        // The lock behind it ends blocked too: the banner, and the held quit is taken the usual
        // way (it asks).
        assert_eq!(
            closes.blocked(behind),
            Blocked::Auto {
                reason: Reason::Sleep,
                then: Some(Intent::Quit)
            }
        );
        assert!(!closes.is_closing());
    }

    #[test]
    fn a_held_close_whose_lock_behind_drops_the_vault_is_carried_out_if_it_was_a_quit() {
        let mut closes = Closes::default();
        let manual = closes.ask(Intent::Quit, None);
        let behind = closes.ask(Intent::Lock, sleep());
        assert_eq!(closes.blocked(manual), Blocked::Hold);
        let done = closes.closed(behind).unwrap();
        assert_eq!(done.reason, Some(Reason::Sleep));
        assert!(done.quit);
        // A held lock is not a quit.
        let manual = closes.ask(Intent::Lock, None);
        let behind = closes.ask(Intent::Lock, sleep());
        closes.blocked(manual);
        assert!(!closes.closed(behind).unwrap().quit);
    }

    #[test]
    fn an_automatic_close_that_is_blocked_never_asks_whatever_came_before() {
        let mut closes = Closes::default();
        // One automatic lock ended blocked; a second one (a backstop) ends blocked after it.
        let first = closes.ask(Intent::Lock, Some(Reason::Idle(Duration::from_secs(60))));
        let second = closes.ask(Intent::Lock, sleep());
        assert_eq!(
            closes.blocked(first),
            Blocked::Auto {
                reason: Reason::Idle(Duration::from_secs(60)),
                then: None
            }
        );
        assert_eq!(
            closes.blocked(second),
            Blocked::Auto {
                reason: Reason::Sleep,
                then: None
            }
        );
        // A later automatic lock, long after, is the same.
        let third = closes.ask(Intent::Lock, sleep());
        assert!(matches!(closes.blocked(third), Blocked::Auto { .. }));
    }

    #[test]
    fn what_was_asked_for_during_an_automatic_close_is_remembered_and_done_when_it_is_over() {
        let mut closes = Closes::default();
        let auto = closes.ask(Intent::Lock, sleep());
        closes.wants(Intent::Quit);
        let done = closes.closed(auto).unwrap();
        assert!(done.quit);
        // Blocked: the usual way.
        let auto = closes.ask(Intent::Lock, sleep());
        closes.wants(Intent::Lock);
        assert_eq!(
            closes.blocked(auto),
            Blocked::Auto {
                reason: Reason::Sleep,
                then: Some(Intent::Lock)
            }
        );
        // A wish while only a close by hand is on its way is not remembered: it answers itself.
        let manual = closes.ask(Intent::Lock, None);
        closes.wants(Intent::Quit);
        assert!(!closes.closed(manual).unwrap().quit);
    }

    #[test]
    fn a_copy_that_could_not_be_made_ends_that_close_and_nothing_else() {
        let mut closes = Closes::default();
        let manual = closes.ask(Intent::Quit, None);
        let behind = closes.ask(Intent::Lock, sleep());
        assert!(closes.copy_failed(manual));
        assert!(closes.is_closing(), "the lock behind is still on its way");
        // It ends blocked: the banner, nothing held, nothing to take the usual way.
        assert_eq!(
            closes.blocked(behind),
            Blocked::Auto {
                reason: Reason::Sleep,
                then: None
            }
        );
        assert!(!closes.is_closing());
    }

    #[test]
    fn what_the_answers_of_a_lock_said_belongs_to_that_lock() {
        let mut closes = Closes::default();
        let first = closes.ask(Intent::Lock, sleep());
        let second = closes.ask(Intent::Lock, sleep());
        closes.report(first.serial).unwrap().draft = true;
        closes.report(second.serial).unwrap().form_lost = true;
        let done = closes.closed(second).unwrap();
        assert!(done.report.form_lost && !done.report.draft);
        // A serial that is not asked has no report.
        assert!(closes.report(first.serial).is_none());
    }

    #[test]
    fn serials_are_never_used_twice_and_a_new_session_starts_clean() {
        let mut closes = Closes::default();
        let a = closes.ask(Intent::Lock, None);
        closes.end_session();
        let b = closes.ask(Intent::Lock, None);
        assert_ne!(a.serial, b.serial);
        // The old one's answer is not known.
        assert_eq!(closes.blocked(a), Blocked::Unknown);
    }
}
