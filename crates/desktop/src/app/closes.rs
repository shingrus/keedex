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
//! The person's wishes are not closes: a quit asked for while any close that is not a quit is on
//! its way (or a lock asked for while an automatic one is) is remembered, and done when the vault
//! is gone, or asked in the usual way when that close ends blocked.
//!
//! This is plain state with no window in it, so that its rules are tested alone (see the tests).

use super::*;
use crate::worker::{Intent, Origin};

/// What the answers of one automatic close said, for the unlock screen.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Report {
    /// The draft that was made of the form.
    pub draft: Option<EntryId>,
    /// What was typed in the form could not be kept.
    pub form_lost: bool,
    /// The save found the master key of the file changed, and the lock kept nothing.
    pub key_changed: bool,
    /// Changes of the person's own were dropped with it.
    pub not_saved: bool,
}

impl Report {
    /// Nothing of the form was kept, whatever was said before. The draft that had been reported,
    /// which is not to be announced.
    pub fn lose_form(&mut self) -> Option<EntryId> {
        self.form_lost = true;
        self.draft.take()
    }

    /// The vault was dropped over a changed master key with something unsaved; `owed_only`: only
    /// what a merge owed to the file.
    pub fn dropped_for_key(&mut self, owed_only: bool) {
        self.key_changed = true;
        self.not_saved = !owed_only;
    }
}

/// What to do with a close that ended blocked.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Blocked {
    /// Not a close this window knows of: nothing changes.
    Unknown,
    /// A close by hand, with an automatic one behind it that is not answered yet: the question
    /// waits for it.
    Hold,
    /// A close by hand: ask. `intent`: what the person wants now (a quit that was asked for
    /// while a lock by hand was on its way makes the question a quit's).
    Question { intent: Intent },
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

    /// The person asked for `intent` while a close was on its way: it is remembered, unless the
    /// close that is on its way answers for it (a quit while a quit; a lock while any close by
    /// hand, which is a lock or a quit already).
    pub fn wants(&mut self, intent: Intent) {
        match intent {
            Intent::Quit => {
                if !self.asked.is_empty() && !self.asked.iter().any(|o| o.intent == Intent::Quit) {
                    self.quit_wanted = true;
                }
            }
            Intent::Lock => {
                if self.auto_reason().is_some() {
                    self.lock_wanted = true;
                }
            }
        }
    }

    /// Whether this close is one that is on its way.
    pub fn knows(&self, serial: u64) -> bool {
        self.asked.iter().any(|origin| origin.serial == serial)
    }

    /// A close that could not be sent to the worker (it has ended): nobody will answer it.
    pub fn forget(&mut self, origin: Origin) {
        self.asked.retain(|o| o.serial != origin.serial);
        self.reports.retain(|(serial, _)| *serial != origin.serial);
        if self.held.is_some_and(|held| held.serial == origin.serial) {
            self.held = None;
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
        // What the person wants now: a quit that was asked for meanwhile, or what they asked.
        let quit = std::mem::take(&mut self.quit_wanted);
        Blocked::Question {
            intent: if quit { Intent::Quit } else { origin.intent },
        }
    }

    /// The copy that a close by hand waited for was not made: that close is off. Whether it was
    /// one that is known. A quit that it was is not lost if an automatic close is still on its
    /// way: if that one drops the vault the app quits, and if it ends blocked the quit asks.
    pub fn copy_failed(&mut self, origin: Origin) -> bool {
        let Some(at) = self.asked.iter().position(|o| o.serial == origin.serial) else {
            return false;
        };
        self.asked.remove(at);
        if origin.intent == Intent::Quit && self.auto_reason().is_some() {
            self.quit_wanted = true;
        }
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
    /// Something is on its way to the worker that will drop the vault or say why not. A worker
    /// that has ended answers nothing: then nothing is on its way, and what was asked is
    /// forgotten.
    pub(super) fn closing(&self) -> bool {
        if self.worker.lock_signal().is_gone() {
            if let Ok(mut closes) = self.closes.try_borrow_mut() {
                closes.end_session();
            }
            return false;
        }
        self.closes.borrow().is_closing()
    }

    /// The reason of the automatic lock that is on its way, if there is one.
    pub(super) fn auto_closing(&self) -> Option<Reason> {
        if self.worker.lock_signal().is_gone() {
            return None;
        }
        self.closes.borrow().auto_reason()
    }

    /// A close that is going to be sent to the worker: it is known from now until it is answered.
    pub(super) fn ask_close(&self, intent: Intent, auto: Option<Reason>) -> Origin {
        let origin = self.closes.borrow_mut().ask(intent, auto);
        // No browser is given anything from here on, and a question for one is off.
        self.drop_connect_question();
        self.sync_browser_state();
        // While a lock or quit is on its way no one-time code is on view.
        if let Some(ui) = self.ui.upgrade() {
            self.blank_form_code(&ui);
        }
        origin
    }

    /// Send the close that `ask_close` made known. If the worker cannot take it (it has ended),
    /// nobody will answer: the close is forgotten, so that nothing stays "closing" for ever, and
    /// the banner says so in fixed words.
    pub(super) fn send_close(&self, origin: Origin, command: Command) -> bool {
        if self.worker.send(command) {
            return true;
        }
        if let Ok(mut closes) = self.closes.try_borrow_mut() {
            closes.forget(origin);
        }
        self.worker_stopped();
        false
    }

    /// The worker thread is gone: say so (as far as the window can be touched), and let the form
    /// take edits again.
    fn worker_stopped(&self) {
        if !self.set_worker_gone() {
            return;
        }
        if let Some(ui) = self.ui.upgrade() {
            ui.set_form_busy(false);
        }
        self.refresh_chrome();
        self.observe(Observed::WorkerStopped);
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
        assert_eq!(
            closes.blocked(manual),
            Blocked::Question {
                intent: Intent::Quit
            }
        );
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
        // A lock asked for while a close by hand is on its way answers for itself.
        let manual = closes.ask(Intent::Lock, None);
        closes.wants(Intent::Lock);
        assert!(!closes.closed(manual).unwrap().quit);
        // So does a quit while a quit is on its way.
        let manual = closes.ask(Intent::Quit, None);
        closes.wants(Intent::Quit);
        assert_eq!(
            closes.blocked(manual),
            Blocked::Question {
                intent: Intent::Quit
            }
        );
        // Nothing is on its way: nothing is remembered.
        closes.wants(Intent::Quit);
        let manual = closes.ask(Intent::Lock, None);
        assert!(!closes.closed(manual).unwrap().quit);
    }

    #[test]
    fn a_quit_asked_for_while_a_lock_by_hand_is_on_its_way_is_carried_out_when_it_locks() {
        let mut closes = Closes::default();
        let manual = closes.ask(Intent::Lock, None);
        closes.wants(Intent::Quit);
        let done = closes.closed(manual).unwrap();
        assert!(done.quit);
        // The wish does not outlive the session.
        let manual = closes.ask(Intent::Lock, None);
        assert!(!closes.closed(manual).unwrap().quit);
    }

    #[test]
    fn a_quit_asked_for_while_a_lock_by_hand_is_on_its_way_makes_its_question_a_quits() {
        let mut closes = Closes::default();
        let manual = closes.ask(Intent::Lock, None);
        closes.wants(Intent::Quit);
        assert_eq!(
            closes.blocked(manual),
            Blocked::Question {
                intent: Intent::Quit
            }
        );
        // Asked once: the next question is the lock's again.
        let manual = closes.ask(Intent::Lock, None);
        assert_eq!(
            closes.blocked(manual),
            Blocked::Question {
                intent: Intent::Lock
            }
        );
        // With a lock behind it, the quit is held with the close and comes out of the lock's
        // answer, whichever it is.
        let manual = closes.ask(Intent::Lock, None);
        closes.wants(Intent::Quit);
        let behind = closes.ask(Intent::Lock, sleep());
        assert_eq!(closes.blocked(manual), Blocked::Hold);
        assert_eq!(
            closes.blocked(behind),
            Blocked::Auto {
                reason: Reason::Sleep,
                then: Some(Intent::Quit)
            }
        );
    }

    #[test]
    fn a_quit_whose_copy_failed_stays_wanted_while_an_automatic_close_is_on_its_way() {
        let mut closes = Closes::default();
        let manual = closes.ask(Intent::Quit, None);
        let behind = closes.ask(Intent::Lock, sleep());
        assert!(closes.copy_failed(manual));
        // The lock behind drops the vault: the app quits.
        assert!(closes.closed(behind).unwrap().quit);
        // Blocked: the quit asks in the usual way.
        let manual = closes.ask(Intent::Quit, None);
        let behind = closes.ask(Intent::Lock, sleep());
        assert!(closes.copy_failed(manual));
        assert_eq!(
            closes.blocked(behind),
            Blocked::Auto {
                reason: Reason::Sleep,
                then: Some(Intent::Quit)
            }
        );
        // A lock whose copy failed is not a quit, and with nothing behind it nothing is wanted.
        let manual = closes.ask(Intent::Lock, None);
        let behind = closes.ask(Intent::Lock, sleep());
        assert!(closes.copy_failed(manual));
        assert!(!closes.closed(behind).unwrap().quit);
        let manual = closes.ask(Intent::Quit, None);
        assert!(closes.copy_failed(manual));
        let again = closes.ask(Intent::Lock, sleep());
        assert!(!closes.closed(again).unwrap().quit);
    }

    #[test]
    fn a_quit_whose_question_an_automatic_lock_dismissed_is_wanted_by_the_lock() {
        let mut closes = Closes::default();
        let auto = closes.ask(Intent::Lock, sleep());
        closes.wants(Intent::Quit);
        assert!(closes.closed(auto).unwrap().quit);
        let auto = closes.ask(Intent::Lock, sleep());
        closes.wants(Intent::Quit);
        assert_eq!(
            closes.blocked(auto),
            Blocked::Auto {
                reason: Reason::Sleep,
                then: Some(Intent::Quit)
            }
        );
    }

    #[test]
    fn a_close_that_could_not_be_sent_is_forgotten_and_nothing_stays_closing() {
        let mut closes = Closes::default();
        let manual = closes.ask(Intent::Lock, None);
        let behind = closes.ask(Intent::Lock, sleep());
        assert_eq!(closes.blocked(manual), Blocked::Hold);
        closes.forget(behind);
        closes.forget(manual);
        assert!(!closes.is_closing());
        assert!(!closes.knows(manual.serial) && !closes.knows(behind.serial));
        // Nothing of the held close comes out of a later answer.
        let auto = closes.ask(Intent::Lock, sleep());
        assert!(!closes.closed(auto).unwrap().quit);
    }

    #[test]
    fn a_copy_that_could_not_be_made_ends_that_close_and_nothing_else() {
        let mut closes = Closes::default();
        let manual = closes.ask(Intent::Lock, None);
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
        let entry = EntryId::from_uuid(uuid::Uuid::from_bytes([1; 16]));
        closes.report(first.serial).unwrap().draft = Some(entry);
        closes.report(second.serial).unwrap().form_lost = true;
        let done = closes.closed(second).unwrap();
        assert!(done.report.form_lost && done.report.draft.is_none());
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
