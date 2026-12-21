//! The decisions behind the entry view that need no window: which entry the panel shows, which
//! answers of the worker still apply, and which revealed fields are due to be hidden.
//!
//! The controller (`app.rs`) asks this state before it touches the window, so the rules can be
//! tested without one:
//!
//! - Choosing a row changes the *selection* at once, but the panel keeps showing the previous
//!   entry until the worker's answer for the new one arrives. Copy, reveal and open-address act
//!   on the entry the panel shows ([`Panel::shown`]), never on the selection, so a click in that
//!   short window cannot copy the new entry's password out of the old entry's panel.
//! - Every revealed field has its own deadline ([`REVEAL_FOR`] after it was revealed). Revealing
//!   a second field does not give the first one more time, and a field is never listed twice.
//! - Applying a new detail forgets all reveals: the panel is rebuilt hidden.

use std::time::{Duration, Instant};

use vault::EntryId;

use crate::worker::Field;

/// How long a revealed password or field stays on screen without the user doing anything.
pub const REVEAL_FOR: Duration = Duration::from_secs(15);

#[derive(Debug, Default)]
pub struct Panel {
    selected: Option<EntryId>,
    shown: Option<EntryId>,
    revealed: Vec<(Field, Instant)>,
}

impl Panel {
    /// The entry chosen in the list (its details may not be here yet).
    pub fn selected(&self) -> Option<EntryId> {
        self.selected
    }

    /// The entry whose details are on screen.
    pub fn shown(&self) -> Option<EntryId> {
        self.shown
    }

    /// A row was chosen (or the choice was taken away). Reveals are dropped; the panel keeps
    /// showing what it shows until [`Panel::detail_arrived`].
    pub fn select(&mut self, id: Option<EntryId>) {
        self.selected = id;
        self.revealed.clear();
    }

    /// The worker sent the details of `id`. Returns whether they are the ones wanted (the
    /// selection has not moved on). If so, the panel now shows that entry, with nothing
    /// revealed.
    pub fn detail_arrived(&mut self, id: EntryId) -> bool {
        if self.selected != Some(id) {
            return false;
        }
        self.shown = Some(id);
        self.revealed.clear();
        true
    }

    /// There is nothing to show any more (no details came, or the entry left the list).
    pub fn nothing_shown(&mut self) {
        self.shown = None;
        self.revealed.clear();
    }

    /// The list was rebuilt: the selection survives only if its entry is still in it. Returns
    /// whether the selection was lost (and with it what the panel shows).
    pub fn list_changed(&mut self, selection_still_listed: bool) -> bool {
        if self.selected.is_some() && !selection_still_listed {
            self.selected = None;
            self.nothing_shown();
            return true;
        }
        false
    }

    /// The panel and everything about it are forgotten (the database was locked).
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Whether a one-time code or a revealed value for `entry` belongs on the panel.
    pub fn is_shown(&self, entry: EntryId) -> bool {
        self.shown == Some(entry)
    }

    pub fn is_revealed(&self, field: &Field) -> bool {
        self.revealed.iter().any(|(f, _)| f == field)
    }

    /// A field of `entry` was revealed at `now`. Returns whether it is to be shown: only for the
    /// entry on the panel, and a field that is already shown keeps its original deadline.
    pub fn reveal(&mut self, entry: EntryId, field: Field, now: Instant) -> bool {
        if !self.is_shown(entry) || self.is_revealed(&field) {
            return false;
        }
        self.revealed.push((field, now + REVEAL_FOR));
        true
    }

    /// Hide a field by hand.
    pub fn hide(&mut self, field: &Field) {
        self.revealed.retain(|(f, _)| f != field);
    }

    /// Forget every reveal; returns whether there was one.
    pub fn hide_all(&mut self) -> bool {
        let had = !self.revealed.is_empty();
        self.revealed.clear();
        had
    }

    /// The fields whose time is up at `now`; they are no longer listed as revealed.
    pub fn expire(&mut self, now: Instant) -> Vec<Field> {
        let mut due = Vec::new();
        self.revealed.retain(|(field, deadline)| {
            if *deadline <= now {
                due.push(field.clone());
                false
            } else {
                true
            }
        });
        due
    }

    /// When the earliest revealed field is due to be hidden: one timer set to this is enough.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.revealed.iter().map(|(_, deadline)| *deadline).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> EntryId {
        EntryId::from_uuid(uuid::Uuid::from_bytes([n; 16]))
    }

    fn shown(entry: u8) -> Panel {
        let mut panel = Panel::default();
        panel.select(Some(id(entry)));
        assert!(panel.detail_arrived(id(entry)));
        panel
    }

    #[test]
    fn copy_and_reveal_act_on_the_entry_the_panel_shows_not_on_the_selection() {
        let mut panel = shown(1);
        // B is chosen; its details have not come yet.
        panel.select(Some(id(2)));
        assert_eq!(panel.selected(), Some(id(2)));
        assert_eq!(panel.shown(), Some(id(1)), "the panel still shows A");
        // A click now is for A: the shell reads `shown()`, and a reveal that comes back for B
        // is not shown on A's panel.
        assert!(!panel.reveal(id(2), Field::Password, Instant::now()));
        // B's details arrive: now B is what is shown.
        assert!(panel.detail_arrived(id(2)));
        assert_eq!(panel.shown(), Some(id(2)));
    }

    #[test]
    fn details_of_an_entry_that_is_no_longer_selected_are_dropped() {
        let mut panel = Panel::default();
        panel.select(Some(id(1)));
        panel.select(Some(id(2)));
        assert!(
            !panel.detail_arrived(id(1)),
            "late answer for the first row"
        );
        assert_eq!(panel.shown(), None);
        assert!(panel.detail_arrived(id(2)));
        // And when everything is deselected, a late answer is dropped too.
        panel.select(None);
        assert!(!panel.detail_arrived(id(2)));
    }

    #[test]
    fn applying_a_detail_forgets_every_reveal() {
        let now = Instant::now();
        let mut panel = shown(1);
        assert!(panel.reveal(id(1), Field::Password, now));
        assert!(panel.is_revealed(&Field::Password));
        // The same entry's details arrive again (a refresh): rebuilt hidden.
        assert!(panel.detail_arrived(id(1)));
        assert!(!panel.is_revealed(&Field::Password));
        assert_eq!(panel.next_deadline(), None);
    }

    #[test]
    fn choosing_another_row_hides_what_was_revealed() {
        let mut panel = shown(1);
        assert!(panel.reveal(id(1), Field::Password, Instant::now()));
        panel.select(Some(id(2)));
        assert!(!panel.is_revealed(&Field::Password));
    }

    #[test]
    fn a_field_is_never_listed_twice_and_keeps_its_first_deadline() {
        let t0 = Instant::now();
        let mut panel = shown(1);
        assert!(panel.reveal(id(1), Field::Password, t0));
        assert!(
            !panel.reveal(id(1), Field::Password, t0 + Duration::from_secs(10)),
            "already shown"
        );
        assert_eq!(panel.next_deadline(), Some(t0 + REVEAL_FOR));
        assert_eq!(panel.revealed.len(), 1);
    }

    #[test]
    fn revealing_a_second_field_does_not_extend_the_first_ones_time() {
        let t0 = Instant::now();
        let mut panel = shown(1);
        assert!(panel.reveal(id(1), Field::Password, t0));
        let later = t0 + Duration::from_secs(10);
        assert!(panel.reveal(id(1), Field::Custom("Recovery key".into()), later));
        // One timer, set to the earliest deadline: the first field's.
        assert_eq!(panel.next_deadline(), Some(t0 + REVEAL_FOR));
        // Nothing is due before then.
        assert!(panel.expire(t0 + Duration::from_secs(14)).is_empty());
        // At 15 s from the first reveal only the first field goes; the second keeps its own 15 s.
        assert_eq!(panel.expire(t0 + REVEAL_FOR), [Field::Password]);
        assert!(panel.is_revealed(&Field::Custom("Recovery key".into())));
        assert_eq!(panel.next_deadline(), Some(later + REVEAL_FOR));
        assert_eq!(
            panel.expire(later + REVEAL_FOR),
            [Field::Custom("Recovery key".into())]
        );
        assert_eq!(panel.next_deadline(), None);
    }

    #[test]
    fn hiding_by_hand_takes_the_field_and_its_deadline_away() {
        let t0 = Instant::now();
        let mut panel = shown(1);
        panel.reveal(id(1), Field::Password, t0);
        panel.hide(&Field::Password);
        assert!(!panel.is_revealed(&Field::Password));
        assert_eq!(panel.next_deadline(), None);
        assert!(!panel.hide_all());
    }

    #[test]
    fn a_list_that_lost_the_selection_takes_the_panel_with_it() {
        let mut panel = shown(1);
        panel.reveal(id(1), Field::Password, Instant::now());
        assert!(!panel.list_changed(true));
        assert_eq!(panel.shown(), Some(id(1)));
        assert!(panel.list_changed(false));
        assert_eq!(panel.selected(), None);
        assert_eq!(panel.shown(), None);
        assert!(!panel.is_revealed(&Field::Password));
        // A late answer for the entry that left is dropped.
        assert!(!panel.detail_arrived(id(1)));
        assert!(!panel.is_shown(id(1)));
    }

    #[test]
    fn locking_forgets_the_panel() {
        let mut panel = shown(1);
        panel.reveal(id(1), Field::Password, Instant::now());
        panel.reset();
        assert_eq!(panel.selected(), None);
        assert_eq!(panel.shown(), None);
        assert_eq!(panel.next_deadline(), None);
        assert!(!panel.reveal(id(1), Field::Password, Instant::now()));
    }
}
