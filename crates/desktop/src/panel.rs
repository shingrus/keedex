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
//! - The list's own copy keys (Enter, Shift+Enter, Cmd+C, Cmd+B, Cmd+T) are different: they act on
//!   the highlighted row ([`Panel::selected`]), which is known at once, and they wait for the
//!   list to catch up with what was typed ([`ListSync`]) so that they never act on a row of an
//!   old listing.
//! - Every revealed field has its own deadline ([`REVEAL_FOR`] after it was revealed). Revealing
//!   a second field does not give the first one more time, and a field is never listed twice.
//! - Applying a new detail forgets all reveals: the panel is rebuilt hidden.

use std::time::{Duration, Instant};

use vault::EntryId;

use crate::worker::Field;

/// How long a revealed password or field stays on screen without the user doing anything.
pub const REVEAL_FOR: Duration = Duration::from_secs(15);

/// A copy asked for with a key of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListCopy {
    pub field: Field,
    /// Enter: with no row highlighted, the first row is taken (and highlighted). The Cmd+ chords
    /// do nothing then, as they always did.
    pub first_if_none: bool,
    /// A row was highlighted when the key was pressed. If it is gone when the copy runs, nothing
    /// is copied: the person pressed the key for that row, and the first row is not it.
    pub had_row: bool,
}

/// What a copy key of the list acts on when it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyTarget {
    /// The highlighted row's entry.
    Selected(EntryId),
    /// Nothing was highlighted and Enter was pressed: the first row is taken, as Down would.
    FirstRow,
    /// Nothing to copy.
    Nothing,
}

impl ListCopy {
    /// What this copy acts on, given the entry highlighted now (`None`: no row is highlighted).
    pub fn target(&self, selected: Option<EntryId>) -> CopyTarget {
        match selected {
            Some(entry) => CopyTarget::Selected(entry),
            None if self.first_if_none && !self.had_row => CopyTarget::FirstRow,
            None => CopyTarget::Nothing,
        }
    }
}

/// How close two clicks on one row are to be a double click.
pub const DOUBLE_CLICK: Duration = Duration::from_millis(500);

/// The last click on a row of the list. Slint's own `double-clicked` starts counting again when
/// the item under the pointer changes, so the clicks are counted by entry here.
#[derive(Debug, Default)]
pub struct RowClicks {
    last: Option<(EntryId, Instant)>,
}

impl RowClicks {
    /// A row of this entry was clicked. Returns whether that completes a double click, which is
    /// then forgotten: a third click starts again.
    pub fn click(&mut self, entry: EntryId, at: Instant) -> bool {
        let double = self.last.is_some_and(|(last, then)| {
            last == entry && at.saturating_duration_since(then) <= DOUBLE_CLICK
        });
        self.last = (!double).then_some((entry, at));
        double
    }
}

/// Whether the list on screen is the answer to the latest thing the person asked for, and the one
/// copy that is waiting for it.
///
/// Every request for a list gets a number (`View::seq`); the listing carries it back. The worker
/// merges requests that queue up (only the last one of a run is answered), so the number of
/// requests and the number of listings are not the same, but the number of the listing on screen
/// is compared with the number of the last request, and that is exact.
///
/// A copy key that is pressed while the latest listing is still on its way (the person typed and
/// pressed Enter before the vault answered) is not carried out on the old list. The request is
/// kept, only the last one, and carried out when the latest listing has been applied, on the row
/// that is highlighted then (the top match of a search, or the selection that stayed).
///
/// A kept copy never outlives anything the person does after the key: it is dropped
/// ([`ListSync::drop_pending`]) by any edit of the search text (a letter typed, the search
/// emptied, Esc), Cmd+F, choosing another scope, choosing a row by hand (a click, Up, Down), a
/// click on a button of the entry view, opening the form, the settings or a question, a banner
/// action that shows an entry, an automatic lock, and locking (the whole state is reset); a newer
/// copy key replaces it. Typing on is "moving on": nothing copied is better
/// than a copy the person did not press Enter for. So a copy runs only on the listing of the very
/// text that was in the box when the key was pressed, and on the entry that is highlighted at
/// that moment. If a row was highlighted when the key was pressed and none is when it runs, it
/// copies nothing ([`ListCopy::target`]).
///
/// The same numbers say which listings answer a change of what is searched (the person typed or
/// chose another scope: [`ListSync::ask_search`]); only those put the top match on the selection
/// (see [`after_list`]). A listing that only refreshes the list (after a save, a deletion, a
/// merge) does not: it keeps the selection if it is still listed, and otherwise there is none.
#[derive(Debug, Default)]
pub struct ListSync {
    asked: u64,
    shown: u64,
    pending: Option<ListCopy>,
    /// Numbers of the requests that changed what is searched and whose answer has not been applied.
    searches: Vec<u64>,
}

impl ListSync {
    /// A new list is asked for: the number to put on the request.
    pub fn ask(&mut self) -> u64 {
        self.asked += 1;
        self.asked
    }

    /// The number of the latest request.
    pub fn asked(&self) -> u64 {
        self.asked
    }

    /// A new list is asked for because what is searched changed (a letter typed, another scope):
    /// the number to put on the request.
    pub fn ask_search(&mut self) -> u64 {
        let seq = self.ask();
        self.searches.push(seq);
        seq
    }

    /// A listing numbered `seq` is being applied. Returns whether it answers a change of what is
    /// searched, that is, whether it may choose the top match. The worker answers only the last of
    /// the requests that queue up, so a listing answers every search change asked up to its own
    /// number.
    pub fn picks(&mut self, seq: u64) -> bool {
        let before = self.searches.len();
        self.searches.retain(|asked| *asked > seq);
        self.searches.len() != before
    }

    /// A listing numbered `seq` is on screen. Returns whether it answers the latest request.
    pub fn arrived(&mut self, seq: u64) -> bool {
        self.shown = self.shown.max(seq);
        self.is_current()
    }

    /// Whether the list on screen answers the latest request.
    pub fn is_current(&self) -> bool {
        self.shown >= self.asked
    }

    /// A copy key was pressed. Returns the copy if it can be carried out now (the list is the
    /// latest); otherwise it is kept for [`ListSync::due`] and nothing is returned.
    pub fn copy_asked(&mut self, copy: ListCopy) -> Option<ListCopy> {
        if self.is_current() {
            self.pending = None;
            Some(copy)
        } else {
            self.pending = Some(copy);
            None
        }
    }

    /// The kept copy, if the list on screen is the latest one now.
    pub fn due(&mut self) -> Option<ListCopy> {
        if self.is_current() {
            self.pending.take()
        } else {
            None
        }
    }

    /// Forget the kept copy (the person moved on, see above).
    pub fn drop_pending(&mut self) {
        self.pending = None;
    }

    /// Everything is forgotten (the database was locked).
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// What happens to the selection when a new list arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterList {
    /// The selected entry is still listed, in this row: it stays the selection.
    Keep(usize),
    /// The first row becomes the selection, as if the person had pressed Down: the top match of
    /// a search, so that what Enter copies is what is highlighted, with no key pressed first.
    First,
    /// There is no selection.
    Nothing,
}

/// Whether a listing that is being applied may put the top match on the selection: it answers a
/// change of what is searched, something is typed, and no lock is on its way (a listing that was
/// in flight when the entry view was emptied for a lock must not choose a row again).
pub fn picks_top_match(answers_search: bool, closing: bool, query: &str) -> bool {
    answers_search && !closing && !query.trim().is_empty()
}

/// The rule for the selection when a list arrives.
///
/// - `selected_row`: where the selected entry is in the new list (`None`: there is no selection,
///   or it is not listed).
/// - `search_change`: the list answers a change of what is searched (see [`ListSync::picks`]) and
///   something is typed.
///
/// When the person changes what is searched, the top match is the selection, as if Down had been
/// pressed, so that what is highlighted is what Enter copies and no key has to come first. Who
/// chose the old selection does not matter: a search ranks the title matches first, so a later,
/// longer text can put another entry on top while the old selection is still listed lower down,
/// and a row clicked before the search is not what the person is looking for now. The one
/// exception is a selection that is already the first row: it stays (no new request for details).
/// In every other list (nothing typed, or a list that only refreshes after a save or a deletion)
/// the selection stays if it is listed, and otherwise there is none.
pub fn after_list(selected_row: Option<usize>, search_change: bool, rows: usize) -> AfterList {
    match selected_row {
        Some(0) => AfterList::Keep(0),
        Some(row) if !search_change => AfterList::Keep(row),
        _ if search_change && rows > 0 => AfterList::First,
        _ => AfterList::Nothing,
    }
}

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
    fn two_quick_clicks_on_one_entry_are_a_double_click_and_a_third_is_not() {
        let start = Instant::now();
        let after = |ms| start + Duration::from_millis(ms);
        let mut clicks = RowClicks::default();
        assert!(!clicks.click(id(1), start));
        assert!(clicks.click(id(1), after(500)));
        assert!(!clicks.click(id(1), after(600)));
        assert!(clicks.click(id(1), after(700)));
    }

    #[test]
    fn slow_clicks_and_clicks_on_two_entries_are_not_a_double_click() {
        let start = Instant::now();
        let after = |ms| start + Duration::from_millis(ms);
        let mut clicks = RowClicks::default();
        assert!(!clicks.click(id(1), start));
        assert!(!clicks.click(id(1), after(501)));
        assert!(!clicks.click(id(2), after(600)));
        assert!(!clicks.click(id(1), after(700)));
        assert!(clicks.click(id(1), after(800)));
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
    fn a_search_highlights_its_top_match_whoever_chose_the_old_selection() {
        // Typing: the selection is not in the new list (or there is none): the first row.
        assert_eq!(after_list(None, true, 3), AfterList::First);
        // An entry that is listed lower down does not stay (the old pick of a shorter text, or a
        // row clicked before the search): the new top match takes over ...
        assert_eq!(after_list(Some(2), true, 3), AfterList::First);
        // ... and the top match that is the selection already stays, with no new request.
        assert_eq!(after_list(Some(0), true, 3), AfterList::Keep(0));
        // Nothing found: nothing to highlight.
        assert_eq!(after_list(None, true, 0), AfterList::Nothing);
    }

    #[test]
    fn no_row_is_chosen_for_an_empty_query_or_while_a_lock_is_on_its_way() {
        assert!(picks_top_match(true, false, "gm"));
        assert!(!picks_top_match(true, false, "  "));
        assert!(!picks_top_match(false, false, "gm"));
        assert!(!picks_top_match(true, true, "gm"));
    }

    #[test]
    fn a_list_that_is_not_a_change_of_the_search_never_chooses_for_the_person() {
        // Nothing typed, or a refresh after a save or a deletion: the selection stays if it is
        // listed, and otherwise there is none, however many rows there are.
        assert_eq!(after_list(None, false, 3), AfterList::Nothing);
        assert_eq!(after_list(Some(2), false, 3), AfterList::Keep(2));
        assert_eq!(after_list(Some(0), false, 3), AfterList::Keep(0));
    }

    #[test]
    fn a_copy_key_acts_on_the_highlighted_row_and_never_falls_back_to_the_first_when_it_vanished() {
        let enter = ListCopy {
            field: Field::Password,
            first_if_none: true,
            had_row: false,
        };
        let chord = ListCopy {
            first_if_none: false,
            ..enter.clone()
        };
        // Whatever is highlighted when it runs is what it copies.
        assert_eq!(enter.target(Some(id(7))), CopyTarget::Selected(id(7)));
        assert_eq!(chord.target(Some(id(7))), CopyTarget::Selected(id(7)));
        // Enter with no row highlighted takes the first row; a chord does nothing.
        assert_eq!(enter.target(None), CopyTarget::FirstRow);
        assert_eq!(chord.target(None), CopyTarget::Nothing);
        // A row was highlighted when the key was pressed and none is now: nothing is copied.
        let had_row = ListCopy {
            had_row: true,
            ..enter
        };
        assert_eq!(had_row.target(None), CopyTarget::Nothing);
    }

    #[test]
    fn who_chose_the_selection_is_not_remembered_and_a_lost_one_is_gone() {
        let mut panel = Panel::default();
        panel.select(Some(id(3)));
        assert!(!panel.list_changed(true));
        assert_eq!(panel.selected(), Some(id(3)));
        assert!(panel.list_changed(false));
        assert_eq!(panel.selected(), None);
    }

    #[test]
    fn only_the_listings_that_answer_a_change_of_the_search_pick_the_top_match() {
        let mut sync = ListSync::default();
        sync.arrived(0);
        // The initial list and a plain refresh pick nothing.
        let refresh = sync.ask();
        assert!(!sync.picks(refresh));
        // Two letters typed, then a refresh (a save): the worker answers only the last request, and
        // that answer still stands for the letters typed before it.
        sync.ask_search();
        sync.ask_search();
        let refresh = sync.ask();
        assert!(sync.picks(refresh));
        // Used up: the next plain refresh picks nothing.
        let refresh = sync.ask();
        assert!(!sync.picks(refresh));
        // An answer to an older request leaves a newer search change waiting for its own.
        let first = sync.ask_search();
        let second = sync.ask_search();
        assert!(sync.picks(first));
        assert!(sync.picks(second));
        assert!(!sync.picks(second));
        // Locking forgets them.
        sync.ask_search();
        sync.reset();
        assert!(!sync.picks(5));
    }

    #[test]
    fn a_kept_copy_is_dropped_when_the_person_moves_on() {
        // The app calls `drop_pending` for each of these; what is pinned here is that the kept
        // copy is gone and that nothing stays that would run on a later listing.
        let mut sync = ListSync::default();
        sync.arrived(0);
        let seq = sync.ask_search();
        assert_eq!(sync.copy_asked(copy(Field::Password)), None);
        sync.drop_pending();
        assert!(sync.picks(seq));
        assert!(sync.arrived(seq));
        assert_eq!(sync.due(), None);
        // A copy pressed after that is kept again, as before.
        let seq = sync.ask_search();
        assert_eq!(sync.copy_asked(copy(Field::UserName)), None);
        assert!(sync.arrived(seq));
        assert_eq!(sync.due(), Some(copy(Field::UserName)));
    }

    fn copy(field: Field) -> ListCopy {
        ListCopy {
            field,
            first_if_none: true,
            had_row: false,
        }
    }

    #[test]
    fn a_copy_key_waits_for_the_listing_of_the_latest_request() {
        let mut sync = ListSync::default();
        // The list that opened the database is number 0 and nothing newer was asked.
        assert!(sync.arrived(0));
        assert_eq!(
            sync.copy_asked(copy(Field::Password)),
            Some(copy(Field::Password)),
            "nothing is on its way: at once"
        );
        // Three keystrokes: three requests, of which the worker may answer only the last.
        let (a, b, c) = (sync.ask(), sync.ask(), sync.ask());
        assert_eq!((a, b, c), (1, 2, 3));
        assert!(!sync.is_current());
        assert_eq!(sync.copy_asked(copy(Field::Password)), None);
        assert_eq!(sync.due(), None, "not before the latest listing");
        // An answer to an older request does not make the list current ...
        assert!(!sync.arrived(a));
        assert_eq!(sync.due(), None);
        // ... the one to the latest does, and the kept copy is handed out once.
        assert!(sync.arrived(c));
        assert_eq!(sync.due(), Some(copy(Field::Password)));
        assert_eq!(sync.due(), None);
    }

    #[test]
    fn requests_the_worker_merged_do_not_hold_the_copy_up() {
        let mut sync = ListSync::default();
        sync.arrived(0);
        sync.ask();
        sync.ask();
        let last = sync.ask();
        sync.copy_asked(copy(Field::UserName));
        // Only the last one was answered: it is enough.
        assert!(sync.arrived(last));
        assert_eq!(sync.due(), Some(copy(Field::UserName)));
    }

    #[test]
    fn only_the_last_copy_key_is_kept_and_typing_after_it_drops_it() {
        let mut sync = ListSync::default();
        sync.arrived(0);
        sync.ask_search();
        sync.copy_asked(copy(Field::Password));
        sync.copy_asked(copy(Field::UserName));
        // More typing after the key: the person moved on (the app drops the kept copy at every
        // edit of the search text), so the listing of the final text copies nothing.
        sync.drop_pending();
        let last = sync.ask_search();
        assert_eq!(sync.due(), None);
        assert!(sync.arrived(last));
        assert_eq!(sync.due(), None);
        // A key pressed after the last letter is kept for the listing of that text.
        let last = sync.ask_search();
        assert_eq!(sync.copy_asked(copy(Field::UserName)), None);
        assert!(sync.arrived(last));
        assert_eq!(sync.due(), Some(copy(Field::UserName)));
    }

    #[test]
    fn a_kept_copy_is_dropped_when_the_form_opens_or_the_database_locks() {
        let mut sync = ListSync::default();
        sync.arrived(0);
        let seq = sync.ask();
        sync.copy_asked(copy(Field::Password));
        sync.drop_pending();
        assert!(sync.arrived(seq));
        assert_eq!(sync.due(), None);

        sync.ask();
        sync.copy_asked(copy(Field::Password));
        sync.reset();
        assert!(sync.arrived(0));
        assert_eq!(sync.due(), None);
    }

    #[test]
    fn a_copy_pressed_when_the_list_is_current_replaces_one_that_was_kept() {
        let mut sync = ListSync::default();
        sync.arrived(0);
        let seq = sync.ask();
        sync.copy_asked(copy(Field::Password));
        sync.arrived(seq);
        // Not collected yet (the listing is being applied) and a new key comes in: the new one
        // runs, the old one is gone.
        assert_eq!(
            sync.copy_asked(copy(Field::UserName)),
            Some(copy(Field::UserName))
        );
        assert_eq!(sync.due(), None);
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
