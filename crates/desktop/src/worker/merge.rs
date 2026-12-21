//! What the worker tells the shell about a merge of the file on disk into the open vault, and the
//! words for it.
//!
//! The vault merges a file that another program changed, on a save and when the file is looked
//! at (see `edit.rs` and `Session::handle`): nothing is asked of the person, who is only told what
//! happened. The notice carries counts and the ids of entries that are listed on the screen anyway:
//! no title, no field, nothing secret.

use vault::{EntryId, MergeSummary};

/// What a merge changed, as far as the person is told. Several merges (a save that was repeated
/// because the file changed again, merges that nobody has looked at yet) are added up with
/// [`MergeNotice::absorb`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeNotice {
    /// Entries that were only in the file.
    pub added: usize,
    /// Entries that another program changed and this vault had not (a conflict is not counted
    /// here).
    pub updated: usize,
    pub deleted: usize,
    pub moved: usize,
    /// Groups that were added, changed, moved or deleted.
    pub groups: usize,
    /// The database's own settings that changed.
    pub settings: usize,
    /// The entries that were changed here and in the other program, each once however many merges
    /// found it so (a save that was repeated finds the same one again). The newer version was
    /// kept and the other is in the entry's history, unless the database keeps no history
    /// ([`MergeNotice::no_history`]).
    pub conflict_ids: Vec<EntryId>,
    /// Those of them that are in the list "All entries" (so that "Show" can find them there): not
    /// the ones in the recycle bin.
    pub conflicts_listed: Vec<EntryId>,
    /// The database keeps no history (its limit is 0 versions or 0 bytes): the version that lost
    /// a conflict was not kept anywhere.
    pub no_history: bool,
    /// Times in the file that lay more than a day in the future and were not believed.
    pub implausible_times: usize,
    /// The file's key derivation, cipher or compression were taken over.
    pub protection_adopted: bool,
}

impl MergeNotice {
    /// What the vault's summary says, with `is_listed` telling which entries are in the list "All
    /// entries" and `no_history` whether the database keeps no history. `None` for a merge that
    /// found nothing to tell.
    pub fn from_summary(
        summary: &MergeSummary,
        is_listed: impl Fn(EntryId) -> bool,
        no_history: bool,
    ) -> Option<Self> {
        if summary.is_empty() {
            return None;
        }
        let mut conflict_ids: Vec<EntryId> = Vec::new();
        for id in &summary.conflicts {
            if !conflict_ids.contains(id) {
                conflict_ids.push(*id);
            }
        }
        let conflicts = conflict_ids.len();
        let notice = Self {
            added: summary.entries_added,
            // Every conflict is one event, counted as updated (the file won) or kept (this
            // vault's version stayed): what is left is what another program changed alone.
            updated: (summary.entries_updated + summary.entries_kept).saturating_sub(conflicts),
            deleted: summary.entries_deleted,
            moved: summary.entries_moved,
            groups: summary.groups_added
                + summary.groups_updated
                + summary.groups_deleted
                + summary.groups_moved,
            settings: summary.settings_changed,
            conflicts_listed: conflict_ids
                .iter()
                .copied()
                .filter(|id| is_listed(*id))
                .collect(),
            conflict_ids,
            no_history,
            implausible_times: summary.implausible_times,
            protection_adopted: summary.protection_adopted,
        };
        Some(notice)
    }

    /// How many entries were changed here and in the other program (each counted once).
    pub fn conflicts(&self) -> usize {
        self.conflict_ids.len()
    }

    /// Add what `other` says to this notice.
    pub fn absorb(&mut self, other: MergeNotice) {
        self.added += other.added;
        self.updated += other.updated;
        self.deleted += other.deleted;
        self.moved += other.moved;
        self.groups += other.groups;
        self.settings += other.settings;
        for id in other.conflict_ids {
            if !self.conflict_ids.contains(&id) {
                self.conflict_ids.push(id);
            }
        }
        for id in other.conflicts_listed {
            if !self.conflicts_listed.contains(&id) {
                self.conflicts_listed.push(id);
            }
        }
        self.no_history |= other.no_history;
        self.implausible_times += other.implausible_times;
        self.protection_adopted |= other.protection_adopted;
    }

    /// Whether the person needs to be told something that stays (a banner), not only that the
    /// list changed.
    pub fn needs_banner(&self) -> bool {
        self.conflicts() > 0 || self.implausible_times > 0
    }

    /// The line of a toast: what came from the other program, without the conflicts (they have
    /// their own banner). `None` when there is nothing of that kind to say.
    pub fn toast(&self) -> Option<String> {
        let entries = |n: usize| if n == 1 { "entry" } else { "entries" };
        let mut parts = Vec::new();
        for (count, what) in [
            (self.updated, "updated"),
            (self.added, "added"),
            (self.deleted, "deleted"),
            (self.moved, "moved"),
        ] {
            if count > 0 {
                parts.push(format!("{count} {} {what}", entries(count)));
            }
        }
        if self.groups > 0 {
            parts.push(format!(
                "{} {} changed",
                self.groups,
                if self.groups == 1 { "group" } else { "groups" }
            ));
        }
        if self.settings > 0 {
            parts.push("database settings changed".to_owned());
        }
        if self.protection_adopted {
            parts.push("encryption settings changed".to_owned());
        }
        if parts.is_empty() {
            return None;
        }
        Some(format!(
            "Merged changes from another program: {}",
            parts.join(", ")
        ))
    }

    /// The line that the unlock screen says after an automatic lock whose save merged a file that
    /// another program changed: only when entries were changed in both places (the person is
    /// told what was decided for them, which they would otherwise never know). No title, no field.
    pub fn lock_note(&self) -> Option<String> {
        let n = self.conflicts();
        if n == 0 {
            return None;
        }
        let subject = if n == 1 {
            "1 entry was".to_owned()
        } else {
            format!("{n} entries were")
        };
        let history = match (self.no_history, n) {
            (true, 1) => "the other was not kept, because this database keeps no history",
            (true, _) => "the others were not kept, because this database keeps no history",
            (false, 1) => "the other is in its history",
            (false, _) => "the other is in each entry’s history",
        };
        Some(format!(
            "Changes from another program were merged before locking; {subject} changed in both \
             places. The newer version was kept; {history}."
        ))
    }

    /// The text of the notice banner (conflicts, and times that were not believed), if there is
    /// one.
    pub fn banner(&self) -> Option<String> {
        let mut text = String::new();
        let n = self.conflicts();
        if n > 0 {
            let subject = if n == 1 {
                "1 entry was".to_owned()
            } else {
                format!("{n} entries were")
            };
            text.push_str(&format!(
                "{subject} changed here and in another program. The newer version was kept; "
            ));
            if self.no_history {
                // Nothing keeps the version that lost: do not say that something does.
                text.push_str(&format!(
                    "{} not kept, because this database keeps no history.",
                    if n == 1 {
                        "the other was"
                    } else {
                        "the others were"
                    }
                ));
            } else if n == 1 {
                text.push_str("the other is in its history.");
            } else {
                text.push_str("the other is in each entry’s history.");
            }
        }
        if self.implausible_times > 0 {
            if !text.is_empty() {
                text.push(' ');
            }
            text.push_str("Some changes in the file are dated in the future and were not trusted.");
        }
        (!text.is_empty()).then_some(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice() -> MergeNotice {
        MergeNotice::default()
    }

    fn id(n: u8) -> EntryId {
        EntryId::from_uuid(uuid::Uuid::from_bytes([n; 16]))
    }

    fn with_conflicts(n: u8) -> MergeNotice {
        let mut notice = notice();
        notice.conflict_ids = (1..=n).map(id).collect();
        notice
    }

    #[test]
    fn the_toast_counts_what_came_from_the_other_program() {
        let mut n = notice();
        n.updated = 3;
        n.added = 1;
        assert_eq!(
            n.toast().as_deref(),
            Some("Merged changes from another program: 3 entries updated, 1 entry added")
        );
        n.updated = 1;
        n.added = 2;
        n.deleted = 2;
        n.moved = 1;
        n.groups = 2;
        assert_eq!(
            n.toast().as_deref(),
            Some(
                "Merged changes from another program: 1 entry updated, 2 entries added, \
                 2 entries deleted, 1 entry moved, 2 groups changed"
            )
        );
        // Conflicts alone have no toast: they have a banner.
        let conflicts = with_conflicts(2);
        assert_eq!(conflicts.toast(), None);
        assert!(conflicts.needs_banner());
        assert!(!n.needs_banner());
    }

    #[test]
    fn the_banner_names_the_conflicts_and_the_times_that_were_not_believed() {
        let mut n = notice();
        assert_eq!(n.banner(), None);
        n = with_conflicts(1);
        assert_eq!(
            n.banner().as_deref(),
            Some(
                "1 entry was changed here and in another program. The newer version was kept; \
                 the other is in its history."
            )
        );
        n = with_conflicts(2);
        assert_eq!(
            n.banner().as_deref(),
            Some(
                "2 entries were changed here and in another program. The newer version was \
                 kept; the other is in each entry’s history."
            )
        );
        n.implausible_times = 1;
        assert!(
            n.banner().unwrap().ends_with(
                "Some changes in the file are dated in the future and were not trusted."
            )
        );
        n.conflict_ids.clear();
        assert_eq!(
            n.banner().as_deref(),
            Some("Some changes in the file are dated in the future and were not trusted.")
        );
    }

    #[test]
    fn the_lock_note_counts_conflicts_and_names_nothing() {
        assert_eq!(with_conflicts(0).lock_note(), None);
        let mut only_times = with_conflicts(0);
        only_times.implausible_times = 1;
        assert_eq!(only_times.lock_note(), None);
        assert_eq!(
            with_conflicts(1).lock_note().as_deref(),
            Some(
                "Changes from another program were merged before locking; 1 entry was changed \
                 in both places. The newer version was kept; the other is in its history."
            )
        );
        let mut two = with_conflicts(2);
        assert_eq!(
            two.lock_note().as_deref(),
            Some(
                "Changes from another program were merged before locking; 2 entries were \
                 changed in both places. The newer version was kept; the other is in each \
                 entry’s history."
            )
        );
        two.no_history = true;
        assert!(
            two.lock_note()
                .unwrap()
                .ends_with("the others were not kept, because this database keeps no history.")
        );
    }

    #[test]
    fn a_database_without_history_does_not_say_that_the_other_version_is_in_it() {
        let mut one = with_conflicts(1);
        one.no_history = true;
        let text = one.banner().unwrap();
        assert!(!text.contains("in its history"), "{text}");
        assert_eq!(
            text,
            "1 entry was changed here and in another program. The newer version was kept; the \
             other was not kept, because this database keeps no history."
        );
        let mut two = with_conflicts(2);
        two.no_history = true;
        assert_eq!(
            two.banner().unwrap(),
            "2 entries were changed here and in another program. The newer version was kept; \
             the others were not kept, because this database keeps no history."
        );
    }

    #[test]
    fn notices_add_up_and_a_conflict_is_counted_once_however_often_it_was_found() {
        let mut first = with_conflicts(1);
        first.conflicts_listed = vec![id(1)];
        first.updated = 1;
        let mut second = first.clone();
        second.implausible_times = 2;
        first.absorb(second);
        // The same entry found by two merges (a save that was repeated): one conflict, listed
        // once, and the banner says "1 entry", not "2 entries".
        assert_eq!(first.conflicts(), 1);
        assert_eq!(first.updated, 2);
        assert_eq!(first.conflicts_listed, vec![id(1)]);
        assert_eq!(first.implausible_times, 2);
        assert!(first.banner().unwrap().starts_with("1 entry was changed"));
        // Another entry in a later merge adds one; one that is not listed (in the bin) counts
        // too, and is not offered to "Show".
        let mut third = with_conflicts(0);
        third.conflict_ids = vec![id(1), id(2)];
        third.conflicts_listed = vec![id(1)];
        third.no_history = true;
        first.absorb(third);
        assert_eq!(first.conflicts(), 2);
        assert_eq!(first.conflicts_listed, vec![id(1)]);
        assert!(first.no_history);
    }

    #[test]
    fn the_summary_counts_distinct_entries_and_knows_which_are_listed() {
        let mut summary = MergeSummary::default();
        summary.entries_updated = 2;
        summary.entries_kept = 1;
        summary.conflicts = vec![id(1), id(2), id(1)];
        let notice = MergeNotice::from_summary(&summary, |e| e == id(1), false).unwrap();
        assert_eq!(notice.conflicts(), 2);
        assert_eq!(notice.conflicts_listed, vec![id(1)]);
        assert_eq!(notice.updated, 1);
        assert!(!notice.no_history);
        let notice = MergeNotice::from_summary(&summary, |_| true, true).unwrap();
        assert!(notice.no_history);
    }
}
