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
    /// Entries that were changed here and in the other program. The newer version was kept and
    /// the other is in the entry's history.
    pub conflicts: usize,
    /// Those of them that are in the list "All entries" (so that "Show" can find them there): not
    /// the ones in the recycle bin.
    pub conflicts_listed: Vec<EntryId>,
    /// Times in the file that lay more than a day in the future and were not believed.
    pub implausible_times: usize,
    /// The file's key derivation, cipher or compression were taken over.
    pub protection_adopted: bool,
}

impl MergeNotice {
    /// What the vault's summary says, with `is_listed` telling which entries are in the list "All
    /// entries". `None` for a merge that found nothing to tell.
    pub fn from_summary(
        summary: &MergeSummary,
        is_listed: impl Fn(EntryId) -> bool,
    ) -> Option<Self> {
        if summary.is_empty() {
            return None;
        }
        let conflicts = summary.conflicts.len();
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
            conflicts,
            conflicts_listed: summary
                .conflicts
                .iter()
                .copied()
                .filter(|id| is_listed(*id))
                .collect(),
            implausible_times: summary.implausible_times,
            protection_adopted: summary.protection_adopted,
        };
        Some(notice)
    }

    /// Add what `other` says to this notice.
    pub fn absorb(&mut self, other: MergeNotice) {
        self.added += other.added;
        self.updated += other.updated;
        self.deleted += other.deleted;
        self.moved += other.moved;
        self.groups += other.groups;
        self.settings += other.settings;
        self.conflicts += other.conflicts;
        for id in other.conflicts_listed {
            if !self.conflicts_listed.contains(&id) {
                self.conflicts_listed.push(id);
            }
        }
        self.implausible_times += other.implausible_times;
        self.protection_adopted |= other.protection_adopted;
    }

    /// Whether the person needs to be told something that stays (a banner), not only that the
    /// list changed.
    pub fn needs_banner(&self) -> bool {
        self.conflicts > 0 || self.implausible_times > 0
    }

    /// The line of a toast: what came from the other program, without the conflicts (they have
    /// their own banner). `None` when there is nothing of that kind to say.
    pub fn toast(&self) -> Option<String> {
        let entries = |n: usize| if n == 1 { "entry" } else { "entries" };
        let mut parts = Vec::new();
        if self.updated > 0 {
            parts.push(format!(
                "{} {} updated",
                self.updated,
                entries(self.updated)
            ));
        }
        if self.added > 0 {
            parts.push(format!("{} added", self.added));
        }
        if self.deleted > 0 {
            parts.push(format!("{} deleted", self.deleted));
        }
        if self.moved > 0 {
            parts.push(format!("{} moved", self.moved));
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

    /// The text of the notice banner (conflicts, and times that were not believed), if there is
    /// one.
    pub fn banner(&self) -> Option<String> {
        let mut text = String::new();
        match self.conflicts {
            0 => {}
            1 => text.push_str(
                "1 entry was changed here and in another program. The newer version was kept; \
                 the other is in its history.",
            ),
            n => text.push_str(&format!(
                "{n} entries were changed here and in another program. The newer version was \
                 kept; the other is in each entry’s history."
            )),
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

    #[test]
    fn the_toast_counts_what_came_from_the_other_program() {
        let mut n = notice();
        n.updated = 3;
        n.added = 1;
        assert_eq!(
            n.toast().as_deref(),
            Some("Merged changes from another program: 3 entries updated, 1 added")
        );
        n.updated = 1;
        n.deleted = 2;
        n.moved = 1;
        n.groups = 2;
        assert_eq!(
            n.toast().as_deref(),
            Some(
                "Merged changes from another program: 1 entry updated, 1 added, 2 deleted, \
                 1 moved, 2 groups changed"
            )
        );
        // Conflicts alone have no toast: they have a banner.
        let mut conflicts = notice();
        conflicts.conflicts = 2;
        assert_eq!(conflicts.toast(), None);
        assert!(conflicts.needs_banner());
        assert!(!n.needs_banner());
    }

    #[test]
    fn the_banner_names_the_conflicts_and_the_times_that_were_not_believed() {
        let mut n = notice();
        assert_eq!(n.banner(), None);
        n.conflicts = 1;
        assert_eq!(
            n.banner().as_deref(),
            Some(
                "1 entry was changed here and in another program. The newer version was kept; \
                 the other is in its history."
            )
        );
        n.conflicts = 2;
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
        n.conflicts = 0;
        assert_eq!(
            n.banner().as_deref(),
            Some("Some changes in the file are dated in the future and were not trusted.")
        );
    }

    #[test]
    fn notices_add_up_and_a_conflict_is_listed_once() {
        let id = EntryId::from_uuid(uuid::Uuid::from_bytes([3; 16]));
        let mut first = notice();
        first.conflicts = 1;
        first.conflicts_listed = vec![id];
        first.updated = 1;
        let mut second = first.clone();
        second.implausible_times = 2;
        first.absorb(second);
        assert_eq!(first.conflicts, 2);
        assert_eq!(first.updated, 2);
        assert_eq!(first.conflicts_listed, vec![id]);
        assert_eq!(first.implausible_times, 2);
    }
}
