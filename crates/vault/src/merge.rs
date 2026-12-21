//! Merging the file on disk into the database in memory.
//!
//! The file on disk and the vault in memory are two descendants of one database: the vault read
//! (or wrote) a file, was changed, and in the meantime somebody else (another Keedex, KeePassXC, a
//! sync client, another machine) wrote the file again. [`Vault::merge_bytes`] and
//! [`Vault::merge_from_file`] bring the two together without a write; a save does the same when it
//! finds that the file changed ([`SaveOptions::merge`](crate::SaveOptions::merge)).
//!
//! The rules are those of `keepass::Database::merge` (`kdbx::merge`): KeePass's "synchronize".
//!
//! * An entry on both sides: the version with the newer modification time is the entry now, the
//!   other side's current version is filed in its history if it differs, the two histories are
//!   united and the database's history limits applied. The unit is the entry, not the field:
//!   when both sides changed an entry (even different fields), one side's changes are in the
//!   history, not in the entry, and the entry is listed in [`MergeSummary::conflicts`].
//!   **The version that lost is never removed by the limits of this merge**: the older versions
//!   are trimmed to make room, and when the limit leaves none (a limit of 0 versions, or a size
//!   limit that the version alone exceeds) the history stays one version over the limit until the
//!   next ordinary edit of that entry applies the limits, as for any version. So the file that a
//!   merging save writes has the loser of every conflict in the history. (A later merge applies
//!   the limits as ever: a history is a window of the newest versions, and a side that picks the
//!   file up cannot tell which version was a loser once the merge is over.)
//!
//!   **A conflict that is none.** Without a common ancestor a version of the other side that the
//!   winner's history no longer holds looks like a loser, though it may be only a stale read of
//!   an entry that was edited more often than the limit since (with a limit of 0 versions: any
//!   entry that the other side edited, because its history holds nothing). The merge then lists
//!   the entry as a conflict and keeps that old version in the history, one over the limit, until
//!   the next ordinary edit. That costs a version of history, never data.
//! * An object on one side only stays, unless the other side's records of deletions hold it with
//!   a deletion time not earlier than its last change or move (**a tie goes to the deletion**).
//!   A group is deleted only when nothing is left in it; a group that a surviving object needs
//!   comes back. When both sides deleted something, the earlier deletion time is kept.
//! * The newer move decides where an object is; a move that would make a cycle is undone. What is
//!   new from the file comes after what is in memory; **the order of what both have is memory's
//!   (reordering is not merged)**. An entry that was added to a group the other side recycled
//!   lands in the bin with it.
//! * Times have a resolution of one second, and the clocks of two machines may disagree: a
//!   change that was really earlier can win, and then the loser is in the history. With equal
//!   times and different content the version in memory stays and the one on disk is filed. **A
//!   time of the file that is later than 24 hours from now is taken as now** (and counted in
//!   [`MergeSummary::clamped_times`]): a file cannot win every comparison for ever by a date in
//!   the year 3000.
//! * A move bumps the modification time of an entry (as in KeePassXC): a move on one side later
//!   than an edit on the other puts the edit in the history, not in the entry.
//! * **Versions of an entry's history that one side trimmed by hand come back** when the other
//!   side still has them (histories are united), and a clean vault is then dirty after a reload.
//! * Where the database's own settings are concerned: the name, the description and the default
//!   user name, the recycle bin and the entry templates group each follow their own time. The
//!   settings that have no time of their own, which are the **history limits, the memory
//!   protection, the maintenance history days, the master key change recommendation and
//!   requirement, and the colour**, follow the time of the settings (`SettingsChanged`): the
//!   file's are taken when that is newer, and also when it is equal or unknown if the vault was
//!   clean before the merge (it then ends up as the file is); a vault with changes of its own
//!   keeps its own then. Custom data is merged by key and its time.
//! * **The master key is never taken from the file** (the credentials stay the vault's own). The
//!   **key derivation settings, the cipher, the inner cipher and the compression of the file are
//!   adopted after a successful merge, always**, because this vault has no way to change them
//!   itself and the file was opened within the vault's own limits for the key derivation: saving
//!   after a merge writes them as the other program set them. (If the vault gets a way to change
//!   them, that must be decided again.)
//! * A file that cannot be opened with the credentials the vault last read or wrote it with, nor
//!   with its current credentials (somebody else changed the master key) is refused
//!   ([`Error::DiskKeyChanged`]).
//!
//! A merge into memory is made on a copy and swapped in on success, so a refused merge changes
//! nothing. A merge whose result is nested deeper than the vault's
//! [`OpenOptions::max_group_depth`](crate::OpenOptions) is refused
//! ([`Error::TooDeeplyNested`]) for the same reason: it could not be saved. (The limit on the
//! size of the decompressed database is only found by the save, which then refuses as always.)
//!
//! A clean vault whose file changed ends up with what a fresh open of the file gives, apart from
//! what a merge tidies on the way: the order of the entries and groups that memory has (see
//! above), history versions that memory still had, and the references between attachments,
//! custom icons and their users.

use std::fmt;

use kdbx::{MergeEventTarget, MergeEventType};

use crate::error::{Error, Result};
use crate::ids::EntryId;
use crate::save::Fingerprint;
use crate::vault::Vault;

/// What merging the file on disk into the vault changed. Counts and ids only: nothing secret, in
/// `Debug` too.
///
/// An entry that both sides had changed is a *conflict*: the newer version is the entry, the other
/// one is filed in its history and stays there (see the module documentation), and its id is in
/// [`MergeSummary::conflicts`] so that a shell can show it.
#[derive(Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MergeSummary {
    /// Entries that were only in the file on disk and are in the vault now.
    pub entries_added: usize,
    /// Entries whose current version is now the file's (including the conflicts that the file's
    /// version won) or whose history grew.
    pub entries_updated: usize,
    /// Conflicts where the vault's version stayed and the file's was filed in the history.
    pub entries_kept: usize,
    /// Entries deleted because the file records their deletion.
    pub entries_deleted: usize,
    /// Entries that moved to another group because the file moved them later.
    pub entries_moved: usize,
    pub groups_added: usize,
    pub groups_updated: usize,
    pub groups_deleted: usize,
    pub groups_moved: usize,
    /// The entries that both sides had changed (see above), in the order they were found.
    pub conflicts: Vec<EntryId>,
    /// Changes to the database's own settings (name, description, default user name, colour,
    /// history limits and the other settings that go with the time of the settings, recycle bin,
    /// custom data) and to custom icons.
    pub settings_changed: usize,
    /// How many times of the file were later than 24 hours from now and were taken as now: a
    /// clock that is wrong, or a file that was made to win every comparison. Not a change.
    pub clamped_times: usize,
    /// How many things the merge noted that it did not stop for (two versions of an entry or a
    /// group changed in the same second, histories with versions without a time, a move that
    /// would have put a group inside itself, ...). Not a change.
    pub warnings: usize,
}

impl MergeSummary {
    /// The number of changes, counting each entry and each group once per kind of change.
    pub fn changes(&self) -> usize {
        self.entries_added
            + self.entries_updated
            + self.entries_kept
            + self.entries_deleted
            + self.entries_moved
            + self.groups_added
            + self.groups_updated
            + self.groups_deleted
            + self.groups_moved
            + self.settings_changed
    }

    /// Whether the file had nothing that the vault did not have (its bytes differed, its content
    /// did not).
    pub fn is_empty(&self) -> bool {
        self.changes() == 0 && self.conflicts.is_empty() && self.clamped_times == 0
    }

    /// What a merge did, or [`Error::MergeFailed`] when it could not put something where it
    /// belongs (an entry or group whose place is not there): nothing may be lost for want of a
    /// place, so the merge is refused.
    fn from_log(log: &kdbx::MergeLog) -> Result<Self> {
        if !log.unplaced.is_empty() {
            return Err(Error::MergeFailed(format!(
                "{} entr{} or group{} could not be put where the file has them",
                log.unplaced.len(),
                if log.unplaced.len() == 1 { "y" } else { "ies" },
                if log.unplaced.len() == 1 { "" } else { "s" },
            )));
        }
        let mut summary = MergeSummary {
            clamped_times: log.clamped_times,
            warnings: log.warnings.len(),
            ..MergeSummary::default()
        };
        for event in &log.events {
            match (&event.target, &event.event_type) {
                (MergeEventTarget::Entry(id), kind) => {
                    let id = EntryId::from_kdbx(*id);
                    match kind {
                        MergeEventType::Created => summary.entries_added += 1,
                        MergeEventType::Deleted => summary.entries_deleted += 1,
                        MergeEventType::LocationUpdated => summary.entries_moved += 1,
                        MergeEventType::Conflict { kept_destination } => {
                            if *kept_destination {
                                summary.entries_kept += 1;
                            } else {
                                summary.entries_updated += 1;
                            }
                            summary.conflicts.push(id);
                        }
                        _ => summary.entries_updated += 1,
                    }
                }
                (MergeEventTarget::Group(_), kind) => match kind {
                    MergeEventType::Created => summary.groups_added += 1,
                    MergeEventType::Deleted => summary.groups_deleted += 1,
                    MergeEventType::LocationUpdated => summary.groups_moved += 1,
                    _ => summary.groups_updated += 1,
                },
                (MergeEventTarget::Icon(_) | MergeEventTarget::Meta(_), _) => {
                    summary.settings_changed += 1;
                }
                // the records of deleted objects are bookkeeping, not something to show
                (MergeEventTarget::DeletedObject(_), _) => {}
                _ => summary.settings_changed += 1,
            }
        }
        Ok(summary)
    }
}

impl fmt::Debug for MergeSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MergeSummary")
            .field("entries_added", &self.entries_added)
            .field("entries_updated", &self.entries_updated)
            .field("entries_kept", &self.entries_kept)
            .field("entries_deleted", &self.entries_deleted)
            .field("entries_moved", &self.entries_moved)
            .field("groups_added", &self.groups_added)
            .field("groups_updated", &self.groups_updated)
            .field("groups_deleted", &self.groups_deleted)
            .field("groups_moved", &self.groups_moved)
            .field("conflicts", &self.conflicts)
            .field("settings_changed", &self.settings_changed)
            .field("clamped_times", &self.clamped_times)
            .field("warnings", &self.warnings)
            .finish()
    }
}

impl Vault {
    /// Merge a stored copy of this vault's database into memory, without any file system: for a
    /// shell that has no path (a mobile document provider), and the core of
    /// [`Vault::merge_from_file`]. `current` is the bytes of the stored file as they are now.
    ///
    /// * Bytes equal to the file this vault read or wrote last: nothing to do, `Ok(None)`.
    /// * Otherwise they are opened with the credentials the vault last read or wrote the file with
    ///   (not the ones it may have been given since by [`Vault::set_credentials`], which are tried
    ///   second; a vault that has no file yet uses its own), and merged into a copy of the database (see the module
    ///   documentation for the rules); on success the copy replaces the database, and the vault
    ///   remembers `current` as the file it knows, so that the next save does not merge it
    ///   again. The result says what changed; [`MergeSummary::is_empty`] if nothing did.
    ///
    ///   A vault that was clean stays clean when memory then holds nothing that `current` lacks
    ///   (the usual case: somebody saved more); otherwise it is dirty, and the next save writes the
    ///   merged database. A dirty vault stays dirty.
    ///
    /// Errors, with the vault unchanged: [`Error::DiskKeyChanged`] when `current` cannot be opened
    /// with either (somebody changed the master key elsewhere); [`Error::TooDeeplyNested`] when
    /// the merged groups would be nested deeper than the vault's limit; [`Error::DiskFile`]
    /// when it cannot be read as a database (damaged, too large, ...), with the reason inside;
    /// [`Error::NotTheSameDatabase`] when it is another database; [`Error::MergeFailed`].
    ///
    /// The master key of the vault is never taken from `current`; the key derivation, cipher and
    /// compression are (see the module documentation).
    ///
    /// [`Vault::last_merge`] is cleared at the start, so also after an error.
    pub fn merge_bytes(&mut self, current: &[u8]) -> Result<Option<MergeSummary>> {
        self.save.last_merge = None;
        if self.save.fingerprint == Some(Fingerprint::of(current)) {
            return Ok(None);
        }
        let summary = self.merge_changed(current)?;
        Ok(Some(summary))
    }

    /// What the last save, [`Vault::merge_bytes`] or [`Vault::merge_from_file`] merged from the
    /// file on disk: `None` if the last of them found nothing to merge (or none was made). Set
    /// even when the save then failed after the merge (the merge stays in memory), cleared at
    /// the start of the next one.
    pub fn last_merge(&self) -> Option<&MergeSummary> {
        self.save.last_merge.as_ref()
    }

    /// Merge `current`, which is not the file the vault knows, into the database.
    pub(crate) fn merge_changed(&mut self, current: &[u8]) -> Result<MergeSummary> {
        let limits = (&self.options).into();
        let file_credentials = self
            .save
            .file_credentials
            .clone()
            .unwrap_or_else(|| self.credentials.clone());
        // The credentials the file was read with first; if somebody else changed the key to what
        // this vault has been given since (the same new key on both sides), those open it too.
        let opened = match kdbx::open_resolved_with_limits(current, &file_credentials, &limits) {
            Err(kdbx::Error::WrongCredentials)
                if !file_credentials.is_same_as(&self.credentials) =>
            {
                kdbx::open_resolved_with_limits(current, &self.credentials, &limits)
            }
            other => other,
        };
        let (disk, resolved) = opened.map_err(|error| match error {
            kdbx::Error::WrongCredentials => Error::DiskKeyChanged,
            other => Error::DiskFile {
                reason: Box::new(other.into()),
            },
        })?;
        if disk.root().id() != self.db().root().id() {
            return Err(Error::NotTheSameDatabase);
        }

        // On a copy: a refused merge changes nothing. A vault without changes of its own takes
        // the file's settings that have no time of their own also on equal times.
        let was_dirty = self.is_dirty();
        let mut merged = self.db().clone();
        let log = kdbx::merge(&mut merged, &disk, !was_dirty)?;
        let summary = MergeSummary::from_log(&log)?;
        // the key derivation, the cipher and the compression are the file's; the key is ours
        merged.config = disk.config.clone();
        if merged.max_group_depth() > self.options.max_group_depth as usize {
            return Err(Error::TooDeeplyNested {
                limit: self.options.max_group_depth,
            });
        }
        let changed = merged != *self.db();

        // Is there something in memory that the file lacks? Then the vault is dirty: merging what
        // we have into the file would change the file. Merging `merged` into a copy of the file
        // changes nothing at all exactly when the file holds everything that `merged` has. If it
        // does change something, that may only be the tidying that every merge does (references,
        // limits), so the copy is compared with the file merged into itself before it is called
        // a change; that costs a merge more, which the usual case (a file that has it all)
        // does not need.
        let needs_save = was_dirty || {
            let mut probe = disk.clone();
            kdbx::merge(&mut probe, &merged, false).is_err()
                || probe != disk && {
                    let mut settled = disk.clone();
                    kdbx::merge(&mut settled, &disk, false).is_err() || probe != settled
                }
        };

        if changed {
            *self.db_mut() = merged;
        } else if needs_save && !was_dirty {
            let _ = self.db_mut();
        }
        if !needs_save {
            self.mark_saved(self.change_count());
        }
        self.save.fingerprint = Some(Fingerprint::of(current));
        self.save.ours = false;
        self.save.file_credentials = Some(resolved);
        self.save.last_merge = Some(summary.clone());
        Ok(summary)
    }
}
