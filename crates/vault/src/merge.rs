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
//!   history, not in the entry, and the entry is listed in [`MergeSummary::conflicts`]. With a
//!   history limit of 0 versions nothing is filed, and the list of conflicts is the only trace.
//! * An object on one side only stays, unless the other side's records of deletions hold it with a
//!   deletion time not earlier than its last change or move. A group is deleted only when nothing
//!   is left in it.
//! * The newer move decides where an object is; a move that would make a cycle is undone. What is
//!   new from the file comes after what is in memory.
//! * Times have a resolution of one second, and the clocks of two machines may disagree: a
//!   change that was really earlier can win, and then the loser is in the history (unless the
//!   limit is 0). With equal times and different content the version in memory stays and the one
//!   on disk is filed.
//! * Never merged: the master key, the key derivation and the cipher of the database. A file
//!   that cannot be opened with the credentials the vault last read or wrote it with is refused
//!   ([`Error::DiskKeyChanged`]).
//!
//! A merge into memory is made on a copy and swapped in on success, so a refused merge changes
//! nothing.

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
/// one is filed in its history (see the module documentation of `save.rs`), and its id is in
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
    /// recycle bin, custom data) and to custom icons.
    pub settings_changed: usize,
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
        self.changes() == 0 && self.conflicts.is_empty()
    }

    fn from_log(log: &kdbx::MergeLog) -> Self {
        let mut summary = MergeSummary::default();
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
        summary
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
    ///   (not the ones it may have been given since by [`Vault::set_credentials`]; a vault that has
    ///   no file yet uses its own), and merged into a copy of the database (see the module
    ///   documentation for the rules); on success the copy replaces the database, and the vault
    ///   remembers `current` as the file it knows, so that the next save does not merge it
    ///   again. The result says what changed; [`MergeSummary::is_empty`] if nothing did.
    ///
    ///   A vault that was clean stays clean when memory then holds nothing that `current` lacks
    ///   (the usual case: somebody saved more); otherwise it is dirty, and the next save writes the
    ///   merged database. A dirty vault stays dirty.
    ///
    /// Errors, with the vault unchanged: [`Error::DiskKeyChanged`] when `current` cannot be opened
    /// with those credentials (somebody changed the master key elsewhere); [`Error::DiskFile`]
    /// when it cannot be read as a database (damaged, too large, ...), with the reason inside;
    /// [`Error::NotTheSameDatabase`] when it is another database; [`Error::MergeFailed`].
    ///
    /// The master key, key derivation and cipher of the vault are never taken from `current`.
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
        let credentials = self
            .save
            .file_credentials
            .clone()
            .unwrap_or_else(|| self.credentials.clone());
        let (disk, resolved) =
            kdbx::open_resolved_with_limits(current, &credentials, &(&self.options).into())
                .map_err(|error| match error {
                    kdbx::Error::WrongCredentials => Error::DiskKeyChanged,
                    other => Error::DiskFile {
                        reason: Box::new(other.into()),
                    },
                })?;
        if disk.root().id() != self.db().root().id() {
            return Err(Error::NotTheSameDatabase);
        }

        // on a copy: a refused merge changes nothing
        let mut merged = self.db().clone();
        let log = kdbx::merge(&mut merged, &disk)?;
        let summary = MergeSummary::from_log(&log);
        let changed = merged != *self.db();

        // Is there something in memory that the file lacks? Then the vault is dirty: merging
        // what we have into the file changes the file.
        let was_dirty = self.is_dirty();
        let needs_save = was_dirty || {
            // Merging a database always tidies it a little (references, limits), so what merging
            // memory into the file would change is compared with the file merged into itself.
            let mut probe = disk.clone();
            let mut settled = disk.clone();
            kdbx::merge(&mut probe, &merged).is_err()
                || kdbx::merge(&mut settled, &disk).is_err()
                || probe != settled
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
