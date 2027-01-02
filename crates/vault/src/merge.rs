//! Merging the file on disk into the database in memory.
//!
//! The file on disk and the vault in memory are two descendants of one database: the vault read
//! (or wrote) a file, was changed, and in the meantime somebody else (another Keedex, KeePassXC, a
//! sync client, another machine) wrote the file again. [`Vault::merge_bytes`] and
//! [`Vault::merge_from_file`] bring the two together without a write; a save does the same when it
//! finds that the file changed.
//!
//! The rules are those of `keepass::Database::merge` (`kdbx::merge`): KeePass's "synchronize".
//!
//! * An entry on both sides: the version with the newer modification time is the entry now, the
//!   other side's current version is filed in its history if it differs, the two histories are
//!   united and the database's history limits applied. The unit is the entry, not the field:
//!   when both sides changed an entry (even different fields), one side's changes are in the
//!   history, not in the entry, and the entry is listed in [`MergeSummary::conflicts`].
//!
//!   **What survives of the version that lost.** The merge that files it does not trim it: the
//!   older versions are trimmed to make room, and when the limit leaves none (a size limit that
//!   the version alone exceeds, or several versions that lost) the history is over the limit
//!   after that merge. So the loser is in the history of the merged database right after the
//!   merge, and in the next file written, **for every history limit except 0** (with a limit of
//!   0 versions there is no room for any version, and it is not kept). That holds for a
//!   conflict and for an ordinary reload alike (see below). From then on the history limit
//!   applies to it like to any version: the next ordinary edit of the entry, or a later merge
//!   (here or in another program that has the file), trims the history to the limit and may
//!   remove it. A history that is over the limits when a merge adds nothing to it has them
//!   applied too, so that the two sides of a merge end with the same history.
//!
//!   **The times decide who wins; the base decides only how the loser is treated.** The vault
//!   remembers the state of every entry (its contents and expiry, not times, place or history) in
//!   the file it last read or wrote: the version both sides started from. At a merge, an entry
//!   whose state in memory is still the base's is *unchanged here*, and one whose state in the
//!   file is the base's is *unchanged in the file*. The entry is always the version with the
//!   newer modification time (with equal times and different contents the one in memory stays),
//!   whatever the base says. When the loser's side did not change the entry since the base and
//!   the winner is strictly newer, that is the ordinary case of another program having edited
//!   it: no conflict is reported, the event is an update, and the loser's version is put in the
//!   history (unless the winner's history holds it already) **and protected from this merge's
//!   trimming exactly like a conflict's loser** (when the winner's history holds it as some
//!   version, that version is the one protected: the union of the histories must not push the
//!   contents out): it may be a version that the winner never saw (a stale device that edited
//!   an older version several times, later than this vault's edit), and a version that nobody
//!   has seen must not be trimmed on the spot. Only with a history limit of 0 is it not kept,
//!   so a clean reload then leaves no version over the limit and nothing to save. With another
//!   limit a reload of a file that was edited more than the limit times may leave a version
//!   over the limit in memory.
//!
//!   **A version that this vault filed must reach a file.** The vault's version that lost (a
//!   conflict's or an ordinary reload's) is in memory only: the file the vault merged does not
//!   have it. Such a version is *owed to the file*: the vault is **not clean** after the merge
//!   (a clean vault is not saved when the app quits, and the version would be gone), every
//!   later merge protects it from trimming too (a second change of the file before the save
//!   must not take it out), and the owed state ends when a save of this vault has written a
//!   file whose history holds it (read back from the saved bytes), or when the version is not
//!   in the history any more (an ordinary edit of the entry applied the limit: then the user's
//!   own action trimmed it, as documented). A save that fails leaves it owed; locking the
//!   vault drops it with everything else. The save writes it, once: the file then holds a
//!   version over the limit, which the next ordinary edit of the entry, or a merge in another
//!   program that has the file, trims to the limit like any version (so a version can still
//!   leave the file later, when other writers' histories meet in the limit: **accepted**; for
//!   instance a stale device with at least as many later edits of the entry as the limit allows
//!   versions trims it when it saves). **A shell is told:** [`MergeSummary::owed_versions`] is
//!   the number of such versions after a merge and [`Vault::has_versions_owed_to_the_file`]
//!   says it at any time; the shell should save at once and must not offer to discard. A save
//!   that verifies has written every version that memory holds, so as a rule the entry's
//!   history in the re-read file has as many different versions as the vault's, and then every
//!   owed version of the entry is settled by it; where it has fewer (versions that differed only
//!   in characters a file cannot hold), only the ones the file holds are. Every other
//!   difference is a conflict, as above: both sides
//!   changed the entry; or the side that has the newer version did not change it and the other
//!   did, which is what a **file that is older than what the vault last read** looks like (a
//!   stale device, a restored backup, a sync conflict resolved the wrong way round) as well as a
//!   real edit made on a device whose clock is behind: the newer version stays, and the older
//!   one is only filed (and reported) if the history does not hold it already, so such a file
//!   cannot roll back an entry the vault has. An entry that is not in the base (added here and
//!   by the file, or a vault with no base) is a conflict when the versions differ. An entry
//!   edited and then put back to what the base had is unchanged. The base is built when the
//!   vault is opened, and set to the file's state by a merge, and to the state of the bytes by
//!   a save (the bytes are read back to verify them, which gives it). It is not kept as a second
//!   copy of the database: one digest per entry.
//!
//!   **A reload can replace what this vault had, with no conflict reported**, when this vault
//!   had not changed the entry and the file's version is newer: a stale device whose edit of an
//!   older version is dated later than this vault's version replaces it (the password goes back
//!   to the stale device's), and the version that was replaced is in the history (except with a
//!   limit of 0) and owed to the file (see above). That is what every KeePass merge does; the
//!   times decide.
//!
//! * An object on one side only stays, unless the other side's records of deletions hold it with
//!   a deletion time not earlier than its last change or move (**a tie goes to the deletion**).
//!   Deletions are decided by the times alone, in both directions: what the vault knows of the
//!   base plays no part, so an older deletion (say a stale device's) does not delete an entry
//!   that was edited or moved after it.
//!   A group is deleted only when nothing is left in it; a group that a surviving object needs
//!   comes back. When both sides deleted something, the earlier deletion time is kept.
//! * The newer move decides where an object is; a move that would make a cycle is undone. What is
//!   new from the file comes after what is in memory; **the order of what both have is memory's
//!   (reordering is not merged)**. An entry that was added to a group the other side recycled
//!   lands in the bin with it.
//! * Times have a resolution of one second, and the clocks of two machines may disagree: a
//!   change that was really earlier can win, and then the loser is in the history. With equal
//!   times and different content the version in memory stays and the one on disk is filed.
//!   **A time that is later than 24 hours from now is not believed, on either side** (the
//!   modification and location times of the current entries and groups, deletion records, the
//!   times of the settings, custom icons), and **no time is ever rewritten by a merge**. In
//!   every comparison an implausible time counts as older than every plausible one (like an
//!   unknown time), and two implausible times are equal (the version in memory stays, the
//!   file's is filed). So a real edit beats a version dated in the year 3000 in both
//!   directions, whichever side holds it, and the far-future version is the loser, in the
//!   history, protected like any loser. A deletion is never believed against an entry, or an
//!   entry against a deletion, when either time is implausible: the entry stays. Every
//!   implausible time of the file, of those a merge compares, that the vault does not hold just
//!   so is counted in [`MergeSummary::implausible_times`] (whether or not the comparison went
//!   against it); a file re-saved by another program without a change merges as nothing,
//!   whatever its dates are. The times of history versions are not compared.
//!
//!   **Two devices must not write for ever because of a time that one does not believe.** A
//!   device whose clock is a day or more ahead and one whose clock is right each keep their own
//!   version of an entry (the right one never believes the far one's time), and each would find
//!   the other's file different from its own. The vault is therefore not made dirty by an entry
//!   whose current version in the file has an implausible time while the file's history holds
//!   this vault's current version and every version this vault has of it: the file lacks
//!   nothing the vault has of that entry. (An entry that the vault changed since, or has a
//!   version of that the file's history lacks, still makes it dirty.) The warning stays in the
//!   summary on every merge. **Consequences, accepted and not to be changed:** a version dated
//!   in the future that later becomes plausible wins over the edits made in between (they are
//!   in the history); a device whose clock is far ahead has its edits distrusted by the others
//!   until the date passes; and a third device with a normal clock that last read an older
//!   version keeps that older version as the entry against the version it does not believe
//!   (the believable newer edit is in the history of the file, not the entry) and writes it
//!   back with its next save, the newer versions in its history.
//! * A move bumps the modification time of an entry (as in KeePassXC). A move on one side later
//!   than an edit on the other therefore wins the entry by time, and the edit is filed in the
//!   history as the loser of a conflict (the side that edited did change the entry); a move that
//!   is older than the edit leaves the edit the entry, in the place the move gave it.
//! * **Versions of an entry's history that one side trimmed by hand come back** when the other
//!   side still has them (histories are united), and a clean vault is then dirty after a reload.
//! * Where the database's own settings are concerned: the name, the description and the default
//!   user name, the recycle bin and the entry templates group each follow their own time. The
//!   settings that have no time of their own, which are the **history limits, the memory
//!   protection, the maintenance history days, the master key change recommendation and
//!   requirement, and the colour**, follow the time of the settings (`SettingsChanged`): the
//!   file's are taken when that is newer, and also when it is equal or unknown if the vault was
//!   clean before the merge (it then ends up as the file is); a vault with changes of its own
//!   keeps its own then. **A time that is known beats one that is not**: when the vault's time
//!   is known and the file's is not, the vault's settings stay; when only the file's is known,
//!   the file's are taken. Custom data is merged by key and its time.
//! * **The master key is never taken from the file** (the credentials stay the vault's own). The
//!   **key derivation settings, the cipher, the inner cipher and the compression of the file are
//!   adopted after a successful merge, always**, because this vault has no way to change them
//!   itself and the file was opened within the vault's own limits for the key derivation: saving
//!   after a merge writes them as the other program set them. **That includes a weaker setting**
//!   (fewer rounds, less memory, no compression, another cipher) chosen by another program that
//!   has the key: it is kept, there is no floor and no "the stronger one wins", and
//!   [`Vault::set_credentials`] does not change the key derivation either (it re-keys with the
//!   settings the file has). [`MergeSummary::protection_adopted`] tells a shell when the file's
//!   settings differed from the vault's, so that it can say so. (If the vault gets a way to
//!   change them, that must be decided again.)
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

use std::collections::HashSet;
use std::fmt;

use chrono::NaiveDateTime;
use kdbx::{MergeEventTarget, MergeEventType};

use crate::error::{Error, Result};
use crate::ids::EntryId;
use crate::save::Fingerprint;
use crate::vault::Vault;

/// What merging the file on disk into the vault changed. Counts and ids only: nothing secret, in
/// `Debug` too.
///
/// An entry whose two versions differ is a *conflict* unless it is an ordinary reload: the newer
/// version is the entry, the other one is filed in its history and stays there (see the module
/// documentation), and its id is in [`MergeSummary::conflicts`] so that a shell can show it. It is
/// an ordinary reload, which is no conflict, when the side that has the older version did not
/// change the entry since the version both started from; the older version is filed and protected
/// then too (except with a history limit of 0). A file older than what the vault last read cannot
/// roll an entry back: the newer version stays.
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
    /// The entries whose versions differed and are not an ordinary reload (see above), in the
    /// order they were found.
    pub conflicts: Vec<EntryId>,
    /// Changes to the database's own settings (name, description, default user name, colour,
    /// history limits and the other settings that go with the time of the settings, recycle bin,
    /// custom data) and to custom icons.
    pub settings_changed: usize,
    /// How many times of the file lay more than 24 hours in the future and were not trusted (they
    /// count as older than every real time in every comparison, and are never rewritten): a clock
    /// that is wrong, or a file that was made to win every comparison. Every such time, of those
    /// a merge compares, that the vault does not hold just so is counted, whether or not the
    /// comparison went against it. Not a change.
    pub implausible_times: usize,
    /// How many versions of this vault's own are in memory only after this merge, waiting for a
    /// save: the versions that lost against the file's (this merge's, and those of earlier
    /// merges that no save has written since) and that the file lacks. **A shell should save at
    /// once when this is not 0, and must not offer to discard**: the vault is not clean, and
    /// quitting without the save loses those versions (see [`Vault::has_versions_owed_to_the_file`]).
    /// Counted in [`MergeSummary::is_empty`]. Not a change that is counted.
    pub owed_versions: usize,
    /// How many of the `owed_versions` are versions of entries that are in `conflicts`: a shell
    /// that names the conflicts already tells about them, and reports only the difference
    /// (`owed_versions - owed_in_conflicts`) as versions of its own that were filed besides.
    pub owed_in_conflicts: usize,
    /// The key derivation, the cipher or the compression of the file on disk were not what the
    /// vault had, and the vault now has the file's (see the module documentation). Another
    /// program changed them; a weaker setting is kept too. Not a change that is counted.
    pub protection_adopted: bool,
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

    /// Whether the merge found nothing to tell: no change counted, no conflict, no time that was
    /// not trusted, no version of the vault's own owed to the file and no setting of the key
    /// derivation or cipher taken over (the file's bytes differed, its content did not, and the
    /// vault has nothing that the file lacks). Warnings are not counted.
    pub fn is_empty(&self) -> bool {
        self.changes() == 0
            && self.conflicts.is_empty()
            && self.implausible_times == 0
            && self.owed_versions == 0
            && !self.protection_adopted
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
            implausible_times: log.implausible_times,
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
            .field("protection_adopted", &self.protection_adopted)
            .field("implausible_times", &self.implausible_times)
            .field("owed_versions", &self.owed_versions)
            .field("owed_in_conflicts", &self.owed_in_conflicts)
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
    ///   merged database: in particular when a version of the vault's own was filed in a history
    ///   (it lost against the file's) and is not in `current`'s histories. A dirty vault stays
    ///   dirty.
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
        let fingerprint = Fingerprint::of(current);
        if self.save.fingerprint.as_ref() == Some(&fingerprint) {
            return Ok(None);
        }
        let summary = self.merge_changed(current, fingerprint)?;
        Ok(Some(summary))
    }

    /// What the last save, [`Vault::merge_bytes`] or [`Vault::merge_from_file`] merged from the
    /// file on disk: `None` if the last of them found nothing to merge (or none was made). Set
    /// even when the save then failed after the merge (the merge stays in memory), cleared at
    /// the start of the next one.
    pub fn last_merge(&self) -> Option<&MergeSummary> {
        self.save.last_merge.as_ref()
    }

    /// Whether this vault holds versions of its own that no file has: a merge filed them (they
    /// lost against the file's version) and no save has written them since. The vault is not
    /// clean then, so it has to be saved, and **a shell must not offer to discard** its changes
    /// without saying that those versions go with them. `false` for a vault that was not merged
    /// with a changed file, and after the save that wrote them (or an ordinary edit of the entry
    /// that trimmed them). See [`MergeSummary::owed_versions`].
    pub fn has_versions_owed_to_the_file(&self) -> bool {
        self.save.owed.count_in(self.db()) > 0
    }

    /// Merge a waiting copy of this database (see `waiting.rs`) into memory, and say whether that
    /// changed anything. The copy is not the vault's file: what the vault knows of its file (the
    /// fingerprint, the credentials, the base, the last merge) stays, and so do the key
    /// derivation, cipher and compression, which another program may have made stronger in the
    /// file since the copy was made. A refused merge changes nothing.
    pub(crate) fn merge_copy(&mut self, copy: &kdbx::Database) -> Result<bool> {
        if copy.root().id() != self.db().root().id() {
            return Err(Error::NotTheSameDatabase);
        }
        let mut merged = self.db().clone();
        let options = kdbx::MergeOptions::default().protected_versions(self.save.owed.protected());
        let log = kdbx::merge(&mut merged, copy, &options)?;
        // refused when something could not be put where it belongs
        MergeSummary::from_log(&log)?;
        if merged.max_group_depth() > self.options.max_group_depth as usize {
            return Err(Error::TooDeeplyNested {
                limit: self.options.max_group_depth,
            });
        }
        let changed = merged != *self.db();
        if changed {
            let mut owed = self.save.owed.clone();
            owed.add_filed(self.db(), &merged);
            self.save.owed = owed;
            *self.db_mut() = merged;
        }
        Ok(changed)
    }

    /// Merge `current`, which is not the file the vault knows, into the database. `fingerprint`
    /// is that of `current`.
    pub(crate) fn merge_changed(
        &mut self,
        current: &[u8],
        fingerprint: Fingerprint,
    ) -> Result<MergeSummary> {
        let limits = self.options.clone();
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
        // What the vault holds as it was when it read or wrote the file, and what the file holds
        // as it was. The times decide the winner; these decide only how the loser is treated (an
        // entry that the loser's side did not change, to a strictly newer winner, is no conflict).
        let options = kdbx::MergeOptions::default()
            .prefer_source_settings_on_tie(!was_dirty)
            .unchanged_in_destination(self.save.base.unchanged_in(self.db()))
            .unchanged_in_source(self.save.base.unchanged_in(&disk))
            .protected_versions(self.save.owed.protected());
        let log = kdbx::merge(&mut merged, &disk, &options)?;
        let mut summary = MergeSummary::from_log(&log)?;
        // the key derivation, the cipher and the compression are the file's; the key is ours
        summary.protection_adopted = !kdbx::same_protection(&merged.config, &disk.config);
        merged.config = disk.config.clone();
        if merged.max_group_depth() > self.options.max_group_depth as usize {
            return Err(Error::TooDeeplyNested {
                limit: self.options.max_group_depth,
            });
        }
        let changed = merged != *self.db();

        // The versions that this vault filed and that no file has held yet: they are only in
        // memory, so the vault is not clean until a save has written them (and every merge until
        // then does not trim them, see `MergeOptions::protected_versions`).
        let owed = self
            .save
            .owed
            .after_merge(&log.filed_destination_versions, &merged, &disk);

        // Is there something in memory that the file lacks? Then the vault is dirty: merging what
        // we have into the file would change the file. Merging `merged` into a copy of the file
        // changes nothing at all exactly when the file holds everything that `merged` has. If it
        // does change something, that may only be the tidying that every merge does (references,
        // limits), so the copy is compared with the file merged into itself before it is called
        // a change; that costs a merge more, which the usual case (a file that has it all)
        // does not need.
        //
        // An entry whose current version in the file has an implausible time, and whose history
        // holds this vault's current version and every version this vault has of it, is left out
        // of the comparison: the file has everything the vault has of it, and the vault does not
        // believe the file's time, so a merge of the vault into the file would put the vault's
        // version over the file's, and the other writer's merge would put its own back: for as
        // long as the clock is off, the two would write on every exchange.
        let needs_save = was_dirty || !owed.is_empty() || {
            let options = kdbx::MergeOptions::default()
                .ignore_entry_contents(covered_by_implausible(&merged, &disk));
            let mut probe = disk.clone();
            kdbx::merge(&mut probe, &merged, &options).is_err()
                || probe != disk && {
                    let mut settled = disk.clone();
                    kdbx::merge(&mut settled, &disk, &options).is_err() || probe != settled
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
        self.save.fingerprint = Some(fingerprint);
        self.save.base = crate::save::BaseDigests::of(&disk);
        summary.owed_versions = owed.count_in(self.db());
        let conflicts: Vec<_> = summary.conflicts.iter().map(|id| id.to_kdbx()).collect();
        summary.owed_in_conflicts = owed.count_in_entries(self.db(), &conflicts);
        self.save.owed = owed;
        self.save.file_credentials = Some(resolved);
        self.save.last_merge = Some(summary.clone());
        Ok(summary)
    }
}

/// Whether a merge lets a record of deletion at `deleted` remove the entry `uuid` that was last
/// changed or moved at `touched`. The rule is the one of `kdbx::merge`, which keeps it to
/// itself, so it is asked: two throwaway databases, one with the entry and one with the record.
pub(crate) fn deletion_is_accepted(
    uuid: uuid::Uuid,
    deleted: Option<NaiveDateTime>,
    touched: NaiveDateTime,
) -> bool {
    let id = kdbx::db::EntryId::from_uuid(uuid);
    let mut ours = kdbx::new_database("Probe");
    let mut theirs = ours.clone();
    theirs.deleted_objects.insert(uuid, deleted);
    match ours.root_mut().add_entry_with_id(id) {
        Ok(mut entry) => {
            entry.times.last_modification = Some(touched);
            entry.times.location_changed = None;
        }
        Err(_) => return false,
    }
    kdbx::merge(&mut ours, &theirs, &kdbx::MergeOptions::default()).is_ok()
        && ours.entry(id).is_none()
}

/// The entries whose current version in `disk` has an implausible modification time (the file
/// is not believed about it), while the file's history holds this vault's current version of
/// them and every version the vault has of them in its history is in the file's history or is
/// the file's current version: nothing that the file lacks is written for them by this vault.
fn covered_by_implausible(
    merged: &kdbx::Database,
    disk: &kdbx::Database,
) -> HashSet<kdbx::db::EntryId> {
    let suspects = disk.implausible_entries();
    if suspects.is_empty() {
        return suspects;
    }
    let ours = merged.entry_versions(&suspects);
    let theirs = disk.entry_versions(&suspects);
    suspects
        .into_iter()
        .filter(|id| {
            let (Some(ours), Some(theirs)) = (ours.get(id), theirs.get(id)) else {
                return false;
            };
            theirs.history.contains(&ours.current)
                && ours
                    .history
                    .iter()
                    .all(|version| theirs.history.contains(version) || *version == theirs.current)
        })
        .collect()
}
