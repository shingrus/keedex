//! Safe saving, and changing the credentials a database is saved with.
//!
//! There are two layers.
//!
//! **The core** works on bytes and knows no file: [`Vault::prepare_save`] judges whether the
//! stored file changed since the vault read or wrote it, serialises, and verifies;
//! [`Vault::commit_saved`] records that the shell stored exactly those bytes. A shell with no
//! path and no rename (a mobile document provider, an iOS coordinated write) drives these two.
//!
//! **The file driver** ([`Vault::save`] and its relatives) does the same on a path, and adds
//! locking and an atomic replace. The whole save runs inside an advisory lock (below), and goes
//! like this:
//!
//! 1. Resolve the target: a symlink is followed, so the file it points to is written and the
//!    link stays a link. Take the lock (below) on the resolved target.
//! 2. **Inspect**: look at the file once (it must be a regular file: its type is checked before
//!    it is opened, so a FIFO cannot block the save) and fingerprint it (SHA-256 and length, not
//!    the modification time). The vault's own file is read into memory for the judging; any
//!    other file (a save as onto an existing file) is only streamed through the hash.
//! 3. **Judge**: a file that is not the one this vault read or wrote last is **merged** into the
//!    database (see below) and the save goes on with the result, as if that file had been the
//!    one the vault knew. Only if the caller turned merging off ([`SaveOptions::merge`]) does it
//!    stop with [`Error::FileChanged`]; [`Vault::save_overwriting`] discards what is on disk.
//!    The merge is handed the very bytes that were judged, so the file that is merged is the file
//!    that step 6 compares with. A file that changes AGAIN during the save is not merged
//!    again: step 6 gives [`Error::FileChanged`] (the merge that was made stays in memory, and
//!    the next save merges the newer file).
//! 4. **Serialise** and **verify**: parse the bytes again with the vault's own credentials and
//!    options and compare the shape (groups, entries, history versions, attachments). A file
//!    that cannot be reopened never reaches the disk ([`Error::SaveVerification`]). This costs one
//!    more key derivation, so a save takes about twice as long as [`Vault::to_bytes`] alone.
//! 5. **Write the temporary file** `.keedex-<16 hex>-<16 hex>.tmp` (a hash of the target's file
//!    name, then random; created exclusively and owner-only, never through an existing link),
//!    `write_all`, sync (`sync_all`, and a plain `fsync` where that is refused). On macOS it is
//!    in the system's replacement directory for the target (same volume, removed after the
//!    save); elsewhere, and if that fails, in the target's directory.
//! 6. **Re-inspect** the target: it must still be what was judged.
//! 7. **Commit**: rename the temporary file over the target, then fsync the directory (unix).
//!
//! Only after step 7 does the vault count as saved (not dirty, new fingerprint, new path), and
//! the lock is released after that bookkeeping. Whatever fails before step 7 completes, the file
//! under the real name is the old complete file, and the temporary file is removed.
//!
//! **No copy of the replaced file is kept.** After step 7 it is gone: a save makes no backup.
//! Whoever overwrites a version that somebody else wrote ([`Vault::save_overwriting`],
//! [`Vault::save_as_overwriting`]) loses it. A save that merges it first keeps what the merge
//! rules keep (below), in the new file.
//!
//! # Nothing is left behind
//!
//! Every file Keedex writes besides the database is temporary, and nobody is told about it:
//! either the database is not updated yet, or no other file is left. After a save that wrote the
//! file ([`SaveOutcome::Saved`]), still under the lock, what earlier saves left beside it is
//! removed, silently and as far as it can be: temporary files older than a day, this database's
//! beside it and half-written waiting copies in the own folder (see `leftovers.rs`). A crash in
//! the middle of a save leaves such a temporary file until then.
//!
//! What cannot be saved where it belongs waits in Keedex's own folder ([`Vault::keep_waiting_copy`],
//! in `waiting.rs`) and is taken into the database when it is opened again. A save whose file the
//! filesystem could not sync at all does not delete the copies that were taken in, and a save
//! that finds nothing to write syncs the file before it deletes them.
//!
//! # The lock
//!
//! A save is a read-judge-write sequence; without a lock two programs that both judge the file
//! unchanged both write, and the second silently destroys the first one's work. So the whole
//! save runs while holding an exclusive advisory lock (`File::try_lock`: `flock` on unix,
//! `LockFileEx` on Windows) on a file in Keedex's own folder ([`SaveOptions::own_folder`]):
//! `locks/<2 hex>.lock`, one of 64 slots, chosen by a hash of the resolved path of the target.
//! The names tell nothing about the databases. Two databases may share a slot: they only wait
//! for each other. A thread never holds two of these locks (a shared slot would deadlock it).
//! The files are empty, owner-only and **never deleted**: deleting a lock file races with
//! whoever is about to lock it. A lock file name that is a symbolic link is refused. A second
//! saver waits for the lock (retrying every 10 to 100 ms, up to [`SaveOptions::lock_timeout`],
//! then [`Error::Busy`]), then finds a changed file and merges it.
//!
//! The lock belongs to the open file, and the operating system drops it when the process dies,
//! however it dies: **a stale lock cannot exist**, and a lock file that is left over from a crash
//! means nothing.
//!
//! **A save goes on without the lock** when there is no own folder (a shell that gives none), when
//! the folder or the lock file cannot be made or opened (a read-only home, a full disk, a file of
//! another user: the own folder has nothing to do with the database, and refusing would make a
//! database that cannot be saved), and on a filesystem without locks (`File::try_lock` answers
//! `Unsupported`).
//!
//! **What the lock protects against.** Other Keedex processes of the same user on the same
//! machine: two of them cannot both judge and replace the same file. It does nothing against a
//! program that does not take this lock (KeePassXC, a sync client, a Keedex up to 0.0.8, which
//! locks a file beside the database), another user of the machine (each has a folder of their
//! own), another machine that shares the folder (a NAS, NFS, a cloud-synced folder), or a saver
//! that goes on without the lock: against those the only protection is the re-inspection of the
//! file just before the rename. That leaves a short window, between the re-inspection and the
//! rename, in which two savers can both succeed; the later one wins, and the earlier saver's
//! version is lost.
//!
//! # Merging a changed file
//!
//! The file on disk and the vault in memory are two descendants of one database. Merging them is
//! KeePass's "synchronize"; the rules are in the documentation of [`MergeSummary`] and in the
//! module `merge.rs`, and in short:
//!
//! * **The unit is the entry, not the field.** An entry that both sides changed (even different
//!   fields) keeps the version with the newer modification time; the other version is filed in
//!   its history, and the entry is in [`MergeSummary::conflicts`]. **The version that lost stays
//!   in the history of the merged database and of the next file written, for every history
//!   limit except 0**: that merge does not trim it (older versions are trimmed to make room, and
//!   with a size limit it alone exceeds, or several versions that lost, the history is over the
//!   limit after it). From then on the history limit applies to it like to any version: the next
//!   edit of the entry or a later merge may remove it. The vault also remembers the state of every entry in the file
//!   it read or wrote last (the base). **The times always decide which version is the entry; the
//!   base decides only how the loser is treated.** When the loser's side did not change the entry
//!   since the base and the winner is strictly newer (another program edited it, the vault only
//!   reloads), there is no conflict reported, but the loser is filed and protected the same way
//!   (it may be a version that the winner never saw, say a stale device's several later edits
//!   of an older version); with a history limit of 0 it is not kept. **A
//!   file that is older than what the vault last read cannot roll an entry back**: the newer
//!   version stays, and the older is filed (and reported) only if the history does not hold it.
//! * **Times have a resolution of one second, and clocks differ.** An edit made a second apart on
//!   two machines, or on a machine whose clock is wrong, can make the earlier change win. The
//!   other one is then in the history (see above). With equal times and different content, the
//!   vault's version stays and the file's is filed. A time more than 24 hours in the future, on
//!   either side, is not believed and never rewritten: it counts as older than every real time,
//!   so a real edit beats a version dated in the year 3000 in both directions, and a deletion is
//!   never believed against an entry (or the entry against it) when either time is implausible
//!   ([`MergeSummary::implausible_times`] counts the file's).
//! * A move bumps the modification time of an entry (as in KeePassXC): a move later than an edit
//!   on the other side wins by time and puts the edit in the history (a conflict); a move older
//!   than the edit leaves the edit the entry, in the place the move gave it.
//! * Objects only one side has stay, unless the other side's records of deletions say they were
//!   deleted after their last change or move (a tie goes to the deletion): by the times alone,
//!   in both directions, so a stale device's older deletion does not delete an edited entry.
//!   Groups go only when empty.
//! * **The master key is never merged** (the credentials stay the vault's own), but the **key
//!   derivation, the cipher and the compression of the file are adopted**, always: this vault
//!   has no way to change them, so the other program's choice stands. The settings without a
//!   time of their own (history limits, memory protection, maintenance days, master key change
//!   recommendation and requirement, colour) follow the time of the settings, and the file's
//!   are also taken on equal times if the vault had no changes of its own (a known time beats an
//!   unknown one: the vault's known time against the file's unknown keeps the vault's). A
//!   weaker key derivation, cipher or compression that another program with the key chose is
//!   adopted like any other, there is no floor ([`MergeSummary::protection_adopted`] says it
//!   happened; the CLI prints a line). The file is opened
//!   with the credentials the vault last read or wrote it with (which survive
//!   [`Vault::set_credentials`]), or else with its current ones; if neither opens it, somebody
//!   changed the master key elsewhere and the save is refused with [`Error::DiskKeyChanged`],
//!   nothing changed.
//! * Everything is merged into a copy and swapped in on success: a refused merge changes nothing,
//!   not even the dirty flag (except that [`Vault::last_merge`] is cleared). After a merge the
//!   vault remembers the merged file's bytes as the file it knows, so the next save does not
//!   merge the same file again. A save that fails after the merge (the disk is read-only, the file
//!   changed again) leaves the merge in memory; the next save merges what is newer.
//! * What is not carried over from objects that come from the file: only what the format layer
//!   (`keepass`) keeps, which is also what a plain open and save keeps. XML elements it does not
//!   know are dropped on every save, merge or not; custom data, custom fields and the order of
//!   fields and attachments survive.
//!
//! The consequences of these rules in short: a tie goes to the deletion; when both sides deleted
//! something, the earlier deletion time is kept; history versions that one side trimmed by hand
//! come back from the other (so a clean vault can be dirty after a reload); the order of what
//! both sides have is memory's (reordering is not merged); an entry added to a group the other
//! side recycled lands in the bin with it; edits of the same second keep the version in memory;
//! a move or recycle later than an edit on the other side wins, and the edit is in the history
//! as a conflict; an edit made on a device whose clock is behind loses to a newer-dated version
//! and is in the history; a deletion dated after an edit it never saw removes the entry; a stale
//! device's later edit replaces a version it never saw, which is then in the history (no
//! conflict is reported when this vault had not changed the entry); a version dated in the
//! future that later becomes plausible wins over the edits made in between (they are in the
//! history); a device whose clock is far ahead has its edits distrusted by the others until the
//! date passes; a third device with a normal clock that last read an older version keeps it as
//! the entry against a far-future version it does not believe (the newer believable edit is in
//! the history, not the entry) and writes it back with its next save; a version that was owed
//! and written is in the file once, and a later writer whose own history fills the limit trims
//! it like any version; a version this vault filed (it lost against the file's) is owed to the
//! file and the vault is not clean until a save has written it ([`MergeSummary::owed_versions`],
//! [`Vault::has_versions_owed_to_the_file`]: a shell saves at once and does not offer to discard).
//!
//! [`Vault::merge_from_file`] and [`Vault::merge_bytes`] merge without writing, for a shell that
//! reloads when the window gets the focus or has no file system.
//!
//! # Known limitations
//!
//! * A file reachable under two names by a hard link, or by another spelling of its path on a
//!   file system that ignores case, can be locked per name, so two savers using different names
//!   do not exclude each other; only the re-inspection protects them. A copy that waits for one
//!   name is not found under the other.
//! * Two users of one computer no longer share a lock (the folder is per user).
//! * Versions up to 0.0.8 lock another file, so they and this version do not exclude each other.
//! * The file that a save replaces is gone: there is no backup to go back to.
//! * Where the filesystem refuses a full flush (which some network and FAT volumes do on macOS),
//!   a plain `fsync` is made instead. Only where that is refused too does the save go on
//!   unsynced: the file is renamed into place all the same, so a power loss shortly after can
//!   lose the save, or leave a damaged file with no copy of the previous one. Waiting copies
//!   that were taken in are kept then.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, Metadata, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kdbx::Credentials;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::merge::MergeSummary;
use crate::options::OpenOptions;
use crate::vault::Vault;

/// The name of Keedex's own folder in the platform's config folder (see
/// [`SaveOptions::own_folder`]): the same for every shell, so that they lock each other out and
/// see the same waiting copies.
pub const OWN_FOLDER_NAME: &str = "Keedex";

/// The number of lock files in the own folder.
const LOCK_SLOTS: u8 = 64;

/// What a save did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SaveOutcome {
    /// The database was written to disk.
    Saved,
    /// Nothing was written: the vault has no unsaved changes (and, for [`Vault::save`], the
    /// file on disk is the one it read or wrote last).
    NothingToSave,
}

/// How the vault saves. Settable with [`Vault::set_save_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SaveOptions {
    /// How long a save waits for another program that holds the lock on the database (see the
    /// module documentation) before giving up with [`Error::Busy`]. Default 30 seconds. A zero
    /// duration tries once and does not wait.
    pub lock_timeout: Duration,
    /// What a save does when the file on disk is not the one this vault read or wrote last:
    /// `true` (the default) merges the file into the database and goes on saving the result (see
    /// the module documentation and [`Vault::last_merge`]); `false` stops with
    /// [`Error::FileChanged`] and writes nothing, as before there was a merge.
    /// [`Vault::save_overwriting`] discards what is on disk whatever this says.
    pub merge: bool,
    /// Keedex's own folder ([`OWN_FOLDER_NAME`] in the platform's config folder), given by the
    /// shell: the locks and the waiting copies are in it. `None` (the default, for a shell
    /// without such a folder): a save takes no lock, so that the re-inspection of the file just
    /// before it is replaced is the only protection, and no copy can be kept
    /// ([`Vault::keep_waiting_copy`]).
    pub own_folder: Option<PathBuf>,
}

impl Default for SaveOptions {
    fn default() -> Self {
        Self {
            lock_timeout: Duration::from_secs(30),
            merge: true,
            own_folder: None,
        }
    }
}

impl SaveOptions {
    /// Set [`SaveOptions::lock_timeout`].
    #[must_use]
    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    /// Set [`SaveOptions::merge`].
    #[must_use]
    pub fn with_merge(mut self, merge: bool) -> Self {
        self.merge = merge;
        self
    }

    /// Set [`SaveOptions::own_folder`].
    #[must_use]
    pub fn with_own_folder(mut self, folder: Option<PathBuf>) -> Self {
        self.own_folder = folder;
        self
    }
}

/// What protects the database, without the secrets themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CredentialsSummary {
    pub has_password: bool,
    pub has_key_file: bool,
}

/// The bytes of a database ready to be stored, made by [`Vault::prepare_save`] or
/// [`Vault::prepare_save_overwriting`]. Store exactly [`PreparedSave::bytes`], then tell the vault
/// that made it with [`Vault::commit_saved`]; another vault refuses it.
///
/// `Debug` shows the length only.
pub struct PreparedSave {
    bytes: Vec<u8>,
    fingerprint: Fingerprint,
    /// The vault's change count when the bytes were made.
    changes: u64,
    /// The vault that made it.
    vault_id: u64,
    /// What the bytes are protected with: what the stored file is protected with, once stored.
    credentials: Credentials,
    /// What had to be merged from the stored file to make these bytes.
    merge: Option<MergeSummary>,
    /// The state of every entry in these bytes.
    base: BaseDigests,
    /// The versions that the vault owed to the file and that these bytes hold.
    settles: Owed,
}

impl PreparedSave {
    /// What was merged from the stored file into the database to make these bytes, if it had
    /// changed (see [`Vault::prepare_save`]). Nothing to store is returned as `None` from
    /// `prepare_save` itself; look at [`Vault::last_merge`] then.
    pub fn merge(&self) -> Option<&MergeSummary> {
        self.merge.as_ref()
    }

    /// The encrypted file to store. Verified: these bytes open again with the vault's
    /// credentials and options.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for PreparedSave {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedSave")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// SHA-256 and length of a file's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fingerprint {
    sha256: [u8; 32],
    len: u64,
}

impl Fingerprint {
    pub(crate) fn of(bytes: &[u8]) -> Self {
        Self {
            sha256: Sha256::digest(bytes).into(),
            len: bytes.len() as u64,
        }
    }

    fn of_reader(mut reader: impl Read) -> io::Result<Self> {
        let mut hasher = Sha256::new();
        let mut len = 0u64;
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buffer[..n]);
                    len += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(Self {
            sha256: hasher.finalize().into(),
            len,
        })
    }
}

/// The state of every entry in the file the vault read or wrote last: what a merge needs to tell
/// the entries the vault has not changed since (and those that file has not) from the ones that
/// are changed, which decides how the version that loses by the times is treated. Digests of the entries, which are a function of their contents: `Debug` shows
/// the number only.
#[derive(Clone, Default)]
pub(crate) struct BaseDigests(HashMap<kdbx::db::EntryId, [u8; 32]>);

impl BaseDigests {
    pub(crate) fn of(db: &kdbx::Database) -> Self {
        Self(kdbx::state_digests(db))
    }

    /// The entries of `db` that are in the state the base has them in.
    pub(crate) fn unchanged_in(&self, db: &kdbx::Database) -> HashSet<kdbx::db::EntryId> {
        kdbx::state_digests(db)
            .into_iter()
            .filter(|(id, digest)| self.0.get(id) == Some(digest))
            .map(|(id, _)| id)
            .collect()
    }
}

/// The versions of the entries' histories that a merge of this vault filed (the version of the
/// vault that lost against the file's) and that no file has held since: **owed to the file**. The
/// vault has them, protected from the limits of the merge that filed them, and they are only in
/// memory until a save writes them; until then every later merge protects them too, and the
/// vault is not clean. Digests of versions (see [`kdbx::Database::entry_versions`]), nothing
/// secret: `Debug` shows the number only.
#[derive(Clone, Default)]
pub(crate) struct Owed(HashMap<kdbx::db::EntryId, HashSet<[u8; 32]>>);

impl Owed {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// What to pass to a merge as the versions that it must not trim.
    pub(crate) fn protected(&self) -> HashMap<kdbx::db::EntryId, HashSet<[u8; 32]>> {
        self.0.clone()
    }

    /// The owed versions after a merge made `merged` out of the vault and `disk` (the file, which
    /// is what the vault remembers from now on): the ones that were owed before and the ones that
    /// this merge filed, as far as `merged` still has them in its histories and `disk` has not.
    pub(crate) fn after_merge(
        &self,
        filed: &[(kdbx::db::EntryId, [u8; 32])],
        merged: &kdbx::Database,
        disk: &kdbx::Database,
    ) -> Self {
        let mut candidates = self.0.clone();
        for (id, digest) in filed {
            candidates.entry(*id).or_default().insert(*digest);
        }
        if candidates.is_empty() {
            return Self::default();
        }
        let ids: HashSet<_> = candidates.keys().copied().collect();
        let ours = merged.entry_versions(&ids);
        let theirs = disk.entry_versions(&ids);
        let mut owed = HashMap::new();
        for (id, digests) in candidates {
            let Some(ours) = ours.get(&id) else { continue };
            let kept: HashSet<[u8; 32]> = digests
                .into_iter()
                .filter(|digest| {
                    ours.history.contains(digest)
                        && theirs.get(&id).is_none_or(|file| {
                            *digest != file.current && !file.history.contains(digest)
                        })
                })
                .collect();
            if !kept.is_empty() {
                owed.insert(id, kept);
            }
        }
        Self(owed)
    }

    /// Owe also the versions that are in the histories of `merged` and were not in those of
    /// `before`: what a merge of a waiting copy filed, from either side. No file is known to
    /// hold them.
    pub(crate) fn add_filed(&mut self, before: &kdbx::Database, merged: &kdbx::Database) {
        let ids: HashSet<_> = kdbx::state_digests(merged).into_keys().collect();
        let earlier = before.entry_versions(&ids);
        for (id, now) in merged.entry_versions(&ids) {
            let Some(earlier) = earlier.get(&id) else {
                continue;
            };
            let filed: Vec<_> = now.history.difference(&earlier.history).copied().collect();
            if !filed.is_empty() {
                self.0.entry(id).or_default().extend(filed);
            }
        }
    }

    /// How many owed versions the history of `db` (the vault's database) still holds: the ones
    /// that an ordinary edit trimmed are not owed any more.
    pub(crate) fn count_in(&self, db: &kdbx::Database) -> usize {
        self.count_where(db, |_| true)
    }

    /// How many of them are of the entries `among`.
    pub(crate) fn count_in_entries(
        &self,
        db: &kdbx::Database,
        among: &[kdbx::db::EntryId],
    ) -> usize {
        self.count_where(db, |id| among.contains(id))
    }

    fn count_where(
        &self,
        db: &kdbx::Database,
        wanted: impl Fn(&kdbx::db::EntryId) -> bool,
    ) -> usize {
        if self.0.is_empty() {
            return 0;
        }
        let ids: HashSet<_> = self.0.keys().copied().collect();
        let ours = db.entry_versions(&ids);
        self.0
            .iter()
            .filter(|(id, _)| wanted(id))
            .map(|(id, digests)| {
                ours.get(id).map_or(0, |ours| {
                    digests
                        .iter()
                        .filter(|digest| ours.history.contains(*digest))
                        .count()
                })
            })
            .sum()
    }

    /// The owed versions that a save settled. **A save that verifies has written every version
    /// that memory holds** (the bytes are read back and compared with what was serialised), so
    /// the count condition (the file's history of the entry has as many versions as `memory`'s)
    /// is true for every verified save: every owed version is settled, however it shows in the
    /// file. The digest test (the file holds the version as the current one or in a history) is
    /// the exception path, for a history that is not the same length: it settles what the file
    /// has and keeps the rest owed. It is not a guard that the count condition needs; it only
    /// stops a version from staying owed when the writer changed it in a way that does not show
    /// in its digest (the vault would be dirty after every later merge).
    pub(crate) fn settled_by(&self, file: &kdbx::Database, memory: &kdbx::Database) -> Self {
        if self.0.is_empty() {
            return Self::default();
        }
        let ids: HashSet<_> = self.0.keys().copied().collect();
        let written = file.entry_versions(&ids);
        let ours = memory.entry_versions(&ids);
        let mut settled = HashMap::new();
        for (id, digests) in &self.0 {
            let Some(written) = written.get(id) else {
                continue;
            };
            let same_number = ours
                .get(id)
                .is_some_and(|ours| ours.history.len() == written.history.len());
            let found: HashSet<[u8; 32]> = digests
                .iter()
                .copied()
                .filter(|digest| {
                    same_number || *digest == written.current || written.history.contains(digest)
                })
                .collect();
            if !found.is_empty() {
                settled.insert(*id, found);
            }
        }
        Self(settled)
    }

    /// A save wrote `held`: those are not owed any more.
    pub(crate) fn settle(&mut self, held: &Self) {
        for (id, digests) in &held.0 {
            if let Some(owed) = self.0.get_mut(id) {
                owed.retain(|digest| !digests.contains(digest));
                if owed.is_empty() {
                    self.0.remove(id);
                }
            }
        }
    }
}

impl fmt::Debug for Owed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Owed({} versions of {} entries)",
            self.0.values().map(HashSet::len).sum::<usize>(),
            self.0.len()
        )
    }
}

impl fmt::Debug for BaseDigests {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BaseDigests({} entries)", self.0.len())
    }
}

/// What the vault remembers about the file it came from, and how it saves.
#[derive(Debug)]
pub(crate) struct SaveState {
    /// The file as the vault read or wrote it last. `None` when the vault has no file.
    pub(crate) fingerprint: Option<Fingerprint>,
    /// What the remembered file is protected with: the credentials it was read with, or the ones
    /// it was written with. They stay what they were when [`Vault::set_credentials`] changes the
    /// vault's own, so that a changed file can still be opened to merge it. `None` when the vault
    /// has no file.
    pub(crate) file_credentials: Option<Credentials>,
    /// What the last save or merge took from the file on disk.
    pub(crate) last_merge: Option<MergeSummary>,
    /// The state of every entry in the remembered file (see [`BaseDigests`]). Empty when the
    /// vault has no file.
    pub(crate) base: BaseDigests,
    /// The versions that merges filed and no save has written yet (see [`Owed`]).
    pub(crate) owed: Owed,
    /// The vault's file with every link followed, as it was when the file was last read or
    /// written: names the waiting copies also when the file cannot be reached any more.
    pub(crate) real_path: Option<PathBuf>,
    /// The waiting copies that were merged into the database and that the vault's own file does
    /// not hold yet (see `waiting.rs`).
    pub(crate) taken: Vec<PathBuf>,
    pub(crate) options: SaveOptions,
}

impl SaveState {
    /// A vault with no file.
    pub(crate) fn new() -> Self {
        Self {
            fingerprint: None,
            file_credentials: None,
            last_merge: None,
            base: BaseDigests::default(),
            owed: Owed::default(),
            real_path: None,
            taken: Vec::new(),
            options: SaveOptions::default(),
        }
    }

    /// A vault read from these bytes, which are `db`, with these credentials.
    pub(crate) fn read_from(data: &[u8], credentials: &Credentials, db: &kdbx::Database) -> Self {
        Self {
            fingerprint: Some(Fingerprint::of(data)),
            file_credentials: Some(credentials.clone()),
            last_merge: None,
            base: BaseDigests::of(db),
            owed: Owed::default(),
            real_path: None,
            taken: Vec::new(),
            options: SaveOptions::default(),
        }
    }
}

/// How many groups, entries, history versions and attachments a database has: the cheap
/// structure that a saved database must keep when it is read back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shape {
    groups: u64,
    entries: u64,
    history_versions: u64,
    attachments: u64,
}

impl Shape {
    pub(crate) fn of(db: &kdbx::Database) -> Self {
        let mut shape = Shape {
            groups: 0,
            entries: 0,
            history_versions: 0,
            attachments: 0,
        };
        // A stack, not recursion: group depth can be raised far above what the call stack takes.
        let mut stack = vec![db.root().id()];
        while let Some(group) = stack.pop().and_then(|id| db.group(id)) {
            shape.groups += 1;
            for entry in group.entries() {
                shape.entries += 1;
                shape.history_versions += entry
                    .history
                    .as_ref()
                    .map_or(0, |history| history.get_entries().len() as u64);
                shape.attachments += entry.attachments_named().count() as u64;
            }
            stack.extend(group.groups().map(|g| g.id()));
        }
        shape
    }

    /// `Ok` when `found` is the same shape as `self`, otherwise the first thing that differs.
    pub(crate) fn expect(&self, found: &Shape) -> Result<()> {
        let pairs = [
            ("groups", self.groups, found.groups),
            ("entries", self.entries, found.entries),
            (
                "history versions",
                self.history_versions,
                found.history_versions,
            ),
            ("attachments", self.attachments, found.attachments),
        ];
        match pairs
            .into_iter()
            .find(|(_, expected, found)| expected != found)
        {
            None => Ok(()),
            Some((what, expected, found)) => Err(Error::SaveMismatch {
                what: what.to_string(),
                expected,
                found,
            }),
        }
    }
}

/// The file at the target as it is now, read once.
struct OnDisk {
    /// The content, when it was asked for (the vault's own file); `None` when the file was only
    /// fingerprinted.
    bytes: Option<Vec<u8>>,
    fingerprint: Fingerprint,
    metadata: Metadata,
}

impl OnDisk {
    /// The content of a file that was read with its bytes.
    fn bytes(&self) -> &[u8] {
        self.bytes.as_deref().unwrap_or_default()
    }
}

/// What judging a file decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Judgement {
    NothingToSave,
    Write,
}

impl Vault {
    // ---- the core: bytes in, bytes out -----------------------------------------------------

    /// Prepare the bytes to store, for a shell that stores them itself (no path, no rename: a
    /// mobile document provider, a coordinated write). `current` is the bytes of the stored
    /// file as it is now, `None` if there is no file yet.
    ///
    /// * If `current` is not the file this vault read or wrote last (compared by SHA-256 and
    ///   length), it is merged into the database first ([`Vault::merge_bytes`], which has the
    ///   rules and the errors, all with the vault unchanged) and the save goes on with the
    ///   merged database as if `current` had been the file the vault knew: the bytes that are
    ///   prepared replace `current`. What was merged is in [`Vault::last_merge`] and
    ///   [`PreparedSave::merge`]. With [`SaveOptions::merge`] off, the answer is
    ///   [`Error::FileChanged`] and nothing changes. A vault that never had a file
    ///   ([`Vault::create`]) and a `current` that exists is a changed file, always
    ///   [`Error::FileChanged`]: there is nothing the two descend from.
    /// * If the vault has no unsaved changes and the file is there and unchanged (or was merged
    ///   and the merge left the vault clean: the file had everything), the answer is
    ///   `Ok(None)`: nothing to store.
    /// * Otherwise the database is serialised and verified (parsed again with the vault's
    ///   credentials and options, which costs one more key derivation; [`Error::SaveVerification`])
    ///   and returned. Nothing about the vault changes yet: it is still dirty and remembers the old
    ///   file.
    ///
    /// After storing exactly [`PreparedSave::bytes`], call [`Vault::commit_saved`].
    pub fn prepare_save(&mut self, current: Option<&[u8]>) -> Result<Option<PreparedSave>> {
        self.save.last_merge = None;
        match self.judge(current, false)? {
            Judgement::NothingToSave => Ok(None),
            Judgement::Write => self.serialise_verified().map(Some),
        }
    }

    /// Like [`Vault::prepare_save`], but does not look at the stored file: for "overwrite
    /// anyway". `Ok(None)` when the vault has no unsaved changes, whatever is stored.
    ///
    /// The stored file that the shell overwrites with these bytes is gone; a bytes-only shell
    /// that wants to keep the replaced version (the other writer's work) must keep those bytes
    /// itself before it stores the new ones.
    pub fn prepare_save_overwriting(&mut self) -> Result<Option<PreparedSave>> {
        self.save.last_merge = None;
        match self.judge(None, true)? {
            Judgement::NothingToSave => Ok(None),
            Judgement::Write => self.serialise_verified().map(Some),
        }
    }

    /// The shell stored exactly the bytes of `prepared`: the vault now counts that as the file
    /// it knows, so the next save compares against it.
    ///
    /// The vault is clean afterwards unless it was changed after `prepared` was made, in which
    /// case it stays dirty (and the next save writes those changes).
    ///
    /// A [`PreparedSave`] that another vault made is refused with [`Error::ForeignPreparedSave`]
    /// and nothing changes: this vault's changes are not in those bytes, so it must not count
    /// as clean.
    pub fn commit_saved(&mut self, prepared: &PreparedSave) -> Result<()> {
        if prepared.vault_id != self.id() {
            return Err(Error::ForeignPreparedSave);
        }
        self.record_saved(prepared);
        Ok(())
    }

    /// What the vault remembers once `prepared` (its own) is stored.
    fn record_saved(&mut self, prepared: &PreparedSave) {
        self.save.fingerprint = Some(prepared.fingerprint.clone());
        self.save.file_credentials = Some(prepared.credentials.clone());
        self.save.base = prepared.base.clone();
        self.save.owed.settle(&prepared.settles);
        self.mark_saved(prepared.changes);
    }

    /// Decide whether to write, given the stored file (`None`: there is none) and whether the
    /// caller accepts a changed file.
    fn judge(&mut self, current: Option<&[u8]>, overwrite: bool) -> Result<Judgement> {
        if overwrite {
            // A vault without changes never writes, whatever is on disk: that could only put
            // an older copy over a newer file.
            return Ok(if self.is_dirty() {
                Judgement::Write
            } else {
                Judgement::NothingToSave
            });
        }
        let Some(current) = current else {
            // No file (or a deleted one): it is created, changes or not.
            return Ok(Judgement::Write);
        };
        if self.save.fingerprint.as_ref() != Some(&Fingerprint::of(current)) {
            self.reconcile(current)?;
            // what the merge left: changes that the file lacks are written; none, nothing
            return Ok(if self.is_dirty() {
                Judgement::Write
            } else {
                Judgement::NothingToSave
            });
        }
        Ok(if self.is_dirty() {
            Judgement::Write
        } else {
            Judgement::NothingToSave
        })
    }

    /// The stored file is not the one this vault read or wrote last: merge it into the database
    /// (see [`Vault::merge_bytes`]), or, when merging is off ([`SaveOptions::merge`]) or the
    /// vault has no file it descends from, refuse with [`Error::FileChanged`]. Whatever fails,
    /// the vault is as it was.
    fn reconcile(&mut self, current: &[u8]) -> Result<()> {
        if !self.save.options.merge || self.save.fingerprint.is_none() {
            return Err(Error::FileChanged);
        }
        self.merge_changed(current).map(drop)
    }

    /// Merge the vault's own file, as it is on disk now, into memory, without writing anything:
    /// for "reload when the window gets the focus". Takes the same lock as a save (waiting up
    /// to [`SaveOptions::lock_timeout`], then [`Error::Busy`]) and otherwise does what
    /// [`Vault::merge_bytes`] does with the bytes it finds: `Ok(None)` when the file is the one the
    /// vault read or wrote last (or is gone), the summary of the merge otherwise. A clean vault
    /// whose file somebody else changed is thus brought up to date and stays clean (unless it
    /// filed a version of its own that the file lacks: that is owed to the file, and the vault is
    /// dirty); a dirty one has the file's changes merged in and stays dirty.
    ///
    /// [`Error::NoPath`] if the vault has no file. The errors of [`Vault::merge_bytes`], with the
    /// vault unchanged.
    pub fn merge_from_file(&mut self) -> Result<Option<MergeSummary>> {
        self.save.last_merge = None;
        let path = self.path.clone().ok_or(Error::NoPath)?;
        let (target, _lock) = lock_resolved(&path, &self.save.options)?;
        let Some(current) = read_target(&target, true)? else {
            return Ok(None);
        };
        self.merge_bytes(current.bytes())
    }

    /// Serialise and verify.
    fn serialise_verified(&self) -> Result<PreparedSave> {
        let changes = self.change_count();
        let bytes = self.to_bytes()?;
        let (base, settles) = verify_bytes_settling(
            &bytes,
            &self.credentials,
            &self.options,
            &Shape::of(self.db()),
            Some((&self.save.owed, self.db())),
        )?;
        Ok(PreparedSave {
            fingerprint: Fingerprint::of(&bytes),
            bytes,
            changes,
            vault_id: self.id(),
            credentials: self.credentials.clone(),
            merge: self.save.last_merge.clone(),
            base,
            settles,
        })
    }

    // ---- the file driver --------------------------------------------------------------------

    /// Write the database to the file it was opened from, or last saved to.
    ///
    /// Returns [`Error::NoPath`] if the vault has no file (made by [`Vault::from_bytes`] or
    /// [`Vault::create`]; use [`Vault::save_as`]). If the file on disk is no longer the one the
    /// vault read or wrote last, it is merged into the database first (see the module
    /// documentation; [`Vault::last_merge`] says what was merged), and the merged database is
    /// saved. With [`SaveOptions::merge`] off, or for a vault that never had a file, nothing is
    /// written and the answer is [`Error::FileChanged`] ([`Vault::save_overwriting`] saves
    /// anyway). A file that changes again while this save runs is not merged again: nothing is
    /// written and the answer is [`Error::FileChanged`], with the merge made so far kept in
    /// memory. A file that has disappeared is created again. A vault without unsaved changes
    /// whose file is unchanged, or whose changed file held everything it had, returns
    /// [`SaveOutcome::NothingToSave`].
    ///
    /// The whole save runs inside an advisory lock on a file in Keedex's own folder (see the module
    /// documentation), waited for up to [`SaveOptions::lock_timeout`] ([`Error::Busy`] after
    /// that). The lock keeps other Keedex processes on the same machine out: of two of them that
    /// save the same file at the same time, the second waits, then finds a changed file and
    /// merges it ([`Error::FileChanged`] with merging off). It does not
    /// stop a program that takes no lock (KeePassXC, a sync client), another machine that shares
    /// the folder (NAS, NFS, a cloud-synced folder), or any saver where the filesystem does not
    /// support locks: those are covered only by the check of the file just before it is replaced,
    /// which leaves a short window in which two savers can both succeed, and the later one wins.
    /// The earlier saver's version is then lost. The bytes are verified before the disk is touched
    /// (see [`Error::SaveVerification`]). The file that is replaced is gone: no copy of it is kept.
    /// If the path is a symlink, the file it points to is written. On unix the permissions of the
    /// existing file are kept (a new file is `0600`); a file without any write permission is
    /// refused. Owner, group, extended attributes and ACLs of the existing file are not carried
    /// over to the new file.
    ///
    /// Durability: the new file is synced before it replaces the old one. Where a full flush is
    /// refused (macOS asks for one, which some filesystems cannot do), a plain `fsync` is made
    /// instead. Where the filesystem cannot sync at all, the save goes on unsynced, and the
    /// waiting copies that were taken in are kept; any other error from syncing stops the save.
    ///
    /// On any failure before the new file is in place the original file is intact and no
    /// temporary file is left behind.
    ///
    /// **Characters a file cannot hold.** XML 1.0 cannot hold most control characters, so the
    /// written file leaves them out of unprotected text (protected values keep them): a database
    /// another program wrote can have them, the vault's own operations refuse them. The vault in
    /// memory keeps them until the file is read again, so after a save it differs from what it
    /// would read back. [`Vault::text_issues`] lists the texts concerned, for a shell to warn
    /// ("saving will remove unsupported characters from N texts") before saving. Two names that
    /// become equal that way are refused instead ([`Error::NameCollision`]).
    pub fn save(&mut self) -> Result<SaveOutcome> {
        let path = self.path.clone().ok_or(Error::NoPath)?;
        self.write_to(&path, false)
    }

    /// Like [`Vault::save`], but does not stop at a file that changed on disk: it replaces it.
    /// The version that is replaced is gone, and with it whatever somebody else wrote there.
    /// For a shell's "overwrite anyway".
    ///
    /// A vault without unsaved changes never replaces a file that exists: this returns
    /// [`SaveOutcome::NothingToSave`] whatever is on disk, because all it could do is replace a
    /// newer file with this vault's older copy. If the file is gone there is nothing newer to
    /// destroy, and it is written again.
    pub fn save_overwriting(&mut self) -> Result<SaveOutcome> {
        let path = self.path.clone().ok_or(Error::NoPath)?;
        self.write_to(&path, true)
    }

    /// Write the database to `path` and make that the vault's path.
    ///
    /// A file that already exists there, and is not the vault's own file, is refused with
    /// [`Error::FileExists`] ([`Vault::save_as_overwriting`] replaces it). `path` equal to the
    /// vault's own path behaves like [`Vault::save`]. To another path the database is always
    /// written, changes or not. The vault keeps its old path if this fails. A relative `path` is
    /// made absolute against the working directory now. A path that ends with a separator, `.` or
    /// `..` names a directory and is an error. A target that exists and is not a regular file
    /// (a directory, a FIFO, a device) is an error too.
    pub fn save_as(&mut self, path: impl AsRef<Path>) -> Result<SaveOutcome> {
        self.write_to(path.as_ref(), false)
    }

    /// Like [`Vault::save_as`], but replaces a file that exists at `path`. The replaced file is
    /// gone.
    /// Onto the vault's own path it behaves like [`Vault::save_overwriting`], including that it
    /// writes nothing over an existing file when the vault is clean.
    pub fn save_as_overwriting(&mut self, path: impl AsRef<Path>) -> Result<SaveOutcome> {
        self.write_to(path.as_ref(), true)
    }

    /// Whether `path` names the file the vault is in: the same path, or another name of the same
    /// file (a symbolic link, and on unix a hard link or another spelling on a file system that
    /// ignores case). `false` for a vault with no file. For a shell's "save as": onto its own
    /// file that is [`Vault::save`], as [`Vault::save_as_overwriting`] would discard what another
    /// program wrote there.
    pub fn is_own_file(&self, path: impl AsRef<Path>) -> bool {
        let Some(own) = self.path.as_deref() else {
            return false;
        };
        let path = path.as_ref();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let (Ok(a), Ok(b)) = (fs::metadata(own), fs::metadata(path))
                && a.dev() == b.dev()
                && a.ino() == b.ino()
            {
                return true;
            }
        }
        matches!(
            (resolve_target(own), resolve_target(path)),
            (Ok(a), Ok(b)) if a == b
        )
    }

    /// Change how the vault saves.
    pub fn set_save_options(&mut self, options: SaveOptions) {
        self.save.options = options;
    }

    /// How the vault saves.
    pub fn save_options(&self) -> &SaveOptions {
        &self.save.options
    }

    /// Change the master password and/or key file the next save uses. The vault becomes dirty,
    /// and the database's "master key changed" time is set to now, as KeePass does.
    ///
    /// Credentials with neither a password nor a key file are refused with
    /// [`Error::NoCredentials`], and a key file that cannot be used (zero bytes: it would give
    /// the database a publicly known key) with [`Error::KeyFile`]; in both cases nothing
    /// changes. As when creating a database, and as in KeePassXC, an empty password next to a
    /// key file counts as no password; an empty password alone is a password. The old
    /// credentials are wiped when dropped.
    ///
    /// The key derivation settings (rounds, memory, cipher) are not changed: the new key is
    /// derived with the settings the file has, which may be weak if another program chose them.
    ///
    /// **The old credentials keep working on old copies.** Any version history of a cloud
    /// service that syncs the folder, the user's own copies, and a `.bak` made by an older
    /// version still open with the previous password or key file. A shell should say so.
    ///
    /// **A newly generated key file must be stored safely before saving with it.** Once saved,
    /// the database cannot be opened without that key file; a shell that generates one has to
    /// have written it somewhere durable (and shown the user where) first.
    pub fn set_credentials(&mut self, credentials: Credentials) -> Result<()> {
        if credentials.is_empty() {
            return Err(Error::NoCredentials);
        }
        let credentials = credentials.without_empty_password();
        kdbx::validate_for_new_key(&credentials)?;
        self.credentials = credentials;
        self.db_mut().meta.master_key_changed = Some(kdbx::db::Times::now());
        Ok(())
    }

    /// Whether `typed` is the master password the vault has now (the one its next save writes).
    /// For a database that a key file alone protects it is the empty text that matches. The
    /// password itself stays in the vault; a shell uses this to ask for the current one before it
    /// lets the person change it. Costs no key derivation.
    pub fn password_matches(&self, typed: &str) -> bool {
        self.credentials.password_is(typed)
    }

    /// Give the database the master password `new` and save it, keeping the key file (if there is
    /// one) as it is: [`Vault::change_password_with`] with [`Vault::save`].
    pub fn change_password(&mut self, new: &str) -> Result<SaveOutcome> {
        self.change_password_with(new, Vault::save)?
    }

    /// Change the master password only, and save with `save`, which is the shell's way to the
    /// ordinary safe save ([`Vault::save`] or a loop round it: never an overwriting save, so that
    /// a file whose key another program changed stays as it is). **A change that is not saved is
    /// not made**: when `save` fails, the old password and the time the master key was changed
    /// come back, and the next save writes with the old password.
    ///
    /// A file that another program changed is merged first ([`Vault::merge_from_file`], with the
    /// old password and the vault as dirty as it is), unless merging is off
    /// ([`SaveOptions::merge`]). `save` is called with [`Vault::last_merge`] still saying what
    /// that brought. The vault's unsaved changes are saved along.
    ///
    /// After a failed `save` they are unsaved as before. If `save` merged the file into memory
    /// (it changed again meanwhile, however often `save` tried), the merge stays, as after any
    /// failed save, and the vault stays dirty. If that file was one that only the new password
    /// opens (changed elsewhere to the very same one), the vault does not count it as the file it
    /// knows: the next save with the old password is refused with [`Error::DiskKeyChanged`].
    ///
    /// The outer error is a refusal with the password unchanged: [`Error::EmptyPassword`], what
    /// [`Vault::set_credentials`] refuses, or what [`Vault::merge_from_file`] does (the vault is
    /// then as it was). The inner result is that of `save`.
    ///
    /// Older copies of the database (see [`Vault::set_credentials`]) still open with the old
    /// password.
    pub fn change_password_with<T, E>(
        &mut self,
        new: &str,
        save: impl FnOnce(&mut Vault) -> std::result::Result<T, E>,
    ) -> Result<std::result::Result<T, E>> {
        if new.is_empty() {
            return Err(Error::EmptyPassword);
        }
        // Refused now, not after a merge.
        kdbx::validate_for_new_key(&self.credentials.clone().with_password(new))?;
        self.save.last_merge = None;
        if self.save.options.merge && self.path.is_some() {
            self.merge_from_file()?;
        }
        let old = self.credentials.clone();
        let before = self.rekey_state();
        // What the vault knows of its file, which a merge replaces.
        let fingerprint = self.save.fingerprint.clone();
        let file_credentials = self.save.file_credentials.clone();
        let base = self.save.base.clone();
        self.set_credentials(old.clone().with_password(new))?;
        let result = save(self);
        if result.is_err() {
            self.credentials = old;
            let merged = self.save.fingerprint != fingerprint;
            let same_key = match (&self.save.file_credentials, &file_credentials) {
                (Some(now), Some(then)) => now.is_same_as(then),
                (now, then) => now.is_none() && then.is_none(),
            };
            if merged && !same_key {
                // Merged with the new password, which is not the vault's after all: forget that
                // the file was read, so that no save writes the old key over it.
                self.save.fingerprint = fingerprint;
                self.save.file_credentials = file_credentials;
                self.save.base = base;
            }
            let unsaved = merged || self.has_versions_owed_to_the_file();
            self.restore_rekey_state(before, unsaved);
        }
        Ok(result)
    }

    /// What protects the database now (after [`Vault::set_credentials`], what will protect it
    /// once saved).
    pub fn credentials_summary(&self) -> CredentialsSummary {
        CredentialsSummary {
            has_password: self.credentials.has_password(),
            has_key_file: self.credentials.has_key_file(),
        }
    }

    /// The whole file save; see the module documentation. `overwrite` skips the check for a
    /// changed file (own path) and allows replacing a file that is not the vault's own (another
    /// path).
    fn write_to(&mut self, requested: &Path, overwrite: bool) -> Result<SaveOutcome> {
        self.save.last_merge = None;
        let requested = absolute(requested)?;
        let (target, _lock) = lock_resolved(&requested, &self.save.options)?;
        let own = self
            .path
            .as_deref()
            .and_then(|p| resolve_target(p).ok())
            .is_some_and(|p| p == target);

        // Inspect and judge.
        // Only the vault's own file is read into memory (its bytes go to `reconcile`); any
        // other file is fingerprinted by streaming, whatever its size.
        let current = read_target(&target, own)?;
        if own {
            // A file that is gone leaves nothing newer to destroy: overwriting writes it again.
            let replace = overwrite && current.is_some();
            let judgement = self.judge(current.as_ref().map(OnDisk::bytes), replace)?;
            if judgement == Judgement::NothingToSave {
                // The file was looked at and lacks nothing: it holds the copies that were taken
                // in. A save that overwrites does not look. Whoever wrote the file, another
                // process maybe, may not have been able to sync it: the copies go only once it
                // is synced now, and stay without failing the save when it cannot be.
                if !overwrite && !self.save.taken.is_empty() && sync_target(&target) {
                    self.delete_taken_copies();
                }
                return Ok(SaveOutcome::NothingToSave);
            }
        } else if current.is_some() && !overwrite {
            return Err(Error::FileExists);
        }
        if let Some(on_disk) = &current
            && on_disk.metadata.permissions().readonly()
        {
            return Err(Error::Io {
                path: target,
                source: io::Error::new(io::ErrorKind::PermissionDenied, "the file is read-only"),
            });
        }

        // Serialise and verify.
        let prepared = self.serialise_verified()?;

        let judged = current.as_ref().map(|c| &c.fingerprint);
        let permissions = current.as_ref().map(|c| c.metadata.permissions());

        let synced = commit(&target, prepared.bytes(), permissions, judged, own)?;

        self.record_saved(&prepared);
        self.path = Some(requested);
        if !own {
            // The file the database was in still lacks what they hold: they stay.
            self.save.taken.clear();
        } else if synced {
            self.delete_taken_copies();
        }
        // Still under the lock.
        crate::leftovers::remove(&target, self.save.options.own_folder.as_deref());
        // As the file system stores the name.
        self.save.real_path = Some(fs::canonicalize(&target).unwrap_or(target));
        Ok(SaveOutcome::Saved)
    }
}

/// Parse `bytes` again with the credentials and options they were made with and check that the
/// database has the shape `expected`. The point is that what is about to replace a good file can
/// be opened again, and has not lost structure on the way.
///
/// Costs one key derivation. Returns the state of every entry in the bytes.
#[cfg(test)]
pub(crate) fn verify_bytes(
    bytes: &[u8],
    credentials: &Credentials,
    options: &OpenOptions,
    expected: &Shape,
) -> Result<BaseDigests> {
    verify_bytes_settling(bytes, credentials, options, expected, None).map(|(base, _)| base)
}

/// [`verify_bytes`], and which of the versions that the vault owes to the file (`owed`, with the
/// vault's database) the bytes settle.
pub(crate) fn verify_bytes_settling(
    bytes: &[u8],
    credentials: &Credentials,
    options: &OpenOptions,
    expected: &Shape,
    owed: Option<(&Owed, &kdbx::Database)>,
) -> Result<(BaseDigests, Owed)> {
    let verification = |reason: Error| Error::SaveVerification {
        reason: Box::new(reason),
    };
    let (db, _) = kdbx::open_resolved_with_limits(bytes, credentials, &options.into())
        .map_err(|error| verification(Error::from(error)))?;
    expected.expect(&Shape::of(&db)).map_err(verification)?;
    let settled = owed.map_or_else(Owed::default, |(owed, memory)| owed.settled_by(&db, memory));
    Ok((BaseDigests::of(&db), settled))
}

// ---- paths -------------------------------------------------------------------------------------

/// `path` made absolute against the working directory. Symlinks are not resolved. A path whose
/// last part is empty (it ends with a separator), `.` or `..` names a directory, not a file.
fn absolute(path: &Path) -> Result<PathBuf> {
    let io = |source: io::Error| Error::Io {
        path: path.to_path_buf(),
        source,
    };
    // Looked at as text: `Path` itself drops a trailing `.`, so `x.kdbx/.` would look like
    // `x.kdbx`.
    let is_separator = |b: &u8| *b == b'/' || (cfg!(windows) && *b == b'\\');
    let bytes = path.as_os_str().as_encoded_bytes();
    let last = bytes.rsplit(is_separator).next().unwrap_or_default();
    if last.is_empty() || last == b"." || last == b".." {
        return Err(io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path does not name a file: it ends with a separator, `.` or `..`",
        )));
    }
    std::path::absolute(path).map_err(io)
}

/// The real file for `path`: every symlink followed, also a dangling one (its target is then
/// created) and also when the file itself does not exist yet (its directory is resolved).
pub(crate) fn resolve_target(path: &Path) -> Result<PathBuf> {
    let io = |source: io::Error| Error::Io {
        path: path.to_path_buf(),
        source,
    };
    match fs::canonicalize(path) {
        Ok(resolved) => return Ok(resolved),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(e)),
    }
    // Missing, or a link to something missing.
    let mut current = std::path::absolute(path).map_err(io)?;
    let mut hops = 0;
    loop {
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > 40 {
                    return Err(io(io::Error::other("too many levels of symbolic links")));
                }
                let link = fs::read_link(&current).map_err(io)?;
                current = current
                    .parent()
                    .map(|parent| parent.join(&link))
                    .unwrap_or(link);
            }
            Ok(_) => return fs::canonicalize(&current).map_err(io),
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(io(e)),
        }
    }
    let (Some(parent), Some(name)) = (current.parent(), current.file_name()) else {
        return Err(io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a file name",
        )));
    };
    Ok(fs::canonicalize(parent).map_err(io)?.join(name))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 16 random hex digits, for a file name.
pub(crate) fn random_hex() -> io::Result<String> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(hex(&random))
}

/// 16 hex digits of a hash of the file name of `target`, not of its path: a folder that is
/// synced is at another path on another computer.
pub(crate) fn name_hash(target: &Path) -> String {
    let name = target.file_name().unwrap_or_default();
    hex(&Sha256::digest(name.as_encoded_bytes())[..8])
}

/// A fresh name next to `target`: `.keedex-<hash of its name>-<random>.tmp`. Fixed length,
/// whatever the name of the database, so that it can never exceed the limit of the filesystem.
fn sibling(target: &Path) -> io::Result<PathBuf> {
    let name = format!(".keedex-{}-{}.tmp", name_hash(target), random_hex()?);
    Ok(target.with_file_name(name))
}

/// Make the folder at `path`, and what is missing above it, for the owner only. A folder of
/// that name that others can use is tightened, as far as that works; what is above it is left as
/// it is, and so is what a link leads to.
pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::symlink_metadata(path)
            .is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o077 != 0)
        {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

// ---- the lock ----------------------------------------------------------------------------------

/// The lock file for `target` in the own folder `own`: one of [`LOCK_SLOTS`] names.
fn lock_path(own: &Path, target: &Path) -> PathBuf {
    let digest = Sha256::digest(target.as_os_str().as_encoded_bytes());
    let slot = digest[0] % LOCK_SLOTS;
    own.join("locks").join(format!("{slot:02x}.lock"))
}

/// An exclusive advisory lock, held until dropped. Holds nothing when there is nothing to lock
/// or the filesystem does not support locks (see [`acquire_lock`]).
#[derive(Debug)]
struct TargetLock {
    _file: Option<File>,
}

/// How long to sleep before the next attempt at a lock that is taken: from this, doubling, up to
/// [`LOCK_RETRY_MAX`].
const LOCK_RETRY_START: Duration = Duration::from_millis(10);
const LOCK_RETRY_MAX: Duration = Duration::from_millis(100);

#[cfg(test)]
thread_local! {
    /// What the next attempts at a lock answer in a test, instead of asking the filesystem.
    static INJECTED_LOCK_ERROR: std::cell::Cell<Option<io::ErrorKind>> =
        const { std::cell::Cell::new(None) };
}

/// One attempt at the exclusive lock on `file`.
pub(crate) fn try_lock_file(file: &File) -> std::result::Result<(), TryLockError> {
    #[cfg(test)]
    if let Some(kind) = INJECTED_LOCK_ERROR.with(|injected| injected.get()) {
        return Err(TryLockError::Error(io::Error::from(kind)));
    }
    file.try_lock()
}

/// Lock the lock file of `target` in the own folder, waiting up to `timeout` for whoever holds
/// it ([`Error::Busy`] after that). The file is created if it is missing and never removed.
///
/// Without an own folder, when the lock file cannot be made or opened, and where the filesystem
/// does not support locks (`Unsupported`, as on some NFS, WebDAV and FUSE volumes) the save goes
/// on without a lock: the re-inspection before the rename is then the only protection (see the
/// module documentation). A link at the name and every other error of the lock are errors.
fn acquire_lock(own: Option<&Path>, target: &Path, timeout: Duration) -> Result<TargetLock> {
    let unlocked = TargetLock { _file: None };
    let Some(own) = own else {
        return Ok(unlocked);
    };
    let path = lock_path(own, target);
    let io = |source: io::Error| Error::Io {
        path: path.clone(),
        source,
    };
    if let Some(folder) = path.parent() {
        // A folder that cannot be made shows when the file is opened.
        let _ = create_private_dir(folder);
    }
    let Some(file) = open_lock_file(&path).map_err(io)? else {
        return Ok(unlocked);
    };
    // A timeout too long to add to the clock is no timeout.
    let deadline = Instant::now().checked_add(timeout);
    let mut pause = LOCK_RETRY_START;
    loop {
        match try_lock_file(&file) {
            Ok(()) => break,
            Err(TryLockError::Error(e)) if e.kind() == io::ErrorKind::Unsupported => break,
            Err(TryLockError::Error(e)) => return Err(io(e)),
            Err(TryLockError::WouldBlock) => {
                let wait = match deadline {
                    None => pause,
                    Some(deadline) => {
                        let left = deadline.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            return Err(Error::Busy);
                        }
                        pause.min(left)
                    }
                };
                std::thread::sleep(wait);
                pause = (pause * 2).min(LOCK_RETRY_MAX);
            }
        }
    }
    Ok(TargetLock { _file: Some(file) })
}

/// Open the lock file at `path`, creating it (owner-only) when it is missing; `None` when it can
/// be neither. It is never a symbolic link: nothing is created and nothing is followed, and a
/// link at the name is an error.
fn open_lock_file(path: &Path) -> io::Result<Option<File>> {
    let taken_by_link = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the lock file name is taken by a symbolic link",
        )
    };
    let is_link = || fs::symlink_metadata(path).map(|m| m.file_type().is_symlink());
    for _ in 0..4 {
        if is_link().unwrap_or(false) {
            return Err(taken_by_link());
        }
        // Created exclusively (an existing file or link of that name is `AlreadyExists`).
        let mut create = fs::OpenOptions::new();
        create.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            create.mode(0o600);
        }
        let exists = match create.open(path) {
            Ok(file) => {
                // The umask may have taken bits away.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
                }
                return Ok(Some(file));
            }
            Err(e) => e.kind() == io::ErrorKind::AlreadyExists,
        };
        // It may exist: open it, as it is.
        let mut open = fs::OpenOptions::new();
        open.read(true).write(true);
        let file = match open.open(path) {
            Ok(file) => file,
            // Removed in the meantime: start again.
            Err(e) if exists && e.kind() == io::ErrorKind::NotFound => continue,
            // A file that we may read but not write: a lock needs neither.
            Err(_) => match File::open(path) {
                Ok(file) => file,
                Err(_) => return Ok(None),
            },
        };
        // Whatever was opened is the file at the name, not something a link was swapped in for.
        if !is_same_file_as_name(&file, path) {
            return Err(taken_by_link());
        }
        return Ok(Some(file));
    }
    Ok(None)
}

/// Whether `file`, just opened by `path`, is what `path` names now and not a symbolic link
/// (checked by device and inode; always true off unix).
pub(crate) fn is_same_file_as_name(file: &File, path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (file.metadata(), fs::symlink_metadata(path)) {
            (Ok(opened), Ok(named)) => {
                !named.file_type().is_symlink()
                    && opened.dev() == named.dev()
                    && opened.ino() == named.ino()
            }
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (file, path);
        true
    }
}

/// Resolve `requested` to the real file and lock it. The link is resolved again under the lock,
/// in case it was moved while waiting; the lock is for the file that is written.
fn lock_resolved(requested: &Path, options: &SaveOptions) -> Result<(PathBuf, TargetLock)> {
    for _ in 0..8 {
        let target = resolve_target(requested)?;
        let lock = acquire_lock(options.own_folder.as_deref(), &target, options.lock_timeout)?;
        if resolve_target(requested)? == target {
            return Ok((target, lock));
        }
    }
    Err(Error::Io {
        path: requested.to_path_buf(),
        source: io::Error::other("the path keeps pointing at different files"),
    })
}

// ---- looking at the file ----------------------------------------------------------------------

fn not_a_regular_file(target: &Path) -> Error {
    Error::Io {
        path: target.to_path_buf(),
        source: io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"),
    }
}

/// Open the regular file at `target`: `None` if there is none, an error if it is not a regular
/// file. The type is looked at before the file is opened: opening a FIFO would block until
/// somebody opens the other end, and that would be forever, with the lock held.
fn open_regular(target: &Path) -> Result<Option<(File, Metadata)>> {
    let io = |source: io::Error| Error::Io {
        path: target.to_path_buf(),
        source,
    };
    match fs::metadata(target) {
        Ok(metadata) if !metadata.is_file() => return Err(not_a_regular_file(target)),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
    }
    let file = match File::open(target) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
    };
    let metadata = file.metadata().map_err(io)?;
    if !metadata.is_file() {
        return Err(not_a_regular_file(target));
    }
    Ok(Some((file, metadata)))
}

/// The whole of the regular file at `path`, for opening a database. Anything else (a directory, a
/// FIFO, a device) is [`Error::Io`], and does not block.
pub(crate) fn read_regular_file(path: &Path) -> Result<Vec<u8>> {
    let io = |source: io::Error| Error::Io {
        path: path.to_path_buf(),
        source,
    };
    match open_regular(path)? {
        Some((mut file, metadata)) => read_all(&mut file, &metadata).map_err(io),
        None => Err(io(io::Error::from(io::ErrorKind::NotFound))),
    }
}

/// The most that is reserved up front for a file's content, whatever its length says: a file that
/// is really that large still reads, and one that lies about its length (or has shrunk since)
/// does not make us reserve what is not there.
const READ_CAPACITY_CAP: u64 = 64 * 1024 * 1024;

fn read_all(file: &mut File, metadata: &Metadata) -> io::Result<Vec<u8>> {
    let hint = usize::try_from(metadata.len().min(READ_CAPACITY_CAP)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(hint);
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The file at `target`: `None` if there is none. With `keep_bytes` its content is read into
/// memory (and fingerprinted from that); without, it is only fingerprinted, streamed.
fn read_target(target: &Path, keep_bytes: bool) -> Result<Option<OnDisk>> {
    let Some((mut file, metadata)) = open_regular(target)? else {
        return Ok(None);
    };
    let io = |source| Error::Io {
        path: target.to_path_buf(),
        source,
    };
    let (bytes, fingerprint) = if keep_bytes {
        let bytes = read_all(&mut file, &metadata).map_err(io)?;
        let fingerprint = Fingerprint::of(&bytes);
        (Some(bytes), fingerprint)
    } else {
        (None, Fingerprint::of_reader(file).map_err(io)?)
    };
    Ok(Some(OnDisk {
        bytes,
        fingerprint,
        metadata,
    }))
}

/// The fingerprint of the file at `path`, streamed: `None` if there is none.
fn inspect_fingerprint(path: &Path) -> Result<Option<Fingerprint>> {
    let Some((file, _)) = open_regular(path)? else {
        return Ok(None);
    };
    Fingerprint::of_reader(file)
        .map(Some)
        .map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })
}

// ---- writing -----------------------------------------------------------------------------------

/// Removes a file when dropped, unless it was given away with [`Cleanup::disarm`].
pub(crate) struct Cleanup(pub(crate) Option<PathBuf>);

impl Cleanup {
    pub(crate) fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Create a file exclusively (an existing file, or link, of that name is an error, never
/// followed), owner-only on unix.
pub(crate) fn create_exclusive(path: &Path) -> io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Removes the replacement directory when dropped, if it is empty by then.
struct RemoveDir(Option<PathBuf>);

impl Drop for RemoveDir {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_dir(path);
        }
    }
}

/// A new temporary file in `folder`, or next to `target` if there is no folder or the file cannot
/// be made there, with the guard that removes it.
fn create_temp(target: &Path, folder: Option<&Path>) -> Result<(File, PathBuf, Cleanup)> {
    if let Some(folder) = folder
        && let Ok(name) = sibling(target)
        && let Some(name) = name.file_name()
    {
        let path = folder.join(name);
        if let Ok(file) = create_exclusive(&path) {
            let guard = Cleanup(Some(path.clone()));
            return Ok((file, path, guard));
        }
    }
    let mut last = None;
    for _ in 0..16 {
        let path = sibling(target).map_err(|source| Error::Io {
            path: target.to_path_buf(),
            source,
        })?;
        match create_exclusive(&path) {
            Ok(file) => {
                let guard = Cleanup(Some(path.clone()));
                return Ok((file, path, guard));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(path),
            Err(source) => return Err(Error::Io { path, source }),
        }
    }
    Err(Error::Io {
        path: last.unwrap_or_else(|| target.to_path_buf()),
        source: io::Error::from(io::ErrorKind::AlreadyExists),
    })
}

/// A sync error that only means "this filesystem cannot do that", not "the data is not on disk".
///
/// On macOS `File::sync_all` is `fcntl(F_FULLFSYNC)` with no fallback to `fsync` (checked in the
/// std source of 1.100), and filesystems that do not support it (some network and FAT volumes)
/// answer `ENOTSUP` or `ENOTTY`.
fn sync_unsupported(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
    ) || (cfg!(target_vendor = "apple") && error.raw_os_error() == Some(25))
}

#[cfg(test)]
thread_local! {
    /// Makes [`sync_file`] on this thread answer as on a filesystem that cannot sync.
    static INJECTED_UNSYNCED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Sync the file as well as its filesystem can. `false`: it cannot sync at all, which is not an
/// error, but nothing is known to be on the disk.
pub(crate) fn sync_file(file: &File) -> io::Result<bool> {
    #[cfg(test)]
    if INJECTED_UNSYNCED.get() {
        return Ok(false);
    }
    sync_with(|| file.sync_all(), || plain_sync(file))
}

/// Sync the file that is at `target` now; whether that was done.
fn sync_target(target: &Path) -> bool {
    // `fsync` takes a descriptor that only reads; the flush on Windows asks for write access.
    fs::OpenOptions::new()
        .read(true)
        .write(cfg!(windows))
        .open(target)
        .and_then(|file| sync_file(&file))
        .is_ok_and(|synced| synced)
}

/// `full`, and `plain` where the filesystem refuses that one (see [`sync_unsupported`]).
fn sync_with(
    full: impl FnOnce() -> io::Result<()>,
    plain: impl FnOnce() -> io::Result<()>,
) -> io::Result<bool> {
    match full() {
        Ok(()) => Ok(true),
        Err(e) if sync_unsupported(&e) => match plain() {
            Ok(()) => Ok(true),
            Err(e) if sync_unsupported(&e) => Ok(false),
            Err(e) => Err(e),
        },
        Err(e) => Err(e),
    }
}

/// `fsync(2)`, which std does not offer on macOS.
#[cfg(unix)]
fn plain_sync(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    loop {
        // SAFETY: the descriptor is open for as long as `file` is borrowed.
        if unsafe { libc::fsync(file.as_raw_fd()) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Elsewhere `sync_all` is all there is.
#[cfg(not(unix))]
fn plain_sync(_file: &File) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Steps 5 to 7 of the module documentation. `judged` is the fingerprint of the file that was
/// judged (`None`: there was none), which must still be on disk when the new file goes in. `own` is
/// whether the target is the vault's own file, which decides between [`Error::FileChanged`] and
/// [`Error::FileExists`]. `Ok(false)`: the file is in place, but could not be synced (see
/// [`sync_file`]).
fn commit(
    target: &Path,
    bytes: &[u8],
    permissions: Option<fs::Permissions>,
    judged: Option<&Fingerprint>,
    own: bool,
) -> Result<bool> {
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| Error::Io { path, source }
    };
    let changed = || {
        if own || judged.is_some() {
            Error::FileChanged
        } else {
            Error::FileExists
        }
    };
    let written = Fingerprint::of(bytes);

    // 5. The temporary file. The folder is declared first: it is removed after the file.
    let folder = RemoveDir(crate::replacement::directory(target));
    let (mut file, temp, mut temp_guard) = create_temp(target, folder.0.as_deref())?;
    if let Some(permissions) = permissions {
        file.set_permissions(permissions).map_err(io(&temp))?;
    }
    file.write_all(bytes).map_err(io(&temp))?;
    let synced = sync_file(&file).map_err(io(&temp))?;
    drop(file);

    // 6. The key derivations took time: is the target still what was judged?
    if inspect_fingerprint(target)?.as_ref() != judged {
        return Err(changed());
    }

    // 7. Commit. A rename that reports an error may still have happened (a lost reply from a
    // network filesystem): if the target is what we wrote, the save happened.
    if let Err(source) = fs::rename(&temp, target) {
        match inspect_fingerprint(target) {
            Ok(Some(now)) if now == written => {}
            _ => {
                // With the temporary file elsewhere, a folder that cannot be written shows
                // only here: it is named as a temporary file in it would be, which is how the
                // shells know to speak of the folder.
                let path = match temp.file_name() {
                    Some(name) if folder.0.is_some() => target.with_file_name(name),
                    _ => target.to_path_buf(),
                };
                return Err(Error::Io { path, source });
            }
        }
    }
    temp_guard.disarm();
    sync_directory(target);

    Ok(synced)
}

/// Make the rename durable. Best effort: the file itself has been synced as well as its
/// filesystem can, and some filesystems cannot sync a directory.
pub(crate) fn sync_directory(target: &Path) {
    #[cfg(unix)]
    if let Some(parent) = target.parent()
        && let Ok(directory) = File::open(parent)
    {
        let _ = directory.sync_all();
    }
    #[cfg(not(unix))]
    let _ = target;
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "save-unit-test";

    fn bytes() -> (Vec<u8>, Credentials, Shape) {
        let credentials = Credentials::password(PASSWORD);
        let vault = Vault::create(&credentials, "Verify").unwrap();
        let shape = Shape::of(vault.db());
        (vault.to_bytes().unwrap(), credentials, shape)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_save_leaves_only_the_database_and_no_replacement_folder() {
        let dir = std::env::temp_dir().join(format!("keedex-replace-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("a.kdbx");
        let replaced = || crate::replacement::LAST.with_borrow(Clone::clone).unwrap();

        // A new file, one that is replaced, and a commit that is refused.
        for (judged, bytes) in [(None, b"one"), (Some(Fingerprint::of(b"one")), b"two")] {
            commit(&target, bytes, None, judged.as_ref(), true).unwrap();
            assert_eq!(fs::read(&target).unwrap(), bytes);
            assert!(!replaced().exists());
        }
        assert!(commit(&target, b"three", None, None, true).is_err());
        assert!(!replaced().exists());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn without_a_replacement_folder_the_temporary_file_is_beside_the_target() {
        let target = std::env::temp_dir().join("keedex-fallback.kdbx");
        let missing = std::env::temp_dir().join("keedex-no-such-folder");
        for folder in [None, Some(missing.as_path())] {
            let (_file, path, _guard) = create_temp(&target, folder).unwrap();
            assert_eq!(path.parent(), target.parent());
        }
    }

    /// An owed version that the saved file holds is settled; one it does not hold by digest is
    /// settled only when the file's history has as many versions as memory's (the writer
    /// changed it, nothing was dropped); one that the file lacks because a version was dropped is
    /// not.
    #[test]
    fn owed_versions_are_settled_by_the_file_or_when_nothing_was_dropped() {
        use crate::{EntryChanges, NewEntry};
        let mut vault = Vault::create(&Credentials::password(PASSWORD), "Owed").unwrap();
        let root = vault.groups().root.id;
        let id = vault
            .add_entry(root, NewEntry::new("t").with_password("p0"))
            .unwrap();
        for password in ["p1", "p2"] {
            vault
                .update_entry(id, EntryChanges::new().with_password(password))
                .unwrap();
        }
        let kid = id.to_kdbx();
        let ids = HashSet::from([kid]);
        let held = *vault.db().entry_versions(&ids)[&kid]
            .history
            .iter()
            .next()
            .unwrap();
        let owed = |digest: [u8; 32]| Owed(HashMap::from([(kid, HashSet::from([digest]))]));
        let settled = |owed: &Owed, file: &kdbx::Database| {
            owed.settled_by(file, vault.db()).0.contains_key(&kid)
        };
        let same = vault.db().clone();
        // found by its digest
        assert!(settled(&owed(held), &same));
        // not found, but the history has as many versions: settled (and counted as such)
        assert!(settled(&owed([9; 32]), &same));
        // not found, and the file's history has fewer versions: still owed
        let mut shorter =
            Vault::from_bytes(&vault.to_bytes().unwrap(), &Credentials::password(PASSWORD))
                .unwrap();
        shorter.clear_history(id).unwrap();
        assert!(!settled(&owed([9; 32]), shorter.db()));
        // found in the shorter one? only if it has it: it has none
        assert!(!settled(&owed(held), shorter.db()));
        // `count_in` counts the versions that memory still holds
        assert_eq!(owed(held).count_in(vault.db()), 1);
        assert_eq!(owed([9; 32]).count_in(vault.db()), 0);
        assert_eq!(owed(held).count_in(shorter.db()), 0);
    }

    /// The reason inside a `SaveVerification`.
    fn reason(result: Result<BaseDigests>) -> Error {
        match result {
            Err(Error::SaveVerification { reason }) => *reason,
            other => panic!("expected SaveVerification, got {other:?}"),
        }
    }

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "keedex-save-unit-{tag}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        /// Everything in the directory except lock files, sorted.
        fn names(&self) -> Vec<String> {
            let mut names: Vec<_> = fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| !n.ends_with(".lock"))
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn good_bytes_verify() {
        let (bytes, credentials, shape) = bytes();
        verify_bytes(&bytes, &credentials, &OpenOptions::default(), &shape).unwrap();
    }

    #[test]
    fn corrupted_bytes_do_not_verify() {
        let (bytes, credentials, shape) = bytes();
        let options = OpenOptions::default();

        let mut flipped = bytes.clone();
        let last = flipped.len() - 40;
        flipped[last] ^= 0xff;
        let truncated = bytes[..bytes.len() / 2].to_vec();
        for (what, damaged) in [
            ("flipped", flipped),
            ("truncated", truncated),
            ("empty", Vec::new()),
            ("garbage", b"this is not a database".to_vec()),
        ] {
            let result = verify_bytes(&damaged, &credentials, &options, &shape);
            let text = reason(result).to_string();
            assert!(!text.is_empty(), "{what}");
            assert!(!text.contains(PASSWORD), "{what}");
        }
    }

    #[test]
    fn bytes_made_with_other_credentials_do_not_verify() {
        let (bytes, _, shape) = bytes();
        let result = verify_bytes(
            &bytes,
            &Credentials::password("other"),
            &OpenOptions::default(),
            &shape,
        );
        assert!(matches!(reason(result), Error::WrongCredentials));
    }

    #[test]
    fn bytes_over_the_options_do_not_verify() {
        let (bytes, credentials, shape) = bytes();
        let options = OpenOptions::default().with_max_decompressed_bytes(10);
        let result = verify_bytes(&bytes, &credentials, &options, &shape);
        assert!(matches!(reason(result), Error::TooLarge { limit: 10 }));
    }

    #[test]
    fn the_verification_error_says_the_cause() {
        let error = Error::SaveVerification {
            reason: Box::new(Error::TooLarge { limit: 10 }),
        };
        let text = error.to_string();
        assert!(
            text.starts_with("the saved database would not open again"),
            "{text}"
        );
        assert!(text.contains("decompressed"), "{text}");
        assert!(std::error::Error::source(&error).is_some());
    }

    fn shape(groups: u64, entries: u64, history_versions: u64, attachments: u64) -> Shape {
        Shape {
            groups,
            entries,
            history_versions,
            attachments,
        }
    }

    #[test]
    fn the_shape_comparison_names_what_differs() {
        let expected = shape(3, 10, 7, 2);
        expected.expect(&shape(3, 10, 7, 2)).unwrap();
        let cases = [
            (shape(2, 10, 7, 2), "groups", 3, 2),
            (shape(3, 11, 7, 2), "entries", 10, 11),
            (shape(3, 10, 0, 2), "history versions", 7, 0),
            (shape(3, 10, 7, 3), "attachments", 2, 3),
            // The first difference is the one named.
            (shape(4, 0, 0, 0), "groups", 3, 4),
        ];
        for (found, what, want, got) in cases {
            match expected.expect(&found) {
                Err(Error::SaveMismatch {
                    what: w,
                    expected,
                    found,
                }) => assert_eq!((w.as_str(), expected, found), (what, want, got)),
                other => panic!("{what}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_shape_mismatch_is_a_verification_error() {
        let (bytes, credentials, shape) = bytes();
        let wrong = Shape {
            entries: shape.entries + 1,
            ..shape
        };
        let result = verify_bytes(&bytes, &credentials, &OpenOptions::default(), &wrong);
        match reason(result) {
            Error::SaveMismatch { what, .. } => assert_eq!(what, "entries"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_shape_counts_groups_entries_history_and_attachments() {
        let credentials = Credentials::password("shape");
        let mut vault = Vault::create(&credentials, "Shape").unwrap();
        assert_eq!(Shape::of(vault.db()), shape(1, 0, 0, 0));
        vault.add_test_entry("a", "u", "p");
        vault.add_test_entry("b", "u", "p");
        let group = vault.db_mut().root_mut().add_group().id();
        let mut group = vault.db_mut().group_mut(group).unwrap();
        group.add_entry();
        assert_eq!(Shape::of(vault.db()), shape(2, 3, 0, 0));
    }

    #[test]
    fn a_fingerprint_tells_content_and_length() {
        let a = Fingerprint::of(b"abc");
        assert_eq!(a, Fingerprint::of_reader(&b"abc"[..]).unwrap());
        assert_ne!(a, Fingerprint::of(b"abd"));
        assert_ne!(a, Fingerprint::of(b"abc "));
        assert_eq!(Fingerprint::of(b"").len, 0);
    }

    #[test]
    fn lock_names_are_of_a_fixed_set_and_name_no_database() {
        let own = Path::new("/own");
        let mut seen = HashSet::new();
        for n in 0..1000 {
            let target = PathBuf::from(format!("/some/dir/passwords-{n}.kdbx"));
            let lock = lock_path(own, &target);
            assert_eq!(lock.parent(), Some(Path::new("/own/locks")));
            let name = lock.file_name().unwrap().to_str().unwrap().to_string();
            let slot = name.strip_suffix(".lock").unwrap();
            assert_eq!(slot.len(), 2, "{name}");
            assert!(u8::from_str_radix(slot, 16).unwrap() < LOCK_SLOTS, "{name}");
            assert_eq!(lock, lock_path(own, &target), "the same every time");
            seen.insert(name);
        }
        assert!(seen.len() > 32 && seen.len() <= 64, "{}", seen.len());
    }

    #[test]
    fn temporary_names_have_a_fixed_length_and_tell_the_file_name() {
        let target = PathBuf::from(format!("/d/{}", "x".repeat(240)));
        let name = sibling(&target).unwrap();
        let name = name.file_name().unwrap().to_str().unwrap().to_string();
        assert_eq!(name.len(), ".keedex-".len() + 16 + 1 + 16 + ".tmp".len());
        let prefix = format!(".keedex-{}-", name_hash(&target));
        assert!(
            name.starts_with(&prefix) && name.ends_with(".tmp"),
            "{name}"
        );
        assert_ne!(sibling(&target).unwrap(), sibling(&target).unwrap());
        // By the name, not by the folder.
        let elsewhere = Path::new("/elsewhere").join("x".repeat(240));
        assert_eq!(name_hash(&target), name_hash(&elsewhere));
    }

    #[test]
    fn only_a_filesystem_that_cannot_sync_is_forgiven() {
        assert!(sync_unsupported(&io::Error::from(
            io::ErrorKind::Unsupported
        )));
        assert!(sync_unsupported(&io::Error::from(
            io::ErrorKind::InvalidInput
        )));
        assert!(!sync_unsupported(&io::Error::from(
            io::ErrorKind::StorageFull
        )));
        assert!(!sync_unsupported(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
        assert!(!sync_unsupported(&io::Error::other("disk on fire")));
        #[cfg(target_vendor = "apple")]
        {
            assert!(sync_unsupported(&io::Error::from_raw_os_error(25)));
            assert!(!sync_unsupported(&io::Error::from_raw_os_error(5))); // EIO
        }
    }

    #[test]
    fn a_plain_sync_stands_in_for_a_refused_full_one() {
        let ok = || Ok(());
        let unsupported = || Err(io::Error::from(io::ErrorKind::Unsupported));
        let broken = || Err(io::Error::other("disk on fire"));
        let not_asked = || -> io::Result<()> { panic!("the plain sync was not needed") };
        assert!(sync_with(ok, not_asked).unwrap());
        assert!(sync_with(unsupported, ok).unwrap());
        assert!(!sync_with(unsupported, unsupported).unwrap());
        assert!(sync_with(broken, not_asked).is_err());
        assert!(sync_with(unsupported, broken).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_plain_sync_works_on_a_file() {
        let dir = Dir::new("plain-sync");
        let file = File::create(dir.0.join("file")).unwrap();
        plain_sync(&file).unwrap();
    }

    /// A filesystem that cannot sync, injected: what the taken copies hold is not known to be on
    /// the disk until the file is synced, by this vault or a later one.
    #[test]
    fn an_unsynced_save_keeps_the_taken_copies_until_a_synced_one() {
        use crate::NewEntry;
        let dir = Dir::new("unsynced");
        let path = dir.0.join("db.kdbx");
        let own = dir.0.join("own");
        let credentials = Credentials::password(PASSWORD);
        let options = || SaveOptions::default().with_own_folder(Some(own.clone()));
        let copies = || fs::read_dir(own.join("unsaved")).unwrap().count();
        let open = || {
            let mut vault = Vault::open(&path, &credentials).unwrap();
            vault.set_save_options(options());
            vault
        };
        let add = |vault: &mut Vault, title: &str| {
            let root = vault.groups().root.id;
            vault.add_entry(root, NewEntry::new(title)).unwrap();
        };
        Vault::create(&credentials, "Unsynced")
            .unwrap()
            .save_as(&path)
            .unwrap();
        let mut first = open();
        add(&mut first, "waits");
        assert!(first.keep_waiting_copy().unwrap());

        let mut vault = open();
        assert!(vault.take_in_waiting_copies());
        INJECTED_UNSYNCED.set(true);
        assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
        assert_eq!(copies(), 1);
        // A save that finds nothing to write does not know more.
        assert_eq!(vault.save().unwrap(), SaveOutcome::NothingToSave);
        assert_eq!(copies(), 1);
        assert!(vault.has_waiting_copies_taken());
        // A new copy that was not synced does not replace the one that was.
        add(&mut vault, "later");
        assert!(vault.keep_waiting_copy().unwrap());
        assert_eq!(copies(), 2);
        assert!(vault.has_waiting_copies_taken());

        INJECTED_UNSYNCED.set(false);
        assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
        assert!(!vault.has_waiting_copies_taken());
        // The one that was never taken in is left for the next open.
        assert_eq!(copies(), 1);

        // An unsynced save, and then another vault, as another process has it: the file lacks
        // nothing, but was never synced.
        let mut writer = open();
        writer.take_in_waiting_copies();
        add(&mut writer, "again");
        INJECTED_UNSYNCED.set(true);
        assert_eq!(writer.save().unwrap(), SaveOutcome::Saved);
        assert_eq!(copies(), 1);
        drop(writer);
        let mut reader = open();
        assert!(!reader.take_in_waiting_copies());
        assert!(reader.has_waiting_copies_taken());
        assert_eq!(reader.save().unwrap(), SaveOutcome::NothingToSave);
        assert_eq!(copies(), 1);
        INJECTED_UNSYNCED.set(false);
        assert_eq!(reader.save().unwrap(), SaveOutcome::NothingToSave);
        assert_eq!(copies(), 0);
    }

    // `commit` after partial progress: the temporary file is written, then something is wrong.

    #[test]
    fn a_target_that_changed_after_the_temporary_file_is_written_is_cleaned_up() {
        let dir = Dir::new("changed-after-temp");
        let target = dir.0.join("db.kdbx");
        fs::write(&target, b"the file as it was judged").unwrap();
        fs::write(dir.0.join("db.kdbx.bak"), b"an older version's backup").unwrap();
        let judged = Fingerprint::of(b"the file as it was judged");

        // Somebody changes the file after it was judged.
        fs::write(&target, b"the file after somebody wrote to it").unwrap();
        let result = commit(&target, b"new bytes", None, Some(&judged), true);
        assert!(matches!(result, Err(Error::FileChanged)), "{result:?}");
        assert_eq!(
            fs::read(&target).unwrap(),
            b"the file after somebody wrote to it"
        );
        assert_eq!(
            fs::read(dir.0.join("db.kdbx.bak")).unwrap(),
            b"an older version's backup"
        );
        assert_eq!(dir.names(), ["db.kdbx", "db.kdbx.bak"]);

        // A file that appeared where there was none is `FileExists` for a file that is not ours.
        let other = dir.0.join("other.kdbx");
        fs::write(&other, b"x").unwrap();
        let result = commit(&other, b"new bytes", None, None, false);
        assert!(matches!(result, Err(Error::FileExists)), "{result:?}");
        assert_eq!(fs::read(&other).unwrap(), b"x");
        assert_eq!(dir.names(), ["db.kdbx", "db.kdbx.bak", "other.kdbx"]);
    }

    #[test]
    fn a_file_that_vanished_is_a_change_and_nothing_is_left_behind() {
        let dir = Dir::new("vanished");
        let target = dir.0.join("db.kdbx");
        let judged = Fingerprint::of(b"judged");
        let result = commit(&target, b"new bytes", None, Some(&judged), true);
        assert!(matches!(result, Err(Error::FileChanged)), "{result:?}");
        assert_eq!(dir.names(), Vec::<String>::new());
    }

    /// Make the lock attempts of this thread answer `kind`, until dropped.
    struct InjectedLockError;

    impl InjectedLockError {
        fn new(kind: io::ErrorKind) -> Self {
            INJECTED_LOCK_ERROR.with(|injected| injected.set(Some(kind)));
            Self
        }
    }

    impl Drop for InjectedLockError {
        fn drop(&mut self) {
            INJECTED_LOCK_ERROR.with(|injected| injected.set(None));
        }
    }

    #[test]
    fn a_filesystem_without_locks_does_not_stop_a_save() {
        let dir = Dir::new("no-locks");
        let target = dir.0.join("db.kdbx");
        let _unsupported = InjectedLockError::new(io::ErrorKind::Unsupported);
        let own = dir.0.join("own");
        // The acquisition itself goes on without the lock.
        acquire_lock(Some(&own), &target, Duration::ZERO).unwrap();

        // And so does a whole save: a new file, then a replacement of it, then a save as.
        let credentials = Credentials::password(PASSWORD);
        let mut vault = Vault::create(&credentials, "No locks").unwrap();
        vault.set_save_options(SaveOptions::default().with_own_folder(Some(own)));
        assert_eq!(vault.save_as(&target).unwrap(), SaveOutcome::Saved);
        vault.add_test_entry("one", "u", "p");
        assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
        assert!(!vault.is_dirty());
        Vault::open(&target, &credentials).unwrap();
    }

    #[test]
    fn every_other_lock_error_stays_an_error() {
        let dir = Dir::new("lock-errors");
        let target = dir.0.join("db.kdbx");
        let own = dir.0.join("own");
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::Other,
        ] {
            let _injected = InjectedLockError::new(kind);
            match acquire_lock(Some(&own), &target, Duration::ZERO) {
                Err(Error::Io { source, .. }) => assert_eq!(source.kind(), kind),
                other => panic!("{kind:?}: {other:?}"),
            }
            let mut vault = Vault::create(&Credentials::password(PASSWORD), "E").unwrap();
            vault.set_save_options(SaveOptions::default().with_own_folder(Some(own.clone())));
            assert!(matches!(vault.save_as(&target), Err(Error::Io { .. })));
            assert!(!target.exists());
            assert!(vault.is_dirty());
        }
    }

    #[test]
    fn a_lock_that_is_taken_is_waited_for_up_to_the_timeout() {
        let dir = Dir::new("lock-timeout");
        let target = dir.0.join("db.kdbx");
        let own = dir.0.join("own");
        let lock = |timeout| acquire_lock(Some(&own), &target, timeout);
        let held = lock(Duration::ZERO).unwrap();

        let start = Instant::now();
        let result = lock(Duration::from_millis(250));
        let waited = start.elapsed();
        assert!(matches!(result, Err(Error::Busy)));
        assert!(waited >= Duration::from_millis(250), "{waited:?}");
        assert!(waited < Duration::from_secs(10), "{waited:?}");
        // A zero timeout does not wait at all.
        assert!(matches!(lock(Duration::ZERO), Err(Error::Busy)));
        // Without an own folder there is nothing to wait for.
        acquire_lock(None, &target, Duration::ZERO).unwrap();
        // Once released, the lock can be had again.
        drop(held);
        lock(Duration::ZERO).unwrap();
    }

    #[test]
    fn a_timeout_too_long_for_the_clock_is_no_timeout() {
        let dir = Dir::new("lock-forever");
        let target = dir.0.join("db.kdbx");
        // Must not panic on `Instant + Duration::MAX`; the lock is free, so it is had at once.
        acquire_lock(Some(&dir.0.join("own")), &target, Duration::MAX).unwrap();
    }

    #[test]
    fn a_file_is_read_into_memory_only_when_asked_to() {
        let dir = Dir::new("read-target");
        let target = dir.0.join("db.kdbx");
        fs::write(&target, b"some bytes").unwrap();
        let kept = read_target(&target, true).unwrap().unwrap();
        let streamed = read_target(&target, false).unwrap().unwrap();
        assert_eq!(kept.bytes(), b"some bytes");
        assert!(streamed.bytes.is_none());
        assert_eq!(kept.fingerprint, streamed.fingerprint);
        assert_eq!(kept.fingerprint, Fingerprint::of(b"some bytes"));
        assert!(
            read_target(&dir.0.join("none"), false).unwrap().is_none(),
            "no file, no answer"
        );
    }

    #[test]
    fn the_own_file_is_known_by_any_of_its_names() {
        let dir = Dir::new("own-file");
        let target = dir.0.join("db.kdbx");
        let mut vault = Vault::create(&Credentials::password(PASSWORD), "Own").unwrap();
        assert!(!vault.is_own_file(&target), "no file yet");
        vault.save_as(&target).unwrap();
        assert!(vault.is_own_file(&target));
        assert!(vault.is_own_file(dir.0.join(".").join("db.kdbx")));
        assert!(!vault.is_own_file(dir.0.join("other.kdbx")));
        fs::write(dir.0.join("other.kdbx"), b"x").unwrap();
        assert!(!vault.is_own_file(dir.0.join("other.kdbx")));
        #[cfg(unix)]
        {
            let link = dir.0.join("link.kdbx");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(vault.is_own_file(&link));
            let hard = dir.0.join("hard.kdbx");
            fs::hard_link(&target, &hard).unwrap();
            assert!(vault.is_own_file(&hard));
            // The file is gone: its path still names it.
            fs::remove_file(&target).unwrap();
            assert!(vault.is_own_file(&target));
        }
    }

    #[test]
    fn a_path_must_name_a_file() {
        for bad in [
            "/d/x.kdbx/",
            "/d/x.kdbx/.",
            "/d/x.kdbx/..",
            "/d/.",
            "/d/..",
            "/",
            "/d//",
        ] {
            match absolute(Path::new(bad)) {
                Err(Error::Io { source, .. }) => {
                    assert_eq!(source.kind(), io::ErrorKind::InvalidInput, "{bad}")
                }
                other => panic!("{bad}: {other:?}"),
            }
        }
        for good in ["/d/x.kdbx", "/d/.hidden", "/d/..x", "/d/x..", "/d/./x.kdbx"] {
            assert!(absolute(Path::new(good)).is_ok(), "{good}");
        }
    }
}
