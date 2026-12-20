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
//! locking, an atomic replace and the backup. The whole save runs inside an advisory lock on a
//! sibling lock file, and goes like this:
//!
//! 1. Resolve the target: a symlink is followed, so the file it points to is written and the
//!    link stays a link. Take the lock (below) on the resolved target.
//! 2. **Inspect**: read the file once into memory (it must be a regular file) and fingerprint it
//!    (SHA-256 and length, not the modification time).
//! 3. **Judge**: a file that is not the one this vault read or wrote last stops the save with
//!    [`Error::FileChanged`] unless the caller chose to overwrite (the merge step goes in
//!    `Vault::reconcile`, which is handed the very bytes that were judged).
//! 4. **Serialise** and **verify**: parse the bytes again with the vault's own credentials and
//!    options and compare the shape (groups, entries, history versions, attachments). A file
//!    that cannot be reopened never reaches the disk ([`Error::SaveVerification`]). This costs one
//!    more key derivation, so a save takes about twice as long as [`Vault::to_bytes`] alone.
//! 5. **Write the temporary file** `.keedex-<16 hex>.tmp` in the target's directory (unpredictable
//!    name, created exclusively and owner-only, never through an existing link), `write_all`,
//!    `sync_all`.
//! 6. **Re-inspect** the target: it must still be what was judged.
//! 7. **Stage the backup**, if one is due (see [`SaveOptions::backup`]): a hard link to the old
//!    file under `.keedex-<16 hex>.bak.tmp`, or a copy where hard links do not work. The staged
//!    file is fingerprinted and must be the bytes that were judged.
//! 8. **Commit**: rename the temporary file over the target, then fsync the directory (unix).
//! 9. Rename the staged file to `<name>.bak`. Only now does the previous `.bak` go.
//!
//! Only after step 8 does the vault count as saved (not dirty, new fingerprint, new path), and
//! the lock is released after that bookkeeping. Whatever fails before step 8 completes, the file
//! under the real name is the old complete file, the previous `.bak` is untouched, and the
//! temporary and staged files are removed. A failure in step 9 leaves a saved database without
//! a new backup ([`SaveOutcome::SavedWithoutBackup`]).
//!
//! # The lock
//!
//! A save is a read-judge-write sequence; without a lock two programs that both judge the file
//! unchanged both write, and the second silently destroys the first one's work. So the whole
//! save runs while holding an exclusive advisory lock (`File::lock`: `flock` on unix,
//! `LockFileEx` on Windows) on a hidden sibling file `.<name>.lock` (or
//! `.keedex-<16 hex of a hash of the name>.lock` when that name would be too long for the
//! filesystem), created if missing (`0600`, empty) and **never deleted**: deleting a lock file
//! races with whoever is about to lock it. A second saver waits, then finds a changed file and
//! gets [`Error::FileChanged`].
//!
//! The lock belongs to the open file, and the operating system drops it when the process dies,
//! however it dies: **a stale lock cannot exist**, and a lock file that is left over from a crash
//! means nothing. The lock is advisory: programs other than Keedex do not take it, which is why
//! the file is checked again before it is replaced and the backup is of the staged bytes. Some
//! network filesystems do not implement advisory locks well; there the guarantee is the weaker
//! one of the re-inspection.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use kdbx::Credentials;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::options::OpenOptions;
use crate::vault::Vault;

/// The longest file name the filesystems we run on accept, in bytes.
const NAME_MAX: usize = 255;

/// What a save did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SaveOutcome {
    /// The database was written to disk, and the backup (if one was due) was made.
    Saved,
    /// The database was written to disk, but the backup that was due could not be made: the
    /// name `<name>.bak` would be too long for the filesystem, or putting the staged copy in
    /// place failed after the new file was already in place. The previous `.bak` (if any) is
    /// untouched; the copy that could not be put in place is removed. The save itself succeeded:
    /// the vault is clean. A shell can tell the user that there is no new backup.
    SavedWithoutBackup,
    /// Nothing was written: the vault has no unsaved changes (and, for [`Vault::save`], the
    /// file on disk is the one it read or wrote last).
    NothingToSave,
}

/// How the vault saves. Settable with [`Vault::set_save_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SaveOptions {
    /// Keep the file that is replaced as `<name>.bak` next to it. Default `true`.
    ///
    /// **When a backup is made.** `.bak` holds the last version that somebody else wrote: a
    /// previous session, another program, another client. So a backup is made only when the file
    /// that is about to be replaced is *not* the file this vault itself wrote last: on the
    /// first save after opening, and whenever a version written by someone else is replaced
    /// ([`Vault::save_overwriting`], [`Vault::save_as_overwriting`], or a save to a path where
    /// another file exists). The vault's own consecutive saves do not touch `.bak`, so the
    /// version from before the session, or the other writer's version that was overwritten, is
    /// not pushed out by the next ordinary save. The backup is of exactly the bytes that were
    /// judged and replaced, and the old `.bak` is replaced atomically by rename; if no backup is
    /// due, or this is off, `.bak` is left as it is. A vault that is saved with this off and
    /// later with it on makes no backup of its own earlier writes.
    ///
    /// **The backup is a copy under the OLD credentials.** After
    /// [`Vault::set_credentials`], `.bak` (and any version history the user's cloud keeps) can
    /// still be opened with the previous password or key file. A shell that changes credentials
    /// because the old ones leaked should offer [`Vault::remove_backup`] after the save has
    /// succeeded, and tell the user about the cloud copies.
    pub backup: bool,
}

impl Default for SaveOptions {
    fn default() -> Self {
        Self { backup: true }
    }
}

impl SaveOptions {
    /// Set [`SaveOptions::backup`].
    #[must_use]
    pub fn with_backup(mut self, backup: bool) -> Self {
        self.backup = backup;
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
/// with [`Vault::commit_saved`].
///
/// `Debug` shows the length only.
#[non_exhaustive]
pub struct PreparedSave {
    bytes: Vec<u8>,
    fingerprint: Fingerprint,
    /// The vault's change count when the bytes were made.
    changes: u64,
}

impl PreparedSave {
    /// The encrypted file to store. Verified: these bytes open again with the vault's
    /// credentials and options.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Take the bytes out.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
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

/// What the vault remembers about the file it came from, and how it saves.
#[derive(Debug)]
pub(crate) struct SaveState {
    /// The file as the vault read or wrote it last. `None` when the vault has no file.
    pub(crate) fingerprint: Option<Fingerprint>,
    /// The remembered file is one this vault wrote itself (not one it was opened from).
    pub(crate) ours: bool,
    pub(crate) options: SaveOptions,
}

impl SaveState {
    /// A vault with no file.
    pub(crate) fn new() -> Self {
        Self {
            fingerprint: None,
            ours: false,
            options: SaveOptions::default(),
        }
    }

    /// A vault read from these bytes.
    pub(crate) fn read_from(data: &[u8]) -> Self {
        Self {
            fingerprint: Some(Fingerprint::of(data)),
            ours: false,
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
    bytes: Vec<u8>,
    fingerprint: Fingerprint,
    metadata: Metadata,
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
    ///   length), nothing is prepared and the answer is [`Error::FileChanged`], the place where
    ///   merging the two will go. A vault that never had a file ([`Vault::create`]) and a
    ///   `current` that exists is a changed file too.
    /// * If the vault has no unsaved changes and the file is there and unchanged, the answer is
    ///   `Ok(None)`: nothing to store.
    /// * Otherwise the database is serialised and verified (parsed again with the vault's
    ///   credentials and options, which costs one more key derivation; [`Error::SaveVerification`])
    ///   and returned. Nothing about the vault changes yet: it is still dirty and remembers the old
    ///   file.
    ///
    /// After storing exactly [`PreparedSave::bytes`], call [`Vault::commit_saved`]. No backup is
    /// made: that is the shell's file, not ours.
    pub fn prepare_save(&mut self, current: Option<&[u8]>) -> Result<Option<PreparedSave>> {
        match self.judge(current, false)? {
            Judgement::NothingToSave => Ok(None),
            Judgement::Write => self.serialise_verified().map(Some),
        }
    }

    /// Like [`Vault::prepare_save`], but does not look at the stored file: for "overwrite
    /// anyway". `Ok(None)` when the vault has no unsaved changes, whatever is stored.
    pub fn prepare_save_overwriting(&mut self) -> Result<Option<PreparedSave>> {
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
    pub fn commit_saved(&mut self, prepared: &PreparedSave) {
        self.save.fingerprint = Some(prepared.fingerprint.clone());
        self.save.ours = true;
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
            return Ok(Judgement::Write);
        }
        Ok(if self.is_dirty() {
            Judgement::Write
        } else {
            Judgement::NothingToSave
        })
    }

    /// The stored file is not the one this vault read or wrote last. This is where merging the
    /// two goes: it is handed `current`, the very bytes that were judged, would merge them into
    /// the database (through `db_mut`) and return `Ok(())` so that the save goes on with the
    /// merged database. Until then a changed file is an error and nothing is written.
    fn reconcile(&mut self, _current: &[u8]) -> Result<()> {
        Err(Error::FileChanged)
    }

    /// Serialise and verify.
    fn serialise_verified(&self) -> Result<PreparedSave> {
        let changes = self.change_count();
        let bytes = self.to_bytes()?;
        verify_bytes(
            &bytes,
            &self.credentials,
            &self.options,
            &Shape::of(self.db()),
        )?;
        Ok(PreparedSave {
            fingerprint: Fingerprint::of(&bytes),
            bytes,
            changes,
        })
    }

    // ---- the file driver --------------------------------------------------------------------

    /// Write the database to the file it was opened from, or last saved to.
    ///
    /// Returns [`Error::NoPath`] if the vault has no file (made by [`Vault::from_bytes`] or
    /// [`Vault::create`]; use [`Vault::save_as`]). If the file on disk is no longer the one the
    /// vault read or wrote last, nothing is written and the answer is [`Error::FileChanged`]
    /// ([`Vault::save_overwriting`] saves anyway). A file that has disappeared is created again.
    /// A vault without unsaved changes whose file is unchanged returns
    /// [`SaveOutcome::NothingToSave`]; one without changes whose file *has* changed returns
    /// [`Error::FileChanged`], so that a shell knows to reload.
    ///
    /// The whole save runs inside an advisory lock on a sibling lock file (see the module
    /// documentation): two processes saving the same file at the same time cannot both succeed,
    /// the second gets [`Error::FileChanged`]. The bytes are verified before the disk is touched
    /// (see [`Error::SaveVerification`]). The file that is replaced is kept as `<name>.bak` when
    /// [`SaveOptions::backup`] says so. If the path is a symlink, the file it points to is
    /// written. On unix the permissions of the existing file are kept (a new file is `0600`); a
    /// file without any write permission is refused. Owner, group, extended attributes and ACLs
    /// of the existing file are not carried over to the new file.
    ///
    /// Durability: the new file is `fsync`ed before it replaces the old one. Where the
    /// filesystem cannot sync at all (macOS asks for a full flush, which some filesystems
    /// refuse; the error kind is `Unsupported` or `InvalidInput`), that single failure is
    /// ignored and the save goes on; any other error from syncing stops the save.
    ///
    /// On any failure before the new file is in place the original file and the previous `.bak`
    /// are intact and no temporary file is left behind.
    pub fn save(&mut self) -> Result<SaveOutcome> {
        let path = self.path.clone().ok_or(Error::NoPath)?;
        self.write_to(&path, false)
    }

    /// Like [`Vault::save`], but does not stop at a file that changed on disk: it replaces it
    /// (the version that is replaced is the one found under the lock, and is kept as
    /// `<name>.bak` if backups are on, so the other writer's copy is not lost). For a shell's
    /// "overwrite anyway".
    ///
    /// A vault without unsaved changes never writes: this returns [`SaveOutcome::NothingToSave`]
    /// whatever is on disk, because all it could do is replace a newer file with this vault's
    /// older copy.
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
    /// made absolute against the working directory now. A path that ends with a separator names
    /// a directory and is an error.
    pub fn save_as(&mut self, path: impl AsRef<Path>) -> Result<SaveOutcome> {
        self.write_to(path.as_ref(), false)
    }

    /// Like [`Vault::save_as`], but replaces a file that exists at `path` (keeping it as
    /// `<name>.bak` if backups are on). Onto the vault's own path it behaves like
    /// [`Vault::save_overwriting`], including that it writes nothing when the vault is clean.
    pub fn save_as_overwriting(&mut self, path: impl AsRef<Path>) -> Result<SaveOutcome> {
        self.write_to(path.as_ref(), true)
    }

    /// Change how the vault saves.
    pub fn set_save_options(&mut self, options: SaveOptions) {
        self.save.options = options;
    }

    /// How the vault saves.
    pub fn save_options(&self) -> &SaveOptions {
        &self.save.options
    }

    /// Where the backup of the vault's file is, or would be: `<name>.bak` next to the real file
    /// (the target of a symlink, not the link). `None` when the vault has no path, the path
    /// cannot be resolved, or `<name>.bak` would be too long a file name.
    pub fn backup_path(&self) -> Option<PathBuf> {
        let target = resolve_target(self.path.as_deref()?).ok()?;
        backup_path_of(&target)
    }

    /// Delete the backup of the vault's file ([`Vault::backup_path`]). `Ok(true)` if there was
    /// one and it is gone, `Ok(false)` if there was none. [`Error::NoPath`] if the vault has no
    /// file. Takes the same lock as a save.
    ///
    /// For a shell to offer after a successful save that changed the credentials: the backup
    /// is the previous file, readable with the OLD password and key file. (Copies in a cloud
    /// service's version history are not reachable from here.) The next ordinary save does not
    /// make a new backup, since the file on disk is the vault's own.
    pub fn remove_backup(&mut self) -> Result<bool> {
        let path = self.path.clone().ok_or(Error::NoPath)?;
        let (target, _lock) = lock_resolved(&path)?;
        let Some(backup) = backup_path_of(&target) else {
            return Ok(false);
        };
        match fs::remove_file(&backup) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(Error::Io {
                path: backup,
                source,
            }),
        }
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
    /// **The old credentials keep working on old copies.** The `<name>.bak` file next to the
    /// database, and any version history of a cloud service that syncs the folder, still open
    /// with the previous password or key file. A shell should say so, and can offer
    /// [`Vault::remove_backup`] once the save has succeeded.
    ///
    /// **A newly generated key file must be stored safely before saving with it.** Once saved,
    /// the database cannot be opened without that key file; a shell that generates one has to
    /// have written it somewhere durable (and shown the user where) first.
    pub fn set_credentials(&mut self, credentials: Credentials) -> Result<()> {
        if credentials.is_empty() {
            return Err(Error::NoCredentials);
        }
        let credentials = credentials.without_empty_password();
        credentials.validate()?;
        self.credentials = credentials;
        self.db_mut().meta.master_key_changed = Some(kdbx::db::Times::now());
        Ok(())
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
        let requested = absolute(requested)?;
        let (target, _lock) = lock_resolved(&requested)?;
        let own = self
            .path
            .as_deref()
            .and_then(|p| resolve_target(p).ok())
            .is_some_and(|p| p == target);

        // Inspect and judge.
        let current = read_target(&target)?;
        if own {
            let judgement = self.judge(current.as_ref().map(|c| c.bytes.as_slice()), overwrite)?;
            if judgement == Judgement::NothingToSave {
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

        // A backup is due when a file is about to be replaced that this vault did not write.
        let judged = current.as_ref().map(|c| &c.fingerprint);
        let ours_on_disk = own && self.save.ours && judged == self.save.fingerprint.as_ref();
        let backup = self.save.options.backup && current.is_some() && !ours_on_disk;
        let permissions = current.as_ref().map(|c| c.metadata.permissions());

        let outcome = commit(&target, prepared.bytes(), permissions, judged, backup, own)?;

        self.commit_saved(&prepared);
        self.path = Some(requested);
        Ok(outcome)
    }
}

/// Parse `bytes` again with the credentials and options they were made with and check that the
/// database has the shape `expected`. The point is that what is about to replace a good file can
/// be opened again, and has not lost structure on the way.
///
/// Costs one key derivation.
pub(crate) fn verify_bytes(
    bytes: &[u8],
    credentials: &Credentials,
    options: &OpenOptions,
    expected: &Shape,
) -> Result<()> {
    let verification = |reason: Error| Error::SaveVerification {
        reason: Box::new(reason),
    };
    let (db, _) = kdbx::open_resolved_with_limits(bytes, credentials, &options.into())
        .map_err(|error| verification(Error::from(error)))?;
    expected.expect(&Shape::of(&db)).map_err(verification)
}

// ---- paths -------------------------------------------------------------------------------------

/// `path` made absolute against the working directory. Symlinks are not resolved. A path that
/// ends with a separator names a directory, not a file.
fn absolute(path: &Path) -> Result<PathBuf> {
    let io = |source: io::Error| Error::Io {
        path: path.to_path_buf(),
        source,
    };
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.ends_with(b"/") || (cfg!(windows) && bytes.ends_with(b"\\")) {
        return Err(io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path ends with a separator, so it names a directory",
        )));
    }
    std::path::absolute(path).map_err(io)
}

/// The real file for `path`: every symlink followed, also a dangling one (its target is then
/// created) and also when the file itself does not exist yet (its directory is resolved).
fn resolve_target(path: &Path) -> Result<PathBuf> {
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

/// `<name>.bak` next to `target`; `None` when that name would be longer than a file name can be.
fn backup_path_of(target: &Path) -> Option<PathBuf> {
    let mut name = target.file_name()?.to_owned();
    name.push(".bak");
    (name.len() <= NAME_MAX).then(|| target.with_file_name(name))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A fresh name next to `target`: `.keedex-<16 hex digits>.<suffix>`. Fixed length, whatever the
/// name of the database, so that it can never exceed the limit of the filesystem.
fn sibling(target: &Path, suffix: &str) -> io::Result<PathBuf> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(target.with_file_name(format!(".keedex-{}.{suffix}", hex(&random))))
}

// ---- the lock ----------------------------------------------------------------------------------

/// The lock file for `target`: `.<name>.lock`, or, when that would be too long a name,
/// `.keedex-<16 hex digits of a hash of the name>.lock`.
fn lock_path(target: &Path) -> PathBuf {
    let name = target.file_name().unwrap_or_default();
    let mut long = OsString::from(".");
    long.push(name);
    long.push(".lock");
    if long.len() <= NAME_MAX {
        return target.with_file_name(long);
    }
    let digest = Sha256::digest(name.as_encoded_bytes());
    target.with_file_name(format!(".keedex-{}.lock", hex(&digest[..8])))
}

/// An exclusive advisory lock, held until dropped.
struct TargetLock {
    _file: File,
}

/// Lock the sibling lock file of `target`, waiting for whoever holds it. The lock file is
/// created if it is missing and never removed.
fn acquire_lock(target: &Path) -> Result<TargetLock> {
    let path = lock_path(target);
    let io = |source: io::Error| Error::Io {
        path: path.clone(),
        source,
    };
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = match options.open(&path) {
        Ok(file) => file,
        // Somebody else's lock file that we may read but not write: a lock needs neither.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => match File::open(&path) {
            Ok(file) => file,
            Err(_) => return Err(io(e)),
        },
        Err(e) => return Err(io(e)),
    };
    file.lock().map_err(io)?;
    Ok(TargetLock { _file: file })
}

/// Resolve `requested` to the real file and lock it. The link is resolved again under the lock,
/// in case it was moved while waiting; the lock is for the file that is written.
fn lock_resolved(requested: &Path) -> Result<(PathBuf, TargetLock)> {
    for _ in 0..8 {
        let target = resolve_target(requested)?;
        let lock = acquire_lock(&target)?;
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

/// Open the regular file at `target`: `None` if there is none, an error if it is not a regular
/// file.
fn open_regular(target: &Path) -> Result<Option<(File, Metadata)>> {
    let io = |source: io::Error| Error::Io {
        path: target.to_path_buf(),
        source,
    };
    let file = match File::open(target) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(e)),
    };
    let metadata = file.metadata().map_err(io)?;
    if !metadata.is_file() {
        return Err(io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    Ok(Some((file, metadata)))
}

/// The file at `target`, read once into memory: `None` if there is none.
fn read_target(target: &Path) -> Result<Option<OnDisk>> {
    let Some((mut file, metadata)) = open_regular(target)? else {
        return Ok(None);
    };
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    file.read_to_end(&mut bytes).map_err(|source| Error::Io {
        path: target.to_path_buf(),
        source,
    })?;
    Ok(Some(OnDisk {
        fingerprint: Fingerprint::of(&bytes),
        bytes,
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
struct Cleanup(Option<PathBuf>);

impl Cleanup {
    fn disarm(&mut self) {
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
fn create_exclusive(path: &Path) -> io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// A new temporary file next to `target`, with the guard that removes it.
fn create_temp(target: &Path, suffix: &str) -> Result<(File, PathBuf, Cleanup)> {
    let mut last = None;
    for _ in 0..16 {
        let path = sibling(target, suffix).map_err(|source| Error::Io {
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

/// `sync_all`, except that a filesystem that cannot sync at all is not an error.
fn sync_file(file: &File) -> io::Result<()> {
    match file.sync_all() {
        Err(e) if sync_unsupported(&e) => Ok(()),
        other => other,
    }
}

/// Whether two paths are the same file (same device and inode). Always false off unix.
fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (fs::symlink_metadata(a), fs::symlink_metadata(b)) {
            (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

/// Steps 5 to 9 of the module documentation. `judged` is the fingerprint of the file that was
/// judged (`None`: there was none), which must still be on disk when the new file goes in.
/// `backup` asks for a backup of that file. `own` is whether the target is the vault's own
/// file, which decides between [`Error::FileChanged`] and [`Error::FileExists`].
fn commit(
    target: &Path,
    bytes: &[u8],
    permissions: Option<fs::Permissions>,
    judged: Option<&Fingerprint>,
    backup: bool,
    own: bool,
) -> Result<SaveOutcome> {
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

    // Where the backup goes, and whether it can be made at all. A directory in the way is
    // refused now, while the original is still untouched.
    let backup_path = if backup { backup_path_of(target) } else { None };
    if let Some(path) = &backup_path
        && fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
    {
        return Err(io(path)(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the backup name is taken by a directory",
        )));
    }

    // 5. The temporary file.
    let (mut file, temp, mut temp_guard) = create_temp(target, "tmp")?;
    if let Some(permissions) = permissions {
        file.set_permissions(permissions).map_err(io(&temp))?;
    }
    file.write_all(bytes).map_err(io(&temp))?;
    sync_file(&file).map_err(io(&temp))?;
    drop(file);

    // 6. The key derivations took time: is the target still what was judged?
    if inspect_fingerprint(target)?.as_ref() != judged {
        return Err(changed());
    }

    // 7. Stage the backup: the old file under a temporary name, checked to be what was judged.
    let staged = match (&backup_path, judged) {
        (Some(_), Some(judged)) => Some(stage(target, judged)?),
        _ => None,
    };

    // 8. Commit. A rename that reports an error may still have happened (a lost reply from a
    // network filesystem): if the target is what we wrote, the save happened.
    if let Err(source) = fs::rename(&temp, target) {
        match inspect_fingerprint(target) {
            Ok(Some(now)) if now == written => {}
            _ => {
                return Err(Error::Io {
                    path: target.to_path_buf(),
                    source,
                });
            }
        }
    }
    temp_guard.disarm();
    sync_directory(target);

    // 9. The backup. The save has succeeded whatever happens from here on.
    if !backup {
        return Ok(SaveOutcome::Saved);
    }
    let (Some(backup_path), Some((staged, staged_guard))) = (backup_path, staged) else {
        return Ok(SaveOutcome::SavedWithoutBackup);
    };
    if put_backup_in_place(&staged, staged_guard, &backup_path) {
        sync_directory(target);
        Ok(SaveOutcome::Saved)
    } else {
        Ok(SaveOutcome::SavedWithoutBackup)
    }
}

/// Make the old file available under a temporary name: a hard link to it (instant, and the old
/// inode lives on when the new file is renamed over the target, since nothing writes into it in
/// place), or a copy where hard links do not work (a network or cloud-synced folder, FAT,
/// permissions). The staged file is fingerprinted: it must be the bytes that were judged, or
/// the answer is [`Error::FileChanged`] and the staged name is removed.
fn stage(target: &Path, judged: &Fingerprint) -> Result<(PathBuf, Cleanup)> {
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| Error::Io { path, source }
    };
    let mut linked = None;
    for _ in 0..16 {
        let candidate = sibling(target, "bak.tmp").map_err(io(target))?;
        match fs::hard_link(target, &candidate) {
            Ok(()) => {
                linked = Some(candidate);
                break;
            }
            // The file went away since it was judged.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::FileChanged),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => break,
        }
    }
    let (staged, guard) = match linked {
        Some(path) => {
            let guard = Cleanup(Some(path.clone()));
            (path, guard)
        }
        None => {
            let mut source = match File::open(target) {
                Ok(source) => source,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::FileChanged),
                Err(e) => return Err(io(target)(e)),
            };
            let (mut copy, path, guard) = create_temp(target, "bak.tmp")?;
            io::copy(&mut source, &mut copy).map_err(io(&path))?;
            let permissions = source.metadata().map_err(io(target))?.permissions();
            copy.set_permissions(permissions).map_err(io(&path))?;
            sync_file(&copy).map_err(io(&path))?;
            (path, guard)
        }
    };
    if inspect_fingerprint(&staged)?.as_ref() != Some(judged) {
        return Err(Error::FileChanged);
    }
    Ok((staged, guard))
}

/// Rename the staged file to `backup`. `true` when the backup is in place afterwards; on
/// failure the staged name is removed (the previous `.bak` is untouched) and the answer is
/// `false`.
///
/// `rename(a, b)` is a silent no-op on POSIX when both names are already the same file: then
/// the backup already is that file, and the staged name is removed so that no hidden hard link
/// stays behind.
fn put_backup_in_place(staged: &Path, mut guard: Cleanup, backup: &Path) -> bool {
    if same_file(staged, backup) {
        return true; // the guard removes the staged name
    }
    match fs::rename(staged, backup) {
        Ok(()) => {
            guard.disarm();
            true
        }
        Err(_) => false,
    }
}

/// Make the rename durable. Best effort: the file itself is already synced, and some
/// filesystems cannot sync a directory.
fn sync_directory(target: &Path) {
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

    /// The reason inside a `SaveVerification`.
    fn reason(result: Result<()>) -> Error {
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
        vault.add_entry("a", "u", "p");
        vault.add_entry("b", "u", "p");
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
    fn lock_names_are_hidden_siblings_and_fit_the_filesystem() {
        let target = Path::new("/some/dir/passwords.kdbx");
        assert_eq!(
            lock_path(target),
            Path::new("/some/dir/.passwords.kdbx.lock")
        );
        // Too long for `.<name>.lock`: a fixed-length name from a hash of the file name.
        let long = format!("/some/dir/{}", "n".repeat(250));
        let lock = lock_path(Path::new(&long));
        let name = lock.file_name().unwrap().to_str().unwrap();
        assert!(
            name.starts_with(".keedex-") && name.ends_with(".lock"),
            "{name}"
        );
        assert_eq!(name.len(), ".keedex-".len() + 16 + ".lock".len());
        assert_eq!(lock.parent(), Some(Path::new("/some/dir")));
        // The same name gives the same lock, another name another.
        assert_eq!(lock, lock_path(Path::new(&long)));
        let other = format!("/some/dir/{}", "m".repeat(250));
        assert_ne!(lock, lock_path(Path::new(&other)));
        // At the very limit the readable name is still used.
        let edge = format!("/d/{}", "e".repeat(NAME_MAX - ".lock".len() - 1));
        let name = lock_path(Path::new(&edge));
        assert_eq!(name.file_name().unwrap().len(), NAME_MAX);
    }

    #[test]
    fn temporary_names_have_a_fixed_length() {
        let target = PathBuf::from(format!("/d/{}", "x".repeat(240)));
        for suffix in ["tmp", "bak.tmp"] {
            let name = sibling(&target, suffix).unwrap();
            let name = name.file_name().unwrap().to_str().unwrap().to_string();
            assert_eq!(name.len(), ".keedex-".len() + 16 + 1 + suffix.len());
            assert!(name.starts_with(".keedex-") && name.ends_with(suffix));
        }
        assert_ne!(
            sibling(&target, "tmp").unwrap(),
            sibling(&target, "tmp").unwrap()
        );
    }

    #[test]
    fn a_backup_name_that_is_too_long_is_none() {
        assert!(backup_path_of(Path::new(&format!("/d/{}", "x".repeat(251)))).is_some());
        assert!(backup_path_of(Path::new(&format!("/d/{}", "x".repeat(252)))).is_none());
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

    // `commit` after partial progress: the temporary file is written, then something is wrong.

    #[test]
    fn a_target_that_changed_after_the_temporary_file_is_written_is_cleaned_up() {
        let dir = Dir::new("changed-after-temp");
        let target = dir.0.join("db.kdbx");
        fs::write(&target, b"the file as it was judged").unwrap();
        fs::write(dir.0.join("db.kdbx.bak"), b"older backup").unwrap();
        let judged = Fingerprint::of(b"the file as it was judged");

        // Somebody changes the file after it was judged.
        fs::write(&target, b"the file after somebody wrote to it").unwrap();
        let result = commit(&target, b"new bytes", None, Some(&judged), true, true);
        assert!(matches!(result, Err(Error::FileChanged)), "{result:?}");
        assert_eq!(
            fs::read(&target).unwrap(),
            b"the file after somebody wrote to it"
        );
        assert_eq!(
            fs::read(dir.0.join("db.kdbx.bak")).unwrap(),
            b"older backup"
        );
        assert_eq!(dir.names(), ["db.kdbx", "db.kdbx.bak"]);

        // A file that appeared where there was none is `FileExists` for a file that is not ours.
        let other = dir.0.join("other.kdbx");
        fs::write(&other, b"x").unwrap();
        let result = commit(&other, b"new bytes", None, None, false, false);
        assert!(matches!(result, Err(Error::FileExists)), "{result:?}");
        assert_eq!(fs::read(&other).unwrap(), b"x");
        assert_eq!(dir.names(), ["db.kdbx", "db.kdbx.bak", "other.kdbx"]);
    }

    #[test]
    fn a_file_that_vanished_is_a_change_and_nothing_is_left_behind() {
        let dir = Dir::new("vanished");
        let target = dir.0.join("db.kdbx");
        let judged = Fingerprint::of(b"judged");
        let result = commit(&target, b"new bytes", None, Some(&judged), true, true);
        assert!(matches!(result, Err(Error::FileChanged)), "{result:?}");
        assert_eq!(dir.names(), Vec::<String>::new());
    }

    #[test]
    fn a_backup_that_cannot_be_put_in_place_leaves_no_staged_file() {
        let dir = Dir::new("bak-in-the-way");
        let target = dir.0.join("db.kdbx");
        fs::write(&target, b"old").unwrap();
        let staged = dir.0.join(".keedex-0000000000000000.bak.tmp");
        fs::hard_link(&target, &staged).unwrap();
        // The backup name is a directory that is not empty: the rename fails.
        let backup = dir.0.join("db.kdbx.bak");
        fs::create_dir(&backup).unwrap();
        fs::write(backup.join("keep"), b"x").unwrap();
        let placed = put_backup_in_place(&staged, Cleanup(Some(staged.clone())), &backup);
        assert!(!placed);
        assert_eq!(dir.names(), ["db.kdbx", "db.kdbx.bak"]);
        assert_eq!(fs::read(backup.join("keep")).unwrap(), b"x");
    }

    #[cfg(unix)]
    #[test]
    fn staging_a_backup_that_is_already_the_backup_leaves_no_hard_link() {
        let dir = Dir::new("same-inode");
        let target = dir.0.join("db.kdbx");
        let backup = dir.0.join("db.kdbx.bak");
        fs::write(&target, b"old").unwrap();
        // The backup already is the same file as the target (a hard link made by hand, or by
        // an older version).
        fs::hard_link(&target, &backup).unwrap();
        let judged = Fingerprint::of(b"old");
        let (staged, guard) = stage(&target, &judged).unwrap();
        assert!(same_file(&staged, &backup));
        assert!(put_backup_in_place(&staged, guard, &backup));
        assert_eq!(dir.names(), ["db.kdbx", "db.kdbx.bak"]);
        assert_eq!(fs::read(&backup).unwrap(), b"old");
    }

    #[test]
    fn a_staged_file_that_is_not_the_judged_one_is_refused() {
        let dir = Dir::new("staged-mismatch");
        let target = dir.0.join("db.kdbx");
        fs::write(&target, b"changed").unwrap();
        let result = stage(&target, &Fingerprint::of(b"judged"));
        assert!(matches!(result, Err(Error::FileChanged)));
        assert_eq!(dir.names(), ["db.kdbx"], "the staged name is removed");
    }
}
