//! The open database: opening, creating, serialising and the state that goes with them.

use std::fmt;
use std::path::{Path, PathBuf};

use kdbx::Credentials;

use crate::error::{Error, Result};
use crate::options::OpenOptions;
use crate::text::{TextInput, check_text};

/// An unlocked database held in memory.
///
/// Reading is in `read.rs`; the write side builds on `is_dirty`. The credentials that opened
/// the database are kept so it can be saved again without asking; they are held in wiped-on-drop
/// buffers (see [`Vault::lock`]).
pub struct Vault {
    /// The decrypted database. Private on purpose: reads go through [`Vault::db`] and every
    /// mutation through [`Vault::db_mut`], which also marks the vault dirty and drops the search
    /// index, so an edit cannot forget either.
    db: kdbx::Database,
    pub(crate) credentials: Credentials,
    /// What the database was opened with; saving uses it again (the depth limit applies there too).
    pub(crate) options: OpenOptions,
    /// Absolute (not canonicalised) path of the file the vault was opened from or last saved to.
    pub(crate) path: Option<PathBuf>,
    /// Unsaved changes. Private: only `db_mut`, `mark_saved` and `create` touch it.
    dirty: bool,
    /// Random, made when the vault is opened or created; a [`PreparedSave`](crate::PreparedSave)
    /// carries it, so that a vault cannot commit another vault's preparation.
    id: u64,
    /// Bumped by every change (`db_mut`), so that a save knows whether the vault changed after
    /// its bytes were made; see `save.rs`.
    changes: u64,
    /// What is remembered of the file on disk, and how to save; see `save.rs`.
    pub(crate) save: crate::save::SaveState,
    /// Lazily built search index; see `search.rs`.
    pub(crate) search: crate::search::SearchCache,
}

/// See [`Vault::rekey_state`].
pub(crate) struct RekeyState {
    key_changed: Option<chrono::NaiveDateTime>,
    dirty: bool,
}

/// A random 64-bit number for [`Vault::id`].
fn new_id() -> Result<u64> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random)
        .map_err(|e| Error::Save(format!("no random numbers available: {e}")))?;
    Ok(u64::from_le_bytes(random))
}

impl fmt::Debug for Vault {
    /// Prints where the vault came from and whether it has unsaved changes, nothing of its
    /// content and nothing of the credentials.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("path", &self.path)
            .field("dirty", &self.dirty)
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// Read and decrypt the file at `path`. The vault remembers the path. Anything but a regular
    /// file (a directory, a FIFO, a device) is an [`Error::Io`], also when it would block.
    ///
    /// A file that asks for more than the default [`OpenOptions`] allow is refused with
    /// [`Error::KdfTooExpensive`], [`Error::TooLarge`] or [`Error::TooDeeplyNested`] before any
    /// key derivation; [`Vault::open_with`] takes other options. One whose key derivation cannot
    /// be run at all is [`Error::UnsupportedKdf`], whatever the options.
    pub fn open(path: impl AsRef<Path>, credentials: &Credentials) -> Result<Self> {
        Self::open_with(path, credentials, &OpenOptions::default())
    }

    /// Like [`Vault::open`], within the given options. The vault keeps them for saving.
    pub fn open_with(
        path: impl AsRef<Path>,
        credentials: &Credentials,
        options: &OpenOptions,
    ) -> Result<Self> {
        let path = path.as_ref();
        let io = |source| Error::Io {
            path: path.to_path_buf(),
            source,
        };
        // Absolute at once, so that a later change of the working directory cannot move the
        // file the vault saves to. Symlinks are not resolved here, but at each save.
        let absolute = std::path::absolute(path).map_err(io)?;
        let data = crate::save::read_regular_file(path)?;
        let mut vault = Self::from_bytes_with(&data, credentials, options)?;
        vault.save.real_path = std::fs::canonicalize(&absolute).ok();
        vault.path = Some(absolute);
        Ok(vault)
    }

    /// Decrypt a database held in memory. The vault has no path.
    ///
    /// An empty-string password next to a key file is retried without the password when the
    /// first attempt fails (see `kdbx::open`); the vault then keeps the credentials that
    /// worked, so saving does not add an empty password to a key-file-only database.
    ///
    /// The vault remembers the bytes it was given (their SHA-256 and length), so that
    /// [`Vault::prepare_save`] can tell whether the stored file has changed since.
    pub fn from_bytes(data: &[u8], credentials: &Credentials) -> Result<Self> {
        Self::from_bytes_with(data, credentials, &OpenOptions::default())
    }

    /// Like [`Vault::from_bytes`], within the given options. The vault keeps them for saving.
    pub fn from_bytes_with(
        data: &[u8],
        credentials: &Credentials,
        options: &OpenOptions,
    ) -> Result<Self> {
        let (db, credentials) =
            kdbx::open_resolved_with_limits(data, credentials, &options.into())?;
        let save = crate::save::SaveState::read_from(data, &credentials, &db);
        Ok(Self {
            db,
            save,
            credentials,
            options: options.clone(),
            path: None,
            dirty: false,
            id: new_id()?,
            changes: 0,
            search: Default::default(),
        })
    }

    /// A new empty KDBX 4.1 database whose root group is called `name`. It has no path and
    /// counts as dirty, because nothing of it exists on disk yet.
    ///
    /// As in KeePassXC, an empty password next to a key file counts as no password. A key file of
    /// zero bytes is refused with [`Error::KeyFile`] (it would give the database a publicly known
    /// key); opening an existing database protected by one still works. The vault gets the default [`OpenOptions`], which it keeps for saving.
    ///
    /// A `name` with a character a file cannot store is refused with [`Error::InvalidText`].
    pub fn create(credentials: &Credentials, name: &str) -> Result<Self> {
        if credentials.is_empty() {
            return Err(Error::NoCredentials);
        }
        check_text(name, TextInput::DatabaseName)?;
        let credentials = credentials.without_empty_password();
        // A key file that cannot be used (an empty one, say) is refused now, not at the first save.
        kdbx::validate_for_new_key(&credentials)?;
        Ok(Self {
            db: kdbx::new_database(name),
            credentials,
            options: OpenOptions::default(),
            path: None,
            dirty: true,
            id: new_id()?,
            changes: 0,
            save: crate::save::SaveState::new(),
            search: Default::default(),
        })
    }

    /// Read the file again and replace what is in memory with it: for "reload from disk" after
    /// the file was changed by another program. Unsaved changes are dropped; the vault is clean
    /// afterwards and remembers the file it just read, so the next save compares against it.
    ///
    /// The credentials, the [`OpenOptions`] and the [`SaveOptions`](crate::SaveOptions) the vault
    /// has are used, so nothing is asked again. If the file cannot be read, opened with them
    /// (another password now, damaged, over a limit) or the vault has no file, the vault is left
    /// exactly as it was, unsaved changes included.
    ///
    /// Errors: [`Error::NoPath`], and what [`Vault::open_with`] returns.
    pub fn reload(&mut self) -> Result<()> {
        let path = self.path.clone().ok_or(Error::NoPath)?;
        let data = crate::save::read_regular_file(&path)?;
        let fresh = Self::from_bytes_with(&data, &self.credentials, &self.options)?;
        let save_options = self.save.options.clone();
        let real_path = std::fs::canonicalize(&path).ok();
        *self = Self {
            path: Some(path),
            ..fresh
        };
        self.save.options = save_options;
        self.save.real_path = real_path;
        Ok(())
    }

    /// Encrypt the database into the bytes of a `.kdbx` file. Does not touch the dirty flag.
    ///
    /// Uses the [`OpenOptions`] the vault was opened with: a database opened with a raised group
    /// depth saves with it, and one whose groups are deeper than that is refused with
    /// [`Error::TooDeeplyNested`]. Key derivation settings that cannot be run at all are refused
    /// with [`Error::UnsupportedKdf`].
    ///
    /// Only the group depth is checked here. The size limit
    /// ([`OpenOptions::max_decompressed_bytes`]) is checked when opening only: a database that
    /// has grown past it, or a KDBX 3 file upgraded by this save (its attachments move into the
    /// counted payload), is serialised without complaint. [`Vault::save`] catches that by
    /// parsing the bytes again before it touches the disk ([`Error::SaveVerification`]).
    ///
    /// The writer leaves out of the file the characters XML 1.0 cannot hold, from unprotected
    /// text (protected values keep them). The vault's own operations refuse such characters, but a
    /// database that another program wrote can hold them: they stay in memory until the file is
    /// read again, while the bytes made here (and the saved file) have none. [`Vault::text_issues`]
    /// lists the texts concerned, for a shell to warn before saving. Two names of one
    /// entry (field names, attachment names), group or the metadata that differ but would become
    /// equal that way are refused with [`Error::NameCollision`], which says which entry and which
    /// name; the vault's own operations refuse such characters, so it comes from a file another
    /// program wrote. Identical attachment data that a file holds more than once is written as it
    /// is read: the vault never merges pool items on save (it only shares, when it adds data), so
    /// saving needs no change of the database.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(kdbx::save_with_limits(
            &self.db,
            &self.credentials,
            &(&self.options).into(),
        )?)
    }

    /// Where the database was opened from or last saved to, if it has a file: an absolute path
    /// (made absolute when the vault was opened or saved, against the working directory of that
    /// moment), not resolved through symbolic links.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// True when the vault holds changes that a saved copy does not.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Read access to the database.
    pub(crate) fn db(&self) -> &kdbx::Database {
        &self.db
    }

    /// The one way to get mutable access to the database. Every mutation goes through here: it
    /// marks the vault dirty and invalidates the search index (see `search.rs`), so the write
    /// side cannot leave either stale. It does both even if the caller then changes nothing.
    pub(crate) fn db_mut(&mut self) -> &mut kdbx::Database {
        self.dirty = true;
        self.changes += 1;
        self.invalidate_search();
        &mut self.db
    }

    /// Mutable access to the database for changes of user interface state only (a group shown
    /// expanded or collapsed): it does *not* mark the vault dirty and does not touch the change
    /// counter or the search index. Nothing that is content, or that a search or a save
    /// comparison could care about, may be changed through it.
    pub(crate) fn db_mut_ui(&mut self) -> &mut kdbx::Database {
        &mut self.db
    }

    /// The random number that tells this vault from every other one.
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// How many times the database was handed out for change.
    pub(crate) fn change_count(&self) -> u64 {
        self.changes
    }

    /// What a change of the master password alters besides the password: when the master key was
    /// changed, and whether there was anything unsaved. See `change_password_with` in `save.rs`.
    pub(crate) fn rekey_state(&self) -> RekeyState {
        RekeyState {
            key_changed: self.db.meta.master_key_changed,
            dirty: self.dirty,
        }
    }

    /// Put back what [`Vault::rekey_state`] took, after a change that could not be saved. With
    /// `keep_dirty` (the save had merged the file into memory) the vault stays unsaved. Not a
    /// change: the change counter is left alone.
    pub(crate) fn restore_rekey_state(&mut self, state: RekeyState, keep_dirty: bool) {
        self.db.meta.master_key_changed = state.key_changed;
        self.dirty = state.dirty || keep_dirty;
    }

    /// A save of the database as it was after `changes` changes has been stored. The vault is
    /// clean unless it changed since.
    pub(crate) fn mark_saved(&mut self, changes: u64) {
        if self.changes == changes {
            self.dirty = false;
        }
    }

    /// The options the vault opens and saves files with.
    pub fn open_options(&self) -> &OpenOptions {
        &self.options
    }

    /// Change the options the vault saves (and verifies what it saves) with. For a database
    /// that has grown past a limit it was opened with: [`Vault::save`] then fails with
    /// [`Error::SaveVerification`] whose `reason` is [`Error::TooLarge`] or
    /// [`Error::TooDeeplyNested`], and a shell can offer to raise that limit here and save again.
    /// The vault does not become dirty by this.
    pub fn set_open_options(&mut self, options: OpenOptions) {
        self.options = options;
    }

    /// Lock the vault: consume it and drop everything it decrypted. Unsaved changes are lost.
    ///
    /// What is wiped: the master password and the key file bytes the vault kept, and the values
    /// that the file marks as protected (passwords and other protected fields), which `keepass`
    /// holds in buffers that are zeroed when freed.
    ///
    /// What is not: everything else in the decrypted database is ordinary memory that is freed
    /// but not overwritten, so it can stay readable in the process until the allocator reuses
    /// it: titles, user names, URLs, notes, tags, group names, unprotected custom fields, and
    /// attachment data that the file does not mark as protected. The search index (see
    /// `search.rs`) holds further unwiped, lowercased copies of the user names, URLs, notes, tags
    /// and unprotected custom field values; it is dropped with the vault, like the database it
    /// was built from. Copies the shell made of what
    /// it was given (the `Credentials` it passed in, strings it displayed) are the shell's to
    /// wipe, as are intermediate buffers of the decryption itself and anything the operating
    /// system swapped out. Locking narrows what a memory dump of a running process can show;
    /// it does not promise to remove all of it.
    pub fn lock(self) {
        drop(self);
    }
}

#[cfg(test)]
impl Vault {
    /// Test helper: add an entry with a title, a user name and a password to the root group.
    pub(crate) fn add_test_entry(
        &mut self,
        title: &str,
        username: &str,
        password: &str,
    ) -> crate::ids::EntryId {
        let root = crate::ids::GroupId::from_kdbx(self.db().root().id());
        self.add_entry(
            root,
            crate::edit::NewEntry::new(title)
                .with_user_name(username)
                .with_password(password),
        )
        .expect("the root group exists")
    }
}
