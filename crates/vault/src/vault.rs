//! The open database: opening, creating, serialising and the state that goes with them.

use std::fmt;
use std::path::{Path, PathBuf};

use kdbx::Credentials;
use kdbx::db::fields;

use crate::error::{Error, Result};
use crate::ids::EntryId;
use crate::options::OpenOptions;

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
    pub(crate) path: Option<PathBuf>,
    pub(crate) dirty: bool,
    /// What is remembered of the file on disk, and how to save; see `save.rs`.
    pub(crate) save: crate::save::SaveState,
    /// Lazily built search index; see `search.rs`.
    pub(crate) search: crate::search::SearchCache,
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
    /// Read and decrypt the file at `path`. The vault remembers the path.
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
        let data = std::fs::read(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mut vault = Self::from_bytes_with(&data, credentials, options)?;
        vault.path = Some(path.to_path_buf());
        vault.save.fingerprint = Some(crate::save::Fingerprint::of(&data));
        Ok(vault)
    }

    /// Decrypt a database held in memory. The vault has no path.
    ///
    /// An empty-string password next to a key file is retried without the password when the
    /// first attempt fails (see `kdbx::open`); the vault then keeps the credentials that
    /// worked, so saving does not add an empty password to a key-file-only database.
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
        Ok(Self {
            db,
            credentials,
            options: options.clone(),
            path: None,
            dirty: false,
            save: Default::default(),
            search: Default::default(),
        })
    }

    /// A new empty KDBX 4.1 database whose root group is called `name`. It has no path and
    /// counts as dirty, because nothing of it exists on disk yet.
    ///
    /// As in KeePassXC, an empty password next to a key file counts as no password. The vault
    /// gets the default [`OpenOptions`], which it keeps for saving.
    pub fn create(credentials: &Credentials, name: &str) -> Result<Self> {
        if credentials.is_empty() {
            return Err(Error::NoCredentials);
        }
        let credentials = &credentials.without_empty_password();
        Ok(Self {
            db: kdbx::new_database(name),
            credentials: credentials.clone(),
            options: OpenOptions::default(),
            path: None,
            dirty: true,
            save: Default::default(),
            search: Default::default(),
        })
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
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(kdbx::save_with_limits(
            &self.db,
            &self.credentials,
            &(&self.options).into(),
        )?)
    }

    /// Where the database was opened from, if it was opened from a file.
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
        self.invalidate_search();
        &mut self.db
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

    /// Add an entry to the root group and return its ID. Temporary: the write side replaces it.
    pub fn add_entry(&mut self, title: &str, username: &str, password: &str) -> EntryId {
        let mut root = self.db_mut().root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, title);
        entry.set_unprotected(fields::USERNAME, username);
        entry.set_protected(fields::PASSWORD, password);
        EntryId::from_kdbx(entry.id())
    }
}
