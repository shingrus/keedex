//! Kept typing: what was typed into an edit form when the app locked, until it is saved or
//! discarded.
//!
//! One file per database and entry in a private folder of the shell,
//! `<hash of the root group UUID>-<hash of the entry UUID>.typing`, so that typing for an entry
//! that is not in the file at the moment is not replaced or removed by work on another one. Only
//! for an entry that was deleted is it removed without the entry being there
//! ([`Vault::typing_of_deleted`]).
//! It is a small KDBX made with the database's own cipher and key derivation settings and the
//! vault's own credentials: no other kind of encryption and no other key. It holds the root group
//! UUID of the database, the UUID of the entry, when the entry was last changed or moved, and only
//! the changed fields, all protected.
//!
//! Making it has two steps, so that the vault can be locked at once: [`Vault::keep_typing`] takes
//! what it needs, [`TypingToKeep::write`] does the key derivation.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::DateTime;
use kdbx::Credentials;
use sha2::{Digest, Sha256};

use crate::edit::EntryChanges;
use crate::error::{Error, Result};
use crate::ids::EntryId;
use crate::leftovers::is_hex;
use crate::merge::deletion_is_accepted;
use crate::options::OpenOptions;
use crate::reveal::FieldRef;
use crate::save::{
    Cleanup, create_exclusive, create_private_dir, hex, random_hex, read_regular_file,
    sync_directory, sync_file,
};
use crate::secret::Secret;
use crate::vault::Vault;

const ROOT: &str = "RootGroup";
const ENTRY: &str = "Entry";
/// Seconds since 1970: the later of the entry's modification and location change.
const CHANGED: &str = "EntryChanged";

/// What was typed into the fields of an edit form: `None` for a field that was not changed. No
/// `Debug`.
#[derive(Clone, Default)]
pub struct TypedFields {
    pub title: Option<Secret>,
    pub user_name: Option<Secret>,
    pub password: Option<Secret>,
    pub url: Option<Secret>,
    pub notes: Option<Secret>,
}

impl TypedFields {
    /// The edit that these are, for [`Vault::update_entry`] and [`Vault::save_in_place`].
    pub fn to_changes(&self) -> EntryChanges {
        let text = |typed: &Option<Secret>| typed.as_ref().map(|t| t.expose().to_owned());
        let mut changes = EntryChanges::new();
        changes.title = text(&self.title);
        changes.user_name = text(&self.user_name);
        changes.password = self.password.clone();
        changes.url = text(&self.url);
        changes.notes = text(&self.notes);
        changes
    }

    fn slots(&mut self) -> [(&'static str, FieldRef, &mut Option<Secret>); 5] {
        [
            ("Title", FieldRef::Title, &mut self.title),
            ("UserName", FieldRef::UserName, &mut self.user_name),
            ("Password", FieldRef::Password, &mut self.password),
            ("URL", FieldRef::Url, &mut self.url),
            ("Notes", FieldRef::Notes, &mut self.notes),
        ]
    }
}

/// Typing that was kept, as [`Vault::kept_typing`] gives it back. No `Debug`.
pub struct KeptTyping {
    pub entry: EntryId,
    /// Only the fields that differ from the entry's current ones.
    pub fields: TypedFields,
}

/// Typing on its way to its file; see [`Vault::keep_typing`]. Holds the credentials of the vault
/// until dropped. No `Debug`.
pub struct TypingToKeep {
    db: kdbx::Database,
    credentials: Credentials,
    options: OpenOptions,
    key: String,
}

impl TypingToKeep {
    /// Encrypt it and put it in `folder`, replacing what was kept for this entry. Slow (one key
    /// derivation).
    pub fn write(&self, folder: impl AsRef<Path>) -> Result<()> {
        let folder = folder.as_ref();
        let bytes = kdbx::save_with_limits(&self.db, &self.credentials, &self.options)?;
        let io = |path: &Path| {
            let path = path.to_path_buf();
            move |source| Error::Io { path, source }
        };
        create_private_dir(folder).map_err(io(folder))?;
        remove_temporaries(folder, &self.key);
        let random = random_hex().map_err(io(folder))?;
        let temp = folder.join(format!("{}-{random}.typing.tmp", self.key));
        let target = kept_path(folder, &self.key);
        let mut file = create_exclusive(&temp).map_err(io(&temp))?;
        let mut guard = Cleanup(Some(temp.clone()));
        file.write_all(&bytes).map_err(io(&temp))?;
        sync_file(&file).map_err(io(&temp))?;
        drop(file);
        fs::rename(&temp, &target).map_err(io(&target))?;
        guard.disarm();
        sync_directory(&target);
        sync_directory(folder);
        Ok(())
    }

    /// Remove what is kept for this entry.
    pub fn discard(&self, folder: impl AsRef<Path>) -> Result<()> {
        discard(folder.as_ref(), &self.key)
    }
}

/// What there is under the name of a kept file.
enum Kept {
    Missing,
    /// Nobody can open it (the master key changed since), or it is damaged.
    Useless,
    Typing {
        db: Box<kdbx::Database>,
        /// The root group UUID of the database it was typed in.
        origin: String,
        entry: EntryId,
    },
}

fn kept_path(folder: &Path, key: &str) -> PathBuf {
    folder.join(format!("{key}.typing"))
}

fn remove_temporaries(folder: &Path, key: &str) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|n| n.starts_with(key) && n.ends_with(".typing.tmp"))
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn discard(folder: &Path, key: &str) -> Result<()> {
    remove_temporaries(folder, key);
    let path = kept_path(folder, key);
    match fs::remove_file(&path) {
        Err(source) if source.kind() != io::ErrorKind::NotFound => Err(Error::Io { path, source }),
        _ => Ok(()),
    }
}

/// Hex digits of each hash in a name.
const KEY_DIGITS: usize = 32;

fn hash_of(domain: &[u8], data: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(data);
    hex(&hash.finalize()[..KEY_DIGITS / 2])
}

fn entry_hash(entry: EntryId) -> String {
    hash_of(b"keedex kept typing entry\0", entry.to_string().as_bytes())
}

impl Vault {
    fn database_key(&self) -> String {
        hash_of(
            b"keedex kept typing\0",
            self.db().root().id().uuid().as_bytes(),
        )
    }

    /// The name of the file of this entry, without its extension.
    fn typing_key(&self, entry: EntryId) -> String {
        format!("{}-{}", self.database_key(), entry_hash(entry))
    }

    /// The files in `folder` that are named after this database and an entry, whether or not it
    /// is there: each with its name without the extension and the hash of the entry.
    fn database_files(&self, folder: &Path) -> Result<Vec<(fs::DirEntry, String, String)>> {
        let io = |source| Error::Io {
            path: folder.to_path_buf(),
            source,
        };
        let listed = match fs::read_dir(folder) {
            Ok(listed) => listed,
            Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => return Err(io(source)),
        };
        let database = self.database_key();
        let mut files = Vec::new();
        for file in listed {
            let file = file.map_err(io)?;
            let name = file.file_name();
            let Some(key) = name.to_str().and_then(|name| name.strip_suffix(".typing")) else {
                continue;
            };
            let Some((ours, entry)) = key.split_once('-') else {
                continue;
            };
            if ours != database || !is_hex(entry, KEY_DIGITS) {
                continue;
            }
            let (key, entry) = (key.to_owned(), entry.to_owned());
            files.push((file, key, entry));
        }
        Ok(files)
    }

    /// The files in `folder` that are named after this database and one of its entries, newest
    /// first.
    fn kept_files(&self, folder: &Path) -> Result<Vec<(PathBuf, String, EntryId)>> {
        let entries: HashMap<String, EntryId> = self
            .db()
            .iter_all_entries()
            .map(|entry| EntryId::from_kdbx(entry.id()))
            .map(|id| (entry_hash(id), id))
            .collect();
        let mut files = Vec::new();
        for (file, key, entry) in self.database_files(folder)? {
            if let Some(&id) = entries.get(&entry) {
                let modified = file.metadata().and_then(|m| m.modified());
                files.push((
                    modified.unwrap_or(SystemTime::UNIX_EPOCH),
                    (file.path(), key, id),
                ));
            }
        }
        files.sort_by(|a, b| (b.0, &b.1.0).cmp(&(a.0, &a.1.0)));
        Ok(files.into_iter().map(|(_, file)| file).collect())
    }

    /// The entries of this database that were deleted and have typing kept: not among its
    /// entries, with a record of the deletion that a merge would accept against the entry as it
    /// was when the typing was kept. An entry that is just absent (an older copy of the file)
    /// is none, nor is one in the recycle bin, which is still an entry. A file that does not
    /// open with this vault's credentials, or is not what its name says, is passed over.
    /// Nothing is removed: [`Vault::discard_kept_typing`] does that. Slow when a name and a
    /// record match (one key derivation each).
    pub fn typing_of_deleted(&self, folder: impl AsRef<Path>) -> Result<Vec<EntryId>> {
        let files = self.database_files(folder.as_ref())?;
        if files.is_empty() {
            return Ok(Vec::new());
        }
        let present: HashSet<EntryId> = self
            .db()
            .iter_all_entries()
            .map(|entry| EntryId::from_kdbx(entry.id()))
            .collect();
        let records: HashMap<String, _> = self
            .db()
            .deleted_objects
            .iter()
            .map(|(&uuid, &when)| (EntryId::from_uuid(uuid), when))
            .filter(|(id, _)| !present.contains(id))
            .map(|(id, when)| (entry_hash(id), (id, when)))
            .collect();
        let ours = self.db().root().id().uuid().to_string();
        let mut found = Vec::new();
        for (file, _, hash) in files {
            let Some(&(id, deleted)) = records.get(&hash) else {
                continue;
            };
            let Ok(Kept::Typing { db, origin, entry }) = self.open_kept(&file.path()) else {
                continue;
            };
            if origin != ours || entry != id {
                continue;
            }
            let root = db.root();
            let touched = root
                .entries()
                .next()
                .and_then(|kept| kept.fields.get(CHANGED)?.get().parse().ok())
                .and_then(|seconds| DateTime::from_timestamp(seconds, 0));
            if touched.is_some_and(|at| deletion_is_accepted(id.uuid(), deleted, at.naive_utc())) {
                found.push(id);
            }
        }
        Ok(found)
    }

    /// Take what is needed to keep `typed`, without deriving a key, so that the vault can be
    /// locked right after.
    pub fn keep_typing(&self, entry: EntryId, typed: &TypedFields) -> TypingToKeep {
        let mut db = kdbx::new_database("Typing");
        let origin = &self.db().config;
        db.config.outer_cipher_config = origin.outer_cipher_config.clone();
        db.config.compression_config = origin.compression_config.clone();
        db.config.kdf_config = origin.kdf_config.clone();
        let root = self.db().root().id().uuid().to_string();
        let mut root_group = db.root_mut();
        let mut kept = root_group.add_entry();
        kept.set_protected(ROOT, root);
        kept.set_protected(ENTRY, entry.to_string());
        let changed = self.db().entry(entry.to_kdbx()).and_then(|entry| {
            let times = &entry.times;
            times.last_modification.max(times.location_changed)
        });
        if let Some(changed) = changed {
            kept.set_protected(CHANGED, changed.and_utc().timestamp().to_string());
        }
        let mut typed = typed.clone();
        for (name, _, value) in typed.slots() {
            if let Some(value) = value {
                kept.set_protected(name, value.expose());
            }
        }
        TypingToKeep {
            db,
            credentials: self.credentials.clone(),
            options: self.options.clone(),
            key: self.typing_key(entry),
        }
    }

    /// What was kept for an entry of this database, the newest first. Reading does not delete
    /// it; saving the edit or discarding it does ([`Vault::discard_kept_typing`]). Slow when
    /// there is something (one key derivation).
    ///
    /// Only the files of entries that are in the database are looked at; the others stay for
    /// when their entry is back, unless it was deleted ([`Vault::typing_of_deleted`]).
    /// A file is deleted and passed over when the master key changed
    /// since (nobody can open it), it is damaged, or every field is what the entry holds now. One
    /// that holds another database or entry than its name says is passed over and stays.
    pub fn kept_typing(&self, folder: impl AsRef<Path>) -> Result<Option<KeptTyping>> {
        let folder = folder.as_ref();
        for (path, key, entry) in self.kept_files(folder)? {
            if let Some(kept) = self.read_kept(folder, &path, &key, entry)? {
                return Ok(Some(kept));
            }
        }
        Ok(None)
    }

    /// Open a kept file with this vault's credentials. Slow (one key derivation).
    fn open_kept(&self, path: &Path) -> Result<Kept> {
        let data = match read_regular_file(path) {
            Ok(data) => data,
            Err(Error::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(Kept::Missing);
            }
            Err(error) => return Err(error),
        };
        let db = match kdbx::open_resolved_with_limits(&data, &self.credentials, &self.options) {
            Ok((db, _)) => db,
            Err(kdbx::Error::WrongCredentials | kdbx::Error::Open(_)) => return Ok(Kept::Useless),
            Err(error) => return Err(error.into()),
        };
        let inside = db.root().entries().next().and_then(|kept| {
            let origin = kept.fields.get(ROOT)?.get().clone();
            let entry = kept.fields.get(ENTRY)?.get().parse::<EntryId>().ok()?;
            Some((origin, entry))
        });
        Ok(match inside {
            Some((origin, entry)) => Kept::Typing {
                db: Box::new(db),
                origin,
                entry,
            },
            None => Kept::Useless,
        })
    }

    fn read_kept(
        &self,
        folder: &Path,
        path: &Path,
        key: &str,
        entry: EntryId,
    ) -> Result<Option<KeptTyping>> {
        let (db, origin, inside) = match self.open_kept(path)? {
            Kept::Missing => return Ok(None),
            Kept::Useless => {
                discard(folder, key)?;
                return Ok(None);
            }
            Kept::Typing { db, origin, entry } => (db, origin, entry),
        };
        if origin != self.db().root().id().uuid().to_string() || inside != entry {
            return Ok(None);
        }
        let root = db.root();
        let Some(kept) = root.entries().next() else {
            return Ok(None);
        };
        let mut fields = TypedFields::default();
        let mut any = false;
        for (name, field, slot) in fields.slots() {
            let Some(value) = kept.fields.get(name) else {
                continue;
            };
            if self.reveal(entry, &field)?.expose() != value.get() {
                *slot = Some(Secret::new(value.get().clone()));
                any = true;
            }
        }
        if !any {
            discard(folder, key)?;
            return Ok(None);
        }
        Ok(Some(KeptTyping { entry, fields }))
    }

    /// Remove what is kept for this entry.
    pub fn discard_kept_typing(&self, entry: EntryId, folder: impl AsRef<Path>) -> Result<()> {
        discard(folder.as_ref(), &self.typing_key(entry))
    }
}

#[cfg(test)]
#[path = "kept_tests.rs"]
mod tests;
