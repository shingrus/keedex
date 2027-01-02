//! Kept typing: what was typed into an edit form when the app locked, until it is saved or
//! discarded.
//!
//! One file per database in a private folder of the shell, `<hash of the root group UUID>.typing`.
//! It is a small KDBX made with the database's own cipher and key derivation settings and the
//! vault's own credentials: no other kind of encryption and no other key. It holds the root group
//! UUID of the database, the UUID of the entry and only the changed fields, all protected.
//!
//! Making it has two steps, so that the vault can be locked at once: [`Vault::keep_typing`] takes
//! what it needs, [`TypingToKeep::write`] does the key derivation.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use kdbx::Credentials;
use sha2::{Digest, Sha256};

use crate::edit::EntryChanges;
use crate::error::{Error, Result};
use crate::ids::EntryId;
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
    /// Encrypt it and put it in `folder`, replacing what was kept for this database. Slow (one
    /// key derivation).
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

    /// Remove what is kept for this database.
    pub fn discard(&self, folder: impl AsRef<Path>) -> Result<()> {
        discard(folder.as_ref(), &self.key)
    }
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

impl Vault {
    fn typing_key(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"keedex kept typing\0");
        hash.update(self.db().root().id().uuid().as_bytes());
        hex(&hash.finalize()[..16])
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
            key: self.typing_key(),
        }
    }

    /// What was kept for this database. Reading does not delete it; saving the edit or discarding
    /// it does ([`Vault::discard_kept_typing`]). Slow when there is something (one key
    /// derivation).
    ///
    /// `Ok(None)`, and the file is deleted: the master key changed since (nobody can open it), it
    /// is damaged, or every field is what the entry holds now. `Ok(None)` and the file stays: the
    /// entry is not in the database, or it is of another database.
    pub fn kept_typing(&self, folder: impl AsRef<Path>) -> Result<Option<KeptTyping>> {
        let folder = folder.as_ref();
        let key = self.typing_key();
        let path = kept_path(folder, &key);
        let data = match read_regular_file(&path) {
            Ok(data) => data,
            Err(Error::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let db = match kdbx::open_resolved_with_limits(&data, &self.credentials, &self.options) {
            Ok((db, _)) => db,
            Err(kdbx::Error::WrongCredentials | kdbx::Error::Open(_)) => {
                discard(folder, &key)?;
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        let root = db.root();
        let Some(kept) = root.entries().next() else {
            discard(folder, &key)?;
            return Ok(None);
        };
        let (Some(origin), Some(entry)) = (
            kept.fields.get(ROOT),
            kept.fields
                .get(ENTRY)
                .and_then(|id| id.get().parse::<EntryId>().ok()),
        ) else {
            discard(folder, &key)?;
            return Ok(None);
        };
        if *origin.get() != self.db().root().id().uuid().to_string()
            || self.db().entry(entry.to_kdbx()).is_none()
        {
            return Ok(None);
        }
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
            discard(folder, &key)?;
            return Ok(None);
        }
        Ok(Some(KeptTyping { entry, fields }))
    }

    /// Remove what is kept for this database.
    pub fn discard_kept_typing(&self, folder: impl AsRef<Path>) -> Result<()> {
        discard(folder.as_ref(), &self.typing_key())
    }
}

#[cfg(test)]
#[path = "kept_tests.rs"]
mod tests;
