//! What the iOS app sees of the vault: one session that holds the open database.
//!
//! A thin layer: everything it answers comes from [`vault`]. The decrypted database stays here.
//! Swift is given what is on screen and nothing more: list rows, the facts of one entry without
//! its password, the current one-time code, and a password only when the eye is tapped
//! ([`VaultSession::reveal_password`]). Copying happens here too (see `pasteboard.rs`), so a
//! copied secret never passes through Swift.
//!
//! The database is opened from bytes and has no path. It is written only by a save of an edit
//! ([`VaultSession::begin_save`], [`PendingSave::run`]) and by the finishing of one that was cut
//! off ([`settle_interrupted_save`], [`VaultSession::begin_finish`]): the shell gives the file and
//! a private folder of its own and holds the coordinated access round the call. A save works on
//! a second copy of the vault, which replaces the open one only when it succeeds.
//!
//! # Copies that cannot be wiped
//!
//! What crosses to Swift, or to the system, leaves copies in memory that nothing here can
//! overwrite: the Swift `String`s (the typed master password, a revealed password, a one-time
//! code), the temporary buffer UniFFI makes when it passes the master password in, the buffers
//! that return the results of [`VaultSession::reveal_password`] and [`VaultSession::code`], and
//! the `NSString` handed to the pasteboard. They are freed when dropped, not wiped, and
//! [`VaultSession::lock`] cannot reach them.
//!
//! The same goes for a key file on its way in: the Swift `Data` it was read into and the
//! temporary buffers UniFFI copies it through. The bytes that arrive here are moved into
//! [`Credentials`], which wipes its copy.
//!
//! What is typed into an edit form passes through Swift `String`s and UniFFI's buffers in both
//! directions. [`VaultSession::lock`] does not wait for slow work: a save that is not run yet or
//! is under way keeps its decrypted copy of the database, and a [`TypingToKeep`] keeps the
//! credentials and the typed text, in Rust memory until it ends or is released.

mod pasteboard;
#[cfg(test)]
mod tests;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pasteboard::{CLEAR_AFTER, Pasteboard, SystemPasteboard};
use vault::{
    Credentials, EntryChanges, EntryId, FieldRef, Filter, SaveOutcome, Secret, StandardField,
    TypedFields, Vault,
};

uniffi::setup_scaffolding!();

/// Why a call failed. No variant holds any text, so none can carry a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum VaultError {
    #[error("the database is locked")]
    Locked,
    /// The password or the key file does not match the database.
    #[error("wrong password or key file")]
    WrongPassword,
    #[error("the key file cannot be read")]
    KeyFile,
    #[error("not a readable KeePass database")]
    NotADatabase,
    #[error("the key derivation of this database needs more than this app allows")]
    TooExpensive,
    #[error("no such entry")]
    NotFound,
    #[error("there is nothing to copy")]
    NothingToCopy,
    #[error("the one-time code of this entry cannot be made")]
    NoCode,
    #[error("the pasteboard is not available")]
    Pasteboard,
    #[error("the database cannot be opened")]
    Other,
}

impl From<vault::Error> for VaultError {
    fn from(error: vault::Error) -> Self {
        use vault::Error;
        match error {
            Error::WrongCredentials | Error::NoCredentials => Self::WrongPassword,
            Error::KeyFile(_) => Self::KeyFile,
            Error::InvalidFile(_) => Self::NotADatabase,
            Error::KdfTooExpensive { .. }
            | Error::UnsupportedKdf { .. }
            | Error::TooLarge { .. }
            | Error::TooDeeplyNested { .. } => Self::TooExpensive,
            Error::EntryNotFound(_) => Self::NotFound,
            Error::Totp(_) => Self::NoCode,
            _ => Self::Other,
        }
    }
}

/// A row of the entry list. No `Debug`, like the other records that hold what the database says.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct EntryRow {
    pub id: String,
    pub title: String,
    pub username: String,
}

/// What the entry screen shows. It has no password and no one-time code. No `Debug`: it holds
/// the user name and the notes.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct EntryDetails {
    pub id: String,
    /// Empty when `title_hidden`: the file protects it.
    pub title: String,
    pub title_hidden: bool,
    /// Empty when `username_hidden`: the file protects it. It can still be copied. The same
    /// goes for `url` with `url_hidden` and `notes` with `notes_hidden`.
    pub username: String,
    pub username_hidden: bool,
    pub url: String,
    pub url_hidden: bool,
    /// The address to open in the browser, when it is one that may be opened.
    pub web_url: Option<String>,
    pub notes: String,
    pub notes_hidden: bool,
    pub has_password: bool,
    pub has_code: bool,
}

/// The one-time code that is on screen. No `Debug`, so that it cannot be printed by accident.
#[derive(Clone, uniffi::Record)]
pub struct OneTimeCode {
    pub code: String,
    pub seconds_left: u32,
}

/// What was changed in the edit form: `None` for a field that was not. No `Debug`.
#[derive(uniffi::Record)]
pub struct EntryEdit {
    pub title: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub url: Option<String>,
    pub notes: Option<String>,
}

impl EntryEdit {
    /// The texts move into buffers that are wiped when dropped.
    fn into_typed(self) -> TypedFields {
        let secret = |text: Option<String>| text.map(Secret::new);
        TypedFields {
            title: secret(self.title),
            user_name: secret(self.username),
            password: secret(self.password),
            url: secret(self.url),
            notes: secret(self.notes),
        }
    }

    fn from_typed(typed: &TypedFields) -> Self {
        let text = |secret: &Option<Secret>| secret.as_ref().map(|s| s.expose().to_owned());
        Self {
            title: text(&typed.title),
            username: text(&typed.user_name),
            password: text(&typed.password),
            url: text(&typed.url),
            notes: text(&typed.notes),
        }
    }
}

/// A field of the edit form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum EntryField {
    Title,
    Username,
    Password,
    Url,
    Notes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SaveResult {
    /// The file holds the edit.
    Saved,
    /// There was nothing to change or to write.
    Unchanged,
}

/// Typing that was kept when the app locked. No `Debug`.
#[derive(uniffi::Record)]
pub struct KeptEdit {
    pub id: String,
    pub edit: EntryEdit,
}

#[derive(Default)]
struct State {
    vault: Option<Vault>,
    /// Counts the locks, so that an unlock that was under way when the app locked does not
    /// open the database after all.
    locks: u64,
}

/// The open database, or nothing.
#[derive(uniffi::Object)]
pub struct VaultSession {
    state: Arc<Mutex<State>>,
    pasteboard: Box<dyn Pasteboard>,
}

impl VaultSession {
    fn with_pasteboard(pasteboard: Box<dyn Pasteboard>) -> Self {
        Self {
            state: Arc::default(),
            pasteboard,
        }
    }

    /// Keep the vault of an unlock, unless the app locked since the ticket was taken.
    fn store(&self, ticket: u64, vault: Vault) -> Result<(), VaultError> {
        let mut state = self.state();
        if state.locks != ticket {
            vault.lock();
            return Err(VaultError::Locked);
        }
        state.vault = Some(vault);
        Ok(())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Locking must work whatever happened before.
        lock(&self.state)
    }

    /// A copy of the open vault, and the ticket that tells whether the app locked since.
    fn fork(&self) -> Result<(u64, Vault), VaultError> {
        let state = self.state();
        let vault = state.vault.as_ref().ok_or(VaultError::Locked)?;
        Ok((state.locks, vault.fork()?))
    }

    fn pending(
        &self,
        ticket: u64,
        vault: Vault,
        edit: Option<(EntryId, EntryChanges)>,
    ) -> Arc<PendingSave> {
        Arc::new(PendingSave {
            state: Arc::clone(&self.state),
            ticket,
            job: Mutex::new(Some(Job { vault, edit })),
            cancelled: AtomicBool::new(false),
        })
    }

    fn with_vault<T>(
        &self,
        f: impl FnOnce(&Vault) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        f(self.state().vault.as_ref().ok_or(VaultError::Locked)?)
    }

    /// Put a field on the pasteboard. Returns how many seconds it stays there. The state stays
    /// held meanwhile, so nothing is copied once [`VaultSession::lock`] has returned.
    fn copy(&self, id: &str, field: &FieldRef) -> Result<u32, VaultError> {
        self.with_vault(|vault| {
            let secret = vault.reveal(entry_id(id)?, field)?;
            self.put(secret.expose())
        })
    }

    fn put(&self, text: &str) -> Result<u32, VaultError> {
        if text.is_empty() {
            return Err(VaultError::NothingToCopy);
        }
        if !self.pasteboard.put(text, CLEAR_AFTER) {
            return Err(VaultError::Pasteboard);
        }
        Ok(u32::try_from(CLEAR_AFTER.as_secs()).unwrap_or(u32::MAX))
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn entry_id(id: &str) -> Result<EntryId, VaultError> {
    id.parse().map_err(|_| VaultError::NotFound)
}

#[uniffi::export]
impl VaultSession {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::with_pasteboard(Box::new(SystemPasteboard)))
    }

    /// Ask for this before an unlock, on the thread that calls [`VaultSession::lock`], and give
    /// it to [`VaultSession::unlock`]: a lock in between makes that unlock fail.
    pub fn prepare_unlock(&self) -> u64 {
        self.state().locks
    }

    /// Open the database held in `data`, with the bytes of its key file if it needs one. An
    /// empty password next to a key file also opens a database that has no password. Slow (key
    /// derivation): call it off the main thread.
    pub fn unlock(
        &self,
        ticket: u64,
        data: Vec<u8>,
        password: String,
        key_file: Option<Vec<u8>>,
    ) -> Result<(), VaultError> {
        // Takes over the buffers, which are wiped when the credentials are dropped. Before the
        // check of the lock, so that this holds on that way out too.
        let mut credentials = Credentials::password(password);
        if let Some(key_file) = key_file {
            credentials = credentials.with_key_file(key_file);
        }
        if self.state().locks != ticket {
            return Err(VaultError::Locked);
        }
        // Not held during the key derivation, so that `lock` never waits for it.
        let vault = Vault::from_bytes(&data, &credentials)?;
        self.store(ticket, vault)
    }

    /// Drop everything that was decrypted. Every call that needs the database fails from now on.
    pub fn lock(&self) {
        let mut state = self.state();
        state.locks += 1;
        if let Some(vault) = state.vault.take() {
            vault.lock();
        }
    }

    /// The rows of the list: every entry outside the recycle bin for an empty query, else what
    /// the vault's search finds.
    pub fn rows(&self, query: String) -> Result<Vec<EntryRow>, VaultError> {
        self.with_vault(|vault| {
            let found = if query.trim().is_empty() {
                vault.entries(Filter::All)
            } else {
                vault.search(&query)
            };
            Ok(found
                .into_iter()
                .map(|entry| EntryRow {
                    id: entry.id.to_string(),
                    title: entry.title,
                    username: entry.username,
                })
                .collect())
        })
    }

    pub fn entry(&self, id: String) -> Result<EntryDetails, VaultError> {
        self.with_vault(|vault| {
            let entry = entry_id(&id)?;
            let view = vault.entry(entry)?;
            let summary = view.summary;
            let hidden = |field| summary.hidden.contains(&field);
            Ok(EntryDetails {
                id,
                title_hidden: hidden(StandardField::Title),
                username_hidden: hidden(StandardField::UserName),
                url_hidden: hidden(StandardField::Url),
                web_url: vault::is_web_url(&summary.url).then(|| summary.url.trim().to_owned()),
                title: summary.title,
                username: summary.username,
                url: summary.url,
                notes: view.notes,
                notes_hidden: view.notes_hidden,
                has_password: vault.has_password(entry)?,
                has_code: summary.has_totp,
            })
        })
    }

    /// The password, for showing it. The only call that hands a password to Swift.
    pub fn reveal_password(&self, id: String) -> Result<String, VaultError> {
        self.with_vault(|vault| {
            let secret = vault.reveal(entry_id(&id)?, &FieldRef::Password)?;
            Ok(secret.expose().to_owned())
        })
    }

    /// The current one-time code, `None` when the entry has none.
    pub fn code(&self, id: String) -> Result<Option<OneTimeCode>, VaultError> {
        self.with_vault(|vault| {
            Ok(vault.totp(entry_id(&id)?)?.map(|code| OneTimeCode {
                code: code.code().to_owned(),
                seconds_left: u32::try_from(code.seconds_remaining()).unwrap_or(u32::MAX),
            }))
        })
    }

    pub fn copy_username(&self, id: String) -> Result<u32, VaultError> {
        self.copy(&id, &FieldRef::UserName)
    }

    pub fn copy_password(&self, id: String) -> Result<u32, VaultError> {
        self.copy(&id, &FieldRef::Password)
    }

    pub fn copy_url(&self, id: String) -> Result<u32, VaultError> {
        self.copy(&id, &FieldRef::Url)
    }

    pub fn copy_notes(&self, id: String) -> Result<u32, VaultError> {
        self.copy(&id, &FieldRef::Notes)
    }

    pub fn copy_code(&self, id: String) -> Result<u32, VaultError> {
        self.with_vault(|vault| {
            let code = vault
                .totp(entry_id(&id)?)?
                .ok_or(VaultError::NothingToCopy)?;
            self.put(code.code())
        })
    }

    /// One field for the edit form, also one that the file protects.
    pub fn reveal_field(&self, id: String, field: EntryField) -> Result<String, VaultError> {
        let field = match field {
            EntryField::Title => FieldRef::Title,
            EntryField::Username => FieldRef::UserName,
            EntryField::Password => FieldRef::Password,
            EntryField::Url => FieldRef::Url,
            EntryField::Notes => FieldRef::Notes,
        };
        self.with_vault(|vault| {
            let secret = vault.reveal(entry_id(&id)?, &field)?;
            Ok(secret.expose().to_owned())
        })
    }

    /// Start saving an edit: call it on the thread that calls [`VaultSession::lock`], then
    /// [`PendingSave::run`] off that thread.
    pub fn begin_save(&self, id: String, edit: EntryEdit) -> Result<Arc<PendingSave>, VaultError> {
        let changes = edit.into_typed().to_changes();
        let (ticket, vault) = self.fork()?;
        Ok(self.pending(ticket, vault, Some((entry_id(&id)?, changes))))
    }

    /// After an unlock: the save without an edit that takes in what an interrupted save left, if
    /// there is any for this database.
    pub fn begin_finish(&self, path: String, folder: String) -> Option<Arc<PendingSave>> {
        let (ticket, vault) = self.fork().ok()?;
        vault
            .has_own_interrupted_save(path, folder)
            .then(|| self.pending(ticket, vault, None))
    }

    /// Take what is needed to keep an edit that is not saved. Quick, so that the app can lock
    /// right after; [`TypingToKeep::write`] is the slow part.
    pub fn keep_typing(
        &self,
        id: String,
        edit: EntryEdit,
    ) -> Result<Arc<TypingToKeep>, VaultError> {
        let typed = edit.into_typed();
        let id = entry_id(&id)?;
        self.with_vault(|vault| Ok(Arc::new(TypingToKeep(vault.keep_typing(id, &typed)))))
    }

    /// An edit that was kept for an entry of this database, the newest first. Slow when there is
    /// one (key derivation): call it off the main thread. It stays kept until a save or
    /// [`VaultSession::discard_kept_typing`].
    pub fn kept_typing(&self, folder: String) -> Result<Option<KeptEdit>, VaultError> {
        // Not held during the key derivation, so that `lock` never waits for it.
        let (ticket, vault) = self.fork()?;
        let kept = vault.kept_typing(folder)?;
        if self.state().locks != ticket {
            return Err(VaultError::Locked);
        }
        Ok(kept.map(|kept| KeptEdit {
            id: kept.entry.to_string(),
            edit: EntryEdit::from_typed(&kept.fields),
        }))
    }

    /// Remove what is kept for this entry.
    pub fn discard_kept_typing(&self, id: String, folder: String) -> Result<(), VaultError> {
        self.with_vault(|vault| Ok(vault.discard_kept_typing(entry_id(&id)?, folder)?))
    }

    /// The entries of this database that were deleted and have typing kept, which
    /// [`VaultSession::discard_kept_typing`] removes. Slow when there is one (key derivation):
    /// call it off the main thread.
    pub fn typing_of_deleted(&self, folder: String) -> Result<Vec<String>, VaultError> {
        // Not held during the key derivation, so that `lock` never waits for it.
        let (ticket, vault) = self.fork()?;
        let found = vault.typing_of_deleted(folder)?;
        if self.state().locks != ticket {
            return Err(VaultError::Locked);
        }
        Ok(found.iter().map(ToString::to_string).collect())
    }
}

struct Job {
    vault: Vault,
    edit: Option<(EntryId, EntryChanges)>,
}

/// One save, made by [`VaultSession::begin_save`] or [`VaultSession::begin_finish`].
#[derive(uniffi::Object)]
pub struct PendingSave {
    state: Arc<Mutex<State>>,
    ticket: u64,
    job: Mutex<Option<Job>>,
    cancelled: AtomicBool,
}

#[uniffi::export]
impl PendingSave {
    /// Read the file at `path`, merge it, apply the edit and write it, keeping a safety copy in
    /// `folder` meanwhile. Slow: call it off the main thread, inside one coordinated write of the
    /// file. It works once; a second call is an error and does nothing. On an error the open
    /// database is as it was, and so is the file, or the safety copy puts it right.
    pub fn run(&self, path: String, folder: String) -> Result<SaveResult, VaultError> {
        let Job { mut vault, edit } = lock(&self.job).take().ok_or(VaultError::Other)?;
        if let Some((id, changes)) = &edit
            && !vault.would_change(*id, changes)?
        {
            return Ok(SaveResult::Unchanged);
        }
        let outcome = vault.save_in_place(
            edit.as_ref().map(|(id, changes)| (*id, changes)),
            Path::new(&path),
            Path::new(&folder),
            &|| self.cancelled.load(Ordering::SeqCst),
        )?;
        let mut state = lock(&self.state);
        // A lock since `begin_save` wins: the file is saved all the same.
        if state.locks == self.ticket {
            state.vault = Some(vault);
        } else {
            vault.lock();
        }
        Ok(match (outcome, edit) {
            (SaveOutcome::NothingToSave, None) => SaveResult::Unchanged,
            _ => SaveResult::Saved,
        })
    }

    /// Stop the save, if it has not begun to write.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

/// An edit on its way to where it is kept; see [`VaultSession::keep_typing`].
#[derive(uniffi::Object)]
pub struct TypingToKeep(vault::TypingToKeep);

#[uniffi::export]
impl TypingToKeep {
    /// Slow (key derivation): call it off the main thread.
    pub fn write(&self, folder: String) -> Result<(), VaultError> {
        Ok(self.0.write(folder)?)
    }

    pub fn discard(&self, folder: String) -> Result<(), VaultError> {
        Ok(self.0.discard(folder)?)
    }
}

/// Whether a save was interrupted and left a safety copy in `folder`.
#[uniffi::export]
pub fn has_interrupted_saves(folder: String) -> bool {
    vault::has_interrupted_saves(folder)
}

/// Finish or undo an interrupted save of the file at `path`, and return the bytes to unlock.
/// Call it inside a coordinated write of the file.
#[uniffi::export]
pub fn settle_interrupted_save(path: String, folder: String) -> Result<Vec<u8>, VaultError> {
    Ok(vault::settle_interrupted_save(path, folder)?)
}
