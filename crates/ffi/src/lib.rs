//! What the iOS app sees of the vault: one session that holds the open database.
//!
//! A thin layer: everything it answers comes from [`vault`]. The decrypted database stays here.
//! Swift is given what is on screen and nothing more: list rows, the facts of one entry without
//! its password, the current one-time code, and a password only when the eye is tapped
//! ([`VaultSession::reveal_password`]). Copying happens here too (see `pasteboard.rs`), so a
//! copied secret never passes through Swift.
//!
//! Nothing here writes to the database file or changes the database: it is opened from bytes and
//! has no path.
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

mod pasteboard;
#[cfg(test)]
mod tests;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pasteboard::{CLEAR_AFTER, Pasteboard, SystemPasteboard};
use vault::{Credentials, EntryId, FieldRef, Filter, StandardField, Vault};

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
    pub title: String,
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
    state: Mutex<State>,
    pasteboard: Box<dyn Pasteboard>,
}

impl VaultSession {
    fn with_pasteboard(pasteboard: Box<dyn Pasteboard>) -> Self {
        Self {
            state: Mutex::default(),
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
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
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
}
