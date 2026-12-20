//! Revealing secrets: the one explicit way a password or other protected value leaves the
//! vault, and the TOTP code of an entry.
//!
//! The read API (`entries`, `entry`) never returns these values. Here the caller asks for one
//! field by name and gets a [`Secret`], which is wiped when dropped and prints as `Secret(***)`.
//!
//! # Copies
//!
//! - `reveal` makes exactly one copy of the value: the `Secret`'s own buffer, which is
//!   wiped on drop. `keepass` keeps protected values in its own wiped-on-free buffers; an
//!   unprotected value (a user name, or a custom field the file does not protect) stays in
//!   ordinary memory inside the database, as `Vault::lock` documents.
//! - TOTP: the field values are handed to [`TotpConfig::from_fields`] as `&str` borrowed from
//!   the database, so the seed text is not copied here. Inside `TotpConfig` the decoded key is
//!   a wiped buffer and so are the intermediate decoding buffers. What is not wiped: the
//!   returned `TotpCode` (a short-lived 6 to 10 digit code, not the seed) and the transient
//!   non-secret pieces of an `otpauth://` URI that the parser handles.

use kdbx::db::{Entry, fields};

use crate::Result;
use crate::error::Error;
use crate::ids::EntryId;
use crate::model::StandardField;
use crate::secret::Secret;
use crate::totp::{TotpCode, TotpConfig, TotpError};
use crate::vault::Vault;

/// Which field of an entry to reveal.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FieldRef {
    /// Title, user name, URL or notes.
    Standard(StandardField),
    /// The password. It is not a [`StandardField`] because that enum lists the fields the
    /// read API can show, and the password is never one of them.
    Password,
    /// Any field by its exact name: a custom field, or one of the always-hidden one-time
    /// password fields such as `otp`. The standard names work too (`"Notes"`).
    Custom(String),
}

impl FieldRef {
    fn name(&self) -> &str {
        match self {
            FieldRef::Standard(StandardField::Title) => fields::TITLE,
            FieldRef::Standard(StandardField::UserName) => fields::USERNAME,
            FieldRef::Standard(StandardField::Url) => fields::URL,
            FieldRef::Standard(StandardField::Notes) => fields::NOTES,
            FieldRef::Password => fields::PASSWORD,
            FieldRef::Custom(name) => name,
        }
    }
}

impl Vault {
    /// The current value of a field of an entry, protected or not, including the fields the
    /// read API always hides (one-time password seeds, the passkey key). Works for entries in
    /// the recycle bin.
    ///
    /// Errors: [`Error::EntryNotFound`], and [`Error::FieldNotFound`] when the entry has no
    /// field of that name (a field that exists and is empty gives an empty secret).
    pub fn reveal(&self, entry: EntryId, field: &FieldRef) -> Result<Secret> {
        let found = self
            .db
            .entry(entry.to_kdbx())
            .ok_or(Error::EntryNotFound(entry))?;
        secret_of(&found, field)
    }

    /// The value a field had in an older version of the entry. `index` is the `index` of a
    /// [`HistoryInfo`](crate::HistoryInfo) from [`Vault::entry`].
    ///
    /// Errors: [`Error::EntryNotFound`], [`Error::HistoryNotFound`] when the entry has no
    /// version with that index, [`Error::FieldNotFound`] when that version has no such field.
    pub fn reveal_history(&self, entry: EntryId, index: u32, field: &FieldRef) -> Result<Secret> {
        let found = self
            .db
            .entry(entry.to_kdbx())
            .ok_or(Error::EntryNotFound(entry))?;
        let old = usize::try_from(index)
            .ok()
            .and_then(|i| found.history.as_ref()?.get_entries().get(i))
            .ok_or(Error::HistoryNotFound { entry, index })?;
        secret_of(old, field)
    }

    /// The current one-time password of an entry. `Ok(None)` when the entry has no one-time
    /// password configuration; an error when it has one that cannot be used (see
    /// [`TotpError`]), or when the system clock reads before 1970.
    ///
    /// Returns `Some` exactly when `EntrySummary::has_totp` is true.
    pub fn totp(&self, entry: EntryId) -> Result<Option<TotpCode>> {
        match self.totp_config(entry)? {
            Some(config) => Ok(Some(config.code_now()?)),
            None => Ok(None),
        }
    }

    /// Like [`Vault::totp`] for the given time (seconds since 1970-01-01 UTC), for tests and
    /// for shells that bring their own clock.
    pub fn totp_at(&self, entry: EntryId, unix_seconds: u64) -> Result<Option<TotpCode>> {
        Ok(self
            .totp_config(entry)?
            .map(|config| config.code_at(unix_seconds)))
    }

    fn totp_config(&self, entry: EntryId) -> Result<Option<TotpConfig>> {
        let found = self
            .db
            .entry(entry.to_kdbx())
            .ok_or(Error::EntryNotFound(entry))?;
        Ok(totp_config_of(&found)?)
    }
}

/// The one-time password configuration of an entry, with the field values borrowed from it.
/// `Ok(None)` when there is none; this is also what `has_totp` is derived from, so the two
/// cannot disagree.
pub(crate) fn totp_config_of(entry: &Entry) -> std::result::Result<Option<TotpConfig>, TotpError> {
    TotpConfig::from_fields(|name| entry.fields.get(name).map(|value| value.get().as_str()))
}

/// Whether the entry has a one-time password configuration, valid or not.
pub(crate) fn has_totp(entry: &Entry) -> bool {
    !matches!(totp_config_of(entry), Ok(None))
}

fn secret_of(entry: &Entry, field: &FieldRef) -> Result<Secret> {
    let value = entry.fields.get(field.name()).ok_or(Error::FieldNotFound)?;
    // The single copy: straight into the `Secret`'s wiped buffer (a clone has exact capacity).
    Ok(Secret::new(value.get().clone()))
}
