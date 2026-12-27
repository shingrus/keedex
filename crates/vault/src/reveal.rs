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
//!   a wiped buffer and so are the intermediate decoding buffers, and the returned `TotpCode`
//!   holds its digits in a wiped buffer too (and prints none of them). What is not wiped: the
//!   transient non-secret pieces of an `otpauth://` URI that the parser handles, and any copy
//!   that formatting the digits into a `String` leaves behind before it moves into the wiped buffer.

use kdbx::db::{Entry, fields};

use crate::Result;
use crate::error::Error;
use crate::ids::EntryId;
use crate::secret::Secret;
use crate::totp::{TotpCode, TotpConfig, TotpError};
use crate::vault::Vault;

/// Which field of an entry to reveal.
///
/// There is one spelling per field: the five standard fields have their own variants and
/// [`FieldRef::Custom`] names only fields that are not standard, so `Custom("Password")` (or
/// `"Title"`, `"UserName"`, `"URL"`, `"Notes"`) is [`Error::FieldNotFound`], never the password.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FieldRef {
    Title,
    UserName,
    /// The password. It is never part of the read API.
    Password,
    Url,
    Notes,
    /// A field that is none of the five standard ones, by its exact, case-sensitive name: a
    /// custom field, or one of the always-hidden one-time password fields such as `otp`.
    Custom(String),
}

impl FieldRef {
    /// The name of the field in the file, and whether it is one of the five standard fields.
    pub(crate) fn name(&self) -> (&str, bool) {
        match self {
            FieldRef::Title => (fields::TITLE, true),
            FieldRef::UserName => (fields::USERNAME, true),
            FieldRef::Password => (fields::PASSWORD, true),
            FieldRef::Url => (fields::URL, true),
            FieldRef::Notes => (fields::NOTES, true),
            FieldRef::Custom(name) => (name, false),
        }
    }
}

impl Vault {
    /// The current value of a field of an entry, protected or not, including the fields the
    /// read API always hides (one-time password seeds, the passkey key). Works for entries in
    /// the recycle bin.
    ///
    /// Errors: [`Error::EntryNotFound`], and [`Error::FieldNotFound`] when the entry has no
    /// custom field of that name. A standard field the entry does not have (the read model shows
    /// it as empty) and a field that exists and is empty both give an empty secret.
    pub fn reveal(&self, entry: EntryId, field: &FieldRef) -> Result<Secret> {
        let found = self
            .db()
            .entry(entry.to_kdbx())
            .ok_or(Error::EntryNotFound(entry))?;
        secret_of(&found, field)
    }

    /// Whether the entry has a password that is not empty, without copying it: what a shell
    /// needs to decide whether to offer to show or copy one.
    ///
    /// Errors: [`Error::EntryNotFound`].
    pub fn has_password(&self, entry: EntryId) -> Result<bool> {
        let found = self
            .db()
            .entry(entry.to_kdbx())
            .ok_or(Error::EntryNotFound(entry))?;
        Ok(found
            .fields
            .get(fields::PASSWORD)
            .is_some_and(|value| !value.get().is_empty()))
    }

    /// The value a field had in an older version of the entry. `index` is the `index` of a
    /// [`HistoryInfo`](crate::HistoryInfo) from [`Vault::entry`]. History is oldest first: index
    /// 0 is the oldest version, and an edit can remove old versions and shift the indexes, so
    /// read the index from a fresh [`Vault::entry`] rather than keeping it.
    ///
    /// Errors: [`Error::EntryNotFound`], [`Error::HistoryNotFound`] when the entry has no
    /// version with that index, [`Error::FieldNotFound`] when that version has no custom field of
    /// that name (a missing standard field gives an empty secret, as in [`Vault::reveal`]).
    pub fn reveal_history(&self, entry: EntryId, index: u32, field: &FieldRef) -> Result<Secret> {
        let found = self
            .db()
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
    /// `Ok(Some)` or an error exactly when `EntrySummary::has_totp` is true; `Ok(None)` exactly
    /// when it is false.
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

    /// The one-time password setting of an entry, in a form that [`crate::NewEntry::with_totp`]
    /// (and [`crate::TotpChange::Set`]) takes, so that a copy of the entry has the same codes.
    /// `Ok(None)` when the entry has none; an error when it has one that cannot be used, exactly
    /// as for [`Vault::totp`].
    ///
    /// A setting kept in the `otp` field is returned as it is stored. One kept the other ways
    /// (KeePass 2's `TimeOtp-*` fields, the legacy `TOTP Seed` and `TOTP Settings`) is returned as
    /// an `otpauth://` URI with the same key, hash, digits and period (and the Steam encoding),
    /// which gives the same codes. This is the one place where the key leaves the vault other
    /// than as a code: the value is a [`Secret`], wiped when dropped.
    pub fn totp_setting(&self, entry: EntryId) -> Result<Option<Secret>> {
        let found = self
            .db()
            .entry(entry.to_kdbx())
            .ok_or(Error::EntryNotFound(entry))?;
        let Some(config) = totp_config_of(&found)? else {
            return Ok(None);
        };
        // The `otp` field decides when no legacy settings field overrules it (the reader's own
        // order, see `TotpConfig::from_fields`).
        let otp = found
            .fields
            .get(fields::OTP)
            .map(|value| value.get().as_str().trim())
            .filter(|value| !value.is_empty());
        if found.fields.get("TOTP Settings").is_none()
            && let Some(otp) = otp
        {
            return Ok(Some(Secret::new(otp.to_owned())));
        }
        Ok(Some(Secret::new(config.to_otp_value().to_string())))
    }

    fn totp_config(&self, entry: EntryId) -> Result<Option<TotpConfig>> {
        let found = self
            .db()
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

/// Whether the entry has a one-time password configuration, valid or not. A presence check
/// only: no secret is decoded or copied (see [`TotpConfig::is_configured`]).
pub(crate) fn has_totp(entry: &Entry) -> bool {
    TotpConfig::is_configured(|name| entry.fields.get(name).map(|value| value.get().as_str()))
}

fn secret_of(entry: &Entry, field: &FieldRef) -> Result<Secret> {
    let (name, standard) = field.name();
    if !standard && fields::KNOWN_FIELDS.contains(&name) {
        // One spelling per field: a standard name is reached only through its own variant.
        return Err(Error::FieldNotFound);
    }
    match entry.fields.get(name) {
        // The single copy: straight into the `Secret`'s wiped buffer (a clone has exact capacity).
        Some(value) => Ok(Secret::new(value.get().clone())),
        None if standard => Ok(Secret::default()),
        None => Err(Error::FieldNotFound),
    }
}
