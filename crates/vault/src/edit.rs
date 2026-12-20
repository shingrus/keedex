//! The write side for entries: add, update, move, duplicate and delete.
//!
//! # Rules every operation here follows
//!
//! - All validation happens first, on read-only access. Only when the request is known to be
//!   good does the operation call [`Vault::db_mut`], so an operation that fails changes nothing
//!   and leaves the vault as clean (or dirty) as it was.
//! - An operation that would change nothing (every value already equals the current one) does
//!   not call `db_mut` either: no history version, no new modification time, the vault stays
//!   clean, and it returns `false`.
//! - Editing goes through the fork's change-tracking (`track_changes`), which appends the replaced
//!   version to the entry's history (oldest first) and enforces the history limits of the
//!   database. One call to [`Vault::update_entry`] is one tracked edit, so it adds at most one
//!   history version however many fields change.
//! - Times are Unix seconds in the public API and seconds in the file; "now" comes from [`now`].

use std::collections::HashSet;

use chrono::NaiveDateTime;
use kdbx::db::{self, Entry, Value, fields};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::ids::{EntryId, GroupId};
use crate::model::{BUILT_IN_ICON_COUNT, Icon};
use crate::read::{DEFAULT_ENTRY_ICON, clean_tags, icon as read_icon};
use crate::reveal::FieldRef;
use crate::secret::Secret;
use crate::totp::TotpConfig;
use crate::vault::Vault;

// ---- shared helpers ------------------------------------------------------------------------

/// The current time, to the second. The one place the write side reads the clock.
pub(crate) fn now() -> NaiveDateTime {
    db::Times::now()
}

/// The earliest and latest Unix second a KDBX file can hold (years 1 and 9999).
const MIN_UNIX: i64 = -62_135_596_800;
const MAX_UNIX: i64 = 253_402_300_799;

/// A Unix time as the file's time type, or [`Error::InvalidTime`].
pub(crate) fn from_unix(seconds: i64) -> Result<NaiveDateTime> {
    if !(MIN_UNIX..=MAX_UNIX).contains(&seconds) {
        return Err(Error::InvalidTime(seconds));
    }
    chrono::DateTime::from_timestamp(seconds, 0)
        .map(|time| time.naive_utc())
        .ok_or(Error::InvalidTime(seconds))
}

/// An icon that has been checked against the database.
#[derive(Clone, Copy)]
pub(crate) enum IconTarget {
    BuiltIn(usize),
    Custom(db::CustomIconId),
}

/// Check that `icon` exists: a built-in index in range, or a custom icon the database holds.
pub(crate) fn resolve_icon(db: &kdbx::Database, icon: Icon) -> Result<IconTarget> {
    match icon {
        Icon::BuiltIn(index) if index < BUILT_IN_ICON_COUNT => Ok(IconTarget::BuiltIn(
            usize::try_from(index).map_err(|_| Error::InvalidIcon)?,
        )),
        Icon::BuiltIn(_) => Err(Error::InvalidIcon),
        Icon::Custom(uuid) => db
            .iter_all_custom_icons()
            .map(|found| found.id())
            .find(|id| id.uuid() == uuid)
            .map(IconTarget::Custom)
            .ok_or(Error::InvalidIcon),
    }
}

/// Tags as they will be stored: split at the characters a file separates tags with (`;`, `,`
/// and tab, so that what is saved reads back as the same tags), trimmed, without empty ones and
/// without case-insensitive duplicates (the first spelling stays).
pub(crate) fn normalize_tags(tags: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    tags.iter()
        .flat_map(|tag| tag.split([';', ',', '\t']))
        .map(str::trim)
        .filter(|tag| !tag.is_empty() && seen.insert(tag.to_lowercase()))
        .map(str::to_owned)
        .collect()
}

/// A custom field name the vault does not accept in input: empty or blank, a standard field's
/// name, or one the one-time password code treats specially. Those are written only through
/// their own slots (the standard fields and [`TotpChange`]).
fn check_custom_name(name: &str) -> Result<()> {
    let reserved = name.trim().is_empty()
        || fields::KNOWN_FIELDS.contains(&name)
        || crate::read::is_always_hidden(name)
        || name == "TOTP Settings"
        || name.starts_with("TimeOtp-")
        || name.starts_with("HmacOtp-");
    if reserved {
        Err(Error::InvalidFieldName(name.to_owned()))
    } else {
        Ok(())
    }
}

/// Every name acceptable and none twice.
fn check_custom_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let mut seen = HashSet::new();
    for name in names {
        check_custom_name(name)?;
        if !seen.insert(name) {
            return Err(Error::InvalidFieldName(name.to_owned()));
        }
    }
    Ok(())
}

/// Whether the file protects the standard field by default (the database's memory-protection
/// settings; KeePass's own defaults when it has none: only the password).
fn protect_by_default(db: &kdbx::Database, name: &str) -> bool {
    let protection = db.meta.memory_protection.clone().unwrap_or_default();
    match name {
        fields::TITLE => protection.protect_title,
        fields::USERNAME => protection.protect_username,
        fields::PASSWORD => protection.protect_password,
        fields::URL => protection.protect_url,
        fields::NOTES => protection.protect_notes,
        _ => false,
    }
}

fn value_of(text: &str, protected: bool) -> Value<String> {
    if protected {
        Value::protected(text)
    } else {
        Value::unprotected(text)
    }
}

/// Check a one-time password value the way the reader will read it.
fn check_totp(value: &Secret) -> Result<()> {
    match TotpConfig::from_fields(|name| (name == fields::OTP).then(|| value.expose()))? {
        Some(_) => Ok(()),
        // A blank value is no configuration at all, which is not what `Set` asks for.
        None => Err(crate::totp::TotpError::EmptySecret.into()),
    }
}

// ---- input types ---------------------------------------------------------------------------

/// A custom field to set: its name, its value and whether the file protects the value.
///
/// The name must not be empty, one of the five standard fields or one of the one-time password
/// fields (see [`Error::InvalidFieldName`]).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NewField {
    pub name: String,
    pub value: Secret,
    /// Whether the value is stored protected (like a password: hidden by the read model and
    /// wiped when the vault is locked).
    pub protected: bool,
}

impl NewField {
    pub fn new(name: impl Into<String>, value: impl Into<Secret>, protected: bool) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            protected,
        }
    }
}

/// A change of an item's expiry time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExpiryChange {
    /// The item expires at this time (Unix seconds); the "Expires" flag is switched on.
    Set(i64),
    /// The "Expires" flag is switched off (the stored time stays, as in KeePass).
    Clear,
}

/// A change of an entry's one-time password.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum TotpChange {
    /// Use this value, in any shape the reader accepts for the `otp` field: an `otpauth://totp/`
    /// URI, a `steam://` secret, a bare base32 secret and so on (see [`TotpConfig`]). It is
    /// checked first ([`Error::Totp`] if the reader could not use it), then stored protected in
    /// the `otp` field, and the legacy `TOTP Seed` and `TOTP Settings` fields are removed so
    /// that it takes effect, as KeePassXC does.
    Set(Secret),
    /// Remove the one-time password configuration: the `otp`, `TOTP Seed`, `TOTP Settings` and
    /// `TimeOtp-Secret*` fields.
    Clear,
}

/// An entry to add; see [`Vault::add_entry`].
///
/// Build it with [`NewEntry::new`] and the `with_` methods, or set the public fields after
/// `new`. The password is a [`Secret`], wiped when dropped.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NewEntry {
    pub title: String,
    pub user_name: String,
    pub password: Secret,
    pub url: String,
    pub notes: String,
    /// Normalised like every tag the vault writes: split at `;`, `,` and tab, trimmed, empty
    /// ones and case-insensitive duplicates dropped.
    pub tags: Vec<String>,
    /// Custom fields, in the order they are added.
    pub fields: Vec<NewField>,
    /// The time the entry expires (Unix seconds); `None` for an entry that does not expire.
    pub expires: Option<i64>,
    /// The icon; `None` for the default key icon.
    pub icon: Option<Icon>,
    /// A one-time password value, as for [`TotpChange::Set`].
    pub totp: Option<Secret>,
}

impl NewEntry {
    /// An entry with this title and nothing else.
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            user_name: String::new(),
            password: Secret::default(),
            url: String::new(),
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            expires: None,
            icon: None,
            totp: None,
        }
    }

    pub fn with_user_name(mut self, user_name: impl Into<String>) -> Self {
        self.user_name = user_name.into();
        self
    }

    pub fn with_password(mut self, password: impl Into<Secret>) -> Self {
        self.password = password.into();
        self
    }

    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = url.into();
        self
    }

    pub fn with_notes(mut self, notes: impl Into<String>) -> Self {
        self.notes = notes.into();
        self
    }

    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tags = tags.into_iter().map(Into::into).collect();
        self
    }

    /// Add a custom field.
    pub fn with_field(mut self, field: NewField) -> Self {
        self.fields.push(field);
        self
    }

    pub fn with_expiry(mut self, unix_seconds: i64) -> Self {
        self.expires = Some(unix_seconds);
        self
    }

    pub fn with_icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }

    pub fn with_totp(mut self, otp: impl Into<Secret>) -> Self {
        self.totp = Some(otp.into());
        self
    }
}

/// What to change about an entry; see [`Vault::update_entry`]. Every slot is optional and a
/// slot left at its default changes nothing.
///
/// A slot whose value equals the entry's current one is not a change either. The standard fields
/// keep their protection flag when their value changes; a field that did not exist is stored
/// with the flag the database's memory-protection settings give it.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EntryChanges {
    pub title: Option<String>,
    pub user_name: Option<String>,
    pub password: Option<Secret>,
    pub url: Option<String>,
    pub notes: Option<String>,
    /// The new tag list, replacing the old one (normalised, see [`NewEntry::tags`]).
    pub tags: Option<Vec<String>>,
    pub expiry: Option<ExpiryChange>,
    pub icon: Option<Icon>,
    pub totp: Option<TotpChange>,
    /// Custom fields to set: an existing field of that name gets the new value and flag (and
    /// keeps its place); a new one is added at the end.
    pub set_fields: Vec<NewField>,
    /// Names of custom fields to remove. A name the entry does not have is
    /// [`Error::FieldNotFound`]; a standard field's name is [`Error::InvalidFieldName`].
    pub remove_fields: Vec<String>,
    /// Protection flag changes for fields that stay as they are: any of the five standard fields
    /// or a custom field ([`FieldRef::Custom`], which must exist once `set_fields` is applied).
    /// Applied after `set_fields`; if a field is listed twice the last entry wins.
    pub protection: Vec<(FieldRef, bool)>,
}

impl EntryChanges {
    /// No changes.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    pub fn with_user_name(mut self, user_name: impl Into<String>) -> Self {
        self.user_name = Some(user_name.into());
        self
    }

    pub fn with_password(mut self, password: impl Into<Secret>) -> Self {
        self.password = Some(password.into());
        self
    }

    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    pub fn with_notes(mut self, notes: impl Into<String>) -> Self {
        self.notes = Some(notes.into());
        self
    }

    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tags = Some(tags.into_iter().map(Into::into).collect());
        self
    }

    pub fn with_expiry(mut self, change: ExpiryChange) -> Self {
        self.expiry = Some(change);
        self
    }

    pub fn with_icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }

    pub fn with_totp(mut self, change: TotpChange) -> Self {
        self.totp = Some(change);
        self
    }

    pub fn set_field(mut self, field: NewField) -> Self {
        self.set_fields.push(field);
        self
    }

    pub fn remove_field(mut self, name: impl Into<String>) -> Self {
        self.remove_fields.push(name.into());
        self
    }

    pub fn protect(mut self, field: FieldRef, protected: bool) -> Self {
        self.protection.push((field, protected));
        self
    }
}

/// What deleting something did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Deletion {
    /// It was moved to the recycle bin (which was created if the database had none).
    Recycled,
    /// It is gone, and the database records the deletion (in `DeletedObjects`) so that other
    /// clients that sync with it delete it too.
    Permanent,
}

// ---- the plan of an update -----------------------------------------------------------------

/// One change of one field, already validated.
enum FieldOp {
    Set {
        text: Zeroizing<String>,
        protected: bool,
    },
    Remove,
}

/// An update worked out against the current entry and reduced to what really changes. Built from
/// read-only access, applied in one tracked edit.
struct Plan {
    fields: Vec<(String, FieldOp)>,
    tags: Option<Vec<String>>,
    expiry: Option<(bool, Option<NaiveDateTime>)>,
    icon: Option<IconTarget>,
}

impl Plan {
    fn is_empty(&self) -> bool {
        self.fields.is_empty()
            && self.tags.is_none()
            && self.expiry.is_none()
            && self.icon.is_none()
    }
}

/// The field changes of a plan under construction: later ops on a name replace earlier ones, and
/// `current` reads a field as the entry will have it once the ops so far are applied.
struct Draft<'a> {
    entry: &'a Entry,
    ops: Vec<(String, FieldOp)>,
}

impl<'a> Draft<'a> {
    fn new(entry: &'a Entry) -> Self {
        Self {
            entry,
            ops: Vec::new(),
        }
    }

    fn push(&mut self, name: &str, op: FieldOp) {
        self.ops.retain(|(existing, _)| existing != name);
        self.ops.push((name.to_owned(), op));
    }

    /// The protection flag of a field as it will be, `None` when it will not exist. Copies no
    /// text.
    fn flag(&self, name: &str) -> Option<bool> {
        match self.ops.iter().find(|(existing, _)| existing == name) {
            Some((_, FieldOp::Set { protected, .. })) => Some(*protected),
            Some((_, FieldOp::Remove)) => None,
            None => self.entry.fields.get(name).map(Value::is_protected),
        }
    }

    /// The text of a field as it will be, in a buffer that is wiped when dropped.
    fn text(&self, name: &str) -> Option<Zeroizing<String>> {
        match self.ops.iter().find(|(existing, _)| existing == name) {
            Some((_, FieldOp::Set { text, .. })) => Some(text.clone()),
            Some((_, FieldOp::Remove)) => None,
            None => self
                .entry
                .fields
                .get(name)
                .map(|value| Zeroizing::new(value.get().clone())),
        }
    }

    fn set(&mut self, name: &str, text: &str, protected: bool) {
        self.push(
            name,
            FieldOp::Set {
                text: Zeroizing::new(text.to_owned()),
                protected,
            },
        );
    }

    fn remove(&mut self, name: &str) {
        self.push(name, FieldOp::Remove);
    }

    /// Drop the ops that change nothing and return the rest.
    fn finish(self, db: &kdbx::Database) -> Vec<(String, FieldOp)> {
        let entry = self.entry;
        self.ops
            .into_iter()
            .filter(|(name, op)| match (op, entry.fields.get(name.as_str())) {
                (FieldOp::Remove, existing) => existing.is_some(),
                (FieldOp::Set { text, protected }, Some(existing)) => {
                    existing.get().as_str() != text.as_str()
                        || existing.is_protected() != *protected
                }
                // A standard field the entry lacks is the same as an empty one, and the flag
                // the database gives it by default.
                (FieldOp::Set { text, protected }, None) => {
                    !(fields::KNOWN_FIELDS.contains(&name.as_str())
                        && text.is_empty()
                        && *protected == protect_by_default(db, name))
                }
            })
            .collect()
    }
}

impl Vault {
    /// Work out an update of `entry` and reduce it to what changes. Errors for anything invalid;
    /// touches nothing.
    fn plan_update(&self, entry: &Entry, changes: &EntryChanges) -> Result<Plan> {
        let db = self.db();

        // Names first: nothing below runs on an invalid request.
        check_custom_names(changes.set_fields.iter().map(|f| f.name.as_str()))?;
        let mut removed = HashSet::new();
        for name in &changes.remove_fields {
            if fields::KNOWN_FIELDS.contains(&name.as_str()) || name.trim().is_empty() {
                return Err(Error::InvalidFieldName(name.clone()));
            }
            if !removed.insert(name.as_str()) {
                return Err(Error::InvalidFieldName(name.clone()));
            }
            if changes.set_fields.iter().any(|f| &f.name == name) {
                return Err(Error::InvalidFieldName(name.clone()));
            }
            if !entry.fields.contains_key(name.as_str()) {
                return Err(Error::FieldNotFound);
            }
        }
        if let Some(TotpChange::Set(value)) = &changes.totp {
            check_totp(value)?;
        }
        let icon = changes
            .icon
            .map(|icon| resolve_icon(db, icon))
            .transpose()?;
        let expiry = match changes.expiry {
            Some(ExpiryChange::Set(seconds)) => Some(Some(from_unix(seconds)?)),
            Some(ExpiryChange::Clear) => Some(None),
            None => None,
        };

        let mut draft = Draft::new(entry);

        // The five standard fields: the value changes, the flag stays (or the default for a
        // field the entry lacks).
        for (name, new) in [
            (fields::TITLE, changes.title.as_deref()),
            (fields::USERNAME, changes.user_name.as_deref()),
            (
                fields::PASSWORD,
                changes.password.as_ref().map(Secret::expose),
            ),
            (fields::URL, changes.url.as_deref()),
            (fields::NOTES, changes.notes.as_deref()),
        ] {
            if let Some(text) = new {
                let protected = draft
                    .flag(name)
                    .unwrap_or_else(|| protect_by_default(db, name));
                draft.set(name, text, protected);
            }
        }

        for field in &changes.set_fields {
            draft.set(&field.name, field.value.expose(), field.protected);
        }
        for name in &changes.remove_fields {
            draft.remove(name);
        }

        match &changes.totp {
            Some(TotpChange::Set(value)) => {
                draft.set(fields::OTP, value.expose(), true);
                draft.remove("TOTP Seed");
                draft.remove("TOTP Settings");
            }
            Some(TotpChange::Clear) => {
                draft.remove(fields::OTP);
                draft.remove("TOTP Seed");
                draft.remove("TOTP Settings");
                let secrets: Vec<String> = entry
                    .fields
                    .keys()
                    .filter(|name| name.starts_with("TimeOtp-Secret"))
                    .cloned()
                    .collect();
                for name in secrets {
                    draft.remove(&name);
                }
            }
            None => {}
        }

        for (field, protected) in &changes.protection {
            let (name, standard) = field.name();
            if !standard && fields::KNOWN_FIELDS.contains(&name) {
                return Err(Error::FieldNotFound);
            }
            match draft.text(name) {
                Some(text) => draft.set(name, &text, *protected),
                None if standard => draft.set(name, "", *protected),
                None => return Err(Error::FieldNotFound),
            }
        }

        let fields = draft.finish(db);

        let tags = changes
            .tags
            .as_deref()
            .map(normalize_tags)
            .filter(|new| *new != clean_tags(&entry.tags));

        let expiry = expiry.and_then(|wanted| {
            let expires = entry.times.expires == Some(true);
            match wanted {
                Some(time) if expires && entry.times.expiry == time => None,
                Some(time) => Some((true, Some(time))),
                None if !expires => None,
                None => Some((false, None)),
            }
        });

        let icon = icon.filter(|target| {
            let wanted = match target {
                IconTarget::BuiltIn(index) => u32::try_from(*index)
                    .map(Icon::BuiltIn)
                    .unwrap_or(Icon::BuiltIn(0)),
                IconTarget::Custom(id) => Icon::Custom(id.uuid()),
            };
            read_icon(entry.icon(), DEFAULT_ENTRY_ICON) != wanted
        });

        Ok(Plan {
            fields,
            tags,
            expiry,
            icon,
        })
    }

    // ---- entries ---------------------------------------------------------------------------

    /// Add an entry to `group` and return its ID.
    ///
    /// The entry gets a fresh UUID; its creation, modification, access and location-changed times
    /// are all now. The five standard fields are always written (empty ones as empty strings, as
    /// KeePassXC does), each protected as the database's memory-protection settings say (by
    /// default only the password), then the custom fields in order, then the one-time password.
    ///
    /// Errors, with nothing changed: [`Error::GroupNotFound`], [`Error::InvalidFieldName`],
    /// [`Error::InvalidIcon`], [`Error::InvalidTime`], [`Error::Totp`].
    pub fn add_entry(&mut self, group: GroupId, new: NewEntry) -> Result<EntryId> {
        if self.db().group(group.to_kdbx()).is_none() {
            return Err(Error::GroupNotFound(group));
        }
        check_custom_names(new.fields.iter().map(|f| f.name.as_str()))?;
        if let Some(otp) = &new.totp {
            check_totp(otp)?;
        }
        let icon = new
            .icon
            .map(|icon| resolve_icon(self.db(), icon))
            .transpose()?;
        let expires = new.expires.map(from_unix).transpose()?;
        let tags = normalize_tags(&new.tags);
        let protect = |name: &str| protect_by_default(self.db(), name);
        let standard = [
            (fields::TITLE, new.title.as_str(), protect(fields::TITLE)),
            (
                fields::USERNAME,
                new.user_name.as_str(),
                protect(fields::USERNAME),
            ),
            (
                fields::PASSWORD,
                new.password.expose(),
                protect(fields::PASSWORD),
            ),
            (fields::URL, new.url.as_str(), protect(fields::URL)),
            (fields::NOTES, new.notes.as_str(), protect(fields::NOTES)),
        ];
        // The values are built before the mutation, so that nothing can fail halfway.
        let standard: Vec<(&str, Value<String>)> = standard
            .into_iter()
            .map(|(name, text, protected)| (name, value_of(text, protected)))
            .collect();

        let db = self.db_mut();
        let Some(mut parent) = db.group_mut(group.to_kdbx()) else {
            return Err(Error::GroupNotFound(group));
        };
        let mut entry = parent.add_entry();
        for (name, value) in standard {
            entry.set(name, value);
        }
        for field in &new.fields {
            entry.set(
                field.name.clone(),
                value_of(field.value.expose(), field.protected),
            );
        }
        if let Some(otp) = &new.totp {
            entry.set(fields::OTP, value_of(otp.expose(), true));
        }
        entry.tags = tags;
        if let Some(time) = expires {
            entry.times.expires = Some(true);
            entry.times.expiry = time;
        }
        if let Some(icon) = icon {
            apply_icon(&mut entry, icon);
        }
        Ok(EntryId::from_kdbx(entry.id()))
    }

    /// Change an entry. Returns `true` when something changed and `false` when every slot
    /// already equalled the current value (then nothing is touched: no history version, no new
    /// modification time, and the vault does not become dirty).
    ///
    /// A change appends exactly one version to the entry's history (the entry as it was, with its
    /// old modification time), however many fields change, drops the oldest versions if the
    /// database's history limits ([`Vault::history_limits`]) are exceeded, and sets the
    /// modification time to now.
    ///
    /// Errors, with nothing changed: [`Error::EntryNotFound`], [`Error::InvalidFieldName`] (an
    /// empty, standard, reserved or repeated custom field name, or a set and a remove of the
    /// same name), [`Error::FieldNotFound`], [`Error::InvalidIcon`], [`Error::InvalidTime`],
    /// [`Error::Totp`].
    pub fn update_entry(&mut self, id: EntryId, changes: EntryChanges) -> Result<bool> {
        let plan = {
            let entry = self
                .db()
                .entry(id.to_kdbx())
                .ok_or(Error::EntryNotFound(id))?;
            self.plan_update(&entry, &changes)?
        };
        if plan.is_empty() {
            return Ok(false);
        }
        let when = now();
        let db = self.db_mut();
        let Some(mut entry) = db.entry_mut(id.to_kdbx()) else {
            return Err(Error::EntryNotFound(id));
        };
        let mut tracked = entry.track_changes();
        let mut entry = tracked.as_mut();
        for (name, op) in plan.fields {
            match op {
                FieldOp::Set { text, protected } => {
                    entry.fields.insert(name, value_of(&text, protected));
                }
                FieldOp::Remove => {
                    entry.fields.shift_remove(name.as_str());
                }
            }
        }
        if let Some(tags) = plan.tags {
            entry.tags = tags;
        }
        if let Some((expires, time)) = plan.expiry {
            entry.times.expires = Some(expires);
            if let Some(time) = time {
                entry.times.expiry = time;
            }
        }
        if let Some(icon) = plan.icon {
            apply_icon(&mut entry, icon);
        }
        entry.times.last_modification = Some(when);
        Ok(true)
    }

    /// Move an entry to another group; it goes to the end of that group and its location-changed
    /// time becomes now. Returns `false` (nothing touched) when the entry is already there.
    ///
    /// This is the fork's tracked move, and it matches `keepassxc-cli mv` (2.7.10, measured):
    /// the move files one history version (the entry as it was) and leaves the modification time
    /// alone. (Recycling an entry with [`Vault::delete_entry`] adds no version, as `keepassxc-cli
    /// rm` does not.)
    ///
    /// Errors: [`Error::EntryNotFound`], [`Error::GroupNotFound`].
    pub fn move_entry(&mut self, id: EntryId, to: GroupId) -> Result<bool> {
        let entry = self
            .db()
            .entry(id.to_kdbx())
            .ok_or(Error::EntryNotFound(id))?;
        let current = entry.parent().id();
        if self.db().group(to.to_kdbx()).is_none() {
            return Err(Error::GroupNotFound(to));
        }
        if current == to.to_kdbx() {
            return Ok(false);
        }
        let db = self.db_mut();
        let Some(mut entry) = db.entry_mut(id.to_kdbx()) else {
            return Err(Error::EntryNotFound(id));
        };
        if entry.track_changes().move_to(to.to_kdbx()).is_err() {
            return Err(Error::GroupNotFound(to));
        }
        Ok(true)
    }

    /// Copy an entry into the same group, at the end, and return the copy's ID.
    ///
    /// As in KeePassXC: a new UUID, the title with " - Clone" appended, creation, modification,
    /// access and location-changed times of now, and no history (the copy starts a history of its
    /// own). Everything else is copied: fields with their protection, tags, custom fields,
    /// attachments (their data is copied), expiry, icon, colours, Auto-Type settings and custom
    /// data. As in KeePassXC the usage count is copied too.
    ///
    /// Errors: [`Error::EntryNotFound`].
    pub fn duplicate_entry(&mut self, id: EntryId) -> Result<EntryId> {
        let source = self
            .db()
            .entry(id.to_kdbx())
            .ok_or(Error::EntryNotFound(id))?;
        let group = source.parent().id();
        let template = (*source).clone();
        let attachments: Vec<(String, Value<Vec<u8>>)> = source
            .attachments_named()
            .map(|(name, attachment)| (name.to_owned(), clone_data(&attachment.data)))
            .collect();
        let when = now();

        let db = self.db_mut();
        let Some(mut parent) = db.group_mut(group) else {
            return Err(Error::EntryNotFound(id));
        };
        let mut copy = parent.add_entry();
        let new_id = copy.id();
        copy.fields = template.fields.clone();
        let title = template.get(fields::TITLE).unwrap_or_default();
        let protected = template
            .fields
            .get(fields::TITLE)
            .is_some_and(|value| value.is_protected());
        copy.set(
            fields::TITLE,
            value_of(&format!("{title} - Clone"), protected),
        );
        copy.autotype = template.autotype.clone();
        copy.tags = template.tags.clone();
        copy.custom_data = template.custom_data.clone();
        copy.foreground_color = template.foreground_color.clone();
        copy.background_color = template.background_color.clone();
        copy.override_url = template.override_url.clone();
        copy.quality_check = template.quality_check;
        copy.times = template.times.clone();
        copy.times.creation = Some(when);
        copy.times.last_modification = Some(when);
        copy.times.last_access = Some(when);
        copy.times.location_changed = Some(when);
        match template.icon() {
            Some(db::Icon::BuiltIn(index)) => copy.set_icon_builtin(*index),
            Some(db::Icon::Custom(icon)) => {
                // The icon is in the database (the template uses it); a failure here is a
                // database that refers to an icon it does not hold, which is left out.
                let _ = copy.set_icon_custom(*icon);
            }
            None => {}
        }
        for (name, data) in attachments {
            copy.add_attachment(name, data);
        }
        Ok(EntryId::from_kdbx(new_id))
    }

    /// Delete an entry the way KeePassXC does.
    ///
    /// With the recycle bin on ([`Vault::recycle_bin_enabled`]) an entry that is not already in
    /// the bin (or in a group inside it) is moved to the bin and its location-changed time
    /// becomes now: [`Deletion::Recycled`]. The bin is created on first use ([`Vault::recycle_bin`]
    /// says where it is afterwards). An entry already in the bin, or any entry when the bin is
    /// off, is deleted for good ([`Deletion::Permanent`]): it and its history are removed, and
    /// the deletion is recorded in the database's `DeletedObjects` with the current time, which is
    /// what makes other clients delete it on their next sync.
    ///
    /// Errors, with nothing changed: [`Error::EntryNotFound`], and [`Error::TooDeeplyNested`]
    /// when a bin would have to be created in a database limited to a single level.
    pub fn delete_entry(&mut self, id: EntryId) -> Result<Deletion> {
        let kid = id.to_kdbx();
        let parent = self
            .db()
            .entry(kid)
            .ok_or(Error::EntryNotFound(id))?
            .parent()
            .id();
        if !self.should_recycle(parent) {
            self.remove_entry_for_good(id)?;
            return Ok(Deletion::Permanent);
        }
        let existing = self.bin_for_recycling(0)?;
        let when = now();
        let db = self.db_mut();
        let bin = existing.unwrap_or_else(|| crate::groups::create_recycle_bin(db, when));
        let Some(mut entry) = db.entry_mut(kid) else {
            return Err(Error::EntryNotFound(id));
        };
        if entry.move_to(bin).is_err() {
            return Err(Error::EntryNotFound(id));
        }
        entry.times.location_changed = Some(when);
        Ok(Deletion::Recycled)
    }

    /// Delete an entry for good whatever the recycle bin settings are, recording the deletion in
    /// `DeletedObjects` (see [`Vault::delete_entry`]).
    ///
    /// Errors: [`Error::EntryNotFound`].
    pub fn delete_entry_permanently(&mut self, id: EntryId) -> Result<()> {
        if self.db().entry(id.to_kdbx()).is_none() {
            return Err(Error::EntryNotFound(id));
        }
        self.remove_entry_for_good(id)
    }

    fn remove_entry_for_good(&mut self, id: EntryId) -> Result<()> {
        let db = self.db_mut();
        let Some(mut entry) = db.entry_mut(id.to_kdbx()) else {
            return Err(Error::EntryNotFound(id));
        };
        entry.track_changes().remove();
        Ok(())
    }
}

/// Set the icon of an entry (checked by [`resolve_icon`] before).
fn apply_icon(entry: &mut db::EntryMut<'_>, icon: IconTarget) {
    match icon {
        IconTarget::BuiltIn(index) => entry.set_icon_builtin(index),
        IconTarget::Custom(id) => {
            let result = entry.set_icon_custom(id);
            debug_assert!(result.is_ok(), "the icon was checked to exist");
        }
    }
}

/// A copy of attachment data, keeping its protection flag.
pub(crate) fn clone_data(data: &Value<Vec<u8>>) -> Value<Vec<u8>> {
    if data.is_protected() {
        Value::protected(data.get().clone())
    } else {
        Value::unprotected(data.get().clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_are_split_trimmed_and_deduplicated() {
        let tags =
            |list: &[&str]| normalize_tags(&list.iter().map(|t| t.to_string()).collect::<Vec<_>>());
        assert_eq!(
            tags(&["a;b", " c , d", "A", "", "e\tf"]),
            ["a", "b", "c", "d", "e", "f"]
        );
        assert!(tags(&[";", " "]).is_empty());
    }

    #[test]
    fn custom_names_are_checked() {
        for good in [
            "PIN",
            "Security answer",
            "otp2",
            "KPEX_PASSKEY_CREDENTIAL_ID",
        ] {
            assert!(check_custom_name(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            " ",
            "Title",
            "UserName",
            "Password",
            "URL",
            "Notes",
            "otp",
            "TOTP Seed",
            "TOTP Settings",
            "TimeOtp-Secret-Base32",
            "TimeOtp-Length",
            "HmacOtp-Counter",
            "KPEX_PASSKEY_PRIVATE_KEY_PEM",
        ] {
            assert!(
                matches!(check_custom_name(bad), Err(Error::InvalidFieldName(n)) if n == bad),
                "{bad:?}"
            );
        }
        assert!(check_custom_names(["a", "b"]).is_ok());
        assert!(check_custom_names(["a", "a"]).is_err());
    }

    #[test]
    fn unix_times_are_range_checked() {
        assert!(from_unix(0).is_ok());
        assert!(from_unix(MAX_UNIX).is_ok());
        assert!(from_unix(MIN_UNIX).is_ok());
        assert!(matches!(
            from_unix(MAX_UNIX + 1),
            Err(Error::InvalidTime(_))
        ));
        assert!(matches!(from_unix(i64::MIN), Err(Error::InvalidTime(_))));
    }
}
