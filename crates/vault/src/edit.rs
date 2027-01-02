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
//! - Every text that comes in goes through [`check_text`] before anything else: a character a KDBX
//!   file cannot hold (see `text.rs`) is refused with [`Error::InvalidText`].
//! - Changing an entry's modification time also sets its access time, and moving an entry or a
//!   group (including recycling it, and taking it out of the bin) sets location-changed,
//!   modification and access time to now and adds no history version, as KeePassXC 2.7.10 does.

use std::collections::HashSet;
use std::fmt;

use chrono::NaiveDateTime;
use kdbx::db::{self, Entry, Value, fields};
use zeroize::Zeroizing;

use crate::attachments::{check_name, put};
use crate::error::{Error, Result};
use crate::ids::{EntryId, GroupId};
use crate::model::{BUILT_IN_ICON_COUNT, Icon};
use crate::read::{DEFAULT_ENTRY_ICON, clean_tags, icon as read_icon};
use crate::reveal::FieldRef;
use crate::secret::{Secret, SecretBytes};
use crate::text::{TextInput, check_text};
use crate::totp::TotpConfig;
use crate::vault::Vault;

// ---- shared helpers ------------------------------------------------------------------------

/// The current time, to the second. The one place the write side reads the clock.
pub(crate) fn now() -> NaiveDateTime {
    db::Times::now()
}

impl Vault {
    /// The one way an entry's content is changed with a history version: runs `change` on the
    /// entry as a tracked edit (the entry as it is now is filed as a new history version, the
    /// oldest versions are dropped if the database's history limits are exceeded) and sets the
    /// modification and access times to now.
    ///
    /// The exception is an entry whose current names collide (see [`Error::NameCollision`]: two
    /// field names, attachment names or custom data keys that are the same once the characters a
    /// file cannot hold are left out, which only a file another program wrote can have): the
    /// version that would be filed would hold the collision too and could never be saved, so the
    /// edit is made without one. That is what lets a single rename or removal repair the entry.
    ///
    /// Validation is the caller's business and happens before this: the only error here is an
    /// entry that is not there, found before anything is touched.
    pub(crate) fn edit_entry(
        &mut self,
        id: EntryId,
        change: impl FnOnce(&mut db::EntryMut<'_>),
    ) -> Result<()> {
        let kid = id.to_kdbx();
        let collides = crate::text::entry_names_collide(
            &self.db().entry(kid).ok_or(Error::EntryNotFound(id))?,
        );
        let when = now();
        let db = self.db_mut();
        let Some(mut target) = db.entry_mut(kid) else {
            return Err(Error::EntryNotFound(id));
        };
        if collides {
            change(&mut target);
            target.times.last_modification = Some(when);
            target.times.last_access = Some(when);
        } else {
            let mut tracked = target.track_changes();
            let mut target = tracked.as_mut();
            change(&mut target);
            target.times.last_modification = Some(when);
            target.times.last_access = Some(when);
        }
        Ok(())
    }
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

/// The times of an item that was moved (to another group, into or out of the recycle bin), as
/// KeePassXC 2.7.10 sets them: location-changed, modification and access time are now.
pub(crate) fn mark_moved(times: &mut db::Times, when: NaiveDateTime) {
    times.location_changed = Some(when);
    times.last_modification = Some(when);
    times.last_access = Some(when);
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

/// Which input a field of the given name is, for [`Error::InvalidText`].
fn field_input(name: &str) -> TextInput {
    match name {
        fields::TITLE => TextInput::Title,
        fields::USERNAME => TextInput::UserName,
        fields::PASSWORD => TextInput::Password,
        fields::URL => TextInput::Url,
        fields::NOTES => TextInput::Notes,
        fields::OTP => TextInput::OneTimePassword,
        _ => TextInput::FieldValue,
    }
}

/// Whether a name is one the vault never sets or removes as a custom field: empty or blank, a
/// standard field's name, or one the one-time password code treats specially. Those are written
/// only through their own slots (the standard fields and [`TotpChange`]).
pub fn is_reserved_field_name(name: &str) -> bool {
    name.trim().is_empty()
        || fields::KNOWN_FIELDS.contains(&name)
        || crate::read::is_always_hidden(name)
        || name == "TOTP Settings"
        || name.starts_with("TimeOtp-")
        || name.starts_with("HmacOtp-")
}

/// A custom field name the vault does not accept to be set: a reserved one, or one with
/// whitespace at its start or end (clients trim names, so it would not read back as it was
/// written).
fn check_custom_name(name: &str) -> Result<()> {
    if is_reserved_field_name(name) || name != name.trim() {
        Err(Error::InvalidFieldName(name.to_owned()))
    } else {
        Ok(())
    }
}

/// Whether the vault would accept `name` for a custom field of an entry: not a reserved one (a
/// standard field, a one-time password field, an empty name), no whitespace at its ends, and no
/// character a file cannot store. A caller that must keep a name that was typed makes it so
/// (see [`crate::strip_unstorable`]) and changes it until this holds.
pub fn is_usable_field_name(name: &str) -> bool {
    check_custom_name(name).is_ok() && name.chars().all(crate::text::is_xml_char)
}

/// A name to be removed: not a reserved one, exactly as for setting. (Whitespace at its ends is
/// not refused: a field of such a name that another client wrote can be removed.)
fn check_removable_name(name: &str) -> Result<()> {
    if is_reserved_field_name(name) {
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

/// Every tag storable.
pub(crate) fn check_tags(tags: &[String]) -> Result<()> {
    tags.iter()
        .try_for_each(|tag| check_text(tag, TextInput::Tag))
}

/// The custom fields to be set: storable names and values.
fn check_new_fields(new: &[NewField]) -> Result<()> {
    for field in new {
        check_text(&field.name, TextInput::FieldName)?;
        check_text(field.value.expose(), TextInput::FieldValue)?;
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

/// What to store in the `otp` field for a one-time password value the caller gave, after
/// checking it the way the reader will read it ([`Error::Totp`] if it cannot be used).
///
/// A bare base32 secret is not stored as typed: KeePassXC does not read it back as a one-time
/// password. It is stored as the `otpauth://` URI KeePassXC itself writes (see
/// [`crate::totp::default_uri`]), with the title and user name as label. Every other shape (an
/// `otpauth://` URI, `steam://`, the KeeOtp query string) is stored as given.
fn stored_otp(value: &Secret, title: &str, user_name: &str) -> Result<Zeroizing<String>> {
    check_text(value.expose(), TextInput::OneTimePassword)?;
    match TotpConfig::from_fields(|name| (name == fields::OTP).then(|| value.expose()))? {
        Some(_) => {}
        // A blank value is no configuration at all, which is not what `Set` asks for.
        None => return Err(crate::totp::TotpError::EmptySecret.into()),
    }
    Ok(match crate::totp::canonical_bare_secret(value.expose())? {
        Some(secret) => crate::totp::default_uri(&secret, title, user_name),
        None => Zeroizing::new(value.expose().to_owned()),
    })
}

/// The fields a one-time password can be kept in besides `otp`, which setting or clearing one
/// removes: the legacy KeePassXC pair and KeePass 2's `TimeOtp-*`.
fn other_otp_fields(entry: &Entry) -> Vec<String> {
    entry
        .fields
        .keys()
        .filter(|name| {
            *name == "TOTP Seed" || *name == "TOTP Settings" || name.starts_with("TimeOtp-")
        })
        .cloned()
        .collect()
}

// ---- input types ---------------------------------------------------------------------------

/// A custom field to set: its name, its value and whether the file protects the value.
///
/// The name must not be empty, one of the five standard fields or one of the one-time password
/// fields, and must not start or end with whitespace (see [`Error::InvalidFieldName`]). `Debug`
/// prints the name, never the value.
#[derive(Clone)]
#[non_exhaustive]
pub struct NewField {
    pub name: String,
    pub value: Secret,
    /// Whether the value is stored protected (like a password: hidden by the read model and
    /// wiped when the vault is locked).
    pub protected: bool,
}

impl fmt::Debug for NewField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewField")
            .field("name", &self.name)
            .field("value", &"***")
            .field("protected", &self.protected)
            .finish()
    }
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
    /// checked first ([`Error::Totp`] if the reader could not use it).
    ///
    /// What is stored, protected, in the `otp` field: an `otpauth://` URI (or `steam://`, or
    /// KeeOtp) as given; a bare base32 secret (in any case, with spaces) as the URI KeePassXC
    /// writes for an entry set up with default settings, `otpauth://totp/<title>:<user
    /// name>?secret=<BASE32>&period=30&digits=6&algorithm=SHA1&issuer=<title>` (title and user
    /// name percent-encoded; KeePassXC's own defaults `KeePassXC` and `none` when they are empty),
    /// because KeePassXC does not read a bare secret as a one-time password. The legacy `TOTP
    /// Seed` and `TOTP Settings` fields and KeePass 2's `TimeOtp-*` fields are removed so that it
    /// takes effect, as KeePassXC does.
    Set(Secret),
    /// Remove the one-time password configuration: the `otp`, `TOTP Seed`, `TOTP Settings` and
    /// all `TimeOtp-*` fields.
    Clear,
}

/// An entry to add; see [`Vault::add_entry`].
///
/// Build it with [`NewEntry::new`] and the `with_` methods, or set the public fields after
/// `new`. The password is a [`Secret`], wiped when dropped. `Debug` says which slots are set and
/// how many tags and fields there are, never what any of them holds (the database may protect
/// the title, user name, URL and notes).
#[derive(Clone)]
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
    /// Files to attach: name and bytes, checked like [`Vault::add_attachment`] before anything is
    /// added.
    pub attachments: Vec<(String, SecretBytes)>,
}

impl fmt::Debug for NewEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::secret::presence;
        f.debug_struct("NewEntry")
            .field("title", &presence(!self.title.is_empty()))
            .field("user_name", &presence(!self.user_name.is_empty()))
            .field("password", &presence(!self.password.is_empty()))
            .field("url", &presence(!self.url.is_empty()))
            .field("notes", &presence(!self.notes.is_empty()))
            .field("tags", &self.tags.len())
            .field("fields", &self.fields.len())
            .field("expires", &self.expires)
            .field("icon", &self.icon)
            .field("totp", &presence(self.totp.is_some()))
            .field("attachments", &self.attachments.len())
            .finish()
    }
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
            attachments: Vec::new(),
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

    /// Attach a file (see [`NewEntry::attachments`]).
    pub fn with_attachment(
        mut self,
        name: impl Into<String>,
        data: impl Into<SecretBytes>,
    ) -> Self {
        self.attachments.push((name.into(), data.into()));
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
/// with the flag the database's memory-protection settings give it. `Debug` says which slots are
/// set, never what they hold.
#[derive(Clone, Default)]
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
    /// Files to attach: name and bytes. A name the entry has is
    /// [`Error::AttachmentExists`] unless `remove_attachments` takes it away in the same update
    /// (that is how a file is replaced). Names and sizes are checked like
    /// [`Vault::add_attachment`]; a name given twice is [`Error::AttachmentExists`].
    pub add_attachments: Vec<(String, SecretBytes)>,
    /// Names of attachments to remove ([`Error::AttachmentNotFound`] for one the entry lacks).
    /// They stay in the history version the update files.
    pub remove_attachments: Vec<String>,
    /// The group the entry is to be in. A group that is not there is [`Error::GroupNotFound`],
    /// with nothing changed. The move is made after the content change, as
    /// [`Vault::move_entry`] does it (and adds no history version of its own).
    pub group: Option<GroupId>,
}

impl fmt::Debug for EntryChanges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::secret::presence;
        f.debug_struct("EntryChanges")
            .field("title", &presence(self.title.is_some()))
            .field("user_name", &presence(self.user_name.is_some()))
            .field("password", &presence(self.password.is_some()))
            .field("url", &presence(self.url.is_some()))
            .field("notes", &presence(self.notes.is_some()))
            .field("tags", &self.tags.as_ref().map(Vec::len))
            .field("expiry", &self.expiry)
            .field("icon", &self.icon)
            .field(
                "totp",
                &self.totp.as_ref().map(|change| match change {
                    TotpChange::Set(_) => "set",
                    TotpChange::Clear => "clear",
                }),
            )
            .field("set_fields", &self.set_fields)
            .field("remove_fields", &self.remove_fields.len())
            .field("protection", &self.protection.len())
            .field("add_attachments", &self.add_attachments.len())
            .field("remove_attachments", &self.remove_attachments.len())
            .field("group", &self.group)
            .finish()
    }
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

    pub fn add_attachment(mut self, name: impl Into<String>, data: impl Into<SecretBytes>) -> Self {
        self.add_attachments.push((name.into(), data.into()));
        self
    }

    pub fn remove_attachment(mut self, name: impl Into<String>) -> Self {
        self.remove_attachments.push(name.into());
        self
    }

    pub fn with_group(mut self, group: GroupId) -> Self {
        self.group = Some(group);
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
    remove_attachments: Vec<String>,
    add_attachments: Vec<(String, SecretBytes)>,
}

impl Plan {
    fn is_empty(&self) -> bool {
        self.fields.is_empty()
            && self.tags.is_none()
            && self.expiry.is_none()
            && self.icon.is_none()
            && self.remove_attachments.is_empty()
            && self.add_attachments.is_empty()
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

        // Text and names first: nothing below runs on an invalid request.
        for (text, what) in [
            (changes.title.as_deref(), TextInput::Title),
            (changes.user_name.as_deref(), TextInput::UserName),
            (
                changes.password.as_ref().map(Secret::expose),
                TextInput::Password,
            ),
            (changes.url.as_deref(), TextInput::Url),
            (changes.notes.as_deref(), TextInput::Notes),
        ] {
            if let Some(text) = text {
                check_text(text, what)?;
            }
        }
        if let Some(tags) = &changes.tags {
            check_tags(tags)?;
        }
        check_new_fields(&changes.set_fields)?;
        check_custom_names(changes.set_fields.iter().map(|f| f.name.as_str()))?;
        let mut removed = HashSet::new();
        for name in &changes.remove_fields {
            check_removable_name(name)?;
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
                // The label of a bare secret's URI is the title and user name as they will be.
                let title = draft.text(fields::TITLE).unwrap_or_default();
                let user_name = draft.text(fields::USERNAME).unwrap_or_default();
                let otp = stored_otp(value, &title, &user_name)?;
                draft.set(fields::OTP, &otp, true);
                for name in other_otp_fields(entry) {
                    draft.remove(&name);
                }
            }
            Some(TotpChange::Clear) => {
                draft.remove(fields::OTP);
                for name in other_otp_fields(entry) {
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
                Some(text) => {
                    // A protected value can hold a character a file cannot store (one that a
                    // file by another program wrote); the writer leaves such characters out of
                    // text that is not protected, so unprotecting would change the value.
                    if !*protected && draft.flag(name) == Some(true) {
                        check_text(&text, field_input(name))?;
                    }
                    draft.set(name, &text, *protected);
                }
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

        self.check_attachment_changes(
            entry.id(),
            &changes.add_attachments,
            &changes.remove_attachments,
        )?;
        if let Some(group) = changes.group
            && db.group(group.to_kdbx()).is_none()
        {
            return Err(Error::GroupNotFound(group));
        }

        Ok(Plan {
            fields,
            tags,
            expiry,
            icon,
            remove_attachments: changes.remove_attachments.clone(),
            add_attachments: changes.add_attachments.clone(),
        })
    }

    /// The attachment part of a request, checked against the entry as it is: names, sizes, names
    /// the entry has (unless the same request removes them), names given twice, names to remove
    /// that are not there. Touches nothing.
    fn check_attachment_changes(
        &self,
        entry: kdbx::db::EntryId,
        adds: &[(String, SecretBytes)],
        removes: &[String],
    ) -> Result<()> {
        let entry = self
            .db()
            .entry(entry)
            .ok_or(Error::EntryNotFound(EntryId::from_kdbx(entry)))?;
        let mut removed = HashSet::new();
        for name in removes {
            if entry.attachment_by_name(name).is_none() || !removed.insert(name.as_str()) {
                return Err(Error::AttachmentNotFound(name.clone()));
            }
        }
        let mut added = HashSet::new();
        for (name, data) in adds {
            check_name(name)?;
            self.check_size(data.expose())?;
            let taken =
                entry.attachment_by_name(name).is_some() && !removed.contains(name.as_str());
            if taken || !added.insert(name.as_str()) {
                return Err(Error::AttachmentExists(name.clone()));
            }
        }
        Ok(())
    }

    // ---- entries ---------------------------------------------------------------------------

    /// Add an entry to `group` and return its ID.
    ///
    /// The entry gets a fresh UUID; its creation, modification, access and location-changed times
    /// are all now. The five standard fields are always written (empty ones as empty strings, as
    /// KeePassXC does), each protected as the database's memory-protection settings say (by
    /// default only the password), then the custom fields in order, then the one-time password.
    ///
    /// Errors, with nothing changed: [`Error::GroupNotFound`], [`Error::InvalidText`] (a
    /// character a file cannot store in any text), [`Error::InvalidFieldName`],
    /// [`Error::InvalidIcon`], [`Error::InvalidTime`], [`Error::Totp`], and for the attachments
    /// [`Error::InvalidAttachmentName`], [`Error::AttachmentExists`] (a name given twice),
    /// [`Error::AttachmentTooLarge`].
    pub fn add_entry(&mut self, group: GroupId, new: NewEntry) -> Result<EntryId> {
        if self.db().group(group.to_kdbx()).is_none() {
            return Err(Error::GroupNotFound(group));
        }
        check_text(&new.title, TextInput::Title)?;
        check_text(&new.user_name, TextInput::UserName)?;
        check_text(new.password.expose(), TextInput::Password)?;
        check_text(&new.url, TextInput::Url)?;
        check_text(&new.notes, TextInput::Notes)?;
        check_tags(&new.tags)?;
        check_new_fields(&new.fields)?;
        check_custom_names(new.fields.iter().map(|f| f.name.as_str()))?;
        let mut attached = HashSet::new();
        for (name, data) in &new.attachments {
            check_name(name)?;
            self.check_size(data.expose())?;
            if !attached.insert(name.as_str()) {
                return Err(Error::AttachmentExists(name.clone()));
            }
        }
        let otp = new
            .totp
            .as_ref()
            .map(|otp| stored_otp(otp, &new.title, &new.user_name))
            .transpose()?;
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
        if let Some(otp) = &otp {
            entry.set(fields::OTP, value_of(otp, true));
        }
        for (name, data) in &new.attachments {
            put(&mut entry, name, data.expose());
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
    /// modification and access times to now (as KeePassXC does).
    ///
    /// The exception is an entry whose current field names, attachment names or custom data keys
    /// collide once the characters a file cannot hold are left out (a file another program wrote;
    /// see [`Error::NameCollision`]): its version would hold the collision and could never be
    /// saved, so the change is made without a history version, which lets one rename or removal
    /// repair the entry. A history version that holds the collision has to be deleted as well.
    ///
    /// Errors, with nothing changed: [`Error::EntryNotFound`], [`Error::InvalidText`] (a
    /// character a file cannot store in any text that is set, or in the current value of a
    /// protected field whose protection is switched off: a protected value can hold such a
    /// character, unprotected text is written without it, so the value would change on save),
    /// [`Error::InvalidFieldName`] (an
    /// empty, standard or reserved custom field name, to be set or removed; a name to be set
    /// with whitespace at its start or end, a repeated one, or a set and a remove of the same
    /// name), [`Error::FieldNotFound`], [`Error::InvalidIcon`], [`Error::InvalidTime`],
    /// [`Error::Totp`], [`Error::GroupNotFound`] (for `group`), and for the attachment slots
    /// [`Error::AttachmentNotFound`], [`Error::AttachmentExists`], [`Error::InvalidAttachmentName`],
    /// [`Error::AttachmentTooLarge`]. The whole request is checked before the first change: a
    /// refusal changes nothing, and an accepted one is one history version, however many of
    /// fields, attachments and the group it touches.
    pub fn update_entry(&mut self, id: EntryId, changes: EntryChanges) -> Result<bool> {
        let (plan, moves_to) = {
            let entry = self
                .db()
                .entry(id.to_kdbx())
                .ok_or(Error::EntryNotFound(id))?;
            let plan = self.plan_update(&entry, &changes)?;
            let moves_to = changes
                .group
                .filter(|group| entry.parent().id() != group.to_kdbx());
            (plan, moves_to)
        };
        if plan.is_empty() {
            return match moves_to {
                Some(group) => self.move_entry(id, group),
                None => Ok(false),
            };
        }
        self.edit_entry(id, move |entry| {
            for name in &plan.remove_attachments {
                entry.remove_attachment_by_name(name);
            }
            for (name, data) in &plan.add_attachments {
                put(entry, name, data.expose());
            }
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
                apply_icon(entry, icon);
            }
        })?;
        if let Some(group) = moves_to {
            self.move_entry(id, group)?;
        }
        Ok(true)
    }

    /// Whether [`Vault::update_entry`] with these changes would change anything. Its errors,
    /// without changing anything.
    pub fn would_change(&self, id: EntryId, changes: &EntryChanges) -> Result<bool> {
        let entry = self
            .db()
            .entry(id.to_kdbx())
            .ok_or(Error::EntryNotFound(id))?;
        let plan = self.plan_update(&entry, changes)?;
        Ok(!plan.is_empty()
            || changes
                .group
                .is_some_and(|group| entry.parent().id() != group.to_kdbx()))
    }

    /// Move an entry to another group; it goes to the end of that group. Its location-changed,
    /// modification and access times become now, and no history version is added (the entry's
    /// content did not change). Returns `false` (nothing touched) when the entry is already
    /// there. Taking an entry out of the recycle bin is such a move.
    ///
    /// The times are what KeePassXC 2.7.10 sets when it moves an entry (measured with
    /// `keepassxc-cli mv`), which also lets `keepassxc-cli merge` take the move without a
    /// conflict. (`keepassxc-cli mv` files a history version too; the desktop application's drag
    /// and drop, and KeePass 2, do not, and a version that equals the entry would push real
    /// history out at the history limit.)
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
        let when = now();
        let db = self.db_mut();
        let Some(mut entry) = db.entry_mut(id.to_kdbx()) else {
            return Err(Error::EntryNotFound(id));
        };
        if entry.move_to(to.to_kdbx()).is_err() {
            return Err(Error::GroupNotFound(to));
        }
        mark_moved(&mut entry.times, when);
        Ok(true)
    }

    /// Take an entry out of the recycle bin: it goes back to the group it was in when it was
    /// recycled (the file's "previous parent"), or to the root group when that group is gone or is
    /// itself in the bin. Returns the group it is in now. It is a move (see [`Vault::move_entry`]):
    /// its times are set, and it gets no history version.
    ///
    /// Errors, with nothing changed: [`Error::EntryNotFound`], [`Error::NotInRecycleBin`] (the
    /// entry is not in the recycle bin or in a group inside it, or the database has no bin).
    pub fn restore_entry(&mut self, id: EntryId) -> Result<GroupId> {
        let db = self.db();
        let entry = db.entry(id.to_kdbx()).ok_or(Error::EntryNotFound(id))?;
        let target = self.restore_target(
            entry.parent().id(),
            entry.previous_parent().map(|group| group.id()),
        )?;
        self.move_entry(id, GroupId::from_kdbx(target))?;
        Ok(GroupId::from_kdbx(target))
    }

    /// Where an item of the bin goes when it is restored: see [`Vault::restore_entry`].
    pub(crate) fn restore_target(
        &self,
        parent: kdbx::db::GroupId,
        previous: Option<kdbx::db::GroupId>,
    ) -> Result<kdbx::db::GroupId> {
        let db = self.db();
        let bin = self.bin_id().ok_or(Error::NotInRecycleBin)?;
        if !crate::groups::is_within(db, parent, bin) {
            return Err(Error::NotInRecycleBin);
        }
        Ok(previous
            .filter(|group| !crate::groups::is_within(db, *group, bin))
            .unwrap_or_else(|| db.root().id()))
    }

    /// Copy an entry into the same group, at the end, and return the copy's ID.
    ///
    /// As in KeePassXC: a new UUID, the title with " - Clone" appended, creation, modification,
    /// access and location-changed times of now, and no history (the copy starts a history of its
    /// own). Everything else is copied: fields with their protection, tags, custom fields,
    /// attachments, expiry, icon (a custom icon with the built-in icon number stored next to it),
    /// colours, Auto-Type settings (with their associations) and custom data. As in KeePassXC the
    /// usage count is copied too.
    ///
    /// The attachments are shared, not copied: the copy points at the same items of the database's
    /// attachment pool as the original, so the pool does not grow and the file does not get bigger.
    ///
    /// Errors: [`Error::EntryNotFound`].
    pub fn duplicate_entry(&mut self, id: EntryId) -> Result<EntryId> {
        let source = self
            .db()
            .entry(id.to_kdbx())
            .ok_or(Error::EntryNotFound(id))?;
        let group = source.parent().id();
        let template = (*source).clone();
        let fallback = source.builtin_icon();
        // The ids stay valid: the items are held by `source`, which is not changed, and nothing
        // is removed from the pool before they are used.
        let attachments: Vec<(String, db::AttachmentId)> = source
            .attachments_named()
            .map(|(name, attachment)| (name.to_owned(), attachment.id()))
            .collect();
        // The new title, in a buffer that is wiped on drop: the title may be protected.
        let title = template.get(fields::TITLE).unwrap_or_default();
        let mut cloned_title =
            Zeroizing::new(String::with_capacity(title.len() + CLONE_SUFFIX.len()));
        cloned_title.push_str(title);
        cloned_title.push_str(CLONE_SUFFIX);
        let title_protected = template
            .fields
            .get(fields::TITLE)
            .is_some_and(|value| value.is_protected());
        let when = now();

        let db = self.db_mut();
        let Some(mut parent) = db.group_mut(group) else {
            return Err(Error::EntryNotFound(id));
        };
        let mut copy = parent.add_entry();
        let new_id = copy.id();
        copy.fields = template.fields.clone();
        copy.set(fields::TITLE, value_of(&cloned_title, title_protected));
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
        copy_icon(&mut copy, template.icon(), fallback);
        for (name, attachment) in attachments {
            let shared = copy.add_attachment_shared(name, attachment);
            debug_assert!(shared.is_ok(), "the item is in the pool");
        }
        Ok(EntryId::from_kdbx(new_id))
    }

    /// Delete an entry the way KeePassXC does.
    ///
    /// With the recycle bin on ([`Vault::recycle_bin_enabled`]) an entry that is not already in
    /// the bin (or in a group inside it) is moved to the bin, with the times and without the
    /// history version of [`Vault::move_entry`]: [`Deletion::Recycled`]. The bin is created on
    /// first use ([`Vault::recycle_bin`] says where it is afterwards). An entry already in the
    /// bin, or any entry when the bin is off, is deleted for good ([`Deletion::Permanent`]): it
    /// and its history are removed, and the deletion is recorded in the database's
    /// `DeletedObjects` with the current time, which is what makes other clients delete it on
    /// their next sync.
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
        mark_moved(&mut entry.times, when);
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

/// What a copy of an entry's title gets appended.
const CLONE_SUFFIX: &str = " - Clone";

/// Give `target` the icon `icon` (as found on another version of the entry), with the built-in
/// number stored next to a custom one. A custom icon the database does not hold leaves the
/// built-in number as the icon, as a client would show it.
pub(crate) fn copy_icon(
    target: &mut db::EntryMut<'_>,
    icon: Option<&db::Icon>,
    fallback: Option<usize>,
) {
    target.set_icon_none();
    match icon {
        None => {}
        Some(db::Icon::BuiltIn(index)) => target.set_icon_builtin(*index),
        Some(db::Icon::Custom(custom)) => {
            if let Some(index) = fallback {
                target.set_icon_builtin(index);
            }
            if target.set_icon_custom(*custom).is_err()
                && let Some(index) = fallback
            {
                target.set_icon_builtin(index);
            }
        }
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
    fn a_usable_field_name_is_one_the_vault_accepts() {
        for good in ["Pin", "Recovery code 2", "Zażółć", "a b"] {
            assert!(is_usable_field_name(good), "{good:?}");
            assert!(check_custom_name(good).is_ok());
        }
        for bad in [
            "",
            "  ",
            "Title",
            "otp",
            "TimeOtp-Length",
            " lead",
            "trail ",
            "bad\u{1}name",
            "x\u{FFFE}",
        ] {
            assert!(!is_usable_field_name(bad), "{bad:?}");
        }
        assert!(is_usable_field_name(&crate::strip_unstorable("ba\u{1}d")));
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
            " lead",
            "trail ",
            "\ttab\n",
        ] {
            assert!(
                matches!(check_custom_name(bad), Err(Error::InvalidFieldName(n)) if n == bad),
                "{bad:?}"
            );
        }
        // Removing: the same reserved names, but a name with whitespace may be removed (another
        // client may have written one).
        for bad in [
            "",
            " ",
            "Title",
            "otp",
            "TOTP Seed",
            "TOTP Settings",
            "TimeOtp-Length",
        ] {
            assert!(check_removable_name(bad).is_err(), "{bad:?}");
        }
        assert!(check_removable_name(" odd name ").is_ok());
        assert!(check_removable_name("PIN").is_ok());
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
