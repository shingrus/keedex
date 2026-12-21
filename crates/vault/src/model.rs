//! What the vault hands to a shell.
//!
//! None of these types holds a password or the value of a protected field, so all of them are
//! safe to print with `{:?}` and to keep around.
//!
//! Times are Unix seconds (UTC) in an `i64`. A KDBX file stores UTC timestamps, so nothing is
//! lost, the type needs no date library, and it crosses the Kotlin and Swift bindings as a
//! plain number. A file may leave a time out (Strongbox does), hence the `Option`s.
//!
//! Counts and positions are `u32` and byte sizes `u64`, never `usize`, so that the types look
//! the same on every platform and map one to one onto the Kotlin and Swift bindings.

use uuid::Uuid;

use crate::ids::{EntryId, GroupId};

/// How many built-in KeePass icons there are. Their indexes run from 0 to this minus one.
pub const BUILT_IN_ICON_COUNT: u32 = 69;

/// An icon: one of the built-in KeePass icons, or a picture stored in the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Icon {
    /// The index of the built-in icon, below [`BUILT_IN_ICON_COUNT`]. An item with no icon in
    /// the file, or with an index outside that range, gets the KeePass default: 0 (a key) for
    /// entries, 48 (a folder) for groups.
    BuiltIn(u32),
    /// The ID of an image in the database.
    Custom(Uuid),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Times {
    pub created: Option<i64>,
    pub modified: Option<i64>,
    /// Some only when the item's "Expires" flag is on.
    pub expires: Option<i64>,
}

/// One of the four standard text fields the vault can show. Used to say which ones it had to
/// blank. The fifth standard field, the password, is never shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StandardField {
    Title,
    UserName,
    Url,
    Notes,
}

// ---- groups -------------------------------------------------------------------------------

/// The whole group tree, for the sidebar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupTree {
    pub root: GroupNode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupNode {
    pub id: GroupId,
    pub name: String,
    pub icon: Icon,
    /// Entries directly in this group.
    pub entry_count: u32,
    /// Entries in this group and all groups below it. Counts what the file holds, so the
    /// root's total includes the recycle bin.
    pub total_count: u32,
    pub is_expanded: bool,
    pub is_recycle_bin: bool,
    /// Child groups, in file order.
    pub children: Vec<GroupNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupView {
    pub id: GroupId,
    pub name: String,
    pub notes: String,
    pub icon: Icon,
    /// Names of the groups from below the root down to this one, which is last. Empty for the
    /// root itself.
    pub path: Vec<String>,
    /// None for the root.
    pub parent: Option<GroupId>,
    /// Whether entries in this group take part in searches. KeePass semantics: the group's own
    /// setting if it has one, otherwise its parent's; the root defaults to true.
    pub searchable: bool,
    /// The group's own tags, cleaned like an entry's (see [`EntrySummary::tags`]). They do not
    /// take part in [`Filter::Tag`], which looks at entry tags only.
    pub tags: Vec<String>,
    pub times: Times,
}

// ---- entries ------------------------------------------------------------------------------

/// A tag in use, with the number of entries that carry it (see `Vault::tags`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagCount {
    /// The spelling of the first entry (in file order) that uses it.
    pub name: String,
    pub count: u32,
}

/// What a list row shows about an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySummary {
    pub id: EntryId,
    pub group: GroupId,
    /// Names of the groups from below the root down to the entry's own group.
    pub group_path: Vec<String>,
    pub title: String,
    pub username: String,
    pub url: String,
    /// Among Title, UserName and URL, the ones the file marks as protected, empty or not.
    /// They are returned as empty strings: the vault does not show protected values outside
    /// the controlled paths that come later.
    pub hidden: Vec<StandardField>,
    /// The entry's tags in file order, trimmed, with empty ones and case-insensitive
    /// duplicates left out (the first spelling stays).
    pub tags: Vec<String>,
    pub icon: Icon,
    /// The entry has a one-time password configuration, valid or not: exactly when
    /// `Vault::totp` does not return `Ok(None)` (see `TotpConfig::from_fields` for the field
    /// names and the order they are consulted in). An empty `otp` field is no configuration.
    /// Only the presence of the fields is checked; no secret is decoded to compute this.
    pub has_totp: bool,
    pub has_attachments: bool,
    pub modified: Option<i64>,
    /// Some only when the entry's "Expires" flag is on (the same rule as [`Times::expires`]).
    pub expires: Option<i64>,
}

/// An entry's custom field (anything but Title, UserName, URL, Notes and Password).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldView {
    pub name: String,
    /// True when the file marks the value protected, and for the fields that are always
    /// treated as protected whatever the file says: one-time password secrets (`otp`,
    /// `TOTP Seed`, `TimeOtp-Secret*`, `HmacOtp-Secret*`) and the passkey private key
    /// (`KPEX_PASSKEY_PRIVATE_KEY_PEM`).
    pub protected: bool,
    /// The value; None whenever `protected` is true.
    pub value: Option<String>,
}

impl FieldView {
    /// The field is part of the entry's one-time password setup (`otp`, `TOTP Seed`, `TOTP
    /// Settings`, `TimeOtp-*`, `HmacOtp-*`). A shell that shows the entry's code as a row of its
    /// own leaves these out of its list of custom fields.
    pub fn is_one_time_password(&self) -> bool {
        matches!(self.name.as_str(), "otp" | "TOTP Seed" | "TOTP Settings")
            || self.name.starts_with("TimeOtp-")
            || self.name.starts_with("HmacOtp-")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentInfo {
    pub name: String,
    /// Size in bytes. The bytes themselves are not copied out of the database.
    pub size: u64,
}

/// An older version of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryInfo {
    /// Position in the entry's history, oldest first: index 0 is the oldest version kept. An edit
    /// that adds a version appends it at the end, and can also remove the oldest versions when
    /// the database's history limits are exceeded, which shifts the indexes of the rest. Take
    /// the index from a fresh [`EntryView`] before using it with `Vault::reveal_history`.
    pub index: u32,
    pub modified: Option<i64>,
    /// Empty when the title is protected in the file.
    pub title: String,
    /// The attachments this version had, in file order, with their sizes; the bytes come from
    /// [`Vault::history_attachment`](crate::Vault::history_attachment).
    pub attachments: Vec<AttachmentInfo>,
}

impl HistoryInfo {
    /// The handle that [`Vault::restore_history`](crate::Vault::restore_history),
    /// [`Vault::delete_history`](crate::Vault::delete_history) and the other history operations
    /// take: this version's position and its modification time.
    pub fn handle(&self) -> HistoryRef {
        HistoryRef::new(self.index, self.modified)
    }
}

/// Names one history version of an entry for the operations that change history.
///
/// A KDBX file stores no identifier for a history version, and an edit can drop the oldest
/// versions (which shifts every index), so a position alone could name a different version by
/// the time it is used. The handle therefore carries the version's modification time as a
/// guard: the operation takes the version at `index` only if its time is `modified`, and
/// otherwise fails with [`Error::HistoryNotFound`](crate::Error::HistoryNotFound) and changes
/// nothing. The guard is not a unique id: two versions saved in the same second share a time, so
/// after a shift the guard can still match the neighbour with that time.
///
/// Take it from [`HistoryInfo::handle`] of a fresh [`EntryView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct HistoryRef {
    /// Position in the entry's history, oldest first (see [`HistoryInfo::index`]).
    pub index: u32,
    /// The version's last modification time (Unix seconds), `None` when the file has none.
    pub modified: Option<i64>,
}

impl HistoryRef {
    pub fn new(index: u32, modified: Option<i64>) -> Self {
        Self { index, modified }
    }
}

/// Everything the detail pane shows about an entry. The password is never part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryView {
    pub summary: EntrySummary,
    /// Empty when `notes_hidden`.
    pub notes: String,
    /// The notes are protected in the file (empty or not) and were returned empty.
    pub notes_hidden: bool,
    /// Custom fields in the order of the file.
    pub fields: Vec<FieldView>,
    pub attachments: Vec<AttachmentInfo>,
    /// Older versions of the entry, oldest first (index 0 = oldest). An edit can remove old
    /// versions and shift the indexes; see [`HistoryInfo::index`].
    pub history: Vec<HistoryInfo>,
    pub times: Times,
}

/// Which entries `Vault::entries` returns.
///
/// "The recycle bin" below means the group `Vault::recycle_bin` returns; when it returns
/// `None` nothing is hidden.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Filter {
    /// Every entry except those in the recycle bin.
    All,
    /// Entries directly in the group, whatever group it is (the recycle bin included).
    InGroup(GroupId),
    /// Entries in the group and everything below it.
    InGroupDeep(GroupId),
    /// Entries carrying the tag (case-insensitive), recycle bin excluded. Only the tags of
    /// entries are looked at, not those of groups. An empty tag matches nothing.
    Tag(String),
    /// Entries that have a one-time password configuration (`EntrySummary::has_totp`), valid
    /// or not, recycle bin excluded.
    HasTotp,
}
