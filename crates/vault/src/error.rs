//! The error type of the vault.

use std::path::PathBuf;

use crate::ids::{EntryId, GroupId};
use crate::options::{KdfLimit, KdfRequest};
use crate::text::TextInput;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Neither a password nor a key file was given.
    #[error("no password or key file was given")]
    NoCredentials,

    /// A new master password that is empty: a database that opens with an empty password is open
    /// to anybody. Nothing changed.
    #[error("the new master password is empty")]
    EmptyPassword,

    /// The password or key file does not unlock the database.
    #[error("wrong password or key file")]
    WrongCredentials,

    /// The key file could not be read or is not a key file. When creating a database or changing
    /// its credentials, a key file of zero bytes is refused too: it would give the database a
    /// publicly known key. (An existing database that such a key file protects still opens.)
    #[error("cannot use the key file: {0}")]
    KeyFile(std::io::Error),

    /// A file could not be read or written.
    #[error("cannot access {}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    /// The data is not a KDBX database we can read: damaged, cut short, or a format version
    /// that is not supported. The text says which.
    #[error("not a readable KDBX database: {0}")]
    InvalidFile(String),

    /// The file asks for a key derivation that costs more than [`OpenOptions`](crate::OpenOptions)
    /// allow. Nothing was derived, and the credentials were not looked at: this is not a wrong
    /// password and not a damaged file. A shell can show `request`, and open the file again with
    /// [`OpenOptions::allowing_kdf`](crate::OpenOptions::allowing_kdf) if the user agrees.
    #[error("the key derivation of this database ({request}) is over the {limit}")]
    KdfTooExpensive {
        request: KdfRequest,
        limit: KdfLimit,
    },

    /// The key derivation settings of the database cannot be used at all, whatever
    /// [`OpenOptions`](crate::OpenOptions) are given (see [`KdfRequest::is_runnable`]): raising a
    /// limit does not help. When opening a file this is reported before
    /// [`Error::KdfTooExpensive`] and before the credentials are looked at; when saving, nothing
    /// was written. A shell can show `request`; [`kdf_request`](crate::kdf_request) still
    /// returns it for such a file.
    #[error("the key derivation settings of this database cannot be used: {request}")]
    UnsupportedKdf { request: KdfRequest },

    /// The database holds more than `limit` bytes once decompressed, which is over
    /// [`OpenOptions::max_decompressed_bytes`](crate::OpenOptions).
    #[error("the database holds more than {} of data once decompressed", kdbx::format_bytes(*limit))]
    TooLarge { limit: u64 },

    /// Groups are nested more than `limit` levels deep, which is over
    /// [`OpenOptions::max_group_depth`](crate::OpenOptions). Also returned by saving a database
    /// whose groups are deeper than the options it was opened with allow.
    #[error("groups are nested more than {limit} levels deep")]
    TooDeeplyNested { limit: u32 },

    /// The database could not be encrypted or written.
    #[error("cannot save the database: {0}")]
    Save(String),

    /// The vault has no file to save to: it was made by `from_bytes` or `create`. Use
    /// [`Vault::save_as`](crate::Vault::save_as).
    #[error("the database has no file to save to")]
    NoPath,

    /// The file on disk is no longer the one the vault read or wrote last, so saving would
    /// replace someone else's changes, and it was not merged: merging is off
    /// ([`SaveOptions::merge`](crate::SaveOptions::merge)), the vault never had a file it
    /// descends from, or the file changed *again* while the save was running (it is merged by the
    /// next save). Nothing was written. A shell can offer
    /// [`Vault::save_overwriting`](crate::Vault::save_overwriting), which saves anyway: the
    /// replaced version is then kept as `<name>.bak` only if
    /// [`SaveOptions::backup`](crate::SaveOptions::backup) is on and `<name>.bak` is not too long
    /// a file name, and the next replacement of a version written by someone else replaces that
    /// backup in turn. Without such a backup the other version is lost.
    #[error("the file has changed on disk and was not merged")]
    FileChanged,

    /// [`Vault::save_as`](crate::Vault::save_as) found a file at the new path. Nothing was
    /// written; [`Vault::save_as_overwriting`](crate::Vault::save_as_overwriting) replaces it
    /// (keeping it as `<name>.bak` only under the conditions of [`Error::FileChanged`]).
    #[error("a file already exists there")]
    FileExists,

    /// Another program holds the lock on the database for longer than
    /// [`SaveOptions::lock_timeout`](crate::SaveOptions::lock_timeout) (30 seconds by default).
    /// Nothing was written and the vault is unchanged: it can be saved again later.
    #[error("another program is saving this database")]
    Busy,

    /// [`Vault::commit_saved`](crate::Vault::commit_saved) was given a
    /// [`PreparedSave`](crate::PreparedSave) that another vault made. Nothing changed: this
    /// vault's changes are not in the bytes that were stored, so it is not clean.
    #[error("this save was prepared by another vault")]
    ForeignPreparedSave,

    /// The serialised database could not be read back with the vault's credentials and options,
    /// so it was not written and the file on disk is untouched. `reason` says why: for example
    /// [`Error::TooLarge`] or [`Error::TooDeeplyNested`] when the database has grown past a limit
    /// of its [`OpenOptions`](crate::OpenOptions) (a shell can offer to raise it with
    /// [`Vault::set_open_options`](crate::Vault::set_open_options) and save again), or
    /// [`Error::SaveMismatch`] when what was read back is not what was saved. The vault's state
    /// is unchanged: still dirty, and still holding the changes.
    ///
    /// For [`Error::TooLarge`]: attachments that were removed from an entry are still held by the
    /// history versions that were filed before, and count towards the size. Clearing the history
    /// of the entries with large attachments ([`Vault::clear_history`](crate::Vault::clear_history);
    /// [`Vault::largest_history`](crate::Vault::largest_history) says which) or raising the limit
    /// lets the database be saved.
    #[error(
        "the saved database would not open again, so it was not written: {reason}{}",
        verification_hint(reason)
    )]
    SaveVerification {
        #[source]
        reason: Box<Error>,
    },

    /// Only inside [`Error::SaveVerification`]: the database read back from the bytes about to be
    /// written does not have the same shape as the one in memory. `what` names what differs
    /// (`"groups"`, `"entries"`, `"history versions"` or `"attachments"`), with the counts in
    /// memory and in the bytes.
    #[error("the saved database holds {found} {what}, but the one in memory has {expected}")]
    SaveMismatch {
        what: String,
        expected: u64,
        found: u64,
    },

    /// The file on disk is not the one this vault came from: its root group is another one, so
    /// the two are not versions of one database and cannot be merged. Nothing changed.
    #[error("the file on disk is a different database")]
    NotTheSameDatabase,

    /// The file on disk cannot be opened with the credentials this vault read it with: somebody
    /// changed the master password or key file elsewhere. Nothing was merged, saved or changed,
    /// and the vault is as it was. The file on disk is still readable with its new credentials:
    /// open it as a new vault with them (and bring the unsaved changes over by hand), or
    /// [`Vault::save_overwriting`](crate::Vault::save_overwriting) to discard what is there.
    #[error("the master key of the file on disk was changed by somebody else")]
    DiskKeyChanged,

    /// The file on disk could not be read as a database (damaged, cut short, too large, a key
    /// derivation over the vault's limits, ...), so it was not merged. `reason` says why. The
    /// vault is unchanged, and so is the file.
    #[error("the file on disk cannot be merged: {reason}")]
    DiskFile {
        #[source]
        reason: Box<Error>,
    },

    /// The merge of the file on disk into the vault failed. The vault is unchanged.
    #[error("the file on disk could not be merged: {0}")]
    MergeFailed(String),

    #[error("no entry {0}")]
    EntryNotFound(EntryId),

    #[error("no group {0}")]
    GroupNotFound(GroupId),

    /// The entry has no field of that name.
    #[error("the entry has no such field")]
    FieldNotFound,

    /// The entry has no history version with that index.
    #[error("entry {entry} has no history version {index}")]
    HistoryNotFound { entry: EntryId, index: u32 },

    /// A custom field name that cannot be used: empty (or only blank), with whitespace at its
    /// start or end (when it is to be set), a standard field's name (`Title`, `UserName`,
    /// `Password`, `URL`, `Notes`), a name the one-time password code treats specially (`otp`,
    /// `TOTP Seed`, `TOTP Settings`, `TimeOtp-*`, `HmacOtp-*`, the passkey key), a name given
    /// twice in one call, or one that is both set and removed in the same call. Setting or
    /// removing a field of one of the reserved names is refused alike: a one-time password is
    /// changed only through [`TotpChange`](crate::TotpChange). Holds the name, which is never a
    /// secret.
    #[error("cannot use {0:?} as a custom field name")]
    InvalidFieldName(String),

    /// A text that holds a character a KDBX file cannot store: a control character other than
    /// tab, line feed and carriage return, or U+FFFE or U+FFFF (XML 1.0 forbids them, and
    /// KeePassXC would refuse to open a file that held one). Nothing was changed. `what` names
    /// the input; the text itself, which may be a password, is never in the error.
    #[error("the {what} holds a character a database cannot store (a control character)")]
    InvalidText { what: TextInput },

    /// A move or reorder the tree does not allow.
    #[error("cannot move: {0}")]
    InvalidMove(#[from] MoveError),

    /// [`Vault::restore_entry`](crate::Vault::restore_entry) or
    /// [`Vault::restore_group`](crate::Vault::restore_group) was given an item that is not in the
    /// recycle bin (or is the bin itself).
    #[error("the item is not in the recycle bin")]
    NotInRecycleBin,

    /// The root group cannot be deleted.
    #[error("the root group cannot be deleted")]
    CannotDeleteRoot,

    /// An icon that does not exist: a built-in index of [`BUILT_IN_ICON_COUNT`](crate::BUILT_IN_ICON_COUNT)
    /// or more, or a custom icon the database does not hold.
    #[error("no such icon")]
    InvalidIcon,

    /// A time (Unix seconds) outside the years 1 to 9999 that a KDBX file can hold.
    #[error("the time {0} is outside the range a database can hold")]
    InvalidTime(i64),

    /// The entry's one-time password configuration cannot be used. Holds no secret text.
    #[error("one-time password: {0}")]
    Totp(#[from] crate::totp::TotpError),

    /// The entry (or the history version asked for) has no attachment of that exact,
    /// case-sensitive name. Holds the name, which is never a secret.
    #[error("the entry has no attachment named {0:?}")]
    AttachmentNotFound(String),

    /// The entry already has an attachment of that name; [`Vault::replace_attachment`] is the
    /// way to overwrite it. Holds the name.
    ///
    /// [`Vault::replace_attachment`]: crate::Vault::replace_attachment
    #[error("the entry already has an attachment named {0:?}")]
    AttachmentExists(String),

    /// A name that cannot be used for an attachment: empty or blank, `.` or `..`, or one that
    /// holds a `/` or a `\\` (the name is written out as a file name by the shells). A name with
    /// a character a file cannot store is [`Error::InvalidText`] instead. Holds the name.
    #[error("{0:?} cannot be used as an attachment name")]
    InvalidAttachmentName(String),

    /// One attachment alone is larger than the database may hold at all: more than `limit`
    /// bytes, which is [`OpenOptions::max_decompressed_bytes`](crate::OpenOptions), the size over
    /// which the database would not open again. Refused when it is added, instead of when the
    /// database is saved.
    #[error("the attachment is larger than the {} a database may hold", kdbx::format_bytes(*limit))]
    AttachmentTooLarge { limit: u64 },

    /// Saving was refused because two names of the same kind in one place differ, but are the
    /// same once the characters XML 1.0 cannot hold are left out of them (the file is written
    /// without those characters, as KeePassXC does). The file would hold them as one name and
    /// one would be lost, so nothing was written and the vault is unchanged. `name` is the name
    /// as it would be written (a name, never a value).
    ///
    /// The vault's own operations refuse such characters ([`Error::InvalidText`]), so this comes
    /// from a database that another program wrote, or from one that was changed outside the vault.
    ///
    /// How to repair it depends on `location`:
    ///
    /// - A field name or attachment name of an entry: rename or remove one of the two
    ///   ([`Vault::update_entry`](crate::Vault::update_entry),
    ///   [`Vault::rename_attachment`](crate::Vault::rename_attachment),
    ///   [`Vault::remove_attachment`](crate::Vault::remove_attachment)). Such an edit of an entry
    ///   with colliding names files no history version, since it would hold both names too. If
    ///   the history versions hold both, they have to be deleted as well
    ///   ([`Vault::delete_history`](crate::Vault::delete_history),
    ///   [`Vault::clear_history`](crate::Vault::clear_history)): the next save names the version.
    /// - A history version: delete that version (the same two functions).
    /// - A custom data key of an entry, a group or the database: remove one of the two with
    ///   [`Vault::remove_custom_data`](crate::Vault::remove_custom_data), which takes the key as
    ///   it is stored; [`Vault::text_issues`](crate::Vault::text_issues) lists those keys.
    #[error(
        "cannot save: two {kind} names of {location} are the same once the characters XML 1.0 \
         cannot hold are left out ({name:?}); {}",
        collision_advice(*kind, *location)
    )]
    NameCollision {
        kind: NameKind,
        location: NameLocation,
        name: String,
    },
}

/// What the names are that [`Error::NameCollision`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum NameKind {
    /// The names of the fields of an entry.
    #[error("field")]
    Field,
    /// The names of the attachments of an entry.
    #[error("attachment")]
    Attachment,
    /// The keys of custom data.
    #[error("custom data key")]
    CustomDataKey,
}

/// Where the names are that [`Error::NameCollision`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum NameLocation {
    /// The current version of an entry.
    #[error("entry {0}")]
    Entry(EntryId),
    /// A version in the history of an entry, at that position (0 is the oldest, as in
    /// [`HistoryInfo::index`](crate::HistoryInfo::index)).
    #[error("version {version} in the history of entry {entry}")]
    HistoryVersion { entry: EntryId, version: u32 },
    /// A group.
    #[error("group {0}")]
    Group(GroupId),
    /// The metadata of the database.
    #[error("the database metadata")]
    Database,
}

/// Why a group cannot be moved or reordered; see [`Error::InvalidMove`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum MoveError {
    /// The root group has no parent to move it out of and no position among siblings.
    #[error("the root group cannot be moved or reordered")]
    Root,
    /// A group cannot go into itself or one of its own subgroups.
    #[error("a group cannot be moved into itself or one of its own subgroups")]
    IntoItself,
    /// The database refused the move although the checks passed (the destination went away).
    #[error("the item cannot be moved there")]
    Refused,
}

/// What the message of [`Error::SaveVerification`] adds to its cause.
fn verification_hint(reason: &Error) -> &'static str {
    match reason {
        Error::TooLarge { .. } => {
            ". Attachments that were removed are still held by the history versions of their entries and count too: \
             clearing the history of entries with large attachments, or raising the size limit, lets it be saved"
        }
        _ => "",
    }
}

/// What to do about a [`Error::NameCollision`] at `location`.
fn collision_advice(kind: NameKind, location: NameLocation) -> &'static str {
    match (kind, location) {
        (NameKind::CustomDataKey, NameLocation::Group(_) | NameLocation::Database) => {
            "remove one of them (remove_custom_data; text_issues lists the keys as they are stored)"
        }
        (NameKind::CustomDataKey, NameLocation::Entry(_)) => {
            "remove one of them (remove_custom_data; text_issues lists the keys as they are stored); \
             a history version of the entry that holds both has to be deleted as well \
             (delete_history, clear_history)"
        }
        (_, NameLocation::HistoryVersion { .. }) => {
            "delete that history version (delete_history, clear_history)"
        }
        _ => {
            "rename or remove one of them; a history version of the entry that holds both has to \
             be deleted as well (delete_history, clear_history)"
        }
    }
}

impl NameKind {
    fn from_kdbx(kind: kdbx::NameKind) -> Option<Self> {
        match kind {
            kdbx::NameKind::Field => Some(Self::Field),
            kdbx::NameKind::Attachment => Some(Self::Attachment),
            kdbx::NameKind::CustomDataKey => Some(Self::CustomDataKey),
            _ => None,
        }
    }
}

impl NameLocation {
    fn from_kdbx(location: kdbx::NameLocation) -> Option<Self> {
        match location {
            kdbx::NameLocation::Entry(id) => Some(Self::Entry(EntryId::from_kdbx(id))),
            kdbx::NameLocation::EntryHistory { entry, version } => Some(Self::HistoryVersion {
                entry: EntryId::from_kdbx(entry),
                version,
            }),
            kdbx::NameLocation::Group(id) => Some(Self::Group(GroupId::from_kdbx(id))),
            kdbx::NameLocation::Meta => Some(Self::Database),
            _ => None,
        }
    }
}

impl From<kdbx::Error> for Error {
    fn from(error: kdbx::Error) -> Self {
        match error {
            kdbx::Error::NoCredentials => Error::NoCredentials,
            kdbx::Error::WrongCredentials => Error::WrongCredentials,
            kdbx::Error::KeyFile(source) => Error::KeyFile(source),
            kdbx::Error::Open(error) => Error::InvalidFile(error.to_string()),
            kdbx::Error::KdfTooExpensive { request, limit } => Error::KdfTooExpensive {
                request: request.into(),
                limit: limit.into(),
            },
            kdbx::Error::UnsupportedKdf { request } => Error::UnsupportedKdf {
                request: request.into(),
            },
            other @ kdbx::Error::UnknownKdf => Error::InvalidFile(other.to_string()),
            kdbx::Error::DecompressedTooLarge { limit } => Error::TooLarge { limit },
            kdbx::Error::GroupNestingTooDeep { limit } => Error::TooDeeplyNested { limit },
            kdbx::Error::NameCollision {
                kind,
                location,
                name,
            } => match (NameKind::from_kdbx(kind), NameLocation::from_kdbx(location)) {
                (Some(kind), Some(location)) => Error::NameCollision {
                    kind,
                    location,
                    name,
                },
                _ => Error::Save(format!(
                    "two names are the same once characters XML cannot hold are left out: {name:?}"
                )),
            },
            other @ (kdbx::Error::Save(_) | kdbx::Error::CannotWrite(_)) => {
                Error::Save(other.to_string())
            }
            kdbx::Error::Merge(error) => Error::MergeFailed(error.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIB: u64 = 1 << 40;

    #[test]
    fn an_unrunnable_key_derivation_is_its_own_error_for_opening_and_saving() {
        let request = kdbx::KdfRequest::Argon2id {
            memory_bytes: 8 * TIB,
            iterations: 2,
            parallelism: 4,
        };
        // The same variant whichever way kdbx reports it; it never becomes `Save` text.
        let error = Error::from(kdbx::Error::UnsupportedKdf { request });
        assert!(matches!(
            error,
            Error::UnsupportedKdf {
                request: KdfRequest::Argon2id {
                    memory_bytes: 0x0800_0000_0000,
                    iterations: 2,
                    parallelism: 4
                }
            }
        ));
        assert_eq!(
            error.to_string(),
            "the key derivation settings of this database cannot be used: Argon2id with 8 TiB \
             of memory, 2 passes and 4 lanes"
        );
    }

    #[test]
    fn an_unknown_key_derivation_is_an_invalid_file() {
        let error = Error::from(kdbx::Error::UnknownKdf);
        assert!(matches!(&error, Error::InvalidFile(text) if text.contains("key derivation")));
    }
}
