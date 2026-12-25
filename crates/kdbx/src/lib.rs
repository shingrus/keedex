//! KDBX file format and crypto.
//!
//! This crate is the only place that touches `keepass-rs`. Everything above it (`vault`, the
//! shells) goes through here, so the writer can be patched or replaced without touching them.

use std::fmt;
use std::io::Cursor;

mod limits;

use keepass::config::KdfConfig;
pub use keepass::config::{CompressionConfig, DatabaseConfig};
pub use keepass::db;
use keepass::error::DatabaseKeyError;
pub use keepass::{Database, DatabaseKey, DatabaseVersion};
use zeroize::Zeroizing;

pub use keepass::db::merge::{
    EntryVersions, MergeEvent, MergeEventTarget, MergeEventType, MergeLog, MergeOptions, MetaField,
};
pub use limits::{KdfLimit, KdfRequest, OpenLimits, format_bytes};

/// What unlocks a database: a password, a key file, or both.
///
/// The password and the key file's bytes are held in [`Zeroizing`] buffers, so they are wiped
/// when the value is dropped, and `Debug` only says whether each one is set. Nothing can read
/// them back out: the only use is [`open`], [`save`] and [`inner_xml`], which hand a copy to
/// `keepass` (its `DatabaseKey` wipes itself on drop as well).
///
/// An empty password string is a password like any other here; see [`open`] for how it is
/// treated when it fails.
#[derive(Clone, Default)]
pub struct Credentials {
    password: Option<Zeroizing<String>>,
    key_file: Option<Zeroizing<Vec<u8>>>,
}

impl Credentials {
    /// A password and nothing else.
    pub fn password(password: impl Into<String>) -> Self {
        Self::default().with_password(password)
    }

    /// A key file (its raw bytes) and nothing else.
    pub fn key_file(key_file: Vec<u8>) -> Self {
        Self::default().with_key_file(key_file)
    }

    /// Add a password, replacing the one there was.
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(Zeroizing::new(password.into()));
        self
    }

    /// Add a key file (its raw bytes), replacing the one there was.
    pub fn with_key_file(mut self, key_file: Vec<u8>) -> Self {
        self.key_file = Some(Zeroizing::new(key_file));
        self
    }

    /// Whether `other` holds the same password and the same key file.
    pub fn is_same_as(&self, other: &Credentials) -> bool {
        self.password.as_deref() == other.password.as_deref()
            && self.key_file.as_deref() == other.key_file.as_deref()
    }

    /// Whether `typed` is the password held here. With no password at all (a key file alone) it is
    /// the empty text that matches, as an empty password next to a key file counts as no password
    /// (see [`Credentials::without_empty_password`]). Every byte is compared, so that the time does
    /// not tell how much of a wrong one was right.
    pub fn password_is(&self, typed: &str) -> bool {
        let Some(password) = &self.password else {
            return self.has_key_file() && typed.is_empty();
        };
        let (held, typed) = (password.as_bytes(), typed.as_bytes());
        let mut differs = held.len() ^ typed.len();
        for i in 0..held.len().max(typed.len()) {
            let a = held.get(i).copied().unwrap_or(0);
            let b = typed.get(i).copied().unwrap_or(0);
            differs |= usize::from(a ^ b);
        }
        std::hint::black_box(differs) == 0
    }

    /// Whether there is a password (an empty string counts).
    pub fn has_password(&self) -> bool {
        self.password.is_some()
    }

    pub fn has_key_file(&self) -> bool {
        self.key_file.is_some()
    }

    /// True when there is neither a password nor a key file, which cannot unlock anything.
    pub fn is_empty(&self) -> bool {
        !self.has_password() && !self.has_key_file()
    }

    /// The credentials as KeePassXC reads them: an empty-string password next to a key file
    /// counts as no password. Use it when creating a database, so that the result opens in
    /// KeePassXC; opening needs nothing like it (see [`open`]).
    pub fn without_empty_password(&self) -> Self {
        if self.has_empty_password_and_key_file() {
            self.without_password()
        } else {
            self.clone()
        }
    }

    /// The same credentials without the password.
    fn without_password(&self) -> Self {
        Self {
            password: None,
            key_file: self.key_file.clone(),
        }
    }

    /// An empty-string password next to a key file: the case [`open`] retries.
    fn has_empty_password_and_key_file(&self) -> bool {
        self.has_key_file() && self.password.as_ref().is_some_and(|p| p.is_empty())
    }

    fn key(&self) -> Result<DatabaseKey, Error> {
        if self.is_empty() {
            return Err(Error::NoCredentials);
        }
        let mut key = DatabaseKey::new();
        if let Some(password) = &self.password {
            key = key.with_password(password);
        }
        if let Some(key_file) = &self.key_file {
            // A key file of no bytes is accepted here: KeePass 2 and `keepass` can make a
            // database with one, and opening it must keep working. Making a new one is refused
            // by [`validate_for_new_key`].
            key = key
                .with_keyfile(&mut Cursor::new(key_file.as_slice()))
                .map_err(Error::KeyFile)?;
        }
        Ok(key)
    }
}

/// Check credentials that are about to protect a database from now on (a new database, or new
/// credentials for an existing one): not empty, and a key file that is there is not empty and
/// can be read as a key file. Finds a bad key file now rather than at the first save. Costs no
/// key derivation.
///
/// A key file of no bytes hashes to a publicly known key, so a database protected by it would be
/// protected by nothing; it is always a bug in whoever read the file. Opening, and saving with
/// the credentials a database was opened with, do not call this: such a database exists (KeePass
/// 2 and `keepass` can make one) and must stay openable.
///
/// A free function, not a method of [`Credentials`], so that the crates above can keep it out of
/// their public API, where its error type (which wraps `keepass` types) would show.
pub fn validate_for_new_key(credentials: &Credentials) -> Result<(), Error> {
    if let Some(key_file) = &credentials.key_file
        && key_file.is_empty()
    {
        return Err(Error::KeyFile(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the key file is empty",
        )));
    }
    credentials.key().map(drop)
}

impl fmt::Debug for Credentials {
    /// Says which parts are set, never what they are.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = |set: bool| if set { "<set>" } else { "<none>" };
        f.debug_struct("Credentials")
            .field("password", &format_args!("{}", state(self.has_password())))
            .field("key_file", &format_args!("{}", state(self.has_key_file())))
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no password or key file was given")]
    NoCredentials,
    #[error("cannot read the key file: {0}")]
    KeyFile(std::io::Error),
    /// The password or key file does not match the database.
    #[error("wrong password or key file")]
    WrongCredentials,
    /// Anything else that stops a file from opening: not a KDBX file, damaged, unsupported.
    /// Wrong credentials are reported as [`Error::WrongCredentials`] instead.
    #[error(transparent)]
    Open(keepass::db::DatabaseOpenError),
    /// The file asks for a key derivation that costs more than the limits allow. Nothing was
    /// derived: this is reported before the key is looked at, so it says nothing about whether
    /// the credentials are right. Open again with higher limits to go on.
    #[error("the key derivation of this file ({request}) is over the {limit}")]
    KdfTooExpensive {
        request: KdfRequest,
        limit: KdfLimit,
    },
    /// The data in the file is larger than the limit once decompressed.
    #[error("the file holds more than {} of data once decompressed", format_bytes(*limit))]
    DecompressedTooLarge { limit: u64 },
    /// Groups are nested more deeply than the limit, when opening or when saving.
    #[error("groups are nested more than {limit} levels deep")]
    GroupNestingTooDeep { limit: u32 },
    /// The key derivation settings of the database cannot be run at all, whatever the limits
    /// (see [`KdfRequest::is_runnable`]): Argon2 memory of 4 TiB or more, or more than
    /// `u32::MAX` passes. When opening, this is reported before [`Error::KdfTooExpensive`], as
    /// raising a limit would not help; when saving, the database was not written.
    #[error("the key derivation settings cannot be used ({request})")]
    UnsupportedKdf { request: KdfRequest },
    /// The file asks for a key derivation function this crate does not know about.
    #[error("the key derivation function of this database is not supported")]
    UnknownKdf,
    /// Two names of the same kind in one place that differ, but are the same once the characters
    /// XML 1.0 cannot hold are left out of them (the writer leaves those out, as KeePassXC does).
    /// The file would hold them as one name and one would be lost, so nothing was written.
    #[error(
        "two {kind} names of {location} are the same once the characters XML 1.0 cannot hold are left out: {name:?}"
    )]
    NameCollision {
        kind: NameKind,
        location: NameLocation,
        /// The name as it would be written, without those characters.
        name: String,
    },
    /// Any other failure to encrypt or write.
    #[error(transparent)]
    Save(keepass::db::DatabaseSaveError),
    #[error("{0} files can be read but not written")]
    CannotWrite(DatabaseVersion),
    /// Two databases could not be merged: they are not versions of one database (their root
    /// groups differ), or the merge failed. The destination may be half merged: merge into a copy.
    #[error("cannot merge: {0}")]
    Merge(keepass::db::merge::MergeError),
}

impl Error {
    /// Sort an open failure into wrong credentials and everything else.
    ///
    /// Only `keepass`'s `IncorrectKey` means wrong credentials. Our fork of `keepass` reports it
    /// for every format: KDBX 4 checks the header HMAC, KDBX 3 checks the stream start bytes
    /// before it removes the block-cipher padding, and KDB checks the padding and the contents
    /// hash. A truncated or altered KDBX 3 file opened with the right key is a format error
    /// (`Kdbx3OpenError::CorruptPayload`), so it stays [`Error::Open`]. Nothing is guessed from
    /// other errors, such as a padding error.
    ///
    /// Damage that hits the data the key check itself reads cannot be told from a wrong key:
    /// the KDBX 4 header HMAC, the key-derivation fields of a KDBX 3 header, the first 32
    /// bytes of a KDBX 3 payload, and any damage to a KDB file.
    ///
    /// The limits of `keepass` are checked before any key is tried, so they are never confused
    /// with a wrong key. A key derivation that cannot be run at all is [`Error::UnsupportedKdf`]
    /// and one of a kind this crate does not know is [`Error::UnknownKdf`].
    ///
    /// `keepass` checks the limits that can be raised (memory, lanes) before it checks that the
    /// parameters fit Argon2's 32-bit counts, so an 8 TiB request would come back as a memory
    /// limit. The request itself is checked here instead ([`KdfRequest::is_runnable`]), which
    /// puts "cannot be used" before every "too expensive": raising a limit never helps it, and
    /// the answer does not depend on which limits were set.
    fn from_open(error: keepass::db::DatabaseOpenError) -> Self {
        use keepass::db::DatabaseOpenError as E;
        match error {
            E::Key(DatabaseKeyError::IncorrectKey) => Error::WrongCredentials,
            E::KdfTooExpensive { config, limit } => match KdfRequest::from_config(&config) {
                None => Error::UnknownKdf,
                Some(request) if !request.is_runnable() => Error::UnsupportedKdf { request },
                Some(request) => match KdfLimit::from_fork(&limit) {
                    Some(limit) => Error::KdfTooExpensive { request, limit },
                    // A limit `keepass` has added that this crate does not know yet.
                    None => Error::Open(E::KdfTooExpensive { config, limit }),
                },
            },
            E::DecompressedTooLarge { limit } => Error::DecompressedTooLarge { limit },
            E::GroupNestingTooDeep { limit } => Error::GroupNestingTooDeep {
                limit: limits::depth_to_u32(limit),
            },
            other => Error::Open(other),
        }
    }

    /// Sort a save failure: the limits and settings that have their own variants, the rest.
    fn from_save(error: keepass::db::DatabaseSaveError) -> Self {
        use keepass::db::DatabaseSaveError as E;
        match error {
            E::GroupNestingTooDeep { limit } => Error::GroupNestingTooDeep {
                limit: limits::depth_to_u32(limit),
            },
            E::UnsupportedKdfConfig { config, .. } => match KdfRequest::from_config(&config) {
                Some(request) => Error::UnsupportedKdf { request },
                None => Error::UnknownKdf,
            },
            E::NameCollision {
                kind,
                location,
                name,
            } => match (NameKind::from_fork(kind), NameLocation::from_fork(location)) {
                (Some(kind), Some(location)) => Error::NameCollision {
                    kind,
                    location,
                    name,
                },
                // A kind or place that `keepass` has added and this crate does not know yet.
                _ => Error::Save(E::NameCollision {
                    kind,
                    location,
                    name,
                }),
            },
            other => Error::Save(other),
        }
    }
}

/// What the names are that [`Error::NameCollision`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NameKind {
    /// The names of the fields of an entry.
    Field,
    /// The names of the attachments of an entry.
    Attachment,
    /// The keys of custom data.
    CustomDataKey,
}

impl NameKind {
    fn from_fork(kind: keepass::db::NameKind) -> Option<Self> {
        match kind {
            keepass::db::NameKind::Field => Some(Self::Field),
            keepass::db::NameKind::Attachment => Some(Self::Attachment),
            keepass::db::NameKind::CustomDataKey => Some(Self::CustomDataKey),
            _ => None,
        }
    }
}

impl fmt::Display for NameKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NameKind::Field => "field",
            NameKind::Attachment => "attachment",
            NameKind::CustomDataKey => "custom data key",
        })
    }
}

/// Where the names are that [`Error::NameCollision`] reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NameLocation {
    /// The current version of an entry.
    Entry(db::EntryId),
    /// A version in the history of an entry; `version` is its position there, 0 being the oldest.
    EntryHistory { entry: db::EntryId, version: u32 },
    /// A group.
    Group(db::GroupId),
    /// The metadata of the database.
    Meta,
}

impl NameLocation {
    fn from_fork(location: keepass::db::NameLocation) -> Option<Self> {
        match location {
            keepass::db::NameLocation::Entry(id) => Some(Self::Entry(id)),
            keepass::db::NameLocation::EntryHistory { entry, version } => {
                Some(Self::EntryHistory {
                    entry,
                    version: u32::try_from(version).unwrap_or(u32::MAX),
                })
            }
            keepass::db::NameLocation::Group(id) => Some(Self::Group(id)),
            keepass::db::NameLocation::Meta => Some(Self::Meta),
            _ => None,
        }
    }
}

impl fmt::Display for NameLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NameLocation::Entry(id) => write!(f, "entry {id}"),
            NameLocation::EntryHistory { entry, version } => {
                write!(f, "version {version} in the history of entry {entry}")
            }
            NameLocation::Group(id) => write!(f, "group {id}"),
            NameLocation::Meta => f.write_str("the database metadata"),
        }
    }
}

/// What the file asks for in key derivation, read from its header without a key and without
/// deriving anything. Nothing is verified: a damaged or altered header gives an error or
/// whatever it says.
pub fn kdf_request(data: &[u8]) -> Result<KdfRequest, Error> {
    let config = Database::get_kdf_config(data).map_err(Error::Open)?;
    // `KdfConfig` is non-exhaustive; every kind it has today is known to `KdfRequest`. The
    // request is returned even when it cannot be run (see `KdfRequest::is_runnable`), so that
    // a shell can show what the file asks for.
    KdfRequest::from_config(&config).ok_or(Error::UnknownKdf)
}

/// The format version of a file, read from its first bytes without decrypting it.
pub fn version(data: &[u8]) -> Result<DatabaseVersion, Error> {
    Database::get_version(&mut Cursor::new(data)).map_err(Error::Open)
}

/// Decrypt and parse a database.
///
/// KeePassXC treats an empty password box as "no password", while KeePass 2 can use an empty
/// string as a real password. So when the credentials hold an empty-string password and a key
/// file and the first attempt fails with [`Error::WrongCredentials`], the open is retried once
/// without the password component. Without a key file there is nothing to retry: an empty
/// password alone is tried as given.
///
/// A file that asks for more than the default [`OpenLimits`] allow is refused with
/// [`Error::KdfTooExpensive`], [`Error::DecompressedTooLarge`] or [`Error::GroupNestingTooDeep`],
/// before any key derivation; [`open_with_limits`] takes other limits.
pub fn open(data: &[u8], credentials: &Credentials) -> Result<Database, Error> {
    open_with_limits(data, credentials, &OpenLimits::default())
}

/// Like [`open`], within the given limits.
pub fn open_with_limits(
    data: &[u8],
    credentials: &Credentials,
    limits: &OpenLimits,
) -> Result<Database, Error> {
    open_resolved_with_limits(data, credentials, limits).map(|(db, _)| db)
}

/// Like [`open`], and also returns the credentials that unlocked the database: the ones given,
/// or, after the retry described there, without the empty password. Keep these for saving, so
/// a database that has no password does not get an empty one on its next save.
pub fn open_resolved(
    data: &[u8],
    credentials: &Credentials,
) -> Result<(Database, Credentials), Error> {
    open_resolved_with_limits(data, credentials, &OpenLimits::default())
}

/// Like [`open_resolved`], within the given limits.
pub fn open_resolved_with_limits(
    data: &[u8],
    credentials: &Credentials,
    limits: &OpenLimits,
) -> Result<(Database, Credentials), Error> {
    match open_once(data, credentials, limits) {
        Ok(db) => Ok((db, credentials.clone())),
        Err(Error::WrongCredentials) if credentials.has_empty_password_and_key_file() => {
            let retry = credentials.without_password();
            open_once(data, &retry, limits).map(|db| (db, retry))
        }
        Err(e) => Err(e),
    }
}

fn open_once(
    data: &[u8],
    credentials: &Credentials,
    limits: &OpenLimits,
) -> Result<Database, Error> {
    Database::parse_with_limits(data, credentials.key()?, &limits.to_fork())
        .map_err(Error::from_open)
}

/// Merge `source` (another version of the same database) into `destination`: see
/// [`keepass::Database::merge`] for the rules and [`MergeOptions`] for what a caller that knows
/// the version both started from can say. The credentials of `destination` are never changed,
/// and neither is its configuration (key derivation, cipher, compression): a caller that adopts
/// the source's sets `destination.config` itself. On an error `destination` may be half merged:
/// merge into a copy and keep it only on success.
pub fn merge(
    destination: &mut Database,
    source: &Database,
    options: &MergeOptions,
) -> Result<MergeLog, Error> {
    destination
        .merge_with(source, options)
        .map_err(Error::Merge)
}

/// A digest of the state of every entry (contents and expiry, not times, place or history): the
/// same for two versions of an entry exactly when they hold the same. A caller that keeps these
/// for the file it read or wrote last can tell which entries it has not changed since, and say so
/// to [`merge`].
pub fn state_digests(db: &Database) -> std::collections::HashMap<db::EntryId, [u8; 32]> {
    db.current_state_digests()
}

/// Whether two configurations agree in what protects the file: the key derivation, the outer
/// and inner cipher and the compression (not the format version, nor custom data).
pub fn same_protection(a: &DatabaseConfig, b: &DatabaseConfig) -> bool {
    a.kdf_config == b.kdf_config
        && a.outer_cipher_config == b.outer_cipher_config
        && a.inner_cipher_config == b.inner_cipher_config
        && a.compression_config == b.compression_config
}

/// Fix the clock of the current thread (Unix seconds; `None`: the system clock again), for tests
/// that need to say which of two changes is the newer one. Everything that stamps a time in
/// `keepass` reads it. Needs the feature `test-clock`.
#[cfg(feature = "test-clock")]
pub fn set_test_clock(unix_seconds: Option<i64>) {
    let time = unix_seconds
        .and_then(|seconds| chrono::DateTime::from_timestamp(seconds, 0))
        .map(|time| time.naive_utc());
    db::Times::set_test_clock(time);
}

/// A new, empty KDBX 4.1 database whose root group is called `name`.
///
/// AES-256 outer cipher, ChaCha20 for protected values, gzip, and Argon2d key derivation at
/// 64 MiB, 10 passes, 2 lanes; the key derivation costs roughly 0.2 s on a recent laptop.
/// The recycle bin is switched on; its group is created when the first entry is deleted.
/// Only the password is marked as protected in memory (title, user name, URL and notes are
/// not), and every "changed" time in the metadata is set to now.
pub fn new_database(name: &str) -> Database {
    let mut config = DatabaseConfig::default();
    if let KdfConfig::Argon2 {
        iterations,
        memory,
        parallelism,
        ..
    } = &mut config.kdf_config
    {
        *iterations = 10;
        *memory = 64 * 1024 * 1024;
        *parallelism = 2;
    }
    let mut db = Database::with_config(config);
    let now = db::Times::now();
    let meta = &mut db.meta;
    meta.generator = Some("Keedex".to_string());
    meta.database_name = Some(name.to_string());
    meta.recyclebin_enabled = Some(true);
    meta.maintenance_history_days = Some(365);
    meta.history_max_items = Some(10);
    meta.history_max_size = Some(6 * 1024 * 1024);
    meta.memory_protection = Some(db::MemoryProtection {
        protect_title: false,
        protect_username: false,
        protect_password: true,
        protect_url: false,
        protect_notes: false,
    });
    meta.settings_changed = Some(now);
    meta.database_name_changed = Some(now);
    meta.database_description_changed = Some(now);
    meta.default_username_changed = Some(now);
    meta.master_key_changed = Some(now);
    meta.recyclebin_changed = Some(now);
    meta.entry_templates_group_changed = Some(now);
    db.root_mut().name = name.to_string();
    db
}

/// Encrypt a database into the bytes of a `.kdbx` file.
///
/// The writer produces KDBX 4.1 only, so KDBX 4.0 and KDBX 3.x databases are upgraded to it.
/// The upgrade is one-way; older formats (KDB) are refused.
///
/// Groups nested deeper than the default [`OpenLimits::max_group_depth`] are refused with
/// [`Error::GroupNestingTooDeep`]; a database opened with a higher depth limit must be saved
/// with [`save_with_limits`] and the same limits.
pub fn save(db: &Database, credentials: &Credentials) -> Result<Vec<u8>, Error> {
    save_with_limits(db, credentials, &OpenLimits::default())
}

/// Like [`save`]. Only [`OpenLimits::max_group_depth`] applies when saving.
pub fn save_with_limits(
    db: &Database,
    credentials: &Credentials,
    limits: &OpenLimits,
) -> Result<Vec<u8>, Error> {
    let key = credentials.key()?;

    let upgraded;
    let db = if db.config.version == keepass::CURRENT_TARGET_DATABASE_VERSION {
        db
    } else {
        let mut copy = db.clone();
        copy.upgrade()
            .map_err(|e| Error::CannotWrite(e.from_version))?;
        upgraded = copy;
        &upgraded
    };

    let mut out = Vec::new();
    db.save_with_limits(&mut out, key, &limits.to_fork())
        .map_err(Error::from_save)?;
    Ok(out)
}

/// The decrypted inner XML document, exactly as the file holds it. Values marked
/// `Protected="True"` are still encrypted with the inner stream cipher.
///
/// An empty password next to a key file is retried without the password, as in [`open`].
pub fn inner_xml(data: &[u8], credentials: &Credentials) -> Result<Vec<u8>, Error> {
    let once = |credentials: &Credentials| {
        Database::get_xml(&mut Cursor::new(data), credentials.key()?).map_err(Error::from_open)
    };
    match once(credentials) {
        Err(Error::WrongCredentials) if credentials.has_empty_password_and_key_file() => {
            once(&credentials.without_password())
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zero_byte_key_file_opens_but_is_not_accepted_for_a_new_key() {
        let empty = Credentials::key_file(Vec::new());
        assert!(matches!(
            validate_for_new_key(&empty),
            Err(Error::KeyFile(_))
        ));
        assert!(matches!(
            validate_for_new_key(&Credentials::password("pw").with_key_file(Vec::new())),
            Err(Error::KeyFile(_))
        ));
        assert!(matches!(
            validate_for_new_key(&Credentials::default()),
            Err(Error::NoCredentials)
        ));
        validate_for_new_key(&Credentials::key_file(vec![0])).unwrap();
        validate_for_new_key(&Credentials::password("")).unwrap();

        // A database that such a key file protects (made by other programs) still opens and
        // saves.
        let bytes = save(&new_database("Zero"), &empty).unwrap();
        let db = open(&bytes, &empty).unwrap();
        save(&db, &empty).unwrap();
    }
}
