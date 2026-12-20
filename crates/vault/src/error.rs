//! The error type of the vault.

use std::path::PathBuf;

use crate::ids::{EntryId, GroupId};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Neither a password nor a key file was given.
    #[error("no password or key file was given")]
    NoCredentials,

    /// The password or key file does not unlock the database.
    #[error("wrong password or key file")]
    WrongCredentials,

    /// The key file could not be read or is not a key file.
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

    /// The database could not be encrypted or written.
    #[error("cannot save the database: {0}")]
    Save(String),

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

    /// The entry's one-time password configuration cannot be used. Holds no secret text.
    #[error("one-time password: {0}")]
    Totp(#[from] crate::totp::TotpError),
}

impl From<kdbx::Error> for Error {
    fn from(error: kdbx::Error) -> Self {
        match error {
            kdbx::Error::NoCredentials => Error::NoCredentials,
            kdbx::Error::WrongCredentials => Error::WrongCredentials,
            kdbx::Error::KeyFile(source) => Error::KeyFile(source),
            kdbx::Error::Open(error) => Error::InvalidFile(error.to_string()),
            other @ (kdbx::Error::Save(_) | kdbx::Error::CannotWrite(_)) => {
                Error::Save(other.to_string())
            }
        }
    }
}
