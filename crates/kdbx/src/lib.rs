//! KDBX file format and crypto.
//!
//! This crate is the only place that touches `keepass-rs`. Everything above it (`vault`, the
//! shells) goes through here, so the writer can be patched or replaced without touching them.

use std::io::Cursor;

pub use keepass::config::DatabaseConfig;
pub use keepass::db;
pub use keepass::{Database, DatabaseKey, DatabaseVersion};

/// What unlocks a database: a password, a key file, or both.
#[derive(Clone, Default)]
pub struct Credentials {
    pub password: Option<String>,
    pub key_file: Option<Vec<u8>>,
}

impl Credentials {
    pub fn password(password: impl Into<String>) -> Self {
        Self {
            password: Some(password.into()),
            key_file: None,
        }
    }

    pub fn with_key_file(mut self, key_file: Vec<u8>) -> Self {
        self.key_file = Some(key_file);
        self
    }

    fn key(&self) -> Result<DatabaseKey, Error> {
        if self.password.is_none() && self.key_file.is_none() {
            return Err(Error::NoCredentials);
        }
        let mut key = DatabaseKey::new();
        if let Some(password) = &self.password {
            key = key.with_password(password);
        }
        if let Some(key_file) = &self.key_file {
            key = key
                .with_keyfile(&mut Cursor::new(key_file))
                .map_err(Error::KeyFile)?;
        }
        Ok(key)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no password or key file was given")]
    NoCredentials,
    #[error("cannot read the key file: {0}")]
    KeyFile(std::io::Error),
    #[error(transparent)]
    Open(#[from] keepass::db::DatabaseOpenError),
    #[error(transparent)]
    Save(#[from] keepass::db::DatabaseSaveError),
    #[error("{0} files can be read but not written")]
    CannotWrite(DatabaseVersion),
}

/// The format version of a file, read from its first bytes without decrypting it.
pub fn version(data: &[u8]) -> Result<DatabaseVersion, Error> {
    Ok(Database::get_version(&mut Cursor::new(data))?)
}

/// Decrypt and parse a database.
pub fn open(data: &[u8], credentials: &Credentials) -> Result<Database, Error> {
    Ok(Database::parse(data, credentials.key()?)?)
}

/// Encrypt a database into the bytes of a `.kdbx` file.
///
/// The writer produces KDBX 4.1 only, so KDBX 4.0 and KDBX 3.x databases are upgraded to it.
/// The upgrade is one-way; older formats (KDB) are refused.
pub fn save(db: &Database, credentials: &Credentials) -> Result<Vec<u8>, Error> {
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
    db.save(&mut out, key)?;
    Ok(out)
}

/// The decrypted inner XML document, exactly as the file holds it. Values marked
/// `Protected="True"` are still encrypted with the inner stream cipher.
pub fn inner_xml(data: &[u8], credentials: &Credentials) -> Result<Vec<u8>, Error> {
    Ok(Database::get_xml(
        &mut Cursor::new(data),
        credentials.key()?,
    )?)
}
