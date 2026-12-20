//! The vault: an open database and everything that can be done with it.
//!
//! Shells (CLI, desktop, mobile) call into this crate and hold no logic of their own.

use std::path::Path;

pub use kdbx::Credentials;
use kdbx::db::fields;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error(transparent)]
    Format(#[from] kdbx::Error),
}

/// What a list row shows about an entry. Never carries the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySummary {
    pub uuid: Uuid,
    /// Names of the groups from below the root down to the entry's own group.
    pub group_path: Vec<String>,
    pub title: String,
    pub username: String,
    pub url: String,
}

pub struct Vault {
    db: kdbx::Database,
}

impl Vault {
    pub fn open_file(path: &Path, credentials: &Credentials) -> Result<Self, Error> {
        let data = std::fs::read(path).map_err(|source| Error::Read {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_bytes(&data, credentials)
    }

    pub fn from_bytes(data: &[u8], credentials: &Credentials) -> Result<Self, Error> {
        Ok(Self {
            db: kdbx::open(data, credentials)?,
        })
    }

    pub fn to_bytes(&self, credentials: &Credentials) -> Result<Vec<u8>, Error> {
        Ok(kdbx::save(&self.db, credentials)?)
    }

    /// Every entry in the database, in the order the file holds them, groups depth-first.
    pub fn entries(&self) -> Vec<EntrySummary> {
        let mut out = Vec::new();
        let mut path = Vec::new();
        collect(&self.db.root(), &mut path, &mut out);
        out
    }

    /// Add an entry to the root group and return its UUID.
    pub fn add_entry(&mut self, title: &str, username: &str, password: &str) -> Uuid {
        let mut root = self.db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, title);
        entry.set_unprotected(fields::USERNAME, username);
        entry.set_protected(fields::PASSWORD, password);
        entry.id().uuid()
    }
}

fn collect(group: &kdbx::db::GroupRef<'_>, path: &mut Vec<String>, out: &mut Vec<EntrySummary>) {
    for entry in group.entries() {
        out.push(EntrySummary {
            uuid: entry.id().uuid(),
            group_path: path.clone(),
            title: entry.get_title().unwrap_or_default().to_string(),
            username: entry.get_username().unwrap_or_default().to_string(),
            url: entry.get_url().unwrap_or_default().to_string(),
        });
    }
    for child in group.groups() {
        path.push(child.name.clone());
        collect(&child, path, out);
        path.pop();
    }
}
