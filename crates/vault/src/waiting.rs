//! Copies that wait: what could not be saved where it belongs is kept in the own folder
//! ([`SaveOptions::own_folder`](crate::SaveOptions)) and taken into the database when it is
//! opened again. Nobody is told about these files.
//!
//! A copy is `unsaved/<key>-<number>-<random>.kdbx`, encrypted like the database. The key is a
//! hash of the real path of the database and of the UUID of its root group, so that another
//! database at the same path (two USB sticks with one name) never sees the copy. The number is
//! one more than the highest there is for the key: the order does not depend on the clock. A
//! copy is written under a `.tmp` name first, so that a half-written one never has the name of a
//! copy.
//!
//! A copy is deleted when the vault's own file is known to hold what it holds, when a newer copy
//! that holds it is safely written, or when the database's password or key file do not open it
//! any more. A copy that cannot be read or merged for another reason is kept, and the caller can
//! learn of it ([`Vault::take_in_waiting_copies_or_report`]).
//!
//! A file or a copy that the filesystem could not sync at all (see `save.rs`) does not count as
//! holding anything: the copies it was to replace stay. A file that lacks nothing is synced
//! before the copies are deleted, as whoever wrote it may not have been able to.
//!
//! Known limitations:
//!
//! - A copy whose 32-byte header HMAC is damaged looks like one with another key, and is deleted
//!   like that.
//! - Edits dated more than 24 hours ahead go to the entry's history, by the merge rules.
//! - A copy that was taken in and then discarded with the session ("discard and lock") stays,
//!   and comes back at the next unlock.
//! - A copy that makes the database larger than the size limit (1 GiB by default) makes saves
//!   fail until the limit is raised.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::leftovers::is_hex;
use crate::save::{
    Cleanup, create_exclusive, create_private_dir, hex, random_hex, read_regular_file,
    resolve_target, sync_directory, sync_file,
};
use crate::vault::Vault;

/// The folder of the copies, in the own folder.
pub(crate) const FOLDER: &str = "unsaved";

/// Hex digits of the key.
const KEY_DIGITS: usize = 32;

/// What [`Vault::take_in_waiting_copies_or_report`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TakenIn {
    /// Merging the copies changed the database in memory.
    pub changed: bool,
    /// A copy of this database could not be read or merged and is still there, or the folder of
    /// the copies could not be read, so that there may be one.
    pub left: bool,
}

impl Vault {
    /// Keep what is unsaved in a copy that waits in Keedex's own folder, for a shell that is
    /// about to drop a vault it could not save. The bytes are verified ones, the same that a
    /// save would write. The vault stays as it is: unsaved, and on its own file.
    ///
    /// `Ok(true)` when the copy is on disk; the copies that had been taken into this vault are
    /// deleted then, as the new one holds them (unless the filesystem could not sync the new one
    /// at all). `Ok(false)` when there is nothing unsaved.
    pub fn keep_waiting_copy(&mut self) -> Result<bool> {
        let own = self.save.options.own_folder.clone();
        let folder = own
            .ok_or_else(|| Error::Save("there is no folder to keep a copy in".into()))?
            .join(FOLDER);
        let key = self.waiting_key().ok_or(Error::NoPath)?;
        let Some(prepared) = self.prepare_save_overwriting()? else {
            return Ok(false);
        };
        if write_copy(&folder, &key, prepared.bytes())? {
            self.delete_taken_copies();
        }
        Ok(true)
    }

    /// Merge the copies that wait for this database into memory, oldest first. Whether that
    /// changed anything (the vault is dirty then). The next save that writes the vault's own
    /// file, or finds that it lacks nothing, deletes the copies that were merged
    /// ([`Vault::has_waiting_copies_taken`]). A copy that this password and key file do not open
    /// is deleted at once; any other that cannot be read or merged is kept and passed over.
    pub fn take_in_waiting_copies(&mut self) -> bool {
        self.take_in_waiting_copies_or_report().changed
    }

    /// [`Vault::take_in_waiting_copies`], and whether a copy was left behind: for a caller that
    /// is about to change the master key, after which that copy could never be opened.
    pub fn take_in_waiting_copies_or_report(&mut self) -> TakenIn {
        let mut done = TakenIn::default();
        let Some(own) = self.save.options.own_folder.as_deref() else {
            return done;
        };
        let Some(key) = self.waiting_key() else {
            return done;
        };
        let copies = match copies_of(&own.join(FOLDER), &key) {
            Ok(copies) => copies,
            Err(e) => {
                done.left = e.kind() != io::ErrorKind::NotFound;
                return done;
            }
        };
        for (_, path) in copies {
            if self.save.taken.contains(&path) {
                continue;
            }
            // A regular file, not a link: nothing else is a copy, and nothing deletes it.
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_file() => {}
                Ok(_) => continue,
                Err(e) => {
                    done.left |= e.kind() != io::ErrorKind::NotFound;
                    continue;
                }
            }
            let bytes = match read_regular_file(&path) {
                Ok(bytes) => bytes,
                // Gone since the folder was listed (which is also what this error says of a
                // file that is no longer a regular one).
                Err(Error::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                    continue;
                }
                Err(_) => {
                    done.left = true;
                    continue;
                }
            };
            let limits = (&self.options).into();
            match kdbx::open_resolved_with_limits(&bytes, &self.credentials, &limits) {
                // The master key was changed since: the copy cannot be opened any more.
                Err(kdbx::Error::WrongCredentials) => {
                    let _ = fs::remove_file(&path);
                }
                Err(_) => done.left = true,
                Ok((copy, _)) => match self.merge_copy(&copy) {
                    Ok(brought) => {
                        done.changed |= brought;
                        self.save.taken.push(path);
                    }
                    Err(_) => done.left = true,
                },
            }
        }
        done
    }

    /// Whether copies were merged into the vault and are still there, because no save has
    /// shown the vault's own file to hold them: such a vault is to be saved, clean or not.
    pub fn has_waiting_copies_taken(&self) -> bool {
        !self.save.taken.is_empty()
    }

    /// The vault's own file holds what the taken copies hold: they go, silently.
    pub(crate) fn delete_taken_copies(&mut self) {
        for path in std::mem::take(&mut self.save.taken) {
            let _ = fs::remove_file(path);
        }
    }

    /// What the copies of this database are named by; `None` for a vault without a file.
    fn waiting_key(&self) -> Option<String> {
        let path = self.path.as_deref()?;
        // What the path led to when the file was last read or written: a link may lead to
        // another database by now, and the volume may be gone.
        let real = self
            .save
            .real_path
            .clone()
            .or_else(|| fs::canonicalize(path).ok())
            .or_else(|| resolve_target(path).ok())?;
        let mut hash = Sha256::new();
        hash.update(b"keedex waiting copy\0");
        hash.update(real.as_os_str().as_encoded_bytes());
        hash.update(b"\0");
        hash.update(self.db().root().id().uuid().as_bytes());
        Some(hex(&hash.finalize()[..KEY_DIGITS / 2]))
    }
}

/// The key and the number of a name `<key>-<number>-<random><suffix>`.
fn parse<'a>(name: &'a str, suffix: &str) -> Option<(&'a str, u64)> {
    let mut parts = name.strip_suffix(suffix)?.split('-');
    let (key, number, random) = (parts.next()?, parts.next()?, parts.next()?);
    let ours = parts.next().is_none()
        && is_hex(key, KEY_DIGITS)
        && is_hex(random, 16)
        && number.bytes().all(|b| b.is_ascii_digit());
    ours.then_some((key, number.parse().ok()?))
}

/// A half-written copy.
pub(crate) fn is_temporary(name: &str) -> bool {
    parse(name, ".tmp").is_some()
}

/// The copies of `key` in `folder`, oldest first, with their numbers.
fn copies_of(folder: &Path, key: &str) -> io::Result<Vec<(u64, PathBuf)>> {
    let mut copies = Vec::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some((of, number)) = name.to_str().and_then(|name| parse(name, ".kdbx"))
            && of == key
        {
            copies.push((number, entry.path()));
        }
    }
    copies.sort();
    Ok(copies)
}

/// Write `bytes` as the newest copy of `key`. When this returns `Ok`, the copy is under its name;
/// `true` says that it was synced, `false` that the filesystem cannot do that at all.
fn write_copy(folder: &Path, key: &str, bytes: &[u8]) -> Result<bool> {
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| Error::Io { path, source }
    };
    create_private_dir(folder).map_err(io(folder))?;
    let number = copies_of(folder, key)
        .map_err(io(folder))?
        .last()
        .map_or(0, |(number, _)| *number)
        .saturating_add(1);
    let stem = format!("{key}-{number:010}-{}", random_hex().map_err(io(folder))?);
    let temp = folder.join(format!("{stem}.tmp"));
    let copy = folder.join(format!("{stem}.kdbx"));
    let mut file = create_exclusive(&temp).map_err(io(&temp))?;
    let mut guard = Cleanup(Some(temp.clone()));
    file.write_all(bytes).map_err(io(&temp))?;
    let synced = sync_file(&file).map_err(io(&temp))?;
    drop(file);
    // A second name for the file never replaces one that is there; the guard then removes the
    // first. Where the file system has no such thing, it is renamed to a name that is free.
    match fs::hard_link(&temp, &copy) {
        Ok(()) => {}
        Err(e)
            if e.kind() != io::ErrorKind::AlreadyExists && fs::symlink_metadata(&copy).is_err() =>
        {
            fs::rename(&temp, &copy).map_err(io(&copy))?;
            guard.disarm();
        }
        Err(e) => return Err(io(&copy)(e)),
    }
    drop(guard);
    // The name in its folder, and the folder's own name if it was just made.
    sync_directory(&copy);
    sync_directory(folder);
    Ok(synced)
}
