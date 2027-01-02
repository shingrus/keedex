//! Saving in place, for a shell that may write one file but not its folder (iOS: a single-file
//! security-scoped bookmark). No temporary file beside the database and no rename: the file is
//! overwritten, so a write that is cut off can leave it torn. The **safety copy** makes that
//! harmless.
//!
//! The shell gives the file and a private folder of its own, the *safety folder*, and holds the
//! coordinated access to the file round every call here (iOS: one coordinated write with
//! `.forMerging`), so that nobody else writes between the reading and the writing.
//!
//! # The safety copy
//!
//! One file in the safety folder with the old bytes of the database AND the new ones (both
//! encrypted databases), and a SHA-256 over all of it. It is written under a `.tmp` name, synced
//! and renamed before the database is touched. Its name is
//! `<hash of the real path>-<hash of the root group UUID>-<random>.redo` or `.undo`:
//!
//! - `redo`: the save may have been cut off by a crash, so finish it.
//! - `undo`: the save failed, the user was told, and the old bytes could not be proven to be
//!   back, so put them back.
//!
//! # Settling
//!
//! [`settle_interrupted_save`] works on bytes only and needs no credentials. For each intact
//! copy: a file that is the new bytes is synced and the copy goes; a file that is the old bytes
//! gets the new ones (`redo`) or keeps them (`undo`); a file that is **torn** between the two
//! gets the new (`redo`) or the old (`undo`) ones. Any other file is left alone, and so is a
//! damaged copy. Where the file is the complete old or new one, only a copy made for this path
//! counts.
//!
//! With an `undo` copy and a file that already holds the complete new bytes, the new version
//! stays, since the file lacks nothing, and the copy goes.
//!
//! A copy made for another path (the file was renamed) or under another key stays where it is,
//! on purpose: it may be the only good copy of something.
//!
//! Torn: not longer than the longer of the two, and every byte is the one the old or the new
//! bytes have at that place, or zero. Such a file holds nothing that the copy does not, so
//! overwriting it loses nothing, however the write was cut and whatever order the blocks reached
//! the disk in. A file that somebody else wrote does not pass: a save makes new random seeds, so
//! its bytes differ. A torn file at another path (a provider can move a file) is only taken for
//! this copy's when enough of it is there to tell ([`TELLING`] bytes that are not zero).
//!
//! A copy is deleted only when the database file has just been read, found good and synced.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use crate::edit::EntryChanges;
use crate::error::{Error, Result};
use crate::ids::EntryId;
use crate::leftovers::is_hex;
use crate::save::{
    Cleanup, SaveOutcome, create_exclusive, create_private_dir, hex, random_hex, read_regular_file,
    sync_directory, sync_file,
};
use crate::vault::Vault;

const MAGIC: &[u8; 8] = b"KDXSAFE\x01";
/// Magic and the two lengths.
const HEADER: usize = 24;
const HASH: usize = 32;
/// Hex digits of each hash in a name.
const KEY_DIGITS: usize = 32;
/// More than the start that all saves of one database share.
const TELLING: usize = 128;

/// A place where a test can make the next pass fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    CopyCreate,
    CopyWrite,
    /// Before the file is opened for writing and read once more.
    Open,
    /// Fails after half of the bytes are written.
    Write,
    SetLen,
    Sync,
    ReadBack,
}

#[cfg(test)]
thread_local! {
    static FAULTS: std::cell::RefCell<Vec<Stage>> = const { std::cell::RefCell::new(Vec::new()) };
    /// Another writer: when the stage is reached, these bytes replace the file, once.
    static OTHER_WRITER: std::cell::RefCell<Option<(Stage, PathBuf, Vec<u8>)>> =
        const { std::cell::RefCell::new(None) };
}

fn fault(stage: Stage) -> io::Result<()> {
    #[cfg(test)]
    if let Some((_, path, bytes)) = OTHER_WRITER.with_borrow_mut(|o| o.take_if(|o| o.0 == stage)) {
        fs::write(path, bytes)?;
    }
    #[cfg(test)]
    if FAULTS.with_borrow_mut(|faults| {
        let found = faults.iter().position(|f| *f == stage);
        found.map(|i| faults.remove(i)).is_some()
    }) {
        return Err(io::Error::other(format!("injected: {stage:?}")));
    }
    let _ = stage;
    Ok(())
}

/// The real file behind `path`; the path as given, made absolute, when the system does not let
/// it be looked up (an iOS sandbox may refuse a look at the folders above the file).
fn real_path(path: &Path) -> Result<PathBuf> {
    fs::canonicalize(path).or_else(|_| {
        std::path::absolute(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })
    })
}

// ---- the safety folder -------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Redo,
    Undo,
}

/// A safety copy, as its name says.
struct Listed {
    file: PathBuf,
    path_key: String,
    root_key: String,
    kind: Kind,
}

/// The stem `<path>-<root>-<random>` of a name of ours, as its first two parts.
fn parse_stem(stem: &str) -> Option<(&str, &str)> {
    let mut parts = stem.split('-');
    let (path, root, random) = (parts.next()?, parts.next()?, parts.next()?);
    let ours = parts.next().is_none()
        && is_hex(path, KEY_DIGITS)
        && is_hex(root, KEY_DIGITS)
        && is_hex(random, 16);
    ours.then_some((path, root))
}

/// The safety copies in `folder`, oldest first.
fn list(folder: &Path) -> Vec<Listed> {
    let Ok(entries) = fs::read_dir(folder) else {
        return Vec::new();
    };
    let mut copies: Vec<(SystemTime, Listed)> = entries
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let (stem, extension) = name.to_str()?.rsplit_once('.')?;
            let kind = match extension {
                "redo" => Kind::Redo,
                "undo" => Kind::Undo,
                _ => return None,
            };
            let (path_key, root_key) = parse_stem(stem)?;
            let metadata = entry.metadata().ok().filter(fs::Metadata::is_file)?;
            let listed = Listed {
                file: entry.path(),
                path_key: path_key.into(),
                root_key: root_key.into(),
                kind,
            };
            Some((
                metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                listed,
            ))
        })
        .collect();
    copies.sort_by(|a, b| (a.0, &a.1.file).cmp(&(b.0, &b.1.file)));
    copies.into_iter().map(|(_, listed)| listed).collect()
}

/// Half-written safety copies.
fn remove_temporaries(folder: &Path) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let stem = name.to_str().and_then(|name| name.strip_suffix(".tmp"));
        if stem.and_then(parse_stem).is_some() {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn key_of(domain: &[u8], data: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(data);
    hex(&hash.finalize()[..KEY_DIGITS / 2])
}

fn path_key(target: &Path) -> String {
    key_of(
        b"keedex safety path\0",
        target.as_os_str().as_encoded_bytes(),
    )
}

/// The two versions of the database that a safety copy holds.
struct Contents {
    data: Vec<u8>,
    old_len: usize,
}

impl Contents {
    fn old(&self) -> &[u8] {
        &self.data[HEADER..HEADER + self.old_len]
    }

    fn new_bytes(&self) -> &[u8] {
        &self.data[HEADER + self.old_len..self.data.len() - HASH]
    }
}

/// `None` for a copy that cannot be read or is not intact.
fn load(file: &Path) -> Option<Contents> {
    let data = read_regular_file(file).ok()?;
    let body = data.len().checked_sub(HEADER + HASH)?;
    let length = |at: usize| Some(u64::from_le_bytes(data[at..at + 8].try_into().ok()?));
    let (old_len, new_len) = (length(8)?, length(16)?);
    let intact = data.starts_with(MAGIC)
        && old_len.checked_add(new_len) == Some(body as u64)
        && Sha256::digest(&data[..data.len() - HASH]).as_slice() == &data[data.len() - HASH..];
    let old_len = usize::try_from(old_len).ok()?;
    intact.then_some(Contents { data, old_len })
}

/// Write a `redo` copy of `old` and `new`. It is under its name and synced when this returns.
fn write_copy(folder: &Path, keys: (&str, &str), old: &[u8], new: &[u8]) -> Result<PathBuf> {
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| Error::Io { path, source }
    };
    create_private_dir(folder).map_err(io(folder))?;
    let stem = format!(
        "{}-{}-{}",
        keys.0,
        keys.1,
        random_hex().map_err(io(folder))?
    );
    let temp = folder.join(format!("{stem}.tmp"));
    let copy = folder.join(format!("{stem}.redo"));
    let mut file = fault(Stage::CopyCreate)
        .and_then(|()| create_exclusive(&temp))
        .map_err(io(&temp))?;
    let mut guard = Cleanup(Some(temp.clone()));
    let mut hash = Sha256::new();
    let lengths = [
        (old.len() as u64).to_le_bytes(),
        (new.len() as u64).to_le_bytes(),
    ];
    for part in [&MAGIC[..], &lengths[0], &lengths[1], old, new] {
        hash.update(part);
        file.write_all(part).map_err(io(&temp))?;
    }
    fault(Stage::CopyWrite).map_err(io(&temp))?;
    file.write_all(&hash.finalize()).map_err(io(&temp))?;
    sync_file(&file).map_err(io(&temp))?;
    drop(file);
    fs::rename(&temp, &copy).map_err(io(&copy))?;
    guard.disarm();
    sync_directory(&copy);
    sync_directory(folder);
    Ok(copy)
}

// ---- the database file -------------------------------------------------------------------------

/// See the module documentation.
fn is_torn(file: &[u8], old: &[u8], new: &[u8]) -> bool {
    file.len() <= old.len().max(new.len())
        && file
            .iter()
            .enumerate()
            .all(|(i, &byte)| byte == 0 || old.get(i) == Some(&byte) || new.get(i) == Some(&byte))
}

fn is_telling(file: &[u8]) -> bool {
    file.iter().filter(|&&byte| byte != 0).take(TELLING).count() == TELLING
}

/// Open the file for writing, without truncating it, and only if it holds `expected`
/// ([`Error::FileChanged`] otherwise).
fn open_writable(target: &Path, expected: &[u8]) -> Result<File> {
    let io = |source| Error::Io {
        path: target.to_path_buf(),
        source,
    };
    fault(Stage::Open).map_err(io)?;
    if !fs::metadata(target).map_err(io)?.is_file() {
        return Err(io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        )));
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(target)
        .map_err(io)?;
    let mut held = Vec::new();
    file.read_to_end(&mut held).map_err(io)?;
    if held != expected {
        return Err(Error::FileChanged);
    }
    Ok(file)
}

/// Overwrite the file with `bytes`, sync it and read it back by its path. `Ok(false)`: it holds
/// them, but the filesystem cannot sync.
fn store(file: &mut File, target: &Path, bytes: &[u8]) -> Result<bool> {
    let io = |source| Error::Io {
        path: target.to_path_buf(),
        source,
    };
    let mut write = || -> io::Result<bool> {
        file.seek(SeekFrom::Start(0))?;
        if let Err(error) = fault(Stage::Write) {
            file.write_all(&bytes[..bytes.len() / 2])?;
            return Err(error);
        }
        file.write_all(bytes)?;
        fault(Stage::SetLen)?;
        file.set_len(bytes.len() as u64)?;
        fault(Stage::Sync)?;
        sync_file(file)
    };
    let synced = write().map_err(io)?;
    fault(Stage::ReadBack).map_err(io)?;
    if read_regular_file(target)? != bytes {
        return Err(io(io::Error::other(
            "the file does not hold what was written",
        )));
    }
    Ok(synced)
}

/// Sync the file that is at `target`; see [`sync_file`] for the answer.
fn sync_at(target: &Path) -> io::Result<bool> {
    // `fsync` takes a descriptor that only reads; the flush on Windows asks for write access.
    let file = fs::OpenOptions::new()
        .read(true)
        .write(cfg!(windows))
        .open(target)?;
    sync_file(&file)
}

/// Write the old bytes back after a save that failed while writing. Whether the file is proven to
/// hold them: a file that holds something else than this save's bytes is not touched.
fn put_back(target: &Path, old: &[u8], new: &[u8]) -> bool {
    let Ok(now) = read_regular_file(target) else {
        return false;
    };
    if now == old {
        return matches!(sync_at(target), Ok(true));
    }
    if now != new && !is_torn(&now, old, new) {
        return false;
    }
    open_writable(target, &now)
        .and_then(|mut file| store(&mut file, target, old))
        .is_ok_and(|synced| synced)
}

// ---- settling ----------------------------------------------------------------------------------

/// What settling found.
struct Settled {
    /// The database as it is to be opened.
    bytes: Vec<u8>,
    /// Why the file does not hold `bytes`: it had to be written and that failed.
    failed: Option<Error>,
}

fn settle(target: &Path, folder: &Path) -> Result<Settled> {
    remove_temporaries(folder);
    let mut current = read_regular_file(target)?;
    let here = path_key(target);
    // Newest first: it is the one that holds the most.
    for copy in list(folder).iter().rev() {
        let Some(held) = load(&copy.file) else {
            continue;
        };
        let (old, new) = (held.old(), held.new_bytes());
        let same_path = copy.path_key == here;
        let wanted = if current == new {
            if same_path && matches!(sync_at(target), Ok(true)) {
                let _ = fs::remove_file(&copy.file);
            }
            continue;
        } else if current == old {
            if !same_path {
                continue;
            }
            if copy.kind == Kind::Undo {
                if matches!(sync_at(target), Ok(true)) {
                    let _ = fs::remove_file(&copy.file);
                }
                continue;
            }
            new
        } else if is_torn(&current, old, new) && (same_path || is_telling(&current)) {
            match copy.kind {
                Kind::Redo => new,
                Kind::Undo => old,
            }
        } else {
            continue;
        };
        match open_writable(target, &current).and_then(|mut file| store(&mut file, target, wanted))
        {
            Ok(synced) => {
                if synced {
                    let _ = fs::remove_file(&copy.file);
                }
                current = wanted.to_vec();
            }
            Err(error) => {
                return Ok(Settled {
                    bytes: wanted.to_vec(),
                    failed: Some(error),
                });
            }
        }
    }
    Ok(Settled {
        bytes: current,
        failed: None,
    })
}

/// Finish or undo what a save of [`Vault::save_in_place`] left unfinished, and return the bytes
/// of the database to open. Call it before an unlock, inside the coordinated access to the file.
/// Needs no credentials. With nothing left in `folder` it only reads the file.
///
/// A file that has to be written and cannot be keeps its safety copy, and the bytes that it
/// should hold are returned, so that the database can still be opened.
pub fn settle_interrupted_save(
    file: impl AsRef<Path>,
    folder: impl AsRef<Path>,
) -> Result<Vec<u8>> {
    let target = real_path(file.as_ref())?;
    Ok(settle(&target, folder.as_ref())?.bytes)
}

/// Whether there is any safety copy in `folder`, for the shell to decide whether to take write
/// access for [`settle_interrupted_save`].
pub fn has_interrupted_saves(folder: impl AsRef<Path>) -> bool {
    !list(folder.as_ref()).is_empty()
}

// ---- saving ------------------------------------------------------------------------------------

impl Vault {
    fn root_key(&self) -> String {
        key_of(
            b"keedex safety root\0",
            self.db().root().id().uuid().as_bytes(),
        )
    }

    /// Whether a safety copy of this database at `file` is still there after the opening: the
    /// shell then runs [`Vault::save_in_place`] without an edit to take it in.
    pub fn has_own_interrupted_save(
        &self,
        file: impl AsRef<Path>,
        folder: impl AsRef<Path>,
    ) -> bool {
        let Ok(target) = real_path(file.as_ref()) else {
            return false;
        };
        let (here, root) = (path_key(&target), self.root_key());
        list(folder.as_ref())
            .iter()
            .any(|copy| copy.path_key == here && copy.root_key == root)
    }

    /// Merge the copies of this database that settling left, because the file is a state they
    /// do not know. The copies to delete once the file is known to hold what they hold.
    fn take_in_safety_copies(&mut self, folder: &Path, here: &str) -> Vec<PathBuf> {
        let root = self.root_key();
        let mut taken = Vec::new();
        for copy in list(folder) {
            if copy.path_key != here || copy.root_key != root {
                continue;
            }
            let Some(held) = load(&copy.file) else {
                continue;
            };
            // The new bytes of an `undo` copy hold a change that the user was told is not saved:
            // its old ones are merged instead.
            let bytes = match copy.kind {
                Kind::Redo => held.new_bytes(),
                Kind::Undo => held.old(),
            };
            let merged = kdbx::open_resolved_with_limits(bytes, &self.credentials, &self.options)
                .is_ok_and(|(db, _)| self.merge_copy(&db).is_ok());
            if merged {
                taken.push(copy.file);
            }
        }
        taken
    }

    /// Save into `file` by overwriting it, with an optional edit of one entry. The file is read,
    /// merged, edited and written within this call, so the edit is applied as only its changed
    /// fields on top of what another program wrote. The shell holds the coordinated access to the
    /// file round the call. `folder` is its safety folder (see the module documentation).
    /// `cancelled` is asked until the writing begins.
    ///
    /// **Call this on a [`Vault::fork`].** On an error the vault may hold the merge and the edit
    /// and must be dropped; the original is then as it was.
    ///
    /// Nothing is written on [`Error::EntryNotFound`], [`Error::DiskKeyChanged`],
    /// [`Error::DiskFile`], [`Error::NotTheSameDatabase`], [`Error::Cancelled`], or a database that
    /// cannot be written (KeePass 1). An error while writing puts the old bytes back.
    /// [`SaveOutcome::NothingToSave`]: the file holds all that was to be saved.
    pub fn save_in_place(
        &mut self,
        edit: Option<(EntryId, &EntryChanges)>,
        file: impl AsRef<Path>,
        folder: impl AsRef<Path>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<SaveOutcome> {
        let (target, folder) = (real_path(file.as_ref())?, folder.as_ref());
        let settled = settle(&target, folder)?;
        if let Some(error) = settled.failed {
            return Err(error);
        }
        let current = settled.bytes;
        self.merge_bytes(&current)?;
        let here = path_key(&target);
        let taken = self.take_in_safety_copies(folder, &here);
        if let Some((id, changes)) = edit {
            self.update_entry(id, changes.clone())?;
        }
        let remove_taken = || {
            for copy in &taken {
                let _ = fs::remove_file(copy);
            }
        };
        let Some(prepared) = self.prepare_save(Some(&current))? else {
            if !taken.is_empty()
                && read_regular_file(&target)? == current
                && matches!(sync_at(&target), Ok(true))
            {
                remove_taken();
            }
            return Ok(SaveOutcome::NothingToSave);
        };
        if cancelled() {
            return Err(Error::Cancelled);
        }

        let new = prepared.bytes();
        let mut handle = open_writable(&target, &current)?;
        let copy = write_copy(folder, (&here, &self.root_key()), &current, new)?;
        if cancelled() {
            // One that cannot be removed must not be finished later.
            if fs::remove_file(&copy).is_err() {
                let _ = fs::rename(&copy, copy.with_extension("undo"));
            }
            return Err(Error::Cancelled);
        }
        match store(&mut handle, &target, new) {
            Ok(synced) => {
                self.commit_saved(&prepared)?;
                if synced {
                    let _ = fs::remove_file(&copy);
                    remove_taken();
                }
                Ok(SaveOutcome::Saved)
            }
            Err(error) => {
                drop(handle);
                // Renamed first, so that a crash while putting back does not finish the save.
                let undo = copy.with_extension("undo");
                let copy = match fs::rename(&copy, &undo) {
                    Ok(()) => undo,
                    Err(_) => copy,
                };
                if put_back(&target, &current, new) {
                    let _ = fs::remove_file(&copy);
                }
                Err(error)
            }
        }
    }
}

#[cfg(test)]
#[path = "in_place_tests.rs"]
mod tests;
