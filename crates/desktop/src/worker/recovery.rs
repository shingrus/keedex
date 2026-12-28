//! "Save a copy…": what is unsaved and cannot be saved where it belongs, because another program
//! changed the master key of the file, is kept in a file of its own that the person is told
//! about, while the app stays open. (The way out of the app and the automatic lock keep their
//! copy in Keedex's own folder instead, and say nothing: see `Vault::keep_waiting_copy`. Not for
//! a changed master key, which no next unlock could open: they keep nothing then.)
//!
//! The copy is named `<stem>.recovered-<seconds>.kdbx` and is written next to the database; if
//! that folder cannot be written, into `recovered/` under Keedex's own folder. A name that is
//! taken (a second copy in the same second) gets `-2`, `-3`, … after the seconds: a copy never
//! replaces a copy, and a taken name is not a reason to go to the other folder. Nothing here ever
//! deletes a file.
//!
//! The sandboxed Mac app cannot write next to the database, so there the person picks the path in
//! the system's Save panel. The copy goes to exactly that path, or nowhere: a file that is there is
//! not replaced, and no other name or folder is tried.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use vault::Vault;

const MARK: &str = ".recovered-";

/// A copy that was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovered {
    /// The file's name.
    pub name: String,
    /// Where it is.
    pub place: Place,
}

/// The folder a copy is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// The database's folder.
    Beside,
    /// Keedex's own folder.
    Own,
    /// Another folder, that the person picked. Holds the copy's path.
    Picked(PathBuf),
}

/// Where a copy goes that cannot be next to its database, in Keedex's own folder `own`.
pub fn folder_in(own: &Path) -> PathBuf {
    own.join("recovered")
}

fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Why a copy could not be written to the path it was given.
enum Refused {
    /// A file of that name is there already: the next name is tried.
    Exists,
    Other(String),
}

/// How many names (`-2` … ) are tried in one folder before it is given up.
const NAMES: u32 = 99;

/// `<stem>.recovered-<seconds>.kdbx`, or `…-<seconds>-<n>.kdbx` for the n-th copy of a second.
fn name_for(stem: &str, seconds: u64, n: u32) -> String {
    if n <= 1 {
        format!("{stem}{MARK}{seconds}.kdbx")
    } else {
        format!("{stem}{MARK}{seconds}-{n}.kdbx")
    }
}

/// The name that a first copy of `database` made now has: what the Save panel is filled with.
pub fn first_name(database: &Path) -> Option<String> {
    let stem = database.file_stem()?.to_string_lossy();
    Some(name_for(&stem, seconds(), 1))
}

/// Write a copy into `folder` under the first free name. `write` makes the file at the path it is
/// given and must not replace an existing one.
fn place_in(
    folder: &Path,
    stem: &str,
    seconds: u64,
    write: &mut impl FnMut(&Path) -> Result<(), Refused>,
) -> Result<(PathBuf, String), String> {
    for n in 1..=NAMES {
        let name = name_for(stem, seconds, n);
        let path = folder.join(&name);
        // A name that is taken (a file, or a link) is never written over.
        if path.symlink_metadata().is_ok() {
            continue;
        }
        match write(&path) {
            Ok(()) => return Ok((path, name)),
            Err(Refused::Exists) => {}
            Err(Refused::Other(why)) => return Err(why),
        }
    }
    Err(format!("There are too many copies in {}", folder.display()))
}

/// Where a copy goes: next to the database, or else in `fallback`. Returns what was written, and
/// where.
fn place(
    database: &Path,
    fallback: Option<&Path>,
    mut write: impl FnMut(&Path) -> Result<(), Refused>,
) -> Result<(PathBuf, Recovered), String> {
    let stem = database
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .ok_or("no file name")?;
    let seconds = seconds();
    let beside = database
        .parent()
        .map_or_else(PathBuf::new, Path::to_path_buf);
    let first = match place_in(&beside, &stem, seconds, &mut write) {
        Ok((path, name)) => {
            let place = Place::Beside;
            return Ok((path, Recovered { name, place }));
        }
        Err(why) => why,
    };
    let Some(folder) = fallback else {
        return Err(first);
    };
    std::fs::create_dir_all(folder)
        .map_err(|e| format!("{first}; and {}: {e}", folder.display()))?;
    match place_in(folder, &stem, seconds, &mut write) {
        Ok((path, name)) => {
            let place = Place::Own;
            Ok((path, Recovered { name, place }))
        }
        Err(why) => Err(format!("{first}; and {why}")),
    }
}

/// Keep what is unsaved in a copy of its own, and leave the vault as it is (still open, still
/// unsaved, still the database's own file). The bytes are the vault's own verified ones (the same
/// that a save would write), put in a new file that only the owner can read. With `to`, the copy
/// is that file; else its name and folder are chosen here, with `fallback` for a database whose
/// folder cannot be written.
pub fn keep_copy(
    vault: &mut Vault,
    fallback: Option<&Path>,
    to: Option<&Path>,
) -> Result<Recovered, String> {
    let path = vault.path().map(Path::to_path_buf).ok_or("no file")?;
    let prepared = vault
        .prepare_save_overwriting()
        .map_err(|e| super::edit::plain_message(&e))?
        .ok_or("There is nothing unsaved to keep.")?;
    let write = |to: &Path| {
        write_new(to, prepared.bytes()).map_err(|e| {
            let why = format!("Cannot write {}: {}", to.display(), e.kind());
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                (Refused::Exists, why)
            } else {
                (Refused::Other(why.clone()), why)
            }
        })
    };
    let Some(to) = to else {
        return place(&path, fallback, |to| {
            write(to).map_err(|(refused, _)| refused)
        })
        .map(|(_, recovered)| recovered);
    };
    // A picked path is never written over, so it cannot be the database itself either.
    let name = to
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .ok_or("no file name")?;
    write(to).map_err(|(_, why)| why)?;
    let place = if to.parent() == path.parent() {
        Place::Beside
    } else if to.parent() == fallback {
        Place::Own
    } else {
        Place::Picked(to.to_path_buf())
    };
    Ok(Recovered { name, place })
}

/// Make a file that does not exist yet, readable by the owner only, and put `bytes` in it. A file
/// that could not be written whole is removed again.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    if written.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
        return written;
    }
    // The name is on disk as well as the bytes: a power cut right after does not lose the copy.
    // Where a folder cannot be synced that way, the copy is still there.
    #[cfg(unix)]
    if let Some(folder) = path.parent() {
        let folder = if folder.as_os_str().is_empty() {
            Path::new(".")
        } else {
            folder
        };
        if let Ok(dir) = std::fs::File::open(folder) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_name_of_a_copy_has_the_stem_and_the_time() {
        let name = first_name(Path::new("/some/where/Work.kdbx")).unwrap();
        let seconds = name
            .strip_prefix("Work.recovered-")
            .and_then(|rest| rest.strip_suffix(".kdbx"))
            .unwrap_or_else(|| panic!("{name}"));
        assert!(
            !seconds.is_empty() && seconds.bytes().all(|b| b.is_ascii_digit()),
            "{name}"
        );
        assert_eq!(first_name(Path::new("/")), None);
        assert_eq!(first_name(Path::new("")), None);
    }
}
