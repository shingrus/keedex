//! The copy of a database that could not be saved where it belongs (the way out of the app with
//! unsaved changes and a file that cannot be written, or whose master key another program
//! changed; and "Save a copy…" for the latter while the app stays open).
//!
//! The copy is named `<stem>.recovered-<seconds>.kdbx` and is written next to the database; if
//! that folder cannot be written, into `recovered/` under the app's own settings folder (the one
//! `recent` uses). A name that is taken (a second copy in the same second) gets `-2`, `-3`, …
//! after the seconds: a copy never replaces a copy, and a taken name is not a reason to go to the
//! other folder. When a database is opened the worker looks for such copies by name, and the
//! shell says so, so that a person finds out that there is something to look at. Nothing here
//! ever deletes a file.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use vault::Vault;

const MARK: &str = ".recovered-";

/// A copy that was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovered {
    /// The file's name.
    pub name: String,
    /// It is next to the database (and not in the app's own folder).
    pub beside: bool,
}

/// The app's own folder for copies that could not be put next to their database. Not used by
/// the unit tests, which name a folder of their own (see `Session::with_recovery_folder`).
#[cfg_attr(test, allow(dead_code))]
pub fn app_folder() -> Option<PathBuf> {
    crate::recent::config_dir().map(|dir| dir.join("recovered"))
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
        Ok((path, name)) => return Ok((path, Recovered { name, beside: true })),
        Err(why) => why,
    };
    let Some(folder) = fallback else {
        return Err(first);
    };
    std::fs::create_dir_all(folder)
        .map_err(|e| format!("{first}; and {}: {e}", folder.display()))?;
    match place_in(folder, &stem, seconds, &mut write) {
        Ok((path, name)) => Ok((
            path,
            Recovered {
                name,
                beside: false,
            },
        )),
        Err(why) => Err(format!("{first}; and {why}")),
    }
}

/// Write the vault to a file of its own, beside the database or else in `fallback`. Returns where
/// it went. The vault's own safe save does the writing (it never replaces an existing file), and
/// the vault's path is the copy's afterwards: this is for the way out, where the vault is dropped.
pub fn keep(vault: &mut Vault, fallback: Option<&Path>) -> Result<PathBuf, String> {
    let path = vault.path().map(Path::to_path_buf).ok_or("no file")?;
    place(&path, fallback, |to| {
        vault.save_as(to).map(drop).map_err(|e| match e {
            vault::Error::FileExists => Refused::Exists,
            e => Refused::Other(super::edit::plain_message(&e)),
        })
    })
    .map(|(path, _)| path)
}

/// Keep what is unsaved in a copy of its own, and leave the vault as it is (still open, still
/// unsaved, still the database's own file). The bytes are the vault's own verified ones (the same
/// that a save would write), put in a new file that only the owner can read.
pub fn keep_copy(vault: &mut Vault, fallback: Option<&Path>) -> Result<Recovered, String> {
    let path = vault.path().map(Path::to_path_buf).ok_or("no file")?;
    let prepared = vault
        .prepare_save_overwriting()
        .map_err(|e| super::edit::plain_message(&e))?
        .ok_or("There is nothing unsaved to keep.")?;
    place(&path, fallback, |to| {
        write_new(to, prepared.bytes()).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Refused::Exists
            } else {
                Refused::Other(format!("Cannot write {}: {}", to.display(), e.kind()))
            }
        })
    })
    .map(|(_, recovered)| recovered)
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

/// The copies of this database that exist, oldest first: by name only, in the database's folder
/// and in `fallback`.
pub fn find(database: &Path, fallback: Option<&Path>) -> Vec<Recovered> {
    let Some(stem) = database
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
    else {
        return Vec::new();
    };
    let prefix = format!("{stem}{MARK}");
    let mut found: Vec<((u64, u32), Recovered)> = Vec::new();
    let mut look = |folder: Option<&Path>, beside: bool| {
        let Some(entries) = folder.and_then(|f| std::fs::read_dir(f).ok()) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(rest) = name.strip_prefix(&prefix) else {
                continue;
            };
            let Some(digits) = rest.strip_suffix(".kdbx") else {
                continue;
            };
            // `<seconds>`, or `<seconds>-<n>` for the n-th copy made in that second.
            let (seconds, n) = match digits.split_once('-') {
                Some((seconds, n)) => (seconds, n.parse::<u32>().ok()),
                None => (digits, Some(1)),
            };
            if let (Ok(when), Some(n)) = (seconds.parse::<u64>(), n) {
                found.push(((when, n), Recovered { name, beside }));
            }
        }
    };
    look(database.parent(), true);
    look(fallback, false);
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
    found.into_iter().map(|(_, r)| r).collect()
}
