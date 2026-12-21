//! The copy of a database that could not be saved where it belongs (the way out of the app with
//! unsaved changes and a file that cannot be written, or whose master key another program
//! changed; and "Save a copy…" for the latter while the app stays open).
//!
//! The copy is named `<stem>.recovered-<seconds>.kdbx` and is written next to the database; if
//! that folder cannot be written, into `recovered/` under the app's own settings folder (the one
//! `recent` uses). When a database is opened the worker looks for such copies by name, and the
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

/// The app's own folder for copies that could not be put next to their database.
pub fn app_folder() -> Option<PathBuf> {
    crate::recent::config_dir().map(|dir| dir.join("recovered"))
}

fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn name_of(path: &Path) -> Option<String> {
    let stem = path.file_stem()?.to_string_lossy().into_owned();
    Some(format!("{stem}{MARK}{}.kdbx", seconds()))
}

/// Where a copy goes: next to the database, or else in `fallback`. `write` makes the file at the
/// path it is given and must not replace an existing one. Returns what was written, and where.
fn place(
    database: &Path,
    fallback: Option<&Path>,
    mut write: impl FnMut(&Path) -> Result<(), String>,
) -> Result<(PathBuf, Recovered), String> {
    let name = name_of(database).ok_or("no file name")?;
    let beside = database.with_file_name(&name);
    let first = match write(&beside) {
        Ok(()) => return Ok((beside, Recovered { name, beside: true })),
        Err(why) => why,
    };
    let Some(folder) = fallback else {
        return Err(first);
    };
    std::fs::create_dir_all(folder)
        .map_err(|e| format!("{first}; and {}: {e}", folder.display()))?;
    let there = folder.join(&name);
    match write(&there) {
        Ok(()) => Ok((
            there,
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
        vault
            .save_as(to)
            .map(drop)
            .map_err(|e| super::edit::plain_message(&e))
    })
    .map(|(path, _)| path)
}

/// Keep what is unsaved in a copy, and leave the vault as it is (still open, still unsaved, still
/// the database's own file). The bytes are the vault's own verified ones (the same that a save
/// would write), put in a new file that only the owner can read.
pub fn keep_copy(vault: &mut Vault, fallback: Option<&Path>) -> Result<Recovered, String> {
    let path = vault.path().map(Path::to_path_buf).ok_or("no file")?;
    let prepared = vault
        .prepare_save_overwriting()
        .map_err(|e| super::edit::plain_message(&e))?
        .ok_or("There is nothing unsaved to keep.")?;
    place(&path, fallback, |to| {
        write_new(to, prepared.bytes())
            .map_err(|e| format!("Cannot write {}: {}", to.display(), e.kind()))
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
    }
    written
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
    let mut found: Vec<(u64, Recovered)> = Vec::new();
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
            if let Ok(when) = digits.parse::<u64>() {
                found.push((when, Recovered { name, beside }));
            }
        }
    };
    look(database.parent(), true);
    look(fallback, false);
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
    found.into_iter().map(|(_, r)| r).collect()
}
