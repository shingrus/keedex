//! The copy of a database that could not be saved where it belongs (the way out of the app with
//! unsaved changes and a file that cannot be written, or that another program changed).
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

/// Write the vault to a file of its own, beside the database or else in `fallback`. Returns where
/// it went. The vault's own safe save does the writing (it never replaces an existing file).
pub fn keep(vault: &mut Vault, fallback: Option<&Path>) -> Result<PathBuf, String> {
    let path = vault.path().map(Path::to_path_buf).ok_or("no file")?;
    let name = name_of(&path).ok_or("no file name")?;
    let beside = path.with_file_name(&name);
    let first = match vault.save_as(&beside) {
        Ok(_) => return Ok(beside),
        Err(error) => super::edit::plain_message(&error),
    };
    let Some(folder) = fallback else {
        return Err(first);
    };
    std::fs::create_dir_all(folder)
        .map_err(|e| format!("{first}; and {}: {e}", folder.display()))?;
    let there = folder.join(&name);
    match vault.save_as(&there) {
        Ok(_) => Ok(there),
        Err(error) => Err(format!(
            "{first}; and {}",
            super::edit::plain_message(&error)
        )),
    }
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
