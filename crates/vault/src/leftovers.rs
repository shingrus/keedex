//! What earlier saves and earlier versions of Keedex left behind. A save that wrote the file
//! removes it, under its lock, silently and as far as it can: a failure here is no failure of
//! the save. Only regular files with exactly the names that Keedex gives are touched.
//!
//! * Beside the database, the lock files of versions up to 0.0.8 for this name (`.<name>.lock`,
//!   `.keedex-<hash of the name>.lock`): only when empty and not held by anybody (another program
//!   may use the name).
//! * Beside the database, temporary files older than a day: this database's own
//!   (`.keedex-<hash of the name>-<random>.tmp`) and the ones of versions up to 0.0.8, whose
//!   names say no database (`.keedex-<random>.tmp`, `.keedex-<random>.bak.tmp`). Those of another
//!   database, and `<name>.bak`, are never touched.
//! * In the own folder, half-written waiting copies older than a day.
//!
//! A save that is so slow that its temporary file is removed by another one fails at the rename,
//! with the old file intact.

use std::ffi::OsString;
use std::fs::{self, File};
use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::save::{is_same_file_as_name, name_hash, try_lock_file};

/// The longest file name the filesystems we run on accept, in bytes.
const NAME_MAX: usize = 255;

/// How old a temporary file has to be to be taken for left over.
const LEFTOVER_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Remove what was left beside `target`, which has just been written, and in the own folder.
pub(crate) fn remove(target: &Path, own_folder: Option<&Path>) {
    remove_old_locks(target);
    // The age is told by two clocks: this computer's, and the one that dated the file just
    // written (a file server's may differ).
    let Ok(written) = fs::metadata(target).and_then(|m| m.modified()) else {
        return;
    };
    let clocks = [SystemTime::now(), written];
    let hash = name_hash(target);
    if let Some(folder) = target.parent() {
        remove_old(folder, clocks, |name| is_temporary(name, &hash));
    }
    if let Some(own) = own_folder {
        remove_old(
            &own.join(crate::waiting::FOLDER),
            clocks,
            crate::waiting::is_temporary,
        );
    }
}

fn remove_old_locks(target: &Path) {
    let Some(name) = target.file_name() else {
        return;
    };
    let mut short = OsString::from(".");
    short.push(name);
    short.push(".lock");
    if short.len() <= NAME_MAX {
        remove_old_lock(&target.with_file_name(short));
    }
    let long = format!(".keedex-{}.lock", name_hash(target));
    remove_old_lock(&target.with_file_name(long));
}

/// Remove the lock file at `path` if it is an empty regular file that nobody holds.
fn remove_old_lock(path: &Path) {
    let empty_file = |m: &fs::Metadata| m.is_file() && m.len() == 0;
    if !fs::symlink_metadata(path).is_ok_and(|m| empty_file(&m)) {
        return;
    }
    let Ok(file) = File::options()
        .read(true)
        .write(true)
        .open(path)
        .or_else(|_| File::open(path))
    else {
        return;
    };
    if is_same_file_as_name(&file, path)
        && file.metadata().is_ok_and(|m| empty_file(&m))
        && try_lock_file(&file).is_ok()
    {
        // While the lock is held.
        let _ = fs::remove_file(path);
    }
}

/// Remove the files of `folder` whose name `wanted` takes and that are old.
fn remove_old(folder: &Path, clocks: [SystemTime; 2], wanted: impl Fn(&str) -> bool) {
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.file_name().to_str().is_some_and(&wanted) {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.is_file()
            && metadata
                .modified()
                .is_ok_and(|modified| is_old(modified, clocks))
        {
            let _ = fs::remove_file(path);
        }
    }
}

/// Old by every one of the clocks. A time in the future is not old.
fn is_old(modified: SystemTime, clocks: [SystemTime; 2]) -> bool {
    clocks.iter().all(|now| {
        now.duration_since(modified)
            .is_ok_and(|age| age > LEFTOVER_AGE)
    })
}

/// Exactly `len` lower-case hex digits.
pub(crate) fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A temporary file name that may be removed beside the database whose name hashes to `hash`.
fn is_temporary(name: &str, hash: &str) -> bool {
    let Some(rest) = name.strip_prefix(".keedex-") else {
        return false;
    };
    if let Some(random) = rest.strip_suffix(".bak.tmp") {
        return is_hex(random, 16);
    }
    let Some(rest) = rest.strip_suffix(".tmp") else {
        return false;
    };
    match rest.split_once('-') {
        Some((of, random)) => of == hash && is_hex(random, 16),
        None => is_hex(rest, 16),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_exact_temporary_names_are_taken() {
        let hash = "0123456789abcdef";
        let random = "fedcba9876543210";
        for name in [
            format!(".keedex-{hash}-{random}.tmp"),
            format!(".keedex-{random}.tmp"),
            format!(".keedex-{random}.bak.tmp"),
        ] {
            assert!(is_temporary(&name, hash), "{name}");
        }
        for name in [
            format!(".keedex-{random}-{random}.tmp"),
            format!(".keedex-{hash}-{random}.bak.tmp"),
            format!(".keedex-{hash}-{random}.tmp.kdbx"),
            format!(".keedex-{hash}-{random}"),
            format!(".keedex-{hash}-0123.tmp"),
            format!(".keedex-{}.tmp", random.to_uppercase()),
            format!(".keedex-{random}0.tmp"),
            format!("keedex-{random}.tmp"),
            format!(".keedex-{random}.lock"),
            "passwords.kdbx.bak".to_string(),
        ] {
            assert!(!is_temporary(&name, hash), "{name}");
        }
    }

    #[test]
    fn old_is_old_by_both_clocks() {
        let now = SystemTime::now();
        let hours = |n: u64| Duration::from_secs(n * 3600);
        assert!(is_old(now - hours(25), [now, now]));
        assert!(!is_old(now - hours(23), [now, now]));
        assert!(!is_old(now - hours(25), [now, now - hours(2)]));
        assert!(!is_old(now - hours(25), [now - hours(2), now]));
        assert!(!is_old(now + hours(48), [now, now]));
    }
}
