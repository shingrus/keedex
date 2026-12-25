//! Safe saving: atomic write, backup, changed-file detection, save as, credentials.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use common::*;
use vault::{Credentials, Error, Filter, OpenOptions, SaveOptions, SaveOutcome, Vault};

// ---- helpers -------------------------------------------------------------------------------

/// A directory under the system temp directory, removed (whatever its permissions) on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "keedex-save-{tag}-{}-{}-{nanos}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Names of everything in the directory except the lock files, sorted.
    fn names(&self) -> Vec<String> {
        self.all_names()
            .into_iter()
            .filter(|n| !n.ends_with(".lock"))
            .collect()
    }

    /// Names of the lock files in the directory, sorted.
    fn locks(&self) -> Vec<String> {
        self.all_names()
            .into_iter()
            .filter(|n| n.ends_with(".lock"))
            .collect()
    }

    fn all_names(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

const CHEAP: &str = "keepass2/gokeepasslib-kdbx41";

fn sample_path(name: &str) -> PathBuf {
    samples().join(format!("{name}.kdbx"))
}

/// A copy of a sample in `dir`, as `name`.
fn copy_sample(sample: &Path, dir: &TempDir, name: &str) -> PathBuf {
    let path = dir.join(name);
    fs::copy(sample, &path).unwrap();
    path
}

/// A cheap sample copied to `dir/passwords.kdbx`, with its credentials.
/// The vault refuses a changed file (`Error::FileChanged`) instead of merging it: what these
/// tests of the refusal run with. Merging has its own tests (`merge.rs`, `merge_model.rs`).
fn strict(vault: &mut Vault) {
    let options = vault.save_options().clone().with_merge(false);
    vault.set_save_options(options);
}

fn cheap_copy(dir: &TempDir) -> (PathBuf, Credentials) {
    let sample = sample_path(CHEAP);
    (
        copy_sample(&sample, dir, "passwords.kdbx"),
        credentials(&sample),
    )
}

/// A path whose directory has its symbolic links resolved (`/var` is `/private/var` on macOS);
/// the file itself need not exist.
fn resolved(path: &Path) -> PathBuf {
    path.parent()
        .unwrap()
        .canonicalize()
        .unwrap()
        .join(path.file_name().unwrap())
}

/// Everything the read API shows, to compare a vault with its reopened self.
fn snapshot(vault: &Vault) -> (vault::GroupTree, Vec<vault::EntryView>) {
    let mut views: Vec<_> = vault
        .entries(Filter::All)
        .iter()
        .map(|e| vault.entry(e.id).unwrap())
        .collect();
    views.sort_by_key(|v| v.summary.id.to_string());
    (vault.groups(), views)
}

/// Root can write into a read-only directory, which these tests rely on being impossible.
fn is_root() -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("probe");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        fs::write(dir.join("x"), b"x").is_ok()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

// ---- round trips ---------------------------------------------------------------------------

#[test]
fn every_sample_saves_and_reopens_with_the_same_data() {
    let dir = TempDir::new("samples");
    let all = all_samples();
    assert!(all.len() >= 20);
    let root = samples();
    for sample in all {
        let label = sample.strip_prefix(&root).unwrap().display().to_string();
        let credentials = credentials(&sample);
        let original = fs::read(&sample).unwrap();
        let path = copy_sample(&sample, &dir, "db.kdbx");

        let mut vault = Vault::open(&path, &credentials).unwrap_or_else(|e| panic!("{label}: {e}"));
        let before = snapshot(&vault);
        // An edit, so that there is something to save.
        let id = vault.add_simple("Saved by the save test", "user", "pw-123456");
        assert!(vault.is_dirty(), "{label}");
        assert_eq!(vault.save().unwrap(), SaveOutcome::Saved, "{label}");
        assert!(!vault.is_dirty(), "{label}");
        assert_eq!(vault.save().unwrap(), SaveOutcome::NothingToSave, "{label}");

        let reopened = Vault::open(&path, &credentials).unwrap_or_else(|e| panic!("{label}: {e}"));
        let (groups, mut entries) = snapshot(&reopened);
        let added = entries.iter().position(|v| v.summary.id == id).unwrap();
        let added = entries.remove(added);
        assert_eq!(added.summary.title, "Saved by the save test", "{label}");
        assert_eq!(groups.root.name, before.0.root.name, "{label}");
        assert_eq!(entries.len(), before.1.len(), "{label}");
        for (old, new) in before.1.iter().zip(&entries) {
            assert_eq!(old, new, "{label}: entry {}", old.summary.title);
        }

        // The backup is the sample as it was, byte for byte; KDBX 3 files are upgraded.
        let backup = dir.join("db.kdbx.bak");
        assert_eq!(fs::read(&backup).unwrap(), original, "{label}");
        let saved = fs::read(&path).unwrap();
        assert!(!is_kdbx3(&saved), "{label}: saved as KDBX 3");
        fs::remove_file(&backup).unwrap();
        assert_eq!(dir.names(), ["db.kdbx"], "{label}");
    }
}

#[test]
fn nothing_to_save_leaves_the_file_alone() {
    let dir = TempDir::new("nothing");
    let (path, credentials) = cheap_copy(&dir);
    let original = fs::read(&path).unwrap();
    let mut vault = Vault::open(&path, &credentials).unwrap();
    assert_eq!(vault.save().unwrap(), SaveOutcome::NothingToSave);
    assert_eq!(
        vault.save_overwriting().unwrap(),
        SaveOutcome::NothingToSave
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(dir.names(), ["passwords.kdbx"]);
}

#[test]
fn a_changed_file_is_not_nothing_to_save_even_without_unsaved_changes() {
    let dir = TempDir::new("nothing-changed");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    strict(&mut vault);
    let mut other = Vault::open(&path, &credentials).unwrap();
    other.add_simple("Foreign", "u", "p");
    other.save().unwrap();
    assert!(!vault.is_dirty());
    assert!(matches!(vault.save(), Err(Error::FileChanged)));
}

// ---- backup --------------------------------------------------------------------------------

#[test]
fn the_backup_holds_what_somebody_else_wrote_and_our_own_saves_leave_it_alone() {
    let dir = TempDir::new("backup");
    let (path, credentials) = cheap_copy(&dir);
    let bak = dir.join("passwords.kdbx.bak");
    let v0 = fs::read(&path).unwrap();

    let mut vault = Vault::open(&path, &credentials).unwrap();
    assert!(vault.save_options().backup);
    // Where it would be: next to the real file (the directory with its symlinks resolved).
    assert_eq!(
        vault.backup_path(),
        Some(resolved(&bak)),
        "where it would be"
    );
    assert!(!bak.exists());
    vault.add_simple("one", "u", "p");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    let v1 = fs::read(&path).unwrap();
    assert_ne!(v0, v1);
    assert_eq!(
        fs::read(&bak).unwrap(),
        v0,
        "the file from before the session"
    );

    // Our own consecutive saves do not rotate it.
    for round in 0..3 {
        vault.add_simple(&format!("more {round}"), "u", "p");
        assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
        assert_ne!(fs::read(&path).unwrap(), v1);
        assert_eq!(fs::read(&bak).unwrap(), v0, "round {round}");
    }
    assert_eq!(dir.names(), ["passwords.kdbx", "passwords.kdbx.bak"]);
}

#[test]
fn a_new_session_backs_up_what_the_previous_session_wrote() {
    let dir = TempDir::new("backup-sessions");
    let (path, credentials) = cheap_copy(&dir);
    let bak = dir.join("passwords.kdbx.bak");

    let mut first = Vault::open(&path, &credentials).unwrap();
    first.add_simple("session one", "u", "p");
    first.save().unwrap();
    first.add_simple("session one again", "u", "p");
    first.save().unwrap();
    let end_of_session_one = fs::read(&path).unwrap();
    drop(first);

    let mut second = Vault::open(&path, &credentials).unwrap();
    second.add_simple("session two", "u", "p");
    second.save().unwrap();
    assert_eq!(fs::read(&bak).unwrap(), end_of_session_one);
    second.add_simple("session two again", "u", "p");
    second.save().unwrap();
    assert_eq!(fs::read(&bak).unwrap(), end_of_session_one);
}

#[test]
fn an_overwritten_foreign_version_stays_in_the_backup_through_later_saves() {
    let dir = TempDir::new("backup-foreign");
    let (path, credentials) = cheap_copy(&dir);
    let bak = dir.join("passwords.kdbx.bak");

    let mut ours = Vault::open(&path, &credentials).unwrap();
    let mut theirs = Vault::open(&path, &credentials).unwrap();
    theirs.add_simple("theirs", "u", "p");
    theirs.save().unwrap();
    let foreign = fs::read(&path).unwrap();

    ours.add_simple("ours", "u", "p");
    assert_eq!(ours.save_overwriting().unwrap(), SaveOutcome::Saved);
    assert_eq!(fs::read(&bak).unwrap(), foreign);
    // The very next ordinary saves must not replace it.
    for round in 0..2 {
        ours.add_simple(&format!("later {round}"), "u", "p");
        assert_eq!(ours.save().unwrap(), SaveOutcome::Saved);
        assert_eq!(fs::read(&bak).unwrap(), foreign, "round {round}");
    }
}

#[test]
fn backup_can_be_switched_off() {
    let dir = TempDir::new("nobackup");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    vault.set_save_options(SaveOptions::default().with_backup(false));
    assert!(!vault.save_options().backup);
    vault.add_simple("one", "u", "p");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    assert_eq!(dir.names(), ["passwords.kdbx"]);

    // Switched on again, the file is the vault's own: still no backup of its own writes.
    vault.set_save_options(SaveOptions::default());
    vault.add_simple("two", "u", "p");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    assert_eq!(dir.names(), ["passwords.kdbx"]);

    // But a foreign version that is replaced is backed up.
    let mut theirs = Vault::open(&path, &credentials).unwrap();
    theirs.add_simple("theirs", "u", "p");
    theirs.save().unwrap();
    let foreign = fs::read(&path).unwrap();
    vault.add_simple("three", "u", "p");
    assert_eq!(vault.save_overwriting().unwrap(), SaveOutcome::Saved);
    assert_eq!(fs::read(dir.join("passwords.kdbx.bak")).unwrap(), foreign);
}

#[test]
fn the_backup_can_be_found_and_removed() {
    let dir = TempDir::new("remove-backup");
    let (path, credentials) = cheap_copy(&dir);
    let bak = dir.join("passwords.kdbx.bak");
    let mut vault = Vault::open(&path, &credentials).unwrap();
    assert_eq!(vault.backup_path(), Some(resolved(&bak)));
    assert!(!vault.remove_backup().unwrap(), "there is none yet");
    vault.add_simple("one", "u", "p");
    vault.save().unwrap();
    assert!(bak.exists());
    assert!(vault.remove_backup().unwrap());
    assert!(!bak.exists());
    assert!(!vault.remove_backup().unwrap());
    assert!(!vault.is_dirty(), "removing the backup is not a change");
    // And it does not come back with the next ordinary save.
    vault.add_simple("two", "u", "p");
    vault.save().unwrap();
    assert!(!bak.exists());
    assert_eq!(dir.names(), ["passwords.kdbx"]);

    // A vault without a file has neither.
    let mut created = Vault::create(&Credentials::password("x"), "N").unwrap();
    assert_eq!(created.backup_path(), None);
    assert!(matches!(created.remove_backup(), Err(Error::NoPath)));
}

#[test]
fn the_backup_of_a_symlinked_file_is_next_to_the_real_file() {
    #[cfg(unix)]
    {
        let dir = TempDir::new("backup-path-link");
        fs::create_dir(dir.join("real")).unwrap();
        let sample = sample_path(CHEAP);
        let credentials = credentials(&sample);
        copy_sample(&sample, &dir, "real/passwords.kdbx");
        let link = dir.join("link.kdbx");
        std::os::unix::fs::symlink("real/passwords.kdbx", &link).unwrap();
        let vault = Vault::open(&link, &credentials).unwrap();
        assert_eq!(
            vault.backup_path().unwrap(),
            dir.path()
                .canonicalize()
                .unwrap()
                .join("real/passwords.kdbx.bak")
        );
    }
}

#[test]
fn a_backup_that_cannot_be_made_stops_the_save_before_anything_changes() {
    // The backup name is taken by a directory that is not empty. That is known before the new
    // file goes in, so the save stops with the original and the folder intact.
    let dir = TempDir::new("bak-is-dir-first");
    let (path, credentials) = cheap_copy(&dir);
    let original = fs::read(&path).unwrap();
    let bak = dir.join("passwords.kdbx.bak");
    fs::create_dir(&bak).unwrap();
    fs::write(bak.join("keep"), b"x").unwrap();

    let mut vault = Vault::open(&path, &credentials).unwrap();
    vault.add_simple("x", "u", "p");
    assert!(
        matches!(vault.save(), Err(Error::Io { path, .. }) if path.ends_with("passwords.kdbx.bak"))
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(dir.names(), ["passwords.kdbx", "passwords.kdbx.bak"]);
    assert_eq!(fs::read(bak.join("keep")).unwrap(), b"x");
    assert!(vault.is_dirty());

    // Without a backup the same save works.
    vault.set_save_options(SaveOptions::default().with_backup(false));
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
}

#[test]
fn the_first_save_of_a_new_file_has_nothing_to_back_up() {
    let dir = TempDir::new("firstsave");
    let credentials = Credentials::password("first-save");
    let mut vault = Vault::create(&credentials, "New").unwrap();
    let path = dir.join("new.kdbx");
    assert_eq!(vault.save_as(&path).unwrap(), SaveOutcome::Saved);
    assert_eq!(dir.names(), ["new.kdbx"]);
    assert_eq!(vault.path(), Some(path.as_path()));
    assert!(!vault.is_dirty());
    Vault::open(&path, &credentials).unwrap();
}

// ---- no temporary files --------------------------------------------------------------------

#[test]
fn a_directory_that_cannot_be_written_is_an_io_error_and_changes_nothing() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if is_root() {
            eprintln!("skipped: running as root");
            return;
        }
        let dir = TempDir::new("readonly-dir");
        let (path, credentials) = cheap_copy(&dir);
        let original = fs::read(&path).unwrap();
        let mut vault = Vault::open(&path, &credentials).unwrap();
        // Make the lock file exist, so that the failure is the temporary file's.
        vault.add_simple("first", "u", "p");
        vault.save().unwrap();
        let after_first = fs::read(&path).unwrap();
        let bak = fs::read(dir.join("passwords.kdbx.bak")).unwrap();
        assert_eq!(bak, original);
        vault.add_simple("lost?", "u", "p");

        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        let result = vault.save();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();

        match result {
            Err(Error::Io { path: failed, .. }) => {
                assert!(failed.starts_with(dir.path().canonicalize().unwrap()))
            }
            other => panic!("expected Io, got {other:?}"),
        }
        assert_eq!(fs::read(&path).unwrap(), after_first);
        assert_eq!(fs::read(dir.join("passwords.kdbx.bak")).unwrap(), bak);
        assert_eq!(dir.names(), ["passwords.kdbx", "passwords.kdbx.bak"]);
        // The vault still holds the change, and saves once the directory is writable again.
        assert!(vault.is_dirty());
        assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
        let reopened = Vault::open(&path, &credentials).unwrap();
        assert!(
            reopened
                .entries(Filter::All)
                .iter()
                .any(|e| e.title == "lost?")
        );
    }
}

#[test]
fn a_directory_that_cannot_even_hold_the_lock_file_is_an_io_error() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if is_root() {
            eprintln!("skipped: running as root");
            return;
        }
        let dir = TempDir::new("readonly-dir-nolock");
        let (path, credentials) = cheap_copy(&dir);
        let original = fs::read(&path).unwrap();
        let mut vault = Vault::open(&path, &credentials).unwrap();
        vault.add_simple("x", "u", "p");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        let result = vault.save();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(result, Err(Error::Io { .. })), "{result:?}");
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(dir.all_names(), ["passwords.kdbx"]);
        assert!(vault.is_dirty());
    }
}

#[test]
fn a_directory_in_the_way_is_an_error_and_not_replaced() {
    let dir = TempDir::new("is-dir");
    let credentials = Credentials::password("x");
    let mut vault = Vault::create(&credentials, "N").unwrap();
    let target = dir.join("folder");
    fs::create_dir(&target).unwrap();
    assert!(matches!(
        vault.save_as_overwriting(&target),
        Err(Error::Io { .. })
    ));
    assert!(target.is_dir());
    assert_eq!(dir.names(), ["folder"]);
    assert_eq!(vault.path(), None);
}

#[test]
fn a_missing_directory_is_an_io_error() {
    let dir = TempDir::new("no-dir");
    let mut vault = Vault::create(&Credentials::password("x"), "N").unwrap();
    let target = dir.join("missing").join("db.kdbx");
    assert!(matches!(vault.save_as(&target), Err(Error::Io { .. })));
    assert_eq!(dir.names(), Vec::<String>::new());
    assert_eq!(vault.path(), None);
    assert!(vault.is_dirty());
}

// ---- verification --------------------------------------------------------------------------

#[test]
fn a_database_that_would_not_open_again_is_not_written() {
    let dir = TempDir::new("verify");
    let sample = sample_path("keepassxc/cli-basic");
    let credentials = credentials(&sample);
    let path = copy_sample(&sample, &dir, "db.kdbx");
    let original = fs::read(&path).unwrap();

    // Opened with a size limit that the file is within.
    let limit = 200_000;
    let options = OpenOptions::default().with_max_decompressed_bytes(limit);
    let mut vault = Vault::open_with(&path, &credentials, &options).unwrap();
    // A title far over the limit: serialising is fine, opening the result would not be.
    vault.add_simple(&"x".repeat(2 * limit as usize), "u", "p");
    assert!(vault.to_bytes().is_ok());
    match vault.save() {
        Err(Error::SaveVerification { reason }) => {
            assert!(
                matches!(*reason, Error::TooLarge { limit: l } if l == limit),
                "{reason:?}"
            )
        }
        other => panic!("expected SaveVerification, got {other:?}"),
    }
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(dir.names(), ["db.kdbx"]);
    assert!(vault.is_dirty());
}

// ---- changes on disk -----------------------------------------------------------------------

#[test]
fn a_file_changed_by_another_writer_is_not_overwritten() {
    let dir = TempDir::new("changed");
    let (path, credentials) = cheap_copy(&dir);
    let bak = dir.join("passwords.kdbx.bak");

    let mut ours = Vault::open(&path, &credentials).unwrap();
    strict(&mut ours);
    let mut theirs = Vault::open(&path, &credentials).unwrap();
    theirs.add_simple("theirs", "u", "p");
    theirs.save().unwrap();
    let foreign = fs::read(&path).unwrap();
    let after_theirs = dir.names();

    ours.add_simple("ours", "u", "p");
    assert!(matches!(ours.save(), Err(Error::FileChanged)));
    assert!(ours.is_dirty());
    assert_eq!(fs::read(&path).unwrap(), foreign, "nothing written");
    assert_eq!(dir.names(), after_theirs, "nothing created");

    assert_eq!(ours.save_overwriting().unwrap(), SaveOutcome::Saved);
    assert!(!ours.is_dirty());
    assert_eq!(fs::read(&bak).unwrap(), foreign, "their version is kept");
    let titles: Vec<_> = Vault::open(&path, &credentials)
        .unwrap()
        .entries(Filter::All)
        .into_iter()
        .map(|e| e.title)
        .collect();
    assert!(titles.contains(&"ours".to_string()));
    assert!(!titles.contains(&"theirs".to_string()));

    // After that the vault knows the file again.
    ours.add_simple("more", "u", "p");
    assert_eq!(ours.save().unwrap(), SaveOutcome::Saved);
}

#[test]
fn a_file_changed_back_to_the_same_bytes_is_not_a_change() {
    // The fingerprint is the content, not the modification time.
    let dir = TempDir::new("touched");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    let bytes = fs::read(&path).unwrap();
    fs::write(&path, b"something else").unwrap();
    fs::write(&path, &bytes).unwrap();
    vault.add_simple("x", "u", "p");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
}

#[test]
fn a_file_that_was_replaced_by_a_garbage_file_is_a_change() {
    let dir = TempDir::new("garbage");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    fs::write(&path, b"").unwrap();
    vault.add_simple("x", "u", "p");
    // not merged (it is no database), and not replaced either
    assert!(matches!(vault.save(), Err(Error::DiskFile { .. })));
    assert!(vault.is_dirty());
    assert_eq!(fs::read(&path).unwrap(), b"");
    strict(&mut vault);
    assert!(matches!(vault.save(), Err(Error::FileChanged)));
    assert_eq!(fs::read(&path).unwrap(), b"");
}

#[test]
fn a_deleted_file_is_created_again() {
    let dir = TempDir::new("deleted");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    fs::remove_file(&path).unwrap();
    // Without changes too: the file is gone, so it is written.
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    assert_eq!(dir.names(), ["passwords.kdbx"], "no backup of nothing");
    Vault::open(&path, &credentials).unwrap();

    fs::remove_file(&path).unwrap();
    vault.add_simple("x", "u", "p");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    Vault::open(&path, &credentials).unwrap();
}

// ---- save as -------------------------------------------------------------------------------

#[test]
fn save_as_a_new_path_changes_the_path() {
    let dir = TempDir::new("saveas");
    let (path, credentials) = cheap_copy(&dir);
    let original = fs::read(&path).unwrap();
    let mut vault = Vault::open(&path, &credentials).unwrap();

    let copy = dir.join("copy.kdbx");
    // Not dirty, and still written: it is a new file.
    assert_eq!(vault.save_as(&copy).unwrap(), SaveOutcome::Saved);
    assert_eq!(vault.path(), Some(copy.as_path()));
    assert_eq!(
        snapshot(&Vault::open(&copy, &credentials).unwrap()),
        snapshot(&vault)
    );
    assert_eq!(
        fs::read(&path).unwrap(),
        original,
        "the old file is untouched"
    );

    // Saves now go to the new path.
    vault.add_simple("later", "u", "p");
    vault.save().unwrap();
    assert_eq!(fs::read(&path).unwrap(), original);
    // The copy was written by this vault, so its own later saves make no backup.
    assert_eq!(dir.names(), ["copy.kdbx", "passwords.kdbx"]);
}

#[test]
fn save_as_an_existing_file_is_refused_unless_overwriting() {
    let dir = TempDir::new("saveas-exists");
    let (path, credentials) = cheap_copy(&dir);
    let other = dir.join("other.kdbx");
    fs::write(&other, b"someone else's file").unwrap();
    let mut vault = Vault::open(&path, &credentials).unwrap();

    assert!(matches!(vault.save_as(&other), Err(Error::FileExists)));
    assert_eq!(fs::read(&other).unwrap(), b"someone else's file");
    assert_eq!(vault.path(), Some(path.as_path()));

    assert_eq!(
        vault.save_as_overwriting(&other).unwrap(),
        SaveOutcome::Saved
    );
    assert_eq!(vault.path(), Some(other.as_path()));
    assert_eq!(
        fs::read(dir.join("other.kdbx.bak")).unwrap(),
        b"someone else's file"
    );
    Vault::open(&other, &credentials).unwrap();
}

#[test]
fn a_vault_without_a_file_cannot_save_to_it() {
    let dir = TempDir::new("nopath");
    let credentials = Credentials::password("nopath");
    let mut created = Vault::create(&credentials, "N").unwrap();
    assert!(matches!(created.save(), Err(Error::NoPath)));
    assert!(matches!(created.save_overwriting(), Err(Error::NoPath)));

    let bytes = created.to_bytes().unwrap();
    let mut from_bytes = Vault::from_bytes(&bytes, &credentials).unwrap();
    assert!(matches!(from_bytes.save(), Err(Error::NoPath)));
    assert!(!from_bytes.is_dirty());
    assert_eq!(dir.names(), Vec::<String>::new());

    // save_as to a path that exists: refused, whatever the vault's state
    let existing = dir.join("e.kdbx");
    fs::write(&existing, b"x").unwrap();
    assert!(matches!(
        from_bytes.save_as(&existing),
        Err(Error::FileExists)
    ));
}

#[test]
fn save_as_the_vaults_own_path_is_a_save() {
    let dir = TempDir::new("saveas-own");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    strict(&mut vault);
    assert_eq!(vault.save_as(&path).unwrap(), SaveOutcome::NothingToSave);
    vault.add_simple("x", "u", "p");
    assert_eq!(vault.save_as(&path).unwrap(), SaveOutcome::Saved);

    let mut other = Vault::open(&path, &credentials).unwrap();
    other.add_simple("theirs", "u", "p");
    other.save().unwrap();
    vault.add_simple("y", "u", "p");
    assert!(matches!(vault.save_as(&path), Err(Error::FileChanged)));
}

// ---- unix: links and permissions -----------------------------------------------------------

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn a_symlink_is_written_through_and_stays_a_link() {
        let dir = TempDir::new("symlink");
        fs::create_dir(dir.join("real")).unwrap();
        let sample = sample_path(CHEAP);
        let credentials = credentials(&sample);
        let real = copy_sample(&sample, &dir, "real/passwords.kdbx");
        let link = dir.join("link.kdbx");
        symlink("real/passwords.kdbx", &link).unwrap();
        let original = fs::read(&real).unwrap();

        let mut vault = Vault::open(&link, &credentials).unwrap();
        vault.add_simple("through the link", "u", "p");
        assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
        assert_eq!(vault.path(), Some(link.as_path()));

        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_link(&link).unwrap(),
            Path::new("real/passwords.kdbx")
        );
        assert_ne!(fs::read(&real).unwrap(), original);
        assert_eq!(fs::read(&link).unwrap(), fs::read(&real).unwrap());
        // The backup sits next to the real file, not next to the link.
        assert_eq!(
            fs::read(dir.join("real/passwords.kdbx.bak")).unwrap(),
            original
        );
        assert_eq!(dir.names(), ["link.kdbx", "real"]);

        // And it is the same file for the change check.
        vault.add_simple("again", "u", "p");
        assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
        assert_eq!(vault.save().unwrap(), SaveOutcome::NothingToSave);
        // The real path is the same file as the link.
        assert_eq!(vault.save_as(&real).unwrap(), SaveOutcome::NothingToSave);
    }

    #[test]
    fn a_dangling_symlink_creates_its_target() {
        let dir = TempDir::new("dangling");
        let link = dir.join("link.kdbx");
        symlink("target.kdbx", &link).unwrap();
        let credentials = Credentials::password("dangling");
        let mut vault = Vault::create(&credentials, "N").unwrap();
        assert_eq!(vault.save_as(&link).unwrap(), SaveOutcome::Saved);
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(dir.join("target.kdbx").is_file());
        assert_eq!(dir.names(), ["link.kdbx", "target.kdbx"]);
        Vault::open(&link, &credentials).unwrap();
    }

    #[test]
    fn permissions_are_preserved_and_a_new_file_is_owner_only() {
        let dir = TempDir::new("perms");
        let (path, credentials) = cheap_copy(&dir);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let mut vault = Vault::open(&path, &credentials).unwrap();
        vault.add_simple("one", "u", "p");
        vault.save().unwrap();
        assert_eq!(mode(&path), 0o640);
        assert_eq!(mode(&dir.join("passwords.kdbx.bak")), 0o640);
        vault.add_simple("two", "u", "p");
        vault.save().unwrap();
        assert_eq!(mode(&path), 0o640);

        let mut fresh = Vault::create(&Credentials::password("p"), "N").unwrap();
        let new = dir.join("new.kdbx");
        fresh.save_as(&new).unwrap();
        assert_eq!(mode(&new), 0o600);
    }

    #[test]
    fn a_read_only_file_is_refused_and_left_alone() {
        let dir = TempDir::new("readonly-file");
        let (path, credentials) = cheap_copy(&dir);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        let original = fs::read(&path).unwrap();
        let mut vault = Vault::open(&path, &credentials).unwrap();
        vault.add_simple("x", "u", "p");
        match vault.save() {
            Err(Error::Io { source, .. }) => {
                assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied)
            }
            other => panic!("expected Io, got {other:?}"),
        }
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(dir.names(), ["passwords.kdbx"]);
    }

    fn inode_and_links(path: &Path) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(path).unwrap();
        (meta.ino(), meta.nlink())
    }

    #[test]
    fn the_backup_and_the_new_file_are_different_files_with_no_hidden_link() {
        // A hard link between the backup and the file that is written to later would let one
        // in-place write ruin both. After a save each has its own inode and a link count of 1,
        // and nothing else of the old file is left under another name.
        let dir = TempDir::new("inodes");
        let (path, credentials) = cheap_copy(&dir);
        let original = fs::read(&path).unwrap();
        let bak = dir.join("passwords.kdbx.bak");
        let mut vault = Vault::open(&path, &credentials).unwrap();
        vault.add_simple("one", "u", "p");
        vault.save().unwrap();

        let (file_inode, file_links) = inode_and_links(&path);
        let (bak_inode, bak_links) = inode_and_links(&bak);
        assert_ne!(file_inode, bak_inode);
        assert_eq!((file_links, bak_links), (1, 1));
        assert_eq!(dir.names(), ["passwords.kdbx", "passwords.kdbx.bak"]);

        // An in-place write to the new file does not reach the backup.
        fs::write(&path, b"clobbered in place").unwrap();
        assert_eq!(fs::read(&bak).unwrap(), original);
    }

    #[test]
    fn a_backup_that_already_is_a_hard_link_to_the_file_leaves_no_staged_link_behind() {
        // `rename(a, b)` does nothing when a and b are the same file; the staged name must be
        // removed all the same.
        let dir = TempDir::new("same-inode");
        let (path, credentials) = cheap_copy(&dir);
        let original = fs::read(&path).unwrap();
        let bak = dir.join("passwords.kdbx.bak");
        fs::hard_link(&path, &bak).unwrap();

        let mut vault = Vault::open(&path, &credentials).unwrap();
        vault.add_simple("one", "u", "p");
        assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
        assert_eq!(dir.names(), ["passwords.kdbx", "passwords.kdbx.bak"]);
        assert_eq!(fs::read(&bak).unwrap(), original);
        assert_eq!(inode_and_links(&bak).1, 1, "no staged link is left");
        assert_ne!(inode_and_links(&bak).0, inode_and_links(&path).0);
    }

    #[test]
    fn a_very_long_file_name_saves_with_short_temporary_names() {
        // 240 bytes: `<name>.bak` is 244, fine; temporary and lock names do not grow with it.
        let dir = TempDir::new("long-name");
        let sample = sample_path(CHEAP);
        let credentials = credentials(&sample);
        let name = format!("{}.kdbx", "n".repeat(240 - ".kdbx".len()));
        assert_eq!(name.len(), 240);
        let path = copy_sample(&sample, &dir, &name);
        let mut vault = Vault::open(&path, &credentials).unwrap();
        vault.add_simple("one", "u", "p");
        assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
        assert_eq!(dir.names(), [name.clone(), format!("{name}.bak")]);
        // The readable lock name `.<name>.lock` is 246 bytes: fine too.
        assert_eq!(dir.locks(), [format!(".{name}.lock")]);

        // 252 bytes: the lock name (hashed) and temporary names still fit, `<name>.bak` (256)
        // does not, so the save is made without a backup and says so.
        let long = format!("{}.kdbx", "m".repeat(252 - ".kdbx".len()));
        let path = copy_sample(&sample, &dir, &long);
        let original = fs::read(&path).unwrap();
        let mut vault = Vault::open(&path, &credentials).unwrap();
        assert_eq!(vault.backup_path(), None);
        vault.add_simple("one", "u", "p");
        assert_eq!(vault.save().unwrap(), SaveOutcome::SavedWithoutBackup);
        assert!(!vault.is_dirty(), "the save itself succeeded");
        assert_ne!(fs::read(&path).unwrap(), original);
        assert_eq!(
            dir.names()
                .into_iter()
                .filter(|n| n.starts_with(&long))
                .count(),
            1
        );
        assert!(
            dir.locks().iter().any(|n| n.starts_with(".keedex-")),
            "{:?}",
            dir.locks()
        );
        assert!(
            dir.names().iter().all(|n| !n.starts_with(".keedex-")),
            "no temporary file is left: {:?}",
            dir.names()
        );
        Vault::open(&path, &credentials).unwrap();
    }

    #[test]
    fn the_lock_file_is_a_hidden_empty_sibling_with_the_databases_permissions_and_stays() {
        let dir = TempDir::new("lock-file");
        let (path, credentials) = cheap_copy(&dir);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(dir.locks().is_empty());
        let mut vault = Vault::open(&path, &credentials).unwrap();
        vault.add_simple("one", "u", "p");
        vault.save().unwrap();
        assert_eq!(dir.locks(), [".passwords.kdbx.lock"]);
        let lock = dir.join(".passwords.kdbx.lock");
        assert_eq!(mode(&lock), 0o640);
        assert_eq!(fs::metadata(&lock).unwrap().len(), 0);
        vault.add_simple("two", "u", "p");
        vault.save().unwrap();
        assert_eq!(dir.locks(), [".passwords.kdbx.lock"], "never deleted");
        assert_eq!(fs::metadata(&lock).unwrap().len(), 0);
    }

    #[test]
    fn a_symlink_and_the_real_file_share_one_lock() {
        let dir = TempDir::new("lock-link");
        let sample = sample_path(CHEAP);
        let credentials = credentials(&sample);
        copy_sample(&sample, &dir, "passwords.kdbx");
        symlink("passwords.kdbx", dir.join("link.kdbx")).unwrap();
        let mut vault = Vault::open(dir.join("link.kdbx"), &credentials).unwrap();
        vault.add_simple("one", "u", "p");
        vault.save().unwrap();
        assert_eq!(dir.locks(), [".passwords.kdbx.lock"]);
    }
}

fn flags(vault: &Vault) -> (bool, bool) {
    let summary = vault.credentials_summary();
    (summary.has_password, summary.has_key_file)
}

// ---- credentials ---------------------------------------------------------------------------

const KEY: &[u8] = b"a key file for the save tests, long enough to be a key";

fn assert_opens(path: &Path, credentials: &Credentials) {
    Vault::open(path, credentials).unwrap_or_else(|e| panic!("{credentials:?}: {e}"));
}

fn assert_refused(path: &Path, credentials: &Credentials) {
    match Vault::open(path, credentials) {
        Err(Error::WrongCredentials) => {}
        other => panic!("{credentials:?}: expected WrongCredentials, got {other:?}"),
    }
}

#[test]
fn credentials_can_be_changed_to_every_combination() {
    let dir = TempDir::new("credentials");
    let (path, old) = cheap_copy(&dir);
    let combinations = [
        ("password", Credentials::password("new-password")),
        ("key file", Credentials::key_file(KEY.to_vec())),
        (
            "both",
            Credentials::password("new-both").with_key_file(KEY.to_vec()),
        ),
        ("empty password", Credentials::password("")),
    ];

    let original = old.clone();
    let mut vault = Vault::open(&path, &old).unwrap();
    let mut previous = old;
    for (name, new) in combinations {
        assert!(!vault.is_dirty(), "{name}");
        vault.set_credentials(new.clone()).unwrap();
        assert!(vault.is_dirty(), "{name}");
        assert_eq!(
            flags(&vault),
            (new.has_password(), new.has_key_file()),
            "{name}"
        );
        assert_eq!(vault.save().unwrap(), SaveOutcome::Saved, "{name}");

        assert_opens(&path, &new);
        assert_refused(&path, &previous);
        // The backup is still the file from before the session: it opens with the credentials
        // the database had then, not with the new ones.
        assert_opens(&dir.join("passwords.kdbx.bak"), &original);
        if name != "empty password" {
            assert_refused(&dir.join("passwords.kdbx.bak"), &new);
        }

        // The vault goes on saving with the new credentials.
        vault.add_simple(name, "u", "p");
        vault.save().unwrap();
        assert_opens(&path, &new);
        previous = new;
    }
}

#[test]
fn an_empty_password_alone_is_a_password() {
    let dir = TempDir::new("empty-password");
    let credentials = Credentials::password("");
    let mut vault = Vault::create(&Credentials::password("x"), "N").unwrap();
    vault.set_credentials(credentials.clone()).unwrap();
    assert_eq!(flags(&vault), (true, false));
    let path = dir.join("empty.kdbx");
    vault.save_as(&path).unwrap();
    assert_opens(&path, &credentials);
    assert_refused(&path, &Credentials::password("x"));
    // Reopened, saved again, reopened.
    let mut again = Vault::open(&path, &credentials).unwrap();
    again.add_simple("e", "u", "p");
    again.save().unwrap();
    assert_opens(&path, &credentials);
}

#[test]
fn an_empty_password_next_to_a_key_file_counts_as_none() {
    let dir = TempDir::new("empty-and-key");
    let mut vault = Vault::create(&Credentials::password("x"), "N").unwrap();
    vault
        .set_credentials(Credentials::password("").with_key_file(KEY.to_vec()))
        .unwrap();
    assert_eq!(flags(&vault), (false, true));
    let path = dir.join("keyed.kdbx");
    vault.save_as(&path).unwrap();
    assert_opens(&path, &Credentials::key_file(KEY.to_vec()));
    // The way a user who typed nothing into the password box would open it.
    assert_opens(
        &path,
        &Credentials::password("").with_key_file(KEY.to_vec()),
    );
    assert_refused(
        &path,
        &Credentials::password("x").with_key_file(KEY.to_vec()),
    );
}

#[test]
fn empty_credentials_are_refused_and_change_nothing() {
    let dir = TempDir::new("no-credentials");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    let before = flags(&vault);
    assert!(matches!(
        vault.set_credentials(Credentials::default()),
        Err(Error::NoCredentials)
    ));
    assert!(!vault.is_dirty());
    assert_eq!(flags(&vault), before);
    assert_eq!(vault.save().unwrap(), SaveOutcome::NothingToSave);
}

#[test]
fn the_summary_of_an_opened_vault_says_what_unlocked_it() {
    let sample = sample_path("keepassxc/keyfile");
    let both = Vault::open(&sample, &credentials(&sample)).unwrap();
    let summary = both.credentials_summary();
    assert!(summary.has_key_file);
    let printed = format!("{summary:?} {both:?}");
    assert!(!printed.contains("keedex-test"));

    let sample = sample_path(CHEAP);
    let password = Vault::open(&sample, &credentials(&sample)).unwrap();
    assert_eq!(flags(&password), (true, false));
}

#[test]
fn saving_a_key_file_sample_keeps_its_credentials() {
    // A key-file-only and a password-and-key-file sample reopen after a save.
    let dir = TempDir::new("keyfile-samples");
    for sample in all_samples() {
        let credentials = credentials(&sample);
        if !credentials.has_key_file() {
            continue;
        }
        let path = copy_sample(&sample, &dir, "db.kdbx");
        let mut vault = Vault::open(&path, &credentials).unwrap();
        let summary = flags(&vault);
        vault.add_simple("k", "u", "p");
        vault.save().unwrap();
        assert_eq!(flags(&Vault::open(&path, &credentials).unwrap()), summary);
    }
}

// ---- options -------------------------------------------------------------------------------

#[test]
fn a_vault_opened_with_raised_options_saves_and_reopens_with_them() {
    let dir = TempDir::new("options");
    // 130 levels of groups: over the default depth of 128.
    let sample = sample_path("keepass2/keepassrs-kdbx41-aes");
    let cheap = kdbx::open(&fs::read(&sample).unwrap(), &credentials(&sample)).unwrap();
    let mut db = kdbx::new_database("deep");
    db.config.kdf_config = cheap.config.kdf_config.clone();
    let mut id = db.root().id();
    for level in 1..130 {
        let mut group = db.group_mut(id).unwrap();
        let mut child = group.add_group();
        child.name = format!("level {level}");
        id = child.id();
    }
    let credentials = Credentials::password("deep");
    let limits = kdbx::OpenLimits::default().with_max_group_depth(1000);
    let path = dir.join("deep.kdbx");
    fs::write(
        &path,
        kdbx::save_with_limits(&db, &credentials, &limits).unwrap(),
    )
    .unwrap();

    assert!(matches!(
        Vault::open(&path, &credentials),
        Err(Error::TooDeeplyNested { limit: 128 })
    ));
    let options = OpenOptions::default().with_max_group_depth(200);
    let mut vault = Vault::open_with(&path, &credentials, &options).unwrap();
    vault.add_simple("deep entry", "u", "p");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);

    assert!(matches!(
        Vault::open(&path, &credentials),
        Err(Error::TooDeeplyNested { limit: 128 })
    ));
    let reopened = Vault::open_with(&path, &credentials, &options).unwrap();
    assert_eq!(reopened.entries(Filter::All).len(), 1);
    // The reopened vault keeps the options too.
    let mut reopened = reopened;
    reopened.add_simple("another", "u", "p");
    reopened.save().unwrap();
}

// ---- state ---------------------------------------------------------------------------------

#[test]
fn a_failed_save_changes_nothing_about_the_vault() {
    let dir = TempDir::new("failed-state");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    vault.add_simple("x", "u", "p");
    let blocked = dir.join("blocked.kdbx");
    fs::write(&blocked, b"x").unwrap();
    assert!(matches!(vault.save_as(&blocked), Err(Error::FileExists)));
    assert!(vault.is_dirty());
    assert_eq!(vault.path(), Some(path.as_path()));
    // And the original path still works, with no false change detected.
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
}

#[test]
fn the_new_errors_say_what_happened() {
    assert_eq!(
        Error::NoPath.to_string(),
        "the database has no file to save to"
    );
    assert_eq!(
        Error::FileChanged.to_string(),
        "the file has changed on disk and was not merged"
    );
    assert_eq!(Error::FileExists.to_string(), "a file already exists there");
    let error = Error::SaveVerification {
        reason: Box::new(Error::TooLarge { limit: 1 << 20 }),
    };
    let text = error.to_string();
    assert!(
        text.starts_with("the saved database would not open again"),
        "{text}"
    );
    assert!(
        text.contains("1.0 MiB") || text.contains("decompressed"),
        "{text}"
    );
}

// ---- nothing to save (D) -------------------------------------------------------------------

#[test]
fn overwriting_with_nothing_to_save_never_replaces_a_newer_file() {
    let dir = TempDir::new("stale-overwrite");
    let (path, credentials) = cheap_copy(&dir);
    let mut stale = Vault::open(&path, &credentials).unwrap();
    strict(&mut stale);
    let mut newer = Vault::open(&path, &credentials).unwrap();
    newer.add_simple("newer", "u", "p");
    newer.save().unwrap();
    let theirs = fs::read(&path).unwrap();
    let names = dir.names();

    assert!(!stale.is_dirty());
    assert_eq!(
        stale.save_overwriting().unwrap(),
        SaveOutcome::NothingToSave
    );
    assert_eq!(
        stale.save_as_overwriting(&path).unwrap(),
        SaveOutcome::NothingToSave
    );
    assert_eq!(fs::read(&path).unwrap(), theirs);
    assert_eq!(dir.names(), names, "nothing written, nothing backed up");
    // A plain save of a clean vault over a changed file says so, so that a shell reloads.
    assert!(matches!(stale.save(), Err(Error::FileChanged)));
    assert!(matches!(stale.save_as(&path), Err(Error::FileChanged)));
    assert_eq!(fs::read(&path).unwrap(), theirs);

    // A deleted file leaves nothing newer to destroy: overwriting writes it again, clean or not.
    fs::remove_file(&path).unwrap();
    assert_eq!(stale.save_overwriting().unwrap(), SaveOutcome::Saved);
    Vault::open(&path, &credentials).unwrap();
    fs::remove_file(&path).unwrap();
    assert_eq!(
        stale.save_as_overwriting(&path).unwrap(),
        SaveOutcome::Saved
    );
    Vault::open(&path, &credentials).unwrap();
    // And a clean vault still never replaces an existing file.
    assert_eq!(
        stale.save_overwriting().unwrap(),
        SaveOutcome::NothingToSave
    );
}

#[test]
fn save_as_to_another_path_always_writes() {
    let dir = TempDir::new("saveas-clean");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    assert!(!vault.is_dirty());
    let copy = dir.join("copy.kdbx");
    assert_eq!(
        vault.save_as_overwriting(&copy).unwrap(),
        SaveOutcome::Saved
    );
    assert!(copy.is_file());
    // And over an existing file, which is backed up.
    fs::write(dir.join("other.kdbx"), b"x").unwrap();
    assert_eq!(
        vault.save_as_overwriting(dir.join("other.kdbx")).unwrap(),
        SaveOutcome::Saved
    );
    assert_eq!(fs::read(dir.join("other.kdbx.bak")).unwrap(), b"x");
}

// ---- relative paths (E) --------------------------------------------------------------------

static CWD: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Changes the working directory for its lifetime, serialised against the other tests that do.
struct Cwd {
    previous: PathBuf,
    _guard: std::sync::MutexGuard<'static, ()>,
}

impl Cwd {
    fn enter(dir: &Path) -> Self {
        let guard = CWD.lock().unwrap_or_else(|e| e.into_inner());
        let previous = std::env::current_dir().unwrap();
        std::env::set_current_dir(dir).unwrap();
        Self {
            previous,
            _guard: guard,
        }
    }

    fn change(&self, dir: &Path) {
        std::env::set_current_dir(dir).unwrap();
    }
}

impl Drop for Cwd {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.previous);
    }
}

#[test]
fn a_relative_path_keeps_pointing_at_the_same_file_when_the_working_directory_changes() {
    let home = TempDir::new("cwd-home");
    let elsewhere = TempDir::new("cwd-elsewhere");
    let sample = sample_path(CHEAP);
    let credentials = credentials(&sample);
    copy_sample(&sample, &home, "relative.kdbx");
    let before = fs::read(home.join("relative.kdbx")).unwrap();

    let cwd = Cwd::enter(home.path());
    let mut vault = Vault::open("relative.kdbx", &credentials).unwrap();
    let expected = home.path().canonicalize().unwrap().join("relative.kdbx");
    let path = vault.path().unwrap().to_path_buf();
    assert!(path.is_absolute(), "{path:?}");
    assert_eq!(path.canonicalize().unwrap(), expected);

    cwd.change(elsewhere.path());
    vault.add_simple("saved where it was opened", "u", "p");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    assert_ne!(fs::read(home.join("relative.kdbx")).unwrap(), before);
    assert_eq!(
        elsewhere.all_names(),
        Vec::<String>::new(),
        "nothing next to the new cwd"
    );
    assert_eq!(vault.path().unwrap().canonicalize().unwrap(), expected);

    // A relative save_as is made absolute against the directory of that moment.
    vault.add_simple("copy", "u", "p");
    assert_eq!(vault.save_as("copy.kdbx").unwrap(), SaveOutcome::Saved);
    assert!(elsewhere.join("copy.kdbx").is_file());
    assert!(vault.path().unwrap().is_absolute());
    cwd.change(home.path());
    vault.add_simple("again", "u", "p");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    assert!(!home.join("copy.kdbx").exists());
    Vault::open(elsewhere.join("copy.kdbx"), &credentials).unwrap();
}

#[test]
fn a_path_ending_with_a_separator_is_an_error() {
    let dir = TempDir::new("trailing-slash");
    let mut vault = Vault::create(&Credentials::password("x"), "N").unwrap();
    let with_slash = format!("{}/db.kdbx/", dir.path().display());
    for result in [
        vault.save_as(&with_slash),
        vault.save_as_overwriting(&with_slash),
    ] {
        match result {
            Err(Error::Io { source, .. }) => {
                assert_eq!(source.kind(), std::io::ErrorKind::InvalidInput)
            }
            other => panic!("expected Io, got {other:?}"),
        }
    }
    assert_eq!(dir.all_names(), Vec::<String>::new());
    assert_eq!(vault.path(), None);
    assert!(vault.is_dirty());
}

// ---- an unsavable vault (F) ----------------------------------------------------------------

#[test]
fn a_database_that_outgrew_its_limit_can_be_saved_after_raising_the_options() {
    let dir = TempDir::new("outgrown");
    let sample = sample_path("keepassxc/cli-basic");
    let credentials = credentials(&sample);
    let path = copy_sample(&sample, &dir, "db.kdbx");
    let original = fs::read(&path).unwrap();
    let limit = 200_000;
    let options = OpenOptions::default().with_max_decompressed_bytes(limit);
    let mut vault = Vault::open_with(&path, &credentials, &options).unwrap();
    assert_eq!(vault.open_options(), &options);
    vault.add_simple(&"x".repeat(2 * limit as usize), "u", "p");

    // Every save fails the same way, and says why in a form a shell can match on.
    for _ in 0..2 {
        match vault.save() {
            Err(Error::SaveVerification { reason }) => {
                assert!(matches!(*reason, Error::TooLarge { limit: l } if l == limit))
            }
            other => panic!("expected SaveVerification, got {other:?}"),
        }
    }
    assert_eq!(fs::read(&path).unwrap(), original);

    let raised = options.clone().with_max_decompressed_bytes(64 << 20);
    vault.set_open_options(raised.clone());
    assert_eq!(vault.open_options(), &raised);
    assert!(vault.is_dirty(), "still holding the changes");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    assert_eq!(dir.names(), ["db.kdbx", "db.kdbx.bak"]);
    // It opens again with the raised options, not with the old ones.
    assert!(matches!(
        Vault::open_with(&path, &credentials, &options),
        Err(Error::TooLarge { .. })
    ));
    Vault::open_with(&path, &credentials, &raised).unwrap();
}

#[test]
fn setting_the_options_is_not_a_change() {
    let sample = sample_path(CHEAP);
    let mut vault = Vault::open(&sample, &credentials(&sample)).unwrap();
    vault.set_open_options(OpenOptions::default().with_max_group_depth(500));
    assert!(!vault.is_dirty());
}

// ---- credentials (I) -----------------------------------------------------------------------

fn is_key_file_error<T: std::fmt::Debug>(result: Result<T, Error>) -> bool {
    matches!(result, Err(Error::KeyFile(_)))
}

#[test]
fn an_empty_key_file_is_refused_for_new_credentials() {
    let sample = sample_path(CHEAP);
    let good = credentials(&sample);
    let empty = Credentials::key_file(Vec::new());
    let empty_with_password = Credentials::password("pw").with_key_file(Vec::new());

    for bad in [&empty, &empty_with_password] {
        assert!(is_key_file_error(Vault::create(bad, "N")), "{bad:?}");
        // Opening does not refuse the key file: it just does not unlock this database.
        assert!(matches!(
            Vault::open(&sample, bad),
            Err(Error::WrongCredentials)
        ));
        let bytes = fs::read(&sample).unwrap();
        assert!(matches!(
            Vault::from_bytes(&bytes, bad),
            Err(Error::WrongCredentials)
        ));

        let mut vault = Vault::open(&sample, &good).unwrap();
        let before = vault.credentials_summary();
        assert!(
            is_key_file_error(vault.set_credentials(bad.clone())),
            "{bad:?}"
        );
        assert!(!vault.is_dirty(), "a refused change changes nothing");
        assert_eq!(vault.credentials_summary(), before);
    }
    // Also next to an empty password, which is dropped when there is a key file.
    let both = Credentials::password("").with_key_file(Vec::new());
    assert!(is_key_file_error(Vault::create(&both, "N")));
    // A key file of one byte is a (poor) key file, not a bug in the shell.
    Vault::create(&Credentials::key_file(vec![0]), "N").unwrap();
}

#[test]
fn set_credentials_checks_the_key_file_at_once_not_at_the_next_save() {
    let dir = TempDir::new("keyfile-early");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    // Everything the key file check refuses is refused here; nothing is left to fail at save.
    assert!(is_key_file_error(
        vault.set_credentials(Credentials::key_file(Vec::new()))
    ));
    assert_eq!(vault.save().unwrap(), SaveOutcome::NothingToSave);
    // A key file in the XML format is accepted and works.
    let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="2B9F3F8E">8A9B4D1E 7C2F6A30 5B8D9E01 4F3A2C17 6D5E8B90 1A2C3E4F 5B6D7F80 91A2B3C4</Data></Key></KeyFile>"#;
    let keyed = Credentials::key_file(xml.to_vec());
    vault.set_credentials(keyed.clone()).unwrap();
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    assert_opens(&path, &keyed);
}

#[test]
fn changing_the_credentials_updates_the_master_key_changed_time() {
    let dir = TempDir::new("master-key-changed");
    let (path, credentials) = cheap_copy(&dir);
    let read_time = |path: &Path, credentials: &Credentials| {
        kdbx::open(&fs::read(path).unwrap(), credentials)
            .unwrap()
            .meta
            .master_key_changed
    };
    let before = read_time(&path, &credentials);
    let started = kdbx::db::Times::now();

    let mut vault = Vault::open(&path, &credentials).unwrap();
    let new = Credentials::password("a different password");
    vault.set_credentials(new.clone()).unwrap();
    vault.save().unwrap();
    let after = read_time(&path, &new).expect("the time is set");
    assert!(
        after >= started,
        "{after:?} should not be before {started:?}"
    );
    assert_ne!(Some(after), before);
    // An ordinary save leaves it alone.
    vault.add_simple("x", "u", "p");
    vault.save().unwrap();
    assert_eq!(read_time(&path, &new), Some(after));
}

#[test]
fn the_backup_opens_with_the_old_credentials_until_it_is_removed() {
    let dir = TempDir::new("old-credentials");
    let (path, old) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &old).unwrap();
    let new = Credentials::password("brand new");
    vault.set_credentials(new.clone()).unwrap();
    vault.save().unwrap();
    let bak = vault.backup_path().unwrap();
    assert_opens(&bak, &old);
    assert_refused(&path, &old);
    // A shell offers this after the save has succeeded.
    assert!(vault.remove_backup().unwrap());
    assert!(!bak.exists());
    assert_opens(&path, &new);
}

// ---- two savers (A) ------------------------------------------------------------------------

fn titles_of(path: &Path, credentials: &Credentials) -> Vec<String> {
    Vault::open(path, credentials)
        .unwrap()
        .entries(Filter::All)
        .into_iter()
        .map(|e| e.title)
        .collect()
}

#[test]
fn two_savers_never_both_succeed_and_nothing_is_lost() {
    use std::sync::{Arc, Barrier};

    let dir = TempDir::new("two-savers");
    let (path, credentials) = cheap_copy(&dir);
    for round in 0..30 {
        let a = Vault::open(&path, &credentials).unwrap();
        let b = Vault::open(&path, &credentials).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let handles: Vec<_> = [(a, "a"), (b, "b")]
            .into_iter()
            .map(|(mut vault, who)| {
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    strict(&mut vault);
                    vault.add_simple(&format!("{who} in round {round}"), "u", "p");
                    barrier.wait();
                    (who, vault.save(), vault.is_dirty())
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();

        let saved: Vec<_> = results
            .iter()
            .filter(|(_, r, _)| matches!(r, Ok(SaveOutcome::Saved)))
            .collect();
        let changed: Vec<_> = results
            .iter()
            .filter(|(_, r, _)| matches!(r, Err(Error::FileChanged)))
            .collect();
        assert_eq!(saved.len(), 1, "round {round}: {results:?}");
        assert_eq!(changed.len(), 1, "round {round}: {results:?}");
        let winner = saved[0].0;
        assert!(!saved[0].2, "the winner is clean");
        assert!(changed[0].2, "the loser still holds its change");

        let titles = titles_of(&path, &credentials);
        assert!(
            titles.contains(&format!("{winner} in round {round}")),
            "round {round}: {titles:?}"
        );
        let loser = if winner == "a" { "b" } else { "a" };
        assert!(
            !titles.contains(&format!("{loser} in round {round}")),
            "the loser's entry is not in the file but still in its vault"
        );
        assert_eq!(
            dir.names(),
            ["passwords.kdbx", "passwords.kdbx.bak"],
            "round {round}"
        );
    }
}

/// Run by the test below in two child processes (this test binary, filtered to this one test);
/// on its own it does nothing.
#[test]
fn helper_for_the_two_process_test() {
    let Ok(spec) = std::env::var("KEEDEX_SAVE_HELPER") else {
        return;
    };
    let mut parts = spec.splitn(4, '|');
    let (path, who, ready, go) = (
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
    );
    let credentials = credentials(&sample_path(CHEAP));
    let mut vault = Vault::open(path, &credentials).unwrap();
    strict(&mut vault);
    vault.add_simple(&format!("entry of {who}"), "u", "p");
    // Opened and changed: tell the parent, then wait to be released together with the other.
    fs::write(ready, b"").unwrap();
    let start = std::time::Instant::now();
    while !Path::new(go).exists() {
        assert!(start.elapsed().as_secs() < 60, "never told to go");
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let answer = match vault.save() {
        Ok(outcome) => format!("{outcome:?}"),
        Err(error) => format!("Err({error:?})"),
    };
    println!("KEEDEX-RESULT {who} {answer}");
}

#[test]
fn two_processes_never_both_succeed() {
    use std::process::{Command, Stdio};

    let exe = std::env::current_exe().unwrap();
    let dir = TempDir::new("two-processes");
    let (path, credentials) = cheap_copy(&dir);
    for round in 0..4 {
        let go = dir.join("go");
        let ready = |who: &str| dir.join(&format!("ready-{who}"));
        let children: Vec<_> = ["one", "two"]
            .iter()
            .map(|who| {
                Command::new(&exe)
                    .args(["--exact", "helper_for_the_two_process_test", "--nocapture"])
                    .env(
                        "KEEDEX_SAVE_HELPER",
                        format!(
                            "{}|{who}|{}|{}",
                            path.display(),
                            ready(who).display(),
                            go.display()
                        ),
                    )
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap()
            })
            .collect();
        // Wait until both have opened the file and made their change (however long a loaded
        // machine takes), then release them together.
        let start = std::time::Instant::now();
        while !(ready("one").exists() && ready("two").exists()) {
            assert!(
                start.elapsed().as_secs() < 60,
                "round {round}: the children were never ready"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        fs::write(&go, b"").unwrap();
        let mut answers = Vec::new();
        for child in children {
            let output = child.wait_with_output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            assert!(
                output.status.success(),
                "round {round}: {stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let line = stdout
                .lines()
                .find_map(|l| l.strip_prefix("KEEDEX-RESULT "))
                .unwrap_or_else(|| panic!("no result in {stdout}"))
                .to_string();
            answers.push(line);
        }
        fs::remove_file(&go).unwrap();
        fs::remove_file(ready("one")).unwrap();
        fs::remove_file(ready("two")).unwrap();

        let saved: Vec<_> = answers.iter().filter(|a| a.ends_with(" Saved")).collect();
        let changed: Vec<_> = answers
            .iter()
            .filter(|a| a.ends_with("Err(FileChanged)"))
            .collect();
        assert_eq!(
            (saved.len(), changed.len()),
            (1, 1),
            "round {round}: {answers:?}"
        );
        let winner = saved[0].split(' ').next().unwrap();
        let titles = titles_of(&path, &credentials);
        assert!(
            titles.contains(&format!("entry of {winner}")),
            "round {round}: {titles:?}"
        );
        assert_eq!(
            dir.names(),
            ["passwords.kdbx", "passwords.kdbx.bak"],
            "round {round}"
        );
    }
}

#[test]
fn a_second_saver_waits_for_the_first_to_finish() {
    // While one save holds the lock, another takes no step on the file: it waits and then sees
    // what the first one wrote.
    let dir = TempDir::new("waits");
    let (path, credentials) = cheap_copy(&dir);
    let mut first = Vault::open(&path, &credentials).unwrap();
    let mut second = Vault::open(&path, &credentials).unwrap();
    strict(&mut first);
    strict(&mut second);
    first.add_simple("first", "u", "p");
    second.add_simple("second", "u", "p");

    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(".passwords.kdbx.lock"))
        .unwrap();
    lock.lock().unwrap();
    let before = fs::read(&path).unwrap();
    let handle = std::thread::spawn(move || {
        let result = first.save();
        (first, result)
    });
    std::thread::sleep(std::time::Duration::from_millis(800));
    assert!(!handle.is_finished(), "the save waits for the lock");
    assert_eq!(fs::read(&path).unwrap(), before);
    drop(lock);
    let (_first, result) = handle.join().unwrap();
    assert_eq!(result.unwrap(), SaveOutcome::Saved);
    assert!(matches!(second.save(), Err(Error::FileChanged)));
}

// ---- the core without a file (H) -----------------------------------------------------------

#[test]
fn prepare_and_commit_work_on_bytes_alone() {
    let credentials = Credentials::password("bytes only");
    let mut vault = Vault::create(&credentials, "Bytes").unwrap();
    strict(&mut vault);

    // No file yet: the first save is written.
    let first = vault
        .prepare_save(None)
        .unwrap()
        .expect("something to store");
    assert!(
        vault.is_dirty(),
        "nothing is committed until the shell says so"
    );
    assert!(Vault::from_bytes(first.bytes(), &credentials).is_ok());
    let shown = format!("{first:?}");
    assert!(
        shown.contains("PreparedSave") && shown.contains("len"),
        "{shown}"
    );
    assert!(shown.len() < 80, "no bytes in Debug: {shown}");
    vault.commit_saved(&first).unwrap();
    assert!(!vault.is_dirty());
    let stored = first.bytes().to_vec();

    // The stored file is the one we know: nothing to do.
    assert!(vault.prepare_save(Some(&stored)).unwrap().is_none());
    assert!(vault.prepare_save_overwriting().unwrap().is_none());

    // A change is saved against the stored bytes.
    vault.add_simple("two", "u", "p");
    let second = vault.prepare_save(Some(&stored)).unwrap().unwrap();
    assert_ne!(second.bytes(), stored.as_slice());
    vault.commit_saved(&second).unwrap();
    assert!(!vault.is_dirty());

    // The stored file is no longer `stored`: that is a change.
    vault.add_simple("three", "u", "p");
    assert!(matches!(
        vault.prepare_save(Some(&stored)),
        Err(Error::FileChanged)
    ));
    assert!(vault.is_dirty());
    // Unless the shell says overwrite.
    let third = vault.prepare_save_overwriting().unwrap().unwrap();
    vault.commit_saved(&third).unwrap();
    assert!(!vault.is_dirty());
    let titles: Vec<_> = Vault::from_bytes(third.bytes(), &credentials)
        .unwrap()
        .entries(Filter::All)
        .into_iter()
        .map(|e| e.title)
        .collect();
    assert_eq!(titles.len(), 2);

    // A stored file that is gone is written again, changes or not.
    assert!(vault.prepare_save(None).unwrap().is_some());
}

#[test]
fn a_vault_changed_after_prepare_stays_dirty_after_commit() {
    let credentials = Credentials::password("race");
    let mut vault = Vault::create(&credentials, "Race").unwrap();
    let prepared = vault.prepare_save(None).unwrap().unwrap();
    vault.add_simple("added while the shell was storing", "u", "p");
    vault.commit_saved(&prepared).unwrap();
    assert!(vault.is_dirty());
    // It knows the stored file now, and the next save carries the change.
    let next = vault.prepare_save(Some(prepared.bytes())).unwrap().unwrap();
    vault.commit_saved(&next).unwrap();
    assert!(!vault.is_dirty());

    // set_credentials counts as a change too.
    let prepared = {
        vault.add_simple("x", "u", "p");
        vault.prepare_save(Some(next.bytes())).unwrap().unwrap()
    };
    vault
        .set_credentials(Credentials::password("other"))
        .unwrap();
    vault.commit_saved(&prepared).unwrap();
    assert!(vault.is_dirty());
}

#[test]
fn a_vault_from_bytes_remembers_them_and_detects_a_changed_file() {
    let credentials = Credentials::password("from bytes");
    let original = Vault::create(&credentials, "N")
        .unwrap()
        .to_bytes()
        .unwrap();
    let mut vault = Vault::from_bytes(&original, &credentials).unwrap();
    strict(&mut vault);
    assert!(!vault.is_dirty());
    assert!(vault.prepare_save(Some(&original)).unwrap().is_none());

    let mut other = Vault::from_bytes(&original, &credentials).unwrap();
    other.add_simple("theirs", "u", "p");
    let theirs = other.to_bytes().unwrap();
    assert!(matches!(
        vault.prepare_save(Some(&theirs)),
        Err(Error::FileChanged)
    ));
    // Even without changes of its own, so that a shell reloads.
    vault.add_simple("ours", "u", "p");
    assert!(matches!(
        vault.prepare_save(Some(&theirs)),
        Err(Error::FileChanged)
    ));
    assert!(vault.prepare_save(Some(&original)).unwrap().is_some());

    // A vault that was only created has no file to compare with: any stored file is foreign.
    let mut created = Vault::create(&credentials, "N").unwrap();
    assert!(matches!(
        created.prepare_save(Some(&original)),
        Err(Error::FileChanged)
    ));
}

#[test]
fn the_bytes_core_does_not_touch_the_vaults_own_path() {
    let dir = TempDir::new("core-and-driver");
    let (path, credentials) = cheap_copy(&dir);
    let stored = fs::read(&path).unwrap();
    let mut vault = Vault::open(&path, &credentials).unwrap();
    vault.add_simple("x", "u", "p");
    let prepared = vault.prepare_save(Some(&stored)).unwrap().unwrap();
    assert_eq!(fs::read(&path).unwrap(), stored, "the core writes nothing");
    vault.commit_saved(&prepared).unwrap();
    // The driver then judges against what the shell committed.
    fs::write(&path, prepared.bytes()).unwrap();
    assert_eq!(vault.save().unwrap(), SaveOutcome::NothingToSave);
}

// ---- cleanup after partial progress, through the public API (J) ---------------------------

#[test]
fn a_save_that_loses_the_race_leaves_no_temporary_files() {
    // The loser of the two-saver race got as far as nothing: it waited, saw a changed file and
    // stopped. A save whose file changes after the temporary file is written (a program that
    // takes no lock) is covered by the unit tests of `commit` in `save.rs`, which can stop at
    // exactly that point.
    let dir = TempDir::new("loser");
    let (path, credentials) = cheap_copy(&dir);
    let mut ours = Vault::open(&path, &credentials).unwrap();
    strict(&mut ours);
    let mut theirs = Vault::open(&path, &credentials).unwrap();
    theirs.add_simple("theirs", "u", "p");
    theirs.save().unwrap();
    ours.add_simple("ours", "u", "p");
    assert!(matches!(ours.save(), Err(Error::FileChanged)));
    assert_eq!(dir.names(), ["passwords.kdbx", "passwords.kdbx.bak"]);
}

// ---- the lock: waiting, sharing, links (second review) ------------------------------------

use std::time::{Duration, Instant};

/// Take the lock on the lock file of `database` from the test itself, as another program would.
fn hold_lock_of(dir: &TempDir, database: &str) -> fs::File {
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(&format!(".{database}.lock")))
        .unwrap();
    lock.lock().unwrap();
    lock
}

#[test]
fn the_lock_wait_has_a_limit_and_a_busy_save_changes_nothing() {
    let defaults = SaveOptions::default();
    assert_eq!(defaults.lock_timeout, Duration::from_secs(30));
    let short = defaults.with_lock_timeout(Duration::from_millis(200));
    assert_eq!(short.lock_timeout, Duration::from_millis(200));
    assert!(short.backup, "the other option is untouched");

    let dir = TempDir::new("busy");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    vault.set_save_options(short);
    vault.add_simple("waits", "u", "p");
    let before = fs::read(&path).unwrap();
    let names = dir.names();

    let lock = hold_lock_of(&dir, "passwords.kdbx");
    let start = Instant::now();
    let result = vault.save();
    let waited = start.elapsed();
    assert!(matches!(result, Err(Error::Busy)), "{result:?}");
    assert!(waited >= Duration::from_millis(200), "{waited:?}");
    assert!(waited < Duration::from_secs(10), "{waited:?}");
    assert!(vault.is_dirty());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(dir.names(), names, "nothing written, nothing left over");
    // The other entry points wait for the same lock, and give up the same way.
    assert!(matches!(vault.save_overwriting(), Err(Error::Busy)));
    assert!(matches!(vault.save_as_overwriting(&path), Err(Error::Busy)));
    assert!(matches!(vault.remove_backup(), Err(Error::Busy)));
    assert_eq!(
        Error::Busy.to_string(),
        "another program is saving this database"
    );

    // Released, the same vault saves.
    drop(lock);
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    assert!(!vault.is_dirty());
    assert_eq!(dir.names(), ["passwords.kdbx", "passwords.kdbx.bak"]);
}

#[test]
fn a_save_that_waits_gets_the_lock_when_it_is_released_in_time() {
    let dir = TempDir::new("busy-released");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    vault.set_save_options(SaveOptions::default().with_lock_timeout(Duration::from_secs(30)));
    vault.add_simple("patient", "u", "p");
    let lock = hold_lock_of(&dir, "passwords.kdbx");
    let handle = std::thread::spawn(move || {
        let result = vault.save();
        (vault, result)
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(!handle.is_finished());
    drop(lock);
    let (vault, result) = handle.join().unwrap();
    assert_eq!(result.unwrap(), SaveOutcome::Saved);
    assert!(!vault.is_dirty());
}

#[cfg(unix)]
mod lock_file {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn the_lock_file_of_a_shared_database_is_as_shared_as_the_database() {
        let dir = TempDir::new("lock-shared");
        let (path, credentials) = cheap_copy(&dir);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        let mut vault = Vault::open(&path, &credentials).unwrap();
        vault.add_simple("x", "u", "p");
        vault.save().unwrap();
        // Whatever the umask is.
        assert_eq!(mode(&dir.join(".passwords.kdbx.lock")), 0o660);
        assert_eq!(mode(&path), 0o660);

        // No execute bits, even from a database that has them.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let (other, credentials) = {
            let sample = sample_path(CHEAP);
            (
                copy_sample(&sample, &dir, "other.kdbx"),
                credentials_of(&sample),
            )
        };
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
        let mut vault = Vault::open(&other, &credentials).unwrap();
        vault.add_simple("x", "u", "p");
        vault.save().unwrap();
        assert_eq!(mode(&dir.join(".other.kdbx.lock")), 0o644);
    }

    fn credentials_of(sample: &Path) -> Credentials {
        credentials(sample)
    }

    #[test]
    fn without_a_database_yet_the_lock_file_is_owner_only() {
        let dir = TempDir::new("lock-new");
        let mut vault = Vault::create(&Credentials::password("x"), "N").unwrap();
        vault.save_as(dir.join("new.kdbx")).unwrap();
        assert_eq!(mode(&dir.join(".new.kdbx.lock")), 0o600);
    }

    #[test]
    fn a_lock_file_we_cannot_write_still_locks_and_the_save_goes_on() {
        if is_root() {
            eprintln!("skipped: running as root");
            return;
        }
        let dir = TempDir::new("lock-readonly");
        let (path, credentials) = cheap_copy(&dir);
        let lock = dir.join(".passwords.kdbx.lock");
        fs::write(&lock, b"").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o444)).unwrap();
        let mut vault = Vault::open(&path, &credentials).unwrap();
        vault.add_simple("x", "u", "p");
        assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
        assert_eq!(mode(&lock), 0o444, "an existing lock file is left as it is");
    }

    #[test]
    fn a_symbolic_link_at_the_lock_name_is_refused_and_nothing_is_created() {
        let dir = TempDir::new("lock-link-taken");
        let (path, credentials) = cheap_copy(&dir);
        let lock = dir.join(".passwords.kdbx.lock");
        let before = fs::read(&path).unwrap();
        let mut vault = Vault::open(&path, &credentials).unwrap();
        vault.add_simple("x", "u", "p");

        // A dangling link: following it would create the file it points to.
        let elsewhere = dir.join("created-through-the-link");
        symlink(&elsewhere, &lock).unwrap();
        let names = dir.all_names();
        for result in [vault.save(), vault.save_overwriting()] {
            match result {
                Err(Error::Io { path, source }) => {
                    assert_eq!(source.kind(), std::io::ErrorKind::InvalidInput);
                    assert_eq!(
                        source.to_string(),
                        "the lock file name is taken by a symbolic link"
                    );
                    assert_eq!(path.file_name().unwrap(), ".passwords.kdbx.lock");
                }
                other => panic!("expected Io, got {other:?}"),
            }
        }
        assert!(!elsewhere.exists(), "nothing was created through the link");
        assert_eq!(dir.all_names(), names);
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(vault.is_dirty());
        assert!(matches!(vault.remove_backup(), Err(Error::Io { .. })));

        // A link to a file that exists: that file is not locked, written or changed either.
        fs::remove_file(&lock).unwrap();
        let victim = dir.join("victim");
        fs::write(&victim, b"precious").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&victim, &lock).unwrap();
        assert!(matches!(vault.save(), Err(Error::Io { .. })));
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
        assert!(
            fs::symlink_metadata(&lock)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the link is left as it was"
        );
    }
}

// ---- zero-byte key files (second review) --------------------------------------------------

#[test]
fn a_database_protected_by_a_zero_byte_key_file_still_opens_and_saves() {
    let dir = TempDir::new("zero-key");
    let path = dir.join("zero.kdbx");
    let empty = Credentials::key_file(Vec::new());
    // Made with the format layer directly, as KeePass 2 or `keepass` can.
    let mut db = kdbx::new_database("Zero");
    db.root_mut().add_entry();
    fs::write(&path, kdbx::save(&db, &empty).unwrap()).unwrap();

    let mut vault = Vault::open(&path, &empty).unwrap();
    assert_eq!(vault.entries(Filter::All).len(), 1);
    assert!(vault.credentials_summary().has_key_file);
    let bytes = fs::read(&path).unwrap();
    Vault::from_bytes(&bytes, &empty).unwrap();

    // Saved again with the credentials it has, changes or not.
    vault.add_simple("added", "u", "p");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    let reopened = Vault::open(&path, &empty).unwrap();
    assert_eq!(reopened.entries(Filter::All).len(), 2);
    assert_eq!(
        vault.save_as(dir.join("copy.kdbx")).unwrap(),
        SaveOutcome::Saved
    );
    Vault::open(dir.join("copy.kdbx"), &empty).unwrap();

    // New credentials of that kind are refused, and change nothing.
    assert!(is_key_file_error(Vault::create(&empty, "N")));
    let before = vault.credentials_summary();
    assert!(!vault.is_dirty());
    assert!(is_key_file_error(vault.set_credentials(empty.clone())));
    assert!(is_key_file_error(vault.set_credentials(
        Credentials::password("pw").with_key_file(Vec::new())
    )));
    assert!(!vault.is_dirty());
    assert_eq!(vault.credentials_summary(), before);
}

// ---- things that are not regular files (second review) ------------------------------------

/// Run `work` on another thread and give it 20 seconds: a regression that blocks forever fails
/// the test instead of hanging it.
fn promptly<T: Send + 'static>(what: &str, work: impl FnOnce() -> T + Send + 'static) -> T {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(work());
    });
    receiver
        .recv_timeout(Duration::from_secs(20))
        .unwrap_or_else(|_| panic!("{what} did not return"))
}

fn is_not_a_regular_file<T: std::fmt::Debug>(result: Result<T, Error>) -> bool {
    matches!(
        &result,
        Err(Error::Io { source, .. })
            if source.kind() == std::io::ErrorKind::InvalidInput
                && source.to_string() == "not a regular file"
    )
}

#[test]
fn a_directory_is_not_a_database_file() {
    let dir = TempDir::new("not-regular-dir");
    let credentials = Credentials::password("x");
    assert!(is_not_a_regular_file(Vault::open(dir.path(), &credentials)));
    assert!(is_not_a_regular_file(vault::kdf_request_of_file(
        dir.path()
    )));
    // A missing file is still a missing file.
    match Vault::open(dir.join("none.kdbx"), &credentials) {
        Err(Error::Io { source, .. }) => {
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound)
        }
        other => panic!("{other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn a_fifo_neither_hangs_a_save_nor_an_open() {
    let dir = TempDir::new("fifo");
    let fifo = dir.join("pipe.kdbx");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    if !matches!(made, Ok(status) if status.success()) {
        eprintln!("skipped: no mkfifo");
        return;
    }
    let credentials = Credentials::password("x");

    let target = fifo.clone();
    let creds = credentials.clone();
    let (saved, saved_over, opened, kdf) = promptly("working with a FIFO", move || {
        let mut vault = Vault::create(&creds, "N").unwrap();
        (
            vault.save_as(&target).map(|_| ()),
            vault.save_as_overwriting(&target).map(|_| ()),
            Vault::open(&target, &creds).map(|_| ()),
            vault::kdf_request_of_file(&target).map(|_| ()),
        )
    });
    assert!(is_not_a_regular_file(saved));
    assert!(is_not_a_regular_file(saved_over));
    assert!(is_not_a_regular_file(opened));
    assert!(is_not_a_regular_file(kdf));
    assert!(
        fs::symlink_metadata(&fifo)
            .unwrap()
            .file_type()
            .is_fifo_like(),
        "the FIFO is still there"
    );
    assert_eq!(dir.names(), ["pipe.kdbx"], "nothing was left behind");
}

#[cfg(unix)]
trait FifoLike {
    fn is_fifo_like(&self) -> bool;
}

#[cfg(unix)]
impl FifoLike for fs::FileType {
    fn is_fifo_like(&self) -> bool {
        use std::os::unix::fs::FileTypeExt;
        self.is_fifo()
    }
}

#[test]
fn a_large_file_that_is_not_ours_is_replaced_without_being_loaded() {
    let dir = TempDir::new("big-foreign");
    let mut vault = Vault::create(&Credentials::password("big"), "Big").unwrap();
    let target = dir.join("other.kdbx");
    let big = fs::File::create(&target).unwrap();
    // A sparse 24 MiB of zeros: not a database, and not the vault's own file.
    big.set_len(24 << 20).unwrap();
    drop(big);
    assert!(matches!(vault.save_as(&target), Err(Error::FileExists)));
    assert_eq!(
        vault.save_as_overwriting(&target).unwrap(),
        SaveOutcome::Saved
    );
    Vault::open(&target, &Credentials::password("big")).unwrap();
    assert_eq!(
        fs::metadata(dir.join("other.kdbx.bak")).unwrap().len(),
        24 << 20,
        "the replaced file is the backup"
    );
}

// ---- paths (second review) ----------------------------------------------------------------

#[test]
fn a_path_ending_in_a_dot_or_dot_dot_names_a_directory() {
    let dir = TempDir::new("trailing-dot");
    let mut vault = Vault::create(&Credentials::password("x"), "N").unwrap();
    let base = dir.path().display().to_string();
    for bad in [
        format!("{base}/x.kdbx/."),
        format!("{base}/x.kdbx/.."),
        format!("{base}/x.kdbx/./"),
        format!("{base}/."),
        format!("{base}/sub/.."),
    ] {
        for result in [vault.save_as(&bad), vault.save_as_overwriting(&bad)] {
            match result {
                Err(Error::Io { source, .. }) => {
                    assert_eq!(source.kind(), std::io::ErrorKind::InvalidInput, "{bad}")
                }
                other => panic!("{bad}: expected Io, got {other:?}"),
            }
        }
    }
    assert_eq!(dir.all_names(), Vec::<String>::new(), "nothing was created");
    assert_eq!(vault.path(), None);
    assert!(vault.is_dirty());
    // A dot inside the name is fine.
    assert_eq!(
        vault.save_as(format!("{base}/./x.kdbx")).unwrap(),
        SaveOutcome::Saved
    );
    assert_eq!(dir.names(), ["x.kdbx"]);
}

// ---- prepared saves belong to their vault (second review) ---------------------------------

#[test]
fn a_prepared_save_can_only_be_committed_by_the_vault_that_made_it() {
    let credentials = Credentials::password("mine");
    let mut ours = Vault::create(&credentials, "Ours").unwrap();
    let mut theirs = Vault::create(&credentials, "Theirs").unwrap();
    let prepared = ours.prepare_save(None).unwrap().unwrap();

    assert!(matches!(
        theirs.commit_saved(&prepared),
        Err(Error::ForeignPreparedSave)
    ));
    assert!(theirs.is_dirty(), "its change is in no file");
    assert_eq!(
        Error::ForeignPreparedSave.to_string(),
        "this save was prepared by another vault"
    );
    // The refusal changed nothing: it still saves its own.
    let own = theirs.prepare_save(None).unwrap().unwrap();
    theirs.commit_saved(&own).unwrap();
    assert!(!theirs.is_dirty());
    ours.commit_saved(&prepared).unwrap();
    assert!(!ours.is_dirty());
    // And the other way round.
    ours.add_simple("x", "u", "p");
    let next = ours.prepare_save(Some(prepared.bytes())).unwrap().unwrap();
    assert!(matches!(
        theirs.commit_saved(&next),
        Err(Error::ForeignPreparedSave)
    ));

    // Two vaults opened from the same file are two vaults.
    let stored = ours.to_bytes().unwrap();
    let mut first = Vault::from_bytes(&stored, &credentials).unwrap();
    let mut second = Vault::from_bytes(&stored, &credentials).unwrap();
    first.add_simple("one", "u", "p");
    second.add_simple("two", "u", "p");
    let from_first = first.prepare_save(Some(&stored)).unwrap().unwrap();
    assert!(matches!(
        second.commit_saved(&from_first),
        Err(Error::ForeignPreparedSave)
    ));
    assert!(second.is_dirty());
    first.commit_saved(&from_first).unwrap();
    assert!(!first.is_dirty());
}

// ---- changing the master password only ------------------------------------------------------

const NEW_PASSWORD: &str = "a new master password";

/// The password of the cheap sample (see `samples/README.md`).
fn cheap_password() -> String {
    fs::read_to_string(sample_path(CHEAP).with_extension("password"))
        .unwrap_or_else(|_| "keedex-test".into())
}

/// Whether the file opens with these credentials.
fn opens(path: &Path, credentials: &Credentials) -> bool {
    match Vault::open(path, credentials) {
        Ok(_) => true,
        Err(Error::WrongCredentials) => false,
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn a_password_change_is_saved_and_the_backup_keeps_the_old_one() {
    let dir = TempDir::new("password-change");
    let (path, old) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &old).unwrap();
    let before = fs::read(&path).unwrap();

    assert_eq!(
        vault.change_password(NEW_PASSWORD).unwrap(),
        SaveOutcome::Saved
    );
    assert!(!vault.is_dirty());
    assert!(vault.password_matches(NEW_PASSWORD));
    assert!(opens(&path, &Credentials::password(NEW_PASSWORD)));
    assert!(!opens(&path, &old));
    let backup = vault.backup_path().unwrap();
    assert_eq!(fs::read(&backup).unwrap(), before);
    assert!(opens(&backup, &old));

    // The next save writes with the new password, and leaves the backup as it is.
    let root = vault.groups().root.id;
    vault
        .add_entry(root, vault::NewEntry::new("After the change"))
        .unwrap();
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    let reopened = Vault::open(&path, &Credentials::password(NEW_PASSWORD)).unwrap();
    assert!(titles(&reopened.entries(Filter::All)).contains(&"After the change"));
    assert_eq!(fs::read(&backup).unwrap(), before);
}

#[test]
fn a_password_change_keeps_the_key_file() {
    let dir = TempDir::new("password-change-key-file");
    let path = dir.join("keyed.kdbx");
    let key = b"some key file content".to_vec();
    let old = Credentials::password("old password").with_key_file(key.clone());
    let mut vault = Vault::create(&old, "Keyed").unwrap();
    vault.save_as(&path).unwrap();
    assert!(vault.password_matches("old password"));
    assert!(!vault.password_matches("old passwor"));
    assert!(!vault.password_matches(""));

    vault.change_password(NEW_PASSWORD).unwrap();
    let new = Credentials::password(NEW_PASSWORD).with_key_file(key.clone());
    assert!(opens(&path, &new));
    assert!(!opens(&path, &Credentials::password(NEW_PASSWORD)));
    assert!(!opens(&path, &old));
    assert!(!opens(&path, &Credentials::key_file(key)));
}

#[test]
fn a_database_with_a_key_file_alone_gets_a_password_when_the_current_one_is_left_empty() {
    let dir = TempDir::new("password-change-add");
    let path = dir.join("keyed.kdbx");
    let key = b"some key file content".to_vec();
    let mut vault = Vault::create(&Credentials::key_file(key.clone()), "Keyed").unwrap();
    vault.save_as(&path).unwrap();
    assert!(vault.password_matches(""));
    assert!(!vault.password_matches("anything"));

    vault.change_password(NEW_PASSWORD).unwrap();
    assert!(!vault.password_matches(""));
    assert!(opens(
        &path,
        &Credentials::password(NEW_PASSWORD).with_key_file(key.clone())
    ));
    assert!(!opens(&path, &Credentials::key_file(key)));
}

#[test]
fn an_empty_new_password_changes_nothing() {
    let dir = TempDir::new("password-change-empty");
    let (path, old) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &old).unwrap();
    let before = fs::read(&path).unwrap();
    assert!(matches!(
        vault.change_password(""),
        Err(Error::EmptyPassword)
    ));
    assert!(!vault.is_dirty());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(dir.names(), ["passwords.kdbx"]);
}

#[test]
fn a_password_change_that_cannot_be_saved_is_not_made() {
    if is_root() || cfg!(not(unix)) {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("password-change-failed");
        let (path, old) = cheap_copy(&dir);
        let mut vault = Vault::open(&path, &old).unwrap();
        let current = cheap_password();
        let before = fs::read(&path).unwrap();

        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        assert!(vault.change_password(NEW_PASSWORD).is_err());
        assert!(vault.password_matches(&current));
        assert!(!vault.password_matches(NEW_PASSWORD));
        assert!(!vault.is_dirty(), "a clean vault stays clean");
        assert_eq!(fs::read(&path).unwrap(), before);

        // An unsaved change stays unsaved, and goes out later with the old password.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let root = vault.groups().root.id;
        vault
            .add_entry(root, vault::NewEntry::new("Unsaved"))
            .unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        assert!(vault.change_password(NEW_PASSWORD).is_err());
        assert!(vault.is_dirty());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
        let reopened = Vault::open(&path, &old).unwrap();
        assert!(titles(&reopened.entries(Filter::All)).contains(&"Unsaved"));
    }
}

#[test]
fn a_password_change_does_not_overwrite_a_file_whose_key_was_changed_elsewhere() {
    let dir = TempDir::new("password-change-elsewhere");
    let (path, old) = cheap_copy(&dir);
    let current = cheap_password();
    let mut vault = Vault::open(&path, &old).unwrap();
    let mut other = Vault::open(&path, &old).unwrap();
    other.change_password("changed by somebody else").unwrap();
    let theirs = fs::read(&path).unwrap();

    assert!(matches!(
        vault.change_password(NEW_PASSWORD),
        Err(Error::DiskKeyChanged)
    ));
    assert!(vault.password_matches(&current));
    assert!(!vault.is_dirty());
    assert_eq!(fs::read(&path).unwrap(), theirs);
}

/// When the file says its master key was changed.
fn key_changed(path: &Path, credentials: &Credentials) -> Option<chrono::NaiveDateTime> {
    let bytes = fs::read(path).unwrap();
    kdbx::open(&bytes, credentials)
        .unwrap()
        .meta
        .master_key_changed
}

fn add_and_save(vault: &mut Vault, title: &str) {
    let root = vault.groups().root.id;
    vault.add_entry(root, vault::NewEntry::new(title)).unwrap();
    vault.save().unwrap();
}

#[test]
fn a_password_change_dates_the_master_key_and_a_failed_one_does_not() {
    let dir = TempDir::new("password-change-date");
    let (path, old) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &old).unwrap();
    let before = key_changed(&path, &old);

    let failed = vault.change_password_with(NEW_PASSWORD, |_| Err::<(), ()>(()));
    assert!(matches!(failed, Ok(Err(()))));
    assert!(!vault.is_dirty());
    add_and_save(&mut vault, "After the failure");
    assert_eq!(key_changed(&path, &old), before);

    vault.change_password(NEW_PASSWORD).unwrap();
    let after = key_changed(&path, &Credentials::password(NEW_PASSWORD));
    assert!(after.is_some() && after != before, "{before:?} {after:?}");
}

#[cfg(unix)]
#[test]
fn a_merge_by_a_failed_change_stays_unsaved_however_often_the_save_was_tried() {
    use std::os::unix::fs::PermissionsExt;
    if is_root() {
        return;
    }
    let dir = TempDir::new("password-change-merge-twice");
    let (path, old) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &old).unwrap();
    let mut other = Vault::open(&path, &old).unwrap();

    let failed = vault
        .change_password_with(NEW_PASSWORD, |vault| {
            add_and_save(&mut other, "From elsewhere");
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
            assert!(vault.save().is_err());
            assert!(vault.last_merge().is_some());
            // The second try has nothing to merge.
            let again = vault.save();
            assert!(vault.last_merge().is_none());
            again
        })
        .unwrap();
    assert!(failed.is_err());
    assert!(vault.is_dirty(), "what was merged is only in memory");

    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
    let reopened = Vault::open(&path, &old).unwrap();
    assert!(titles(&reopened.entries(Filter::All)).contains(&"From elsewhere"));
}

#[cfg(unix)]
#[test]
fn a_file_changed_to_the_same_new_password_is_not_overwritten_with_the_old_one() {
    use std::os::unix::fs::PermissionsExt;
    if is_root() {
        return;
    }
    let dir = TempDir::new("password-change-same-new");
    let (path, old) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &old).unwrap();
    let mut other = Vault::open(&path, &old).unwrap();

    // Another device changes to the same password between the first look and the save, which
    // merges its file and then cannot write.
    let failed = vault
        .change_password_with(NEW_PASSWORD, |vault| {
            other.change_password(NEW_PASSWORD).unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
            let result = vault.save();
            assert!(vault.last_merge().is_some());
            result
        })
        .unwrap();
    assert!(failed.is_err());
    assert!(vault.password_matches(&cheap_password()));
    assert!(vault.is_dirty());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();

    let theirs = fs::read(&path).unwrap();
    assert!(matches!(vault.save(), Err(Error::DiskKeyChanged)));
    assert_eq!(fs::read(&path).unwrap(), theirs);
    assert!(opens(&path, &Credentials::password(NEW_PASSWORD)));
}
