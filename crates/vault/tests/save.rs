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

    /// Names of everything in the directory, sorted.
    fn names(&self) -> Vec<String> {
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
fn cheap_copy(dir: &TempDir) -> (PathBuf, Credentials) {
    let sample = sample_path(CHEAP);
    (
        copy_sample(&sample, dir, "passwords.kdbx"),
        credentials(&sample),
    )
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
        let id = vault.add_entry("Saved by the save test", "user", "pw-123456");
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
    let mut other = Vault::open(&path, &credentials).unwrap();
    other.add_entry("Foreign", "u", "p");
    other.save().unwrap();
    assert!(!vault.is_dirty());
    assert!(matches!(vault.save(), Err(Error::FileChanged)));
}

// ---- backup --------------------------------------------------------------------------------

#[test]
fn the_backup_holds_the_previous_bytes_and_is_replaced_on_each_save() {
    let dir = TempDir::new("backup");
    let (path, credentials) = cheap_copy(&dir);
    let bak = dir.join("passwords.kdbx.bak");
    let v0 = fs::read(&path).unwrap();

    let mut vault = Vault::open(&path, &credentials).unwrap();
    assert!(vault.save_options().backup);
    vault.add_entry("one", "u", "p");
    vault.save().unwrap();
    let v1 = fs::read(&path).unwrap();
    assert_ne!(v0, v1);
    assert_eq!(fs::read(&bak).unwrap(), v0);

    vault.add_entry("two", "u", "p");
    vault.save().unwrap();
    let v2 = fs::read(&path).unwrap();
    assert_ne!(v1, v2);
    assert_eq!(fs::read(&bak).unwrap(), v1, "replaced, not appended to");
    assert_eq!(dir.names(), ["passwords.kdbx", "passwords.kdbx.bak"]);
}

#[test]
fn backup_can_be_switched_off() {
    let dir = TempDir::new("nobackup");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    vault.set_save_options(SaveOptions::default().with_backup(false));
    assert!(!vault.save_options().backup);
    vault.add_entry("one", "u", "p");
    vault.save().unwrap();
    assert_eq!(dir.names(), ["passwords.kdbx"]);

    // and back on
    vault.set_save_options(SaveOptions::default());
    vault.add_entry("two", "u", "p");
    vault.save().unwrap();
    assert_eq!(dir.names(), ["passwords.kdbx", "passwords.kdbx.bak"]);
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
fn no_temporary_files_are_left_after_a_failure_and_the_original_is_intact() {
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
        vault.add_entry("lost?", "u", "p");

        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        let result = vault.save();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();

        match result {
            Err(Error::Io { path: failed, .. }) => {
                assert!(failed.starts_with(dir.path().canonicalize().unwrap()))
            }
            other => panic!("expected Io, got {other:?}"),
        }
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(dir.names(), ["passwords.kdbx"]);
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
fn a_failure_after_the_temporary_file_is_written_cleans_up() {
    // The backup cannot be put in place because `.bak` is a directory that is not empty.
    let dir = TempDir::new("bak-is-dir");
    let (path, credentials) = cheap_copy(&dir);
    let original = fs::read(&path).unwrap();
    let bak = dir.join("passwords.kdbx.bak");
    fs::create_dir(&bak).unwrap();
    fs::write(bak.join("keep"), b"x").unwrap();

    let mut vault = Vault::open(&path, &credentials).unwrap();
    vault.add_entry("x", "u", "p");
    assert!(matches!(vault.save(), Err(Error::Io { .. })));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(dir.names(), ["passwords.kdbx", "passwords.kdbx.bak"]);
    assert!(vault.is_dirty());

    // Without a backup the same save works.
    vault.set_save_options(SaveOptions::default().with_backup(false));
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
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
    vault.add_entry(&"x".repeat(2 * limit as usize), "u", "p");
    assert!(vault.to_bytes().is_ok());
    match vault.save() {
        Err(Error::SaveVerification(text)) => assert!(text.contains("decompressed"), "{text}"),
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
    let mut theirs = Vault::open(&path, &credentials).unwrap();
    theirs.add_entry("theirs", "u", "p");
    theirs.save().unwrap();
    let foreign = fs::read(&path).unwrap();
    let after_theirs = dir.names();

    ours.add_entry("ours", "u", "p");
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
    ours.add_entry("more", "u", "p");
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
    vault.add_entry("x", "u", "p");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
}

#[test]
fn a_file_that_was_replaced_by_a_garbage_file_is_a_change() {
    let dir = TempDir::new("garbage");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    fs::write(&path, b"").unwrap();
    vault.add_entry("x", "u", "p");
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
    vault.add_entry("x", "u", "p");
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
    vault.add_entry("later", "u", "p");
    vault.save().unwrap();
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(
        dir.names(),
        ["copy.kdbx", "copy.kdbx.bak", "passwords.kdbx"]
    );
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
    assert_eq!(vault.save_as(&path).unwrap(), SaveOutcome::NothingToSave);
    vault.add_entry("x", "u", "p");
    assert_eq!(vault.save_as(&path).unwrap(), SaveOutcome::Saved);

    let mut other = Vault::open(&path, &credentials).unwrap();
    other.add_entry("theirs", "u", "p");
    other.save().unwrap();
    vault.add_entry("y", "u", "p");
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
        vault.add_entry("through the link", "u", "p");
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
        vault.add_entry("again", "u", "p");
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
        vault.add_entry("one", "u", "p");
        vault.save().unwrap();
        assert_eq!(mode(&path), 0o640);
        assert_eq!(mode(&dir.join("passwords.kdbx.bak")), 0o640);
        vault.add_entry("two", "u", "p");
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
        vault.add_entry("x", "u", "p");
        match vault.save() {
            Err(Error::Io { source, .. }) => {
                assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied)
            }
            other => panic!("expected Io, got {other:?}"),
        }
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(dir.names(), ["passwords.kdbx"]);
    }

    #[test]
    fn the_backup_survives_a_hard_link_to_the_old_file_being_written_to_later() {
        // The backup is a hard link to the old file; the new file is a different inode, so
        // nothing that happens to the new file reaches the backup.
        let dir = TempDir::new("inodes");
        let (path, credentials) = cheap_copy(&dir);
        let original = fs::read(&path).unwrap();
        let mut vault = Vault::open(&path, &credentials).unwrap();
        vault.add_entry("one", "u", "p");
        vault.save().unwrap();
        fs::write(&path, b"clobbered in place").unwrap();
        assert_eq!(fs::read(dir.join("passwords.kdbx.bak")).unwrap(), original);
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
        // The backup is still the file under the previous credentials.
        assert_opens(&dir.join("passwords.kdbx.bak"), &previous);

        // The vault goes on saving with the new credentials.
        vault.add_entry(name, "u", "p");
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
    again.add_entry("e", "u", "p");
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
        vault.add_entry("k", "u", "p");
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
    vault.add_entry("deep entry", "u", "p");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);

    assert!(matches!(
        Vault::open(&path, &credentials),
        Err(Error::TooDeeplyNested { limit: 128 })
    ));
    let reopened = Vault::open_with(&path, &credentials, &options).unwrap();
    assert_eq!(reopened.entries(Filter::All).len(), 1);
    // The reopened vault keeps the options too.
    let mut reopened = reopened;
    reopened.add_entry("another", "u", "p");
    reopened.save().unwrap();
}

// ---- state ---------------------------------------------------------------------------------

#[test]
fn a_failed_save_changes_nothing_about_the_vault() {
    let dir = TempDir::new("failed-state");
    let (path, credentials) = cheap_copy(&dir);
    let mut vault = Vault::open(&path, &credentials).unwrap();
    vault.add_entry("x", "u", "p");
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
        "the file has changed on disk since it was read"
    );
    assert_eq!(Error::FileExists.to_string(), "a file already exists there");
    assert!(
        Error::SaveVerification("boom".into())
            .to_string()
            .contains("boom")
    );
}
