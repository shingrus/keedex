//! Keedex's own folder: the locks in it, and what a save removes of earlier saves.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime};

use common::*;
use sha2::{Digest, Sha256};
use vault::{Credentials, SaveOptions, SaveOutcome, Vault};

const PASSWORD: &str = "own-folder-test";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "keedex-own-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(folder)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// A new database `db.kdbx` in `dir`, open, with the own folder `own`.
fn database(dir: &TempDir, own: &Path) -> Vault {
    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Own").unwrap();
    vault.set_save_options(SaveOptions::default().with_own_folder(Some(own.to_path_buf())));
    vault.save_as(dir.join("db.kdbx")).unwrap();
    vault
}

/// A change and a save of it.
fn save(vault: &mut Vault) {
    vault.add_simple("x", "u", "p");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);
}

fn hash_of_name(name: &str) -> String {
    Sha256::digest(name.as_bytes())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn lock_names_are_of_a_fixed_set_and_show_no_database() {
    let dir = TempDir::new("lock-names");
    let own = dir.join("own");
    database(&dir, &own);
    let locks = names(&own.join("locks"));
    assert_eq!(locks.len(), 1, "{locks:?}");
    let slot = locks[0].strip_suffix(".lock").unwrap();
    assert!(u8::from_str_radix(slot, 16).unwrap() < 64 && slot.len() == 2);
    assert_eq!(names(&dir.0), ["db.kdbx", "own"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&own), 0o700);
        assert_eq!(mode(&own.join("locks")), 0o700);
        assert_eq!(mode(&own.join("locks").join(&locks[0])), 0o600);
    }
    assert_eq!(
        fs::metadata(own.join("locks").join(&locks[0]))
            .unwrap()
            .len(),
        0
    );
}

#[cfg(unix)]
#[test]
fn a_link_and_the_real_file_share_a_lock_and_a_link_at_the_lock_name_is_refused() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = TempDir::new("lock-link");
    let own = dir.join("own");
    let mut vault = database(&dir, &own);
    symlink(dir.join("db.kdbx"), dir.join("link.kdbx")).unwrap();
    let mut linked = Vault::open(dir.join("link.kdbx"), &Credentials::password(PASSWORD)).unwrap();
    linked.set_save_options(vault.save_options().clone());
    save(&mut linked);
    let locks = names(&own.join("locks"));
    assert_eq!(locks.len(), 1, "{locks:?}");
    let lock = own.join("locks").join(&locks[0]);

    // A lock file that cannot be written still locks.
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o400)).unwrap();
    vault.add_simple("y", "u", "p");
    assert_eq!(vault.save().unwrap(), SaveOutcome::Saved);

    // A link at the name: refused, and nothing is followed or made.
    fs::remove_file(&lock).unwrap();
    symlink(dir.join("elsewhere"), &lock).unwrap();
    vault.add_simple("z", "u", "p");
    assert!(matches!(vault.save(), Err(vault::Error::Io { .. })));
    assert!(vault.is_dirty());
    assert!(!dir.join("elsewhere").exists());
}

#[test]
fn an_own_folder_that_cannot_be_used_does_not_stop_a_save() {
    let dir = TempDir::new("unusable");
    let own = dir.join("own");
    fs::write(&own, b"a file where the folder should be").unwrap();
    let mut vault = database(&dir, &own);
    save(&mut vault);
    // But no copy can be kept there.
    vault.add_simple("unsaved", "u", "p");
    assert!(vault.keep_waiting_copy().is_err());
    assert!(vault.is_dirty());
    assert_eq!(names(&dir.0), ["db.kdbx", "own"]);
}

#[test]
fn old_lock_files_go_only_when_empty_regular_and_not_held() {
    let dir = TempDir::new("old-locks");
    let own = dir.join("own");
    let mut vault = database(&dir, &own);
    let short = dir.join(".db.kdbx.lock");
    let long = dir.join(&format!(".keedex-{}.lock", hash_of_name("db.kdbx")));
    let other = dir.join(".other.kdbx.lock");
    for path in [&short, &long, &other] {
        fs::write(path, b"").unwrap();
    }
    save(&mut vault);
    assert!(!short.exists() && !long.exists());
    assert!(other.exists(), "another database's");

    // Held by somebody (an older version that is saving).
    let held = fs::File::create(&short).unwrap();
    held.lock().unwrap();
    // Not empty: something else of that name.
    fs::write(&long, b"data").unwrap();
    save(&mut vault);
    assert!(short.exists());
    assert_eq!(fs::read(&long).unwrap(), b"data");
    drop(held);
    fs::remove_file(&long).unwrap();
    fs::create_dir(&long).unwrap();
    save(&mut vault);
    assert!(!short.exists());
    assert!(long.is_dir());

    #[cfg(unix)]
    {
        let target = dir.join("empty-target");
        fs::write(&target, b"").unwrap();
        std::os::unix::fs::symlink(&target, &short).unwrap();
        save(&mut vault);
        assert!(fs::symlink_metadata(&short).is_ok());
        assert!(target.exists());
    }
}

fn set_age(path: &Path, hours: i64) {
    let span = Duration::from_secs(hours.unsigned_abs() * 3600);
    let time = if hours >= 0 {
        SystemTime::now() - span
    } else {
        SystemTime::now() + span
    };
    fs::File::open(path).unwrap().set_modified(time).unwrap();
}

#[test]
fn old_temporary_files_go_and_nothing_else_does() {
    let dir = TempDir::new("leftovers");
    let own = dir.join("own");
    let mut vault = database(&dir, &own);
    let hash = hash_of_name("db.kdbx");
    let other = hash_of_name("other.kdbx");
    let random = "0123456789abcdef";
    let gone = [
        format!(".keedex-{hash}-{random}.tmp"),
        format!(".keedex-{random}.tmp"),
        format!(".keedex-{random}.bak.tmp"),
    ];
    let young = [
        format!(".keedex-{hash}-1111111111111111.tmp"),
        ".keedex-1111111111111111.tmp".to_string(),
        ".keedex-1111111111111111.bak.tmp".to_string(),
        format!(".keedex-{hash}-2222222222222222.tmp"),
    ];
    let kept = [
        format!(".keedex-{other}-{random}.tmp"),
        ".keedex-ABCDEF0123456789.tmp".to_string(),
        format!(".keedex-{random}.tmp2"),
        format!("keedex-{random}.tmp"),
        "db.kdbx.bak".to_string(),
    ];
    for name in gone.iter().chain(&young).chain(&kept) {
        fs::write(dir.join(name), b"x").unwrap();
        set_age(&dir.join(name), 25);
    }
    for name in &young[..3] {
        set_age(&dir.join(name), 23);
    }
    set_age(&dir.join(&young[3]), -48);
    let folder = format!(".keedex-{hash}-3333333333333333.tmp");
    fs::create_dir(dir.join(&folder)).unwrap();
    #[cfg(unix)]
    set_age(&dir.join(&folder), 25);
    #[cfg(unix)]
    let link = {
        let link = format!(".keedex-{hash}-4444444444444444.tmp");
        std::os::unix::fs::symlink(dir.join("db.kdbx.bak"), dir.join(&link)).unwrap();
        link
    };

    // Half-written copies in the own folder.
    let unsaved = own.join("unsaved");
    fs::create_dir_all(&unsaved).unwrap();
    let key = "0123456789abcdef0123456789abcdef";
    let half_old = unsaved.join(format!("{key}-0000000001-{random}.tmp"));
    let half_new = unsaved.join(format!("{key}-0000000002-{random}.tmp"));
    let copy = unsaved.join(format!("{key}-0000000003-{random}.kdbx"));
    for path in [&half_old, &half_new, &copy] {
        fs::write(path, b"x").unwrap();
    }
    set_age(&half_old, 25);
    set_age(&copy, 2500);

    save(&mut vault);
    for name in &gone {
        assert!(!dir.join(name).exists(), "{name}");
    }
    for name in young.iter().chain(&kept) {
        assert!(dir.join(name).exists(), "{name}");
    }
    assert!(dir.join(&folder).is_dir());
    #[cfg(unix)]
    assert!(fs::symlink_metadata(dir.join(&link)).is_ok());
    assert!(!half_old.exists() && half_new.exists() && copy.exists());
}

#[test]
fn after_a_save_the_folder_holds_only_the_database() {
    let dir = TempDir::new("only");
    let own = TempDir::new("only-own");
    let mut vault = database(&dir, &own.0);
    save(&mut vault);
    assert_eq!(names(&dir.0), ["db.kdbx"]);
}
