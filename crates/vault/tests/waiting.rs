//! Copies that wait in Keedex's own folder for what could not be saved.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use common::*;
use vault::{
    Credentials, EntryChanges, EntryId, Filter, HistoryLimits, SaveOptions, SaveOutcome, TakenIn,
    Vault,
};

const PASSWORD: &str = "waiting-test";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "keedex-waiting-{tag}-{}-{}",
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

fn creds() -> Credentials {
    Credentials::password(PASSWORD)
}

fn with_own(vault: &mut Vault, own: &TempDir) {
    vault.set_save_options(SaveOptions::default().with_own_folder(Some(own.0.clone())));
}

/// A new database at `path` with one entry, "base".
fn make(path: &Path) {
    let mut vault = Vault::create(&creds(), "Waiting").unwrap();
    vault.add_simple("base", "u", "p");
    vault.save_as(path).unwrap();
}

fn open(path: &Path, own: &TempDir) -> Vault {
    let mut vault = Vault::open(path, &creds()).unwrap();
    with_own(&mut vault, own);
    vault
}

fn has(vault: &Vault, title: &str) -> bool {
    vault.entries(Filter::All).iter().any(|e| e.title == title)
}

/// The names of the waiting copies, sorted.
fn copies(own: &TempDir) -> Vec<String> {
    let Ok(entries) = fs::read_dir(own.join("unsaved")) else {
        return Vec::new();
    };
    let mut names: Vec<_> = entries
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Open the database, add an entry and keep it in a copy instead of saving it.
fn keep(path: &Path, own: &TempDir, title: &str) {
    let mut vault = open(path, own);
    vault.add_simple(title, "u", "p");
    assert!(vault.keep_waiting_copy().unwrap());
}

/// Open, take in, save.
fn take_and_save(path: &Path, own: &TempDir) -> Vault {
    let mut vault = open(path, own);
    vault.take_in_waiting_copies();
    vault.save().unwrap();
    vault
}

#[test]
fn a_copy_waits_and_is_taken_into_the_database() {
    let dir = TempDir::new("basic");
    let own = TempDir::new("basic-own");
    let path = dir.join("db.kdbx");
    make(&path);
    let before = fs::read(&path).unwrap();

    let mut vault = open(&path, &own);
    assert!(!vault.keep_waiting_copy().unwrap(), "nothing is unsaved");
    assert!(copies(&own).is_empty());
    vault.add_simple("unsaved", "u", "p");
    assert!(vault.keep_waiting_copy().unwrap());
    // The vault stays as it was, and so does the file.
    assert!(vault.is_dirty());
    assert_eq!(vault.path(), Some(path.as_path()));
    assert_eq!(fs::read(&path).unwrap(), before);
    let names = copies(&own);
    assert!(names.len() == 1 && names[0].ends_with(".kdbx"), "{names:?}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&own.join("unsaved")), 0o700);
        assert_eq!(mode(&own.join("unsaved").join(&names[0])), 0o600);
    }

    let mut next = open(&path, &own);
    assert!(!next.has_waiting_copies_taken());
    assert!(next.take_in_waiting_copies());
    assert!(next.is_dirty() && next.has_waiting_copies_taken());
    assert!(has(&next, "unsaved"));
    assert_eq!(copies(&own).len(), 1, "kept until the file holds it");
    assert_eq!(next.save().unwrap(), SaveOutcome::Saved);
    assert!(copies(&own).is_empty() && !next.has_waiting_copies_taken());
    assert!(has(&open(&path, &own), "unsaved"));
}

#[test]
fn databases_with_one_name_and_another_database_at_the_path_keep_apart() {
    let dir = TempDir::new("apart");
    let own = TempDir::new("apart-own");
    for folder in ["one", "two"] {
        fs::create_dir(dir.join(folder)).unwrap();
        make(&dir.join(folder).join("db.kdbx"));
    }
    keep(&dir.join("one/db.kdbx"), &own, "of one");
    keep(&dir.join("two/db.kdbx"), &own, "of two");
    let one = take_and_save(&dir.join("one/db.kdbx"), &own);
    assert!(has(&one, "of one") && !has(&one, "of two"));
    assert_eq!(copies(&own).len(), 1);

    // Another database (another root group) at the path of the second.
    let other = dir.join("two/db.kdbx");
    let kept = fs::read(&other).unwrap();
    fs::remove_file(&other).unwrap();
    make(&other);
    let mut vault = open(&other, &own);
    assert!(!vault.take_in_waiting_copies());
    vault.add_simple("x", "u", "p");
    vault.save().unwrap();
    assert_eq!(copies(&own).len(), 1, "not seen, not deleted");
    fs::write(&other, kept).unwrap();
    assert!(has(&take_and_save(&other, &own), "of two"));
    assert!(copies(&own).is_empty());
}

#[test]
fn a_save_that_fails_again_and_again_loses_nothing_and_leaves_one_copy() {
    let dir = TempDir::new("twice");
    let own = TempDir::new("twice-own");
    let path = dir.join("db.kdbx");
    make(&path);
    keep(&path, &own, "first");
    let mut vault = open(&path, &own);
    assert!(vault.take_in_waiting_copies());
    vault.add_simple("second", "u", "p");
    assert!(vault.keep_waiting_copy().unwrap());
    assert!(!vault.has_waiting_copies_taken());
    let names = copies(&own);
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(names[0].contains("-0000000002-"), "{names:?}");

    let saved = take_and_save(&path, &own);
    assert!(has(&saved, "first") && has(&saved, "second"));
    assert!(copies(&own).is_empty());
}

#[test]
fn several_copies_are_taken_oldest_first_and_a_damaged_one_is_kept() {
    let dir = TempDir::new("several");
    let own = TempDir::new("several-own");
    let path = dir.join("db.kdbx");
    kdbx::set_test_clock(Some(1_700_000_000));
    make(&path);
    let id = entry_id(&open(&path, &own), "base");
    // The same entry changed in the same second in two sessions: the first one taken stays.
    kdbx::set_test_clock(Some(1_700_000_100));
    let mut first = open(&path, &own);
    let mut second = open(&path, &own);
    first.update_entry(id, password("of the first")).unwrap();
    second.update_entry(id, password("of the second")).unwrap();
    first.keep_waiting_copy().unwrap();
    second.keep_waiting_copy().unwrap();
    kdbx::set_test_clock(None);
    let names = copies(&own);
    assert_eq!(names.len(), 2, "{names:?}");

    // A damaged copy that is older than both.
    let damaged = own.join("unsaved").join(format!(
        "{}-0000000000-0000000000000000.kdbx",
        &names[0][..32]
    ));
    fs::write(&damaged, b"not a database").unwrap();

    let vault = take_and_save(&path, &own);
    assert_eq!(password_of(&vault, id), "of the first");
    assert_eq!(copies(&own).len(), 1);
    assert!(damaged.exists());
}

fn password(new: &str) -> EntryChanges {
    EntryChanges::new().with_password(new)
}

fn password_of(vault: &Vault, id: EntryId) -> String {
    vault
        .reveal(id, &vault::FieldRef::Password)
        .unwrap()
        .expose()
        .to_string()
}

#[test]
fn a_copy_that_brings_nothing_is_deleted() {
    let dir = TempDir::new("nothing");
    let own = TempDir::new("nothing-own");
    let path = dir.join("db.kdbx");
    make(&path);
    let mut vault = open(&path, &own);
    vault.add_simple("saved later", "u", "p");
    vault.keep_waiting_copy().unwrap();
    let kept = copies(&own);
    let bytes = fs::read(own.join("unsaved").join(&kept[0])).unwrap();
    vault.save().unwrap();
    // The vault had not taken it in: it is still there.
    assert_eq!(copies(&own), kept);
    let mut next = open(&path, &own);
    assert!(!next.take_in_waiting_copies());
    assert!(!next.is_dirty() && next.has_waiting_copies_taken());
    // Not by a save that does not look at the file.
    assert_eq!(next.save_overwriting().unwrap(), SaveOutcome::NothingToSave);
    assert_eq!(copies(&own), kept);
    assert_eq!(next.save().unwrap(), SaveOutcome::NothingToSave);
    assert!(copies(&own).is_empty());
    assert!(!bytes.is_empty());
}

#[test]
fn a_copy_of_an_old_password_goes_and_the_database_is_left_as_it_is() {
    let dir = TempDir::new("password");
    let own = TempDir::new("password-own");
    let path = dir.join("db.kdbx");
    make(&path);
    keep(&path, &own, "unsaved");
    let mut vault = open(&path, &own);
    vault.change_password("another").unwrap();
    let before = fs::read(&path).unwrap();
    let mut next = Vault::open(&path, &Credentials::password("another")).unwrap();
    with_own(&mut next, &own);
    assert!(!next.take_in_waiting_copies());
    assert!(copies(&own).is_empty());
    assert!(!next.is_dirty() && !next.has_waiting_copies_taken());
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn a_file_changed_elsewhere_meanwhile_and_its_key_derivation_stay() {
    let dir = TempDir::new("elsewhere");
    let own = TempDir::new("elsewhere-own");
    let path = dir.join("db.kdbx");
    make(&path);
    keep(&path, &own, "mine");

    // Another program adds an entry and changes the key derivation.
    let mut theirs = Vault::open(&path, &creds()).unwrap();
    theirs.add_simple("theirs", "u", "p");
    theirs.save().unwrap();
    let other = samples().join("keepass2/gokeepasslib-kdbx41.kdbx");
    let other = kdbx::open(&fs::read(&other).unwrap(), &credentials(&other)).unwrap();
    let mut db = kdbx::open(&fs::read(&path).unwrap(), &creds()).unwrap();
    db.config.kdf_config = other.config.kdf_config.clone();
    fs::write(&path, kdbx::save(&db, &creds()).unwrap()).unwrap();
    let chosen = vault::kdf_request_of_file(&path).unwrap();

    let vault = take_and_save(&path, &own);
    assert!(has(&vault, "mine") && has(&vault, "theirs"));
    assert_eq!(vault::kdf_request_of_file(&path).unwrap(), chosen);
    assert!(copies(&own).is_empty());
}

#[test]
fn a_version_that_lost_against_the_file_stays_over_the_history_limit() {
    let dir = TempDir::new("limit");
    let own = TempDir::new("limit-own");
    let path = dir.join("db.kdbx");
    kdbx::set_test_clock(Some(1_700_000_000));
    make(&path);
    let mut setup = open(&path, &own);
    let id = entry_id(&setup, "base");
    setup.set_history_limits(HistoryLimits::new(Some(1), None));
    setup.save().unwrap();

    kdbx::set_test_clock(Some(1_700_000_100));
    let mut mine = open(&path, &own);
    mine.update_entry(id, password("mine, older")).unwrap();
    mine.keep_waiting_copy().unwrap();
    kdbx::set_test_clock(Some(1_700_000_200));
    let mut theirs = open(&path, &own);
    theirs.update_entry(id, password("theirs, newer")).unwrap();
    theirs.save().unwrap();

    let mut vault = open(&path, &own);
    assert!(vault.take_in_waiting_copies());
    assert!(vault.has_versions_owed_to_the_file());
    // The file changes again before the save: the merge of it must not trim the loser.
    kdbx::set_test_clock(Some(1_700_000_300));
    let mut again = open(&path, &own);
    again.update_entry(id, password("theirs, newest")).unwrap();
    again.save().unwrap();
    vault.save().unwrap();
    kdbx::set_test_clock(None);

    let saved = open(&path, &own);
    assert_eq!(password_of(&saved, id), "theirs, newest");
    let versions: Vec<String> = saved
        .entry(id)
        .unwrap()
        .history
        .iter()
        .map(|v| {
            saved
                .reveal_history(id, v.index, &vault::FieldRef::Password)
                .unwrap()
                .expose()
                .to_string()
        })
        .collect();
    assert!(
        versions.contains(&"mine, older".to_string()),
        "{versions:?}"
    );
}

#[cfg(unix)]
#[test]
fn a_copy_is_found_through_a_link_and_when_the_folder_was_gone() {
    let dir = TempDir::new("gone");
    let own = TempDir::new("gone-own");
    fs::create_dir(dir.join("volume")).unwrap();
    let path = dir.join("volume/db.kdbx");
    make(&path);
    let link = dir.join("link.kdbx");
    std::os::unix::fs::symlink(&path, &link).unwrap();

    let mut vault = open(&link, &own);
    vault.add_simple("unsaved", "u", "p");
    // The volume goes away.
    fs::rename(dir.join("volume"), dir.join("away")).unwrap();
    assert!(vault.save().is_err());
    assert!(vault.keep_waiting_copy().unwrap());
    fs::rename(dir.join("away"), dir.join("volume")).unwrap();

    assert!(has(&take_and_save(&path, &own), "unsaved"));
    assert!(copies(&own).is_empty());
}

#[test]
fn a_save_elsewhere_leaves_the_copies_for_the_old_file() {
    let dir = TempDir::new("save-as");
    let own = TempDir::new("save-as-own");
    let path = dir.join("db.kdbx");
    make(&path);
    keep(&path, &own, "unsaved");
    let mut vault = open(&path, &own);
    assert!(vault.take_in_waiting_copies());
    vault.save_as(dir.join("elsewhere.kdbx")).unwrap();
    assert!(!vault.has_waiting_copies_taken());
    vault.add_simple("later", "u", "p");
    vault.save().unwrap();
    assert_eq!(copies(&own).len(), 1);
    assert!(has(&take_and_save(&path, &own), "unsaved"));
}

#[test]
fn without_an_own_folder_no_copy_is_kept_or_taken() {
    let dir = TempDir::new("none");
    let path = dir.join("db.kdbx");
    make(&path);
    let mut vault = Vault::open(&path, &creds()).unwrap();
    assert!(!vault.take_in_waiting_copies());
    vault.add_simple("x", "u", "p");
    assert!(vault.keep_waiting_copy().is_err());
}

#[cfg(unix)]
#[test]
fn a_link_that_leads_elsewhere_by_now_does_not_take_the_copy_with_it() {
    let dir = TempDir::new("retarget");
    let own = TempDir::new("retarget-own");
    let a = dir.join("a.kdbx");
    let b = dir.join("b.kdbx");
    make(&a);
    make(&b);
    let other = fs::read(&b).unwrap();
    let link = dir.join("link.kdbx");
    std::os::unix::fs::symlink(&a, &link).unwrap();

    let mut vault = open(&link, &own);
    vault.add_simple("unsaved", "u", "p");
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&b, &link).unwrap();
    // The link leads to another database now: the save fails.
    assert!(vault.save().is_err());
    assert!(vault.keep_waiting_copy().unwrap());
    drop(vault);

    assert!(!open(&b, &own).take_in_waiting_copies());
    assert_eq!(fs::read(&b).unwrap(), other);
    assert!(has(&take_and_save(&a, &own), "unsaved"));
}

#[cfg(unix)]
#[test]
fn a_folder_of_copies_that_others_can_use_is_tightened() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("tighten");
    let own = TempDir::new("tighten-own");
    let path = dir.join("db.kdbx");
    make(&path);
    let folder = own.join("unsaved");
    fs::create_dir_all(&folder).unwrap();
    let set = |path: &Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    set(&folder, 0o755);
    set(&own.join(""), 0o755);
    keep(&path, &own, "unsaved");
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&folder), 0o700);
    // The own folder itself is left as it is.
    assert_eq!(mode(&own.join("")), 0o755);
}

#[test]
fn a_copy_that_cannot_be_read_is_reported_as_left() {
    let dir = TempDir::new("left");
    let own = TempDir::new("left-own");
    let path = dir.join("db.kdbx");
    make(&path);
    let report = |own: &TempDir| open(&path, own).take_in_waiting_copies_or_report();
    let nothing = TakenIn::default();
    let left = TakenIn {
        changed: false,
        left: true,
    };
    // No folder of copies, and no own folder.
    assert_eq!(report(&own), nothing);
    let mut without = Vault::open(&path, &creds()).unwrap();
    assert_eq!(without.take_in_waiting_copies_or_report(), nothing);

    keep(&path, &own, "unsaved");
    let copy = own.join("unsaved").join(&copies(&own)[0]);
    let good = fs::read(&copy).unwrap();
    let mut vault = open(&path, &own);
    let taken = TakenIn {
        changed: true,
        left: false,
    };
    assert_eq!(vault.take_in_waiting_copies_or_report(), taken);
    // One that was taken in already is not left.
    assert_eq!(vault.take_in_waiting_copies_or_report(), nothing);

    for damaged in [&b"not a database"[..], &good[..good.len() - 40], &[]] {
        fs::write(&copy, damaged).unwrap();
        assert_eq!(report(&own), left, "{} bytes", damaged.len());
        assert_eq!(fs::read(&copy).unwrap(), damaged);
    }

    // Another key: deleted, not left.
    let other = Credentials::password("another");
    let mut theirs = Vault::open(&path, &creds()).unwrap();
    let bytes = {
        theirs.set_credentials(other).unwrap();
        theirs.to_bytes().unwrap()
    };
    fs::write(&copy, bytes).unwrap();
    assert_eq!(report(&own), nothing);
    assert!(copies(&own).is_empty());

    // A link and a folder with the name of a copy are not copies.
    #[cfg(unix)]
    {
        let target = dir.join("target");
        fs::write(&target, &good).unwrap();
        std::os::unix::fs::symlink(&target, &copy).unwrap();
        assert_eq!(report(&own), nothing);
        fs::remove_file(&copy).unwrap();
    }
    fs::create_dir(&copy).unwrap();
    assert_eq!(report(&own), nothing);

    // A folder of copies that cannot be read may hold one. (Windows may answer that a file in
    // the folder's place is not found.)
    #[cfg(unix)]
    {
        fs::remove_dir_all(own.join("unsaved")).unwrap();
        fs::write(own.join("unsaved"), b"not a folder").unwrap();
        assert_eq!(report(&own), left);
    }
}

#[cfg(unix)]
#[test]
fn a_copy_without_read_permission_is_left() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("denied");
    let own = TempDir::new("denied-own");
    let path = dir.join("db.kdbx");
    make(&path);
    keep(&path, &own, "unsaved");
    let copy = own.join("unsaved").join(&copies(&own)[0]);
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o000)).unwrap();
    // Root reads it all the same.
    if fs::read(&copy).is_ok() {
        return;
    }
    assert!(open(&path, &own).take_in_waiting_copies_or_report().left);
    assert!(copy.exists());
}
