//! Opening, creating, saving to bytes, and the dirty flag.

mod common;

use common::*;
use vault::{Credentials, Error, Filter, Vault};

const PASSWORD: &str = "lifecycle-secret-password";

#[test]
fn create_to_bytes_from_bytes_round_trip() {
    let credentials = Credentials::password(PASSWORD);
    let vault = Vault::create(&credentials, "My passwords").unwrap();

    let root = vault.groups().root;
    assert_eq!(root.name, "My passwords");
    assert_eq!((root.entry_count, root.total_count), (0, 0));
    assert!(root.children.is_empty());
    assert!(vault.entries(Filter::All).is_empty());
    assert_eq!(vault.recycle_bin(), None);
    assert_eq!(vault.path(), None);

    let bytes = vault.to_bytes().unwrap();
    let version = kdbx::version(&bytes).unwrap();
    assert_eq!(version.to_string(), "KDBX4.1");

    let reopened = Vault::from_bytes(&bytes, &credentials).unwrap();
    assert_eq!(reopened.groups().root.name, "My passwords");
    assert_eq!(reopened.groups().root.id, root.id);
    assert!(reopened.entries(Filter::All).is_empty());

    assert!(matches!(
        Vault::from_bytes(&bytes, &Credentials::password("other")),
        Err(Error::WrongCredentials)
    ));
}

#[test]
fn create_needs_credentials() {
    assert!(matches!(
        Vault::create(&Credentials::default(), "x"),
        Err(Error::NoCredentials)
    ));
}

#[test]
fn create_with_a_key_file_only() {
    let credentials = Credentials::default().with_key_file(b"some key file content".to_vec());
    let vault = Vault::create(&credentials, "Keyed").unwrap();
    let bytes = vault.to_bytes().unwrap();
    assert_eq!(
        Vault::from_bytes(&bytes, &credentials)
            .unwrap()
            .groups()
            .root
            .name,
        "Keyed"
    );
}

#[test]
fn added_entries_survive_a_round_trip() {
    let credentials = Credentials::password(PASSWORD);
    let mut vault = Vault::create(&credentials, "Db").unwrap();
    let id = vault.add_simple("Mail", "me@example.com", "entry-password-123");

    let bytes = vault.to_bytes().unwrap();
    let reopened = Vault::from_bytes(&bytes, &credentials).unwrap();
    let list = reopened.entries(Filter::All);
    assert_eq!(titles(&list), ["Mail"]);
    assert_eq!(list[0].id, id);
    assert_eq!(list[0].username, "me@example.com");
    assert_eq!(list[0].group, reopened.groups().root.id);
    assert_eq!(reopened.groups().root.entry_count, 1);

    let view = reopened.entry(id).unwrap();
    assert!(!format!("{list:?}{view:?}").contains("entry-password-123"));
}

#[test]
fn is_dirty_follows_changes() {
    let path = samples().join("keepassxc/xml-rich.kdbx");
    let mut vault = Vault::open(&path, &credentials(&path)).unwrap();
    assert!(!vault.is_dirty());
    // Made absolute, which on Windows also takes the `..` out of the samples' path.
    let absolute = std::path::absolute(&path).unwrap();
    assert_eq!(vault.path(), Some(absolute.as_path()));

    // Reading and serialising leave it alone.
    vault.groups();
    vault.entries(Filter::All);
    vault.to_bytes().unwrap();
    assert!(!vault.is_dirty());

    let before = vault.entries(Filter::All).len();
    let id = vault.add_simple("New", "u", "p");
    assert!(vault.is_dirty());
    assert_eq!(vault.entries(Filter::All).len(), before + 1);
    assert_eq!(vault.entry(id).unwrap().summary.title, "New");

    // A vault made from bytes has no path and starts clean; a new one starts dirty.
    let bytes = vault.to_bytes().unwrap();
    let from_bytes = Vault::from_bytes(&bytes, &credentials(&path)).unwrap();
    assert!(!from_bytes.is_dirty());
    assert_eq!(from_bytes.path(), None);
    assert!(
        Vault::create(&Credentials::password("x"), "n")
            .unwrap()
            .is_dirty()
    );
}

#[test]
fn open_writes_nothing_and_remembers_the_path() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let credentials = Credentials::password(PASSWORD);
    let bytes = Vault::create(&credentials, "On disk")
        .unwrap()
        .to_bytes()
        .unwrap();
    let path = dir.join("lifecycle-open.kdbx");
    std::fs::write(&path, &bytes).unwrap();

    let vault = Vault::open(&path, &credentials).unwrap();
    assert_eq!(vault.path(), Some(path.as_path()));
    assert_eq!(vault.groups().root.name, "On disk");
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    vault.lock();
}

#[test]
fn debug_output_shows_no_credentials() {
    let credentials = Credentials::password(PASSWORD);
    let mut vault = Vault::create(&credentials, "Db").unwrap();
    vault.add_simple("t", "u", "entry-password-123");
    let printed = format!("{vault:?}");
    assert!(printed.contains("dirty"));
    assert!(!printed.contains(PASSWORD) && !printed.contains("entry-password-123"));
}

// ---- credentials ---------------------------------------------------------------------------

#[test]
fn credentials_say_what_they_hold_and_print_nothing_of_it() {
    let both =
        Credentials::password("hunter2-very-secret").with_key_file(b"key-bytes-xyz".to_vec());
    assert!(both.has_password() && both.has_key_file() && !both.is_empty());
    let printed = format!("{both:?} {both:#?}");
    for secret in [
        "hunter2-very-secret",
        "key-bytes-xyz",
        "hunter2",
        "[107, 101, 121",
    ] {
        assert!(!printed.contains(secret), "{secret}");
    }
    assert!(printed.contains("<set>"));

    let password = Credentials::password(String::from("x"));
    assert!(password.has_password() && !password.has_key_file());
    let key = Credentials::key_file(vec![1, 2, 3]);
    assert!(!key.has_password() && key.has_key_file());
    assert!(format!("{key:?}").contains("<none>"));
    let nothing = Credentials::default();
    assert!(nothing.is_empty() && !nothing.has_password() && !nothing.has_key_file());
    // An empty password is still a password.
    assert!(Credentials::password("").has_password());
    assert!(!Credentials::password("").is_empty());

    let replaced = both.with_password("other");
    assert!(replaced.has_password() && replaced.has_key_file());
}

#[test]
fn a_vault_prints_no_key_file_bytes() {
    let credentials = Credentials::key_file(b"some-private-key-file-content".to_vec());
    let vault = Vault::create(&credentials, "Db").unwrap();
    assert!(!format!("{vault:?}").contains("private-key-file"));
}

// ---- the empty password --------------------------------------------------------------------

const KEY_FILE: &[u8] = b"a key file for the empty password tests";

/// A KDBX 4 database that the key file alone unlocks.
fn key_file_only_database() -> Vec<u8> {
    let mut db = kdbx::new_database("Key only");
    db.root_mut().add_entry().set_unprotected("Title", "Inside");
    kdbx::save(&db, &Credentials::key_file(KEY_FILE.to_vec())).unwrap()
}

#[test]
fn an_empty_password_next_to_a_key_file_is_tried_without_the_password() {
    let bytes = key_file_only_database();

    // KeePassXC: an empty password box means no password.
    let empty = Credentials::password("").with_key_file(KEY_FILE.to_vec());
    let db = kdbx::open(&bytes, &empty).unwrap();
    assert_eq!(db.root().name, "Key only");

    // The vault opens it as well, and keeps the credentials that worked: saving must not
    // add an empty password to the database.
    let vault = Vault::from_bytes(&bytes, &empty).unwrap();
    assert_eq!(titles(&vault.entries(Filter::All)), ["Inside"]);
    let saved = vault.to_bytes().unwrap();
    let key_only = Credentials::key_file(KEY_FILE.to_vec());
    assert!(Vault::from_bytes(&saved, &key_only).is_ok());
    assert!(kdbx::open(&saved, &key_only).is_ok());

    // The retry changes nothing else: other passwords stay wrong, as does a wrong key file,
    // and without a key file there is nothing to retry.
    let wrong_password = Credentials::password("not-empty").with_key_file(KEY_FILE.to_vec());
    assert!(matches!(
        kdbx::open(&bytes, &wrong_password),
        Err(kdbx::Error::WrongCredentials)
    ));
    let wrong_key = Credentials::password("").with_key_file(b"another key file".to_vec());
    assert!(matches!(
        kdbx::open(&bytes, &wrong_key),
        Err(kdbx::Error::WrongCredentials)
    ));
    assert!(matches!(
        kdbx::open(&bytes, &Credentials::password("")),
        Err(kdbx::Error::WrongCredentials)
    ));
    assert!(matches!(
        Vault::from_bytes(&bytes, &wrong_key),
        Err(Error::WrongCredentials)
    ));
}

#[test]
fn an_empty_password_that_is_real_still_opens_first() {
    // KeePass 2 can use "" as a password, with or without a key file.
    let mut db = kdbx::new_database("Empty password");
    db.root_mut().add_entry().set_unprotected("Title", "Inside");
    let both = Credentials::password("").with_key_file(KEY_FILE.to_vec());
    let bytes = kdbx::save(&db, &both).unwrap();
    assert!(kdbx::open(&bytes, &both).is_ok());
    // Without the empty password it does not open.
    assert!(matches!(
        kdbx::open(&bytes, &Credentials::key_file(KEY_FILE.to_vec())),
        Err(kdbx::Error::WrongCredentials)
    ));
    // The vault keeps the empty password it opened with, so a save keeps the database as it was.
    let vault = Vault::from_bytes(&bytes, &both).unwrap();
    assert!(kdbx::open(&vault.to_bytes().unwrap(), &both).is_ok());

    let alone = Credentials::password("");
    let bytes = kdbx::save(&db, &alone).unwrap();
    assert!(Vault::from_bytes(&bytes, &alone).is_ok());
}

#[test]
fn create_drops_an_empty_password_next_to_a_key_file() {
    let credentials = Credentials::password("").with_key_file(KEY_FILE.to_vec());
    let bytes = Vault::create(&credentials, "Created")
        .unwrap()
        .to_bytes()
        .unwrap();
    // As KeePassXC would write it: the key file alone unlocks it.
    assert!(kdbx::open(&bytes, &Credentials::key_file(KEY_FILE.to_vec())).is_ok());
}

// ---- a new database ------------------------------------------------------------------------

#[test]
fn new_database_sets_its_metadata() {
    let before = kdbx::db::Times::now();
    let db = kdbx::new_database("Fresh");
    let after = kdbx::db::Times::now();
    let in_window = |t: Option<_>| {
        let t = t.expect("a time");
        before <= t && t <= after
    };
    let meta = &db.meta;
    assert!(in_window(meta.settings_changed));
    assert!(in_window(meta.database_name_changed));
    assert!(in_window(meta.database_description_changed));
    assert!(in_window(meta.default_username_changed));
    assert!(in_window(meta.master_key_changed));
    assert!(in_window(meta.recyclebin_changed));
    assert!(in_window(meta.entry_templates_group_changed));
    assert_eq!(
        meta.memory_protection,
        Some(kdbx::db::MemoryProtection {
            protect_title: false,
            protect_username: false,
            protect_password: true,
            protect_url: false,
            protect_notes: false,
        })
    );
    assert_eq!(meta.recyclebin_enabled, Some(true));
    assert_eq!(meta.database_name.as_deref(), Some("Fresh"));

    // And it stays that way through the file.
    let credentials = Credentials::password(PASSWORD);
    let reopened = kdbx::open(&kdbx::save(&db, &credentials).unwrap(), &credentials).unwrap();
    assert_eq!(reopened.meta.memory_protection, meta.memory_protection);
    assert_eq!(reopened.meta.settings_changed, meta.settings_changed);
    assert_eq!(reopened.meta.master_key_changed, meta.master_key_changed);
    assert_eq!(reopened.meta.recyclebin_changed, meta.recyclebin_changed);
}

// ---- another client ------------------------------------------------------------------------

const KEEPASSXC_CLI: &str = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli";

/// A database made by `Vault::create` must open in KeePassXC. Needs the app; run with
/// `cargo test -p vault --test lifecycle -- --ignored`.
#[test]
#[ignore = "needs KeePassXC installed"]
fn keepassxc_opens_a_created_database() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    if !std::path::Path::new(KEEPASSXC_CLI).exists() {
        eprintln!("SKIPPED: {KEEPASSXC_CLI} is not installed, nothing was checked");
        return;
    }
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("keepassxc-check");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("created.kdbx");
    let credentials = Credentials::password(PASSWORD);
    let mut vault = Vault::create(&credentials, "Made by Keedex").unwrap();
    vault.add_simple("Mail", "me@example.com", "entry-password-123");
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();

    let mut child = Command::new(KEEPASSXC_CLI)
        .args(["db-info"])
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    println!("stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(output.status.success(), "keepassxc-cli failed: {stderr}");
    assert!(stdout.contains("Made by Keedex"), "{stdout}");
    assert!(stdout.contains("Cipher: AES"), "{stdout}");
    assert!(stdout.contains("KDF: Argon2d"), "{stdout}");
    assert!(stdout.contains("Number of entries: 1"), "{stdout}");

    // And it lists the entry.
    let mut child = Command::new(KEEPASSXC_CLI)
        .args(["ls"])
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASSWORD}\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Mail"));
}
