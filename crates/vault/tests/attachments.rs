//! Attachments: reading, adding, replacing, renaming and removing them, sharing in the pool,
//! history, and other clients.
//!
//! Tests use `Vault::create` or temporary copies of the samples; nothing under `samples/` is ever
//! written, and no network is used. The tests of the section "another client" run KeePassXC's
//! `keepassxc-cli`: where it is not installed they print a conspicuous `SKIPPED` banner and pass,
//! and with the environment variable `KEEDEX_REQUIRE_KEEPASSXC=1` they fail instead.

mod common;

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use common::*;
use sha2::{Digest, Sha256};
use vault::{
    Credentials, EntryId, Error, Filter, HistoryLimits, NewEntry, OpenOptions, TextInput, Vault,
};

// ---- helpers -------------------------------------------------------------------------------

const PASSWORD: &str = "attachments-test-password";

fn creds() -> Credentials {
    Credentials::password(PASSWORD)
}

fn secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// Save and open again: what a user gets after closing and reopening the file.
fn reopen(vault: &Vault) -> Vault {
    Vault::from_bytes(&vault.to_bytes().unwrap(), &creds()).unwrap()
}

/// A new database, saved and opened again, so that it is clean.
fn fresh() -> Vault {
    reopen(&Vault::create(&creds(), "Attachments").unwrap())
}

/// The database as the file holds it, for looking at the pool.
fn raw(vault: &Vault) -> kdbx::Database {
    kdbx::open(&vault.to_bytes().unwrap(), &creds()).unwrap()
}

/// How many items the attachment pool of the saved file has.
fn pool(vault: &Vault) -> usize {
    raw(vault).num_attachments()
}

fn add(vault: &mut Vault, title: &str) -> EntryId {
    let root = vault.groups().root.id;
    vault
        .add_entry(root, NewEntry::new(title).with_password("first-password"))
        .unwrap()
}

fn names(vault: &Vault, id: EntryId) -> Vec<String> {
    vault
        .entry(id)
        .unwrap()
        .attachments
        .into_iter()
        .map(|a| a.name)
        .collect()
}

fn history_len(vault: &Vault, id: EntryId) -> usize {
    vault.entry(id).unwrap().history.len()
}

fn bytes_of(vault: &Vault, id: EntryId, name: &str) -> Vec<u8> {
    vault.attachment(id, name).unwrap().expose().to_vec()
}

fn sha(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

/// A scratch directory, removed on drop.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "keedex-attachments-{tag}-{}-{}",
            std::process::id(),
            secs()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str) -> std::path::PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---- reading and adding --------------------------------------------------------------------

#[test]
fn an_added_attachment_is_listed_read_back_and_survives_a_save() {
    let scratch = Scratch::new("add");
    let path = scratch.file("db.kdbx");
    let mut vault = fresh();
    let id = add(&mut vault, "With file");
    let mut vault = reopen(&vault);
    let before = secs();

    vault
        .add_attachment(id, "notes.txt", b"hello attachment")
        .unwrap();

    assert!(vault.is_dirty());
    let view = vault.entry(id).unwrap();
    assert_eq!(view.attachments.len(), 1);
    assert_eq!(view.attachments[0].name, "notes.txt");
    assert_eq!(view.attachments[0].size, 16u64);
    assert!(view.summary.has_attachments);
    assert_eq!(bytes_of(&vault, id, "notes.txt"), b"hello attachment");
    // One tracked edit: the entry as it was, without the attachment, is the one history version.
    assert_eq!(view.history.len(), 1);
    assert!(view.history[0].attachments.is_empty());
    assert!(view.times.modified.unwrap() >= before);

    vault.save_as(&path).unwrap();
    let again = Vault::open(&path, &creds()).unwrap();
    assert_eq!(names(&again, id), ["notes.txt"]);
    assert_eq!(bytes_of(&again, id, "notes.txt"), b"hello attachment");
    assert_eq!(again.entry(id).unwrap().history.len(), 1);
}

#[test]
fn every_byte_value_and_an_empty_attachment_round_trip() {
    let mut vault = fresh();
    let id = add(&mut vault, "Bytes");
    let all: Vec<u8> = (0..=255u8).cycle().take(256 * 40).collect();
    vault.add_attachment(id, "all-bytes.bin", &all).unwrap();
    vault.add_attachment(id, "empty.dat", &[]).unwrap();
    // Text that looks like markup or like a text encoding does not matter.
    vault
        .add_attachment(id, "xml.txt", b"<a>&amp;</a>\r\n\0\xEF\xBB\xBF\xFF\xFE")
        .unwrap();

    let vault = reopen(&vault);
    assert_eq!(bytes_of(&vault, id, "all-bytes.bin"), all);
    assert_eq!(bytes_of(&vault, id, "empty.dat"), Vec::<u8>::new());
    assert_eq!(
        bytes_of(&vault, id, "xml.txt"),
        b"<a>&amp;</a>\r\n\0\xEF\xBB\xBF\xFF\xFE"
    );
    let view = vault.entry(id).unwrap();
    assert_eq!(view.attachments[0].size, 256u64 * 40);
    assert_eq!(view.attachments[1].size, 0);
    assert_eq!(vault.attachment(id, "empty.dat").unwrap().len(), 0);
    assert!(vault.attachment(id, "empty.dat").unwrap().is_empty());
}

#[test]
fn reading_what_is_not_there_is_an_error() {
    let mut vault = fresh();
    let id = add(&mut vault, "Read");
    vault.add_attachment(id, "Case.txt", b"x").unwrap();
    let vault = reopen(&vault);

    assert!(matches!(
        vault.attachment(id, "case.txt"),
        Err(Error::AttachmentNotFound(name)) if name == "case.txt"
    ));
    let missing = EntryId::from_uuid(uuid::Uuid::from_u128(7));
    assert!(matches!(
        vault.attachment(missing, "Case.txt"),
        Err(Error::EntryNotFound(_))
    ));
    let handle = vault.entry(id).unwrap().history[0].handle();
    assert!(matches!(
        vault.history_attachment(id, handle, "Case.txt"),
        Err(Error::AttachmentNotFound(_))
    ));
    let bad = vault::HistoryRef::new(9, None);
    assert!(matches!(
        vault.history_attachment(id, bad, "Case.txt"),
        Err(Error::HistoryNotFound { index: 9, .. })
    ));
}

#[test]
fn secret_bytes_print_nothing() {
    let mut vault = fresh();
    let id = add(&mut vault, "Secret");
    vault
        .add_attachment(id, "passport.png", b"top-secret-scan")
        .unwrap();
    let secret = vault.attachment(id, "passport.png").unwrap();
    let shown = format!("{secret:?} {secret:#?}");
    assert!(!shown.contains("top-secret"), "{shown}");
    assert!(!shown.contains("116"), "{shown}");
    assert!(!format!("{:?}", vault.entry(id).unwrap()).contains("top-secret"));
}

// ---- names and refusals --------------------------------------------------------------------

#[test]
fn refused_names_and_data_change_nothing() {
    let mut vault = fresh();
    let id = add(&mut vault, "Refusals");
    vault.add_attachment(id, "exists.txt", b"data").unwrap();
    vault.add_attachment(id, "second.txt", b"2").unwrap();
    let mut vault = reopen(&vault);
    let history = history_len(&vault, id);

    for bad in [
        "", "  ", "\t", ".", "..", "a/b", "/", "a\\b", "..\\x", "../x",
    ] {
        assert!(
            matches!(
                vault.add_attachment(id, bad, b"x"),
                Err(Error::InvalidAttachmentName(ref name)) if name == bad
            ),
            "{bad:?}"
        );
        assert!(matches!(
            vault.rename_attachment(id, "exists.txt", bad),
            Err(Error::InvalidAttachmentName(_))
        ));
    }
    for bad in ["a\u{1}b", "\u{0}", "x\u{FFFE}", "tab\u{B}"] {
        assert!(
            matches!(
                vault.add_attachment(id, bad, b"x"),
                Err(Error::InvalidText {
                    what: TextInput::AttachmentName
                })
            ),
            "{bad:?}"
        );
        assert!(matches!(
            vault.rename_attachment(id, "exists.txt", bad),
            Err(Error::InvalidText {
                what: TextInput::AttachmentName
            })
        ));
    }
    assert!(matches!(
        vault.add_attachment(id, "exists.txt", b"other"),
        Err(Error::AttachmentExists(name)) if name == "exists.txt"
    ));
    assert!(matches!(
        vault.rename_attachment(id, "second.txt", "exists.txt"),
        Err(Error::AttachmentExists(_))
    ));
    assert!(matches!(
        vault.rename_attachment(id, "nope.txt", "other.txt"),
        Err(Error::AttachmentNotFound(_))
    ));
    assert!(matches!(
        vault.replace_attachment(id, "nope.txt", b"x"),
        Err(Error::AttachmentNotFound(_))
    ));
    assert!(matches!(
        vault.remove_attachment(id, "nope.txt"),
        Err(Error::AttachmentNotFound(_))
    ));
    let nobody = EntryId::from_uuid(uuid::Uuid::from_u128(1));
    assert!(matches!(
        vault.add_attachment(nobody, "a.txt", b"x"),
        Err(Error::EntryNotFound(_))
    ));
    assert!(matches!(
        vault.replace_attachment(nobody, "a.txt", b"x"),
        Err(Error::EntryNotFound(_))
    ));
    assert!(matches!(
        vault.rename_attachment(nobody, "a.txt", "b.txt"),
        Err(Error::EntryNotFound(_))
    ));
    assert!(matches!(
        vault.remove_attachment(nobody, "a.txt"),
        Err(Error::EntryNotFound(_))
    ));

    // A refused call changes nothing: not the dirty flag, the history, the names, the data.
    assert!(!vault.is_dirty());
    assert_eq!(history_len(&vault, id), history);
    assert_eq!(names(&vault, id), ["exists.txt", "second.txt"]);
    assert_eq!(bytes_of(&vault, id, "exists.txt"), b"data");
}

#[test]
fn a_name_another_program_wrote_can_be_repaired_by_renaming_it() {
    // A name with a slash cannot be added, but one that is there can be renamed or removed.
    let mut db = kdbx::new_database("Names");
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected("Title", "odd");
            e.add_attachment("dir/file.txt", kdbx::db::Value::unprotected(b"x".to_vec()));
        })
        .id();
    let id = EntryId::from_uuid(id.uuid());
    let mut vault = Vault::from_bytes(&kdbx::save(&db, &creds()).unwrap(), &creds()).unwrap();
    assert_eq!(bytes_of(&vault, id, "dir/file.txt"), b"x");
    assert!(
        vault
            .rename_attachment(id, "dir/file.txt", "file.txt")
            .unwrap()
    );
    assert_eq!(names(&vault, id), ["file.txt"]);
    assert_eq!(
        vault
            .history_attachment(
                id,
                vault.entry(id).unwrap().history[0].handle(),
                "dir/file.txt"
            )
            .unwrap()
            .expose(),
        b"x"
    );
}

#[test]
fn an_attachment_over_the_size_a_database_may_hold_is_refused_when_it_is_added() {
    let options = OpenOptions::default().with_max_decompressed_bytes(10_000);
    let mut vault = fresh();
    let id = add(&mut vault, "Limit");
    let mut vault = reopen_with(&vault, &options);

    let too_big = vec![7u8; 10_001];
    assert!(matches!(
        vault.add_attachment(id, "big.bin", &too_big),
        Err(Error::AttachmentTooLarge { limit: 10_000 })
    ));
    assert!(!vault.is_dirty());
    assert!(names(&vault, id).is_empty());
    let message = vault
        .add_attachment(id, "big.bin", &too_big)
        .unwrap_err()
        .to_string();
    assert!(message.contains("larger than"), "{message}");

    // Exactly the limit is not over it; it fits the file only if the rest does too, which the
    // save's own check says.
    vault.add_attachment(id, "small.bin", &[1u8; 100]).unwrap();
    assert!(matches!(
        vault.replace_attachment(id, "small.bin", &too_big),
        Err(Error::AttachmentTooLarge { limit: 10_000 })
    ));
    assert_eq!(bytes_of(&vault, id, "small.bin"), vec![1u8; 100]);
    let at_the_limit = vec![2u8; 10_000];
    vault
        .replace_attachment(id, "small.bin", &at_the_limit)
        .unwrap();
}

fn reopen_with(vault: &Vault, options: &OpenOptions) -> Vault {
    Vault::from_bytes_with(&vault.to_bytes().unwrap(), &creds(), options).unwrap()
}

// ---- one tracked edit per call -------------------------------------------------------------

#[test]
fn every_write_is_one_history_version() {
    let mut vault = fresh();
    let id = add(&mut vault, "Steps");
    let mut vault = reopen(&vault);
    assert_eq!(history_len(&vault, id), 0);

    vault.add_attachment(id, "a.txt", b"one").unwrap();
    assert_eq!(history_len(&vault, id), 1);
    vault.add_attachment(id, "b.txt", b"two").unwrap();
    assert_eq!(history_len(&vault, id), 2);
    assert!(vault.replace_attachment(id, "a.txt", b"uno").unwrap());
    assert_eq!(history_len(&vault, id), 3);
    assert!(vault.rename_attachment(id, "a.txt", "c.txt").unwrap());
    assert_eq!(history_len(&vault, id), 4);
    vault.remove_attachment(id, "b.txt").unwrap();
    assert_eq!(history_len(&vault, id), 5);

    // The versions hold what the entry had when each call began.
    let view = vault.entry(id).unwrap();
    let listing = |i: usize| -> Vec<(String, u64)> {
        view.history[i]
            .attachments
            .iter()
            .map(|a| (a.name.clone(), a.size))
            .collect()
    };
    assert!(listing(0).is_empty());
    assert_eq!(listing(1), [("a.txt".to_string(), 3)]);
    assert_eq!(
        listing(2),
        [("a.txt".to_string(), 3), ("b.txt".to_string(), 3)]
    );
    assert_eq!(
        listing(3),
        [("a.txt".to_string(), 3), ("b.txt".to_string(), 3)]
    );
    assert_eq!(
        listing(4),
        [("c.txt".to_string(), 3), ("b.txt".to_string(), 3)]
    );
    assert_eq!(names(&vault, id), ["c.txt"]);

    // And all of it survives a save.
    let vault = reopen(&vault);
    assert_eq!(history_len(&vault, id), 5);
    assert_eq!(bytes_of(&vault, id, "c.txt"), b"uno");
}

#[test]
fn the_times_of_the_entry_are_updated() {
    let mut vault = fresh();
    let id = add(&mut vault, "Times");
    let mut vault = reopen(&vault);
    let before = secs();
    vault.add_attachment(id, "a.txt", b"x").unwrap();
    let modified = vault.entry(id).unwrap().times.modified.unwrap();
    assert!(modified >= before && modified <= secs());
    // The version the call filed keeps the time the entry had before.
    let old = vault.entry(id).unwrap().history[0].modified.unwrap();
    assert!(old <= modified);
}

// ---- replace and rename --------------------------------------------------------------------

#[test]
fn replace_overwrites_keeps_the_place_and_files_the_old_data() {
    let mut vault = fresh();
    let id = add(&mut vault, "Replace");
    vault.add_attachment(id, "first.txt", b"v1").unwrap();
    vault.add_attachment(id, "second.txt", b"s").unwrap();
    let mut vault = reopen(&vault);
    let history = history_len(&vault, id);

    assert!(
        vault
            .replace_attachment(id, "first.txt", b"version two")
            .unwrap()
    );
    assert_eq!(names(&vault, id), ["first.txt", "second.txt"]);
    assert_eq!(bytes_of(&vault, id, "first.txt"), b"version two");
    assert_eq!(vault.entry(id).unwrap().attachments[0].size, 11);
    assert_eq!(history_len(&vault, id), history + 1);
    let last = vault.entry(id).unwrap().history.last().unwrap().handle();
    assert_eq!(
        vault
            .history_attachment(id, last, "first.txt")
            .unwrap()
            .expose(),
        b"v1"
    );

    // The same bytes again: nothing at all happens.
    let mut vault = reopen(&vault);
    let history = history_len(&vault, id);
    assert!(
        !vault
            .replace_attachment(id, "first.txt", b"version two")
            .unwrap()
    );
    assert!(!vault.is_dirty());
    assert_eq!(history_len(&vault, id), history);
}

#[test]
fn rename_keeps_the_data_the_order_and_the_old_name_in_history() {
    let mut vault = fresh();
    let id = add(&mut vault, "Rename");
    for (name, data) in [("a", "1"), ("b", "2"), ("c", "3"), ("d", "4")] {
        vault.add_attachment(id, name, data.as_bytes()).unwrap();
    }
    let mut vault = reopen(&vault);
    let history = history_len(&vault, id);
    let pool_before = pool(&vault);

    assert!(vault.rename_attachment(id, "b", "renamed.txt").unwrap());
    assert_eq!(names(&vault, id), ["a", "renamed.txt", "c", "d"]);
    assert_eq!(bytes_of(&vault, id, "renamed.txt"), b"2");
    assert_eq!(bytes_of(&vault, id, "c"), b"3");
    assert_eq!(bytes_of(&vault, id, "d"), b"4");
    assert_eq!(history_len(&vault, id), history + 1);
    let last = vault.entry(id).unwrap().history.last().unwrap().handle();
    assert_eq!(
        vault.history_attachment(id, last, "b").unwrap().expose(),
        b"2"
    );
    assert_eq!(pool(&vault), pool_before);

    // Renaming the last one, and to the same name.
    assert!(vault.rename_attachment(id, "d", "z").unwrap());
    assert_eq!(names(&vault, id), ["a", "renamed.txt", "c", "z"]);
    let mut vault = reopen(&vault);
    let history = history_len(&vault, id);
    assert!(!vault.rename_attachment(id, "z", "z").unwrap());
    assert!(!vault.is_dirty());
    assert_eq!(history_len(&vault, id), history);
    assert_eq!(names(&vault, id), ["a", "renamed.txt", "c", "z"]);
}

#[test]
fn rename_loses_nothing_when_the_history_keeps_no_versions() {
    let mut vault = fresh();
    let id = add(&mut vault, "NoHistory");
    for (name, data) in [("a", "1"), ("b", "2"), ("c", "3")] {
        vault.add_attachment(id, name, data.as_bytes()).unwrap();
    }
    vault.set_history_limits(HistoryLimits::new(Some(0), None));
    let mut vault = reopen(&vault);
    vault.rename_attachment(id, "a", "x").unwrap();
    let vault = reopen(&vault);
    assert_eq!(names(&vault, id), ["x", "b", "c"]);
    assert_eq!(bytes_of(&vault, id, "x"), b"1");
    assert_eq!(bytes_of(&vault, id, "b"), b"2");
    assert_eq!(bytes_of(&vault, id, "c"), b"3");
    assert_eq!(history_len(&vault, id), 0);
}

// ---- remove and history --------------------------------------------------------------------

#[test]
fn a_removed_attachment_stays_in_history_and_can_be_read_there() {
    let mut vault = fresh();
    let id = add(&mut vault, "Remove");
    vault.add_attachment(id, "keep.txt", b"keep").unwrap();
    vault
        .add_attachment(id, "gone.bin", &[0, 1, 2, 255])
        .unwrap();
    let mut vault = reopen(&vault);
    assert_eq!(pool(&vault), 2);

    vault.remove_attachment(id, "gone.bin").unwrap();
    assert_eq!(names(&vault, id), ["keep.txt"]);
    assert!(matches!(
        vault.attachment(id, "gone.bin"),
        Err(Error::AttachmentNotFound(_))
    ));
    // The version the removal filed has it, and its listing says so.
    let view = vault.entry(id).unwrap();
    let last = view.history.last().unwrap();
    assert_eq!(
        last.attachments
            .iter()
            .map(|a| (a.name.as_str(), a.size))
            .collect::<Vec<_>>(),
        [("keep.txt", 4), ("gone.bin", 4)]
    );
    assert_eq!(
        vault
            .history_attachment(id, last.handle(), "gone.bin")
            .unwrap()
            .expose(),
        [0, 1, 2, 255]
    );
    // The data is still in the file, for the history.
    let vault = reopen(&vault);
    assert_eq!(pool(&vault), 2);
    let last = vault.entry(id).unwrap().history.last().unwrap().handle();
    assert_eq!(
        vault
            .history_attachment(id, last, "gone.bin")
            .unwrap()
            .expose(),
        [0, 1, 2, 255]
    );
}

#[test]
fn the_data_leaves_the_pool_only_when_no_version_uses_it() {
    let mut vault = fresh();
    let id = add(&mut vault, "Pool");
    vault.add_attachment(id, "a.bin", b"payload").unwrap();
    vault.remove_attachment(id, "a.bin").unwrap();
    assert_eq!(pool(&vault), 1, "the history version still uses it");
    vault.clear_history(id).unwrap();
    assert_eq!(pool(&vault), 0);

    // With a history that keeps nothing it goes at once.
    vault.set_history_limits(HistoryLimits::new(Some(0), None));
    vault.add_attachment(id, "b.bin", b"payload").unwrap();
    assert_eq!(pool(&vault), 1);
    vault.remove_attachment(id, "b.bin").unwrap();
    assert_eq!(pool(&vault), 0);
}

#[test]
fn identical_data_is_shared_and_removing_it_from_one_entry_keeps_it_for_the_other() {
    let mut vault = fresh();
    let one = add(&mut vault, "One");
    let two = add(&mut vault, "Two");
    let data = b"the same scan, twice".to_vec();
    vault.add_attachment(one, "scan.png", &data).unwrap();
    vault
        .add_attachment(two, "copy-of-scan.png", &data)
        .unwrap();
    assert_eq!(pool(&vault), 1, "stored once");
    // Another entry with different data adds an item.
    vault
        .add_attachment(two, "other.bin", b"different")
        .unwrap();
    assert_eq!(pool(&vault), 2);

    let mut vault = reopen(&vault);
    assert_eq!(pool(&vault), 2);
    assert_eq!(bytes_of(&vault, one, "scan.png"), data);
    assert_eq!(bytes_of(&vault, two, "copy-of-scan.png"), data);

    vault.remove_attachment(one, "scan.png").unwrap();
    vault.clear_history(one).unwrap();
    assert!(names(&vault, one).is_empty());
    assert_eq!(pool(&vault), 2, "the other entry still uses it");
    assert_eq!(bytes_of(&vault, two, "copy-of-scan.png"), data);
    let vault = reopen(&vault);
    assert_eq!(bytes_of(&vault, two, "copy-of-scan.png"), data);

    // The same entry can hold one item under two names.
    let mut vault = vault;
    vault.add_attachment(two, "again.png", &data).unwrap();
    assert_eq!(pool(&vault), 2);
    vault.remove_attachment(two, "copy-of-scan.png").unwrap();
    assert_eq!(bytes_of(&vault, two, "again.png"), data);
}

#[test]
fn replacing_with_data_the_pool_has_shares_it() {
    let mut vault = fresh();
    let one = add(&mut vault, "One");
    let two = add(&mut vault, "Two");
    vault.add_attachment(one, "a.bin", b"alpha").unwrap();
    vault.add_attachment(two, "b.bin", b"beta").unwrap();
    assert_eq!(pool(&vault), 2);
    vault.replace_attachment(two, "b.bin", b"alpha").unwrap();
    assert_eq!(bytes_of(&vault, two, "b.bin"), b"alpha");
    // "beta" stays for the history version, "alpha" is shared.
    assert_eq!(pool(&vault), 2);
    vault.clear_history(two).unwrap();
    assert_eq!(pool(&vault), 1);
}

#[test]
fn restore_brings_a_removed_attachment_back_without_growing_the_pool() {
    let mut vault = fresh();
    let id = add(&mut vault, "Restore");
    vault.add_attachment(id, "a.txt", b"alpha").unwrap();
    vault.add_attachment(id, "b.txt", b"beta").unwrap();
    vault.remove_attachment(id, "a.txt").unwrap();
    vault.remove_attachment(id, "b.txt").unwrap();
    let mut vault = reopen(&vault);
    assert!(names(&vault, id).is_empty());
    let pool_before = pool(&vault);
    assert_eq!(pool_before, 2);

    // The version that had both.
    let view = vault.entry(id).unwrap();
    let both = view
        .history
        .iter()
        .find(|h| h.attachments.len() == 2)
        .unwrap()
        .handle();
    assert!(vault.restore_history(id, both).unwrap());

    assert_eq!(names(&vault, id), ["a.txt", "b.txt"]);
    assert_eq!(bytes_of(&vault, id, "a.txt"), b"alpha");
    assert_eq!(bytes_of(&vault, id, "b.txt"), b"beta");
    assert_eq!(pool(&vault), pool_before, "shared, not copied");
    let vault = reopen(&vault);
    assert_eq!(names(&vault, id), ["a.txt", "b.txt"]);
    assert_eq!(pool(&vault), pool_before);
}

#[test]
fn restore_replaces_a_name_that_holds_other_data_and_drops_names_the_version_lacks() {
    let mut vault = fresh();
    let id = add(&mut vault, "Restore2");
    vault.add_attachment(id, "same.txt", b"unchanged").unwrap();
    vault.add_attachment(id, "swap.txt", b"old data").unwrap();
    let mut vault = reopen(&vault);
    // Edit it after the version we restore.
    vault
        .replace_attachment(id, "swap.txt", b"new data")
        .unwrap();
    vault.add_attachment(id, "extra.txt", b"extra").unwrap();
    let target = vault
        .entry(id)
        .unwrap()
        .history
        .iter()
        .find(|h| h.attachments.len() == 2)
        .unwrap()
        .handle();
    assert!(vault.restore_history(id, target).unwrap());

    assert_eq!(names(&vault, id), ["same.txt", "swap.txt"]);
    assert_eq!(bytes_of(&vault, id, "same.txt"), b"unchanged");
    assert_eq!(bytes_of(&vault, id, "swap.txt"), b"old data");
    // The replaced and the dropped data are in the history versions the edits filed.
    let vault = reopen(&vault);
    assert_eq!(bytes_of(&vault, id, "swap.txt"), b"old data");
    assert_eq!(pool(&vault), 4);
}

#[test]
fn duplicate_shares_the_pool_items_of_the_original() {
    let mut vault = fresh();
    let id = add(&mut vault, "Original");
    vault.add_attachment(id, "a.bin", &[1, 2, 3]).unwrap();
    vault.add_attachment(id, "b.bin", &[4, 5, 6]).unwrap();
    let mut vault = reopen(&vault);
    assert_eq!(pool(&vault), 2);

    let copy = vault.duplicate_entry(id).unwrap();
    assert_eq!(pool(&vault), 2, "the copy points at the same items");
    assert_eq!(names(&vault, copy), ["a.bin", "b.bin"]);
    assert_eq!(bytes_of(&vault, copy, "a.bin"), [1, 2, 3]);

    // The two live their own lives afterwards.
    vault.remove_attachment(copy, "a.bin").unwrap();
    vault.replace_attachment(id, "b.bin", &[9]).unwrap();
    assert_eq!(bytes_of(&vault, id, "a.bin"), [1, 2, 3]);
    assert_eq!(bytes_of(&vault, copy, "b.bin"), [4, 5, 6]);
    assert_eq!(bytes_of(&vault, id, "b.bin"), [9]);
    let vault = reopen(&vault);
    assert_eq!(bytes_of(&vault, copy, "b.bin"), [4, 5, 6]);
}

/// The trap of restoring: the tracked edit that files the current version enforces the history
/// limits at once and can drop the very version being restored, with the pool item only it used.
/// The version is made old by the `kdbx` layer, so that the limit drops it and not the new one.
#[test]
fn restoring_with_a_history_limit_that_drops_the_version_loses_nothing() {
    for max_items in [1isize, 0] {
        let long_ago = chrono::NaiveDate::from_ymd_opt(2020, 1, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let mut db = kdbx::new_database("Trap");
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected("Title", "old title");
                e.add_attachment(
                    "only-old.txt",
                    kdbx::db::Value::protected(b"old bytes".to_vec()),
                );
                e.add_attachment(
                    "kept.txt",
                    kdbx::db::Value::protected(b"kept bytes".to_vec()),
                );
                e.times.last_modification = Some(long_ago);
            })
            .id();
        db.entry_mut(id).unwrap().edit(|e| {
            let mut tracked = e.track_changes();
            let mut now = tracked.as_mut();
            now.fields.insert(
                "Title".to_string(),
                kdbx::db::Value::unprotected("new title"),
            );
            now.remove_attachment_by_name("only-old.txt");
            now.times.last_modification = Some(kdbx::db::Times::now());
        });
        let bytes = kdbx::save(&db, &creds()).unwrap();
        let id = EntryId::from_uuid(id.uuid());
        let mut vault = Vault::from_bytes(&bytes, &creds()).unwrap();
        assert_eq!(history_len(&vault, id), 1);
        assert!(names(&vault, id) == ["kept.txt"]);
        vault.set_history_limits(HistoryLimits::new(
            Some(u32::try_from(max_items).unwrap()),
            None,
        ));

        let old = vault.entry(id).unwrap().history[0].handle();
        assert!(vault.restore_history(id, old).unwrap(), "limit {max_items}");

        assert_eq!(
            vault.entry(id).unwrap().summary.title,
            "old title",
            "limit {max_items}"
        );
        let mut listed = names(&vault, id);
        listed.sort();
        assert_eq!(listed, ["kept.txt", "only-old.txt"]);
        assert_eq!(bytes_of(&vault, id, "only-old.txt"), b"old bytes");
        assert_eq!(bytes_of(&vault, id, "kept.txt"), b"kept bytes");
        // Whatever the limit left of the history, the file holds each item once.
        let vault = reopen(&vault);
        assert_eq!(bytes_of(&vault, id, "only-old.txt"), b"old bytes");
        assert_eq!(bytes_of(&vault, id, "kept.txt"), b"kept bytes");
        assert_eq!(pool(&vault), 2, "limit {max_items}");
        assert_eq!(history_len(&vault, id), max_items as usize);
    }
}

/// The same trap with three attachments, two of which only the dropped version used, and an
/// attachment of the current entry that the version lacks. By content, whatever the limit does to
/// the pool, every name gets its own bytes, in the version's order.
#[test]
fn restoring_three_attachments_with_a_limit_that_drops_the_version_keeps_every_name_right() {
    for (max_items, pool_after) in [(1u32, 4usize), (0, 3)] {
        let long_ago = chrono::NaiveDate::from_ymd_opt(2020, 1, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let mut db = kdbx::new_database("Trap3");
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected("Title", "old title");
                for (name, bytes) in [("x", "xx"), ("y", "yy"), ("z", "zz")] {
                    e.add_attachment(name, kdbx::db::Value::protected(bytes.as_bytes().to_vec()));
                }
                e.times.last_modification = Some(long_ago);
            })
            .id();
        db.entry_mut(id).unwrap().edit(|e| {
            let mut tracked = e.track_changes();
            let mut now = tracked.as_mut();
            now.remove_attachment_by_name("x");
            now.remove_attachment_by_name("y");
            now.add_attachment("w", kdbx::db::Value::protected(b"ww".to_vec()));
            now.times.last_modification = Some(kdbx::db::Times::now());
        });
        let bytes = kdbx::save(&db, &creds()).unwrap();
        let id = EntryId::from_uuid(id.uuid());
        let mut vault = Vault::from_bytes(&bytes, &creds()).unwrap();
        assert_eq!(names(&vault, id), ["z", "w"]);
        vault.set_history_limits(HistoryLimits::new(Some(max_items), None));
        let old = vault.entry(id).unwrap().history[0].handle();
        assert!(vault.restore_history(id, old).unwrap());
        assert_eq!(names(&vault, id), ["x", "y", "z"], "limit {max_items}");
        for (name, bytes) in [("x", "xx"), ("y", "yy"), ("z", "zz")] {
            assert_eq!(bytes_of(&vault, id, name), bytes.as_bytes(), "{name}");
        }
        let vault = reopen(&vault);
        assert_eq!(names(&vault, id), ["x", "y", "z"]);
        assert_eq!(bytes_of(&vault, id, "y"), b"yy");
        assert_eq!(pool(&vault), pool_after, "limit {max_items}");
    }
}

/// An entry with `a`, `b` and `c` holding "xx", "yy" and "zz", then the edits of the reviewer's
/// reproduction: `b` and `c` swap data, `a` takes "yy", and `b` and `c` are removed. The version
/// to restore (the one that held {a: xx, b: zz, c: yy}) is returned with the entry.
fn swapped_pool(limits: Option<HistoryLimits>) -> (Vault, EntryId, vault::HistoryRef) {
    let mut vault = fresh();
    let id = add(&mut vault, "Swap");
    if let Some(limits) = limits {
        vault.set_history_limits(limits);
    }
    vault.add_attachment(id, "a", b"xx").unwrap();
    vault.add_attachment(id, "b", b"yy").unwrap();
    vault.add_attachment(id, "c", b"zz").unwrap();
    assert!(vault.replace_attachment(id, "b", b"zz").unwrap());
    assert!(vault.replace_attachment(id, "c", b"yy").unwrap());
    let before = history_len(&vault, id);
    assert!(vault.replace_attachment(id, "a", b"yy").unwrap());
    vault.remove_attachment(id, "b").unwrap();
    vault.remove_attachment(id, "c").unwrap();
    // The version the replacement of `a` filed: {a: xx, b: zz, c: yy}.
    let handle = vault.entry(id).unwrap().history[before].handle();
    for (name, want) in [("a", "xx"), ("b", "zz"), ("c", "yy")] {
        assert_eq!(
            vault.history_attachment(id, handle, name).unwrap().expose(),
            want.as_bytes()
        );
    }
    (vault, id, handle)
}

fn assert_swapped_back(vault: &Vault, id: EntryId) {
    assert_eq!(names(vault, id), ["a", "b", "c"]);
    assert_eq!(bytes_of(vault, id, "a"), b"xx");
    assert_eq!(bytes_of(vault, id, "b"), b"zz");
    assert_eq!(bytes_of(vault, id, "c"), b"yy", "c got the wrong bytes");
}

/// The history limit that keeps no versions frees an item at each removal and hands its id to the
/// next item that is added: restoring by the ids of the version swapped two attachments' data.
#[test]
fn restoring_after_the_history_was_turned_off_does_not_swap_the_bytes_of_two_attachments() {
    let (mut vault, id, handle) = swapped_pool(None);
    vault.set_history_limits(HistoryLimits::new(Some(0), None));
    assert!(vault.restore_history(id, handle).unwrap());
    assert_swapped_back(&vault, id);
    assert_swapped_back(&reopen(&vault), id);
}

/// A size limit that drops the versions: the item "yy" only the dropped version and the
/// replaced names used went with it, and was lost.
#[test]
fn restoring_with_a_size_limit_that_drops_versions_loses_no_attachment() {
    let (mut vault, id, handle) = swapped_pool(Some(HistoryLimits::new(None, Some(10_000))));
    // The entry holds a large attachment now: filing it in a version (which restoring does) is
    // over the limit, so every older version goes, the one to restore and its items with them.
    vault.add_attachment(id, "big", &[7u8; 20_000]).unwrap();
    let handle = vault
        .entry(id)
        .unwrap()
        .history
        .iter()
        .map(vault::HistoryInfo::handle)
        .find(|h| h.index == handle.index && h.modified == handle.modified)
        .expect("the version is still there before the restore");
    assert_eq!(
        vault.history_attachment(id, handle, "c").unwrap().expose(),
        b"yy"
    );
    assert!(vault.restore_history(id, handle).unwrap());
    assert_eq!(names(&vault, id), ["a", "b", "c"]);
    assert_eq!(bytes_of(&vault, id, "a"), b"xx");
    assert_eq!(bytes_of(&vault, id, "b"), b"zz");
    assert_eq!(bytes_of(&vault, id, "c"), b"yy");
    assert_swapped_back(&reopen(&vault), id);
}

#[test]
fn restore_gives_the_entry_the_attachments_in_the_order_of_the_version() {
    let mut vault = fresh();
    let id = add(&mut vault, "Order");
    // No version is dropped, so the positions of the versions stay as they are.
    vault.set_history_limits(HistoryLimits::unlimited());
    for (name, bytes) in [("a", "1"), ("b", "2"), ("c", "3")] {
        vault.add_attachment(id, name, bytes.as_bytes()).unwrap();
    }
    let before = history_len(&vault, id);
    // The entry now: c, a, b (a and b taken off and added again), then d.
    vault.remove_attachment(id, "a").unwrap();
    vault.remove_attachment(id, "b").unwrap();
    vault.add_attachment(id, "b", b"2").unwrap();
    vault.add_attachment(id, "a", b"1").unwrap();
    vault.add_attachment(id, "d", b"4").unwrap();
    assert_eq!(names(&vault, id), ["c", "b", "a", "d"]);
    // The version that had a, b, c in that order.
    let both = vault
        .entry(id)
        .unwrap()
        .history
        .iter()
        .skip(before)
        .find(|h| h.attachments.len() == 3)
        .unwrap()
        .handle();
    let pool_before = pool(&vault);
    assert!(vault.restore_history(id, both).unwrap());
    assert_eq!(names(&vault, id), ["a", "b", "c"]);
    for (name, bytes) in [("a", "1"), ("b", "2"), ("c", "3")] {
        assert_eq!(bytes_of(&vault, id, name), bytes.as_bytes());
    }
    assert_eq!(pool(&vault), pool_before, "shared, not copied");
    assert_eq!(names(&reopen(&vault), id), ["a", "b", "c"]);

    // A version that differs from the entry only by the order is a restore too.
    vault.remove_attachment(id, "a").unwrap();
    vault.add_attachment(id, "a", b"1").unwrap();
    assert_eq!(names(&vault, id), ["b", "c", "a"]);
    // The version the removal filed: a, b, c in that order.
    let ordered = {
        let history = vault.entry(id).unwrap().history;
        history[history.len() - 2].handle()
    };
    assert!(vault.restore_history(id, ordered).unwrap());
    assert_eq!(names(&vault, id), ["a", "b", "c"]);
    // The restored version is in the history still, and now is the entry's content, in the same
    // order: restoring it again changes nothing.
    let history = history_len(&vault, id);
    assert!(!vault.restore_history(id, ordered).unwrap());
    assert_eq!(history_len(&vault, id), history);
}

#[test]
fn the_entries_that_hold_the_most_history_data_are_listed() {
    let mut vault = fresh();
    let big = add(&mut vault, "Big");
    let small = add(&mut vault, "Small");
    let none = add(&mut vault, "None");
    vault.add_attachment(big, "f", &vec![1u8; 5000]).unwrap();
    vault.remove_attachment(big, "f").unwrap();
    vault.add_attachment(small, "f", &[2u8; 100]).unwrap();
    vault.remove_attachment(small, "f").unwrap();
    // Still used by the entry: not what clearing the history would free.
    vault.add_attachment(none, "f", &vec![3u8; 9000]).unwrap();
    vault.replace_attachment(none, "g", b"x").unwrap_err();
    assert_eq!(vault.largest_history(10), [(big, 5000), (small, 100)]);
    assert_eq!(vault.largest_history(1), [(big, 5000)]);
    assert!(vault.largest_history(0).is_empty());
    vault.clear_history(big).unwrap();
    assert_eq!(vault.largest_history(10), [(small, 100)]);
}

/// What a shell shows when the database has grown past the size limit through history: the
/// message says that history counts, and clearing it lets the database be saved.
#[test]
fn a_save_over_the_size_limit_says_that_history_attachments_count() {
    let scratch = Scratch::new("toolarge");
    let path = scratch.file("db.kdbx");
    let mut vault = fresh();
    let id = add(&mut vault, "Large");
    vault.save_as(&path).unwrap();
    let mut vault = Vault::open_with(
        &path,
        &creds(),
        &OpenOptions::default().with_max_decompressed_bytes(20_000),
    )
    .unwrap();
    vault.add_attachment(id, "one", &vec![1u8; 9_000]).unwrap();
    vault.add_attachment(id, "two", &vec![2u8; 9_000]).unwrap();
    vault.remove_attachment(id, "two").unwrap();
    // 18 000 bytes of attachments: 9 000 in the entry, 9 000 only in history.
    let error = vault.save().unwrap_err();
    let text = error.to_string();
    assert!(
        matches!(&error, Error::SaveVerification { reason } if matches!(**reason, Error::TooLarge { .. })),
        "{text}"
    );
    assert!(text.contains("history"), "{text}");
    assert!(text.contains("clearing the history"), "{text}");
    assert!(vault.is_dirty());
    assert_eq!(vault.largest_history(1)[0].0, id);
    vault.clear_history(id).unwrap();
    vault.save().unwrap();
}

#[test]
fn history_limits_apply_to_attachment_edits_too() {
    let mut vault = fresh();
    let id = add(&mut vault, "Limited");
    vault.set_history_limits(HistoryLimits::new(Some(1), None));
    vault.add_attachment(id, "a.txt", b"a").unwrap();
    vault.add_attachment(id, "b.txt", b"b").unwrap();
    vault.remove_attachment(id, "a.txt").unwrap();
    // One version is kept: the one before the last call, which had both.
    let view = vault.entry(id).unwrap();
    assert_eq!(view.history.len(), 1);
    assert_eq!(view.history[0].attachments.len(), 2);
    // "a.txt" is held by that version, and "b.txt" by the entry.
    let vault = reopen(&vault);
    assert_eq!(pool(&vault), 2);
    assert_eq!(names(&vault, id), ["b.txt"]);
}

// ---- the pool of a file another program wrote ----------------------------------------------

#[test]
fn a_file_with_duplicate_pool_items_is_left_alone_and_new_data_shares_one() {
    // Two pool items with the same bytes, as a client that does not deduplicate writes them. The
    // vault does not merge them when it saves (it never makes duplicates itself, so it has no
    // clean-up of its own), and the data it adds is shared with the one with the lowest ID.
    let mut db = kdbx::new_database("Dupes");
    let mut ids = Vec::new();
    for title in ["A", "B"] {
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected("Title", title);
                e.add_attachment("x.bin", kdbx::db::Value::unprotected(b"same".to_vec()));
            })
            .id();
        ids.push(EntryId::from_uuid(id.uuid()));
    }
    assert_eq!(db.num_attachments(), 2);
    let mut vault = Vault::from_bytes(&kdbx::save(&db, &creds()).unwrap(), &creds()).unwrap();
    assert_eq!(pool(&vault), 2, "left alone");

    let c = add(&mut vault, "C");
    vault.add_attachment(c, "y.bin", b"same").unwrap();
    assert_eq!(pool(&vault), 2, "shared, not added");
    assert_eq!(bytes_of(&vault, c, "y.bin"), b"same");
    let vault = reopen(&vault);
    assert_eq!(pool(&vault), 2);
    assert_eq!(bytes_of(&vault, ids[0], "x.bin"), b"same");
    assert_eq!(bytes_of(&vault, ids[1], "x.bin"), b"same");
}

#[test]
fn new_data_is_protected_in_the_file_as_keepassxc_does_for_kdbx4() {
    let mut vault = fresh();
    let id = add(&mut vault, "Flag");
    vault.add_attachment(id, "a.bin", b"flag me").unwrap();
    let db = raw(&vault);
    let entry = db.iter_all_entries().next().unwrap();
    let (_, attachment) = entry.attachments_named().next().unwrap();
    assert!(attachment.data.is_protected());
}

// ---- samples -------------------------------------------------------------------------------

/// Every attachment of a vault, in every version of every entry, by (entry, version, name):
/// name, size and SHA-256 of the bytes.
fn digests(vault: &Vault) -> BTreeMap<String, (u64, Vec<u8>)> {
    let mut out = BTreeMap::new();
    let root = vault.groups().root.id;
    for summary in vault.entries(Filter::InGroupDeep(root)) {
        let view = vault.entry(summary.id).unwrap();
        for attachment in &view.attachments {
            let data = vault.attachment(summary.id, &attachment.name).unwrap();
            assert_eq!(data.len(), attachment.size);
            out.insert(
                format!("{} current {}", summary.id, attachment.name),
                (attachment.size, sha(data.expose())),
            );
        }
        for (position, old) in view.history.iter().enumerate() {
            for attachment in &old.attachments {
                let data = vault
                    .history_attachment(summary.id, old.handle(), &attachment.name)
                    .unwrap();
                assert_eq!(data.len(), attachment.size);
                out.insert(
                    format!("{} version {position} {}", summary.id, attachment.name),
                    (attachment.size, sha(data.expose())),
                );
            }
        }
    }
    out
}

#[test]
fn every_attachment_of_every_sample_is_identical_after_a_save() {
    let scratch = Scratch::new("samples");
    let mut with_attachments = 0;
    for (number, path) in all_samples().into_iter().enumerate() {
        let credentials = credentials(&path);
        let mut vault = Vault::open(&path, &credentials).unwrap();
        let before = digests(&vault);
        if before.is_empty() {
            continue;
        }
        with_attachments += 1;
        let label = path.display().to_string();

        // Through the bytes, and through a saved file on disk.
        let again = Vault::from_bytes(&vault.to_bytes().unwrap(), &credentials).unwrap();
        assert_eq!(digests(&again), before, "{label}: to_bytes");
        let target = scratch.file(&format!("sample-{number}.kdbx"));
        vault.save_as(&target).unwrap();
        let reopened = Vault::open(&target, &credentials).unwrap();
        assert_eq!(digests(&reopened), before, "{label}: save_as");
    }
    assert!(
        with_attachments >= 10,
        "only {with_attachments} samples have attachments"
    );
}

#[test]
fn a_kdbx31_sample_gets_an_attachment_and_is_upgraded() {
    let scratch = Scratch::new("kdbx31");
    let mut tried = 0;
    for name in [
        "keepass2/keepassxc-newdatabase-kdbx31",
        "keepass2/kdbxweb-demo-kdbx31",
        "keepassxc/authpass-binaries-kdbx31",
    ] {
        let path = samples().join(format!("{name}.kdbx"));
        let credentials = credentials(&path);
        let original = std::fs::read(&path).unwrap();
        assert!(is_kdbx3(&original), "{name} is KDBX 3");
        let mut vault = Vault::open(&path, &credentials).unwrap();
        let before = digests(&vault);
        assert!(!before.is_empty(), "{name} has attachments");
        let root = vault.groups().root.id;
        let target_entry = vault.entries(Filter::InGroupDeep(root))[0].id;
        let new_data: Vec<u8> = (0..=255u8).rev().collect();
        vault
            .add_attachment(target_entry, "added-by-keedex.bin", &new_data)
            .unwrap();

        let saved = scratch.file(&format!("{}.kdbx", name.replace('/', "-")));
        vault.save_as(&saved).unwrap();
        assert!(
            !is_kdbx3(&std::fs::read(&saved).unwrap()),
            "{name} was upgraded"
        );
        let reopened = Vault::open(&saved, &credentials).unwrap();
        let after = digests(&reopened);
        for (key, value) in &before {
            assert_eq!(after.get(key), Some(value), "{name}: {key}");
        }
        assert_eq!(
            bytes_of(&reopened, target_entry, "added-by-keedex.bin"),
            new_data,
            "{name}"
        );
        // One more current attachment and one more history version (that one has the earlier
        // attachments as its own): nothing else changed.
        assert!(after.len() > before.len(), "{name}");
        tried += 1;
    }
    assert_eq!(tried, 3);
}

// ---- the save error for names that collide -------------------------------------------------

#[test]
fn the_kdbx_layer_refuses_names_that_collide_once_xml_characters_are_left_out() {
    let mut db = kdbx::new_database("Collide");
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected("Title", "collides");
            e.add_attachment("a\u{1}b.txt", kdbx::db::Value::unprotected(b"1".to_vec()));
            e.add_attachment("ab.txt", kdbx::db::Value::unprotected(b"2".to_vec()));
        })
        .id();
    let error = kdbx::save(&db, &creds()).unwrap_err();
    match error {
        kdbx::Error::NameCollision {
            kind,
            location,
            name,
        } => {
            assert_eq!(kind, kdbx::NameKind::Attachment);
            assert_eq!(location, kdbx::NameLocation::Entry(id));
            assert_eq!(name, "ab.txt");
        }
        other => panic!("{other}"),
    }
}

// ---- another client ------------------------------------------------------------------------

const KEEPASSXC_CLI: &str = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli";

/// Run `keepassxc-cli <command> <database> <rest>`. The password goes in on standard input.
fn cli(command: &str, database: &std::path::Path, rest: &[&str]) -> (bool, String, String) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(KEEPASSXC_CLI)
        .arg(command)
        .arg(database)
        .args(rest)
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
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn cli_ok(command: &str, database: &std::path::Path, rest: &[&str]) -> String {
    let (ok, out, err) = cli(command, database, rest);
    assert!(ok, "keepassxc-cli {command} {rest:?} failed: {err}");
    out
}

/// Whether `keepassxc-cli` can be run; see the module documentation for what happens when not.
fn have_keepassxc() -> bool {
    use std::io::Write;
    if std::path::Path::new(KEEPASSXC_CLI).exists() {
        return true;
    }
    assert!(
        std::env::var("KEEDEX_REQUIRE_KEEPASSXC").as_deref() != Ok("1"),
        "KEEDEX_REQUIRE_KEEPASSXC=1, but {KEEPASSXC_CLI} is not installed"
    );
    let _ = writeln!(
        std::io::stderr(),
        "\n!!!!!!!! SKIPPED: {KEEPASSXC_CLI} is not installed, so a cross-tool test checked \
         NOTHING (set KEEDEX_REQUIRE_KEEPASSXC=1 to make this a failure) !!!!!!!!\n"
    );
    false
}

fn exported(scratch: &Scratch, database: &std::path::Path, entry: &str, name: &str) -> Vec<u8> {
    let out = scratch.file("exported.bin");
    let _ = std::fs::remove_file(&out);
    cli_ok(
        "attachment-export",
        database,
        &[entry, name, out.to_str().unwrap()],
    );
    std::fs::read(&out).unwrap()
}

#[test]
fn keepassxc_exports_what_the_vault_added_also_when_it_is_shared() {
    if !have_keepassxc() {
        return;
    }
    let scratch = Scratch::new("xc-export");
    let path = scratch.file("db.kdbx");
    let mut vault = fresh();
    let one = add(&mut vault, "Entry one");
    let two = add(&mut vault, "Entry two");
    let all: Vec<u8> = (0..=255u8).cycle().take(5000).collect();
    vault.add_attachment(one, "all-bytes.bin", &all).unwrap();
    vault.add_attachment(two, "shared-copy.bin", &all).unwrap();
    vault
        .add_attachment(two, "text.txt", b"text\r\nline")
        .unwrap();
    vault.add_attachment(two, "empty.dat", &[]).unwrap();
    vault
        .replace_attachment(two, "text.txt", b"replaced text")
        .unwrap();
    vault
        .rename_attachment(two, "text.txt", "renamed.txt")
        .unwrap();
    vault.save_as(&path).unwrap();
    // The shared item, both versions of the text and the empty one: the shared item is stored once.
    assert_eq!(raw_of_file(&path).num_attachments(), 4);

    assert_eq!(exported(&scratch, &path, "Entry one", "all-bytes.bin"), all);
    assert_eq!(
        exported(&scratch, &path, "Entry two", "shared-copy.bin"),
        all
    );
    assert_eq!(
        exported(&scratch, &path, "Entry two", "renamed.txt"),
        b"replaced text"
    );
    assert_eq!(
        exported(&scratch, &path, "Entry two", "empty.dat"),
        Vec::<u8>::new()
    );

    // And KeePassXC can edit the database further without losing the shared items.
    cli_ok("edit", &path, &["-u", "someone", "Entry one"]);
    assert_eq!(
        exported(&scratch, &path, "Entry two", "shared-copy.bin"),
        all
    );
    let again = Vault::open(&path, &creds()).unwrap();
    assert_eq!(bytes_of(&again, one, "all-bytes.bin"), all);
    assert_eq!(bytes_of(&again, two, "shared-copy.bin"), all);
}

fn raw_of_file(path: &std::path::Path) -> kdbx::Database {
    kdbx::open(&std::fs::read(path).unwrap(), &creds()).unwrap()
}

#[test]
fn the_vault_reads_back_what_keepassxc_attached() {
    if !have_keepassxc() {
        return;
    }
    let scratch = Scratch::new("xc-import");
    let path = scratch.file("db.kdbx");
    let mut vault = fresh();
    let id = add(&mut vault, "Imported");
    vault.add_attachment(id, "ours.txt", b"ours").unwrap();
    vault.save_as(&path).unwrap();

    let all: Vec<u8> = (0..=255u8).chain((0..=255u8).rev()).collect();
    let import = scratch.file("import.bin");
    std::fs::write(&import, &all).unwrap();
    cli_ok(
        "attachment-import",
        &path,
        &["Imported", "theirs.bin", import.to_str().unwrap()],
    );
    let empty = scratch.file("empty.dat");
    std::fs::write(&empty, b"").unwrap();
    cli_ok(
        "attachment-import",
        &path,
        &["Imported", "theirs-empty.dat", empty.to_str().unwrap()],
    );

    let mut vault = Vault::open(&path, &creds()).unwrap();
    // (KeePassXC writes the attachments of an entry sorted by name.)
    let mut listed = names(&vault, id);
    listed.sort();
    assert_eq!(listed, ["ours.txt", "theirs-empty.dat", "theirs.bin"]);
    assert_eq!(bytes_of(&vault, id, "theirs.bin"), all);
    assert_eq!(bytes_of(&vault, id, "theirs-empty.dat"), Vec::<u8>::new());
    assert_eq!(bytes_of(&vault, id, "ours.txt"), b"ours");
    let sizes: Vec<(String, u64)> = vault
        .entry(id)
        .unwrap()
        .attachments
        .into_iter()
        .map(|a| (a.name, a.size))
        .collect();
    assert!(sizes.contains(&("theirs.bin".to_string(), 512)));

    // The vault adds data identical to one KeePassXC stored (which it flagged as it does).
    vault.add_attachment(id, "theirs-again.bin", &all).unwrap();
    assert_eq!(pool(&vault), 3);
    vault.save().unwrap();
    assert_eq!(
        exported(&scratch, &path, "Imported", "theirs-again.bin"),
        all
    );
}

// ---- Debug and size of the listing ---------------------------------------------------------

#[test]
fn the_listing_holds_sizes_in_u64_and_no_data() {
    let mut vault = fresh();
    let id = add(&mut vault, "Listing");
    vault
        .add_attachment(id, "a.bin", &vec![0xAB; 1234])
        .unwrap();
    let info = &vault.entry(id).unwrap().attachments[0];
    let size: u64 = info.size;
    assert_eq!(size, 1234);
    assert!(!format!("{info:?}").contains("171"));
}
