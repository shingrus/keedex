use std::cell::Cell;

use kdbx::Credentials;

use super::*;
use crate::save::INJECTED_UNSYNCED;
use crate::secret::Secret;

const PASSWORD: &str = "in-place-test";
const T0: i64 = 1_700_000_000;

fn credentials() -> Credentials {
    Credentials::password(PASSWORD)
}

fn clock(seconds: i64) {
    kdbx::set_test_clock(Some(T0 + seconds));
}

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("keedex-inplace-{}", random_hex().unwrap()));
        fs::create_dir_all(&path).unwrap();
        Self(fs::canonicalize(path).unwrap())
    }

    fn file(&self) -> PathBuf {
        self.0.join("db.kdbx")
    }

    fn safety(&self) -> PathBuf {
        self.0.join("safety")
    }

    /// The names in the safety folder.
    fn copies(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.safety())
            .into_iter()
            .flatten()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A database with the entries "One" and "Two", and a key derivation that costs nothing.
fn database() -> kdbx::Database {
    clock(0);
    let mut db = kdbx::new_database("In place");
    db.config.kdf_config = kdbx::KdfConfig::Aes { rounds: 10 };
    for title in ["One", "Two"] {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected("Title", title);
        entry.set_unprotected("UserName", "user");
        entry.set_protected("Password", "secret");
        entry.set_unprotected("URL", "https://example.com");
        entry.set_unprotected("Notes", "notes");
    }
    db
}

struct Fixture {
    dir: Dir,
    vault: Vault,
    bytes: Vec<u8>,
}

fn fixture_of(db: kdbx::Database) -> Fixture {
    let dir = Dir::new();
    let bytes = kdbx::save(&db, &credentials()).unwrap();
    fs::write(dir.file(), &bytes).unwrap();
    let vault = Vault::from_bytes(&bytes, &credentials()).unwrap();
    clock(100);
    Fixture { dir, vault, bytes }
}

fn fixture() -> Fixture {
    fixture_of(database())
}

impl Fixture {
    fn save(&self, edit: Option<(EntryId, &EntryChanges)>) -> Result<(Vault, SaveOutcome)> {
        let mut fork = self.vault.fork()?;
        let outcome = fork.save_in_place(edit, self.dir.file(), self.dir.safety(), &|| false)?;
        Ok((fork, outcome))
    }

    fn on_disk(&self) -> Vec<u8> {
        fs::read(self.dir.file()).unwrap()
    }

    fn reopened(&self) -> Vault {
        Vault::from_bytes(&self.on_disk(), &credentials()).unwrap()
    }

    /// Somebody else changes the file.
    fn elsewhere(&self, change: impl FnOnce(&mut Vault)) -> Vec<u8> {
        clock(50);
        let mut other = Vault::from_bytes(&self.on_disk(), &credentials()).unwrap();
        change(&mut other);
        let bytes = other.to_bytes().unwrap();
        fs::write(self.dir.file(), &bytes).unwrap();
        clock(100);
        bytes
    }

    fn keys(&self) -> (String, String) {
        (path_key(&self.dir.file()), self.vault.root_key())
    }

    fn safety_copy(&self, old: &[u8], new: &[u8], kind: Kind) -> PathBuf {
        let (here, root) = self.keys();
        let copy = write_copy(&self.dir.safety(), (&here, &root), old, new).unwrap();
        if kind == Kind::Redo {
            return copy;
        }
        let undo = copy.with_extension("undo");
        fs::rename(copy, &undo).unwrap();
        undo
    }

    fn settle(&self) -> Vec<u8> {
        settle_interrupted_save(self.dir.file(), self.dir.safety()).unwrap()
    }
}

fn id_of(vault: &Vault, title: &str) -> EntryId {
    let entry = vault
        .db()
        .iter_all_entries()
        .find(|e| e.get_title() == Some(title))
        .unwrap();
    EntryId::from_kdbx(entry.id())
}

fn field(vault: &Vault, id: EntryId, name: &str) -> String {
    let entry = vault.db().entry(id.to_kdbx()).unwrap();
    entry.get(name).unwrap_or_default().to_owned()
}

fn history(vault: &Vault, id: EntryId) -> Vec<(String, String)> {
    let entry = vault.db().entry(id.to_kdbx()).unwrap();
    entry.history.as_ref().map_or_else(Vec::new, |history| {
        history
            .get_entries()
            .iter()
            .map(|old| {
                (
                    old.get_username().unwrap_or_default().to_owned(),
                    old.get_password().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    })
}

fn password(text: &str) -> EntryChanges {
    EntryChanges::new().with_password(Secret::from(text))
}

#[test]
fn a_plain_edit_is_saved() {
    let f = fixture();
    let id = id_of(&f.vault, "One");
    let (saved, outcome) = f.save(Some((id, &password("changed")))).unwrap();
    assert_eq!(outcome, SaveOutcome::Saved);
    assert!(!saved.is_dirty());
    assert_eq!(field(&saved, id, "Password"), "changed");
    assert_eq!(field(&f.vault, id, "Password"), "secret");
    let read = f.reopened();
    assert_eq!(field(&read, id, "Password"), "changed");
    assert_eq!(history(&read, id), [("user".into(), "secret".into())]);
    assert!(f.dir.copies().is_empty());
}

#[test]
fn other_changes_in_the_file_survive() {
    let f = fixture();
    let (one, two) = (id_of(&f.vault, "One"), id_of(&f.vault, "Two"));
    f.elsewhere(|other| {
        other
            .update_entry(two, EntryChanges::new().with_notes("theirs"))
            .unwrap();
        other
            .update_entry(one, EntryChanges::new().with_user_name("their user"))
            .unwrap();
    });
    let (saved, _) = f.save(Some((one, &password("changed")))).unwrap();
    let read = f.reopened();
    for vault in [&saved, &read] {
        assert_eq!(field(vault, two, "Notes"), "theirs");
        assert_eq!(field(vault, one, "UserName"), "their user");
        assert_eq!(field(vault, one, "Password"), "changed");
    }
}

#[test]
fn the_same_field_changed_elsewhere_goes_to_the_history() {
    let f = fixture();
    let one = id_of(&f.vault, "One");
    f.elsewhere(|other| {
        other.update_entry(one, password("theirs")).unwrap();
    });
    f.save(Some((one, &password("ours")))).unwrap();
    let read = f.reopened();
    assert_eq!(field(&read, one, "Password"), "ours");
    assert!(history(&read, one).contains(&("user".into(), "theirs".into())));
}

#[test]
fn an_entry_deleted_elsewhere_is_refused() {
    let f = fixture();
    let one = id_of(&f.vault, "One");
    let theirs = f.elsewhere(|other| {
        other.delete_entry(one).unwrap();
        other.delete_entry(one).unwrap();
    });
    let result = f.save(Some((one, &password("changed"))));
    assert!(matches!(result, Err(Error::EntryNotFound(_))));
    assert_eq!(f.on_disk(), theirs);
    assert!(f.dir.copies().is_empty());
}

#[test]
fn a_file_that_cannot_be_merged_is_left_alone() {
    let f = fixture();
    let one = id_of(&f.vault, "One");
    let mut rekeyed = Vault::from_bytes(&f.bytes, &credentials()).unwrap();
    rekeyed
        .set_credentials(Credentials::password("another"))
        .unwrap();
    let rekeyed = rekeyed.to_bytes().unwrap();
    let different = kdbx::save(&database(), &credentials()).unwrap();
    let mut damaged = f.bytes.clone();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    for (bytes, expected) in [
        (rekeyed, "DiskKeyChanged"),
        (different, "NotTheSameDatabase"),
        (damaged, "DiskFile"),
        (Vec::new(), "DiskFile"),
    ] {
        fs::write(f.dir.file(), &bytes).unwrap();
        let error = f.save(Some((one, &password("changed")))).err().unwrap();
        assert!(format!("{error:?}").starts_with(expected), "{error:?}");
        assert_eq!(f.on_disk(), bytes);
        assert!(f.dir.copies().is_empty());
    }
}

#[test]
fn a_missing_file_is_not_created() {
    let f = fixture();
    fs::remove_file(f.dir.file()).unwrap();
    let one = id_of(&f.vault, "One");
    assert!(matches!(
        f.save(Some((one, &password("changed")))),
        Err(Error::Io { .. })
    ));
    assert!(!f.dir.file().exists());
}

#[test]
fn a_failed_write_then_a_second_save() {
    use Stage::*;
    let cases: &[&[Stage]] = &[
        &[CopyCreate],
        &[CopyWrite],
        &[Write],
        &[SetLen],
        &[Sync],
        &[ReadBack],
        &[Write, Write],
        &[Sync, Write],
        &[Sync, SetLen],
        &[ReadBack, Sync],
        &[Write, ReadBack],
    ];
    for faults in cases {
        let f = fixture();
        let one = id_of(&f.vault, "One");
        FAULTS.set(faults.to_vec());
        let result = f.save(Some((one, &password("changed"))));
        assert!(result.is_err(), "{faults:?}");
        assert!(FAULTS.take().is_empty(), "{faults:?}");
        if faults.len() == 1 {
            // Proven back.
            assert_eq!(f.on_disk(), f.bytes, "{faults:?}");
            assert!(f.dir.copies().is_empty(), "{faults:?}");
        } else {
            assert_eq!(f.dir.copies().len(), 1, "{faults:?}");
            assert!(f.dir.copies()[0].ends_with(".undo"), "{faults:?}");
        }
        let (_, outcome) = f.save(Some((one, &password("changed")))).unwrap();
        assert_eq!(outcome, SaveOutcome::Saved);
        let read = f.reopened();
        assert_eq!(field(&read, one, "Password"), "changed", "{faults:?}");
        assert_eq!(history(&read, one).len(), 1, "{faults:?}");
        assert!(f.dir.copies().is_empty(), "{faults:?}");
    }
}

/// An old and a new version of a database, whose lengths differ.
fn two_versions(longer: bool) -> (Fixture, Vec<u8>) {
    let f = fixture();
    let mut vault = f.vault.fork().unwrap();
    let mut noise = String::new();
    for _ in 0..200 {
        noise.push_str(&random_hex().unwrap());
    }
    let one = id_of(&vault, "One");
    vault
        .update_entry(one, EntryChanges::new().with_notes(noise))
        .unwrap();
    let big = vault.to_bytes().unwrap();
    assert!(big.len() > f.bytes.len() + 1000);
    if longer {
        return (f, big);
    }
    // The other way round: the big one is the old one.
    let new = f.bytes.clone();
    fs::write(f.dir.file(), &big).unwrap();
    let f = Fixture { bytes: big, ..f };
    (f, new)
}

/// What a write of `new` over `old` that was cut off can leave.
fn cut_off(old: &[u8], new: &[u8]) -> Vec<Vec<u8>> {
    let len = new.len();
    let mut cuts = vec![0, 1, 2, 7, 12, 40, 100, 127, 128, 200, 511, 512, 513];
    cuts.extend([1023, 1024, len / 3, len / 2, len - 513, len - 2, len - 1]);
    cuts.retain(|&k| k <= len);
    let mut states = vec![Vec::new()];
    for k in cuts {
        // Before the length was set, and with nothing of the old left behind the cut.
        let mut over = new[..k].to_vec();
        over.extend_from_slice(old.get(k..).unwrap_or_default());
        states.push(over);
        states.push(new[..k].to_vec());
        // A put-back of the old that was itself cut off.
        let cut = k.min(old.len());
        let mut back = old[..cut].to_vec();
        back.extend_from_slice(new.get(cut..).unwrap_or_default());
        back.truncate(old.len().max(len));
        states.push(back);
        // Blocks that never reached the disk.
        let mut zeroed = new.to_vec();
        let end = (k + 512).min(len);
        zeroed[k.min(end)..end].fill(0);
        states.push(zeroed);
    }
    let mut mixed = old.to_vec();
    mixed.resize(old.len().max(len), 0);
    for (i, block) in new.chunks(512).enumerate().filter(|(i, _)| i % 2 == 1) {
        mixed[i * 512..i * 512 + block.len()].copy_from_slice(block);
    }
    states.push(mixed);
    states.push(vec![0; len]);
    states
}

#[test]
fn a_cut_off_write_is_finished_or_undone() {
    for longer in [true, false] {
        let (f, new) = two_versions(longer);
        let old = f.bytes.clone();
        for (number, state) in cut_off(&old, &new).into_iter().enumerate() {
            for kind in [Kind::Redo, Kind::Undo] {
                fs::write(f.dir.file(), &state).unwrap();
                f.safety_copy(&old, &new, kind);
                let mut wanted = if kind == Kind::Redo { &new } else { &old };
                // A complete file of either is not undone.
                if state == new {
                    wanted = &new;
                } else if state == old && kind == Kind::Undo {
                    wanted = &old;
                }
                assert!(f.settle() == *wanted, "{longer} {number} {kind:?}");
                assert!(f.on_disk() == *wanted, "{longer} {number} {kind:?}");
                assert!(f.dir.copies().is_empty(), "{longer} {number} {kind:?}");
            }
        }
    }
}

#[test]
fn a_crash_before_or_after_the_write() {
    let (f, new) = two_versions(true);
    // Before: the file is the old one.
    f.safety_copy(&f.bytes, &new, Kind::Redo);
    assert_eq!(f.settle(), new);
    assert!(f.dir.copies().is_empty());
    // After, before the copy was deleted: the file is the new one.
    f.safety_copy(&f.bytes, &new, Kind::Redo);
    assert_eq!(f.settle(), new);
    assert_eq!(f.on_disk(), new);
    assert!(f.dir.copies().is_empty());
}

#[test]
fn settling_that_cannot_write_returns_the_bytes_and_keeps_the_copy() {
    let (f, new) = two_versions(true);
    f.safety_copy(&f.bytes, &new, Kind::Redo);
    FAULTS.set(vec![Stage::Write]);
    assert_eq!(f.settle(), new);
    assert_ne!(f.on_disk(), new);
    assert_eq!(f.dir.copies().len(), 1);
    // A save does not go on, and does not lose the copy.
    let one = id_of(&f.vault, "One");
    FAULTS.set(vec![Stage::Write]);
    assert!(f.save(Some((one, &password("changed")))).is_err());
    assert_eq!(f.dir.copies().len(), 1);
    assert_eq!(f.settle(), new);
    assert_eq!(f.on_disk(), new);
    assert!(f.dir.copies().is_empty());
}

#[test]
fn a_copy_does_not_match_anything_else() {
    let (f, new) = two_versions(true);
    let other = kdbx::save(&database(), &credentials()).unwrap();
    let mut rekeyed = Vault::from_bytes(&f.bytes, &credentials()).unwrap();
    rekeyed
        .set_credentials(Credentials::password("another"))
        .unwrap();
    let rekeyed = rekeyed.to_bytes().unwrap();
    let mut flipped = f.bytes.clone();
    flipped[200] ^= 0x5a;
    flipped[300] ^= 0xa5;
    let copy = f.safety_copy(&f.bytes, &new, Kind::Redo);
    for state in [other, rekeyed, flipped, b"short".to_vec()] {
        fs::write(f.dir.file(), &state).unwrap();
        assert_eq!(f.settle(), state);
        assert_eq!(f.on_disk(), state);
        assert!(copy.exists());
    }
    // The same bytes at another path, and a torn file with too little in it to tell.
    let moved = f.dir.0.join("moved.kdbx");
    for state in [
        f.bytes.clone(),
        new.clone(),
        Vec::new(),
        vec![0; 900],
        new[..100].to_vec(),
    ] {
        fs::write(&moved, &state).unwrap();
        let bytes = settle_interrupted_save(&moved, f.dir.safety()).unwrap();
        assert_eq!(bytes, state);
        assert_eq!(fs::read(&moved).unwrap(), state);
        assert!(copy.exists());
    }
    // A torn one with enough is this copy's, wherever it is.
    fs::write(&moved, &new[..new.len() / 2]).unwrap();
    assert_eq!(
        settle_interrupted_save(&moved, f.dir.safety()).unwrap(),
        new
    );
    assert!(!copy.exists());
}

#[test]
fn a_damaged_copy_is_ignored() {
    let (f, new) = two_versions(true);
    let copy = f.safety_copy(&f.bytes, &new, Kind::Redo);
    let intact = fs::read(&copy).unwrap();
    let mut changed = intact.clone();
    changed[100] ^= 1;
    for broken in [&changed[..], &intact[..intact.len() - 1], &intact[..5], &[]] {
        fs::write(&copy, broken).unwrap();
        assert_eq!(f.settle(), f.bytes);
        assert_eq!(f.on_disk(), f.bytes);
        assert!(copy.exists());
    }
    let one = id_of(&f.vault, "One");
    f.save(Some((one, &password("changed")))).unwrap();
    assert!(copy.exists());
}

#[test]
fn old_temporaries_go() {
    let f = fixture();
    let (here, root) = f.keys();
    fs::create_dir_all(f.dir.safety()).unwrap();
    let temp = f
        .dir
        .safety()
        .join(format!("{here}-{root}-0123456789abcdef.tmp"));
    let other = f.dir.safety().join("somebody.tmp");
    fs::write(&temp, "half").unwrap();
    fs::write(&other, "not ours").unwrap();
    assert!(!has_interrupted_saves(f.dir.safety()));
    f.settle();
    assert!(!temp.exists() && other.exists());
}

/// A copy of a save that crashed, and a file that somebody else wrote since.
fn foreign_state(kind: Kind) -> (Fixture, EntryId, EntryId) {
    let f = fixture();
    let (one, two) = (id_of(&f.vault, "One"), id_of(&f.vault, "Two"));
    let mut ours = f.vault.fork().unwrap();
    ours.update_entry(one, password("cut off")).unwrap();
    f.safety_copy(&f.bytes, &ours.to_bytes().unwrap(), kind);
    f.elsewhere(|other| {
        other
            .update_entry(two, EntryChanges::new().with_notes("theirs"))
            .unwrap();
    });
    (f, one, two)
}

#[test]
fn a_redo_copy_is_taken_in_by_the_finish() {
    let (f, one, two) = foreign_state(Kind::Redo);
    assert!(has_interrupted_saves(f.dir.safety()));
    assert_eq!(f.settle(), f.on_disk());
    let vault = Vault::from_bytes(&f.on_disk(), &credentials()).unwrap();
    assert!(vault.has_own_interrupted_save(f.dir.file(), f.dir.safety()));
    let (_, outcome) = f.save(None).unwrap();
    assert_eq!(outcome, SaveOutcome::Saved);
    let read = f.reopened();
    assert_eq!(field(&read, one, "Password"), "cut off");
    assert_eq!(field(&read, two, "Notes"), "theirs");
    assert!(f.dir.copies().is_empty());
}

#[test]
fn a_redo_copy_is_taken_in_by_the_next_save() {
    let (f, one, two) = foreign_state(Kind::Redo);
    f.save(Some((
        one,
        &EntryChanges::new().with_user_name("next edit"),
    )))
    .unwrap();
    let read = f.reopened();
    assert_eq!(field(&read, one, "Password"), "cut off");
    assert_eq!(field(&read, one, "UserName"), "next edit");
    assert_eq!(field(&read, two, "Notes"), "theirs");
    assert!(f.dir.copies().is_empty());
}

#[test]
fn an_undo_copy_brings_nothing_refused_into_a_file_that_descends_from_old() {
    let (f, one, _) = foreign_state(Kind::Undo);
    let theirs = f.on_disk();
    let (_, outcome) = f.save(None).unwrap();
    assert_eq!(outcome, SaveOutcome::NothingToSave);
    assert_eq!(f.on_disk(), theirs);
    assert_eq!(field(&f.reopened(), one, "Password"), "secret");
    assert!(f.dir.copies().is_empty());
}

#[test]
fn a_filesystem_that_cannot_sync_keeps_the_copy() {
    let f = fixture();
    let one = id_of(&f.vault, "One");
    INJECTED_UNSYNCED.set(true);
    let result = f.save(Some((one, &password("changed"))));
    assert_eq!(result.unwrap().1, SaveOutcome::Saved);
    assert_eq!(f.dir.copies().len(), 1);
    let saved = f.on_disk();
    assert_eq!(f.settle(), saved);
    assert_eq!(f.dir.copies().len(), 1);
    INJECTED_UNSYNCED.set(false);
    assert_eq!(f.settle(), saved);
    assert!(f.dir.copies().is_empty());
}

#[test]
fn an_undo_copy_of_the_old_bytes_stays_while_the_file_cannot_sync() {
    let (f, new) = two_versions(true);
    f.safety_copy(&f.bytes, &new, Kind::Undo);
    INJECTED_UNSYNCED.set(true);
    assert_eq!(f.settle(), f.bytes);
    INJECTED_UNSYNCED.set(false);
    assert_eq!(f.dir.copies().len(), 1);
    assert_eq!(f.settle(), f.bytes);
    assert!(f.dir.copies().is_empty());
}

#[test]
fn a_cancelled_save_writes_nothing() {
    let f = fixture();
    let one = id_of(&f.vault, "One");
    // Before the safety copy, and after it.
    for after in [0, 1] {
        let asked = Cell::new(0);
        let cancelled = || {
            asked.set(asked.get() + 1);
            asked.get() > after
        };
        let mut fork = f.vault.fork().unwrap();
        let result = fork.save_in_place(
            Some((one, &password("changed"))),
            f.dir.file(),
            f.dir.safety(),
            &cancelled,
        );
        assert!(matches!(result, Err(Error::Cancelled)));
        assert_eq!(f.on_disk(), f.bytes);
        assert!(f.dir.copies().is_empty());
    }
}

#[test]
fn a_database_that_cannot_be_written_is_refused() {
    let mut f = fixture();
    let one = id_of(&f.vault, "One");
    f.vault.db_mut().config.version = kdbx::DatabaseVersion::KDB(1);
    assert!(matches!(
        f.save(Some((one, &password("changed")))),
        Err(Error::Save(_))
    ));
    assert_eq!(f.on_disk(), f.bytes);
    assert!(f.dir.copies().is_empty());
}

#[test]
fn an_edit_that_changes_nothing_is_known() {
    let f = fixture();
    let one = id_of(&f.vault, "One");
    let same = EntryChanges::new()
        .with_title("One")
        .with_password(Secret::from("secret"));
    assert!(!f.vault.would_change(one, &same).unwrap());
    assert!(f.vault.would_change(one, &password("changed")).unwrap());
    let (_, outcome) = f.save(Some((one, &same))).unwrap();
    assert_eq!(outcome, SaveOutcome::NothingToSave);
    assert_eq!(f.on_disk(), f.bytes);
    assert!(f.dir.copies().is_empty());
}

#[test]
fn what_is_not_sent_stays_as_it_was() {
    let mut db = database();
    {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        for name in ["Title", "UserName", "Password", "URL", "Notes"] {
            entry.set_protected(name, format!("protected {name}"));
        }
        entry.set_unprotected("Plain", "plain field");
        entry.set_protected("Hidden", "hidden field");
        entry.set_protected("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP");
        entry.tags = vec!["one".into(), "two".into()];
        entry.times.expires = Some(true);
        entry.times.expiry = kdbx::db::Times::now();
        entry.add_attachment("a.txt", kdbx::db::Value::unprotected(b"attached".to_vec()));
    }
    let mut f = fixture_of(db);
    let id = id_of(&f.vault, "protected Title");
    // An icon, and with it a version in the history before the edit.
    let icon = EntryChanges::new().with_icon(crate::model::Icon::BuiltIn(5));
    f.vault = f.save(Some((id, &icon))).unwrap().0;
    f.bytes = f.on_disk();
    let before = f.vault.db().entry(id.to_kdbx()).unwrap().clone();

    for changed in ["Title", "UserName", "Password", "URL", "Notes"] {
        let mut changes = EntryChanges::new();
        let text = Some("new".to_owned());
        match changed {
            "Title" => changes.title = text,
            "UserName" => changes.user_name = text,
            "Password" => changes.password = Some(Secret::from("new")),
            "URL" => changes.url = text,
            _ => changes.notes = text,
        }
        fs::write(f.dir.file(), &f.bytes).unwrap();
        f.save(Some((id, &changes))).unwrap();
        let read = f.reopened();
        let entry = read.db().entry(id.to_kdbx()).unwrap();
        for (name, value) in &before.fields {
            let now = &entry.fields[name.as_str()];
            assert_eq!(now.is_protected(), value.is_protected(), "{changed} {name}");
            let wanted = if name == changed { "new" } else { value.get() };
            assert_eq!(now.get(), wanted, "{changed} {name}");
        }
        assert_eq!(entry.fields.len(), before.fields.len());
        assert_eq!(entry.tags, before.tags);
        let read_icon = read.entry(id).unwrap().summary.icon;
        assert_eq!(read_icon, crate::model::Icon::BuiltIn(5));
        assert_eq!(entry.times.expires, before.times.expires);
        assert_eq!(entry.times.expiry, before.times.expiry);
        let attached: Vec<_> = entry
            .attachments_named()
            .map(|(name, a)| (name.to_owned(), a.data.get().clone()))
            .collect();
        assert_eq!(attached, [("a.txt".to_owned(), b"attached".to_vec())]);
        assert_eq!(history(&read, id).len(), 2);
    }
}

#[test]
fn the_history_limit_applies() {
    let mut db = database();
    db.meta.history_max_items = Some(2);
    let mut f = fixture_of(db);
    let one = id_of(&f.vault, "One");
    for (i, text) in ["a", "b", "c", "d"].into_iter().enumerate() {
        clock(200 + i as i64);
        f.vault = f.save(Some((one, &password(text)))).unwrap().0;
    }
    let passwords: Vec<_> = history(&f.reopened(), one)
        .into_iter()
        .map(|v| v.1)
        .collect();
    assert_eq!(passwords, ["b", "c"]);
}

/// Every entry's fields (but the edited one's password) and attachments.
fn contents(vault: &Vault, edited: Option<EntryId>) -> Vec<String> {
    let mut all: Vec<String> = vault
        .db()
        .iter_all_entries()
        .map(|entry| {
            let skip = edited.map(EntryId::to_kdbx) == Some(entry.id());
            let mut fields: Vec<_> = entry
                .fields
                .iter()
                .filter(|(name, _)| !(skip && name.as_str() == "Password"))
                .map(|(name, v)| format!("{name}={}:{}", v.get(), v.is_protected()))
                .collect();
            fields.sort();
            let mut attached: Vec<_> = entry
                .attachments_named()
                .map(|(name, a)| format!("{name}:{:?}", a.data.get()))
                .collect();
            attached.sort();
            format!("{:?} {fields:?} {attached:?}", entry.id())
        })
        .collect();
    all.sort();
    all
}

#[test]
fn a_kdbx3_file_is_upgraded_and_keeps_what_it_holds() {
    let samples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples");
    for name in [
        "keepass2/kdbxweb-demo-kdbx31",
        "keepassxc/authpass-binaries-kdbx31",
        "keeweb/gokeepasslib-protected-binary-kdbx31",
    ] {
        let sample = samples.join(format!("{name}.kdbx"));
        let password_text = fs::read_to_string(sample.with_extension("password")).unwrap();
        let mut key = Credentials::password(password_text);
        if let Ok(key_file) = fs::read(sample.with_extension("key")) {
            key = key.with_key_file(key_file);
        }
        clock(0);
        let dir = Dir::new();
        fs::copy(&sample, dir.file()).unwrap();
        let bytes = fs::read(dir.file()).unwrap();
        assert!(matches!(
            kdbx::version(&bytes),
            Ok(kdbx::DatabaseVersion::KDB3(_))
        ));
        let mut vault = Vault::from_bytes(&bytes, &key).unwrap();
        clock(1_000_000_000);
        let id = EntryId::from_kdbx(vault.db().iter_all_entries().next().unwrap().id());
        let before = contents(&vault, Some(id));
        vault
            .save_in_place(
                Some((id, &password("changed"))),
                dir.file(),
                dir.safety(),
                &|| false,
            )
            .unwrap();
        let written = fs::read(dir.file()).unwrap();
        assert!(matches!(
            kdbx::version(&written),
            Ok(kdbx::DatabaseVersion::KDB4(_))
        ));
        let read = Vault::from_bytes(&written, &key).unwrap();
        assert_eq!(contents(&read, Some(id)), before, "{name}");
        assert_eq!(field(&read, id, "Password"), "changed");
        // And a second save of the same vault.
        vault
            .save_in_place(
                Some((id, &password("again"))),
                dir.file(),
                dir.safety(),
                &|| false,
            )
            .unwrap();
        let read = Vault::from_bytes(&fs::read(dir.file()).unwrap(), &key).unwrap();
        assert_eq!(field(&read, id, "Password"), "again");
        assert!(dir.copies().is_empty());
    }
}

#[test]
fn an_undo_copy_loses_nothing_when_an_older_file_is_put_back() {
    let f = fixture();
    let one = id_of(&f.vault, "One");
    // `old` holds an entry that the file of before does not.
    clock(20);
    let mut old = f.vault.fork().unwrap();
    let root = crate::ids::GroupId::from_kdbx(old.db().root().id());
    old.add_entry(root, crate::edit::NewEntry::new("Only in old"))
        .unwrap();
    let old_bytes = old.to_bytes().unwrap();
    clock(30);
    old.update_entry(one, password("refused")).unwrap();
    let new_bytes = old.to_bytes().unwrap();
    clock(100);
    f.safety_copy(&old_bytes, &new_bytes, Kind::Undo);
    assert_eq!(f.settle(), f.bytes);
    assert_eq!(f.dir.copies().len(), 1);
    assert_eq!(f.save(None).unwrap().1, SaveOutcome::Saved);
    let read = f.reopened();
    id_of(&read, "Only in old");
    assert_eq!(field(&read, one, "Password"), "secret");
    assert!(f.dir.copies().is_empty());
}

#[test]
fn a_file_moved_with_a_redo_pending_is_left_and_the_copy_stays() {
    let (f, new) = two_versions(true);
    let copy = f.safety_copy(&f.bytes, &new, Kind::Redo);
    let moved = f.dir.0.join("renamed.kdbx");
    fs::rename(f.dir.file(), &moved).unwrap();
    let bytes = settle_interrupted_save(&moved, f.dir.safety()).unwrap();
    assert_eq!(bytes, f.bytes);
    assert_eq!(fs::read(&moved).unwrap(), f.bytes);
    assert!(!f.vault.has_own_interrupted_save(&moved, f.dir.safety()));
    let mut fork = f.vault.fork().unwrap();
    let outcome = fork
        .save_in_place(None, &moved, f.dir.safety(), &|| false)
        .unwrap();
    assert_eq!(outcome, SaveOutcome::NothingToSave);
    assert_eq!(fs::read(&moved).unwrap(), f.bytes);
    assert!(copy.exists());
}

#[test]
fn a_copy_that_the_key_does_not_open_stays() {
    let f = fixture();
    let one = id_of(&f.vault, "One");
    let mut rekeyed = Vault::from_bytes(&f.bytes, &credentials()).unwrap();
    rekeyed
        .set_credentials(Credentials::password("another"))
        .unwrap();
    let old = rekeyed.to_bytes().unwrap();
    rekeyed.update_entry(one, password("theirs")).unwrap();
    let new = rekeyed.to_bytes().unwrap();
    for kind in [Kind::Redo, Kind::Undo] {
        fs::write(f.dir.file(), &f.bytes).unwrap();
        let copy = f.safety_copy(&old, &new, kind);
        assert_eq!(f.settle(), f.bytes);
        assert_eq!(f.save(None).unwrap().1, SaveOutcome::NothingToSave);
        assert_eq!(f.on_disk(), f.bytes);
        assert!(copy.exists());
        let (_, outcome) = f.save(Some((one, &password("changed")))).unwrap();
        assert_eq!(outcome, SaveOutcome::Saved);
        assert_eq!(field(&f.reopened(), one, "Password"), "changed");
        assert!(copy.exists());
        fs::remove_file(copy).unwrap();
    }
}

#[test]
fn copies_of_two_databases_share_a_folder() {
    let (f, new) = two_versions(true);
    let (other, other_new) = two_versions(true);
    let ours = f.safety_copy(&f.bytes, &new, Kind::Redo);
    let (here, root) = other.keys();
    let theirs = write_copy(&f.dir.safety(), (&here, &root), &other.bytes, &other_new).unwrap();
    assert_eq!(f.settle(), new);
    assert!(!ours.exists() && theirs.exists());
    let one = id_of(&f.vault, "One");
    f.save(Some((one, &password("changed")))).unwrap();
    assert!(theirs.exists());
    assert_eq!(
        settle_interrupted_save(other.dir.file(), f.dir.safety()).unwrap(),
        other_new
    );
    assert!(f.dir.copies().is_empty());
}

#[test]
fn a_file_replaced_during_the_write_is_not_touched() {
    let f = fixture();
    let one = id_of(&f.vault, "One");
    let foreign = b"what another writer put there".to_vec();
    OTHER_WRITER.set(Some((Stage::ReadBack, f.dir.file(), foreign.clone())));
    assert!(f.save(Some((one, &password("changed")))).is_err());
    assert_eq!(f.on_disk(), foreign);
    assert_eq!(f.dir.copies().len(), 1);
    assert!(f.dir.copies()[0].ends_with(".undo"));
}

#[test]
fn a_file_replaced_before_the_write_is_refused() {
    let f = fixture();
    let one = id_of(&f.vault, "One");
    let foreign = b"what another writer put there".to_vec();
    OTHER_WRITER.set(Some((Stage::Open, f.dir.file(), foreign.clone())));
    let result = f.save(Some((one, &password("changed"))));
    assert!(matches!(result, Err(Error::FileChanged)));
    assert_eq!(f.on_disk(), foreign);
    assert!(f.dir.copies().is_empty());
}
