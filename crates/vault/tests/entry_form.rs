//! What an entry form needs in one call: text, fields, attachments and the group together
//! (`update_entry` / `add_entry`), checked before the first change, filed as one history version;
//! and `is_in_recycle_bin`.
//!
//! The cross-tool test at the end runs where `keepassxc-cli` is installed; set
//! `KEEDEX_REQUIRE_KEEPASSXC=1` to make a missing KeePassXC a failure.

use std::path::{Path, PathBuf};

use vault::{
    Credentials, EntryChanges, EntryId, Error, Filter, GroupId, NewEntry, NewGroup, SecretBytes,
    Vault,
};

const PASSWORD: &str = "entry-form-test-password";
const KEEPASSXC_CLI: &str = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli";

fn fresh() -> Vault {
    Vault::create(&Credentials::password(PASSWORD), "Form").unwrap()
}

fn root(vault: &Vault) -> GroupId {
    vault.groups().root.id
}

fn bytes(text: &str) -> SecretBytes {
    SecretBytes::new(text.as_bytes().to_vec())
}

fn attachment_names(vault: &Vault, id: EntryId) -> Vec<String> {
    vault
        .entry(id)
        .unwrap()
        .attachments
        .iter()
        .map(|a| a.name.clone())
        .collect()
}

fn group_of(vault: &Vault, id: EntryId) -> GroupId {
    vault
        .entries(Filter::InGroupDeep(root(vault)))
        .into_iter()
        .find(|e| e.id == id)
        .unwrap()
        .group
}

#[test]
fn one_update_with_text_attachments_and_a_group_is_one_history_version() {
    let mut vault = fresh();
    let work = vault
        .add_group(root(&vault), NewGroup::new("Work"))
        .unwrap();
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new("Old")
                .with_password("pw")
                .with_attachment("old.txt", bytes("old bytes"))
                .with_attachment("keep.txt", bytes("keep")),
        )
        .unwrap();
    assert!(vault.entry(id).unwrap().history.is_empty());

    let changed = vault
        .update_entry(
            id,
            EntryChanges::new()
                .with_title("New")
                .remove_attachment("old.txt")
                .add_attachment("new.txt", bytes("new bytes"))
                .with_group(work),
        )
        .unwrap();
    assert!(changed);
    let view = vault.entry(id).unwrap();
    assert_eq!(view.summary.title, "New");
    assert_eq!(attachment_names(&vault, id), ["keep.txt", "new.txt"]);
    assert_eq!(
        vault.attachment(id, "new.txt").unwrap().expose(),
        b"new bytes"
    );
    assert_eq!(group_of(&vault, id), work);
    assert_eq!(view.history.len(), 1, "one save of the form, one version");
    assert_eq!(view.history[0].title, "Old");
    assert_eq!(
        view.history[0]
            .attachments
            .iter()
            .map(|a| a.name.as_str())
            .collect::<Vec<_>>(),
        ["old.txt", "keep.txt"],
        "history keeps what was removed"
    );
}

#[test]
fn a_refused_update_changes_nothing_not_even_the_flag() {
    let mut vault = fresh();
    let work = vault
        .add_group(root(&vault), NewGroup::new("Work"))
        .unwrap();
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new("Title").with_attachment("a.txt", bytes("a")),
        )
        .unwrap();
    let missing = GroupId::from_uuid(uuid::Uuid::from_bytes([7; 16]));
    let bad: Vec<(EntryChanges, &str)> = vec![
        (
            EntryChanges::new()
                .with_title("X")
                .add_attachment("a.txt", bytes("b")),
            "a name the entry has",
        ),
        (
            EntryChanges::new()
                .with_title("X")
                .add_attachment("n.txt", bytes("1"))
                .add_attachment("n.txt", bytes("2")),
            "a name given twice",
        ),
        (
            EntryChanges::new()
                .with_title("X")
                .add_attachment("a/b", bytes("1")),
            "a name with a slash",
        ),
        (
            EntryChanges::new()
                .with_title("X")
                .remove_attachment("nope.txt"),
            "a name that is not there",
        ),
        (
            EntryChanges::new()
                .with_title("X")
                .remove_attachment("a.txt")
                .remove_attachment("a.txt"),
            "removed twice",
        ),
        (
            EntryChanges::new().with_title("X").with_group(missing),
            "a group that is not there",
        ),
    ];
    // A clean vault, so that "dirty" would show a change.
    let dir = std::env::temp_dir().join(format!("keedex-form-clean-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("clean.kdbx");
    vault.save_as(&path).unwrap();
    assert!(!vault.is_dirty());
    for (changes, what) in bad {
        let before = vault.entry(id).unwrap().history.len();
        assert!(vault.update_entry(id, changes).is_err(), "{what}");
        assert!(!vault.is_dirty(), "{what}: nothing may be touched");
        let view = vault.entry(id).unwrap();
        assert_eq!(view.summary.title, "Title", "{what}");
        assert_eq!(view.history.len(), before, "{what}");
        assert_eq!(attachment_names(&vault, id), ["a.txt"], "{what}");
        assert_ne!(group_of(&vault, id), work);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_file_is_replaced_by_removing_and_adding_its_name_in_one_update() {
    let mut vault = fresh();
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new("T").with_attachment("a.txt", bytes("one")),
        )
        .unwrap();
    vault
        .update_entry(
            id,
            EntryChanges::new()
                .remove_attachment("a.txt")
                .add_attachment("a.txt", bytes("two")),
        )
        .unwrap();
    assert_eq!(vault.attachment(id, "a.txt").unwrap().expose(), b"two");
    assert_eq!(vault.entry(id).unwrap().history.len(), 1);
}

#[test]
fn only_the_group_changing_is_a_move_without_history() {
    let mut vault = fresh();
    let work = vault
        .add_group(root(&vault), NewGroup::new("Work"))
        .unwrap();
    let id = vault.add_entry(root(&vault), NewEntry::new("T")).unwrap();
    assert!(
        vault
            .update_entry(id, EntryChanges::new().with_group(work))
            .unwrap()
    );
    assert_eq!(group_of(&vault, id), work);
    assert!(vault.entry(id).unwrap().history.is_empty());
    // Again: nothing to do.
    assert!(
        !vault
            .update_entry(id, EntryChanges::new().with_group(work))
            .unwrap()
    );
}

#[test]
fn a_new_entry_comes_with_its_attachments_or_not_at_all() {
    let mut vault = fresh();
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new("T")
                .with_attachment("a.txt", bytes("a"))
                .with_attachment("b.txt", bytes("b")),
        )
        .unwrap();
    assert_eq!(attachment_names(&vault, id), ["a.txt", "b.txt"]);
    assert!(vault.entry(id).unwrap().history.is_empty());

    let count = vault.entries(Filter::All).len();
    for bad in [
        NewEntry::new("U")
            .with_attachment("a.txt", bytes("a"))
            .with_attachment("a.txt", bytes("b")),
        NewEntry::new("U").with_attachment("x/y", bytes("a")),
        NewEntry::new("U").with_attachment("", bytes("a")),
    ] {
        assert!(vault.add_entry(root(&vault), bad).is_err());
        assert_eq!(vault.entries(Filter::All).len(), count, "no entry was made");
    }
}

#[test]
fn an_entry_is_in_the_bin_when_it_or_a_group_above_it_is() {
    let mut vault = fresh();
    let work = vault
        .add_group(root(&vault), NewGroup::new("Work"))
        .unwrap();
    let deep = vault.add_group(work, NewGroup::new("Deep")).unwrap();
    let a = vault.add_entry(root(&vault), NewEntry::new("A")).unwrap();
    let b = vault.add_entry(deep, NewEntry::new("B")).unwrap();
    assert!(!vault.is_in_recycle_bin(a).unwrap());
    vault.delete_entry(a).unwrap();
    assert!(vault.is_in_recycle_bin(a).unwrap());
    assert!(!vault.is_in_recycle_bin(b).unwrap());
    vault.delete_group(work).unwrap();
    assert!(
        vault.is_in_recycle_bin(b).unwrap(),
        "inside a group in the bin"
    );
    let gone = EntryId::from_uuid(uuid::Uuid::from_bytes([3; 16]));
    assert!(matches!(
        vault.is_in_recycle_bin(gone),
        Err(Error::EntryNotFound(_))
    ));
    // With the bin off, nothing is "in the bin" any more (deleting is permanent).
    vault.set_recycle_bin_enabled(false);
    assert!(!vault.is_in_recycle_bin(a).unwrap());
}

// ---- another client ------------------------------------------------------------------------

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cli_ok(command: &[&str], database: &Path, rest: &[&str]) -> String {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(KEEPASSXC_CLI)
        .args(command)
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
    assert!(
        output.status.success(),
        "keepassxc-cli {command:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn keepassxc_sees_what_one_form_save_did() {
    if !Path::new(KEEPASSXC_CLI).exists() {
        assert!(
            std::env::var("KEEDEX_REQUIRE_KEEPASSXC").as_deref() != Ok("1"),
            "KEEDEX_REQUIRE_KEEPASSXC=1, but {KEEPASSXC_CLI} is not installed"
        );
        eprintln!("\n!!!!!!!! SKIPPED: keepassxc-cli is not installed !!!!!!!!\n");
        return;
    }
    let dir = Scratch(std::env::temp_dir().join(format!("keedex-form-xc-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let path = dir.0.join("form.kdbx");
    let mut vault = fresh();
    let work = vault
        .add_group(root(&vault), NewGroup::new("Work"))
        .unwrap();
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new("Form entry").with_attachment("gone.txt", bytes("gone")),
        )
        .unwrap();
    vault
        .update_entry(
            id,
            EntryChanges::new()
                .with_user_name("someone")
                .remove_attachment("gone.txt")
                .add_attachment("here.txt", bytes("here"))
                .with_group(work),
        )
        .unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let shown = cli_ok(&["show", "--show-attachments"], &path, &["Work/Form entry"]);
    assert!(
        shown.contains("someone") && shown.contains("here.txt"),
        "{shown}"
    );
    assert!(!shown.contains("gone.txt"), "{shown}");
}
