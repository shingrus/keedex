//! Taking things out of the recycle bin, and reading the file again (`reload`).
//!
//! The cross-tool test at the end runs where `keepassxc-cli` is installed; set
//! `KEEDEX_REQUIRE_KEEPASSXC=1` to make a missing KeePassXC a failure.

use std::path::{Path, PathBuf};

use vault::{
    Credentials, Deletion, EntryChanges, EntryId, Error, Filter, GroupId, NewEntry, NewGroup, Vault,
};

const PASSWORD: &str = "restore-test-password";
const KEEPASSXC_CLI: &str = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli";

fn fresh() -> Vault {
    Vault::create(&Credentials::password(PASSWORD), "Restore").unwrap()
}

fn root(vault: &Vault) -> GroupId {
    vault.groups().root.id
}

fn group_of(vault: &Vault, id: EntryId) -> GroupId {
    vault
        .entries(Filter::InGroupDeep(root(vault)))
        .into_iter()
        .find(|e| e.id == id)
        .unwrap()
        .group
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("keedex-restore-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn an_entry_goes_back_to_the_group_it_was_deleted_from() {
    let mut vault = fresh();
    let work = vault
        .add_group(root(&vault), NewGroup::new("Work"))
        .unwrap();
    let deep = vault.add_group(work, NewGroup::new("Deep")).unwrap();
    let id = vault
        .add_entry(deep, NewEntry::new("Mail").with_password("pw-1"))
        .unwrap();
    assert_eq!(vault.delete_entry(id).unwrap(), Deletion::Recycled);
    let bin = vault.recycle_bin().unwrap();
    assert_eq!(group_of(&vault, id), bin);

    let back = vault.restore_entry(id).unwrap();
    assert_eq!(back, deep);
    assert_eq!(group_of(&vault, id), deep);
    // It is a move: no history version, and its password is untouched.
    let view = vault.entry(id).unwrap();
    assert!(view.history.is_empty());
    assert_eq!(
        vault
            .reveal(id, &vault::FieldRef::Password)
            .unwrap()
            .expose(),
        "pw-1"
    );
    // Restored once: it is out of the bin now.
    assert!(matches!(
        vault.restore_entry(id),
        Err(Error::NotInRecycleBin)
    ));
}

#[test]
fn an_entry_whose_group_is_gone_goes_to_the_root() {
    let mut vault = fresh();
    let temp = vault
        .add_group(root(&vault), NewGroup::new("Temp"))
        .unwrap();
    let id = vault.add_entry(temp, NewEntry::new("Lost")).unwrap();
    vault.delete_entry(id).unwrap();
    // The group it came from is deleted for good.
    vault.delete_group_permanently(temp).unwrap();
    assert_eq!(vault.restore_entry(id).unwrap(), root(&vault));

    // The group it came from is itself in the bin: root again.
    let other = vault
        .add_group(root(&vault), NewGroup::new("Other"))
        .unwrap();
    let inner = vault.add_entry(other, NewEntry::new("Inner")).unwrap();
    vault.delete_entry(inner).unwrap();
    vault.delete_group(other).unwrap();
    assert_eq!(vault.restore_entry(inner).unwrap(), root(&vault));
}

#[test]
fn restoring_what_is_not_in_the_bin_changes_nothing() {
    let mut vault = fresh();
    let id = vault
        .add_entry(root(&vault), NewEntry::new("Live"))
        .unwrap();
    // No bin at all yet.
    assert!(matches!(
        vault.restore_entry(id),
        Err(Error::NotInRecycleBin)
    ));
    let gone = vault
        .add_entry(root(&vault), NewEntry::new("Gone"))
        .unwrap();
    vault.delete_entry(gone).unwrap();
    let bin = vault.recycle_bin().unwrap();
    let path = Scratch::new("none");
    vault.save_as(path.file("a.kdbx")).unwrap();
    assert!(!vault.is_dirty());
    assert!(matches!(
        vault.restore_entry(id),
        Err(Error::NotInRecycleBin)
    ));
    assert!(matches!(
        vault.restore_group(bin),
        Err(Error::NotInRecycleBin)
    ));
    assert!(matches!(
        vault.restore_entry(EntryId::from_uuid(uuid::Uuid::from_u128(5))),
        Err(Error::EntryNotFound(_))
    ));
    assert!(
        !vault.is_dirty(),
        "a refused restore leaves the vault clean"
    );
}

#[test]
fn a_group_goes_back_below_the_group_it_was_in() {
    let mut vault = fresh();
    let work = vault
        .add_group(root(&vault), NewGroup::new("Work"))
        .unwrap();
    let sub = vault.add_group(work, NewGroup::new("Sub")).unwrap();
    let id = vault.add_entry(sub, NewEntry::new("Inside")).unwrap();
    vault.delete_group(sub).unwrap();
    assert_eq!(group_of(&vault, id), sub);
    assert_eq!(vault.restore_group(sub).unwrap(), work);
    let work_node = &vault.groups().root.children[0];
    assert_eq!(work_node.children.len(), 1);
    assert_eq!(work_node.children[0].id, sub);
    assert_eq!(group_of(&vault, id), sub);
}

#[test]
fn reload_replaces_the_memory_with_the_file_and_drops_unsaved_changes() {
    let scratch = Scratch::new("reload");
    let path = scratch.file("db.kdbx");
    let mut vault = fresh();
    let id = vault
        .add_entry(root(&vault), NewEntry::new("Original").with_password("pw"))
        .unwrap();
    vault.save_as(&path).unwrap();

    vault
        .update_entry(id, EntryChanges::new().with_title("Unsaved edit"))
        .unwrap();
    vault
        .add_entry(root(&vault), NewEntry::new("Unsaved new"))
        .unwrap();
    assert!(vault.is_dirty());

    // Another program writes the file.
    let mut other = Vault::open(&path, &Credentials::password(PASSWORD)).unwrap();
    other
        .update_entry(id, EntryChanges::new().with_title("From elsewhere"))
        .unwrap();
    other.save().unwrap();
    // A save merges the changed file; with merging off it refuses (the old behaviour, kept for
    // callers that do not want a merge), and a reload is what takes the file as it is.
    let options = vault.save_options().clone();
    vault.set_save_options(options.clone().with_merge(false));
    assert!(matches!(vault.save(), Err(Error::FileChanged)));
    vault.set_save_options(options);

    vault.reload().unwrap();
    assert!(!vault.is_dirty());
    let titles: Vec<String> = vault
        .entries(Filter::All)
        .into_iter()
        .map(|e| e.title)
        .collect();
    assert_eq!(titles, ["From elsewhere"]);
    // It knows the file it just read: a clean vault has nothing to save, and a new edit saves.
    assert!(matches!(
        vault.save().unwrap(),
        vault::SaveOutcome::NothingToSave
    ));
    vault
        .update_entry(id, EntryChanges::new().with_title("After reload"))
        .unwrap();
    vault.save().unwrap();
    let again = Vault::open(&path, &Credentials::password(PASSWORD)).unwrap();
    assert_eq!(again.entries(Filter::All)[0].title, "After reload");
}

#[test]
fn reload_that_fails_changes_nothing() {
    let scratch = Scratch::new("reload-fail");
    let path = scratch.file("db.kdbx");
    let mut vault = fresh();
    // No file yet.
    assert!(matches!(vault.reload(), Err(Error::NoPath)));
    vault.add_entry(root(&vault), NewEntry::new("One")).unwrap();
    vault.save_as(&path).unwrap();
    vault.add_entry(root(&vault), NewEntry::new("Two")).unwrap();

    std::fs::write(&path, b"somebody wrote garbage here").unwrap();
    assert!(vault.reload().is_err());
    assert!(
        vault.is_dirty(),
        "unsaved changes are kept when reload fails"
    );
    assert_eq!(vault.entries(Filter::All).len(), 2);

    std::fs::remove_file(&path).unwrap();
    assert!(matches!(vault.reload(), Err(Error::Io { .. })));
    assert_eq!(vault.entries(Filter::All).len(), 2);
}

// ---- another client ------------------------------------------------------------------------

fn have_keepassxc() -> bool {
    use std::io::Write;
    if Path::new(KEEPASSXC_CLI).exists() {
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
fn keepassxc_sees_restored_items_where_they_belong() {
    if !have_keepassxc() {
        return;
    }
    let scratch = Scratch::new("xc");
    let path = scratch.file("restored.kdbx");
    let mut vault = fresh();
    let work = vault
        .add_group(root(&vault), NewGroup::new("Work"))
        .unwrap();
    let sub = vault.add_group(work, NewGroup::new("Sub")).unwrap();
    let kept = vault
        .add_entry(work, NewEntry::new("Restored entry").with_password("pw-a"))
        .unwrap();
    let stays = vault
        .add_entry(work, NewEntry::new("Stays in the bin"))
        .unwrap();
    vault.add_entry(sub, NewEntry::new("In a group")).unwrap();
    vault.delete_entry(kept).unwrap();
    vault.delete_entry(stays).unwrap();
    vault.delete_group(sub).unwrap();
    vault.restore_entry(kept).unwrap();
    vault.restore_group(sub).unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();

    let tree = cli_ok(&["ls", "-R", "-f"], &path, &[]);
    let lines: Vec<&str> = tree.lines().collect();
    for expected in [
        "Work/Restored entry",
        "Work/Sub/",
        "Work/Sub/In a group",
        "Recycle Bin/Stays in the bin",
    ] {
        assert!(lines.contains(&expected), "{expected:?} missing:\n{tree}");
    }
    assert!(
        !tree.contains("Recycle Bin/Restored entry") && !tree.contains("Recycle Bin/Sub"),
        "{tree}"
    );
    let shown = cli_ok(&["show", "-s"], &path, &["Work/Restored entry"]);
    assert!(shown.contains("pw-a"), "{shown}");

    // And Keedex reads back what it wrote.
    let again = Vault::from_bytes(
        &std::fs::read(&path).unwrap(),
        &Credentials::password(PASSWORD),
    )
    .unwrap();
    assert_eq!(
        again.entries(Filter::All).len(),
        2,
        "the bin is outside All"
    );
}
