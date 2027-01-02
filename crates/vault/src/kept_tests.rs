use std::path::PathBuf;

use super::*;
use crate::edit::NewEntry;
use crate::ids::GroupId;

const PASSWORD: &str = "kept-test";

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("keedex-kept-{}", random_hex().unwrap()));
        Self(path)
    }

    fn files(&self) -> Vec<PathBuf> {
        fs::read_dir(&self.0)
            .into_iter()
            .flatten()
            .map(|e| e.unwrap().path())
            .collect()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn vault_with(credentials: &Credentials) -> (Vault, EntryId) {
    let mut vault = Vault::create(credentials, "Kept").unwrap();
    vault.db_mut().config.kdf_config = kdbx::KdfConfig::Aes { rounds: 10 };
    let root = GroupId::from_kdbx(vault.db().root().id());
    let new = NewEntry::new("Title")
        .with_user_name("user")
        .with_password("secret")
        .with_url("https://example.com")
        .with_notes("notes");
    let id = vault.add_entry(root, new).unwrap();
    (vault, id)
}

fn vault() -> (Vault, EntryId) {
    vault_with(&Credentials::password(PASSWORD))
}

fn typed(values: [Option<&str>; 5]) -> TypedFields {
    let [title, user_name, password, url, notes] = values.map(|v| v.map(Secret::from));
    TypedFields {
        title,
        user_name,
        password,
        url,
        notes,
    }
}

fn texts(fields: &TypedFields) -> [Option<&str>; 5] {
    [
        &fields.title,
        &fields.user_name,
        &fields.password,
        &fields.url,
        &fields.notes,
    ]
    .map(|v| v.as_ref().map(Secret::expose))
}

fn keep(vault: &Vault, id: EntryId, dir: &Dir, values: [Option<&str>; 5]) {
    vault.keep_typing(id, &typed(values)).write(&dir.0).unwrap();
}

#[test]
fn each_subset_of_fields_comes_back() {
    let (vault, id) = vault();
    let dir = Dir::new();
    let all = [
        "typed title",
        "line\r\nbreak\ttab",
        "пароль 🔑 \u{1}\u{7f}",
        "",
        "  spaces  \n",
    ];
    for mask in 1..32 {
        let values: [Option<&str>; 5] =
            std::array::from_fn(|i| (mask & (1 << i) != 0).then_some(all[i]));
        keep(&vault, id, &dir, values);
        let kept = vault.kept_typing(&dir.0).unwrap().unwrap();
        assert_eq!(kept.entry, id);
        assert_eq!(texts(&kept.fields), values, "{mask}");
        // Reading does not delete it.
        assert_eq!(dir.files().len(), 1);
    }
    // Emptying a field is typing too.
    keep(&vault, id, &dir, [Some(""), Some(""), Some(""), None, None]);
    let kept = vault.kept_typing(&dir.0).unwrap().unwrap();
    assert_eq!(
        texts(&kept.fields),
        [Some(""), Some(""), Some(""), None, None]
    );
}

#[test]
fn nothing_typed_is_in_clear() {
    let (vault, id) = vault();
    let dir = Dir::new();
    let values = [
        Some("clear title"),
        Some("clear user"),
        Some("clear password"),
        Some("clear url"),
        Some("clear notes"),
    ];
    keep(&vault, id, &dir, values);
    let bytes = fs::read(&dir.files()[0]).unwrap();
    for text in values.into_iter().flatten().chain([&*id.to_string()]) {
        assert!(!bytes.windows(text.len()).any(|w| w == text.as_bytes()));
    }
    assert!(!dir.files()[0].to_string_lossy().contains("Title"));
}

#[test]
fn a_newer_one_replaces_and_discard_removes() {
    let (vault, id) = vault();
    let dir = Dir::new();
    keep(&vault, id, &dir, [Some("first"), None, None, None, None]);
    keep(&vault, id, &dir, [None, Some("second"), None, None, None]);
    let kept = vault.kept_typing(&dir.0).unwrap().unwrap();
    assert_eq!(
        texts(&kept.fields),
        [None, Some("second"), None, None, None]
    );
    assert_eq!(dir.files().len(), 1);
    vault.discard_kept_typing(id, &dir.0).unwrap();
    vault.discard_kept_typing(id, &dir.0).unwrap();
    assert!(dir.files().is_empty());
    assert!(vault.kept_typing(&dir.0).unwrap().is_none());

    let typing = vault.keep_typing(id, &typed([Some("x"), None, None, None, None]));
    typing.write(&dir.0).unwrap();
    typing.discard(&dir.0).unwrap();
    assert!(dir.files().is_empty());
}

#[test]
fn the_entry_decides_what_is_left() {
    let (mut vault, id) = vault();
    let dir = Dir::new();
    let values = [
        Some("Title"),
        Some("typed user"),
        Some("secret"),
        None,
        None,
    ];
    keep(&vault, id, &dir, values);
    // What equals the entry is dropped.
    let kept = vault.kept_typing(&dir.0).unwrap().unwrap();
    assert_eq!(
        texts(&kept.fields),
        [None, Some("typed user"), None, None, None]
    );
    // The entry changed elsewhere: what still differs.
    vault
        .update_entry(id, EntryChanges::new().with_title("Renamed"))
        .unwrap();
    let kept = vault.kept_typing(&dir.0).unwrap().unwrap();
    assert_eq!(
        texts(&kept.fields),
        [Some("Title"), Some("typed user"), None, None, None]
    );
    // Nothing differs: gone.
    vault.update_entry(id, kept.fields.to_changes()).unwrap();
    assert!(vault.kept_typing(&dir.0).unwrap().is_none());
    assert!(dir.files().is_empty());
}

#[test]
fn a_gone_entry_leaves_the_file() {
    let (vault, id) = vault();
    let mut without = vault.fork().unwrap();
    without.delete_entry(id).unwrap();
    without.delete_entry(id).unwrap();
    let dir = Dir::new();
    keep(&vault, id, &dir, [Some("typed"), None, None, None, None]);
    assert!(without.kept_typing(&dir.0).unwrap().is_none());
    assert_eq!(dir.files().len(), 1);
}

#[test]
fn another_database_does_not_see_it() {
    let (ours, id) = vault();
    let (other, other_id) = vault();
    let dir = Dir::new();
    keep(&ours, id, &dir, [Some("typed"), None, None, None, None]);
    assert!(other.kept_typing(&dir.0).unwrap().is_none());
    assert_eq!(dir.files().len(), 1);
    // Even under the other's name.
    let renamed = kept_path(&dir.0, &other.typing_key(other_id));
    fs::rename(&dir.files()[0], &renamed).unwrap();
    assert!(other.kept_typing(&dir.0).unwrap().is_none());
    assert!(renamed.exists());
}

#[test]
fn another_key_or_damage_removes_it() {
    let (mut vault, id) = vault();
    let dir = Dir::new();
    keep(&vault, id, &dir, [Some("typed"), None, None, None, None]);
    let bytes = fs::read(&dir.files()[0]).unwrap();
    for broken in [&bytes[..bytes.len() - 5], &bytes[..10], &b"junk"[..], &[]] {
        fs::write(kept_path(&dir.0, &vault.typing_key(id)), broken).unwrap();
        assert!(vault.kept_typing(&dir.0).unwrap().is_none());
        assert!(dir.files().is_empty());
    }
    keep(&vault, id, &dir, [Some("typed"), None, None, None, None]);
    vault
        .set_credentials(Credentials::password("another"))
        .unwrap();
    assert!(vault.kept_typing(&dir.0).unwrap().is_none());
    assert!(dir.files().is_empty());
}

#[test]
fn a_key_file_alone_and_a_kdbx3_database() {
    let key = Credentials::key_file(b"a throwaway key file".to_vec());
    let (vault, id) = vault_with(&key);
    let dir = Dir::new();
    keep(&vault, id, &dir, [Some("typed"), None, None, None, None]);
    assert!(vault.kept_typing(&dir.0).unwrap().is_some());

    let sample = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../samples/keepass2/kdbxweb-demo-kdbx31.kdbx");
    let key = Credentials::password(fs::read_to_string(sample.with_extension("password")).unwrap())
        .with_key_file(fs::read(sample.with_extension("key")).unwrap());
    let vault = Vault::open(&sample, &key).unwrap();
    let id = EntryId::from_kdbx(vault.db().iter_all_entries().next().unwrap().id());
    let dir = Dir::new();
    keep(&vault, id, &dir, [None, None, Some("typed"), None, None]);
    let kept = vault.kept_typing(&dir.0).unwrap().unwrap();
    assert_eq!(texts(&kept.fields)[2], Some("typed"));
}

fn add_entry(vault: &mut Vault, title: &str) -> EntryId {
    let root = GroupId::from_kdbx(vault.db().root().id());
    vault.add_entry(root, NewEntry::new(title)).unwrap()
}

/// Make the file of `id` the newest by far.
fn make_newest(vault: &Vault, id: EntryId, dir: &Dir) {
    let file = fs::File::options()
        .write(true)
        .open(kept_path(&dir.0, &vault.typing_key(id)))
        .unwrap();
    file.set_modified(SystemTime::now() + std::time::Duration::from_secs(3600))
        .unwrap();
}

#[test]
fn typing_for_a_gone_entry_survives_work_on_another() {
    let (mut vault, x) = vault();
    let y = add_entry(&mut vault, "Y");
    let mut without = vault.fork().unwrap();
    without.delete_entry(x).unwrap();
    without.delete_entry(x).unwrap();
    let dir = Dir::new();
    keep(&vault, x, &dir, [Some("for x"), None, None, None, None]);
    assert!(without.kept_typing(&dir.0).unwrap().is_none());

    keep(&without, y, &dir, [Some("for y"), None, None, None, None]);
    assert_eq!(dir.files().len(), 2);
    assert_eq!(without.kept_typing(&dir.0).unwrap().unwrap().entry, y);
    // Saved.
    without
        .update_entry(y, EntryChanges::new().with_title("for y"))
        .unwrap();
    without.discard_kept_typing(y, &dir.0).unwrap();
    assert!(without.kept_typing(&dir.0).unwrap().is_none());

    let typing = without.keep_typing(y, &typed([Some("again"), None, None, None, None]));
    typing.write(&dir.0).unwrap();
    typing.discard(&dir.0).unwrap();
    assert_eq!(dir.files().len(), 1);
    let kept = vault.kept_typing(&dir.0).unwrap().unwrap();
    assert_eq!(kept.entry, x);
    assert_eq!(texts(&kept.fields)[0], Some("for x"));
}

#[test]
fn the_newest_usable_one_comes_first() {
    let (mut vault, x) = vault();
    let y = add_entry(&mut vault, "Y");
    let dir = Dir::new();
    keep(&vault, x, &dir, [Some("for x"), None, None, None, None]);
    keep(&vault, y, &dir, [Some("for y"), None, None, None, None]);
    for newest in [x, y] {
        make_newest(&vault, newest, &dir);
        assert_eq!(vault.kept_typing(&dir.0).unwrap().unwrap().entry, newest);
        let file = fs::File::options()
            .write(true)
            .open(kept_path(&dir.0, &vault.typing_key(newest)))
            .unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH).unwrap();
    }
    // A damaged newest one goes and the next one is taken.
    fs::write(kept_path(&dir.0, &vault.typing_key(y)), "junk").unwrap();
    make_newest(&vault, y, &dir);
    assert_eq!(vault.kept_typing(&dir.0).unwrap().unwrap().entry, x);
    assert_eq!(dir.files().len(), 1);
}

#[test]
fn a_second_file_with_the_same_root_group_gets_it_too() {
    let (vault, id) = vault();
    let mut second = vault.fork().unwrap();
    second
        .update_entry(id, EntryChanges::new().with_user_name("typed user"))
        .unwrap();
    let dir = Dir::new();
    let values = [Some("typed"), Some("typed user"), None, None, None];
    keep(&vault, id, &dir, values);
    // Measured against what that file holds.
    let kept = second.kept_typing(&dir.0).unwrap().unwrap();
    assert_eq!(texts(&kept.fields), [Some("typed"), None, None, None, None]);
    assert_eq!(
        texts(&vault.kept_typing(&dir.0).unwrap().unwrap().fields),
        values
    );
}

#[test]
fn typing_of_an_entry_deleted_for_good_is_removed() {
    let (mut vault, id) = vault();
    let dir = Dir::new();
    assert!(!vault.discard_typing_of_deleted(&dir.0).unwrap());
    keep(&vault, id, &dir, [Some("typed"), None, None, None, None]);
    let key = vault.typing_key(id);
    let temporary = dir.0.join(format!("{key}-0.typing.tmp"));
    fs::write(&temporary, "left").unwrap();
    assert!(!vault.discard_typing_of_deleted(&dir.0).unwrap());
    vault.delete_entry_permanently(id).unwrap();
    assert!(vault.discard_typing_of_deleted(&dir.0).unwrap());
    assert!(dir.files().is_empty());
    assert!(!vault.discard_typing_of_deleted(&dir.0).unwrap());
}

#[test]
fn typing_of_a_merely_absent_entry_stays() {
    let (mut vault, _) = vault();
    let older = vault.fork().unwrap();
    let added = add_entry(&mut vault, "Added");
    let dir = Dir::new();
    keep(&vault, added, &dir, [Some("typed"), None, None, None, None]);
    assert!(!older.discard_typing_of_deleted(&dir.0).unwrap());
    assert_eq!(dir.files().len(), 1);
}

#[test]
fn typing_of_an_entry_in_the_recycle_bin_stays() {
    let (mut vault, id) = vault();
    let dir = Dir::new();
    keep(&vault, id, &dir, [Some("typed"), None, None, None, None]);
    vault.delete_entry(id).unwrap();
    assert!(!vault.discard_typing_of_deleted(&dir.0).unwrap());
    assert_eq!(dir.files().len(), 1);
}

#[test]
fn only_the_typing_of_the_deleted_entry_goes() {
    let (mut ours, x) = vault();
    let y = add_entry(&mut ours, "Y");
    let (other, other_id) = vault();
    let dir = Dir::new();
    keep(&ours, x, &dir, [Some("for x"), None, None, None, None]);
    keep(&ours, y, &dir, [Some("for y"), None, None, None, None]);
    keep(
        &other,
        other_id,
        &dir,
        [Some("other"), None, None, None, None],
    );
    // Another database's, for an entry with the deleted one's UUID, and another name.
    let foreign = kept_path(
        &dir.0,
        &format!("{}-{}", other.database_key(), entry_hash(x)),
    );
    let unrelated = dir.0.join("unrelated.typing");
    fs::write(&foreign, "foreign").unwrap();
    fs::write(&unrelated, "unrelated").unwrap();
    ours.delete_entry_permanently(x).unwrap();
    assert!(ours.discard_typing_of_deleted(&dir.0).unwrap());
    assert!(!kept_path(&dir.0, &ours.typing_key(x)).exists());
    assert!(kept_path(&dir.0, &ours.typing_key(y)).exists());
    assert!(kept_path(&dir.0, &other.typing_key(other_id)).exists());
    assert!(foreign.exists() && unrelated.exists());
    assert_eq!(dir.files().len(), 4);
}

#[test]
fn a_deletion_that_arrives_by_a_merge_is_seen() {
    let (mut vault, id) = vault();
    let mut other = vault.fork().unwrap();
    other.delete_entry_permanently(id).unwrap();
    let file = kdbx::save(other.db(), &Credentials::password(PASSWORD)).unwrap();
    let dir = Dir::new();
    keep(&vault, id, &dir, [Some("typed"), None, None, None, None]);
    assert!(!vault.discard_typing_of_deleted(&dir.0).unwrap());
    vault.merge_bytes(&file).unwrap();
    assert!(vault.discard_typing_of_deleted(&dir.0).unwrap());
    assert!(dir.files().is_empty());
}

#[test]
fn a_file_that_cannot_be_removed_is_not_reported_as_removed() {
    let (mut vault, id) = vault();
    let dir = Dir::new();
    // A folder under the name is not removed by `remove_file`.
    fs::create_dir_all(kept_path(&dir.0, &vault.typing_key(id))).unwrap();
    vault.delete_entry_permanently(id).unwrap();
    assert!(vault.discard_typing_of_deleted(&dir.0).is_err());
}
