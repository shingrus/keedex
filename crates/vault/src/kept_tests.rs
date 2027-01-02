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
    vault.discard_kept_typing(&dir.0).unwrap();
    vault.discard_kept_typing(&dir.0).unwrap();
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
    let (other, _) = vault();
    let dir = Dir::new();
    keep(&ours, id, &dir, [Some("typed"), None, None, None, None]);
    assert!(other.kept_typing(&dir.0).unwrap().is_none());
    assert_eq!(dir.files().len(), 1);
    // Even under the other's name.
    let renamed = kept_path(&dir.0, &other.typing_key());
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
        fs::write(kept_path(&dir.0, &vault.typing_key()), broken).unwrap();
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
