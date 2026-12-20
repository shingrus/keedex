//! Shared helpers for the vault's integration tests.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use vault::{Credentials, EntryId, EntrySummary, Filter, GroupId, GroupNode, Vault};

pub fn samples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples")
}

/// Credentials of a sample, by the conventions in `samples/README.md`.
pub fn credentials(database: &Path) -> Credentials {
    let sibling = |ext: &str| database.with_extension(ext);
    let password = if sibling("nopassword").exists() {
        None
    } else {
        Some(std::fs::read_to_string(sibling("password")).unwrap_or_else(|_| "keedex-test".into()))
    };
    let key_file = ["key", "keyx"]
        .iter()
        .find_map(|ext| std::fs::read(sibling(ext)).ok());
    let mut credentials = Credentials::default();
    if let Some(password) = password {
        credentials = credentials.with_password(password);
    }
    if let Some(key_file) = key_file {
        credentials = credentials.with_key_file(key_file);
    }
    credentials
}

/// Credentials of a sample with the password replaced, and the key file (if it has one) kept.
pub fn credentials_with_password(database: &Path, password: &str) -> Credentials {
    let mut credentials = Credentials::default().with_password(password);
    if let Some(key_file) = ["key", "keyx"]
        .iter()
        .find_map(|ext| std::fs::read(database.with_extension(ext)).ok())
    {
        credentials = credentials.with_key_file(key_file);
    }
    credentials
}

/// Whether the sample is a KDBX 3.x file.
pub fn is_kdbx3(bytes: &[u8]) -> bool {
    matches!(kdbx::version(bytes), Ok(kdbx::DatabaseVersion::KDB3(_)))
}

/// `name` is relative to `samples/`, without the extension: `keepassxc/xml-rich`.
pub fn open_sample(name: &str) -> Vault {
    let path = samples().join(format!("{name}.kdbx"));
    Vault::open(&path, &credentials(&path)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

pub fn titles(entries: &[EntrySummary]) -> Vec<&str> {
    entries.iter().map(|e| e.title.as_str()).collect()
}

/// Depth-first search of the tree for a group by name.
pub fn find_group(node: &GroupNode, name: &str) -> Option<GroupId> {
    if node.name == name {
        return Some(node.id);
    }
    node.children.iter().find_map(|c| find_group(c, name))
}

pub fn group_id(vault: &Vault, name: &str) -> GroupId {
    find_group(&vault.groups().root, name).unwrap_or_else(|| panic!("no group {name}"))
}

pub fn entry_id(vault: &Vault, title: &str) -> EntryId {
    let all = vault.entries(Filter::InGroupDeep(vault.groups().root.id));
    all.iter()
        .find(|e| e.title == title)
        .unwrap_or_else(|| panic!("no entry {title}"))
        .id
}

/// Every `.kdbx` under `samples/`, in a stable order.
pub fn all_samples() -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "kdbx") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(&samples(), &mut files);
    files.sort();
    files
}

/// A length as the `u32` the vault's counts use.
pub fn n(len: usize) -> u32 {
    u32::try_from(len).unwrap()
}

/// The fields the vault always hides, by name or by prefix (see `HIDDEN_EXACT` and
/// `HIDDEN_PREFIXES` in `read.rs`; this list is kept separately on purpose).
pub fn is_always_hidden_name(name: &str) -> bool {
    ["otp", "TOTP Seed", "KPEX_PASSKEY_PRIVATE_KEY_PEM"].contains(&name)
        || name.starts_with("TimeOtp-Secret")
        || name.starts_with("HmacOtp-Secret")
}

/// Every non-trivial secret in the database, in the current entry and in every history
/// version: the Password field whether or not the file protects it, the values of the fields
/// the vault always hides, and the values of all protected fields.
pub fn secrets_of(database: &Path) -> Vec<String> {
    let db = kdbx::open(&std::fs::read(database).unwrap(), &credentials(database)).unwrap();
    let mut secrets = Vec::new();
    for entry in db.iter_all_entries() {
        let versions = std::iter::once(&*entry)
            .chain(entry.history.iter().flat_map(|h| h.get_entries().iter()));
        for version in versions {
            for (name, value) in &version.fields {
                let secret =
                    value.is_protected() || name == "Password" || is_always_hidden_name(name);
                if secret && value.get().len() >= 6 {
                    secrets.push(value.get().clone());
                }
            }
        }
    }
    secrets
}

/// A short way to put an entry in the root group of a vault, for tests that need some content
/// and do not care how it got there.
pub trait AddSimple {
    fn add_simple(&mut self, title: &str, user: &str, password: &str) -> EntryId;
}

impl AddSimple for Vault {
    fn add_simple(&mut self, title: &str, user: &str, password: &str) -> EntryId {
        let root = self.groups().root.id;
        self.add_entry(
            root,
            vault::NewEntry::new(title)
                .with_user_name(user)
                .with_password(password),
        )
        .unwrap()
    }
}
