//! The write side: entries, groups, the recycle bin, history and settings.
//!
//! Every test that is about what ends up in the file goes through `to_bytes` and `from_bytes`.
//! Tests use `Vault::create` or temporary copies of the samples; nothing under `samples/` is
//! ever written, and no network is used.
//!
//! The tests of the section "another client" run KeePassXC's `keepassxc-cli` (the macOS app's,
//! see `KEEPASSXC_CLI`). Where it is not installed they print a conspicuous `SKIPPED` banner to
//! the terminal and pass. Set the environment variable `KEEDEX_REQUIRE_KEEPASSXC=1` to make them
//! fail instead (for a machine or a CI job that is meant to have it), so that nothing is
//! skipped without notice.

mod common;

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use common::*;
use vault::{
    Credentials, Deletion, EntryChanges, EntryId, Error, ExpiryChange, FieldRef, Filter,
    GroupChanges, GroupId, GroupSetting, HistoryLimits, HistoryRef, Icon, MoveError, NewEntry,
    NewField, NewGroup, OpenOptions, TextInput, TotpChange, Vault,
};

// ---- helpers -------------------------------------------------------------------------------

const PASSWORD: &str = "edit-test-password";

fn creds() -> Credentials {
    Credentials::password(PASSWORD)
}

/// Save and open again: what a user gets after closing and reopening the file.
fn reopen(vault: &Vault) -> Vault {
    Vault::from_bytes(&vault.to_bytes().unwrap(), &creds()).unwrap()
}

/// A new database, saved and opened again, so that it is clean.
fn fresh() -> Vault {
    reopen(&Vault::create(&creds(), "Edits").unwrap())
}

fn raw(vault: &Vault) -> kdbx::Database {
    kdbx::open(&vault.to_bytes().unwrap(), &creds()).unwrap()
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

fn root(vault: &Vault) -> GroupId {
    vault.groups().root.id
}

fn add(vault: &mut Vault, title: &str) -> EntryId {
    let root = root(vault);
    vault
        .add_entry(root, NewEntry::new(title).with_password("first-password"))
        .unwrap()
}

fn group(vault: &mut Vault, parent: GroupId, name: &str) -> GroupId {
    vault.add_group(parent, NewGroup::new(name)).unwrap()
}

/// A group directly below the root.
fn top(vault: &mut Vault, name: &str) -> GroupId {
    let root = root(vault);
    group(vault, root, name)
}

fn password(vault: &Vault, id: EntryId) -> String {
    vault
        .reveal(id, &FieldRef::Password)
        .unwrap()
        .expose()
        .to_owned()
}

fn history_titles(vault: &Vault, id: EntryId) -> Vec<String> {
    vault
        .entry(id)
        .unwrap()
        .history
        .iter()
        .map(|h| h.title.clone())
        .collect()
}

fn kentry(db: &kdbx::Database, id: EntryId) -> kdbx::db::EntryRef<'_> {
    db.entry(kdbx::db::EntryId::from_uuid(id.uuid())).unwrap()
}

fn kgroup(db: &kdbx::Database, id: GroupId) -> kdbx::db::GroupRef<'_> {
    db.group(kdbx::db::GroupId::from_uuid(id.uuid())).unwrap()
}

fn deleted(db: &kdbx::Database, uuid: uuid::Uuid) -> bool {
    db.deleted_objects.contains_key(&uuid)
}

/// Everything in the saved file that an operation could change, to compare before and after.
#[derive(Debug, PartialEq)]
struct Snapshot {
    meta: kdbx::db::Meta,
    entries: Vec<kdbx::db::Entry>,
    groups: Vec<kdbx::db::Group>,
    deleted: HashMap<uuid::Uuid, Option<String>>,
    order: Vec<(String, Vec<String>)>,
}

fn snapshot(vault: &Vault) -> Snapshot {
    let db = raw(vault);
    let mut entries: Vec<_> = db.iter_all_entries().map(|e| (*e).clone()).collect();
    entries.sort_by_key(|e| e.id().uuid());
    let mut groups: Vec<_> = db.iter_all_groups().map(|g| (*g).clone()).collect();
    groups.sort_by_key(|g| g.id().uuid());
    // Who is in which group, in file order: a reorder shows here.
    let mut order: Vec<_> = db
        .iter_all_groups()
        .map(|g| {
            let mut ids: Vec<String> = g.group_ids().map(|i| i.to_string()).collect();
            ids.extend(g.entry_ids().map(|i| i.to_string()));
            (g.id().to_string(), ids)
        })
        .collect();
    order.sort();
    Snapshot {
        meta: db.meta.clone(),
        entries,
        groups,
        deleted: db
            .deleted_objects
            .iter()
            .map(|(k, v)| (*k, v.map(|t| format!("{t:?}"))))
            .collect(),
        order,
    }
}

/// An operation that must be refused: it fails, the saved state is the same as before, and the
/// vault is as dirty (or clean) as before.
fn refused<T: std::fmt::Debug>(
    vault: &mut Vault,
    what: &str,
    operation: impl FnOnce(&mut Vault) -> Result<T, Error>,
) -> Error {
    let before = snapshot(vault);
    let dirty = vault.is_dirty();
    let error = operation(vault).expect_err(&format!("{what} should be refused"));
    assert_eq!(vault.is_dirty(), dirty, "{what}: dirty flag");
    assert_eq!(snapshot(vault), before, "{what}: state changed");
    error
}

// ---- adding entries ------------------------------------------------------------------------

#[test]
fn add_entry_writes_everything_and_survives_a_save() {
    let mut vault = fresh();
    let before = secs();
    let work = top(&mut vault, "Work");
    let id = vault
        .add_entry(
            work,
            NewEntry::new("Mail")
                .with_user_name("me@example.com")
                .with_password("s3cret-pw-1")
                .with_url("https://mail.example.com")
                .with_notes("line one\nline two")
                .with_tags(["Work", "mail; urgent", "work"])
                .with_field(NewField::new("PIN", "1234", true))
                .with_field(NewField::new("Question", "blue", false))
                .with_expiry(before + 86_400)
                .with_icon(Icon::BuiltIn(5))
                .with_totp("JBSWY3DPEHPK3PXP"),
        )
        .unwrap();
    assert!(vault.is_dirty());

    for vault in [&vault, &reopen(&vault)] {
        let view = vault.entry(id).unwrap();
        let summary = &view.summary;
        assert_eq!(summary.title, "Mail");
        assert_eq!(summary.username, "me@example.com");
        assert_eq!(summary.url, "https://mail.example.com");
        assert_eq!(summary.group, work);
        assert_eq!(summary.group_path, ["Work"]);
        assert_eq!(summary.tags, ["Work", "mail", "urgent"]);
        assert_eq!(summary.icon, Icon::BuiltIn(5));
        assert_eq!(summary.expires, Some(before + 86_400));
        assert!(summary.has_totp);
        assert_eq!(view.notes, "line one\nline two");
        let fields: Vec<_> = view
            .fields
            .iter()
            .map(|f| (f.name.as_str(), f.protected, f.value.as_deref()))
            .collect();
        assert_eq!(
            fields,
            [
                ("PIN", true, None),
                ("Question", false, Some("blue")),
                ("otp", true, None)
            ]
        );
        assert!(view.history.is_empty());
        assert_eq!(password(vault, id), "s3cret-pw-1");
        assert_eq!(
            vault
                .reveal(id, &FieldRef::Custom("PIN".into()))
                .unwrap()
                .expose(),
            "1234"
        );
        assert!(vault.totp_at(id, 59).unwrap().is_some());
        assert!(view.times.created.unwrap() >= before);
        assert_eq!(view.times.created, view.times.modified);
    }

    // All four times of the file are "now", and the password is protected there.
    let db = raw(&vault);
    let entry = kentry(&db, id);
    let times = &entry.times;
    for time in [
        times.creation,
        times.last_modification,
        times.last_access,
        times.location_changed,
    ] {
        assert!(time.unwrap().and_utc().timestamp() >= before);
    }
    assert!(entry.fields.get("Password").unwrap().is_protected());
    assert!(!entry.fields.get("Title").unwrap().is_protected());
    assert!(entry.fields.get("PIN").unwrap().is_protected());
    assert!(!entry.fields.get("Question").unwrap().is_protected());
    assert_eq!(db.num_entries(), 1);
}

#[test]
fn a_new_entry_has_a_new_id_every_time() {
    let mut vault = fresh();
    let a = add(&mut vault, "same");
    let b = add(&mut vault, "same");
    assert_ne!(a, b);
    assert_eq!(vault.entries(Filter::All).len(), 2);
}

#[test]
fn add_entry_refuses_bad_input_and_changes_nothing() {
    let mut vault = fresh();
    let root = root(&vault);
    add(&mut vault, "existing");
    let vault = &mut vault;
    let missing_group = GroupId::from_uuid(uuid::Uuid::from_u128(77));
    assert!(matches!(
        refused(vault, "missing group", |v| v
            .add_entry(missing_group, NewEntry::new("x"))),
        Error::GroupNotFound(_)
    ));
    for name in [
        "",
        "  ",
        "Title",
        "UserName",
        "Password",
        "URL",
        "Notes",
        "otp",
        "TOTP Seed",
        "TOTP Settings",
        "TimeOtp-Secret-Base32",
        "HmacOtp-Counter",
        " leading",
        "trailing ",
        "\ttab",
    ] {
        let error = refused(vault, name, |v| {
            v.add_entry(
                root,
                NewEntry::new("x").with_field(NewField::new(name, "v", false)),
            )
        });
        assert!(
            matches!(&error, Error::InvalidFieldName(n) if n == name),
            "{name:?}: {error}"
        );
    }
    assert!(matches!(
        refused(vault, "duplicate field", |v| v.add_entry(
            root,
            NewEntry::new("x")
                .with_field(NewField::new("A", "1", false))
                .with_field(NewField::new("A", "2", true))
        )),
        Error::InvalidFieldName(_)
    ));
    assert!(matches!(
        refused(vault, "icon out of range", |v| v.add_entry(
            root,
            NewEntry::new("x").with_icon(Icon::BuiltIn(69))
        )),
        Error::InvalidIcon
    ));
    assert!(matches!(
        refused(vault, "unknown custom icon", |v| v.add_entry(
            root,
            NewEntry::new("x").with_icon(Icon::Custom(uuid::Uuid::from_u128(5)))
        )),
        Error::InvalidIcon
    ));
    assert!(matches!(
        refused(vault, "time out of range", |v| v
            .add_entry(root, NewEntry::new("x").with_expiry(i64::MAX))),
        Error::InvalidTime(_)
    ));
    assert!(matches!(
        refused(vault, "bad totp", |v| v
            .add_entry(root, NewEntry::new("x").with_totp("not base32 !!"))),
        Error::Totp(_)
    ));
    assert!(matches!(
        refused(vault, "blank totp", |v| v
            .add_entry(root, NewEntry::new("x").with_totp("  "))),
        Error::Totp(_)
    ));
}

#[test]
fn secrets_never_show_in_debug_output() {
    let entry = NewEntry::new("t")
        .with_password("very-secret-password")
        .with_field(NewField::new("f", "very-secret-field", true))
        .with_totp("JBSWY3DPEHPK3PXP");
    let changes = EntryChanges::new()
        .with_password("very-secret-password")
        .with_totp(TotpChange::Set("JBSWY3DPEHPK3PXP".into()))
        .set_field(NewField::new("f", "very-secret-field", true));
    for text in [format!("{entry:?}"), format!("{changes:?}")] {
        assert!(!text.contains("secret-password"), "{text}");
        assert!(!text.contains("secret-field"), "{text}");
        assert!(!text.contains("JBSWY3"), "{text}");
    }
    let mut vault = fresh();
    let error = vault
        .add_entry(
            root(&vault),
            NewEntry::new("x").with_totp("JBSWY3DPEHPK3PXP!!"),
        )
        .unwrap_err();
    assert!(!format!("{error} {error:?}").contains("JBSWY3"));
}

// ---- updating entries ----------------------------------------------------------------------

#[test]
fn one_update_with_five_changes_adds_exactly_one_history_version_with_the_old_values() {
    let mut vault = fresh();
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new("Old title")
                .with_user_name("old-user")
                .with_password("old-password")
                .with_url("https://old.example")
                .with_notes("old notes"),
        )
        .unwrap();
    let mut vault = reopen(&vault);
    let created = vault.entry(id).unwrap().times.created;
    let before = secs();

    let changed = vault
        .update_entry(
            id,
            EntryChanges::new()
                .with_title("New title")
                .with_user_name("new-user")
                .with_password("new-password")
                .with_url("https://new.example")
                .with_notes("new notes")
                .with_tags(["a", "b"])
                .set_field(NewField::new("Extra", "x", false)),
        )
        .unwrap();
    assert!(changed);
    assert!(vault.is_dirty());

    for vault in [&vault, &reopen(&vault)] {
        let view = vault.entry(id).unwrap();
        assert_eq!(view.summary.title, "New title");
        assert_eq!(view.summary.username, "new-user");
        assert_eq!(view.summary.url, "https://new.example");
        assert_eq!(view.notes, "new notes");
        assert_eq!(view.summary.tags, ["a", "b"]);
        assert_eq!(password(vault, id), "new-password");
        assert!(view.times.modified.unwrap() >= before);
        assert_eq!(view.times.created, created);

        assert_eq!(view.history.len(), 1, "exactly one history version");
        assert_eq!(view.history[0].title, "Old title");
        let old = |field| vault.reveal_history(id, 0, &field).unwrap();
        assert_eq!(old(FieldRef::UserName).expose(), "old-user");
        assert_eq!(old(FieldRef::Password).expose(), "old-password");
        assert_eq!(old(FieldRef::Url).expose(), "https://old.example");
        assert_eq!(old(FieldRef::Notes).expose(), "old notes");
        assert!(matches!(
            vault.reveal_history(id, 0, &FieldRef::Custom("Extra".into())),
            Err(Error::FieldNotFound)
        ));
    }
}

#[test]
fn an_update_that_changes_nothing_adds_no_history_and_leaves_the_vault_clean() {
    let mut vault = fresh();
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new("Same")
                .with_user_name("u")
                .with_password("pw")
                .with_url("https://x")
                .with_notes("n")
                .with_tags(["one", "two"])
                .with_field(NewField::new("PIN", "1", true))
                .with_expiry(secs() + 1000)
                .with_icon(Icon::BuiltIn(3))
                .with_totp("JBSWY3DPEHPK3PXP"),
        )
        .unwrap();
    let mut vault = reopen(&vault);
    let expiry = vault.entry(id).unwrap().summary.expires.unwrap();
    let before = snapshot(&vault);

    // An empty change, and every slot given the value it already has (the tags with a repeat).
    assert!(!vault.update_entry(id, EntryChanges::new()).unwrap());
    let same = EntryChanges::new()
        .with_title("Same")
        .with_user_name("u")
        .with_password("pw")
        .with_url("https://x")
        .with_notes("n")
        .with_tags(["one", "two", " ONE "])
        .with_expiry(ExpiryChange::Set(expiry))
        .with_icon(Icon::BuiltIn(3))
        .with_totp(TotpChange::Set("JBSWY3DPEHPK3PXP".into()))
        .set_field(NewField::new("PIN", "1", true))
        .protect(FieldRef::Password, true)
        .protect(FieldRef::Title, false)
        .protect(FieldRef::Custom("PIN".into()), true);
    assert!(!vault.update_entry(id, same).unwrap());
    assert!(!vault.is_dirty(), "a no-op must not dirty the vault");
    assert!(vault.entry(id).unwrap().history.is_empty());
    assert_eq!(snapshot(&vault), before);
}

#[test]
fn clearing_an_expiry_that_is_not_set_changes_nothing() {
    let mut vault = fresh();
    let id = add(&mut vault, "e");
    let mut vault = reopen(&vault);
    assert!(
        !vault
            .update_entry(id, EntryChanges::new().with_expiry(ExpiryChange::Clear))
            .unwrap()
    );
    assert!(!vault.is_dirty());
    assert!(
        !vault
            .update_entry(id, EntryChanges::new().with_tags(Vec::<String>::new()))
            .unwrap()
    );
    assert!(!vault.is_dirty());
}

#[test]
fn expiry_is_set_and_cleared() {
    let mut vault = fresh();
    let id = add(&mut vault, "e");
    let at = secs() + 5000;
    assert!(
        vault
            .update_entry(id, EntryChanges::new().with_expiry(ExpiryChange::Set(at)))
            .unwrap()
    );
    let mut vault = reopen(&vault);
    assert_eq!(vault.entry(id).unwrap().summary.expires, Some(at));
    assert_eq!(vault.entry(id).unwrap().times.expires, Some(at));
    assert!(
        !vault
            .update_entry(id, EntryChanges::new().with_expiry(ExpiryChange::Set(at)))
            .unwrap()
    );
    assert!(
        vault
            .update_entry(
                id,
                EntryChanges::new().with_expiry(ExpiryChange::Set(at + 1))
            )
            .unwrap()
    );
    assert!(
        vault
            .update_entry(id, EntryChanges::new().with_expiry(ExpiryChange::Clear))
            .unwrap()
    );
    let vault = reopen(&vault);
    assert_eq!(vault.entry(id).unwrap().summary.expires, None);
    // Three changes, three versions.
    assert_eq!(vault.entry(id).unwrap().history.len(), 3);
}

#[test]
fn tags_are_replaced_and_normalised() {
    let mut vault = fresh();
    let id = add(&mut vault, "t");
    assert!(
        vault
            .update_entry(
                id,
                EntryChanges::new().with_tags(["Work", "work", " home ", "a;b"])
            )
            .unwrap()
    );
    let mut vault = reopen(&vault);
    assert_eq!(
        vault.entry(id).unwrap().summary.tags,
        ["Work", "home", "a", "b"]
    );
    assert_eq!(vault.entries(Filter::Tag("HOME".into())).len(), 1);
    assert!(
        vault
            .update_entry(id, EntryChanges::new().with_tags(Vec::<String>::new()))
            .unwrap()
    );
    assert!(vault.entry(id).unwrap().summary.tags.is_empty());
}

#[test]
fn protected_flags_survive_edits_and_can_be_changed() {
    let mut vault = fresh();
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new("p")
                .with_password("pw-one")
                .with_user_name("user")
                .with_field(NewField::new("Secret", "s1", true))
                .with_field(NewField::new("Plain", "p1", false)),
        )
        .unwrap();
    let mut vault = reopen(&vault);

    // Changing values keeps each field's flag.
    vault
        .update_entry(
            id,
            EntryChanges::new()
                .with_password("pw-two")
                .set_field(NewField::new("Secret", "s2", true))
                .set_field(NewField::new("Plain", "p2", false)),
        )
        .unwrap();
    let vault2 = reopen(&vault);
    let db = raw(&vault2);
    let entry = kentry(&db, id);
    assert!(entry.fields.get("Password").unwrap().is_protected());
    assert!(entry.fields.get("Secret").unwrap().is_protected());
    assert!(!entry.fields.get("Plain").unwrap().is_protected());
    assert_eq!(entry.fields.get("Secret").unwrap().get(), "s2");

    // Changing a flag alone is a change: one history version, the value stays.
    let mut vault = vault2;
    let versions = vault.entry(id).unwrap().history.len();
    assert!(
        vault
            .update_entry(
                id,
                EntryChanges::new()
                    .protect(FieldRef::Custom("Plain".into()), true)
                    .protect(FieldRef::Custom("Secret".into()), false)
                    .protect(FieldRef::UserName, true),
            )
            .unwrap()
    );
    let vault = reopen(&vault);
    assert_eq!(vault.entry(id).unwrap().history.len(), versions + 1);
    let view = vault.entry(id).unwrap();
    let field = |name: &str| view.fields.iter().find(|f| f.name == name).unwrap().clone();
    assert!(field("Plain").protected && field("Plain").value.is_none());
    assert!(!field("Secret").protected);
    assert_eq!(field("Secret").value.as_deref(), Some("s2"));
    assert_eq!(
        vault
            .reveal(id, &FieldRef::Custom("Plain".into()))
            .unwrap()
            .expose(),
        "p2"
    );
    // A protected user name is hidden in the summary.
    assert_eq!(view.summary.username, "");
    assert!(
        view.summary
            .hidden
            .contains(&vault::StandardField::UserName)
    );
    assert_eq!(
        vault.reveal(id, &FieldRef::UserName).unwrap().expose(),
        "user"
    );
}

#[test]
fn custom_fields_are_set_replaced_and_removed() {
    let mut vault = fresh();
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new("c")
                .with_field(NewField::new("A", "1", false))
                .with_field(NewField::new("B", "2", false))
                .with_field(NewField::new("C", "3", false)),
        )
        .unwrap();
    let mut vault = reopen(&vault);
    vault
        .update_entry(
            id,
            EntryChanges::new()
                .set_field(NewField::new("B", "two", false))
                .set_field(NewField::new("D", "4", true))
                .remove_field("A"),
        )
        .unwrap();
    let vault = reopen(&vault);
    let view = vault.entry(id).unwrap();
    let names: Vec<_> = view.fields.iter().map(|f| f.name.as_str()).collect();
    // B keeps its place, D is added at the end, A is gone.
    assert_eq!(names, ["B", "C", "D"]);
    assert_eq!(view.fields[0].value.as_deref(), Some("two"));
    assert!(view.fields[2].protected);
    assert_eq!(view.history.len(), 1);
}

#[test]
fn update_entry_refuses_bad_requests_as_a_whole() {
    let mut vault = fresh();
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new("keep").with_field(NewField::new("A", "1", false)),
        )
        .unwrap();
    let mut vault = reopen(&vault);
    let vault = &mut vault;
    // A good change next to a bad one: neither is applied.
    let title = || EntryChanges::new().with_title("changed");
    type Expect = fn(&Error) -> bool;
    let cases: Vec<(&str, EntryChanges, Expect)> = vec![
        (
            "standard name",
            title().set_field(NewField::new("Title", "x", false)),
            |e| matches!(e, Error::InvalidFieldName(_)),
        ),
        (
            "empty name",
            title().set_field(NewField::new("", "x", false)),
            |e| matches!(e, Error::InvalidFieldName(_)),
        ),
        (
            "otp name",
            title().set_field(NewField::new("otp", "x", false)),
            |e| matches!(e, Error::InvalidFieldName(_)),
        ),
        (
            "duplicate name",
            title()
                .set_field(NewField::new("N", "1", false))
                .set_field(NewField::new("N", "2", false)),
            |e| matches!(e, Error::InvalidFieldName(_)),
        ),
        (
            "set and remove",
            title()
                .set_field(NewField::new("A", "2", false))
                .remove_field("A"),
            |e| matches!(e, Error::InvalidFieldName(_)),
        ),
        ("remove standard", title().remove_field("Password"), |e| {
            matches!(e, Error::InvalidFieldName(_))
        }),
        (
            "leading whitespace",
            title().set_field(NewField::new(" lead", "x", false)),
            |e| matches!(e, Error::InvalidFieldName(_)),
        ),
        (
            "trailing whitespace",
            title().set_field(NewField::new("trail\t", "x", false)),
            |e| matches!(e, Error::InvalidFieldName(_)),
        ),
        ("remove missing", title().remove_field("Nope"), |e| {
            matches!(e, Error::FieldNotFound)
        }),
        (
            "remove twice",
            title().remove_field("A").remove_field("A"),
            |e| matches!(e, Error::InvalidFieldName(_)),
        ),
        (
            "protect missing",
            title().protect(FieldRef::Custom("Nope".into()), true),
            |e| matches!(e, Error::FieldNotFound),
        ),
        (
            "protect a standard name as custom",
            title().protect(FieldRef::Custom("Title".into()), true),
            |e| matches!(e, Error::FieldNotFound),
        ),
        ("bad icon", title().with_icon(Icon::BuiltIn(1000)), |e| {
            matches!(e, Error::InvalidIcon)
        }),
        (
            "bad time",
            title().with_expiry(ExpiryChange::Set(i64::MIN)),
            |e| matches!(e, Error::InvalidTime(_)),
        ),
        (
            "bad totp",
            title().with_totp(TotpChange::Set("???".into())),
            |e| matches!(e, Error::Totp(_)),
        ),
    ];
    for (what, changes, expected) in cases {
        let error = refused(vault, what, |v| v.update_entry(id, changes));
        assert!(expected(&error), "{what}: {error}");
    }
    // Removing is refused for the same reserved names as setting, also when the entry has no
    // such field: a one-time password is changed only through `TotpChange`.
    for name in [
        "",
        " ",
        "Title",
        "UserName",
        "Password",
        "URL",
        "Notes",
        "otp",
        "TOTP Seed",
        "TOTP Settings",
        "TimeOtp-Secret-Base32",
        "TimeOtp-Length",
        "TimeOtp-Period",
        "TimeOtp-Algorithm",
        "HmacOtp-Counter",
        "KPEX_PASSKEY_PRIVATE_KEY_PEM",
    ] {
        let error = refused(vault, name, |v| {
            v.update_entry(id, title().remove_field(name))
        });
        assert!(
            matches!(&error, Error::InvalidFieldName(n) if n == name),
            "remove {name:?}: {error}"
        );
    }
    assert!(matches!(
        refused(vault, "missing entry", |v| v.update_entry(
            EntryId::from_uuid(uuid::Uuid::from_u128(9)),
            EntryChanges::new().with_title("x")
        )),
        Error::EntryNotFound(_)
    ));
    assert!(!vault.is_dirty());
}

#[test]
fn totp_is_set_and_cleared() {
    let mut vault = fresh();
    let id = add(&mut vault, "otp");
    assert!(!vault.entry(id).unwrap().summary.has_totp);
    vault
        .update_entry(
            id,
            EntryChanges::new().with_totp(TotpChange::Set(
                "otpauth://totp/Example:me?secret=JBSWY3DPEHPK3PXP&issuer=Example".into(),
            )),
        )
        .unwrap();
    let mut vault = reopen(&vault);
    assert!(vault.entry(id).unwrap().summary.has_totp);
    let code = vault.totp_at(id, 59).unwrap().unwrap();
    assert_eq!(code.digits(), 6);
    assert!(
        !vault
            .update_entry(
                id,
                EntryChanges::new().with_totp(TotpChange::Set(
                    "otpauth://totp/Example:me?secret=JBSWY3DPEHPK3PXP&issuer=Example".into(),
                ))
            )
            .unwrap()
    );
    assert!(
        vault
            .update_entry(id, EntryChanges::new().with_totp(TotpChange::Clear))
            .unwrap()
    );
    let mut vault = reopen(&vault);
    assert!(!vault.entry(id).unwrap().summary.has_totp);
    assert!(vault.totp_at(id, 59).unwrap().is_none());
    assert!(
        !vault
            .update_entry(id, EntryChanges::new().with_totp(TotpChange::Clear))
            .unwrap()
    );
}

#[test]
fn setting_a_totp_replaces_the_legacy_fields_and_clearing_removes_them() {
    // Entries the way older KeePassXC versions wrote them: `TOTP Seed` and `TOTP Settings`.
    // The vault refuses those names as custom fields, so the file is made with `kdbx`.
    let mut db = kdbx::new_database("Legacy");
    let ids: Vec<_> = ["one", "two"]
        .iter()
        .map(|title| {
            db.root_mut()
                .add_entry()
                .edit(|e| {
                    e.set_unprotected("Title", *title);
                    e.set_protected("TOTP Seed", "JBSWY3DPEHPK3PXP");
                    e.set_unprotected("TOTP Settings", "30;8");
                })
                .id()
        })
        .map(|id| EntryId::from_uuid(id.uuid()))
        .collect();
    let mut vault = Vault::from_bytes(&kdbx::save(&db, &creds()).unwrap(), &creds()).unwrap();
    let (one, two) = (ids[0], ids[1]);
    assert_eq!(vault.totp_at(one, 59).unwrap().unwrap().digits(), 8);

    vault
        .update_entry(
            one,
            EntryChanges::new().with_totp(TotpChange::Set("GEZDGNBVGY3TQOJQ".into())),
        )
        .unwrap();
    vault
        .update_entry(two, EntryChanges::new().with_totp(TotpChange::Clear))
        .unwrap();
    let vault = reopen(&vault);
    let db = raw(&vault);
    let fields_of =
        |id: EntryId| -> Vec<String> { kentry(&db, id).fields.keys().cloned().collect() };
    assert!(fields_of(one).contains(&"otp".to_string()));
    assert!(!fields_of(one).iter().any(|f| f.starts_with("TOTP ")));
    assert_eq!(vault.totp_at(one, 59).unwrap().unwrap().digits(), 6);
    assert!(
        !fields_of(two)
            .iter()
            .any(|f| f == "otp" || f.starts_with("TOTP "))
    );
    assert!(!vault.entry(two).unwrap().summary.has_totp);
}

/// An entry with the fields of one one-time password setting, as another client wrote them.
fn entry_with_otp_fields(fields: &[(&str, &str)]) -> (Vault, EntryId) {
    let mut db = kdbx::new_database("Setting");
    let id = {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected("Title", "with a code");
        for (name, value) in fields {
            entry.set_protected(*name, *value);
        }
        EntryId::from_uuid(entry.id().uuid())
    };
    let vault = Vault::from_bytes(&kdbx::save(&db, &creds()).unwrap(), &creds()).unwrap();
    (vault, id)
}

#[test]
fn the_setting_of_a_code_is_a_value_that_makes_an_entry_with_the_same_codes() {
    const SEED: &str = "JBSWY3DPEHPK3PXP";
    let settings: &[(&str, &[(&str, &str)])] = &[
        (
            "native KeePass 2 fields, all four settings",
            &[
                ("TimeOtp-Secret-Base32", SEED),
                ("TimeOtp-Length", "8"),
                ("TimeOtp-Period", "60"),
                ("TimeOtp-Algorithm", "HMAC-SHA-256"),
            ],
        ),
        (
            "a hex key and the defaults",
            &[("TimeOtp-Secret-Hex", "48656c6c6f")],
        ),
        ("a plain-text key", &[("TimeOtp-Secret", "plain key")]),
        (
            "the legacy pair, with digits",
            &[("TOTP Seed", SEED), ("TOTP Settings", "30;8")],
        ),
        (
            "the legacy pair, Steam",
            &[("TOTP Seed", SEED), ("TOTP Settings", "30;S")],
        ),
        (
            "the otp field, a URI",
            &[(
                "otp",
                "otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP&digits=7&algorithm=SHA512&period=45",
            )],
        ),
        ("the otp field, a bare key", &[("otp", SEED)]),
    ];
    for (what, fields) in settings {
        let (vault, id) = entry_with_otp_fields(fields);
        let setting = vault.totp_setting(id).unwrap().expect(what);
        // A new entry made from it has the same codes at every time.
        let mut other = fresh();
        let copy = other
            .add_entry(
                root(&other),
                NewEntry::new("copy").with_totp(setting.clone()),
            )
            .unwrap();
        for at in [59, 1_111_111_109, 1_700_000_000] {
            let want = vault.totp_at(id, at).unwrap().unwrap();
            let got = other.totp_at(copy, at).unwrap().unwrap();
            assert_eq!(
                (want.code(), want.digits(), want.period()),
                (got.code(), got.digits(), got.period()),
                "{what} at {at}"
            );
        }
        // The `otp` field is returned as it is stored, the other settings as a URI.
        let stored = fields.iter().any(|(name, _)| *name == "otp");
        assert_eq!(
            setting.expose().starts_with("otpauth://totp/Keedex?"),
            !stored,
            "{what}"
        );
    }
}

#[test]
fn the_setting_of_a_code_is_none_without_one_and_an_error_for_one_that_cannot_be_used() {
    let mut vault = fresh();
    let id = add(&mut vault, "none");
    assert!(vault.totp_setting(id).unwrap().is_none());
    let (vault, id) = entry_with_otp_fields(&[("TimeOtp-Secret-Base32", "not base32!")]);
    assert!(matches!(vault.totp_setting(id), Err(Error::Totp(_))));
    let missing = EntryId::from_uuid(uuid::Uuid::from_bytes([9; 16]));
    assert!(matches!(
        vault.totp_setting(missing),
        Err(Error::EntryNotFound(_))
    ));
}

#[test]
fn the_icon_can_be_changed() {
    let mut vault = fresh();
    let id = add(&mut vault, "i");
    assert_eq!(vault.entry(id).unwrap().summary.icon, Icon::BuiltIn(0));
    assert!(
        !vault
            .update_entry(id, EntryChanges::new().with_icon(Icon::BuiltIn(0)))
            .unwrap()
    );
    assert!(
        vault
            .update_entry(id, EntryChanges::new().with_icon(Icon::BuiltIn(20)))
            .unwrap()
    );
    let vault = reopen(&vault);
    assert_eq!(vault.entry(id).unwrap().summary.icon, Icon::BuiltIn(20));
}

// ---- moving, duplicating, deleting entries -------------------------------------------------

#[test]
fn move_entry_sets_the_times_and_adds_no_history() {
    let OldDb {
        mut vault,
        entry,
        target,
        ..
    } = old_database();
    let before = secs();
    assert!(vault.move_entry(entry, target).unwrap());
    let vault = reopen(&vault);
    let view = vault.entry(entry).unwrap();
    assert_eq!(view.summary.group, target);
    assert_eq!(view.summary.group_path, ["Target"]);
    // A move is no edit of the content: no history version (a copy of the entry would push real
    // history out at the history limit).
    assert!(view.history.is_empty());
    // Location, modification and access time are all now, as KeePassXC 2.7.10 sets them.
    let db = raw(&vault);
    let times = &kentry(&db, entry).times;
    for (what, time) in [
        ("location", times.location_changed),
        ("modification", times.last_modification),
        ("access", times.last_access),
    ] {
        assert!(time.unwrap().and_utc().timestamp() >= before, "{what}");
    }
    assert_eq!(
        view.times.modified,
        times.last_modification.map(|t| t.and_utc().timestamp())
    );
    assert_eq!(times.creation, Some(at(OLD)), "the creation time is kept");
    assert_eq!(vault.entries(Filter::InGroup(target)).len(), 1);
}

#[test]
fn ten_moves_at_a_history_limit_of_ten_leave_the_history_alone() {
    let mut vault = fresh();
    vault.set_history_limits(HistoryLimits::new(Some(10), None));
    let id = edited(&mut vault, 4);
    let (a, b) = (top(&mut vault, "A"), top(&mut vault, "B"));
    let mut vault = reopen(&vault);
    let before = history_titles(&vault, id);
    assert_eq!(before, ["v0", "v1", "v2", "v3"]);
    for i in 0..10 {
        let to = if i % 2 == 0 { a } else { b };
        assert!(vault.move_entry(id, to).unwrap());
    }
    let vault = reopen(&vault);
    assert_eq!(
        history_titles(&vault, id),
        before,
        "the real history is all still there"
    );
    assert_eq!(password(&vault, id), "password-v4");
    assert_eq!(
        vault
            .reveal_history(id, 0, &FieldRef::Password)
            .unwrap()
            .expose(),
        "password-v0"
    );
}

#[test]
fn moving_an_entry_where_it_is_changes_nothing() {
    let mut vault = fresh();
    let id = add(&mut vault, "m");
    let mut vault = reopen(&vault);
    let root = root(&vault);
    assert!(!vault.move_entry(id, root).unwrap());
    assert!(!vault.is_dirty());
}

#[test]
fn duplicate_entry_copies_the_content_but_not_the_history() {
    let mut vault = fresh();
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new("Original")
                .with_user_name("u")
                .with_password("dup-password")
                .with_tags(["x"])
                .with_field(NewField::new("PIN", "42", true))
                .with_expiry(secs() + 100)
                .with_icon(Icon::BuiltIn(7)),
        )
        .unwrap();
    vault
        .update_entry(id, EntryChanges::new().with_notes("edited"))
        .unwrap();
    let mut vault = reopen(&vault);
    assert_eq!(vault.entry(id).unwrap().history.len(), 1);
    let before = secs();
    let copy = vault.duplicate_entry(id).unwrap();
    assert_ne!(copy, id);

    let vault = reopen(&vault);
    let (a, b) = (vault.entry(id).unwrap(), vault.entry(copy).unwrap());
    assert_eq!(b.summary.title, "Original - Clone");
    assert_eq!(b.summary.group, a.summary.group);
    assert_eq!(b.summary.username, "u");
    assert_eq!(b.summary.tags, ["x"]);
    assert_eq!(b.summary.icon, Icon::BuiltIn(7));
    assert_eq!(b.summary.expires, a.summary.expires);
    assert_eq!(b.notes, "edited");
    assert!(b.history.is_empty(), "the history is not copied");
    assert_eq!(a.history.len(), 1, "the original is untouched");
    assert_eq!(password(&vault, copy), "dup-password");
    assert_eq!(
        vault
            .reveal(copy, &FieldRef::Custom("PIN".into()))
            .unwrap()
            .expose(),
        "42"
    );
    assert!(b.times.created.unwrap() >= before);
    assert_eq!(b.times.created, b.times.modified);
    // The copy is the last one of the group.
    let list = vault.entries(Filter::InGroup(root(&vault)));
    assert_eq!(list.last().unwrap().id, copy);
}

#[test]
fn duplicate_copies_attachments() {
    let mut vault = open_sample("keepass2/keepasskit-attachments");
    let (with, name_count) = vault
        .entries(Filter::All)
        .into_iter()
        .map(|e| (e.id, vault.entry(e.id).unwrap().attachments.len()))
        .find(|(_, n)| *n > 0)
        .expect("the sample has attachments");
    let path = samples().join("keepass2/keepasskit-attachments.kdbx");
    let pool = |vault: &Vault| {
        kdbx::open(&vault.to_bytes().unwrap(), &credentials(&path))
            .unwrap()
            .num_attachments()
    };
    let before = pool(&vault);
    let copy = vault.duplicate_entry(with).unwrap();
    // The copy shares the pool items of the original: the pool does not grow.
    assert_eq!(pool(&vault), before);
    let vault = reopen_sample_bytes(&vault);
    let view = vault.entry(copy).unwrap();
    assert_eq!(view.attachments.len(), name_count);
    assert_eq!(
        view.attachments,
        vault.entry(with).unwrap().attachments,
        "same names and sizes"
    );
}

/// Save a vault opened from a sample and open it again with the sample's credentials.
fn reopen_sample_bytes(vault: &Vault) -> Vault {
    let path = samples().join("keepass2/keepasskit-attachments.kdbx");
    Vault::from_bytes(&vault.to_bytes().unwrap(), &credentials(&path)).unwrap()
}

#[test]
fn deleting_an_entry_creates_the_recycle_bin_then_deletes_for_good() {
    let mut vault = fresh();
    let id = add(&mut vault, "Needle one");
    let other = add(&mut vault, "Keeper");
    let mut vault = reopen(&vault);
    assert!(vault.recycle_bin().is_none());
    assert!(vault.recycle_bin_enabled());
    assert_eq!(vault.search("needle").len(), 1);

    let before = secs();
    assert_eq!(vault.delete_entry(id).unwrap(), Deletion::Recycled);
    let bin = vault.recycle_bin().expect("the bin was created");
    assert!(vault.search("needle").is_empty(), "the bin is not searched");
    assert_eq!(vault.entries(Filter::InGroup(bin))[0].id, id);
    assert_eq!(vault.entries(Filter::All).len(), 1);

    let mut vault = reopen(&vault);
    assert_eq!(vault.recycle_bin(), Some(bin));
    {
        let db = raw(&vault);
        let bin_group = kgroup(&db, bin);
        assert_eq!(bin_group.name, "Recycle Bin");
        assert_eq!(bin_group.icon(), Some(&kdbx::db::Icon::BuiltIn(43)));
        assert_eq!(bin_group.enable_searching, Some(false));
        assert_eq!(bin_group.enable_autotype, Some(false));
        assert_eq!(bin_group.parent().unwrap().id(), db.root().id());
        assert_eq!(db.meta.recyclebin_uuid, Some(bin.uuid()));
        assert!(db.meta.recyclebin_changed.is_some());
        let moved = kentry(&db, id);
        assert_eq!(moved.parent().id().uuid(), bin.uuid());
        assert!(moved.times.location_changed.unwrap().and_utc().timestamp() >= before);
        assert!(
            !deleted(&db, id.uuid()),
            "a recycled entry is not a deletion"
        );
        assert_eq!(vault.groups().root.children[0].name, "Recycle Bin");
        assert!(vault.groups().root.children[0].is_recycle_bin);
    }

    // Deleting an entry that is in the bin deletes it for good and records the deletion.
    let before = secs();
    assert_eq!(vault.delete_entry(id).unwrap(), Deletion::Permanent);
    assert!(matches!(vault.entry(id), Err(Error::EntryNotFound(_))));
    let vault = reopen(&vault);
    let db = raw(&vault);
    assert!(deleted(&db, id.uuid()));
    let at = db.deleted_objects[&id.uuid()]
        .unwrap()
        .and_utc()
        .timestamp();
    assert!(at >= before);
    assert!(!deleted(&db, other.uuid()));
    assert_eq!(db.num_entries(), 1);
    assert!(vault.entry(other).is_ok());
}

#[test]
fn a_second_delete_of_the_same_entry_is_permanent() {
    let mut vault = fresh();
    let id = add(&mut vault, "x");
    assert_eq!(vault.delete_entry(id).unwrap(), Deletion::Recycled);
    assert_eq!(vault.delete_entry(id).unwrap(), Deletion::Permanent);
    assert!(matches!(
        vault.delete_entry(id),
        Err(Error::EntryNotFound(_))
    ));
}

#[test]
fn with_the_bin_off_deleting_is_permanent_and_recorded() {
    let mut vault = fresh();
    let id = add(&mut vault, "x");
    let mut vault = reopen(&vault);
    assert!(vault.set_recycle_bin_enabled(false));
    assert!(!vault.set_recycle_bin_enabled(false));
    assert!(!vault.recycle_bin_enabled());
    assert_eq!(vault.delete_entry(id).unwrap(), Deletion::Permanent);
    let mut vault = reopen(&vault);
    assert!(!vault.recycle_bin_enabled());
    assert!(deleted(&raw(&vault), id.uuid()));
    assert!(vault.recycle_bin().is_none());
    assert!(vault.set_recycle_bin_enabled(true));
    assert!(vault.recycle_bin_enabled());
}

#[test]
fn delete_entry_permanently_ignores_the_bin() {
    let mut vault = fresh();
    let id = add(&mut vault, "x");
    vault.delete_entry_permanently(id).unwrap();
    assert!(vault.recycle_bin().is_none(), "no bin was made");
    let vault = reopen(&vault);
    assert!(deleted(&raw(&vault), id.uuid()));
    assert_eq!(raw(&vault).num_entries(), 0);
}

// ---- groups --------------------------------------------------------------------------------

#[test]
fn add_group_and_update_group_persist() {
    let mut vault = fresh();
    let before = secs();
    let parent = vault
        .add_group(
            root(&vault),
            NewGroup::new("Parent")
                .with_notes("about parent")
                .with_icon(Icon::BuiltIn(10)),
        )
        .unwrap();
    let child = group(&mut vault, parent, "Child");
    let vault = reopen(&vault);
    let view = vault.group(parent).unwrap();
    assert_eq!(view.name, "Parent");
    assert_eq!(view.notes, "about parent");
    assert_eq!(view.icon, Icon::BuiltIn(10));
    assert_eq!(view.parent, Some(root(&vault)));
    assert!(view.times.created.unwrap() >= before);
    assert!(view.searchable);
    let child_view = vault.group(child).unwrap();
    assert_eq!(child_view.path, ["Parent", "Child"]);
    assert_eq!(vault.group(root(&vault)).unwrap().path.len(), 0);
    assert!(vault.groups().root.children[0].is_expanded);

    let mut vault = vault;
    let before = secs();
    let at = before + 10_000;
    assert!(
        vault
            .update_group(
                child,
                GroupChanges::new()
                    .with_name("Renamed")
                    .with_notes("n")
                    .with_icon(Icon::BuiltIn(11))
                    .with_expiry(ExpiryChange::Set(at))
                    .with_tags(["t1", "t2"])
                    .with_searching(GroupSetting::Disabled),
            )
            .unwrap()
    );
    let vault = reopen(&vault);
    let view = vault.group(child).unwrap();
    assert_eq!(view.name, "Renamed");
    assert_eq!(view.notes, "n");
    assert_eq!(view.icon, Icon::BuiltIn(11));
    assert_eq!(view.times.expires, Some(at));
    assert_eq!(view.tags, ["t1", "t2"]);
    assert!(!view.searchable);
    assert!(view.times.modified.unwrap() >= before);
}

#[test]
fn an_update_group_that_changes_nothing_leaves_the_vault_clean() {
    let mut vault = fresh();
    let id = vault
        .add_group(
            root(&vault),
            NewGroup::new("G")
                .with_notes("n")
                .with_icon(Icon::BuiltIn(9)),
        )
        .unwrap();
    let mut vault = reopen(&vault);
    assert!(!vault.update_group(id, GroupChanges::new()).unwrap());
    assert!(
        !vault
            .update_group(
                id,
                GroupChanges::new()
                    .with_name("G")
                    .with_notes("n")
                    .with_icon(Icon::BuiltIn(9))
                    .with_expiry(ExpiryChange::Clear)
                    .with_searching(GroupSetting::Inherit)
                    .with_tags(Vec::<String>::new()),
            )
            .unwrap()
    );
    assert!(!vault.is_dirty());
    assert!(
        vault
            .update_group(
                id,
                GroupChanges::new().with_searching(GroupSetting::Enabled)
            )
            .unwrap()
    );
    assert!(vault.is_dirty());
}

#[test]
fn move_group_moves_a_whole_subtree() {
    let mut vault = fresh();
    let a = top(&mut vault, "A");
    let b = top(&mut vault, "B");
    let inner = group(&mut vault, a, "Inner");
    let entry = vault
        .add_entry(inner, NewEntry::new("deep").with_password("p"))
        .unwrap();
    let mut vault = reopen(&vault);
    let before = secs();
    assert!(vault.move_group(a, b).unwrap());
    assert!(!vault.move_group(a, b).unwrap(), "already there");
    let vault = reopen(&vault);
    assert_eq!(vault.group(a).unwrap().path, ["B", "A"]);
    assert_eq!(
        vault.entry(entry).unwrap().summary.group_path,
        ["B", "A", "Inner"]
    );
    let db = raw(&vault);
    assert!(
        kgroup(&db, a)
            .times
            .location_changed
            .unwrap()
            .and_utc()
            .timestamp()
            >= before
    );
}

#[test]
fn moves_the_tree_does_not_allow_are_refused() {
    let mut vault = fresh();
    let a = top(&mut vault, "A");
    let b = group(&mut vault, a, "B");
    let c = group(&mut vault, b, "C");
    let mut vault = reopen(&vault);
    let root = root(&vault);
    let vault = &mut vault;
    for (what, group, to, reason) in [
        ("into itself", a, a, MoveError::IntoItself),
        ("into a child", a, b, MoveError::IntoItself),
        ("into a descendant", a, c, MoveError::IntoItself),
        ("the root", root, a, MoveError::Root),
        ("the root into itself", root, root, MoveError::Root),
    ] {
        let error = refused(vault, what, |v| v.move_group(group, to));
        assert!(
            matches!(error, Error::InvalidMove(found) if found == reason),
            "{what}: {error}"
        );
    }
    let nowhere = GroupId::from_uuid(uuid::Uuid::from_u128(3));
    assert!(matches!(
        refused(vault, "to nowhere", |v| v.move_group(a, nowhere)),
        Error::GroupNotFound(_)
    ));
    assert!(matches!(
        refused(vault, "missing group", |v| v.move_group(nowhere, a)),
        Error::GroupNotFound(_)
    ));
    assert!(matches!(
        refused(vault, "missing entry target", |v| v
            .move_entry(EntryId::from_uuid(uuid::Uuid::from_u128(4)), a)),
        Error::EntryNotFound(_)
    ));
}

#[test]
fn the_depth_limit_applies_to_adding_and_moving_groups() {
    let options = OpenOptions::default().with_max_group_depth(3);
    let mut seed = fresh();
    let a = top(&mut seed, "A");
    let b = group(&mut seed, a, "B");
    let c = top(&mut seed, "C");
    let d = group(&mut seed, c, "D");
    let mut vault = Vault::from_bytes_with(&seed.to_bytes().unwrap(), &creds(), &options).unwrap();
    let vault = &mut vault;
    // Root, A, B is three levels: nothing fits below B.
    assert!(matches!(
        refused(vault, "add below the limit", |v| v
            .add_group(b, NewGroup::new("too deep"))),
        Error::TooDeeplyNested { limit: 3 }
    ));
    // C holds D (two levels): under A it would be four levels, under B five.
    for to in [a, b] {
        assert!(matches!(
            refused(vault, "move a subtree too deep", |v| v.move_group(c, to)),
            Error::TooDeeplyNested { limit: 3 }
        ));
    }
    // D alone fits below A, but not below B.
    assert!(matches!(
        refused(vault, "move D below B", |v| v.move_group(d, b)),
        Error::TooDeeplyNested { limit: 3 }
    ));
    assert!(vault.move_group(d, a).unwrap());
    // A group of two levels cannot be recycled into a bin that would make it three below root.
    let mut vault = Vault::from_bytes_with(&seed.to_bytes().unwrap(), &creds(), &options).unwrap();
    let vault = &mut vault;
    assert!(matches!(
        refused(vault, "recycle a deep subtree", |v| v.delete_group(c)),
        Error::TooDeeplyNested { limit: 3 }
    ));
    vault.delete_group_permanently(c).unwrap();
    // With a depth limit of one, a bin cannot be created either.
    let flat = OpenOptions::default().with_max_group_depth(1);
    let mut vault = Vault::from_bytes_with(&fresh().to_bytes().unwrap(), &creds(), &flat).unwrap();
    let id = add(&mut vault, "x");
    assert!(matches!(
        refused(&mut vault, "bin too deep", |v| v.delete_entry(id)),
        Error::TooDeeplyNested { limit: 1 }
    ));
    vault.delete_entry_permanently(id).unwrap();
}

#[test]
fn deleting_a_group_recycles_it_then_deletes_everything_in_it_for_good() {
    let mut vault = fresh();
    let g = top(&mut vault, "G");
    let s = group(&mut vault, g, "S");
    let e1 = vault.add_entry(g, NewEntry::new("e1")).unwrap();
    let e2 = vault.add_entry(s, NewEntry::new("e2")).unwrap();
    let keep = add(&mut vault, "keep");
    let mut vault = reopen(&vault);

    assert_eq!(vault.delete_group(g).unwrap(), Deletion::Recycled);
    let bin = vault.recycle_bin().unwrap();
    assert_eq!(vault.group(g).unwrap().parent, Some(bin));
    assert_eq!(
        vault.entry(e2).unwrap().summary.group_path,
        ["Recycle Bin", "G", "S"]
    );
    assert_eq!(vault.entries(Filter::All).len(), 1);
    let vault_saved = reopen(&vault);
    assert!(!deleted(&raw(&vault_saved), g.uuid()));

    // In the bin: for good, and every group and entry below is recorded.
    assert_eq!(vault.delete_group(g).unwrap(), Deletion::Permanent);
    let vault = reopen(&vault);
    let db = raw(&vault);
    for uuid in [g.uuid(), s.uuid(), e1.uuid(), e2.uuid()] {
        assert!(deleted(&db, uuid), "{uuid} is recorded");
    }
    assert!(!deleted(&db, keep.uuid()));
    assert!(!deleted(&db, bin.uuid()));
    assert!(matches!(vault.group(g), Err(Error::GroupNotFound(_))));
    assert!(matches!(vault.group(s), Err(Error::GroupNotFound(_))));
    assert_eq!(db.num_entries(), 1);
    assert_eq!(db.num_groups(), 2, "the root and the bin");
}

#[test]
fn deleting_a_group_with_the_bin_off_records_everything_beneath_it() {
    let mut vault = fresh();
    let g = top(&mut vault, "G");
    let s = group(&mut vault, g, "S");
    let t = group(&mut vault, s, "T");
    let e1 = vault.add_entry(g, NewEntry::new("e1")).unwrap();
    let e2 = vault.add_entry(t, NewEntry::new("e2")).unwrap();
    vault.set_recycle_bin_enabled(false);
    assert_eq!(vault.delete_group(g).unwrap(), Deletion::Permanent);
    let vault = reopen(&vault);
    let db = raw(&vault);
    for uuid in [g.uuid(), s.uuid(), t.uuid(), e1.uuid(), e2.uuid()] {
        assert!(deleted(&db, uuid));
    }
    assert_eq!(db.deleted_objects.len(), 5);
    assert_eq!(db.num_entries(), 0);
    assert_eq!(db.num_groups(), 1);
}

#[test]
fn the_root_cannot_be_deleted() {
    let mut vault = fresh();
    add(&mut vault, "x");
    let mut vault = reopen(&vault);
    let root = root(&vault);
    assert!(matches!(
        refused(&mut vault, "delete root", |v| v.delete_group(root)),
        Error::CannotDeleteRoot
    ));
    assert!(matches!(
        refused(&mut vault, "delete root for good", |v| v
            .delete_group_permanently(root)),
        Error::CannotDeleteRoot
    ));
}

#[test]
fn emptying_the_recycle_bin_deletes_for_good_and_counts() {
    let mut vault = fresh();
    let keep = add(&mut vault, "keep");
    let a = add(&mut vault, "a");
    let b = add(&mut vault, "b");
    let g = top(&mut vault, "G");
    let c = vault.add_entry(g, NewEntry::new("c")).unwrap();
    let d = vault.add_entry(g, NewEntry::new("d")).unwrap();
    for id in [a, b] {
        vault.delete_entry(id).unwrap();
    }
    vault.delete_group(g).unwrap();
    let mut vault = reopen(&vault);
    let bin = vault.recycle_bin().unwrap();

    assert_eq!(vault.empty_recycle_bin(), 4);
    assert_eq!(vault.recycle_bin(), Some(bin), "the bin itself stays");
    let mut vault = reopen(&vault);
    let db = raw(&vault);
    for uuid in [a.uuid(), b.uuid(), c.uuid(), d.uuid(), g.uuid()] {
        assert!(deleted(&db, uuid));
    }
    assert!(!deleted(&db, keep.uuid()));
    assert_eq!(db.num_entries(), 1);
    assert_eq!(db.num_groups(), 2);
    assert!(vault.entries(Filter::InGroup(bin)).is_empty());

    // Nothing left: nothing happens.
    assert_eq!(vault.empty_recycle_bin(), 0);
    assert!(!vault.is_dirty());
}

#[test]
fn emptying_without_a_bin_does_nothing() {
    let mut vault = fresh();
    assert_eq!(vault.empty_recycle_bin(), 0);
    assert!(!vault.is_dirty());
}

#[test]
fn deleting_the_bin_itself_clears_the_reference_and_the_next_delete_makes_a_new_one() {
    let mut vault = fresh();
    let a = add(&mut vault, "a");
    let b = add(&mut vault, "b");
    vault.delete_entry(a).unwrap();
    let mut vault = reopen(&vault);
    let bin = vault.recycle_bin().unwrap();
    assert_eq!(vault.delete_group(bin).unwrap(), Deletion::Permanent);
    assert!(vault.recycle_bin().is_none());
    let mut vault = reopen(&vault);
    {
        let db = raw(&vault);
        assert_eq!(db.meta.recyclebin_uuid, None);
        assert!(deleted(&db, bin.uuid()));
        assert!(
            deleted(&db, a.uuid()),
            "what was in the bin is deleted with it"
        );
    }
    assert_eq!(vault.delete_entry(b).unwrap(), Deletion::Recycled);
    let new_bin = vault.recycle_bin().unwrap();
    assert_ne!(new_bin, bin);
    assert_eq!(vault.entries(Filter::InGroup(new_bin))[0].id, b);
}

#[test]
fn deleting_a_group_that_holds_the_bin_deletes_it_for_good_and_clears_the_reference() {
    let mut vault = fresh();
    let a = add(&mut vault, "a");
    vault.delete_entry(a).unwrap();
    let bin = vault.recycle_bin().unwrap();
    let holder = top(&mut vault, "Holder");
    assert!(vault.move_group(bin, holder).unwrap());
    assert_eq!(vault.delete_group(holder).unwrap(), Deletion::Permanent);
    let vault = reopen(&vault);
    let db = raw(&vault);
    assert_eq!(db.meta.recyclebin_uuid, None);
    assert!(deleted(&db, bin.uuid()) && deleted(&db, a.uuid()) && deleted(&db, holder.uuid()));
}

// ---- order and UI state --------------------------------------------------------------------

#[test]
fn reorder_entries_at_the_bounds() {
    let mut vault = fresh();
    let g = top(&mut vault, "G");
    let [a, b, c] = ["a", "b", "c"].map(|t| vault.add_entry(g, NewEntry::new(t)).unwrap());
    let order = |v: &Vault| -> Vec<EntryId> {
        v.entries(Filter::InGroup(g)).iter().map(|e| e.id).collect()
    };
    let mut vault = reopen(&vault);
    assert_eq!(order(&vault), [a, b, c]);
    assert!(!vault.reorder_entry(a, 0).unwrap(), "already first");
    assert!(!vault.reorder_entry(c, 2).unwrap(), "already last");
    assert!(!vault.reorder_entry(c, 99).unwrap(), "past the end is last");
    assert!(!vault.is_dirty());

    assert!(vault.reorder_entry(c, 0).unwrap());
    assert_eq!(order(&vault), [c, a, b]);
    assert!(vault.reorder_entry(c, 99).unwrap());
    assert_eq!(order(&vault), [a, b, c]);
    assert!(vault.reorder_entry(a, 1).unwrap());
    assert_eq!(order(&vault), [b, a, c]);
    let vault = reopen(&vault);
    assert_eq!(order(&vault), [b, a, c], "the order is in the file");

    // A reorder is not a move and not an edit.
    let db = raw(&vault);
    for id in [a, b, c] {
        assert!(kentry(&db, id).previous_parent().is_none());
        assert!(vault.entry(id).unwrap().history.is_empty());
    }
    let mut vault = vault;
    assert!(matches!(
        vault.reorder_entry(EntryId::from_uuid(uuid::Uuid::from_u128(1)), 0),
        Err(Error::EntryNotFound(_))
    ));
}

#[test]
fn reorder_groups_at_the_bounds() {
    let mut vault = fresh();
    let [a, b, c] = ["A", "B", "C"].map(|n| top(&mut vault, n));
    let order =
        |v: &Vault| -> Vec<GroupId> { v.groups().root.children.iter().map(|g| g.id).collect() };
    let mut vault = reopen(&vault);
    assert_eq!(order(&vault), [a, b, c]);
    assert!(!vault.reorder_group(a, 0).unwrap());
    assert!(!vault.reorder_group(c, 1000).unwrap());
    assert!(!vault.is_dirty());
    assert!(vault.reorder_group(c, 0).unwrap());
    assert_eq!(order(&vault), [c, a, b]);
    assert!(vault.reorder_group(c, u32::MAX).unwrap());
    assert_eq!(order(&vault), [a, b, c]);
    assert!(vault.reorder_group(b, 0).unwrap());
    let vault = reopen(&vault);
    assert_eq!(order(&vault), [b, a, c]);
    let db = raw(&vault);
    for id in [a, b, c] {
        assert!(kgroup(&db, id).previous_parent().is_none());
    }
    let root = root(&vault);
    let mut vault = vault;
    assert!(matches!(
        refused(&mut vault, "reorder the root", |v| v.reorder_group(root, 0)),
        Error::InvalidMove(MoveError::Root)
    ));
}

#[test]
fn expanding_and_collapsing_does_not_make_the_vault_dirty() {
    let mut vault = fresh();
    let g = top(&mut vault, "G");
    let mut vault = reopen(&vault);
    let state = |v: &Vault| v.groups().root.children[0].is_expanded;
    assert!(state(&vault));
    vault.set_group_expanded(g, false).unwrap();
    assert!(!state(&vault));
    assert!(!vault.is_dirty(), "UI state does not dirty the vault");
    // It is saved along with the next real change, and read back.
    add(&mut vault, "x");
    assert!(vault.is_dirty());
    let mut vault = reopen(&vault);
    assert!(!state(&vault));
    vault.set_group_expanded(g, true).unwrap();
    assert!(state(&vault));
    assert!(!vault.is_dirty());
    assert!(matches!(
        vault.set_group_expanded(GroupId::from_uuid(uuid::Uuid::from_u128(1)), true),
        Err(Error::GroupNotFound(_))
    ));
}

// ---- history -------------------------------------------------------------------------------

/// An entry titled "v0" edited `edits` times (titles "v1", ...), so that its history holds
/// "v0" up to the one before the last.
fn edited(vault: &mut Vault, edits: u32) -> EntryId {
    let id = vault
        .add_entry(
            root(vault),
            NewEntry::new("v0").with_password("password-v0"),
        )
        .unwrap();
    for i in 1..=edits {
        vault
            .update_entry(
                id,
                EntryChanges::new()
                    .with_title(format!("v{i}"))
                    .with_password(format!("password-v{i}")),
            )
            .unwrap();
    }
    id
}

#[test]
fn restore_history_makes_the_old_version_current_and_keeps_the_replaced_one() {
    let mut vault = fresh();
    let id = edited(&mut vault, 2);
    let mut vault = reopen(&vault);
    assert_eq!(history_titles(&vault, id), ["v0", "v1"]);
    let before = secs();
    let old = vault.entry(id).unwrap().history[0].handle();

    assert!(vault.restore_history(id, old).unwrap());
    let vault = reopen(&vault);
    let view = vault.entry(id).unwrap();
    assert_eq!(view.summary.title, "v0");
    assert_eq!(password(&vault, id), "password-v0");
    assert!(view.times.modified.unwrap() >= before);
    // One new version: the entry as it was ("v2"), at the end.
    assert_eq!(history_titles(&vault, id), ["v0", "v1", "v2"]);
    assert_eq!(
        vault
            .reveal_history(id, 2, &FieldRef::Password)
            .unwrap()
            .expose(),
        "password-v2"
    );
}

#[test]
fn restoring_a_version_brings_its_attachments_back() {
    // An entry that had an attachment and lost it, made with `kdbx`: the vault has no way to
    // attach files.
    let mut db = kdbx::new_database("Attachments");
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected("Title", "with");
            e.add_attachment("a.txt", kdbx::db::Value::protected(b"hello".to_vec()));
        })
        .id();
    db.entry_mut(id).unwrap().edit_tracking(|e| {
        e.set_unprotected("Title", "without");
        e.as_mut().remove_attachment_by_name("a.txt");
    });
    let id = EntryId::from_uuid(id.uuid());
    let mut vault = Vault::from_bytes(&kdbx::save(&db, &creds()).unwrap(), &creds()).unwrap();
    assert!(vault.entry(id).unwrap().attachments.is_empty());

    let old = vault.entry(id).unwrap().history[0].handle();
    assert!(vault.restore_history(id, old).unwrap());
    let vault = reopen(&vault);
    let view = vault.entry(id).unwrap();
    assert_eq!(view.summary.title, "with");
    assert_eq!(
        view.attachments,
        [vault::AttachmentInfo {
            name: "a.txt".into(),
            size: 5
        }]
    );
    assert_eq!(view.history.len(), 2);
    // The restored attachment is the pool item the old version uses, not a copy of it.
    assert_eq!(raw(&vault).num_attachments(), 1);
}

#[test]
fn restoring_content_that_is_current_changes_nothing() {
    let mut vault = fresh();
    let id = edited(&mut vault, 1);
    let mut vault = reopen(&vault);
    let old = vault.entry(id).unwrap().history[0].handle();
    assert!(vault.restore_history(id, old).unwrap());
    // Now the current content equals the oldest version.
    let mut vault = reopen(&vault);
    let versions = vault.entry(id).unwrap().history.len();
    let oldest = vault.entry(id).unwrap().history[0].handle();
    assert!(!vault.restore_history(id, oldest).unwrap());
    assert!(!vault.is_dirty());
    assert_eq!(vault.entry(id).unwrap().history.len(), versions);
}

#[test]
fn restoring_the_oldest_version_works_at_the_history_limit() {
    let mut vault = fresh();
    vault.set_history_limits(HistoryLimits::new(Some(2), None));
    let id = edited(&mut vault, 5);
    let mut vault = reopen(&vault);
    assert_eq!(history_titles(&vault, id), ["v3", "v4"]);
    let oldest = vault.entry(id).unwrap().history[0].handle();
    // Adding the version that replaces "v5" drops "v3", the one being restored.
    assert!(vault.restore_history(id, oldest).unwrap());
    let vault = reopen(&vault);
    assert_eq!(vault.entry(id).unwrap().summary.title, "v3");
    assert_eq!(password(&vault, id), "password-v3");
    assert_eq!(history_titles(&vault, id), ["v4", "v5"]);
}

#[test]
fn history_handles_are_checked() {
    let mut vault = fresh();
    let id = edited(&mut vault, 3);
    let mut vault = reopen(&vault);
    let good = vault.entry(id).unwrap().history[1].handle();
    assert_eq!(good.index, 1);
    let vault = &mut vault;

    let wrong_time = HistoryRef::new(1, good.modified.map(|t| t + 12_345));
    let nothing = HistoryRef::new(1, None);
    let past_the_end = HistoryRef::new(3, good.modified);
    let huge = HistoryRef::new(u32::MAX, good.modified);
    for (what, handle) in [
        ("wrong time", wrong_time),
        ("no time", nothing),
        ("past the end", past_the_end),
        ("huge index", huge),
    ] {
        for operation in 0..3 {
            let error = refused(vault, what, |v| match operation {
                0 => v.restore_history(id, handle),
                1 => v.delete_history(id, handle).map(|()| true),
                _ => v.delete_history(id, handle).map(|()| false),
            });
            assert!(
                matches!(error, Error::HistoryNotFound { entry, index } if entry == id && index == handle.index),
                "{what}: {error}"
            );
        }
    }
    let missing = EntryId::from_uuid(uuid::Uuid::from_u128(8));
    assert!(matches!(
        refused(vault, "no entry", |v| v.restore_history(missing, good)),
        Error::EntryNotFound(_)
    ));
    assert!(matches!(
        refused(vault, "no entry", |v| v.delete_history(missing, good)),
        Error::EntryNotFound(_)
    ));
    assert!(matches!(
        refused(vault, "no entry", |v| v.clear_history(missing)),
        Error::EntryNotFound(_)
    ));
}

/// The file's time type for a Unix second.
fn at(seconds: i64) -> chrono::NaiveDateTime {
    chrono::DateTime::from_timestamp(seconds, 0)
        .unwrap()
        .naive_utc()
}

// ---- items with old times ------------------------------------------------------------------

/// 2020-01-01 00:00:00 UTC: the time of everything in an [`OldDb`], long before the test runs, so
/// that a time that was set to "now" is told from one that was left alone.
const OLD: i64 = 1_577_836_800;

/// A saved and reopened database whose entry "Old" (in the root group), groups "Target" and
/// "Inner" (below the root) and recycle bin "Recycle Bin" (below the root, with an entry "Binned"
/// and a group "Binned group" in it) have every time at [`OLD`], as has the metadata's recycle
/// bin time.
struct OldDb {
    vault: Vault,
    entry: EntryId,
    target: GroupId,
    inner: GroupId,
    binned: EntryId,
    binned_group: GroupId,
}

fn old_times(times: &mut kdbx::db::Times) {
    times.creation = Some(at(OLD));
    times.last_modification = Some(at(OLD));
    times.last_access = Some(at(OLD));
    times.location_changed = Some(at(OLD));
}

fn old_database() -> OldDb {
    let mut db = kdbx::new_database("Old");
    let mut group = |name: &str| {
        let mut root = db.root_mut();
        let mut group = root.add_group();
        group.name = name.to_owned();
        old_times(&mut group.times);
        kdbx::db::GroupId::from_uuid(group.id().uuid())
    };
    let target = group("Target");
    let inner = group("Inner");
    let bin = group("Recycle Bin");
    let entry = {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected("Title", "Old");
        entry.set_protected("Password", "old-password");
        old_times(&mut entry.times);
        entry.id()
    };
    let (binned, binned_group) = {
        let mut bin = db.group_mut(bin).unwrap();
        let mut binned = bin.add_entry();
        binned.set_unprotected("Title", "Binned");
        old_times(&mut binned.times);
        let binned = binned.id();
        let mut sub = bin.add_group();
        sub.name = "Binned group".to_owned();
        old_times(&mut sub.times);
        (binned, sub.id())
    };
    db.meta.recyclebin_uuid = Some(bin.uuid());
    db.meta.recyclebin_changed = Some(at(OLD));
    let vault = Vault::from_bytes(&kdbx::save(&db, &creds()).unwrap(), &creds()).unwrap();
    OldDb {
        vault,
        entry: EntryId::from_uuid(entry.uuid()),
        target: GroupId::from_uuid(target.uuid()),
        inner: GroupId::from_uuid(inner.uuid()),
        binned: EntryId::from_uuid(binned.uuid()),
        binned_group: GroupId::from_uuid(binned_group.uuid()),
    }
}

/// The three times a move sets, of an entry and of a group, as Unix seconds.
fn move_times(times: &kdbx::db::Times) -> [i64; 3] {
    [
        times.location_changed,
        times.last_modification,
        times.last_access,
    ]
    .map(|time| time.unwrap().and_utc().timestamp())
}

#[test]
fn a_shifted_history_is_caught_by_the_guard() {
    // An entry whose three history versions have distinct times (100, 200 and 300 seconds), as
    // real edits made at different moments would give.
    let mut db = kdbx::new_database("Guard");
    db.meta.history_max_items = Some(3);
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| e.set_unprotected("Title", "v0"))
        .id();
    for i in 1..=3 {
        let mut entry = db.entry_mut(id).unwrap();
        entry.times.last_modification = Some(at(i * 100));
        entry.edit_tracking(|e| e.set_unprotected("Title", format!("v{i}")));
    }
    let id = EntryId::from_uuid(id.uuid());
    let mut vault = Vault::from_bytes(&kdbx::save(&db, &creds()).unwrap(), &creds()).unwrap();
    let stale = vault.entry(id).unwrap().history[0].handle();
    assert_eq!(stale, HistoryRef::new(0, Some(100)));

    // One more edit drops "v0" (the oldest) and shifts everything by one.
    vault
        .update_entry(id, EntryChanges::new().with_title("v4"))
        .unwrap();
    assert_eq!(history_titles(&vault, id), ["v1", "v2", "v3"]);
    for operation in 0..2 {
        let error = refused(&mut vault, "stale handle", |v| match operation {
            0 => v.restore_history(id, stale),
            _ => v.delete_history(id, stale).map(|()| true),
        });
        assert!(matches!(error, Error::HistoryNotFound { index: 0, .. }));
    }
    // The handle of what is at position 0 now works.
    let fresh_handle = vault.entry(id).unwrap().history[0].handle();
    assert_eq!(fresh_handle, HistoryRef::new(0, Some(200)));
    vault.delete_history(id, fresh_handle).unwrap();
    assert_eq!(history_titles(&vault, id), ["v2", "v3"]);
}

#[test]
fn delete_history_removes_one_version_and_nothing_else() {
    let mut vault = fresh();
    let id = edited(&mut vault, 3);
    let mut vault = reopen(&vault);
    let modified = vault.entry(id).unwrap().times.modified;
    let middle = vault.entry(id).unwrap().history[1].handle();
    vault.delete_history(id, middle).unwrap();
    let vault = reopen(&vault);
    assert_eq!(history_titles(&vault, id), ["v0", "v2"]);
    assert_eq!(vault.entry(id).unwrap().summary.title, "v3");
    assert_eq!(vault.entry(id).unwrap().times.modified, modified);
    assert_eq!(
        vault
            .reveal_history(id, 1, &FieldRef::Password)
            .unwrap()
            .expose(),
        "password-v2"
    );
}

#[test]
fn clear_history_removes_every_version() {
    let mut vault = fresh();
    let id = edited(&mut vault, 3);
    let mut vault = reopen(&vault);
    assert_eq!(vault.clear_history(id).unwrap(), 3);
    let mut vault = reopen(&vault);
    assert!(vault.entry(id).unwrap().history.is_empty());
    assert_eq!(vault.entry(id).unwrap().summary.title, "v3");
    assert_eq!(vault.clear_history(id).unwrap(), 0);
    assert!(!vault.is_dirty());
}

#[test]
fn the_item_limit_keeps_the_newest_versions() {
    let mut vault = fresh();
    assert!(vault.set_history_limits(HistoryLimits::new(Some(2), None)));
    let id = edited(&mut vault, 5);
    let vault = reopen(&vault);
    assert_eq!(history_titles(&vault, id), ["v3", "v4"]);
    assert_eq!(vault.entry(id).unwrap().summary.title, "v5");
}

#[test]
fn a_limit_of_zero_keeps_no_history() {
    let mut vault = fresh();
    vault.set_history_limits(HistoryLimits::new(Some(0), None));
    let id = edited(&mut vault, 3);
    assert!(reopen(&vault).entry(id).unwrap().history.is_empty());
}

#[test]
fn the_size_limit_drops_the_oldest_versions() {
    let mut vault = fresh();
    let notes = "n".repeat(100);
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new("v0").with_password("p").with_notes(notes),
        )
        .unwrap();
    // A version is its field names (5 + 8 + 8 + 3 + 5), "vN" (2), "p" (1) and 100 bytes of
    // notes: 132 bytes. Room for two.
    assert!(vault.set_history_limits(HistoryLimits::new(None, Some(300))));
    for i in 1..=5 {
        vault
            .update_entry(id, EntryChanges::new().with_title(format!("v{i}")))
            .unwrap();
    }
    let vault = reopen(&vault);
    assert_eq!(history_titles(&vault, id), ["v3", "v4"]);
}

#[test]
fn history_limits_persist_and_none_means_unlimited() {
    let mut vault = fresh();
    assert_eq!(
        vault.history_limits(),
        HistoryLimits::new(Some(10), Some(6 * 1024 * 1024)),
        "KeePass's defaults for a new database"
    );
    assert!(!vault.set_history_limits(vault.history_limits()));
    assert!(!vault.is_dirty());
    assert!(vault.set_history_limits(HistoryLimits::new(Some(3), Some(5000))));
    let mut vault = reopen(&vault);
    assert_eq!(
        vault.history_limits(),
        HistoryLimits::new(Some(3), Some(5000))
    );
    assert!(vault.set_history_limits(HistoryLimits::unlimited()));
    let vault = reopen(&vault);
    assert_eq!(vault.history_limits(), HistoryLimits::unlimited());
    let db = raw(&vault);
    assert_eq!(db.meta.history_max_items, Some(-1));
    assert_eq!(db.meta.history_max_size, Some(-1));
}

#[test]
fn unlimited_history_keeps_everything() {
    let mut vault = fresh();
    vault.set_history_limits(HistoryLimits::unlimited());
    let id = edited(&mut vault, 15);
    assert_eq!(reopen(&vault).entry(id).unwrap().history.len(), 15);
}

// ---- settings ------------------------------------------------------------------------------

#[test]
fn database_settings_persist() {
    let mut vault = fresh();
    assert_eq!(vault.database_name(), "Edits");
    assert!(!vault.rename_database("Edits").unwrap());
    assert!(!vault.is_dirty());
    assert!(vault.rename_database("Renamed").unwrap());
    assert!(vault.set_default_user_name("someone").unwrap());
    assert!(!vault.set_default_user_name("someone").unwrap());
    let vault = reopen(&vault);
    assert_eq!(vault.database_name(), "Renamed");
    assert_eq!(vault.default_user_name(), "someone");
    assert_eq!(
        vault.groups().root.name,
        "Edits",
        "the root group keeps its name"
    );
}

// ---- the search index ----------------------------------------------------------------------

#[test]
fn the_search_index_follows_every_edit() {
    let mut vault = fresh();
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new("Alpha entry").with_notes("zeta"),
        )
        .unwrap();
    let ids =
        |v: &mut Vault, q: &str| -> Vec<EntryId> { v.search(q).iter().map(|e| e.id).collect() };
    assert_eq!(ids(&mut vault, "alpha"), [id]);
    assert_eq!(ids(&mut vault, "zeta"), [id]);

    vault
        .update_entry(id, EntryChanges::new().with_title("Beta entry"))
        .unwrap();
    assert!(ids(&mut vault, "alpha").is_empty());
    assert_eq!(ids(&mut vault, "beta"), [id]);

    vault
        .update_entry(
            id,
            EntryChanges::new()
                .with_notes("")
                .set_field(NewField::new("Colour", "magenta", false)),
        )
        .unwrap();
    assert!(ids(&mut vault, "zeta").is_empty());
    assert_eq!(ids(&mut vault, "magenta"), [id]);

    let copy = vault.duplicate_entry(id).unwrap();
    assert_eq!(ids(&mut vault, "clone"), [copy]);

    // Group settings change what is searched.
    let g = top(&mut vault, "Hidden");
    vault.move_entry(id, g).unwrap();
    assert_eq!(ids(&mut vault, "magenta").len(), 2);
    vault
        .update_group(
            g,
            GroupChanges::new().with_searching(GroupSetting::Disabled),
        )
        .unwrap();
    assert_eq!(ids(&mut vault, "magenta"), [copy]);
    vault
        .update_group(g, GroupChanges::new().with_searching(GroupSetting::Inherit))
        .unwrap();
    assert_eq!(ids(&mut vault, "magenta").len(), 2);

    // A recycled entry is not found; restoring it from the bin (a move) finds it again.
    assert_eq!(vault.delete_entry(id).unwrap(), Deletion::Recycled);
    assert_eq!(ids(&mut vault, "magenta"), [copy]);
    let root = root(&vault);
    vault.move_entry(id, root).unwrap();
    assert_eq!(ids(&mut vault, "magenta").len(), 2);
    vault.delete_entry_permanently(copy).unwrap();
    assert_eq!(ids(&mut vault, "magenta"), [id]);
    vault.delete_entry(id).unwrap();
    assert_eq!(vault.delete_entry(id).unwrap(), Deletion::Permanent);
    assert!(ids(&mut vault, "magenta").is_empty());
}

// ---- failure atomicity ---------------------------------------------------------------------

#[test]
fn refused_group_operations_change_nothing() {
    let mut vault = fresh();
    let g = top(&mut vault, "G");
    let child = group(&mut vault, g, "Child");
    let e = vault.add_entry(g, NewEntry::new("e")).unwrap();
    let mut vault = reopen(&vault);
    let root = root(&vault);
    let nowhere = GroupId::from_uuid(uuid::Uuid::from_u128(11));
    let vault = &mut vault;
    refused(vault, "add below nowhere", |v| {
        v.add_group(nowhere, NewGroup::new("x"))
    });
    refused(vault, "add with bad icon", |v| {
        v.add_group(g, NewGroup::new("x").with_icon(Icon::BuiltIn(500)))
    });
    refused(vault, "update with a bad icon next to a good name", |v| {
        v.update_group(
            g,
            GroupChanges::new()
                .with_name("changed")
                .with_icon(Icon::BuiltIn(500)),
        )
    });
    refused(vault, "update with a bad time next to a good name", |v| {
        v.update_group(
            g,
            GroupChanges::new()
                .with_name("changed")
                .with_expiry(ExpiryChange::Set(i64::MAX)),
        )
    });
    refused(vault, "update a missing group", |v| {
        v.update_group(nowhere, GroupChanges::new().with_name("x"))
    });
    refused(vault, "delete a missing group", |v| v.delete_group(nowhere));
    refused(vault, "delete the root", |v| v.delete_group(root));
    refused(vault, "move the root", |v| v.move_group(root, g));
    refused(vault, "move into a child", |v| v.move_group(g, child));
    refused(vault, "move an entry to nowhere", |v| {
        v.move_entry(e, nowhere)
    });
    refused(vault, "reorder a missing group", |v| {
        v.reorder_group(nowhere, 0)
    });
    refused(vault, "duplicate a missing entry", |v| {
        v.duplicate_entry(EntryId::from_uuid(uuid::Uuid::from_u128(12)))
    });
    refused(vault, "expand a missing group", |v| {
        v.set_group_expanded(nowhere, false).map(|()| true)
    });
    assert!(!vault.is_dirty());
}

// ---- every sample --------------------------------------------------------------------------

#[test]
fn every_sample_takes_an_added_entry_and_an_updated_one() {
    let samples = all_samples();
    assert!(samples.len() >= 30, "{} samples", samples.len());
    for path in samples {
        let name = path.display().to_string();
        let credentials = credentials(&path);
        let mut vault = Vault::open(&path, &credentials).unwrap_or_else(|e| panic!("{name}: {e}"));
        let entries_before = vault.entries(Filter::InGroupDeep(root(&vault))).len();
        let groups_before = kdbx::open(&vault.to_bytes().unwrap(), &credentials)
            .unwrap()
            .num_groups();

        // Update an existing entry, if there is one, and see its old version in the history.
        let existing = vault
            .entries(Filter::All)
            .into_iter()
            .find(|e| !e.title.is_empty());
        let mut updated = None;
        if let Some(existing) = &existing {
            let old = vault.entry(existing.id).unwrap();
            let changes = EntryChanges::new().with_notes("edited by the edit test");
            let changed = vault
                .update_entry(existing.id, changes)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            if changed {
                updated = Some((existing.id, old.history.len()));
            } else {
                let notes = vault.reveal(existing.id, &FieldRef::Notes).unwrap();
                assert_eq!(notes.expose(), "edited by the edit test", "{name}");
            }
        }
        let added = vault
            .add_entry(
                root(&vault),
                NewEntry::new("Added by the edit test")
                    .with_user_name("tester")
                    .with_password("added-password-1"),
            )
            .unwrap_or_else(|e| panic!("{name}: {e}"));

        let reopened = Vault::from_bytes(&vault.to_bytes().unwrap(), &credentials)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            reopened.entries(Filter::InGroupDeep(root(&reopened))).len(),
            entries_before + 1,
            "{name}: entry count"
        );
        let reopened_groups = kdbx::open(&reopened.to_bytes().unwrap(), &credentials)
            .unwrap()
            .num_groups();
        assert_eq!(reopened_groups, groups_before, "{name}: groups");
        assert_eq!(password(&reopened, added), "added-password-1", "{name}");
        if let Some((id, versions)) = updated {
            let view = reopened.entry(id).unwrap();
            // (The notes may be protected in the sample, so they are revealed, not read.)
            let notes = reopened.reveal(id, &FieldRef::Notes).unwrap();
            assert_eq!(notes.expose(), "edited by the edit test", "{name}");
            // One version more, unless the database's limit dropped the oldest.
            let limit = reopened
                .history_limits()
                .max_items
                .map_or(usize::MAX, |n| n as usize);
            assert_eq!(
                view.history.len(),
                (versions + 1).min(limit),
                "{name}: history"
            );
        }
    }
}

// ---- another client ------------------------------------------------------------------------

const KEEPASSXC_CLI: &str = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli";

/// A scratch directory for files KeePassXC gets to see, removed on drop.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "keedex-edit-{tag}-{}-{}",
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

/// Run `keepassxc-cli <args> <database> <rest>`. The password goes in on standard input.
fn cli(command: &[&str], database: &std::path::Path, rest: &[&str]) -> (bool, String, String) {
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
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn cli_ok(command: &[&str], database: &std::path::Path, rest: &[&str]) -> String {
    let (ok, out, err) = cli(command, database, rest);
    assert!(ok, "keepassxc-cli {command:?} {rest:?} failed: {err}");
    out
}

/// Whether `keepassxc-cli` can be run. Where it is missing: a test fails if the environment
/// variable `KEEDEX_REQUIRE_KEEPASSXC` is `1`, and otherwise says in capital letters that it
/// checked nothing (written straight to the terminal, because the harness hides what a passing
/// test prints) and returns `false`.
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

/// The UUID the way KDBX XML writes it.
fn base64_uuid(uuid: uuid::Uuid) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = uuid.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn base64_uuid_matches_the_known_encoding() {
    assert_eq!(
        base64_uuid(uuid::Uuid::from_u128(0)),
        "AAAAAAAAAAAAAAAAAAAAAA=="
    );
    assert_eq!(
        base64_uuid(uuid::Uuid::from_u128(
            0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0f
        )),
        "AAECAwQFBgcICQoLDA0ODw=="
    );
}

#[test]
fn keepassxc_reads_a_database_edited_by_every_operation() {
    if !have_keepassxc() {
        return;
    }
    let scratch = Scratch::new("forward");
    let path = scratch.file("edited.kdbx");

    let mut vault = fresh();
    let work = top(&mut vault, "Work");
    let sub = group(&mut vault, work, "Sub");
    let temp = top(&mut vault, "Temp");
    let mail = vault
        .add_entry(
            work,
            NewEntry::new("Mail")
                .with_user_name("me@example.com")
                .with_password("mail-password-1")
                .with_tags(["a", "b"])
                .with_field(NewField::new("PIN", "1234", true)),
        )
        .unwrap();
    vault
        .update_entry(
            mail,
            EntryChanges::new()
                .with_title("Mail 2")
                .with_password("mail-password-2"),
        )
        .unwrap();
    vault
        .update_entry(
            mail,
            EntryChanges::new()
                .with_title("Mail 3")
                .with_notes("edited notes")
                .with_password("mail-password-3"),
        )
        .unwrap();
    let old = vault
        .add_entry(sub, NewEntry::new("Old entry").with_password("old-pw"))
        .unwrap();
    let gone = add(&mut vault, "Gone entry");
    vault.delete_entry(gone).unwrap();
    vault.delete_entry(gone).unwrap();
    let in_temp = vault.add_entry(temp, NewEntry::new("In temp")).unwrap();
    vault.delete_group(temp).unwrap();
    vault.delete_group(temp).unwrap();
    vault.delete_entry(old).unwrap();
    let copy = vault.duplicate_entry(mail).unwrap();
    let moved = add(&mut vault, "Moved entry");
    vault.move_entry(moved, sub).unwrap();
    vault.reorder_group(sub, 0).unwrap();
    vault.reorder_entry(copy, 0).unwrap();
    vault.set_group_expanded(sub, false).unwrap();
    vault.rename_database("Cross tool").unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();

    let info = cli_ok(&["db-info"], &path, &[]);
    assert!(info.contains("Cross tool"), "{info}");

    // The tree.
    let tree = cli_ok(&["ls", "-R", "-f"], &path, &[]);
    let lines: Vec<&str> = tree.lines().collect();
    for expected in [
        "Work/",
        "Work/Sub/",
        "Work/Sub/Moved entry",
        "Work/Mail 3",
        "Work/Mail 3 - Clone",
        "Recycle Bin/",
        "Recycle Bin/Old entry",
    ] {
        assert!(
            lines.contains(&expected),
            "{expected:?} missing from:\n{tree}"
        );
    }
    for absent in ["Gone entry", "In temp", "Temp/"] {
        assert!(!tree.contains(absent), "{absent:?} should be gone:\n{tree}");
    }

    // An edited entry shows its current values.
    let shown = cli_ok(&["show", "-s"], &path, &["Work/Mail 3"]);
    assert!(shown.contains("Title: Mail 3"), "{shown}");
    assert!(shown.contains("UserName: me@example.com"), "{shown}");
    assert!(shown.contains("Password: mail-password-3"), "{shown}");
    assert!(shown.contains("Notes: edited notes"), "{shown}");
    assert!(shown.contains("Tags: a,b"), "{shown}");
    let pin = cli_ok(&["show", "-s", "-a", "PIN"], &path, &["Work/Mail 3"]);
    assert_eq!(pin.trim(), "1234");

    // The XML KeePassXC exports.
    let xml = cli_ok(&["export", "--format", "xml"], &path, &[]);
    let doc = roxmltree::Document::parse(&xml).unwrap();
    let text_of = |node: roxmltree::Node, key: &str| -> String {
        node.children()
            .filter(|c| c.has_tag_name("String"))
            .find(|s| {
                s.children()
                    .any(|k| k.has_tag_name("Key") && k.text() == Some(key))
            })
            .and_then(|s| s.children().find(|v| v.has_tag_name("Value")))
            .and_then(|v| v.text())
            .unwrap_or("")
            .to_owned()
    };
    let mail_node = doc
        .descendants()
        .find(|n| {
            n.has_tag_name("Entry")
                && n.parent().is_some_and(|p| p.has_tag_name("Group"))
                && text_of(*n, "Title") == "Mail 3"
        })
        .expect("the edited entry");
    let history = mail_node
        .children()
        .find(|c| c.has_tag_name("History"))
        .expect("a History element");
    let versions: Vec<String> = history
        .children()
        .filter(|c| c.has_tag_name("Entry"))
        .map(|e| text_of(e, "Title"))
        .collect();
    assert_eq!(versions, ["Mail", "Mail 2"], "history, oldest first");
    // The clone has none.
    let clone_node = doc
        .descendants()
        .find(|n| n.has_tag_name("Entry") && text_of(*n, "Title") == "Mail 3 - Clone")
        .unwrap();
    assert!(
        !clone_node
            .descendants()
            .any(|n| n.has_tag_name("History") && n.children().any(|c| c.has_tag_name("Entry"))),
        "the clone has no history versions"
    );

    // The deletions are recorded: the entry, the group and the entry in it.
    let deleted_objects = doc
        .descendants()
        .find(|n| n.has_tag_name("DeletedObjects"))
        .expect("DeletedObjects");
    let recorded: Vec<&str> = deleted_objects
        .children()
        .filter(|c| c.has_tag_name("DeletedObject"))
        .filter_map(|o| o.children().find(|u| u.has_tag_name("UUID")))
        .filter_map(|u| u.text())
        .collect();
    assert_eq!(recorded.len(), 3, "{recorded:?}");
    for uuid in [gone.uuid(), temp.uuid(), in_temp.uuid()] {
        assert!(recorded.contains(&base64_uuid(uuid).as_str()), "{uuid}");
    }
    // The recycle bin, as KeePassXC makes it.
    let bin = vault.recycle_bin().unwrap();
    let bin_node = doc
        .descendants()
        .find(|n| {
            n.has_tag_name("Group")
                && n.children()
                    .any(|c| c.has_tag_name("UUID") && c.text() == Some(&base64_uuid(bin.uuid())))
        })
        .unwrap();
    let child_text = |key: &str| {
        bin_node
            .children()
            .find(|c| c.has_tag_name(key))
            .and_then(|c| c.text())
            .unwrap_or("")
            .to_owned()
    };
    assert_eq!(child_text("Name"), "Recycle Bin");
    assert_eq!(child_text("IconID"), "43");
    assert_eq!(child_text("EnableSearching"), "false");
    assert_eq!(child_text("EnableAutoType"), "false");
    let meta_bin = doc
        .descendants()
        .find(|n| n.has_tag_name("RecycleBinUUID"))
        .and_then(|n| n.text())
        .unwrap();
    assert_eq!(meta_bin, base64_uuid(bin.uuid()));
}

#[test]
fn keepassxc_edits_are_read_back_with_the_order_and_places_the_vault_expects() {
    if !have_keepassxc() {
        return;
    }
    let scratch = Scratch::new("reverse");
    let path = scratch.file("by-keepassxc.kdbx");

    let mut vault = fresh();
    let other = top(&mut vault, "Other");
    let entry = vault
        .add_entry(
            root(&vault),
            NewEntry::new("First")
                .with_user_name("u")
                .with_password("pw-one"),
        )
        .unwrap();
    let doomed = add(&mut vault, "Doomed");
    vault
        .update_entry(entry, EntryChanges::new().with_title("Second"))
        .unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();

    // KeePassXC edits, moves and deletes.
    cli_ok(&["edit", "-t", "Third"], &path, &["Second"]);
    cli_ok(&["mv"], &path, &["Third", "Other"]);
    cli_ok(&["rm"], &path, &["Doomed"]);
    let reread = Vault::open(&path, &creds()).unwrap();

    // The history is oldest first: the vault's edit left "First", KeePassXC's edit added
    // "Second", and its `mv` files one more version (what the entry was before the move).
    assert_eq!(history_titles(&reread, entry), ["First", "Second", "Third"]);
    let view = reread.entry(entry).unwrap();
    assert_eq!(view.summary.title, "Third");
    assert_eq!(view.summary.group, other);
    assert_eq!(view.summary.group_path, ["Other"]);

    // The recycled entry is in the bin KeePassXC made, which the vault recognises.
    let bin = reread.recycle_bin().expect("KeePassXC created the bin");
    assert_eq!(reread.entry(doomed).unwrap().summary.group, bin);
    assert_eq!(
        reread.entry(doomed).unwrap().summary.group_path,
        ["Recycle Bin"]
    );
    assert!(
        reread
            .groups()
            .root
            .children
            .iter()
            .any(|g| g.is_recycle_bin)
    );
    assert!(reread.search("doomed").is_empty());

    // The vault carries on from there: edit once more, delete the recycled entry for good, save,
    // and KeePassXC reads the result.
    let mut vault = reread;
    vault
        .update_entry(entry, EntryChanges::new().with_title("Fourth"))
        .unwrap();
    assert_eq!(vault.delete_entry(doomed).unwrap(), Deletion::Permanent);
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    let tree = cli_ok(&["ls", "-R", "-f"], &path, &[]);
    assert!(tree.contains("Other/Fourth"), "{tree}");
    assert!(!tree.contains("Doomed"), "{tree}");
    let xml = cli_ok(&["export", "--format", "xml"], &path, &[]);
    assert!(
        xml.contains(&base64_uuid(doomed.uuid())),
        "the deletion is recorded"
    );
}

#[test]
fn keepassxc_makes_a_recycle_bin_the_vault_can_use() {
    if !have_keepassxc() {
        return;
    }
    let scratch = Scratch::new("bin");
    let path = scratch.file("bin.kdbx");
    let mut vault = fresh();
    let id = add(&mut vault, "Victim");
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();
    cli_ok(&["rm"], &path, &["Victim"]);
    let mut reread = Vault::open(&path, &creds()).unwrap();
    let bin = reread.recycle_bin().expect("a bin");
    assert_eq!(reread.entry(id).unwrap().summary.group, bin);
    // Deleting again, by the vault, is for good.
    assert_eq!(reread.delete_entry(id).unwrap(), Deletion::Permanent);
    // A new delete of something else goes into KeePassXC's bin, not a new one.
    let other = add(&mut reread, "Other");
    assert_eq!(reread.delete_entry(other).unwrap(), Deletion::Recycled);
    assert_eq!(reread.recycle_bin(), Some(bin));
}

// ---- text a file cannot hold ---------------------------------------------------------------

/// One character from each class XML 1.0 forbids, from both ends of the classes.
const FORBIDDEN: [char; 11] = [
    '\u{0}', '\u{1}', '\u{7}', '\u{8}', '\u{B}', '\u{C}', '\u{E}', '\u{1F}', '\u{FFFE}',
    '\u{FFFF}', '\u{10}',
];

/// Characters at the edges of what XML allows, and so what must be accepted: tab, line feed,
/// carriage return, the first character of the C1 block, the last before the surrogates, the
/// first after them, the last before the non-characters, and an astral one.
const EDGE: &str = "\t\n\r\u{85}\u{D7FF}\u{E000}\u{FFFD}\u{1F600}";

type TextCase = (
    TextInput,
    Box<dyn Fn(&mut Vault, &str) -> Result<(), Error>>,
);

/// Every way to put a text into the database through the write side: the input it is, and a
/// function that tries it with a given text.
fn text_inputs(entry: EntryId, group: GroupId) -> Vec<TextCase> {
    fn case<T>(
        what: TextInput,
        run: impl Fn(&mut Vault, &str) -> Result<T, Error> + 'static,
    ) -> TextCase {
        (what, Box::new(move |v, text| run(v, text).map(drop)))
    }
    let add = move |v: &mut Vault, new: NewEntry| {
        let root = v.groups().root.id;
        v.add_entry(root, new)
    };
    let update = move |v: &mut Vault, changes: EntryChanges| v.update_entry(entry, changes);
    let update_group = move |v: &mut Vault, changes: GroupChanges| v.update_group(group, changes);
    vec![
        case(TextInput::Title, move |v, t| add(v, NewEntry::new(t))),
        case(TextInput::UserName, move |v, t| {
            add(v, NewEntry::new("x").with_user_name(t))
        }),
        case(TextInput::Password, move |v, t| {
            add(v, NewEntry::new("x").with_password(t))
        }),
        case(TextInput::Url, move |v, t| {
            add(v, NewEntry::new("x").with_url(t))
        }),
        case(TextInput::Notes, move |v, t| {
            add(v, NewEntry::new("x").with_notes(t))
        }),
        case(TextInput::Tag, move |v, t| {
            add(v, NewEntry::new("x").with_tags(["fine", t]))
        }),
        case(TextInput::FieldName, move |v, t| {
            add(
                v,
                NewEntry::new("x").with_field(NewField::new(t, "v", false)),
            )
        }),
        case(TextInput::FieldValue, move |v, t| {
            add(
                v,
                NewEntry::new("x").with_field(NewField::new("n", t, true)),
            )
        }),
        case(TextInput::OneTimePassword, move |v, t| {
            add(v, NewEntry::new("x").with_totp(t))
        }),
        case(TextInput::Title, move |v, t| {
            update(v, EntryChanges::new().with_title(t))
        }),
        case(TextInput::UserName, move |v, t| {
            update(v, EntryChanges::new().with_user_name(t))
        }),
        case(TextInput::Password, move |v, t| {
            update(v, EntryChanges::new().with_password(t))
        }),
        case(TextInput::Url, move |v, t| {
            update(v, EntryChanges::new().with_url(t))
        }),
        case(TextInput::Notes, move |v, t| {
            update(v, EntryChanges::new().with_notes(t))
        }),
        case(TextInput::Tag, move |v, t| {
            update(v, EntryChanges::new().with_tags(["fine", t]))
        }),
        case(TextInput::FieldName, move |v, t| {
            update(
                v,
                EntryChanges::new().set_field(NewField::new(t, "v", false)),
            )
        }),
        case(TextInput::FieldValue, move |v, t| {
            update(
                v,
                EntryChanges::new().set_field(NewField::new("n", t, false)),
            )
        }),
        case(TextInput::OneTimePassword, move |v, t| {
            update(v, EntryChanges::new().with_totp(TotpChange::Set(t.into())))
        }),
        case(TextInput::GroupName, move |v, t| {
            let root = v.groups().root.id;
            v.add_group(root, NewGroup::new(t))
        }),
        case(TextInput::GroupNotes, move |v, t| {
            let root = v.groups().root.id;
            v.add_group(root, NewGroup::new("g").with_notes(t))
        }),
        case(TextInput::GroupName, move |v, t| {
            update_group(v, GroupChanges::new().with_name(t))
        }),
        case(TextInput::GroupNotes, move |v, t| {
            update_group(v, GroupChanges::new().with_notes(t))
        }),
        case(TextInput::Tag, move |v, t| {
            update_group(v, GroupChanges::new().with_tags(["fine", t]))
        }),
        case(TextInput::DatabaseName, |v, t| v.rename_database(t)),
        case(TextInput::DefaultUserName, |v, t| {
            v.set_default_user_name(t)
        }),
    ]
}

#[test]
fn text_a_file_cannot_hold_is_refused_on_every_input_and_changes_nothing() {
    let mut vault = fresh();
    let entry = add(&mut vault, "keep");
    let group = top(&mut vault, "Keep");
    let mut vault = reopen(&vault);
    let cases = text_inputs(entry, group);
    assert!(cases.len() >= 24);
    let before = snapshot(&vault);
    for forbidden in FORBIDDEN {
        let bad = format!("x{forbidden}y");
        for (what, run) in &cases {
            let error = run(&mut vault, &bad).expect_err(&format!("{what} with {forbidden:?}"));
            assert!(
                matches!(&error, Error::InvalidText { what: found } if found == what),
                "{what} with {forbidden:?}: {error}"
            );
            assert!(!vault.is_dirty(), "{what} with {forbidden:?}: dirty");
            // The text, which may be a password, is not in the error.
            let shown = format!("{error} {error:?}");
            assert!(
                !shown.contains(&bad) && !shown.contains(forbidden),
                "{shown}"
            );
        }
        // Creating a database is an input too.
        assert!(matches!(
            Vault::create(&creds(), &bad),
            Err(Error::InvalidText {
                what: TextInput::DatabaseName
            })
        ));
    }
    assert_eq!(snapshot(&vault), before, "something changed");

    // The characters at the edges of what XML allows are accepted by every input (apart from
    // the one-time password, which has to be a secret).
    let edge = format!("a{EDGE}b");
    for (what, run) in &cases {
        if *what != TextInput::OneTimePassword {
            let mut vault = reopen(&vault);
            run(&mut vault, &edge).unwrap_or_else(|e| panic!("{what}: {e}"));
        }
    }
}

#[test]
fn a_database_with_the_edge_characters_reads_back_as_written() {
    let mut vault = fresh();
    let id = vault
        .add_entry(
            root(&vault),
            NewEntry::new(format!("t{EDGE}"))
                .with_user_name(format!("u{EDGE}"))
                .with_password(format!("p{EDGE}"))
                .with_url(format!("l{EDGE}"))
                .with_notes(format!("n{EDGE}"))
                .with_tags([format!("tag{}", &EDGE[3..])])
                .with_field(NewField::new(
                    format!("f{}", &EDGE[3..]),
                    format!("v{EDGE}"),
                    false,
                )),
        )
        .unwrap();
    let vault = reopen(&vault);
    let view = vault.entry(id).unwrap();
    assert_eq!(view.summary.title, format!("t{EDGE}"));
    assert_eq!(view.summary.username, format!("u{EDGE}"));
    assert_eq!(view.notes, format!("n{EDGE}"));
    assert_eq!(password(&vault, id), format!("p{EDGE}"));
    assert_eq!(view.fields[0].name, format!("f{}", &EDGE[3..]));
    assert_eq!(
        view.fields[0].value.as_deref(),
        Some(format!("v{EDGE}").as_str())
    );
}

#[test]
fn keepassxc_opens_a_database_holding_the_edge_characters_xml_allows() {
    if !have_keepassxc() {
        return;
    }
    let scratch = Scratch::new("edge");
    let path = scratch.file("edge.kdbx");
    let mut vault = fresh();
    let work = vault
        .add_group(
            root(&vault),
            NewGroup::new(format!("group{EDGE}")).with_notes(format!("notes{EDGE}")),
        )
        .unwrap();
    let nameless = vault.add_group(root(&vault), NewGroup::new("")).unwrap();
    vault
        .add_entry(
            work,
            NewEntry::new(format!("title{EDGE}"))
                .with_user_name(format!("user{EDGE}"))
                .with_password(format!("pass{EDGE}"))
                .with_url(format!("url{EDGE}"))
                .with_notes(format!("notes{EDGE}"))
                .with_tags([format!("tag{}", &EDGE[3..])])
                .with_field(NewField::new(
                    format!("name{}", &EDGE[3..]),
                    format!("value{EDGE}"),
                    false,
                ))
                .with_field(NewField::new("secret", format!("hidden{EDGE}"), true)),
        )
        .unwrap();
    vault
        .add_entry(nameless, NewEntry::new("in the nameless group"))
        .unwrap();
    vault.rename_database(&format!("db{EDGE}")).unwrap();
    vault
        .set_default_user_name(&format!("default{EDGE}"))
        .unwrap();
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();

    let info = cli_ok(&["db-info"], &path, &[]);
    assert!(info.contains("Name: db"), "{info}");
    let xml = cli_ok(&["export", "--format", "xml"], &path, &[]);
    let doc = roxmltree::Document::parse(&xml).expect("KeePassXC's export is XML");
    let all_text: String = doc.descendants().filter_map(|n| n.text()).collect();
    // The two that are different in XML text: the carriage returns that a parser turns into line
    // feeds (so compare with them normalised) and the rest, which survive as they are.
    let wanted = EDGE.replace("\r\n", "\n").replace('\r', "\n");
    for what in [
        "title", "user", "pass", "url", "notes", "value", "hidden", "db", "default",
    ] {
        assert!(
            all_text.contains(&format!("{what}{wanted}")),
            "{what} did not come out of KeePassXC as it went in"
        );
    }
    assert!(all_text.contains("in the nameless group"));
    let tree = cli_ok(&["ls", "-R", "-f"], &path, &[]);
    assert!(tree.contains("in the nameless group"), "{tree}");
}

// ---- moves: times and history --------------------------------------------------------------

#[test]
fn moving_recycling_and_restoring_an_entry_set_the_three_times_and_add_no_history() {
    let OldDb {
        mut vault,
        entry,
        target,
        binned,
        ..
    } = old_database();
    let before = secs();
    // Moved.
    assert!(vault.move_entry(entry, target).unwrap());
    // Recycled (a second entry, so that each time is its own).
    let other = vault
        .add_entry(root(&vault), NewEntry::new("other"))
        .unwrap();
    assert_eq!(vault.delete_entry(other).unwrap(), Deletion::Recycled);
    // Restored from the bin: a move out of it.
    assert!(vault.move_entry(binned, target).unwrap());

    let vault = reopen(&vault);
    let db = raw(&vault);
    for (what, id) in [("moved", entry), ("recycled", other), ("restored", binned)] {
        let times = &kentry(&db, id).times;
        for time in move_times(times) {
            assert!(time >= before, "{what}: a time was not set to now");
        }
        assert!(
            vault.entry(id).unwrap().history.is_empty(),
            "{what}: history"
        );
    }
    // The creation time of the entries that existed is untouched.
    for id in [entry, binned] {
        assert_eq!(kentry(&db, id).times.creation, Some(at(OLD)));
    }
}

#[test]
fn moving_and_recycling_a_group_set_the_three_times_and_leave_what_is_inside_alone() {
    let OldDb {
        mut vault,
        entry,
        target,
        inner,
        binned_group,
        ..
    } = old_database();
    // Something inside `inner`, with old times, to see that it is not touched.
    let before = secs();
    assert!(vault.move_entry(entry, inner).unwrap());
    let moved_entry_times = move_times(&kentry(&raw(&vault), entry).times);
    assert!(vault.move_group(inner, target).unwrap());
    assert_eq!(vault.delete_group(target).unwrap(), Deletion::Recycled);
    let root = root(&vault);
    assert!(
        vault.move_group(binned_group, root).unwrap(),
        "out of the bin"
    );

    let vault = reopen(&vault);
    let db = raw(&vault);
    for (what, id) in [
        ("moved", inner),
        ("recycled", target),
        ("restored", binned_group),
    ] {
        let times = &kgroup(&db, id).times;
        for time in move_times(times) {
            assert!(time >= before, "{what}: a time was not set to now");
        }
        assert_eq!(times.creation, Some(at(OLD)), "{what}: creation");
    }
    // The entry in the moved groups: nothing but its own move touched it.
    assert_eq!(move_times(&kentry(&db, entry).times), moved_entry_times);
}

#[test]
fn updating_sets_the_access_time_with_the_modification_time() {
    let OldDb {
        mut vault,
        entry,
        target,
        ..
    } = old_database();
    let before = secs();
    assert!(
        vault
            .update_entry(entry, EntryChanges::new().with_notes("changed"))
            .unwrap()
    );
    assert!(
        vault
            .update_group(target, GroupChanges::new().with_notes("changed"))
            .unwrap()
    );
    let db = raw(&reopen(&vault));
    for (what, times) in [
        ("entry", &kentry(&db, entry).times),
        ("group", &kgroup(&db, target).times),
    ] {
        for time in [times.last_modification, times.last_access] {
            assert!(time.unwrap().and_utc().timestamp() >= before, "{what}");
        }
        assert_eq!(times.location_changed, Some(at(OLD)), "{what}");
    }
}

#[test]
fn restoring_a_version_sets_the_access_time_with_the_modification_time() {
    let mut db = kdbx::new_database("Restore");
    let id = {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected("Title", "one");
        old_times(&mut entry.times);
        entry.edit_tracking(|e| e.set_unprotected("Title", "two"));
        old_times(&mut entry.times);
        entry.id()
    };
    let mut vault = Vault::from_bytes(&kdbx::save(&db, &creds()).unwrap(), &creds()).unwrap();
    let id = EntryId::from_uuid(id.uuid());
    let before = secs();
    let version = vault.entry(id).unwrap().history[0].handle();
    assert!(vault.restore_history(id, version).unwrap());
    let db = raw(&reopen(&vault));
    let times = &kentry(&db, id).times;
    for time in [times.last_modification, times.last_access] {
        assert!(time.unwrap().and_utc().timestamp() >= before);
    }
    assert_eq!(times.creation, Some(at(OLD)));
    assert_eq!(times.location_changed, Some(at(OLD)));
}

#[test]
fn switching_the_recycle_bin_records_the_time() {
    let OldDb { mut vault, .. } = old_database();
    let before = secs();
    assert!(vault.set_recycle_bin_enabled(false));
    let changed = raw(&reopen(&vault)).meta.recyclebin_changed.unwrap();
    assert!(changed.and_utc().timestamp() >= before);
}

#[test]
fn keepassxc_merges_a_moved_and_a_recycled_entry_without_conflicts() {
    if !have_keepassxc() {
        return;
    }
    let scratch = Scratch::new("merge");
    let mut vault = fresh();
    let target = top(&mut vault, "Target");
    let moved = add(&mut vault, "Moved");
    let recycled = add(&mut vault, "Recycled");
    let base = vault.to_bytes().unwrap();
    // Time passes between the copy and the changes (times are whole seconds).
    std::thread::sleep(std::time::Duration::from_millis(2100));

    let merge = |name: &str, newer: &[u8]| {
        let (old, new) = (
            scratch.file(&format!("{name}-old.kdbx")),
            scratch.file(&format!("{name}-new.kdbx")),
        );
        std::fs::write(&old, &base).unwrap();
        std::fs::write(&new, newer).unwrap();
        let (ok, out, err) = cli(&["merge", "-s"], &old, &[new.to_str().unwrap()]);
        assert!(ok, "merge failed: {err}");
        (old, format!("{out}\n{err}"))
    };

    // What the vault does: KeePassXC takes both as newer than its copy, which is what they are.
    let mut changed = reopen_from(&base);
    assert!(changed.move_entry(moved, target).unwrap());
    assert_eq!(changed.delete_entry(recycled).unwrap(), Deletion::Recycled);
    let (merged, report) = merge("vault", &changed.to_bytes().unwrap());
    let report_lower = report.to_lowercase();
    assert!(
        !report_lower.contains("conflict"),
        "KeePassXC reports conflicts:\n{report}"
    );
    assert!(
        !report_lower.contains("older source"),
        "KeePassXC finds a change older:\n{report}"
    );
    for title in ["Moved", "Recycled"] {
        assert!(
            report.contains(&format!("Synchronizing from newer source {title}")),
            "{title} was not taken as a newer change:\n{report}"
        );
    }
    let tree = cli_ok(&["ls", "-R", "-f"], &merged, &[]);
    assert!(tree.contains("Target/Moved"), "{tree}");
    assert!(tree.contains("Recycle Bin/Recycled"), "{tree}");

    // The control: the same move made as the first version did it (a history version equal to
    // the entry, the modification time as it was) is taken as older than KeePassXC's own copy.
    // (If KeePassXC stopped saying so, this test would no longer prove anything.)
    let mut db = kdbx::open(&base, &creds()).unwrap();
    db.entry_mut(kdbx::db::EntryId::from_uuid(moved.uuid()))
        .unwrap()
        .track_changes()
        .move_to(kdbx::db::GroupId::from_uuid(target.uuid()))
        .unwrap();
    let (_, report) = merge("control", &kdbx::save(&db, &creds()).unwrap());
    assert!(
        report.contains("Synchronizing from older source Moved"),
        "the control is no longer taken as older, so the check above proves nothing:\n{report}"
    );
}

/// A vault from bytes made with [`creds`].
fn reopen_from(bytes: &[u8]) -> Vault {
    Vault::from_bytes(bytes, &creds()).unwrap()
}

// ---- one-time passwords --------------------------------------------------------------------

/// The text of the entry's `otp` field in the saved file.
fn stored_otp(vault: &Vault, id: EntryId) -> String {
    kentry(&raw(vault), id)
        .fields
        .get("otp")
        .expect("an otp field")
        .get()
        .clone()
}

/// The code the vault computes for the entry at `unix_seconds`.
fn code_at(vault: &Vault, id: EntryId, unix_seconds: u64) -> String {
    vault
        .totp_at(id, unix_seconds)
        .unwrap()
        .expect("a one-time password")
        .code()
        .to_owned()
}

#[test]
fn a_bare_secret_is_stored_as_the_uri_keepassxc_writes() {
    let mut vault = fresh();
    let named = vault
        .add_entry(
            root(&vault),
            NewEntry::new("My Site")
                .with_user_name("me@example.com")
                .with_totp("jbsw y3dp ehpk 3pxp"),
        )
        .unwrap();
    // No title and no user name: KeePassXC's own stand-ins.
    let bare = vault.add_entry(root(&vault), NewEntry::new("")).unwrap();
    vault
        .update_entry(
            bare,
            EntryChanges::new().with_totp(TotpChange::Set("GEZDGNBVGY3Q====".into())),
        )
        .unwrap();
    // The label is the title and user name as the same update leaves them.
    let relabelled = add(&mut vault, "Before");
    vault
        .update_entry(
            relabelled,
            EntryChanges::new()
                .with_title("A&B Ünï")
                .with_user_name("x y")
                .with_totp(TotpChange::Set("JBSWY3DPEHPK3PXP".into())),
        )
        .unwrap();

    let mut vault = reopen(&vault);
    assert_eq!(
        stored_otp(&vault, named),
        "otpauth://totp/My%20Site:me%40example.com?secret=JBSWY3DPEHPK3PXP&period=30&digits=6\
         &algorithm=SHA1&issuer=My%20Site"
    );
    assert_eq!(
        stored_otp(&vault, bare),
        "otpauth://totp/KeePassXC:none?secret=GEZDGNBVGY3Q&period=30&digits=6&algorithm=SHA1\
         &issuer=KeePassXC"
    );
    assert_eq!(
        stored_otp(&vault, relabelled),
        "otpauth://totp/A%26B%20%C3%9Cn%C3%AF:x%20y?secret=JBSWY3DPEHPK3PXP&period=30&digits=6\
         &algorithm=SHA1&issuer=A%26B%20%C3%9Cn%C3%AF"
    );
    // It is protected in the file, and the vault reads the same codes as from the bare secret.
    assert!(
        kentry(&raw(&vault), named)
            .fields
            .get("otp")
            .unwrap()
            .is_protected()
    );
    let plain =
        vault::TotpConfig::from_fields(|name| (name == "otp").then_some("JBSWY3DPEHPK3PXP"))
            .unwrap()
            .unwrap();
    for time in [59, 1_111_111_109, 2_000_000_000] {
        assert_eq!(code_at(&vault, named, time), plain.code_at(time).code());
        assert_eq!(
            code_at(&vault, relabelled, time),
            plain.code_at(time).code()
        );
    }
    // Setting the same secret again is no change.
    assert!(
        !vault
            .update_entry(
                named,
                EntryChanges::new().with_totp(TotpChange::Set("JBSWY3DPEHPK3PXP".into()))
            )
            .unwrap()
    );
}

#[test]
fn the_other_shapes_of_a_one_time_password_are_stored_as_given() {
    let mut vault = fresh();
    let shapes = [
        "otpauth://totp/Example:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60&issuer=Example",
        "otpauth://totp?secret=JBSWY3DPEHPK3PXP",
        "steam://JBSWY3DPEHPK3PXP",
        "key=JBSWY3DPEHPK3PXP&size=6&step=30&otpHashMode=Sha1&type=Totp",
    ];
    for shape in shapes {
        let added = vault
            .add_entry(root(&vault), NewEntry::new("t").with_totp(shape))
            .unwrap();
        let updated = add(&mut vault, "u");
        vault
            .update_entry(
                updated,
                EntryChanges::new().with_totp(TotpChange::Set(shape.into())),
            )
            .unwrap();
        let vault = reopen(&vault);
        assert_eq!(stored_otp(&vault, added), shape);
        assert_eq!(stored_otp(&vault, updated), shape);
    }
}

/// An entry the way KeePass 2 keeps a one-time password, with a legacy pair next to it.
fn entry_with_every_otp_field() -> (Vault, EntryId, EntryId) {
    let mut db = kdbx::new_database("Otp");
    let mut make = |title: &str| {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected("Title", title);
        entry.set_protected("TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP");
        entry.set_protected("TimeOtp-Secret", "plain");
        entry.set_unprotected("TimeOtp-Length", "8");
        entry.set_unprotected("TimeOtp-Period", "60");
        entry.set_unprotected("TimeOtp-Algorithm", "HMAC-SHA-256");
        entry.set_protected("TOTP Seed", "JBSWY3DPEHPK3PXP");
        entry.set_unprotected("TOTP Settings", "30;8");
        entry.set_unprotected("Keep", "this");
        EntryId::from_uuid(entry.id().uuid())
    };
    let (set, clear) = (make("set"), make("clear"));
    let vault = Vault::from_bytes(&kdbx::save(&db, &creds()).unwrap(), &creds()).unwrap();
    (vault, set, clear)
}

#[test]
fn setting_or_clearing_a_one_time_password_removes_every_other_field_of_one() {
    let (mut vault, set, clear) = entry_with_every_otp_field();
    vault
        .update_entry(
            set,
            EntryChanges::new().with_totp(TotpChange::Set("GEZDGNBVGY3TQOJQ".into())),
        )
        .unwrap();
    vault
        .update_entry(clear, EntryChanges::new().with_totp(TotpChange::Clear))
        .unwrap();
    let vault = reopen(&vault);
    let db = raw(&vault);
    let names = |id| -> Vec<String> { kentry(&db, id).fields.keys().cloned().collect() };
    assert_eq!(names(set), ["Title", "Keep", "otp"]);
    assert_eq!(names(clear), ["Title", "Keep"]);
    assert_eq!(vault.totp_at(set, 59).unwrap().unwrap().digits(), 6);
    assert!(vault.totp_at(clear, 59).unwrap().is_none());
}

#[test]
fn keepassxc_gives_the_codes_the_vault_gives_for_what_it_stored() {
    if !have_keepassxc() {
        return;
    }
    let scratch = Scratch::new("totp");
    let path = scratch.file("totp.kdbx");
    let mut vault = fresh();
    let secret_7_bytes = "GEZDGNBVGY3Q";
    let cases = [
        ("bare", "JBSWY3DPEHPK3PXP"),
        ("spaced", "jbsw y3dp ehpk 3pxp"),
        ("seven bytes", secret_7_bytes),
        ("lower", "gezdgnbvgy3tqojq"),
        (
            "sha256 8 digits 60 s",
            "otpauth://totp/Example:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60&issuer=Example",
        ),
        (
            "sha512 7 digits 45 s",
            "otpauth://totp/Example:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA512&digits=7&period=45",
        ),
    ];
    let mut ids = Vec::new();
    for (title, otp) in cases {
        // Once added, once set by an update, as the two paths are not the same code.
        let added = vault
            .add_entry(
                root(&vault),
                NewEntry::new(format!("added {title}"))
                    .with_user_name("me")
                    .with_totp(otp),
            )
            .unwrap();
        let updated = add(&mut vault, &format!("updated {title}"));
        vault
            .update_entry(
                updated,
                EntryChanges::new().with_totp(TotpChange::Set(otp.into())),
            )
            .unwrap();
        ids.push((format!("added {title}"), added));
        ids.push((format!("updated {title}"), updated));
    }
    let vault = reopen(&vault);
    std::fs::write(&path, vault.to_bytes().unwrap()).unwrap();

    // `keepassxc-cli show -t` can only say what the code is now, so the vault's code is taken for
    // the same moment, and tried again when a period went by between the two.
    for (title, id) in &ids {
        let mut matched = false;
        for _attempt in 0..5 {
            let period = vault.totp_at(*id, 0).unwrap().unwrap().period();
            let start = u64::try_from(secs()).unwrap();
            let shown = cli_ok(&["show", "-t"], &path, &[title]);
            let end = u64::try_from(secs()).unwrap();
            if start / period != end / period {
                continue;
            }
            let expected = code_at(&vault, *id, start);
            assert_eq!(shown.trim(), expected, "{title}");
            matched = true;
            break;
        }
        assert!(matched, "{title}: no attempt fell inside one period");
    }
}

// ---- duplicates and restores ---------------------------------------------------------------

/// The built-in icon number stored next to the entry's custom icon: found by taking the custom
/// icon out of a copy of the saved database, which makes the entry fall back to it.
fn fallback_of(vault: &Vault, id: EntryId) -> Option<usize> {
    let mut db = raw(vault);
    let kid = kdbx::db::EntryId::from_uuid(id.uuid());
    let icon = match db.entry(kid).unwrap().icon() {
        Some(kdbx::db::Icon::Custom(icon)) => *icon,
        other => panic!("no custom icon: {other:?}"),
    };
    db.custom_icon_mut(icon).unwrap().remove();
    match db.entry(kid).unwrap().icon() {
        Some(kdbx::db::Icon::BuiltIn(index)) => Some(*index),
        _ => None,
    }
}

/// An entry with custom data, Auto-Type associations, a custom icon with the built-in number 12
/// next to it, colours and an attachment. The vault cannot make those, so `kdbx` does.
fn rich_entry() -> (Vault, EntryId) {
    use kdbx::db::{
        AutoType, AutoTypeAssociation, CustomDataItem, CustomDataValue, DataTransferObfuscation,
        Value,
    };
    let mut db = kdbx::new_database("Rich");
    let id = {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected("Title", "Rich");
        entry.set_protected("Password", "rich-password");
        entry.set_icon_builtin(12);
        entry.set_icon_custom_new(b"not really an image".to_vec());
        entry.custom_data.insert(
            "plugin-key".into(),
            CustomDataItem {
                value: Some(CustomDataValue::String("plugin value".into())),
                last_modification_time: Some(at(OLD)),
            },
        );
        entry.autotype = Some(AutoType {
            enabled: true,
            default_sequence: Some("{USERNAME}{TAB}{PASSWORD}{ENTER}".into()),
            data_transfer_obfuscation: DataTransferObfuscation::UseClipboard,
            associations: vec![
                AutoTypeAssociation {
                    window: "Firefox*".into(),
                    sequence: "{PASSWORD}{ENTER}".into(),
                },
                AutoTypeAssociation {
                    window: "*Bank*".into(),
                    sequence: String::new(),
                },
            ],
        });
        entry.override_url = Some("cmd://open {URL}".into());
        entry.add_attachment("a.txt", Value::protected(b"hello".to_vec()));
        EntryId::from_uuid(entry.id().uuid())
    };
    let vault = Vault::from_bytes(&kdbx::save(&db, &creds()).unwrap(), &creds()).unwrap();
    (vault, id)
}

#[test]
fn a_duplicate_keeps_custom_data_auto_type_associations_and_the_custom_icon_with_its_number() {
    let (mut vault, id) = rich_entry();
    assert_eq!(fallback_of(&vault, id), Some(12), "the sample is as meant");
    let copy = vault.duplicate_entry(id).unwrap();
    let vault = reopen(&vault);
    let db = raw(&vault);
    let (a, b) = (kentry(&db, id), kentry(&db, copy));
    assert_eq!(b.custom_data, a.custom_data);
    assert!(!b.custom_data.is_empty());
    assert_eq!(b.autotype, a.autotype);
    assert_eq!(b.autotype.as_ref().unwrap().associations.len(), 2);
    assert_eq!(b.override_url, a.override_url);
    // The same custom icon (not a second one), and the number next to it, on both.
    assert_eq!(b.icon(), a.icon());
    assert!(matches!(b.icon(), Some(kdbx::db::Icon::Custom(_))));
    assert_eq!(db.num_custom_icons(), 1);
    assert_eq!(fallback_of(&vault, id), Some(12));
    assert_eq!(fallback_of(&vault, copy), Some(12));
    assert_eq!(
        vault.entry(copy).unwrap().attachments,
        vault.entry(id).unwrap().attachments
    );
    assert_eq!(vault.entry(copy).unwrap().summary.title, "Rich - Clone");
}

#[test]
fn a_duplicate_of_an_entry_with_a_protected_title_keeps_it_protected() {
    let mut db = kdbx::new_database("Protected");
    let id = {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_protected("Title", "Hidden title");
        EntryId::from_uuid(entry.id().uuid())
    };
    let mut vault = Vault::from_bytes(&kdbx::save(&db, &creds()).unwrap(), &creds()).unwrap();
    let copy = vault.duplicate_entry(id).unwrap();
    let vault = reopen(&vault);
    let title = kentry(&raw(&vault), copy)
        .fields
        .get("Title")
        .unwrap()
        .clone();
    assert!(title.is_protected());
    assert_eq!(title.get(), "Hidden title - Clone");
}

#[test]
fn a_restored_version_keeps_its_custom_icon_with_the_number_next_to_it() {
    let (mut vault, id) = rich_entry();
    vault
        .update_entry(id, EntryChanges::new().with_title("Edited"))
        .unwrap();
    vault
        .update_entry(id, EntryChanges::new().with_icon(Icon::BuiltIn(3)))
        .unwrap();
    assert_eq!(vault.entry(id).unwrap().summary.icon, Icon::BuiltIn(3));
    let first = vault.entry(id).unwrap().history[0].handle();
    assert!(vault.restore_history(id, first).unwrap());
    let vault = reopen(&vault);
    let view = vault.entry(id).unwrap();
    assert_eq!(view.summary.title, "Rich");
    assert!(matches!(view.summary.icon, Icon::Custom(_)));
    assert_eq!(fallback_of(&vault, id), Some(12));
    assert_eq!(raw(&vault).num_custom_icons(), 1);
    // Custom data, Auto-Type and the attachment came back with it.
    let db = raw(&vault);
    let entry = kentry(&db, id);
    assert!(entry.custom_data.contains_key("plugin-key"));
    assert_eq!(entry.autotype.as_ref().unwrap().associations.len(), 2);
    assert_eq!(view.attachments.len(), 1);
}

#[test]
fn the_input_types_print_which_slots_are_set_and_never_what_they_hold() {
    let new = NewEntry::new("the-title")
        .with_user_name("the-user")
        .with_password("the-password")
        .with_url("https://the-url.example")
        .with_notes("the-notes")
        .with_tags(["the-tag"])
        .with_field(NewField::new("the-field-name", "the-field-value", false))
        .with_totp("JBSWY3DPEHPK3PXP");
    let changes = EntryChanges::new()
        .with_title("the-title")
        .with_user_name("the-user")
        .with_password("the-password")
        .with_url("https://the-url.example")
        .with_notes("the-notes")
        .with_tags(["the-tag"])
        .with_totp(TotpChange::Set("JBSWY3DPEHPK3PXP".into()))
        .set_field(NewField::new("the-field-name", "the-field-value", false))
        .remove_field("the-removed-name");
    let group = NewGroup::new("the-group").with_notes("the-group-notes");
    let group_changes = GroupChanges::new()
        .with_name("the-group")
        .with_notes("the-group-notes")
        .with_tags(["the-tag"]);
    let field = NewField::new("the-field-name", "the-field-value", true);
    for (what, text) in [
        ("NewEntry", format!("{new:?} {new:#?}")),
        ("EntryChanges", format!("{changes:?} {changes:#?}")),
        ("NewGroup", format!("{group:?} {group:#?}")),
        (
            "GroupChanges",
            format!("{group_changes:?} {group_changes:#?}"),
        ),
        ("NewField", format!("{field:?} {field:#?}")),
    ] {
        for secret in [
            "the-title",
            "the-user",
            "the-password",
            "the-url",
            "the-notes",
            "the-tag",
            "the-field-value",
            "the-group",
            "JBSWY3",
            "the-removed-name",
        ] {
            assert!(!text.contains(secret), "{what} prints {secret}: {text}");
        }
    }
    // Which slots are set is shown.
    let shown = format!("{changes:?}");
    assert!(
        shown.contains("title: <set>") && shown.contains("icon: None"),
        "{shown}"
    );
    let shown = format!("{:?}", EntryChanges::new());
    assert!(shown.contains("title: <none>"), "{shown}");
    assert!(format!("{new:?}").contains("password: <set>"));
}

#[test]
fn restored_attachments_are_shared_in_the_pool() {
    // A restore points the entry at the pool item the restored version uses: the pool does not
    // grow, whether the attachment is on the entry now or not.
    let mut db = kdbx::new_database("Pool");
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected("Title", "with");
            e.add_attachment("a.txt", kdbx::db::Value::unprotected(b"hello".to_vec()));
        })
        .id();
    db.entry_mut(id).unwrap().edit_tracking(|e| {
        e.set_unprotected("Title", "without");
        e.as_mut().remove_attachment_by_name("a.txt");
    });
    let id = EntryId::from_uuid(id.uuid());
    let mut vault = Vault::from_bytes(&kdbx::save(&db, &creds()).unwrap(), &creds()).unwrap();
    assert_eq!(raw(&vault).num_attachments(), 1);
    let old = vault.entry(id).unwrap().history[0].handle();
    assert!(vault.restore_history(id, old).unwrap());
    assert_eq!(raw(&vault).num_attachments(), 1);
    assert_eq!(vault.attachment(id, "a.txt").unwrap().expose(), b"hello");
}
