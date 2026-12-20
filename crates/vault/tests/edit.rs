//! The write side: entries, groups, the recycle bin, history and settings.
//!
//! Every test that is about what ends up in the file goes through `to_bytes` and `from_bytes`.
//! Tests use `Vault::create` or temporary copies of the samples; nothing under `samples/` is
//! ever written, and no network is used.

mod common;

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use common::*;
use vault::{
    Credentials, Deletion, EntryChanges, EntryId, Error, ExpiryChange, FieldRef, Filter,
    GroupChanges, GroupId, GroupSetting, HistoryLimits, HistoryRef, Icon, NewEntry, NewField,
    NewGroup, OpenOptions, TotpChange, Vault,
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
fn move_entry_changes_the_location_time_and_files_one_history_version() {
    let mut vault = fresh();
    let id = add(&mut vault, "m");
    let target = top(&mut vault, "Target");
    let mut vault = reopen(&vault);
    let modified = vault.entry(id).unwrap().times.modified;
    let before = secs();
    assert!(vault.move_entry(id, target).unwrap());
    let vault = reopen(&vault);
    let view = vault.entry(id).unwrap();
    assert_eq!(view.summary.group, target);
    assert_eq!(view.summary.group_path, ["Target"]);
    // As `keepassxc-cli mv` does: one version, the entry as it was, in its old group.
    assert_eq!(view.history.len(), 1);
    assert_eq!(view.history[0].title, "m");
    assert_eq!(view.times.modified, modified);
    let db = raw(&vault);
    let moved_at = kentry(&db, id)
        .times
        .location_changed
        .unwrap()
        .and_utc()
        .timestamp();
    assert!(moved_at >= before);
    assert_eq!(vault.entries(Filter::InGroup(target)).len(), 1);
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
    let copy = vault.duplicate_entry(with).unwrap();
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
    for (what, group, to) in [
        ("into itself", a, a),
        ("into a child", a, b),
        ("into a descendant", a, c),
        ("the root", root, a),
        ("the root into itself", root, root),
    ] {
        let error = refused(vault, what, |v| v.move_group(group, to));
        assert!(matches!(error, Error::InvalidMove(_)), "{what}: {error}");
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
        Error::InvalidMove(_)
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
    assert_eq!(
        raw(&vault).num_attachments(),
        2,
        "the version and the entry each have one"
    );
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
    assert!(!vault.rename_database("Edits"));
    assert!(!vault.is_dirty());
    assert!(vault.rename_database("Renamed"));
    assert!(vault.set_default_user_name("someone"));
    assert!(!vault.set_default_user_name("someone"));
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

fn have_keepassxc() -> bool {
    let found = std::path::Path::new(KEEPASSXC_CLI).exists();
    if !found {
        eprintln!("SKIPPED: {KEEPASSXC_CLI} is not installed, nothing was checked");
    }
    found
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
    vault.rename_database("Cross tool");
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
