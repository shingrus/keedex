//! Cases the sample databases do not have, built with `kdbx` and read back through the vault.

mod common;

use common::*;
use kdbx::db::fields;
use vault::{Credentials, Filter, StandardField, Vault};

const PASSWORD: &str = "synthetic-test";

/// Build a database with `kdbx`, save it, and open it with the vault.
fn build(edit: impl FnOnce(&mut kdbx::Database)) -> Vault {
    let mut db = kdbx::new_database("Synthetic");
    edit(&mut db);
    let credentials = Credentials::password(PASSWORD);
    let bytes = kdbx::save(&db, &credentials).unwrap();
    Vault::from_bytes(&bytes, &credentials).unwrap()
}

#[test]
fn searching_off_is_inherited_by_subgroups() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut off = root.add_group();
        off.name = "Off".into();
        off.enable_searching = Some(false);
        let mut child = off.add_group();
        child.name = "Child".into();
        let mut on = child.add_group();
        on.name = "ExplicitOn".into();
        on.enable_searching = Some(true);
        let mut below = on.add_group();
        below.name = "BelowOn".into();
        let mut plain = root.add_group();
        plain.name = "Plain".into();
    });
    let searchable = |name: &str| vault.group(group_id(&vault, name)).unwrap().searchable;
    assert!(searchable("Synthetic"));
    assert!(searchable("Plain"));
    assert!(!searchable("Off"));
    assert!(!searchable("Child"), "inherited false");
    assert!(searchable("ExplicitOn"));
    assert!(
        searchable("BelowOn"),
        "inherits the nearest explicit setting"
    );
}

#[test]
fn protected_standard_fields_are_blanked_and_flagged() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_protected(fields::TITLE, "Hidden title");
        e.set_unprotected(fields::USERNAME, "visible-user");
        e.set_protected(fields::URL, "https://hidden.example");
        e.set_protected(fields::NOTES, "hidden notes");
        e.set_protected(fields::PASSWORD, "hidden-password");

        // Protected but empty: hidden all the same, so an empty protected field cannot be told
        // from a full one.
        let mut root = db.root_mut();
        let mut empty = root.add_entry();
        empty.set_unprotected(fields::TITLE, "Empty protected");
        empty.set_protected(fields::USERNAME, "");
        empty.set_protected(fields::NOTES, "");
    });
    let list = vault.entries(Filter::All);
    let hidden = &list[0];
    assert_eq!(hidden.title, "");
    assert_eq!(hidden.username, "visible-user");
    assert_eq!(hidden.url, "");
    assert_eq!(hidden.hidden, [StandardField::Title, StandardField::Url]);

    let view = vault.entry(hidden.id).unwrap();
    assert_eq!(view.notes, "");
    assert!(view.notes_hidden);
    let printed = format!("{view:?}");
    for secret in [
        "Hidden title",
        "hidden.example",
        "hidden notes",
        "hidden-password",
    ] {
        assert!(!printed.contains(secret), "{secret}");
    }

    assert_eq!(list[1].hidden, [StandardField::UserName]);
    assert_eq!(list[1].username, "");
    assert!(vault.entry(list[1].id).unwrap().notes_hidden);
}

#[test]
fn unprotected_notes_are_returned() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "Plain");
        e.set_unprotected(fields::NOTES, "line one\nline two");
    });
    let view = vault.entry(vault.entries(Filter::All)[0].id).unwrap();
    assert_eq!(view.notes, "line one\nline two");
    assert!(!view.notes_hidden);
}

#[test]
fn totp_secret_fields_are_never_shown_even_when_unprotected() {
    let vault = build(|db| {
        let mut with = |title: &str, field: &str| {
            let mut root = db.root_mut();
            let mut e = root.add_entry();
            e.set_unprotected(fields::TITLE, title);
            e.set_unprotected(field, "JBSWY3DPEHPK3PXP");
        };
        with("otp", "otp");
        with("seed", "TOTP Seed");
        with("keepass2", "TimeOtp-Secret-Base32");
        with("keepass2 hex", "TimeOtp-Secret-Hex");
        with("other", "TimeOtp-Length");
        with("lookalike", "My otp");
    });
    let list = vault.entries(Filter::All);
    let totp: Vec<_> = list
        .iter()
        .map(|e| (e.title.as_str(), e.has_totp))
        .collect();
    assert_eq!(
        totp,
        [
            ("otp", true),
            ("seed", true),
            ("keepass2", true),
            ("keepass2 hex", true),
            ("other", false),
            ("lookalike", false)
        ]
    );
    for entry in &list {
        let view = vault.entry(entry.id).unwrap();
        let field = &view.fields[0];
        assert_eq!(field.protected, entry.has_totp, "{}", entry.title);
        assert_eq!(field.value.is_none(), entry.has_totp, "{}", entry.title);
        assert!(!format!("{view:?}").contains("JBSWY3DPEHPK3PXP") || !entry.has_totp);
    }
}

#[test]
fn the_recycle_bin_is_excluded_from_all_and_tag() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut kept = root.add_entry();
        kept.set_unprotected(fields::TITLE, "Kept");
        kept.tags.push("shared".into());
        let mut bin = root.add_group();
        bin.name = "Bin".into();
        let bin_id = bin.id();
        let mut sub = bin.add_group();
        sub.name = "Old stuff".into();
        let mut binned = sub.add_entry();
        binned.set_unprotected(fields::TITLE, "Binned");
        binned.tags.push("shared".into());
        db.meta.recyclebin_uuid = Some(bin_id.uuid());
    });
    let bin = vault.recycle_bin().unwrap();
    assert_eq!(titles(&vault.entries(Filter::All)), ["Kept"]);
    assert_eq!(
        titles(&vault.entries(Filter::Tag("shared".into()))),
        ["Kept"]
    );
    assert_eq!(titles(&vault.entries(Filter::InGroupDeep(bin))), ["Binned"]);
    assert_eq!(
        vault.entries(Filter::InGroupDeep(bin))[0].group_path,
        ["Bin", "Old stuff"]
    );
    // The bin's subgroups are inside it too.
    let root = vault.groups().root;
    assert_eq!(root.total_count, 2);
    assert!(root.children[0].is_recycle_bin);
    assert!(!root.children[0].children[0].is_recycle_bin);
}

#[test]
fn a_recycle_bin_id_that_matches_no_group_is_no_bin() {
    let vault = build(|db| {
        // KeePass writes an all-zero ID when it has no bin.
        db.meta.recyclebin_uuid = Some(uuid::Uuid::nil());
        db.root_mut().add_entry();
    });
    assert_eq!(vault.recycle_bin(), None);
    assert_eq!(vault.entries(Filter::All).len(), 1);
}

#[test]
fn an_item_with_no_icon_gets_the_keepass_default() {
    let vault = build(|db| {
        db.root_mut().add_entry();
        db.root_mut().add_group();
    });
    let root = vault.groups().root;
    assert_eq!(vault.entries(Filter::All)[0].icon, vault::Icon::BuiltIn(0));
    assert_eq!(root.children[0].icon, vault::Icon::BuiltIn(48));
}

// ---- secrets that must never show ---------------------------------------------------------

#[test]
fn an_unprotected_password_never_shows() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "Plain password");
        e.set_unprotected(fields::PASSWORD, "unprotected-secret-pw");
        // The same through a history version.
        e.edit_tracking(|e| e.set_unprotected(fields::PASSWORD, "unprotected-older-pw"));
        e.set_unprotected(fields::PASSWORD, "unprotected-secret-pw");
    });
    let list = vault.entries(Filter::All);
    let view = vault.entry(list[0].id).unwrap();
    assert_eq!(view.history.len(), 1);
    let mut printed = format!("{list:?}{view:?}{:?}", vault.groups());
    printed += &format!("{:?}", vault.group(vault.groups().root.id).unwrap());
    assert!(
        printed.contains("Plain password"),
        "the check means something"
    );
    assert!(!printed.contains("unprotected-secret-pw"));
    assert!(!printed.contains("unprotected-older-pw"));
    assert!(view.fields.iter().all(|f| f.name != "Password"));
}

#[test]
fn a_protected_title_in_history_is_not_shown() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_protected(fields::TITLE, "Secret old title");
        // The history version keeps the title as it was: protected.
        e.edit_tracking(|e| e.set_unprotected(fields::TITLE, "Visible new title"));
        // And one with a protected, empty title and one with a plain title.
        e.edit_tracking(|e| e.set_unprotected(fields::TITLE, "Visible newer title"));
    });
    let list = vault.entries(Filter::All);
    assert_eq!(list[0].title, "Visible newer title");
    let view = vault.entry(list[0].id).unwrap();
    let history: Vec<_> = view.history.iter().map(|h| h.title.as_str()).collect();
    assert_eq!(history.len(), 2);
    assert!(
        history.contains(&""),
        "the protected title is blanked: {history:?}"
    );
    assert!(history.contains(&"Visible new title"));
    assert!(!format!("{view:?}").contains("Secret old title"));
}

#[test]
fn hotp_and_passkey_fields_are_hidden_even_when_unprotected() {
    const ALWAYS_HIDDEN: [&str; 8] = [
        "HmacOtp-Secret",
        "HmacOtp-Secret-Hex",
        "HmacOtp-Secret-Base32",
        "HmacOtp-Secret-Base64",
        "KPEX_PASSKEY_PRIVATE_KEY_PEM",
        "otp",
        "TOTP Seed",
        "TimeOtp-Secret-Base32",
    ];
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "Hidden fields");
        for name in ALWAYS_HIDDEN {
            e.set_unprotected(name, format!("value-of-{name}"));
        }
        // Next to them: fields that look alike but are shown.
        e.set_unprotected("HmacOtp-Counter", "visible-counter");
        e.set_unprotected("KPEX_PASSKEY_CREDENTIAL_ID", "visible-credential-id");
        e.set_unprotected("Account", "visible-account");
    });
    let entry = &vault.entries(Filter::All)[0];
    let view = vault.entry(entry.id).unwrap();
    for name in ALWAYS_HIDDEN {
        let field = view.fields.iter().find(|f| f.name == name).unwrap();
        assert!(field.protected, "{name}");
        assert_eq!(field.value, None, "{name}");
        assert!(!format!("{view:?}").contains(&format!("value-of-{name}")));
    }
    for (name, value) in [
        ("HmacOtp-Counter", "visible-counter"),
        ("KPEX_PASSKEY_CREDENTIAL_ID", "visible-credential-id"),
        ("Account", "visible-account"),
    ] {
        let field = view.fields.iter().find(|f| f.name == name).unwrap();
        assert!(!field.protected, "{name}");
        assert_eq!(field.value.as_deref(), Some(value));
    }
    // Only the TOTP names make `has_totp`; HOTP and passkeys do not.
    let hotp_only = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected("HmacOtp-Secret-Base32", "JBSWY3DPEHPK3PXP");
    });
    assert!(!hotp_only.entries(Filter::All)[0].has_totp);
}

// ---- tags ----------------------------------------------------------------------------------

#[test]
fn tags_are_cleaned_in_summaries_and_views() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        root.tags = vec!["Team".into(), "team".into(), "".into(), "Office".into()];
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "Tagged");
        e.tags = ["Work", "", "work", "  ", "Home", "WORK", " Home ", "a b"]
            .map(String::from)
            .to_vec();
        let mut plain = root.add_entry();
        plain.set_unprotected(fields::TITLE, "Untagged");
        plain.tags = vec!["".into()];
    });
    let list = vault.entries(Filter::All);
    assert_eq!(list[0].tags, ["Work", "Home", "a b"]);
    assert!(list[1].tags.is_empty());
    let view = vault.entry(list[0].id).unwrap();
    assert_eq!(view.summary.tags, ["Work", "Home", "a b"]);

    // Group tags are cleaned the same way and shown on the GroupView.
    let root = vault.group(vault.groups().root.id).unwrap();
    assert_eq!(root.tags, ["Team", "Office"]);
}

#[test]
fn tag_filter_ignores_empty_tags_and_group_tags() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        root.tags = vec!["groupish".into()];
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "One");
        e.tags = vec!["".into(), "Shared".into()];
        let mut f = root.add_entry();
        f.set_unprotected(fields::TITLE, "Two");
        f.tags = vec![" ".into()];
    });
    assert_eq!(
        titles(&vault.entries(Filter::Tag("shared".into()))),
        ["One"]
    );
    assert!(vault.entries(Filter::Tag(String::new())).is_empty());
    assert!(vault.entries(Filter::Tag("  ".into())).is_empty());
    // Group tags are not entry tags.
    assert!(vault.entries(Filter::Tag("groupish".into())).is_empty());
}

// ---- icons ---------------------------------------------------------------------------------

#[test]
fn built_in_icons_out_of_range_get_the_default() {
    assert_eq!(vault::BUILT_IN_ICON_COUNT, 69);
    let vault = build(|db| {
        let mut root = db.root_mut();
        for (title, index) in [
            ("first", 0),
            ("last", 68),
            ("first out", 69),
            ("far out", 100_000),
        ] {
            let mut e = root.add_entry();
            e.set_unprotected(fields::TITLE, title);
            e.set_icon_builtin(index);
        }
        for (name, index) in [
            ("g last", 68),
            ("g first out", 69),
            ("g far out", 100_000),
            ("g zero", 0),
        ] {
            let mut g = root.add_group();
            g.name = name.into();
            g.set_icon_builtin(index);
        }
    });
    let icons: Vec<_> = vault.entries(Filter::All).iter().map(|e| e.icon).collect();
    use vault::Icon::BuiltIn;
    assert_eq!(icons, [BuiltIn(0), BuiltIn(68), BuiltIn(0), BuiltIn(0)]);
    let groups: Vec<_> = vault
        .groups()
        .root
        .children
        .iter()
        .map(|g| g.icon)
        .collect();
    assert_eq!(groups, [BuiltIn(68), BuiltIn(48), BuiltIn(48), BuiltIn(0)]);
    let id = group_id(&vault, "g far out");
    assert_eq!(vault.group(id).unwrap().icon, BuiltIn(48));
}

// ---- recycle bin ---------------------------------------------------------------------------

/// A database with one entry in the root and one in a group called "Bin", whose recycle bin
/// settings the caller chooses from the root's and the bin's UUIDs.
fn with_bin_settings(
    enabled: Option<bool>,
    id: impl FnOnce(uuid::Uuid, uuid::Uuid) -> Option<uuid::Uuid>,
) -> Vault {
    build(|db| {
        let root_id = db.root().id().uuid();
        let mut root = db.root_mut();
        let mut kept = root.add_entry();
        kept.set_unprotected(fields::TITLE, "Kept");
        kept.tags.push("shared".into());
        let mut bin = root.add_group();
        bin.name = "Bin".into();
        let bin_id = bin.id().uuid();
        let mut binned = bin.add_entry();
        binned.set_unprotected(fields::TITLE, "Binned");
        binned.tags.push("shared".into());
        db.meta.recyclebin_enabled = enabled;
        db.meta.recyclebin_uuid = id(root_id, bin_id);
    })
}

fn assert_there_is_no_bin(vault: &Vault) {
    assert_eq!(vault.recycle_bin(), None);
    let root = vault.groups().root;
    fn flagged(node: &vault::GroupNode) -> bool {
        node.is_recycle_bin || node.children.iter().any(flagged)
    }
    assert!(!flagged(&root), "a group is flagged as the recycle bin");
    assert_eq!(titles(&vault.entries(Filter::All)), ["Kept", "Binned"]);
    assert_eq!(
        titles(&vault.entries(Filter::Tag("shared".into()))),
        ["Kept", "Binned"]
    );
}

#[test]
fn a_recycle_bin_switched_off_is_no_bin() {
    let vault = with_bin_settings(Some(false), |_, bin| Some(bin));
    assert_there_is_no_bin(&vault);
}

#[test]
fn a_nil_recycle_bin_id_is_no_bin() {
    let vault = with_bin_settings(Some(true), |_, _| Some(uuid::Uuid::nil()));
    assert_there_is_no_bin(&vault);
    let vault = with_bin_settings(Some(true), |_, _| None);
    assert_there_is_no_bin(&vault);
}

#[test]
fn the_root_group_is_no_recycle_bin() {
    let vault = with_bin_settings(Some(true), |root, _| Some(root));
    assert_there_is_no_bin(&vault);
}

#[test]
fn a_recycle_bin_that_does_not_exist_is_no_bin() {
    let vault = with_bin_settings(Some(true), |_, _| Some(uuid::Uuid::from_u128(42)));
    assert_there_is_no_bin(&vault);
}

#[test]
fn a_working_recycle_bin_hides_its_entries() {
    // The flag may also be missing from the file: that means on.
    for enabled in [Some(true), None] {
        let vault = with_bin_settings(enabled, |_, bin| Some(bin));
        let bin = vault.recycle_bin().expect("a bin");
        assert_eq!(bin, group_id(&vault, "Bin"));
        assert!(vault.groups().root.children[0].is_recycle_bin);
        assert_eq!(titles(&vault.entries(Filter::All)), ["Kept"]);
        assert_eq!(
            titles(&vault.entries(Filter::Tag("shared".into()))),
            ["Kept"]
        );
        assert_eq!(titles(&vault.entries(Filter::InGroup(bin))), ["Binned"]);
    }
}

// ---- expiry --------------------------------------------------------------------------------

#[test]
fn summaries_carry_the_expiry_only_when_the_flag_is_on() {
    let when = kdbx::db::Times::now();
    let vault = build(|db| {
        for (title, expires) in [("on", Some(true)), ("off", Some(false)), ("unset", None)] {
            let mut root = db.root_mut();
            let mut e = root.add_entry();
            e.set_unprotected(fields::TITLE, title);
            e.times.expires = expires;
            e.times.expiry = when;
        }
    });
    let list = vault.entries(Filter::All);
    let expires: Vec<_> = list.iter().map(|e| e.expires).collect();
    assert_eq!(expires, [Some(when.and_utc().timestamp()), None, None]);
    for entry in &list {
        let view = vault.entry(entry.id).unwrap();
        assert_eq!(view.summary.expires, view.times.expires, "{}", entry.title);
    }
}
