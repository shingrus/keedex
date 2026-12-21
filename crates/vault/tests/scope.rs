//! Counts, tags, the one-time-code list and searching within a scope.

use vault::{
    Credentials, EntryId, Filter, GroupChanges, GroupId, GroupSetting, NewEntry, NewGroup, Vault,
};

const OTP: &str = "otpauth://totp/Example:ann?secret=JBSWY3DPEHPK3PXP&issuer=Example";

struct Fixture {
    vault: Vault,
    root: GroupId,
    work: GroupId,
    deep: GroupId,
    private: GroupId,
    bank: EntryId,
}

/// root: Bank (tags bank, Money; has a code)
/// work: Git (tag work), Wiki (tags Work, wiki)
/// deep (inside work): Mail (tag work; has a code), Vault (no tags)
/// private (searching off): Diary (tag work)
/// one more entry in the recycle bin: Old (tag work)
fn fixture() -> Fixture {
    let mut vault = Vault::create(&Credentials::password("scope"), "Scope").unwrap();
    let root = vault.groups().root.id;
    let work = vault.add_group(root, NewGroup::new("Work")).unwrap();
    let deep = vault.add_group(work, NewGroup::new("Deep")).unwrap();
    let private = vault.add_group(root, NewGroup::new("Private")).unwrap();
    vault
        .update_group(
            private,
            GroupChanges::new().with_searching(GroupSetting::Disabled),
        )
        .unwrap();
    let bank = vault
        .add_entry(
            root,
            NewEntry::new("Bank")
                .with_tags(["bank", "Money"])
                .with_totp(OTP),
        )
        .unwrap();
    vault
        .add_entry(work, NewEntry::new("Git").with_tags(["work"]))
        .unwrap();
    vault
        .add_entry(work, NewEntry::new("Wiki").with_tags(["Work", "wiki"]))
        .unwrap();
    vault
        .add_entry(
            deep,
            NewEntry::new("Mail").with_tags(["work"]).with_totp(OTP),
        )
        .unwrap();
    vault.add_entry(deep, NewEntry::new("Vault")).unwrap();
    vault
        .add_entry(private, NewEntry::new("Diary").with_tags(["work"]))
        .unwrap();
    let old = vault
        .add_entry(root, NewEntry::new("Old").with_tags(["work"]))
        .unwrap();
    vault.delete_entry(old).unwrap();
    Fixture {
        vault,
        root,
        work,
        deep,
        private,
        bank,
    }
}

fn titles(entries: &[vault::EntrySummary]) -> Vec<&str> {
    let mut titles: Vec<_> = entries.iter().map(|e| e.title.as_str()).collect();
    titles.sort_unstable();
    titles
}

#[test]
fn a_count_is_the_length_of_the_list_for_every_filter() {
    let f = fixture();
    let bin = f.vault.recycle_bin().unwrap();
    for filter in [
        Filter::All,
        Filter::HasTotp,
        Filter::Tag("work".into()),
        Filter::Tag("WORK".into()),
        Filter::Tag("nothing".into()),
        Filter::Tag(" ".into()),
        Filter::InGroup(f.root),
        Filter::InGroup(f.work),
        Filter::InGroupDeep(f.root),
        Filter::InGroupDeep(f.work),
        Filter::InGroupDeep(f.deep),
        Filter::InGroupDeep(bin),
        Filter::InGroup(GroupId::from_uuid(uuid::Uuid::nil())),
    ] {
        assert_eq!(
            f.vault.count(&filter) as usize,
            f.vault.entries(filter.clone()).len(),
            "{filter:?}"
        );
    }
}

#[test]
fn all_entries_leaves_out_the_recycle_bin_but_the_roots_total_does_not() {
    let f = fixture();
    assert_eq!(f.vault.count(&Filter::All), 6);
    assert_eq!(f.vault.groups().root.total_count, 7);
    assert_eq!(
        f.vault
            .count(&Filter::InGroupDeep(f.vault.recycle_bin().unwrap())),
        1
    );
}

#[test]
fn the_code_list_has_the_entries_with_a_one_time_password() {
    let f = fixture();
    let coded = f.vault.entries(Filter::HasTotp);
    assert_eq!(titles(&coded), ["Bank", "Mail"]);
    assert!(coded.iter().all(|e| e.has_totp));
    assert_eq!(f.vault.count(&Filter::HasTotp), 2);
}

#[test]
fn tags_are_merged_without_case_counted_and_leave_out_the_bin() {
    let f = fixture();
    let tags: Vec<_> = f
        .vault
        .tags()
        .into_iter()
        .map(|t| (t.name, t.count))
        .collect();
    // "work" is on Git, Wiki, Mail and Diary; Old is in the recycle bin and does not count.
    assert_eq!(
        tags,
        [
            ("bank".to_string(), 1),
            ("Money".to_string(), 1),
            ("wiki".to_string(), 1),
            ("work".to_string(), 4),
        ]
    );
    for tag in f.vault.tags() {
        assert_eq!(f.vault.count(&Filter::Tag(tag.name.clone())), tag.count);
    }
}

#[test]
fn searching_within_a_group_is_direct_or_deep() {
    let f = fixture();
    // "a" is in Bank, Wiki, Mail, Vault ("vAult"), and Diary (but that group is not searched).
    let everywhere = f.vault.search("a");
    assert_eq!(titles(&everywhere), ["Bank", "Mail", "Vault"]);
    assert_eq!(
        titles(&f.vault.search_in("a", &Filter::All)),
        titles(&everywhere)
    );

    let direct = f.vault.search_in("i", &Filter::InGroup(f.work));
    assert_eq!(titles(&direct), ["Git", "Wiki"]);
    let deep = f.vault.search_in("i", &Filter::InGroupDeep(f.work));
    assert_eq!(titles(&deep), ["Git", "Mail", "Wiki"]);
    let only_deep = f.vault.search_in("i", &Filter::InGroupDeep(f.deep));
    assert_eq!(titles(&only_deep), ["Mail"]);
    assert_eq!(
        titles(&f.vault.search_in("bank", &Filter::InGroup(f.root))),
        ["Bank"]
    );
    assert!(
        f.vault
            .search_in("bank", &Filter::InGroupDeep(f.work))
            .is_empty()
    );
}

#[test]
fn a_scope_keeps_the_order_of_the_plain_search() {
    let f = fixture();
    let all = f.vault.search("i");
    let scoped = f.vault.search_in("i", &Filter::InGroupDeep(f.work));
    let expected: Vec<_> = all
        .iter()
        .filter(|e| scoped.iter().any(|s| s.id == e.id))
        .collect();
    assert_eq!(
        scoped.iter().map(|e| e.id).collect::<Vec<_>>(),
        expected.iter().map(|e| e.id).collect::<Vec<_>>()
    );
}

#[test]
fn searching_within_a_tag_or_the_code_list() {
    let f = fixture();
    // The tag is "work": Git, Wiki and Mail are searched; Diary is in an unsearched group.
    assert_eq!(
        titles(&f.vault.search_in("i", &Filter::Tag("WORK".into()))),
        ["Git", "Mail", "Wiki"]
    );
    assert_eq!(
        titles(&f.vault.search_in("a", &Filter::HasTotp)),
        ["Bank", "Mail"]
    );
    assert!(f.vault.search_in("git", &Filter::HasTotp).is_empty());
    assert!(
        f.vault
            .search_in("git", &Filter::Tag("bank".into()))
            .is_empty()
    );
    let _ = f.bank;
}

#[test]
fn a_plain_search_never_looks_into_the_bin_nor_into_a_group_with_searching_off() {
    let f = fixture();
    // The search without a group scope, and the tag scope, leave both out.
    assert!(f.vault.search("old").is_empty());
    assert!(f.vault.search_in("old", &Filter::All).is_empty());
    assert!(f.vault.search("diary").is_empty());
    assert!(f.vault.search_in("diary", &Filter::All).is_empty());
    assert!(
        f.vault
            .search_in("old", &Filter::Tag("work".into()))
            .is_empty()
    );
    assert!(
        f.vault
            .search_in("diary", &Filter::Tag("work".into()))
            .is_empty()
    );
    // A group that is not there matches nothing, and an empty query finds nothing.
    let nowhere = GroupId::from_uuid(uuid::Uuid::nil());
    assert!(
        f.vault
            .search_in("git", &Filter::InGroupDeep(nowhere))
            .is_empty()
    );
    assert!(f.vault.search_in("  ", &Filter::All).is_empty());
}

#[test]
fn a_group_scope_the_user_chose_is_searched_even_in_the_bin_or_with_searching_off() {
    let mut f = fixture();
    let bin = f.vault.recycle_bin().unwrap();
    let titles = |hits: Vec<vault::EntrySummary>| -> Vec<String> {
        hits.into_iter().map(|e| e.title).collect()
    };
    // The recycle bin itself, deep or not.
    assert_eq!(
        titles(f.vault.search_in("old", &Filter::InGroupDeep(bin))),
        ["Old"]
    );
    assert_eq!(
        titles(f.vault.search_in("OLD", &Filter::InGroup(bin))),
        ["Old"]
    );
    // The listing and the search agree on what is there.
    assert_eq!(f.vault.entries(Filter::InGroupDeep(bin)).len(), 1);
    // A group with searching off, direct and deep.
    assert_eq!(
        titles(f.vault.search_in("diary", &Filter::InGroup(f.private))),
        ["Diary"]
    );
    assert_eq!(
        titles(f.vault.search_in("diary", &Filter::InGroupDeep(f.private))),
        ["Diary"]
    );
    // Only what is in the chosen scope: other groups' entries do not leak in.
    assert!(
        f.vault
            .search_in("git", &Filter::InGroup(f.private))
            .is_empty()
    );
    assert!(
        f.vault
            .search_in("old", &Filter::InGroup(f.private))
            .is_empty()
    );
    // A folder inside the bin, and an entry in a subgroup of the bin, are found too.
    let folder = f.vault.add_group(bin, NewGroup::new("Old folder")).unwrap();
    f.vault
        .add_entry(
            folder,
            NewEntry::new("Buried").with_url("https://x.example"),
        )
        .unwrap();
    assert_eq!(
        titles(f.vault.search_in("buried", &Filter::InGroupDeep(folder))),
        ["Buried"]
    );
    assert_eq!(
        titles(f.vault.search_in("buried", &Filter::InGroupDeep(bin))),
        ["Buried"]
    );
    assert!(
        f.vault
            .search_in("buried", &Filter::InGroup(bin))
            .is_empty()
    );
    // Same order and matching as `search`: title hits first, then by title; several terms.
    f.vault
        .add_entry(f.private, NewEntry::new("Alpha diary note"))
        .unwrap();
    f.vault
        .add_entry(f.private, NewEntry::new("Zed").with_notes("my diary"))
        .unwrap();
    assert_eq!(
        titles(f.vault.search_in("diary", &Filter::InGroup(f.private))),
        ["Alpha diary note", "Diary", "Zed"]
    );
    assert_eq!(
        titles(f.vault.search_in("diary note", &Filter::InGroup(f.private))),
        ["Alpha diary note"]
    );
    // The kept index follows changes to the database.
    f.vault
        .add_entry(f.private, NewEntry::new("Diary two"))
        .unwrap();
    assert_eq!(
        f.vault
            .search_in("diary", &Filter::InGroup(f.private))
            .len(),
        4
    );
    // Searching turned back on: the plain search sees the group again.
    f.vault
        .update_group(
            f.private,
            GroupChanges::new().with_searching(GroupSetting::Enabled),
        )
        .unwrap();
    assert_eq!(f.vault.search("diary").len(), 4);
}

#[test]
fn the_fields_of_a_one_time_password_setup_say_so() {
    let f = fixture();
    let view = f.vault.entry(f.bank).unwrap();
    let otp: Vec<_> = view
        .fields
        .iter()
        .filter(|field| field.is_one_time_password())
        .map(|field| field.name.as_str())
        .collect();
    assert_eq!(otp, ["otp"]);
    let field = |name: &str| vault::FieldView {
        name: name.into(),
        protected: false,
        value: None,
    };
    for name in [
        "otp",
        "TOTP Seed",
        "TOTP Settings",
        "TimeOtp-Length",
        "HmacOtp-Counter",
    ] {
        assert!(field(name).is_one_time_password(), "{name}");
    }
    for name in ["Pin", "OTP", "Recovery key", "timeotp-x"] {
        assert!(!field(name).is_one_time_password(), "{name}");
    }
}
