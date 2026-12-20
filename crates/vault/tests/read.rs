//! The read side against real databases from `samples/`.

mod common;

use common::*;
use vault::{Error, Filter, Icon, Vault};

const RICH: &str = "keepassxc/xml-rich";
const DEMO: &str = "keepass2/keepassxc-demo";

// ---- groups -------------------------------------------------------------------------------

#[test]
fn tree_shape_and_counts() {
    let vault = open_sample(RICH);
    let root = vault.groups().root;
    assert_eq!(root.name, "Rich sample root");
    assert_eq!((root.entry_count, root.total_count), (1, 5));
    assert!(root.is_expanded && !root.is_recycle_bin);
    assert_eq!(root.icon, Icon::BuiltIn(48));

    let names: Vec<_> = root.children.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, ["Accounts", "Archive", "Recycle Bin"]);

    let accounts = &root.children[0];
    assert_eq!((accounts.entry_count, accounts.total_count), (2, 3));
    assert!(matches!(accounts.icon, Icon::Custom(_)));

    let nested = &accounts.children[0];
    assert_eq!(nested.name, "Nested");
    assert_eq!((nested.entry_count, nested.total_count), (0, 1));

    let deeper = &nested.children[0];
    assert_eq!(deeper.name, "Deeper");
    assert_eq!((deeper.entry_count, deeper.total_count), (1, 1));
    assert!(!deeper.is_expanded, "the file collapses this group");
    assert!(deeper.children.is_empty());

    let archive = &root.children[1];
    assert_eq!((archive.entry_count, archive.total_count), (0, 0));

    let bin = &root.children[2];
    assert_eq!((bin.entry_count, bin.total_count), (1, 1));
    assert_eq!(bin.icon, Icon::BuiltIn(43));
}

#[test]
fn counts_add_up_in_a_bigger_database() {
    let vault = open_sample(DEMO);
    let root = vault.groups().root;
    assert_eq!(root.name, "Passwords");
    assert_eq!((root.entry_count, root.total_count), (1, 33));
    let internet = root.children.iter().find(|g| g.name == "Internet").unwrap();
    assert_eq!((internet.entry_count, internet.total_count), (7, 26));
    let sub: u32 = internet.children.iter().map(|g| g.total_count).sum();
    assert_eq!(internet.entry_count + sub, internet.total_count);
    let social = internet
        .children
        .iter()
        .find(|g| g.name == "Social")
        .unwrap();
    assert_eq!(social.entry_count, 9);
}

#[test]
fn group_view_path_parent_and_notes() {
    let vault = open_sample(RICH);
    let root = vault.groups().root.id;

    let root_view = vault.group(root).unwrap();
    assert!(root_view.path.is_empty());
    assert_eq!(root_view.parent, None);
    assert_eq!(root_view.name, "Rich sample root");

    let deeper = vault.group(group_id(&vault, "Deeper")).unwrap();
    assert_eq!(deeper.path, ["Accounts", "Nested", "Deeper"]);
    let nested = vault.group(deeper.parent.unwrap()).unwrap();
    assert_eq!(nested.name, "Nested");
    assert_eq!(nested.path, ["Accounts", "Nested"]);
    let accounts = vault.group(nested.parent.unwrap()).unwrap();
    assert_eq!(accounts.parent, Some(root));
    assert_eq!(accounts.notes, "Group notes\nline two");
    assert!(matches!(accounts.icon, Icon::Custom(_)));
    assert!(accounts.times.created.is_some() && accounts.times.modified.is_some());
    assert_eq!(accounts.times.expires, None);

    let missing = "11111111-2222-3333-4444-555555555555".parse().unwrap();
    assert!(matches!(vault.group(missing), Err(Error::GroupNotFound(id)) if id == missing));
}

#[test]
fn searchable_follows_the_file_and_is_inherited() {
    let vault = open_sample(RICH);
    let searchable = |name: &str| vault.group(group_id(&vault, name)).unwrap().searchable;
    assert!(searchable("Rich sample root"), "unset on the root: true");
    assert!(searchable("Accounts"), "explicitly true");
    assert!(searchable("Nested"), "unset: inherited from Accounts");
    assert!(searchable("Deeper"));
    assert!(!searchable("Archive"), "explicitly false");
    assert!(!searchable("Recycle Bin"), "explicitly false");
}

// ---- recycle bin and filters --------------------------------------------------------------

#[test]
fn recycle_bin_is_found_and_left_out_of_all() {
    let vault = open_sample(RICH);
    let bin = vault.recycle_bin().expect("the sample has a recycle bin");
    assert_eq!(bin, group_id(&vault, "Recycle Bin"));
    let flagged: Vec<_> = vault
        .groups()
        .root
        .children
        .iter()
        .filter(|g| g.is_recycle_bin)
        .map(|g| g.id)
        .collect();
    assert_eq!(flagged, [bin]);

    let all = vault.entries(Filter::All);
    assert!(!titles(&all).contains(&"Binned entry"));
    let binned = vault.entries(Filter::InGroup(bin));
    assert_eq!(titles(&binned), ["Binned entry"]);
    assert_eq!(binned[0].group_path, ["Recycle Bin"]);

    let demo = open_sample(DEMO);
    assert_eq!(demo.entries(Filter::All).len(), 33 - 1);
    assert!(demo.recycle_bin().is_some());

    let none = open_sample("keepass2/keepasskit-attachments");
    assert_eq!(none.recycle_bin(), None);
}

#[test]
fn filters() {
    let vault = open_sample(RICH);
    let root = vault.groups().root.id;
    let accounts = group_id(&vault, "Accounts");
    let bin = vault.recycle_bin().unwrap();

    // File order: a group's own entries first, then its subgroups depth-first.
    let all = vault.entries(Filter::All);
    assert_eq!(
        titles(&all),
        [
            "Legacy TOTP settings",
            "TOTP and custom fields",
            "Passkey-style fields",
            "Deep entry"
        ]
    );
    assert_eq!(all[0].group, root);
    assert!(all[0].group_path.is_empty());
    assert_eq!(all[3].group_path, ["Accounts", "Nested", "Deeper"]);

    assert_eq!(
        titles(&vault.entries(Filter::InGroup(root))),
        ["Legacy TOTP settings"]
    );
    assert_eq!(
        titles(&vault.entries(Filter::InGroup(accounts))),
        ["TOTP and custom fields", "Passkey-style fields"]
    );
    assert_eq!(
        titles(&vault.entries(Filter::InGroupDeep(accounts))),
        [
            "TOTP and custom fields",
            "Passkey-style fields",
            "Deep entry"
        ]
    );
    // A deep filter on the root takes in whatever is below it, the bin too.
    let deep_root = vault.entries(Filter::InGroupDeep(root));
    assert_eq!(deep_root.len(), 5);
    assert_eq!(titles(&deep_root).last(), Some(&"Binned entry"));
    assert_eq!(
        titles(&vault.entries(Filter::InGroupDeep(bin))),
        ["Binned entry"]
    );

    assert_eq!(
        titles(&vault.entries(Filter::Tag("2fa".into()))),
        ["Legacy TOTP settings", "TOTP and custom fields"]
    );
    assert_eq!(
        vault.entries(Filter::Tag("2FA".into())).len(),
        2,
        "case-insensitive"
    );
    assert_eq!(
        titles(&vault.entries(Filter::Tag("multi word tag".into()))),
        ["TOTP and custom fields"]
    );
    assert!(vault.entries(Filter::Tag("nothing".into())).is_empty());

    let missing = "11111111-2222-3333-4444-555555555555".parse().unwrap();
    assert!(vault.entries(Filter::InGroup(missing)).is_empty());
    assert!(vault.entries(Filter::InGroupDeep(missing)).is_empty());
}

#[test]
fn filters_on_the_demo_database() {
    let vault = open_sample(DEMO);
    let internet = group_id(&vault, "Internet");
    assert_eq!(vault.entries(Filter::InGroup(internet)).len(), 7);
    assert_eq!(vault.entries(Filter::InGroupDeep(internet)).len(), 26);
    assert_eq!(
        titles(&vault.entries(Filter::Tag("Important".into()))),
        ["GitHub"]
    );
    let passkey = vault.entries(Filter::Tag("passkey".into()));
    assert_eq!(titles(&passkey), ["Sample Entry"]);
    assert_eq!(passkey[0].tags, ["Internet", "Passkey"]);
}

// ---- entries ------------------------------------------------------------------------------

#[test]
fn entry_view_of_a_rich_entry() {
    let vault = open_sample(RICH);
    let id = entry_id(&vault, "TOTP and custom fields");
    let view = vault.entry(id).unwrap();

    let s = &view.summary;
    assert_eq!(s.id, id);
    assert_eq!(
        (s.title.as_str(), s.username.as_str()),
        ("TOTP and custom fields", "tester")
    );
    assert_eq!(s.url, "https://login.example.com");
    assert_eq!(s.group_path, ["Accounts"]);
    assert_eq!(s.tags, ["2fa", "multi word tag", "work"]);
    assert!(matches!(s.icon, Icon::Custom(_)));
    assert!(s.has_totp && !s.has_attachments);
    assert!(s.hidden.is_empty());

    let field = |name: &str| view.fields.iter().find(|f| f.name == name).unwrap();
    assert_eq!(field("Account ID").value.as_deref(), Some("ACC-0042"));
    assert!(!field("Account ID").protected);
    assert_eq!(field("Empty custom").value.as_deref(), Some(""));
    assert_eq!(
        field("KP2A_URL_1").value.as_deref(),
        Some("https://alt.example.com")
    );
    for name in ["Recovery codes", "otp"] {
        assert!(field(name).protected, "{name}");
        assert_eq!(field(name).value, None, "{name}");
    }
    for standard in ["Title", "UserName", "URL", "Notes", "Password"] {
        assert!(
            view.fields.iter().all(|f| f.name != standard),
            "{standard} repeated"
        );
    }

    // KeePassXC wrote the notes as protected in this sample.
    assert!(view.notes_hidden);
    assert_eq!(view.notes, "");

    assert_eq!(view.history.len(), 2);
    assert!(view.attachments.is_empty());
    assert!(view.times.created.unwrap() < view.times.modified.unwrap());
    assert!(view.times.expires.is_some(), "the Expires flag is on");
    assert_eq!(view.times.modified, s.modified);

    let missing = "11111111-2222-3333-4444-555555555555".parse().unwrap();
    assert!(matches!(vault.entry(missing), Err(Error::EntryNotFound(m)) if m == missing));
}

#[test]
fn expiry_only_when_the_flag_is_on() {
    let vault = open_sample(RICH);
    let flagged = vault
        .entry(entry_id(&vault, "TOTP and custom fields"))
        .unwrap();
    let plain = vault.entry(entry_id(&vault, "Deep entry")).unwrap();
    assert!(flagged.times.expires.is_some());
    assert_eq!(plain.times.expires, None);
}

#[test]
fn attachments_are_listed_with_their_size() {
    let vault = open_sample(DEMO);
    let view = vault.entry(entry_id(&vault, "Sample Entry")).unwrap();
    assert!(view.summary.has_attachments);
    let attachments: Vec<_> = view
        .attachments
        .iter()
        .map(|a| (a.name.as_str(), a.size))
        .collect();
    assert_eq!(
        attachments,
        [("attachment.txt", 718), ("bookstore.xml", 3646)]
    );

    let ssh = vault.entry(entry_id(&vault, "SSH key")).unwrap();
    let names: Vec<_> = ssh.attachments.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["id_rsa", "id_rsa.pub"]);

    let dropbox = vault.entry(entry_id(&vault, "Dropbox")).unwrap();
    assert!(!dropbox.summary.has_attachments && dropbox.attachments.is_empty());

    let kit = open_sample("keepass2/keepasskit-attachments");
    let entry = kit.entry(kit.entries(Filter::All)[0].id).unwrap();
    assert!(entry.summary.has_attachments);
    assert_eq!(entry.summary.title, "Entry");
    let attachments: Vec<_> = entry
        .attachments
        .iter()
        .map(|a| (a.name.as_str(), a.size))
        .collect();
    assert_eq!(attachments, [("Empty.xml", 10694), ("New.rtf", 155)]);
}

#[test]
fn history_is_listed_in_file_order() {
    let vault = open_sample(DEMO);
    let phone = vault.entry(entry_id(&vault, "Mobile Phone")).unwrap();
    let indexes: Vec<_> = phone.history.iter().map(|h| h.index).collect();
    assert_eq!(indexes, [0, 1, 2, 3]);
    assert_eq!(
        phone.history[0].title, "Mobile PIN",
        "an old version had another title"
    );
    assert!(
        phone
            .history
            .windows(2)
            .all(|w| w[0].modified <= w[1].modified)
    );
    assert!(phone.history.iter().all(|h| h.modified.is_some()));

    let github = vault.entry(entry_id(&vault, "GitHub")).unwrap();
    assert_eq!(github.history.len(), 5);
    let dropbox = vault.entry(entry_id(&vault, "Dropbox")).unwrap();
    assert!(dropbox.history.is_empty());
}

#[test]
fn has_totp_marks_the_entries_with_a_totp_field() {
    let otp = open_sample("keepassxc/kdbxrs-otp");
    let entries = otp.entries(Filter::All);
    assert_eq!(entries.len(), 1);
    assert!(entries[0].has_totp);
    let view = otp.entry(entries[0].id).unwrap();
    let field = view.fields.iter().find(|f| f.name == "otp").unwrap();
    assert!(field.protected && field.value.is_none());

    let vault = open_sample(RICH);
    let has = |title: &str| {
        vault
            .entries(Filter::All)
            .into_iter()
            .find(|e| e.title == title)
            .unwrap()
            .has_totp
    };
    assert!(has("Legacy TOTP settings"), "`TOTP Seed`");
    assert!(has("TOTP and custom fields"), "`otp`");
    assert!(!has("Passkey-style fields"));
    assert!(!has("Deep entry"));
    let legacy = vault
        .entry(entry_id(&vault, "Legacy TOTP settings"))
        .unwrap();
    let seed = legacy
        .fields
        .iter()
        .find(|f| f.name == "TOTP Seed")
        .unwrap();
    assert!(seed.protected && seed.value.is_none());
    let settings = legacy
        .fields
        .iter()
        .find(|f| f.name == "TOTP Settings")
        .unwrap();
    assert_eq!(settings.value.as_deref(), Some("30;8"));
}

// ---- no secret leaves --------------------------------------------------------------------

fn group_ids(node: &vault::GroupNode, out: &mut Vec<vault::GroupId>) {
    out.push(node.id);
    for child in &node.children {
        group_ids(child, out);
    }
}

/// Print everything the vault returns for the database (group tree, every group view, every
/// list row and entry view, the vault itself, the credentials and some errors) and look for any
/// password, any value of an always-hidden field and any protected value in the text.
fn assert_no_secret_in_debug_output(name: &str) {
    let path = samples().join(format!("{name}.kdbx"));
    let secrets = secrets_of(&path);
    let vault = open_sample(name);
    let credentials = credentials(&path);

    // (The credentials are checked in `lifecycle.rs`: their Debug text names the field
    // "password", which would collide with a sample whose password is that word.)
    let mut printed = format!("{:?}\n{:?}\n", vault.groups(), vault);
    let mut ids = Vec::new();
    group_ids(&vault.groups().root, &mut ids);
    for id in ids {
        printed += &format!("{:?}\n", vault.group(id).unwrap());
    }
    for summary in vault.entries(Filter::InGroupDeep(vault.groups().root.id)) {
        printed += &format!("{summary:?}\n");
        printed += &format!("{:?}\n", vault.entry(summary.id).unwrap());
    }
    // Error values, from lookups and from opening the database the wrong way.
    let missing = "11111111-2222-3333-4444-555555555555";
    printed += &format!("{:?}\n", vault.entry(missing.parse().unwrap()).unwrap_err());
    printed += &format!("{:?}\n", vault.group(missing.parse().unwrap()).unwrap_err());
    let bytes = std::fs::read(&path).unwrap();
    let wrong = vault::Credentials::password("not-the-password");
    printed += &format!("{:?}\n", Vault::from_bytes(&bytes, &wrong).unwrap_err());
    printed += &format!(
        "{:?}\n",
        Vault::from_bytes(&bytes[..bytes.len() / 2], &credentials).unwrap_err()
    );
    printed += &format!(
        "{:?}\n",
        Vault::from_bytes(&bytes, &vault::Credentials::default()).unwrap_err()
    );
    printed += &format!(
        "{:?}\n",
        Vault::open(path.with_extension("nope"), &credentials).unwrap_err()
    );

    for secret in &secrets {
        assert!(
            !printed.contains(secret.as_str()),
            "{name}: a secret leaked: {secret:?}"
        );
    }
}

#[test]
fn no_protected_value_appears_in_debug_output() {
    for name in [
        RICH,
        DEMO,
        "keepassxc/kdbxrs-otp",
        "keepass2/keepasskit-attachments",
        "keepass2/kdbxweb-demo-kdbx31",
    ] {
        assert_no_secret_in_debug_output(name);
    }
}

#[test]
fn the_known_passwords_of_the_rich_sample_stay_inside() {
    let vault = open_sample(RICH);
    let mut printed = String::new();
    for summary in vault.entries(Filter::InGroupDeep(vault.groups().root.id)) {
        printed += &format!("{summary:?}{:?}", vault.entry(summary.id).unwrap());
    }
    for secret in [
        "current-password",
        "oldest-password",
        "older-password",
        "JBSWY3DPEHPK3PXP",
        "GEZDGNBVGY3TQOJQ",
        "1111-2222",
    ] {
        assert!(!printed.contains(secret), "{secret} leaked");
    }
    // The check means something: the visible data is in the text.
    assert!(printed.contains("ACC-0042") && printed.contains("tester"));
}

// ---- other formats ------------------------------------------------------------------------

#[test]
fn kdbx31_with_password_and_key_file() {
    let vault = open_sample("keepass2/kdbxweb-demo-kdbx31");
    let entries = vault.entries(Filter::All);
    assert!(!entries.is_empty());
    assert!(
        entries
            .iter()
            .all(|e| !e.title.is_empty() || !e.username.is_empty())
    );
    let root = vault.groups().root;
    assert_eq!(
        root.total_count,
        n(vault.entries(Filter::InGroupDeep(root.id)).len())
    );
}

#[test]
fn kdbx31_with_password_only() {
    let vault = open_sample("keepass2/keepassxc-newdatabase-kdbx31");
    let root = vault.groups().root;
    assert_eq!(root.name, "NewDatabase");
    assert_eq!((root.entry_count, root.total_count), (1, 2));
    let names: Vec<_> = root.children.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "General",
            "Windows",
            "Network",
            "Internet",
            "eMail",
            "Homebanking"
        ]
    );
    assert_eq!(vault.recycle_bin(), None);

    let all = vault.entries(Filter::All);
    assert_eq!(titles(&all), ["Sample Entry", "Subgroup Entry"]);
    assert_eq!(all[0].username, "User Name");
    assert_eq!(all[0].url, "http://www.somesite.com/");
    assert!(all[0].group_path.is_empty());
    assert!(all[0].has_totp && all[0].has_attachments);
    assert_eq!(all[1].group_path, ["Homebanking", "Subgroup"]);
    assert_eq!(all[1].username, "Bank User Name");

    let sample = vault.entry(all[0].id).unwrap();
    assert_eq!(sample.notes, "Notes");
    assert_eq!(sample.history.len(), 6);
    let attachments: Vec<_> = sample
        .attachments
        .iter()
        .map(|a| (a.name.as_str(), a.size))
        .collect();
    assert_eq!(attachments, [("Sample attachment.txt", 15)]);
    let seed = sample
        .fields
        .iter()
        .find(|f| f.name == "TOTP Seed")
        .unwrap();
    assert!(seed.protected && seed.value.is_none());
    let settings = sample
        .fields
        .iter()
        .find(|f| f.name == "TOTP Settings")
        .unwrap();
    assert_eq!(settings.value.as_deref(), Some("30;6"));
}

#[test]
fn key_file_databases_open() {
    for name in [
        "keepassxc/keyfile",
        "keepass2/gokeepasslib-keyfile",
        "keepass2/pykeepass-test4",
    ] {
        let vault = open_sample(name);
        let root = vault.groups().root;
        assert_eq!(
            root.total_count,
            n(vault.entries(Filter::InGroupDeep(root.id)).len()),
            "{name}"
        );
    }
}

#[test]
fn every_sample_opens_and_reads_consistently() {
    let files = all_samples();
    assert!(!files.is_empty(), "no samples found under samples/");
    for path in files {
        let vault = Vault::open(&path, &credentials(&path))
            .unwrap_or_else(|e| panic!("{} does not open: {e}", path.display()));
        let root = vault.groups().root;
        let deep = vault.entries(Filter::InGroupDeep(root.id));
        assert_eq!(root.total_count, n(deep.len()), "{}", path.display());
        for summary in deep {
            let view = vault.entry(summary.id).unwrap();
            assert_eq!(view.summary, summary, "{}", path.display());
        }
    }
}

// ---- errors -------------------------------------------------------------------------------

#[test]
fn wrong_password_is_told_from_a_damaged_file() {
    let path = samples().join(format!("{RICH}.kdbx"));
    let good = credentials(&path);
    let bytes = std::fs::read(&path).unwrap();

    let wrong = vault::Credentials::password("not-the-password");
    assert!(matches!(
        Vault::from_bytes(&bytes, &wrong),
        Err(Error::WrongCredentials)
    ));
    assert!(matches!(
        Vault::open(&path, &wrong),
        Err(Error::WrongCredentials)
    ));

    // A key file the database does not use is wrong credentials as well.
    let with_key = vault::Credentials::password("keedex-test")
        .with_key_file(std::fs::read(samples().join("keepassxc/keyfile.key")).unwrap());
    assert!(matches!(
        Vault::from_bytes(&bytes, &with_key),
        Err(Error::WrongCredentials)
    ));

    assert!(matches!(
        Vault::from_bytes(&bytes, &vault::Credentials::default()),
        Err(Error::NoCredentials)
    ));

    assert!(matches!(
        Vault::from_bytes(b"not a database", &good),
        Err(Error::InvalidFile(_))
    ));
    assert!(matches!(
        Vault::from_bytes(&[], &good),
        Err(Error::InvalidFile(_))
    ));
    assert!(matches!(
        Vault::from_bytes(&bytes[..bytes.len() / 2], &good),
        Err(Error::InvalidFile(_))
    ));
}

#[test]
fn wrong_password_on_kdbx3() {
    let path = samples().join("keepass2/keepassxc-newdatabase-kdbx31.kdbx");
    let wrong = vault::Credentials::password("not-the-password");
    assert!(matches!(
        Vault::open(&path, &wrong),
        Err(Error::WrongCredentials)
    ));
    // A KDBX 3 file cut inside its header is damaged, not locked. (Damage to the payload with
    // the right key is damaged too; `errors.rs` covers that for every KDBX 3 sample.)
    let good = credentials(&path);
    let bytes = std::fs::read(&path).unwrap();
    assert!(matches!(
        Vault::from_bytes(&bytes[..120], &good),
        Err(Error::InvalidFile(_))
    ));
}

#[test]
fn a_missing_file_is_an_io_error_with_its_path() {
    let path = samples().join("nothing-here.kdbx");
    match Vault::open(&path, &vault::Credentials::password("x")) {
        Err(Error::Io {
            path: reported,
            source,
        }) => {
            assert_eq!(reported, path);
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        }
        other => panic!("expected an io error, got {other:?}"),
    }
}
