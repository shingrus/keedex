//! `Vault::search`: what it matches, what it never matches, where it looks, and in what order.

mod common;

use std::collections::HashSet;

use common::*;
use kdbx::db::{Value, fields};
use vault::{Credentials, EntryId, Filter, StandardField, Vault};

const PASSWORD: &str = "search-test";

/// Build a database with `kdbx`, save it, and open it with the vault.
fn build(edit: impl FnOnce(&mut kdbx::Database)) -> Vault {
    let mut db = kdbx::new_database("Search");
    edit(&mut db);
    let credentials = Credentials::password(PASSWORD);
    let bytes = kdbx::save(&db, &credentials).unwrap();
    Vault::from_bytes(&bytes, &credentials).unwrap()
}

/// A database with one entry in the root whose fields the closure sets.
fn one(edit: impl FnOnce(&mut kdbx::db::EntryMut<'_>)) -> Vault {
    build(|db| {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, "Subject");
        edit(&mut entry);
    })
}

fn found(vault: &Vault, query: &str) -> usize {
    vault.search(query).len()
}

// ---- what is searched ---------------------------------------------------------------------

#[test]
fn each_searched_field_matches() {
    let vault = one(|e| {
        e.set_unprotected(fields::USERNAME, "alice.user");
        e.set_unprotected(fields::URL, "https://example.org/login");
        e.set_unprotected(fields::NOTES, "remember the wolf\nsecond line");
        e.tags.push("work stuff".into());
        e.set_unprotected("Recovery question", "first pet: Rex");
        e.add_attachment("scan.pdf", Value::unprotected(b"data".to_vec()));
    });
    for query in [
        "subject",     // title
        "alice",       // user name
        "example.org", // URL
        "work",        // tag
        "wolf",        // notes
        "second",      // later line of the notes
        "recovery",    // custom field name
        "rex",         // custom field value
        "scan.pdf",    // attachment name
        "SCAN.PDF",    // case
        "ject",        // a substring, not a prefix
        "stuff",       // second word of a tag
    ] {
        assert_eq!(found(&vault, query), 1, "{query}");
    }
    assert_eq!(found(&vault, "nothing like it"), 0);
    assert_eq!(found(&vault, "zebra"), 0);
}

#[test]
fn the_result_is_the_summary_the_list_shows() {
    let vault = one(|e| {
        e.set_unprotected(fields::USERNAME, "alice");
        e.tags.push("t".into());
    });
    let hits = vault.search("alice");
    let listed = vault.entries(Filter::All);
    assert_eq!(hits, listed);
}

#[test]
fn terms_are_anded_across_fields() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut a = root.add_entry();
        a.set_unprotected(fields::TITLE, "Alpha");
        a.set_unprotected(fields::USERNAME, "carol");
        a.set_unprotected(fields::URL, "https://one.example");
        a.tags.push("blue".into());
        let mut b = root.add_entry();
        b.set_unprotected(fields::TITLE, "Beta");
        b.set_unprotected(fields::USERNAME, "carol");
        b.set_unprotected(fields::URL, "https://two.example");
        b.set_unprotected(fields::NOTES, "blue sky");
    });
    assert_eq!(found(&vault, "carol"), 2);
    assert_eq!(titles(&vault.search("carol one")), ["Alpha"]);
    assert_eq!(titles(&vault.search("blue  TWO")), ["Beta"]);
    assert_eq!(titles(&vault.search("  carol\tblue\n")).len(), 2);
    assert_eq!(found(&vault, "carol one two"), 0);
    assert_eq!(found(&vault, "alpha two"), 0);
    // Two terms in one field, in either order.
    assert_eq!(found(&vault, "sky blue"), 1);
}

#[test]
fn a_term_does_not_match_across_two_fields() {
    let vault = one(|e| e.set_unprotected(fields::USERNAME, "name"));
    // Title "Subject" and user name "name" are next to each other in the index.
    assert_eq!(found(&vault, "subjectname"), 0);
    assert_eq!(found(&vault, "tname"), 0);
    assert_eq!(found(&vault, "subject name"), 1);
}

#[test]
fn case_and_non_ascii() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut a = root.add_entry();
        a.set_unprotected(fields::TITLE, "über Konto");
        let mut b = root.add_entry();
        b.set_unprotected(fields::TITLE, "Привет мир");
        b.set_unprotected(fields::NOTES, "Straße в городе");
        let mut c = root.add_entry();
        c.set_unprotected(fields::TITLE, "ΟΔΟΣ Αθηνών");
    });
    assert_eq!(titles(&vault.search("ÜBER")), ["über Konto"]);
    assert_eq!(titles(&vault.search("über")), ["über Konto"]);
    assert_eq!(titles(&vault.search("ПРИВЕТ")), ["Привет мир"]);
    assert_eq!(titles(&vault.search("привет МИР")), ["Привет мир"]);
    assert_eq!(titles(&vault.search("ГОРОДЕ")), ["Привет мир"]);
    assert_eq!(titles(&vault.search("STRASSE")).len(), 0, "ß is not ss");
    assert_eq!(titles(&vault.search("STRAßE")), ["Привет мир"]);
    // Greek final sigma, whichever way it is typed and wherever the term ends.
    assert_eq!(titles(&vault.search("οδος")), ["ΟΔΟΣ Αθηνών"]);
    assert_eq!(titles(&vault.search("οδοσ")), ["ΟΔΟΣ Αθηνών"]);
    assert_eq!(titles(&vault.search("ΟΔΟΣ")), ["ΟΔΟΣ Αθηνών"]);
}

// ---- what is never searched ---------------------------------------------------------------

#[test]
fn passwords_are_never_matched() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut protected = root.add_entry();
        protected.set_unprotected(fields::TITLE, "Protected pw");
        protected.set_protected(fields::PASSWORD, "ProtectedPassw0rd");
        let mut plain = root.add_entry();
        plain.set_unprotected(fields::TITLE, "Plain pw");
        plain.set_unprotected(fields::PASSWORD, "UnprotectedPassw0rd");
    });
    assert_eq!(found(&vault, "Passw0rd"), 0);
    assert_eq!(found(&vault, "ProtectedPassw0rd"), 0);
    assert_eq!(found(&vault, "unprotectedpassw0rd"), 0);
    assert_eq!(found(&vault, "pw passw0rd"), 0);
    assert_eq!(found(&vault, "pw"), 2, "the titles are searched");
}

#[test]
fn protected_standard_fields_are_not_searched() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_protected(fields::TITLE, "HiddenTitle");
        e.set_protected(fields::USERNAME, "hidden-user");
        e.set_protected(fields::URL, "https://hidden.example");
        e.set_protected(fields::NOTES, "hidden notes text");
        e.set_unprotected("Visible", "visible value");
    });
    for query in ["hiddentitle", "hidden-user", "hidden.example", "notes text"] {
        assert_eq!(found(&vault, query), 0, "{query}");
    }
    // The entry itself can still be found by what is not protected.
    let hits = vault.search("visible");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].title, "");
}

#[test]
fn a_protected_custom_field_value_is_not_searched_but_its_name_is() {
    let vault = one(|e| {
        e.set_protected("Security answer", "Fluffernutter");
        e.set_unprotected("Nickname", "Bubbles");
    });
    assert_eq!(found(&vault, "fluffernutter"), 0);
    assert_eq!(found(&vault, "flu"), 0);
    assert_eq!(found(&vault, "bubbles"), 1);
    assert_eq!(
        found(&vault, "security answer"),
        1,
        "the name is shown anyway"
    );
}

#[test]
fn hidden_otp_and_passkey_fields_are_not_searched_even_when_unprotected() {
    let hidden = [
        "otp",
        "TOTP Seed",
        "TimeOtp-Secret",
        "TimeOtp-Secret-Hex",
        "TimeOtp-Secret-Base32",
        "TimeOtp-Secret-Base64",
        "HmacOtp-Secret",
        "HmacOtp-Secret-Hex",
        "HmacOtp-Secret-Base32",
        "HmacOtp-Secret-Base64",
        "KPEX_PASSKEY_PRIVATE_KEY_PEM",
    ];
    for name in hidden {
        let vault = one(|e| {
            e.set_unprotected(name, "JBSWY3DPEHPK3PXP");
            e.set_unprotected("TimeOtp-Length", "8");
        });
        assert_eq!(found(&vault, "JBSWY3DP"), 0, "{name}");
        assert_eq!(found(&vault, "otpauth"), 0, "{name}");
        assert_eq!(
            found(&vault, "8"),
            1,
            "a visible field of the same entry: {name}"
        );
    }
    let vault = one(|e| {
        e.set_unprotected(
            "otp",
            "otpauth://totp/Example:me?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        );
    });
    for query in [
        "secret",
        "otpauth",
        "JBSWY3DPEHPK3PXP",
        "issuer",
        "totp/example",
    ] {
        assert_eq!(found(&vault, query), 0, "{query}");
    }
}

#[test]
fn history_is_not_searched() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "Current title");
        e.set_unprotected(fields::USERNAME, "old-user");
        e.set_unprotected(fields::NOTES, "ancient memo");
        e.set_unprotected("Old field", "ancient datum");
        e.add_attachment("old.bin", Value::unprotected(b"x".to_vec()));
        e.edit_tracking(|e| {
            e.set_unprotected(fields::TITLE, "Newer title");
            e.set_unprotected(fields::USERNAME, "new-user");
            e.set_unprotected(fields::NOTES, "fresh memo");
            e.set_unprotected("Old field", "fresh datum");
        });
    });
    let id = vault.entries(Filter::All)[0].id;
    assert_eq!(vault.entry(id).unwrap().history.len(), 1, "has a history");
    assert_eq!(found(&vault, "newer"), 1);
    assert_eq!(found(&vault, "new-user fresh memo fresh datum"), 1);
    for stale in ["current", "old-user", "ancient"] {
        assert_eq!(found(&vault, stale), 0, "{stale}");
    }
    assert_eq!(
        found(&vault, "old.bin"),
        1,
        "attachments of the entry itself"
    );
}

// ---- scope --------------------------------------------------------------------------------

#[test]
fn the_recycle_bin_is_excluded_at_any_depth() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut kept = root.add_entry();
        kept.set_unprotected(fields::TITLE, "needle kept");
        let mut bin = root.add_group();
        bin.name = "Recycle Bin".into();
        let bin_id = bin.id().uuid();
        let mut binned = bin.add_entry();
        binned.set_unprotected(fields::TITLE, "needle binned");
        let mut deep = bin.add_group();
        deep.name = "Deeper".into();
        let mut deeper = deep.add_group();
        deeper.name = "Deepest".into();
        let mut e = deeper.add_entry();
        e.set_unprotected(fields::TITLE, "needle deep in the bin");
        db.meta.recyclebin_enabled = Some(true);
        db.meta.recyclebin_uuid = Some(bin_id);
    });
    assert!(vault.recycle_bin().is_some());
    assert_eq!(titles(&vault.search("needle")), ["needle kept"]);
}

#[test]
fn without_a_recycle_bin_nothing_is_excluded_for_it() {
    // The same rule as `Filter::All`: a group that is not the bin is an ordinary group.
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut group = root.add_group();
        group.name = "Recycle Bin".into();
        let mut e = group.add_entry();
        e.set_unprotected(fields::TITLE, "needle");
        db.meta.recyclebin_enabled = Some(false);
    });
    assert_eq!(found(&vault, "needle"), 1);
}

#[test]
fn enable_searching_is_inherited_and_can_be_set_back() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let entry = |g: &mut kdbx::db::GroupMut<'_>, title: &str| {
            g.add_entry().set_unprotected(fields::TITLE, title);
        };
        entry(&mut root, "needle in root");
        let mut off = root.add_group();
        off.name = "Off".into();
        off.enable_searching = Some(false);
        entry(&mut off, "needle in Off");
        let mut child = off.add_group();
        child.name = "Child".into();
        entry(&mut child, "needle in Child, inherits off");
        let mut on = child.add_group();
        on.name = "On".into();
        on.enable_searching = Some(true);
        entry(&mut on, "needle in On, set back to on");
        let mut below = on.add_group();
        below.name = "Below".into();
        entry(&mut below, "needle in Below, inherits on");
        let mut off_again = below.add_group();
        off_again.name = "OffAgain".into();
        off_again.enable_searching = Some(false);
        entry(&mut off_again, "needle in OffAgain");
        let mut plain = root.add_group();
        plain.name = "Plain".into();
        entry(&mut plain, "needle in Plain");
        let mut explicit_on = root.add_group();
        explicit_on.name = "ExplicitOn".into();
        explicit_on.enable_searching = Some(true);
        entry(&mut explicit_on, "needle in ExplicitOn");
    });
    let mut hits: Vec<_> = titles(&vault.search("needle"))
        .into_iter()
        .map(str::to_owned)
        .collect();
    hits.sort();
    assert_eq!(
        hits,
        [
            "needle in Below, inherits on",
            "needle in ExplicitOn",
            "needle in On, set back to on",
            "needle in Plain",
            "needle in root",
        ]
    );
    // Agrees with what the group view says about each group.
    for hit in vault.search("needle") {
        let group = vault.group(hit.group).unwrap();
        assert!(group.searchable, "{}", group.name);
    }
    for name in ["Off", "Child", "OffAgain"] {
        assert!(!vault.group(group_id(&vault, name)).unwrap().searchable);
    }
}

#[test]
fn searching_off_on_the_root_excludes_everything_that_inherits() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        root.enable_searching = Some(false);
        root.add_entry()
            .set_unprotected(fields::TITLE, "needle root");
        let mut on = root.add_group();
        on.name = "On".into();
        on.enable_searching = Some(true);
        on.add_entry().set_unprotected(fields::TITLE, "needle on");
        let mut plain = root.add_group();
        plain.name = "Plain".into();
        plain
            .add_entry()
            .set_unprotected(fields::TITLE, "needle plain");
    });
    assert_eq!(titles(&vault.search("needle")), ["needle on"]);
}

// ---- order --------------------------------------------------------------------------------

#[test]
fn title_matches_rank_first_then_title_then_id() {
    let mut ids = Vec::new();
    let vault = build(|db| {
        let mut root = db.root_mut();
        // Not in the title; found through the user name.
        for (title, user) in [("zulu", "gold"), ("Alpha", "gold")] {
            let mut e = root.add_entry();
            e.set_unprotected(fields::TITLE, title);
            e.set_unprotected(fields::USERNAME, user);
        }
        // In the title; two with the same title ignoring case, to be ordered by id.
        for title in ["Gold mine", "gold MINE", "Golden", "A gold"] {
            let mut e = root.add_entry();
            e.set_unprotected(fields::TITLE, title);
            ids.push((title, e.id().uuid()));
        }
    });
    let hits = vault.search("gold");
    let order = titles(&hits);
    assert_eq!(order[0], "A gold");
    assert_eq!(order[3], "Golden");
    assert_eq!(order[4..], ["Alpha", "zulu"]);
    assert_eq!(order[1].to_lowercase(), "gold mine");
    assert_eq!(order[2].to_lowercase(), "gold mine");

    let uuid_of = |title: &str| ids.iter().find(|(t, _)| *t == title).unwrap().1;
    let pair = [&hits[1], &hits[2]];
    let by_id = {
        let mut p = [uuid_of("Gold mine"), uuid_of("gold MINE")];
        p.sort();
        p
    };
    assert_eq!(
        [pair[0].id.uuid(), pair[1].id.uuid()],
        by_id,
        "same title ignoring case: by id"
    );

    // Stable: the same list every time and from a fresh vault.
    assert_eq!(vault.search("gold"), hits);
    assert_eq!(vault.search("GOLD"), hits);
}

#[test]
fn one_term_in_the_title_is_enough_for_the_title_rank() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut a = root.add_entry();
        a.set_unprotected(fields::TITLE, "Zed");
        a.set_unprotected(fields::USERNAME, "mia");
        let mut b = root.add_entry();
        b.set_unprotected(fields::TITLE, "Mia");
        b.set_unprotected(fields::USERNAME, "zed");
    });
    // Both have a term in the title: ordered by title.
    assert_eq!(titles(&vault.search("mia zed")), ["Mia", "Zed"]);
    // Only the second has "mia" in its title.
    assert_eq!(titles(&vault.search("mia")), ["Mia", "Zed"]);
}

#[test]
fn an_empty_query_finds_nothing() {
    let vault = one(|_| {});
    for query in ["", " ", "   ", "\t", "\n", " \u{a0}\u{2003} "] {
        assert!(vault.search(query).is_empty(), "{query:?}");
    }
    assert_eq!(found(&vault, " subject "), 1);
}

// ---- changes ------------------------------------------------------------------------------

#[test]
fn search_after_add_entry_sees_the_new_entry() {
    let mut vault = Vault::create(&Credentials::password(PASSWORD), "Db").unwrap();
    assert!(vault.search("mail").is_empty());
    let first: EntryId = vault.add_simple("Mail", "me@example.com", "pw-one-secret");
    assert_eq!(
        found(&vault, "mail"),
        1,
        "the index is built before the next add"
    );
    let second = vault.add_simple("Mailbox two", "you@example.com", "pw-two-secret");
    let hits = vault.search("mail");
    assert_eq!(
        hits.iter().map(|h| h.id).collect::<Vec<_>>(),
        [first, second]
    );
    assert_eq!(found(&vault, "you@example"), 1);
    assert_eq!(found(&vault, "pw-two-secret"), 0);

    // The same on a database opened from a sample.
    let mut sample = open_sample("keepassxc/xml-rich");
    let before = found(&sample, "zzzunique");
    sample.add_simple("zzzunique title", "u", "p");
    assert_eq!(found(&sample, "zzzunique"), before + 1);
}

#[test]
fn a_vault_can_move_to_another_thread() {
    let vault = one(|e| e.set_unprotected(fields::USERNAME, "threaded"));
    assert_eq!(found(&vault, "threaded"), 1);
    let handle = std::thread::spawn(move || found(&vault, "threaded"));
    assert_eq!(handle.join().unwrap(), 1);
}

// ---- the samples --------------------------------------------------------------------------

#[test]
fn searches_over_every_sample_return_real_entries_outside_the_bin() {
    let samples = all_samples();
    assert!(!samples.is_empty());
    for path in samples {
        let name = path.display().to_string();
        let vault =
            Vault::open(&path, &credentials(&path)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let root = vault.groups().root.id;
        let everything = vault.entries(Filter::InGroupDeep(root));
        let live: HashSet<EntryId> = vault.entries(Filter::All).iter().map(|e| e.id).collect();
        let bin = vault.recycle_bin();

        let mut queries: Vec<String> = ["a", "e", "mail", "http", "ÜBER", "  ", ""]
            .iter()
            .map(|q| q.to_string())
            .collect();
        for e in everything.iter().take(40) {
            let first_word = e.title.split_whitespace().next().unwrap_or("");
            if !first_word.is_empty() {
                queries.push(first_word.to_string());
                queries.push(format!("{first_word} {}", e.username));
            }
        }
        for query in &queries {
            let hits = vault.search(query);
            let mut seen = HashSet::new();
            for hit in &hits {
                assert!(
                    live.contains(&hit.id),
                    "{name}: {query:?} found a non-live entry"
                );
                assert!(
                    seen.insert(hit.id),
                    "{name}: {query:?} found an entry twice"
                );
                assert!(vault.entry(hit.id).is_ok(), "{name}");
                assert_ne!(Some(hit.group), bin, "{name}");
                assert!(vault.group(hit.group).unwrap().searchable, "{name}");
                assert_eq!(&vault.entry(hit.id).unwrap().summary, hit, "{name}");
            }
            if query.trim().is_empty() {
                assert!(hits.is_empty(), "{name}: {query:?}");
            }
            assert_eq!(vault.search(query), hits, "{name}: {query:?} is not stable");
        }
    }
}

#[test]
fn no_secret_of_any_sample_is_found() {
    for path in all_samples() {
        let name = path.display().to_string();
        let vault = Vault::open(&path, &credentials(&path)).unwrap();
        // `secrets_of` lists every protected value, every password and every always-hidden
        // value, in the entries and their history. A secret that is also part of something
        // searchable (a title, say) is not a leak, so those are left out of the check.
        let searchable: Vec<String> = vault
            .entries(Filter::InGroupDeep(vault.groups().root.id))
            .iter()
            .flat_map(|e| {
                let view = vault.entry(e.id).unwrap();
                let mut text = vec![
                    e.title.clone(),
                    e.username.clone(),
                    e.url.clone(),
                    view.notes.clone(),
                ];
                text.extend(e.tags.clone());
                text.extend(
                    view.fields
                        .iter()
                        .flat_map(|f| [Some(f.name.clone()), f.value.clone()])
                        .flatten(),
                );
                text.extend(view.attachments.iter().map(|a| a.name.clone()));
                text
            })
            .map(|t| t.to_lowercase())
            .collect();
        // A search splits on whitespace, so a multi-word secret is checked word by word. Words
        // shorter than 4 characters are skipped: they would match real field text by accident
        // ("the", "and", a short number), which says nothing about a leak.
        for secret in secrets_of(&path) {
            let words: Vec<&str> = if secret.contains(char::is_whitespace) {
                secret
                    .split_whitespace()
                    .filter(|w| w.chars().count() >= 4)
                    .collect()
            } else {
                vec![secret.as_str()]
            };
            for word in words {
                if searchable.iter().any(|t| t.contains(&word.to_lowercase())) {
                    continue;
                }
                assert!(
                    vault.search(word).is_empty(),
                    "{name}: a secret ({} chars) is searchable",
                    word.chars().count()
                );
            }
        }
    }
}

#[test]
fn an_empty_protected_standard_field_is_not_searched_either() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "Subject");
        e.set_protected(fields::USERNAME, "");
        e.set_protected(fields::NOTES, "");
        e.set_protected(fields::URL, "");
    });
    assert_eq!(found(&vault, "subject"), 1);
    // Hidden whether or not they are empty, and nothing of them is in the index.
    assert_eq!(
        vault.search("subject")[0].hidden,
        [StandardField::UserName, StandardField::Url]
    );
}

#[test]
fn a_turkish_dotted_capital_i_is_found_with_a_plain_i() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        for title in [
            "İstanbul trip",
            "İSTANBUL two",
            "i\u{307}stanbul three",
            "Istanbul four",
        ] {
            let mut e = root.add_entry();
            e.set_unprotected(fields::TITLE, title);
        }
    });
    // All four, in every spelling of the query (the plain `Istanbul` matches `istanbul` too).
    for query in [
        "istanbul",
        "ISTANBUL",
        "İstanbul",
        "İSTANBUL",
        "i\u{307}stanbul",
    ] {
        assert_eq!(found(&vault, query), 4, "{query}");
    }
    // The title rank still holds: the term is in each title.
    assert_eq!(found(&vault, "trip"), 1);
    let hits = vault.search("stanbul trip");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].title, "İstanbul trip");
}

#[test]
fn a_dot_above_is_dropped_only_after_an_i() {
    let vault = one(|e| {
        e.set_unprotected(fields::NOTES, "e\u{307}x");
    });
    assert_eq!(found(&vault, "e\u{307}x"), 1);
    assert_eq!(found(&vault, "ex"), 0, "the dot after `e` stays");
}

#[test]
fn repeated_terms_count_once_and_the_query_is_capped() {
    let words: Vec<String> = (0..32).map(|i| format!("t{i}")).collect();
    let vault = one(|e| {
        e.set_unprotected(fields::NOTES, words.join(" "));
    });
    assert_eq!(found(&vault, "t1 T1 t1 t2"), 1, "repeats are one term");

    // The first 32 distinct terms are used...
    let first_31 = words[..31].join(" ");
    assert_eq!(found(&vault, &format!("{first_31} nomatch")), 0);
    // ...and the ones after them are ignored.
    assert_eq!(found(&vault, &format!("{} nomatch", words.join(" "))), 1);
    // Repeats do not use up the 32.
    let repeats = "t0 T0 ".repeat(40);
    assert_eq!(
        found(
            &vault,
            &format!("{repeats}{} nomatch", words[1..].join(" "))
        ),
        1
    );
    assert_eq!(
        found(&vault, &format!("{repeats}{first_31} nomatch")),
        0,
        "31 distinct terms plus `nomatch` is 32"
    );
}

#[test]
fn a_long_term_is_cut_at_256_characters() {
    let long = "é".repeat(300);
    let vault = one(|e| {
        e.set_unprotected(fields::NOTES, "é".repeat(256));
    });
    // The term is cut to its first 256 characters, which the notes hold; no panic on the
    // multi-byte boundary.
    assert_eq!(found(&vault, &long), 1);
    let vault = one(|e| {
        e.set_unprotected(fields::NOTES, "é".repeat(255));
    });
    assert_eq!(found(&vault, &long), 0);
}
