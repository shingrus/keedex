//! Revealing secrets and one-time passwords, against samples and entries built with `kdbx`.

mod common;

use common::*;
use kdbx::db::fields;
use vault::{Credentials, EntryId, Error, FieldRef, Filter, TotpError, Vault};

const RICH: &str = "keepassxc/xml-rich";
const RICH_ENTRY: &str = "TOTP and custom fields";

fn build(edit: impl FnOnce(&mut kdbx::Database)) -> Vault {
    let mut db = kdbx::new_database("Reveal");
    edit(&mut db);
    let credentials = Credentials::password("reveal-test");
    let bytes = kdbx::save(&db, &credentials).unwrap();
    Vault::from_bytes(&bytes, &credentials).unwrap()
}

fn custom(name: &str) -> FieldRef {
    FieldRef::Custom(name.to_string())
}

fn text(vault: &Vault, id: EntryId, field: &FieldRef) -> String {
    vault.reveal(id, field).unwrap().expose().to_string()
}

// ---- reveal -------------------------------------------------------------------------------

#[test]
fn reveals_every_standard_field_of_a_sample_entry() {
    let vault = open_sample(RICH);
    let id = entry_id(&vault, RICH_ENTRY);
    assert_eq!(text(&vault, id, &FieldRef::Title), RICH_ENTRY);
    assert_eq!(text(&vault, id, &FieldRef::UserName), "tester");
    assert_eq!(
        text(&vault, id, &FieldRef::Url),
        "https://login.example.com"
    );
    // Protected in the file, so the read API blanks it.
    assert!(vault.entry(id).unwrap().notes_hidden);
    assert_eq!(
        text(&vault, id, &FieldRef::Notes),
        "Notes with <angle> & ampersand\nsecond line\ttabbed"
    );
    assert_eq!(text(&vault, id, &FieldRef::Password), "current-password");
}

#[test]
fn reveals_protected_unprotected_and_hidden_custom_fields() {
    let vault = open_sample(RICH);
    let id = entry_id(&vault, RICH_ENTRY);
    // Unprotected.
    assert_eq!(text(&vault, id, &custom("Account ID")), "ACC-0042");
    // Protected in the file.
    assert_eq!(
        text(&vault, id, &custom("Recovery codes")),
        "1111-2222\n3333-4444"
    );
    // Always hidden by the read API.
    assert!(
        text(&vault, id, &custom("otp")).starts_with("otpauth://totp/Keedex:tester?secret=JBSW")
    );
    // A field that exists and is empty reveals as an empty secret.
    assert!(
        vault
            .reveal(id, &custom("Empty custom"))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn standard_names_are_not_custom_names() {
    let vault = open_sample(RICH);
    let id = entry_id(&vault, RICH_ENTRY);
    // One spelling per field: `Custom` never reaches a standard field, in any case.
    for name in [
        "Title", "UserName", "Password", "URL", "Notes", "password", "url", "title",
    ] {
        assert!(
            matches!(vault.reveal(id, &custom(name)), Err(Error::FieldNotFound)),
            "{name}"
        );
        assert!(
            matches!(
                vault.reveal_history(id, 0, &custom(name)),
                Err(Error::FieldNotFound)
            ),
            "{name} in history"
        );
    }
}

#[test]
fn a_standard_field_the_entry_does_not_have_reveals_as_empty() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "bare");
        e.set_unprotected("Custom", "x");
    });
    let id = vault.entries(Filter::All)[0].id;
    for field in [
        FieldRef::Title,
        FieldRef::UserName,
        FieldRef::Password,
        FieldRef::Url,
        FieldRef::Notes,
    ] {
        if field != FieldRef::Title {
            assert!(vault.reveal(id, &field).unwrap().is_empty(), "{field:?}");
        }
    }
    assert_eq!(text(&vault, id, &FieldRef::Title), "bare");
    // A custom name that is missing is still an error.
    assert!(matches!(
        vault.reveal(id, &custom("Missing")),
        Err(Error::FieldNotFound)
    ));
}

#[test]
fn a_standard_field_missing_from_an_old_version_reveals_as_empty() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "Grown");
        e.edit_tracking(|e| e.set_unprotected(fields::URL, "https://now.example"));
    });
    let id = vault.entries(Filter::All)[0].id;
    assert_eq!(text(&vault, id, &FieldRef::Url), "https://now.example");
    assert_eq!(vault.entry(id).unwrap().history.len(), 1);
    let old = vault.reveal_history(id, 0, &FieldRef::Url).unwrap();
    assert!(old.is_empty());
    assert!(
        vault
            .reveal_history(id, 0, &FieldRef::Password)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        vault.reveal_history(id, 0, &custom("Missing")),
        Err(Error::FieldNotFound)
    ));
}

#[test]
fn reveals_every_always_hidden_field_even_when_unprotected() {
    let names = [
        "otp",
        "TOTP Seed",
        "TimeOtp-Secret-Base32",
        "HmacOtp-Secret-Hex",
        "KPEX_PASSKEY_PRIVATE_KEY_PEM",
    ];
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "hidden");
        for name in names {
            e.set_unprotected(name, format!("value of {name}"));
        }
    });
    let id = vault.entries(Filter::All)[0].id;
    let view = vault.entry(id).unwrap();
    for name in names {
        assert!(
            view.fields
                .iter()
                .find(|f| f.name == name)
                .unwrap()
                .protected
        );
        assert_eq!(text(&vault, id, &custom(name)), format!("value of {name}"));
    }
}

#[test]
fn errors_for_unknown_entry_field_and_history() {
    let vault = open_sample(RICH);
    let id = entry_id(&vault, RICH_ENTRY);

    let ghost = EntryId::from_uuid(uuid::Uuid::from_u128(42));
    assert!(matches!(
        vault.reveal(ghost, &FieldRef::Password),
        Err(Error::EntryNotFound(e)) if e == ghost
    ));
    assert!(matches!(
        vault.reveal_history(ghost, 0, &FieldRef::Password),
        Err(Error::EntryNotFound(_))
    ));
    assert!(matches!(
        vault.totp_at(ghost, 0),
        Err(Error::EntryNotFound(_))
    ));

    assert!(matches!(
        vault.reveal(id, &custom("No such field")),
        Err(Error::FieldNotFound)
    ));
    assert!(
        matches!(
            vault.reveal(id, &custom("account id")),
            Err(Error::FieldNotFound)
        ),
        "names are exact"
    );

    let history = vault.entry(id).unwrap().history.len();
    assert_eq!(history, 2);
    for index in [2, 3, u32::MAX] {
        assert!(matches!(
            vault.reveal_history(id, index, &FieldRef::Password),
            Err(Error::HistoryNotFound { entry, index: i }) if entry == id && i == index
        ));
    }
    // An old version without the field.
    assert!(matches!(
        vault.reveal_history(id, 0, &custom("No such field")),
        Err(Error::FieldNotFound)
    ));
    // An entry without history.
    let plain = entry_id(&vault, "Legacy TOTP settings");
    assert!(matches!(
        vault.reveal_history(plain, 0, &FieldRef::Password),
        Err(Error::HistoryNotFound { .. })
    ));
}

#[test]
fn reveal_works_in_the_recycle_bin() {
    let vault = open_sample(RICH);
    let bin = vault.recycle_bin().unwrap();
    let entries = vault.entries(Filter::InGroup(bin));
    assert_eq!(entries.len(), 1);
    assert_eq!(text(&vault, entries[0].id, &FieldRef::Password), "bin-pw");
}

#[test]
fn reveal_history_returns_the_old_password() {
    let vault = open_sample(RICH);
    let id = entry_id(&vault, RICH_ENTRY);
    let view = vault.entry(id).unwrap();
    let old: Vec<String> = view
        .history
        .iter()
        .map(|h| {
            vault
                .reveal_history(id, h.index, &FieldRef::Password)
                .unwrap()
                .expose()
                .to_string()
        })
        .collect();
    assert_eq!(old, ["oldest-password", "older-password"]);
    assert_eq!(text(&vault, id, &FieldRef::Password), "current-password");
    // The first old version has no "Recovery codes" field, the second has.
    assert!(matches!(
        vault.reveal_history(id, 0, &custom("Recovery codes")),
        Err(Error::FieldNotFound)
    ));
    assert!(
        vault
            .reveal_history(id, 1, &custom("Recovery codes"))
            .is_ok()
    );
}

#[test]
fn reveal_history_of_a_built_entry() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "Rotated");
        e.set_protected(fields::PASSWORD, "first");
        e.edit_tracking(|e| e.set_protected(fields::PASSWORD, "second"));
        e.edit_tracking(|e| e.set_protected(fields::PASSWORD, "third"));
    });
    let id = vault.entries(Filter::All)[0].id;
    assert_eq!(text(&vault, id, &FieldRef::Password), "third");
    let versions = vault.entry(id).unwrap().history.len();
    assert_eq!(versions, 2);
    let history: Vec<_> = (0..n(versions))
        .map(|i| {
            vault
                .reveal_history(id, i, &FieldRef::Password)
                .unwrap()
                .expose()
                .to_string()
        })
        .collect();
    // History is oldest first: index 0 is the oldest version.
    assert_eq!(history, ["first", "second"]);
}

#[test]
fn secret_debug_shows_no_value() {
    let vault = open_sample(RICH);
    let id = entry_id(&vault, RICH_ENTRY);
    let secret = vault.reveal(id, &FieldRef::Password).unwrap();
    for printed in [
        format!("{secret:?}"),
        format!("{secret:#?}"),
        format!("{:?}", Some(&secret)),
    ] {
        assert!(!printed.contains("current-password"), "{printed}");
    }
    let results = format!("{:?}", vault.reveal(id, &custom("otp")).map(|s| (s, 1)));
    assert!(!results.contains("JBSWY3DPEHPK3PXP"));
    // Errors carry no values either.
    let err = vault.reveal(id, &custom("Nope")).unwrap_err();
    assert!(!format!("{err} {err:?}").contains("current-password"));
}

#[test]
fn the_read_api_still_shows_no_revealed_value() {
    let vault = open_sample(RICH);
    let id = entry_id(&vault, RICH_ENTRY);
    let printed = format!(
        "{:?}{:?}",
        vault.entry(id).unwrap(),
        vault.entries(Filter::All)
    );
    for secret in [
        "current-password",
        "1111-2222",
        "JBSWY3DPEHPK3PXP",
        "oldest-password",
    ] {
        assert!(!printed.contains(secret), "{secret}");
    }
}

// ---- TOTP ---------------------------------------------------------------------------------

const RFC_SHA1: &[u8] = b"12345678901234567890";
const RFC_SHA256: &[u8] = b"12345678901234567890123456789012";
const RFC_SHA512: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

/// RFC 6238 appendix B: time, then the 8-digit codes for SHA-1, SHA-256 and SHA-512.
const RFC_VECTORS: [(u64, &str, &str, &str); 6] = [
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0);
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

#[test]
fn rfc_6238_codes_through_keepass2_fields() {
    let vault = build(|db| {
        for (title, algorithm, seed) in [
            ("sha1", "HMAC-SHA-1", RFC_SHA1),
            ("sha256", "HMAC-SHA-256", RFC_SHA256),
            ("sha512", "HMAC-SHA-512", RFC_SHA512),
        ] {
            let mut root = db.root_mut();
            let mut e = root.add_entry();
            e.set_unprotected(fields::TITLE, title);
            e.set_unprotected("TimeOtp-Secret-Hex", hex(seed));
            e.set_unprotected("TimeOtp-Length", "8");
            e.set_unprotected("TimeOtp-Period", "30");
            e.set_unprotected("TimeOtp-Algorithm", algorithm);
        }
    });
    for (column, title) in ["sha1", "sha256", "sha512"].into_iter().enumerate() {
        let id = entry_id(&vault, title);
        for vector in RFC_VECTORS {
            let expected = [vector.1, vector.2, vector.3][column];
            let code = vault.totp_at(id, vector.0).unwrap().unwrap();
            assert_eq!(code.code(), expected, "{title} at {}", vector.0);
            assert_eq!((code.digits(), code.period()), (8, 30));
            assert_eq!(code.seconds_remaining(), 30 - vector.0 % 30);
        }
    }
}

#[test]
fn rfc_6238_codes_through_an_otpauth_uri() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "uri");
        e.set_protected(
            "otp",
            format!(
                "otpauth://totp/RFC:test?secret={}&digits=8&period=30&algorithm=SHA256",
                base32(RFC_SHA256)
            ),
        );
    });
    let id = entry_id(&vault, "uri");
    for vector in RFC_VECTORS {
        assert_eq!(
            vault.totp_at(id, vector.0).unwrap().unwrap().code(),
            vector.2
        );
    }
    let summary = &vault.entries(Filter::All)[0];
    assert!(summary.has_totp);
}

#[test]
fn totp_now_matches_totp_at_the_same_time() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "now");
        e.set_unprotected("otp", base32(RFC_SHA1));
    });
    let id = vault.entries(Filter::All)[0].id;
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now = vault.totp(id).unwrap().unwrap();
    let after = before + 5;
    let candidates: Vec<_> = (before..=after)
        .map(|t| vault.totp_at(id, t).unwrap().unwrap())
        .collect();
    assert!(candidates.contains(&now));
    assert_eq!((now.digits(), now.period()), (6, 30));
    assert_eq!(now.code().len(), 6);
}

#[test]
fn entry_without_totp_gives_none() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "plain");
        e.set_unprotected("TimeOtp-Length", "8"); // not a secret
        e.set_unprotected("My otp", "JBSWY3DPEHPK3PXP");
    });
    let id = vault.entries(Filter::All)[0].id;
    assert_eq!(vault.totp(id).unwrap(), None);
    assert_eq!(vault.totp_at(id, 59).unwrap(), None);
    assert!(!vault.entries(Filter::All)[0].has_totp);
}

#[test]
fn invalid_configuration_is_an_error_without_the_secret() {
    let vault = build(|db| {
        let mut add = |title: &str, field: &str, value: &str| {
            let mut root = db.root_mut();
            let mut e = root.add_entry();
            e.set_unprotected(fields::TITLE, title);
            e.set_unprotected(field, value);
        };
        add("bad base32", "otp", "this-is-not!base32-SECRETWORD");
        add(
            "bad digits",
            "otp",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=99",
        );
        add("settings without seed", "TOTP Settings", "30;6");
        add("empty otp", "otp", "  ");
    });
    let summaries = vault.entries(Filter::All);
    let by = |title: &str| summaries.iter().find(|e| e.title == title).unwrap();

    for (title, expected) in [
        ("bad base32", TotpError::InvalidBase32),
        ("bad digits", TotpError::InvalidDigits),
        ("settings without seed", TotpError::MissingSecret),
    ] {
        let id = by(title).id;
        assert!(by(title).has_totp, "{title}");
        for result in [vault.totp(id), vault.totp_at(id, 59)] {
            let err = result.unwrap_err();
            assert!(
                matches!(err, Error::Totp(e) if e == expected),
                "{title}: {err:?}"
            );
            let printed = format!("{err} {err:?}");
            assert!(!printed.contains("SECRETWORD") && !printed.contains("JBSWY3DPEHPK3PXP"));
        }
    }
    // A blank `otp` field is no configuration at all.
    assert!(!by("empty otp").has_totp);
    assert_eq!(vault.totp(by("empty otp").id).unwrap(), None);
}

#[test]
fn has_totp_agrees_with_totp_over_all_samples() {
    let (mut with, mut without, mut invalid) = (0, 0, 0);
    for path in all_samples() {
        let name = path.display().to_string();
        let vault =
            Vault::open(&path, &credentials(&path)).unwrap_or_else(|e| panic!("{name}: {e}"));
        for summary in vault.entries(Filter::InGroupDeep(vault.groups().root.id)) {
            let result = vault.totp_at(summary.id, 1_700_000_000);
            let configured = !matches!(result, Ok(None));
            assert_eq!(summary.has_totp, configured, "{name}: {}", summary.title);
            match result {
                Ok(Some(code)) => {
                    with += 1;
                    assert_eq!(code.code().len(), code.digits() as usize);
                }
                Ok(None) => without += 1,
                Err(Error::Totp(_)) => invalid += 1,
                Err(other) => panic!("{name}: {other}"),
            }
        }
    }
    assert!(with > 0 && without > 0, "the loop covers both cases");
    eprintln!("samples: {with} with TOTP, {without} without, {invalid} invalid");
}

#[test]
fn legacy_sample_entry_uses_its_settings() {
    let vault = open_sample(RICH);
    let id = entry_id(&vault, "Legacy TOTP settings");
    let code = vault.totp_at(id, 59).unwrap().unwrap();
    assert_eq!((code.digits(), code.period()), (8, 30));
    assert_eq!(code.code().len(), 8);
}

#[test]
fn has_totp_matches_totp_on_crafted_entries() {
    let vault = build(|db| {
        let mut add = |title: &str, pairs: &[(&str, &str)]| {
            let mut root = db.root_mut();
            let mut e = root.add_entry();
            e.set_unprotected(fields::TITLE, title);
            for (name, value) in pairs {
                e.set_unprotected(*name, *value);
            }
        };
        add("blank otp", &[("otp", " \t")]);
        add("lone settings", &[("TOTP Settings", "30;6")]);
        add(
            "hotp uri",
            &[("otp", "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1")],
        );
        add("malformed secret", &[("otp", "!!!!")]);
        add(
            "only hmac",
            &[
                ("HmacOtp-Secret-Base32", "JBSWY3DPEHPK3PXP"),
                ("HmacOtp-Counter", "0"),
            ],
        );
        add("good", &[("otp", "JBSWY3DPEHPK3PXP")]);
    });
    let summaries = vault.entries(Filter::All);
    for (title, expected) in [
        ("blank otp", false),
        ("lone settings", true),
        ("hotp uri", true),
        ("malformed secret", true),
        ("only hmac", false),
        ("good", true),
    ] {
        let s = summaries.iter().find(|e| e.title == title).unwrap();
        assert_eq!(s.has_totp, expected, "{title}");
        let result = vault.totp_at(s.id, 59);
        assert_eq!(!matches!(result, Ok(None)), expected, "{title}");
    }
}

#[test]
fn the_totp_code_is_not_printed_by_debug() {
    let vault = build(|db| {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "d");
        e.set_unprotected("otp", base32(RFC_SHA1));
    });
    let id = vault.entries(Filter::All)[0].id;
    let code = vault.totp_at(id, 59).unwrap().unwrap();
    let printed = format!("{code:?}");
    assert!(!printed.contains(code.code()), "{printed}");
}

// ---- has_password -------------------------------------------------------------------------

#[test]
fn has_password_tells_without_revealing() {
    let mut ids = Vec::new();
    let vault = build(|db| {
        let mut root = db.root_mut();
        for password in [Some("pw"), Some(""), None] {
            let mut entry = root.add_entry();
            if let Some(password) = password {
                entry.set_protected(fields::PASSWORD, password);
            }
            ids.push(EntryId::from_uuid(entry.id().uuid()));
        }
    });
    let found: Vec<bool> = ids
        .iter()
        .map(|&id| vault.has_password(id).unwrap())
        .collect();
    assert_eq!(found, [true, false, false]);
    let missing = EntryId::from_uuid(uuid::Uuid::from_u128(1));
    assert!(matches!(
        vault.has_password(missing),
        Err(Error::EntryNotFound(_))
    ));
}
