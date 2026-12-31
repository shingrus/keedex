//! Text a KDBX file can hold.
//!
//! A KDBX file is XML 1.0, which cannot contain most control characters, not even as a character
//! reference. Text with one of them is accepted by the reader of the `keepass` fork and read
//! back by it, but KeePassXC refuses the whole file ("XML error"). So every piece of text that
//! reaches the database through the vault's write side goes through [`check_text`] first, and a
//! text with such a character is refused with [`Error::InvalidText`] before anything changes.

use crate::error::{Error, Result};

/// Which input held a character the file cannot store. Returned inside [`Error::InvalidText`];
/// it names the input and never holds the text, which may be a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum TextInput {
    #[error("title")]
    Title,
    #[error("user name")]
    UserName,
    #[error("password")]
    Password,
    #[error("URL")]
    Url,
    #[error("notes")]
    Notes,
    #[error("tag")]
    Tag,
    #[error("custom field name")]
    FieldName,
    #[error("custom field value")]
    FieldValue,
    #[error("one-time password")]
    OneTimePassword,
    #[error("group name")]
    GroupName,
    #[error("group notes")]
    GroupNotes,
    #[error("database name")]
    DatabaseName,
    #[error("default user name")]
    DefaultUserName,
    #[error("attachment name")]
    AttachmentName,
}

/// Whether XML 1.0 allows the character in a document: tab, line feed, carriage return and
/// everything from U+0020 up except the surrogates (which `char` cannot be anyway), U+FFFE and
/// U+FFFF.
pub(crate) fn is_xml_char(c: char) -> bool {
    matches!(c,
        '\u{9}' | '\u{A}' | '\u{D}'
        | '\u{20}'..='\u{D7FF}'
        | '\u{E000}'..='\u{FFFD}'
        | '\u{10000}'..='\u{10FFFF}')
}

/// `text` without the characters a database file cannot store (the ones [`Error::InvalidText`]
/// is about): what a caller that must keep what a person typed, whatever it is, makes of it
/// instead of refusing it. A text without such a character comes back as it was.
pub fn strip_unstorable(text: &str) -> String {
    text.chars().filter(|c| is_xml_char(*c)).collect()
}

/// Whether two of the names differ, but are the same once the characters XML 1.0 cannot hold are
/// left out of them (the rule of the writer, which refuses to save such names).
pub(crate) fn names_collide<'a>(names: impl Iterator<Item = &'a str> + Clone) -> bool {
    if names.clone().all(|name| name.chars().all(is_xml_char)) {
        return false;
    }
    let mut seen = std::collections::HashSet::new();
    names
        .map(|name| name.chars().filter(|c| is_xml_char(*c)).collect::<String>())
        .any(|stripped| !seen.insert(stripped))
}

/// Whether the field names, attachment names or custom data keys of a version of an entry
/// collide (see [`names_collide`]).
pub(crate) fn entry_names_collide(entry: &kdbx::db::EntryRef<'_>) -> bool {
    let attachments: Vec<&str> = entry.attachments_named().map(|(name, _)| name).collect();
    names_collide(entry.fields.keys().map(String::as_str))
        || names_collide(attachments.iter().copied())
        || names_collide(entry.custom_data.keys().map(String::as_str))
}

/// The one place that decides whether a text can be stored: [`Error::InvalidText`] naming
/// `what` if it holds a character [`is_xml_char`] refuses.
pub(crate) fn check_text(text: &str, what: TextInput) -> Result<()> {
    if text.chars().all(is_xml_char) {
        Ok(())
    } else {
        Err(Error::InvalidText { what })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_characters_xml_forbids_are_refused_and_the_edge_ones_allowed() {
        for forbidden in (0u32..=8)
            .chain([0xB, 0xC])
            .chain(0xE..=0x1F)
            .chain([0xFFFE, 0xFFFF])
        {
            let c = char::from_u32(forbidden).unwrap();
            assert!(!is_xml_char(c), "U+{forbidden:04X}");
            assert!(matches!(
                check_text(&format!("a{c}b"), TextInput::Notes),
                Err(Error::InvalidText {
                    what: TextInput::Notes
                })
            ));
        }
        for allowed in [
            '\t',
            '\n',
            '\r',
            ' ',
            '\u{85}',
            '\u{7F}',
            '\u{9F}',
            '\u{D7FF}',
            '\u{E000}',
            '\u{FFFD}',
            '\u{10000}',
            '\u{1F600}',
            '\u{10FFFF}',
        ] {
            assert!(is_xml_char(allowed), "{allowed:?}");
        }
        assert!(check_text("", TextInput::Title).is_ok());
        assert_eq!(strip_unstorable("a\u{1}b\u{FFFE}c\td\n😀"), "abc\td\n😀");
        assert_eq!(strip_unstorable("plain"), "plain");
        assert!(check_text(&strip_unstorable("x\u{0}y\u{1F}z"), TextInput::Notes).is_ok());
        assert!(check_text("Zażółć gęślą jaźń 日本語 😀\r\n\t", TextInput::Title).is_ok());
    }

    #[test]
    fn the_error_names_the_input_and_never_the_text() {
        let error = check_text("secret\u{1}password", TextInput::Password).unwrap_err();
        let shown = format!("{error} {error:?}");
        assert!(shown.contains("password"), "{shown}");
        assert!(!shown.contains("secret"), "{shown}");
    }
}

/// Text a file cannot hold that the database already has, from a file another program wrote.
#[cfg(test)]
mod stored_tests {
    use std::collections::HashMap;

    use kdbx::db::{CustomDataItem, CustomDataValue, EntryRef, Value};

    use super::is_xml_char;
    use crate::error::{Error, NameLocation, Result};
    use crate::ids::{EntryId, GroupId};
    use crate::vault::Vault;
    use crate::{Credentials, EntryChanges, FieldRef, NewEntry, NewGroup, TextInput};

    fn creds() -> Credentials {
        Credentials::password("stored-text-test")
    }

    fn item(value: &str) -> CustomDataItem {
        CustomDataItem {
            value: Some(CustomDataValue::String(value.to_owned())),
            last_modification_time: None,
        }
    }

    /// A vault with an entry and a group, saved once (so it is clean), and what to repair.
    fn vault() -> (Vault, EntryId, GroupId) {
        let mut vault = Vault::create(&creds(), "Stored").unwrap();
        let root = GroupId::from_kdbx(vault.db().root().id());
        let group = vault.add_group(root, NewGroup::new("Sub")).unwrap();
        let id = vault.add_entry(group, NewEntry::new("Entry")).unwrap();
        let vault = Vault::from_bytes(&vault.to_bytes().unwrap(), &creds()).unwrap();
        assert!(!vault.is_dirty());
        (vault, id, group)
    }

    /// What a save of the vault gives when read back, or the error of saving it.
    fn saved(vault: &Vault) -> Result<Vault> {
        Ok(Vault::from_bytes(&vault.to_bytes()?, &creds()).unwrap())
    }

    #[test]
    fn the_saved_file_leaves_forbidden_characters_out_of_unprotected_text_only() {
        let (mut vault, id, group) = vault();
        {
            let db = vault.db_mut();
            let mut entry = db.entry_mut(id.to_kdbx()).unwrap();
            entry.set_unprotected("Notes", "secret\u{1}notes");
            // Protected: kept by the file, not an issue.
            entry.set_protected("Password", "pa\u{1b}ss");
            entry.set_protected("Hidden", "h\u{2}");
            entry.set_unprotected("Fi\u{7}eld", "fine");
            entry.set_unprotected("Plain", "pl\u{c}ain");
            entry.add_attachment("a\u{1}.txt", Value::protected(vec![1]));
            entry.tags = vec!["ta\u{3}g".to_owned(), "good".to_owned()];
            entry
                .custom_data
                .insert("k\u{4}".to_owned(), item("v\u{5}"));
            // A version of the entry in the history.
            let mut tracked = entry.track_changes();
            tracked.as_mut().set_unprotected("Title", "ti\u{6}tle");
            let mut group = db.group_mut(group.to_kdbx()).unwrap();
            group.name = "gr\u{8}oup".to_owned();
            group.notes = Some("no\u{b}tes".to_owned());
            group.custom_data.insert("gk".to_owned(), item("g\u{e}"));
            db.meta.database_name = Some("db\u{f}".to_owned());
            db.meta
                .custom_data
                .insert("dk\u{10}".to_owned(), item("ok"));
        }
        // The saved file has none of the characters in unprotected text, and keeps them in the
        // protected values; the vault in memory still has them until the file is read again.
        let again = saved(&vault).unwrap();
        assert_eq!(
            again.reveal(id, &FieldRef::Password).unwrap().expose(),
            "pa\u{1b}ss"
        );
        assert_eq!(
            again.reveal(id, &FieldRef::Notes).unwrap().expose(),
            "secretnotes"
        );
        assert_eq!(
            vault.reveal(id, &FieldRef::Notes).unwrap().expose(),
            "secret\u{1}notes"
        );

        // The protected field keeps its character, like the password.
        assert_eq!(
            again
                .reveal(id, &FieldRef::Custom("Hidden".into()))
                .unwrap()
                .expose(),
            "h\u{2}"
        );
        for (name, value) in [("Field", "fine"), ("Plain", "plain")] {
            assert_eq!(
                again
                    .reveal(id, &FieldRef::Custom(name.into()))
                    .unwrap()
                    .expose(),
                value
            );
        }
        let entry = again.db().entry(id.to_kdbx()).unwrap();
        assert_unprotected_text_is_stored_clean(&entry);
        assert_eq!(entry.get("Title"), Some("title"));
        assert_eq!(entry.tags, ["tag", "good"]);
        // The version is the entry as it was when `track_changes` was called: everything set
        // above, with the title the entry had before it was changed.
        let version = entry.historical(0).unwrap();
        assert_unprotected_text_is_stored_clean(&version);
        assert_eq!(version.get("Title"), Some("Entry"));
        assert_eq!(
            again
                .reveal_history(id, 0, &FieldRef::Notes)
                .unwrap()
                .expose(),
            "secretnotes"
        );

        let group = again.db().group(group.to_kdbx()).unwrap();
        assert_eq!(group.name, "group");
        assert_eq!(group.notes.as_deref(), Some("notes"));
        assert_eq!(text_of(&group.custom_data, "gk"), "g");
        assert_eq!(again.database_name(), "db");
        assert_eq!(text_of(&again.db().meta.custom_data, "dk"), "ok");
    }

    /// The text of a custom data item.
    fn text_of<'a>(data: &'a HashMap<String, CustomDataItem>, key: &str) -> &'a str {
        match data.get(key).and_then(|item| item.value.as_ref()) {
            Some(CustomDataValue::String(text)) => text,
            _ => panic!("no text under {key:?} in {:?}", data.keys()),
        }
    }

    /// Field names, unprotected values, attachment names, tags and custom data of a version of
    /// an entry hold only characters a file can store.
    fn assert_unprotected_text_is_stored_clean(entry: &EntryRef<'_>) {
        let clean = |text: &str| assert!(text.chars().all(is_xml_char), "{text:?}");
        for (name, value) in &entry.fields {
            clean(name);
            if !value.is_protected() {
                clean(value.get());
            }
        }
        let attachments: Vec<&str> = entry.attachments_named().map(|(name, _)| name).collect();
        assert_eq!(attachments, ["a.txt"]);
        assert_eq!(entry.tags, ["tag", "good"]);
        assert_eq!(entry.custom_data.len(), 1);
        assert_eq!(text_of(&entry.custom_data, "k"), "v");
    }

    #[test]
    fn unprotecting_a_value_with_a_forbidden_character_is_refused_and_changes_nothing() {
        let (mut vault, id, _) = vault();
        {
            let mut entry = vault.db_mut().entry_mut(id.to_kdbx()).unwrap();
            entry.set_protected("Password", "p\u{1b}w");
            entry.set_protected("Extra", "e\u{2}");
            entry.set_protected("otp", "o\u{3}");
            entry.set_protected("Fine", "plain");
        }
        let mut vault = Vault::from_bytes(&vault.to_bytes().unwrap(), &creds()).unwrap();
        let history = vault.entry(id).unwrap().history.len();
        for (field, input) in [
            (FieldRef::Password, TextInput::Password),
            (FieldRef::Custom("Extra".into()), TextInput::FieldValue),
            (FieldRef::Custom("otp".into()), TextInput::OneTimePassword),
        ] {
            let changes = EntryChanges::new().protect(field.clone(), false);
            match vault.update_entry(id, changes) {
                Err(Error::InvalidText { what }) => assert_eq!(what, input),
                other => panic!("{field:?}: {other:?}"),
            }
        }
        // Nothing changed: not dirty, no history version, still protected and intact.
        assert!(!vault.is_dirty());
        assert_eq!(vault.entry(id).unwrap().history.len(), history);
        assert_eq!(
            vault.reveal(id, &FieldRef::Password).unwrap().expose(),
            "p\u{1b}w"
        );
        // A value without such a character can be unprotected; protecting one that has them is
        // fine too (the file keeps them), and so is a no-op on an unprotected one.
        let changes = EntryChanges::new().protect(FieldRef::Custom("Fine".into()), false);
        assert!(vault.update_entry(id, changes).unwrap());
        let changes = EntryChanges::new().protect(FieldRef::Password, true);
        assert!(!vault.update_entry(id, changes).unwrap());
        // The same call that also changes the text checks the new text only.
        let changes = EntryChanges::new()
            .with_password("clean")
            .protect(FieldRef::Password, false);
        assert!(vault.update_entry(id, changes).unwrap());
        assert_eq!(
            saved(&vault)
                .unwrap()
                .reveal(id, &FieldRef::Password)
                .unwrap()
                .expose(),
            "clean"
        );
    }

    /// A vault with two attachments of an entry whose names collide, and one that is not.
    fn colliding_attachments() -> (Vault, EntryId) {
        let (mut vault, id, _) = vault();
        {
            let mut entry = vault.db_mut().entry_mut(id.to_kdbx()).unwrap();
            entry.add_attachment("a\u{1}b.txt", Value::protected(vec![1]));
            entry.add_attachment("ab.txt", Value::protected(vec![2]));
            entry.add_attachment("other.txt", Value::protected(vec![3]));
        }
        (vault, id)
    }

    fn collision(vault: &Vault) -> (crate::NameKind, NameLocation) {
        match vault.to_bytes() {
            Err(Error::NameCollision { kind, location, .. }) => (kind, location),
            other => panic!("{:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn one_removal_repairs_colliding_attachment_names_without_a_history_version() {
        let (mut vault, id) = colliding_attachments();
        assert!(matches!(collision(&vault).0, crate::NameKind::Attachment));
        let history = vault.entry(id).unwrap().history.len();
        vault.remove_attachment(id, "a\u{1}b.txt").unwrap();
        // No version was filed: it would have held both names and could not be saved.
        assert_eq!(vault.entry(id).unwrap().history.len(), history);
        let again = saved(&vault).unwrap();
        let names: Vec<String> = again
            .entry(id)
            .unwrap()
            .attachments
            .into_iter()
            .map(|a| a.name)
            .collect();
        assert_eq!(names, ["ab.txt", "other.txt"]);
        assert_eq!(again.attachment(id, "ab.txt").unwrap().expose(), [2]);
    }

    #[test]
    fn a_history_version_that_holds_both_names_is_deleted_as_the_message_says() {
        let (mut vault, id) = colliding_attachments();
        // An edit made outside the vault filed a version with the collision.
        {
            let mut entry = vault.db_mut().entry_mut(id.to_kdbx()).unwrap();
            let mut tracked = entry.track_changes();
            let mut now = tracked.as_mut();
            now.set_unprotected("Notes", "later");
        }
        vault.remove_attachment(id, "a\u{1}b.txt").unwrap();
        // The entry is repaired; the version is what is left, and the message says so.
        let (kind, location) = collision(&vault);
        assert_eq!(kind, crate::NameKind::Attachment);
        assert_eq!(
            location,
            NameLocation::HistoryVersion {
                entry: id,
                version: 0
            }
        );
        let message = vault.to_bytes().unwrap_err().to_string();
        assert!(message.contains("delete that history version"), "{message}");
        let handle = vault.entry(id).unwrap().history[0].handle();
        vault.delete_history(id, handle).unwrap();
        assert!(saved(&vault).is_ok());
    }

    #[test]
    fn one_update_repairs_colliding_field_names() {
        let (mut vault, id, _) = vault();
        {
            let mut entry = vault.db_mut().entry_mut(id.to_kdbx()).unwrap();
            entry.set_unprotected("Fi\u{7}eld", "1");
            entry.set_unprotected("Field", "2");
        }
        assert_eq!(collision(&vault).0, crate::NameKind::Field);
        let history = vault.entry(id).unwrap().history.len();
        let changes = EntryChanges::new().remove_field("Fi\u{7}eld");
        assert!(vault.update_entry(id, changes).unwrap());
        assert_eq!(vault.entry(id).unwrap().history.len(), history);
        let again = saved(&vault).unwrap();
        assert_eq!(
            again
                .reveal(id, &FieldRef::Custom("Field".into()))
                .unwrap()
                .expose(),
            "2"
        );
    }

    #[test]
    fn colliding_custom_data_keys_refuse_the_save_and_say_what_to_do() {
        let (mut vault, id, group) = vault();
        {
            let db = vault.db_mut();
            let mut entry = db.entry_mut(id.to_kdbx()).unwrap();
            entry.custom_data.insert("k\u{1}".to_owned(), item("1"));
            entry.custom_data.insert("k".to_owned(), item("2"));
            let mut sub = db.group_mut(group.to_kdbx()).unwrap();
            sub.custom_data.insert("g\u{2}".to_owned(), item("1"));
            sub.custom_data.insert("g".to_owned(), item("2"));
            db.meta.custom_data.insert("d\u{3}".to_owned(), item("1"));
            db.meta.custom_data.insert("d".to_owned(), item("2"));
        }
        let mut reported = Vec::new();
        for _ in 0..3 {
            let (kind, location) = collision(&vault);
            assert_eq!(kind, crate::NameKind::CustomDataKey);
            reported.push(location);
            let message = vault.to_bytes().unwrap_err().to_string();
            assert!(
                message.contains("; remove one of them in the program that wrote them"),
                "{message}"
            );
            // No call of the vault changes custom data: taken out underneath it.
            let db = vault.db_mut();
            match location {
                NameLocation::Entry(_) => {
                    let mut entry = db.entry_mut(id.to_kdbx()).unwrap();
                    entry.custom_data.remove("k\u{1}");
                }
                NameLocation::Group(_) => {
                    let mut sub = db.group_mut(group.to_kdbx()).unwrap();
                    sub.custom_data.remove("g\u{2}");
                }
                _ => {
                    db.meta.custom_data.remove("d\u{3}");
                }
            }
        }
        for location in [
            NameLocation::Entry(id),
            NameLocation::Group(group),
            NameLocation::Database,
        ] {
            assert!(reported.contains(&location), "{reported:?}");
        }
        assert!(saved(&vault).is_ok());
    }
}
