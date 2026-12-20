//! Text a file cannot hold that the database already contains, and the repairs that need no
//! other call.
//!
//! The vault refuses a character a KDBX file cannot hold (see `text.rs`) in everything it writes.
//! A file another program wrote can hold such characters all the same, in text that is not
//! protected: they are read and shown, but the writer leaves them out of the file, as KeePassXC
//! does, because XML 1.0 cannot hold them (a protected value is stored encrypted, so it keeps
//! every character). The vault keeps them in memory until the file is read again, so what a user
//! sees before saving is not what the file will hold after it. [`Vault::text_issues`] lists where.

use kdbx::db::{CustomDataValue, EntryRef};

use crate::error::{Error, NameLocation, Result};
use crate::ids::{EntryId, GroupId};
use crate::text::is_xml_char;
use crate::vault::Vault;

/// Which text of its place holds a character a file cannot store; part of a [`TextIssue`].
///
/// Where a text has a name, [`TextIssue::name`] holds it. The five standard fields are fields
/// like the others, by their names (`Title`, `UserName`, `Password`, `URL`, `Notes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum TextPart {
    /// The name of a field of an entry (it is the name that holds the character).
    FieldName,
    /// The value of an unprotected field of an entry; the name is the field's.
    FieldValue,
    /// A tag of an entry or a group.
    Tag,
    /// The name of an attachment of an entry.
    AttachmentName,
    /// The URL override of an entry.
    OverrideUrl,
    /// The default Auto-Type sequence of an entry.
    AutoTypeSequence,
    /// The window of an Auto-Type association of an entry.
    AutoTypeWindow,
    /// The sequence of an Auto-Type association of an entry.
    AutoTypeAssociationSequence,
    /// A key of custom data (of an entry, a group or the database).
    CustomDataKey,
    /// A value of custom data; the name is its key.
    CustomDataValue,
    /// The name of a group.
    GroupName,
    /// The notes of a group.
    GroupNotes,
    /// The default Auto-Type sequence of a group.
    GroupAutoTypeSequence,
    /// The name of the database.
    DatabaseName,
    /// The description of the database.
    DatabaseDescription,
    /// The default user name of the database.
    DefaultUserName,
    /// The name of the program that wrote the file.
    Generator,
    /// The file name of a custom icon.
    IconName,
}

/// One unprotected text of the database that holds a character a file cannot store: the writer
/// leaves the character out of the file ([`Vault::text_issues`]). Holds where the text is and
/// what it is, never the text itself, except for names (a field name, an attachment name, a custom
/// data key), which are not secret and are what is needed to find the text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TextIssue {
    /// The entry (its current version or a version in its history), the group, or the database
    /// the text is in.
    pub location: NameLocation,
    /// What the text is.
    pub what: TextPart,
    /// The name of the field, attachment or custom data key the text is, or is the value of; for
    /// a name that is itself the text, that name as it is stored (with the character). `None`
    /// for text that has no name.
    pub name: Option<String>,
}

/// Where a custom data item is; see [`Vault::remove_custom_data`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CustomDataOwner {
    Entry(EntryId),
    Group(GroupId),
    /// The metadata of the database.
    Database,
}

fn bad(text: &str) -> bool {
    !text.chars().all(is_xml_char)
}

/// The sorting key of a location: entries, then their history versions, groups and the database.
fn rank(location: &NameLocation) -> (u8, uuid::Uuid, u32) {
    match location {
        NameLocation::Entry(id) => (0, id.uuid(), 0),
        NameLocation::HistoryVersion { entry, version } => (1, entry.uuid(), *version),
        NameLocation::Group(id) => (2, id.uuid(), 0),
        _ => (3, uuid::Uuid::nil(), 0),
    }
}

struct Collector {
    issues: Vec<TextIssue>,
}

impl Collector {
    fn text(&mut self, location: NameLocation, what: TextPart, name: Option<&str>, text: &str) {
        if bad(text) {
            self.issues.push(TextIssue {
                location,
                what,
                name: name.map(str::to_owned),
            });
        }
    }

    fn tags(&mut self, location: NameLocation, tags: &[String]) {
        for tag in tags {
            self.text(location, TextPart::Tag, None, tag);
        }
    }

    fn custom_data<'a>(
        &mut self,
        location: NameLocation,
        items: impl Iterator<Item = (&'a String, &'a kdbx::db::CustomDataItem)>,
    ) {
        for (key, item) in items {
            self.text(location, TextPart::CustomDataKey, Some(key), key);
            if let Some(CustomDataValue::String(value)) = &item.value {
                self.text(location, TextPart::CustomDataValue, Some(key), value);
            }
        }
    }

    /// One version of an entry, the current one or one of its history.
    fn entry(&mut self, location: NameLocation, entry: &EntryRef<'_>) {
        for (name, value) in &entry.fields {
            self.text(location, TextPart::FieldName, Some(name), name);
            if !value.is_protected() {
                self.text(location, TextPart::FieldValue, Some(name), value.get());
            }
        }
        for (name, _) in entry.attachments_named() {
            self.text(location, TextPart::AttachmentName, Some(name), name);
        }
        self.tags(location, &entry.tags);
        if let Some(url) = &entry.override_url {
            self.text(location, TextPart::OverrideUrl, None, url);
        }
        if let Some(autotype) = &entry.autotype {
            if let Some(sequence) = &autotype.default_sequence {
                self.text(location, TextPart::AutoTypeSequence, None, sequence);
            }
            for association in &autotype.associations {
                self.text(
                    location,
                    TextPart::AutoTypeWindow,
                    None,
                    &association.window,
                );
                self.text(
                    location,
                    TextPart::AutoTypeAssociationSequence,
                    None,
                    &association.sequence,
                );
            }
        }
        self.custom_data(location, entry.custom_data.iter());
    }
}

impl Vault {
    /// Every unprotected text of the database that holds a character a file cannot store (a
    /// control character other than tab, line feed and carriage return, or U+FFFE or U+FFFF), for
    /// a shell to warn about after opening a file and before saving it: "saving will remove
    /// unsupported characters from N texts".
    ///
    /// Only a file another program wrote can hold such a character: the vault refuses them in
    /// everything it writes ([`Error::InvalidText`]). The writer leaves them out of unprotected
    /// text, as KeePassXC does (XML 1.0 cannot hold them), so the saved file reads back without
    /// them, while the vault keeps them in memory until the file is read again. A protected value
    /// keeps its characters in the file and is not listed. Texts of the current versions of
    /// entries, of the versions in their history, of groups, and of the database are all listed.
    ///
    /// The result holds where each text is and what it is, never the text (a name is given where
    /// there is one: see [`TextIssue`]), in a stable order: entries by ID with their history
    /// versions after them, then groups, then the database. One pass over the database; nothing
    /// is changed. Empty when the file is clean.
    ///
    /// Two names that become the same once the characters are left out are a different problem:
    /// saving is refused ([`Error::NameCollision`]).
    pub fn text_issues(&self) -> Vec<TextIssue> {
        let db = self.db();
        let mut found = Collector { issues: Vec::new() };
        for entry in db.iter_all_entries() {
            let id = EntryId::from_kdbx(entry.id());
            found.entry(NameLocation::Entry(id), &entry);
            if let Some(history) = &entry.history {
                for version in 0..history.get_entries().len() {
                    if let Some(old) = entry.historical(version) {
                        let version = u32::try_from(version).unwrap_or(u32::MAX);
                        found.entry(NameLocation::HistoryVersion { entry: id, version }, &old);
                    }
                }
            }
        }
        for group in db.iter_all_groups() {
            let location = NameLocation::Group(GroupId::from_kdbx(group.id()));
            found.text(location, TextPart::GroupName, None, &group.name);
            if let Some(notes) = &group.notes {
                found.text(location, TextPart::GroupNotes, None, notes);
            }
            found.tags(location, &group.tags);
            if let Some(sequence) = &group.default_autotype_sequence {
                found.text(location, TextPart::GroupAutoTypeSequence, None, sequence);
            }
            found.custom_data(location, group.custom_data.iter());
        }
        let meta = &db.meta;
        let here = NameLocation::Database;
        for (what, text) in [
            (TextPart::DatabaseName, &meta.database_name),
            (TextPart::DatabaseDescription, &meta.database_description),
            (TextPart::DefaultUserName, &meta.default_username),
            (TextPart::Generator, &meta.generator),
        ] {
            if let Some(text) = text {
                found.text(here, what, None, text);
            }
        }
        found.custom_data(here, meta.custom_data.iter());
        for icon in db.iter_all_custom_icons() {
            if let Some(name) = &icon.name {
                found.text(here, TextPart::IconName, None, name);
            }
        }
        let mut issues = found.issues;
        issues.sort_by(|a, b| {
            rank(&a.location)
                .cmp(&rank(&b.location))
                .then_with(|| a.what.cmp(&b.what))
                .then_with(|| a.name.cmp(&b.name))
        });
        issues
    }

    /// Remove the custom data item with this exact `key` from an entry, a group or the database.
    /// Returns `false`, touching nothing, when there is none. No history version is filed and no
    /// time is changed: custom data is what plugins and other programs keep, not the user's
    /// content.
    ///
    /// This is the repair of an [`Error::NameCollision`] of custom data keys, which no other
    /// call can make: two keys that differ only in characters a file cannot hold. The keys as
    /// they are stored, characters included, are in [`Vault::text_issues`] (as the `name` of a
    /// [`TextPart::CustomDataKey`]). Custom data of a history version is not reachable: delete
    /// the version ([`Vault::delete_history`]).
    ///
    /// Errors: [`Error::EntryNotFound`], [`Error::GroupNotFound`].
    pub fn remove_custom_data(&mut self, owner: CustomDataOwner, key: &str) -> Result<bool> {
        match owner {
            CustomDataOwner::Entry(id) => {
                let found = self
                    .db()
                    .entry(id.to_kdbx())
                    .ok_or(Error::EntryNotFound(id))?;
                if !found.custom_data.contains_key(key) {
                    return Ok(false);
                }
                let Some(mut entry) = self.db_mut().entry_mut(id.to_kdbx()) else {
                    return Err(Error::EntryNotFound(id));
                };
                Ok(entry.custom_data.remove(key).is_some())
            }
            CustomDataOwner::Group(id) => {
                let found = self
                    .db()
                    .group(id.to_kdbx())
                    .ok_or(Error::GroupNotFound(id))?;
                if !found.custom_data.contains_key(key) {
                    return Ok(false);
                }
                let Some(mut group) = self.db_mut().group_mut(id.to_kdbx()) else {
                    return Err(Error::GroupNotFound(id));
                };
                Ok(group.custom_data.remove(key).is_some())
            }
            CustomDataOwner::Database => {
                if !self.db().meta.custom_data.contains_key(key) {
                    return Ok(false);
                }
                Ok(self.db_mut().meta.custom_data.remove(key).is_some())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use kdbx::db::{CustomDataItem, CustomDataValue, Value};

    use super::*;
    use crate::{Credentials, EntryChanges, FieldRef, NewEntry, NewGroup, TextInput};

    fn creds() -> Credentials {
        Credentials::password("issues-test")
    }

    fn item(value: &str) -> CustomDataItem {
        CustomDataItem {
            value: Some(CustomDataValue::String(value.to_owned())),
            last_modification_time: None,
        }
    }

    /// A vault with an entry and a group, saved once (so it is clean), and what to repair.
    fn vault() -> (Vault, EntryId, GroupId) {
        let mut vault = Vault::create(&creds(), "Issues").unwrap();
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
    fn a_clean_database_has_no_issues_and_looking_changes_nothing() {
        let (vault, ..) = vault();
        assert!(vault.text_issues().is_empty());
        assert!(!vault.is_dirty());
    }

    #[test]
    fn every_unprotected_text_with_a_forbidden_character_is_listed_without_its_value() {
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
        let issues = vault.text_issues();
        let at = |location: NameLocation, what: TextPart, name: Option<&str>| TextIssue {
            location,
            what,
            name: name.map(str::to_owned),
        };
        let entry = NameLocation::Entry(id);
        for expected in [
            at(entry, TextPart::FieldValue, Some("Notes")),
            at(entry, TextPart::FieldName, Some("Fi\u{7}eld")),
            at(entry, TextPart::FieldValue, Some("Plain")),
            at(entry, TextPart::AttachmentName, Some("a\u{1}.txt")),
            at(entry, TextPart::Tag, None),
            at(entry, TextPart::CustomDataKey, Some("k\u{4}")),
            at(entry, TextPart::CustomDataValue, Some("k\u{4}")),
            at(NameLocation::Group(group), TextPart::GroupName, None),
            at(NameLocation::Group(group), TextPart::GroupNotes, None),
            at(
                NameLocation::Group(group),
                TextPart::CustomDataValue,
                Some("gk"),
            ),
            at(NameLocation::Database, TextPart::DatabaseName, None),
            at(
                NameLocation::Database,
                TextPart::CustomDataKey,
                Some("dk\u{10}"),
            ),
        ] {
            assert!(
                issues.contains(&expected),
                "missing {expected:?}: {issues:?}"
            );
        }
        // The history version: its title (its other texts are the entry's from before, which are
        // clean in the file) is listed at version 0.
        let history = NameLocation::HistoryVersion {
            entry: id,
            version: 0,
        };
        let old = issues
            .iter()
            .filter(|issue| issue.location == history)
            .collect::<Vec<_>>();
        // The version was filed from the entry as it was then: it holds all of the above, but its
        // title is the clean one; the new title is the current version's.
        assert!(
            old.iter()
                .any(|i| i.what == TextPart::FieldValue && i.name.as_deref() == Some("Notes"))
        );
        assert!(issues.contains(&at(entry, TextPart::FieldValue, Some("Title"))));
        // The protected values are not listed, and nothing prints a value.
        assert!(
            !issues
                .iter()
                .any(|i| i.name.as_deref() == Some("Password")
                    || i.name.as_deref() == Some("Hidden"))
        );
        let shown = format!("{issues:?}");
        for value in ["secret", "pa\\u{1b}ss", "fine", "pl\\u{c}ain"] {
            assert!(!shown.contains(value), "{value}: {shown}");
        }
        // A stable order: entries first, the database last; asking again gives the same list.
        assert_eq!(issues.last().unwrap().location, NameLocation::Database);
        assert_eq!(vault.text_issues(), issues);

        // The saved file has none of the characters in unprotected text, and keeps them in the
        // protected values; the vault in memory still has them until it is reloaded.
        let again = saved(&vault).unwrap();
        assert!(again.text_issues().is_empty());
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
        assert!(!vault.text_issues().is_empty());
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
    fn one_rename_or_removal_repairs_colliding_attachment_names_without_a_history_version() {
        for rename in [true, false] {
            let (mut vault, id) = colliding_attachments();
            assert!(matches!(collision(&vault).0, crate::NameKind::Attachment));
            let history = vault.entry(id).unwrap().history.len();
            if rename {
                assert!(
                    vault
                        .rename_attachment(id, "a\u{1}b.txt", "renamed.txt")
                        .unwrap()
                );
            } else {
                vault.remove_attachment(id, "a\u{1}b.txt").unwrap();
            }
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
            assert_eq!(
                names,
                if rename {
                    vec!["renamed.txt", "ab.txt", "other.txt"]
                } else {
                    vec!["ab.txt", "other.txt"]
                }
            );
            assert_eq!(again.attachment(id, "ab.txt").unwrap().expose(), [2]);
        }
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
    fn colliding_custom_data_keys_are_removed_by_the_keys_text_issues_lists() {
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
        for (owner, location, expected, advice) in [
            (
                CustomDataOwner::Entry(id),
                NameLocation::Entry(id),
                "k\u{1}",
                "remove_custom_data",
            ),
            (
                CustomDataOwner::Group(group),
                NameLocation::Group(group),
                "g\u{2}",
                "remove_custom_data",
            ),
            (
                CustomDataOwner::Database,
                NameLocation::Database,
                "d\u{3}",
                "remove_custom_data",
            ),
        ] {
            // The collision is reported, with advice that names the repair.
            let message = vault.to_bytes().unwrap_err().to_string();
            assert!(message.contains(advice), "{message}");
            // The exact key comes from the listing.
            let key = vault
                .text_issues()
                .into_iter()
                .find(|issue| issue.location == location && issue.what == TextPart::CustomDataKey)
                .and_then(|issue| issue.name)
                .unwrap();
            assert_eq!(key, expected);
            assert!(vault.remove_custom_data(owner, &key).unwrap());
            assert!(!vault.remove_custom_data(owner, &key).unwrap());
        }
        assert!(saved(&vault).is_ok());
        // An entry or a group that is not there.
        let gone = EntryId::from_uuid(uuid::Uuid::from_u128(1));
        assert!(matches!(
            vault.remove_custom_data(CustomDataOwner::Entry(gone), "k"),
            Err(Error::EntryNotFound(_))
        ));
        let gone = GroupId::from_uuid(uuid::Uuid::from_u128(1));
        assert!(matches!(
            vault.remove_custom_data(CustomDataOwner::Group(gone), "k"),
            Err(Error::GroupNotFound(_))
        ));
    }

    #[test]
    fn a_missing_key_touches_nothing() {
        let (mut vault, id, group) = vault();
        for owner in [
            CustomDataOwner::Entry(id),
            CustomDataOwner::Group(group),
            CustomDataOwner::Database,
        ] {
            assert!(!vault.remove_custom_data(owner, "nothing").unwrap());
        }
        assert!(!vault.is_dirty());
    }
}
