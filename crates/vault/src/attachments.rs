//! Attachments: reading them, and adding, replacing, renaming and removing them.
//!
//! An attachment is a named file on an entry. The database keeps the bytes once in an attachment
//! pool and each entry (and each of its history versions) points at a pool item by name; two names
//! that point at the same item cost the bytes once in the file. The listing (name and size) is part
//! of [`EntryView`](crate::EntryView) and of each [`HistoryInfo`](crate::HistoryInfo) and holds no
//! data; the bytes come only from [`Vault::attachment`] and [`Vault::history_attachment`], as a
//! [`SecretBytes`] that is wiped when dropped (attachments are scans of passports and key files).
//!
//! # Rules every write here follows
//!
//! - All validation happens first, on read-only access; a refused call changes nothing (not even
//!   the dirty flag). A call that would change nothing says so and does not touch the database
//!   either.
//! - One call is one tracked edit: one new history version holding the entry as it was, whatever
//!   the call did, the oldest versions dropped if [`Vault::history_limits`] are exceeded, and the
//!   modification and access times of the entry set to now. A removed or replaced attachment stays
//!   in that history version: history keeps it.
//! - The vault never stores the same bytes twice: data that the pool already holds (for another
//!   entry, or for an older version of this one) is shared, not added again. That is also the
//!   answer to files that hold duplicates, which the vault leaves alone on opening and saving
//!   (see [`Vault::to_bytes`]): it never makes one itself, so it has no use for a clean-up on save.
//! - New data is stored *protected*. The vault writes KDBX 4, and KeePassXC 2.7 writes every
//!   attachment of a KDBX 4 file with the protected flag (measured with `keepassxc-cli
//!   attachment-import` into a KDBX 4 file); the flag keeps the bytes encrypted in memory and
//!   wiped when freed. Data that matches an item the pool holds with the other flag is shared as
//!   that item has it.

use kdbx::db::{EntryMut, Value};

use crate::error::{Error, Result};
use crate::ids::EntryId;
use crate::model::HistoryRef;
use crate::secret::SecretBytes;
use crate::text::{TextInput, check_text};
use crate::vault::Vault;

/// A name that can be given to an attachment: it passes [`check_text`] and is not empty or blank,
/// `.` or `..`, and has no `/` or `\`, because shells write attachments out as files of that name.
fn check_name(name: &str) -> Result<()> {
    check_text(name, TextInput::AttachmentName)?;
    if name.trim().is_empty() || name == "." || name == ".." || name.contains(['/', '\\']) {
        return Err(Error::InvalidAttachmentName(name.to_owned()));
    }
    Ok(())
}

/// Point the attachment `name` of `target` at the pool item that holds `data`, sharing one the
/// pool has and storing the data (protected) when it has none. A name the entry has is replaced.
///
/// Looks the item up now, in the pool as it is at this moment: the tracked edit that came before
/// can have dropped an item that only an old version of the entry used.
fn put(target: &mut EntryMut<'_>, name: &str, data: &[u8]) {
    let existing = {
        let pool = target.database_mut();
        pool.find_attachment(data, true)
            .or_else(|| pool.find_attachment(data, false))
    };
    if let Some(id) = existing
        && target.add_attachment_shared(name, id).is_ok()
    {
        return;
    }
    target.add_attachment(name, Value::protected(data.to_vec()));
}

impl Vault {
    /// The bytes of the attachment `name` of an entry. Works for entries in the recycle bin.
    ///
    /// Errors: [`Error::EntryNotFound`], [`Error::AttachmentNotFound`] (names are compared
    /// exactly, case included).
    pub fn attachment(&self, entry: EntryId, name: &str) -> Result<SecretBytes> {
        let found = self
            .db()
            .entry(entry.to_kdbx())
            .ok_or(Error::EntryNotFound(entry))?;
        let attachment = found
            .attachment_by_name(name)
            .ok_or_else(|| Error::AttachmentNotFound(name.to_owned()))?;
        Ok(SecretBytes::new(attachment.data.get().clone()))
    }

    /// The bytes the attachment `name` had in an older version of the entry. `version` is the
    /// [`HistoryInfo::handle`](crate::HistoryInfo::handle) of a fresh [`Vault::entry`]; it names
    /// the version by position and modification time, as [`Vault::restore_history`] does.
    ///
    /// Errors: [`Error::EntryNotFound`], [`Error::HistoryNotFound`] (no such position, or the
    /// version there has another modification time), [`Error::AttachmentNotFound`].
    pub fn history_attachment(
        &self,
        entry: EntryId,
        version: HistoryRef,
        name: &str,
    ) -> Result<SecretBytes> {
        let found = self
            .db()
            .entry(entry.to_kdbx())
            .ok_or(Error::EntryNotFound(entry))?;
        let old = self.history_version(&found, entry, version)?;
        let attachment = old
            .attachment_by_name(name)
            .ok_or_else(|| Error::AttachmentNotFound(name.to_owned()))?;
        Ok(SecretBytes::new(attachment.data.get().clone()))
    }

    /// Add an attachment to an entry: one tracked edit (see the module documentation).
    ///
    /// The name must not be empty or blank, `.` or `..`, and must hold no `/` or `\` (they would
    /// not be a file name when a shell writes the attachment out): [`Error::InvalidAttachmentName`];
    /// a character a file cannot store is [`Error::InvalidText`] with
    /// [`TextInput::AttachmentName`]. A name the entry already has is [`Error::AttachmentExists`]:
    /// [`Vault::replace_attachment`] is the way to overwrite. Data that is larger than
    /// [`OpenOptions::max_decompressed_bytes`](crate::OpenOptions) of the vault is
    /// [`Error::AttachmentTooLarge`]: no database that holds it could be opened again. An empty
    /// attachment is fine.
    ///
    /// Data the database already holds (for another entry, or in the history) is shared, not
    /// stored again. Errors, with nothing changed: [`Error::EntryNotFound`] and the ones above.
    pub fn add_attachment(&mut self, entry: EntryId, name: &str, data: &[u8]) -> Result<()> {
        check_name(name)?;
        let found = self
            .db()
            .entry(entry.to_kdbx())
            .ok_or(Error::EntryNotFound(entry))?;
        if found.attachment_by_name(name).is_some() {
            return Err(Error::AttachmentExists(name.to_owned()));
        }
        self.check_size(data)?;
        self.edit_attachments(entry, |target| put(target, name, data))
    }

    /// Replace the data of the attachment `name` of an entry, keeping its name and its place in
    /// the list: one tracked edit, whose history version holds the old data. Returns `false`,
    /// touching nothing (no history version, no new modification time, the vault stays clean),
    /// when the attachment already holds exactly these bytes.
    ///
    /// Errors, with nothing changed: [`Error::EntryNotFound`], [`Error::AttachmentNotFound`] (use
    /// [`Vault::add_attachment`] for a new one), [`Error::AttachmentTooLarge`].
    pub fn replace_attachment(&mut self, entry: EntryId, name: &str, data: &[u8]) -> Result<bool> {
        let found = self
            .db()
            .entry(entry.to_kdbx())
            .ok_or(Error::EntryNotFound(entry))?;
        let current = found
            .attachment_by_name(name)
            .ok_or_else(|| Error::AttachmentNotFound(name.to_owned()))?;
        if current.data.get().as_slice() == data {
            return Ok(false);
        }
        self.check_size(data)?;
        self.edit_attachments(entry, |target| put(target, name, data))?;
        Ok(true)
    }

    /// Give the attachment `from` of an entry the name `to`, keeping its place in the list: one
    /// tracked edit. Returns `false`, touching nothing, when `from` and `to` are the same name.
    ///
    /// `to` is checked like the name of [`Vault::add_attachment`] (and may not be a name the entry
    /// has: [`Error::AttachmentExists`]); `from` can be any name the entry has, so that a name
    /// another program wrote, a path say, can be repaired.
    ///
    /// Errors, with nothing changed: [`Error::EntryNotFound`], [`Error::AttachmentNotFound`],
    /// [`Error::InvalidAttachmentName`], [`Error::InvalidText`], [`Error::AttachmentExists`].
    pub fn rename_attachment(&mut self, entry: EntryId, from: &str, to: &str) -> Result<bool> {
        let found = self
            .db()
            .entry(entry.to_kdbx())
            .ok_or(Error::EntryNotFound(entry))?;
        let source = found
            .attachment_by_name(from)
            .ok_or_else(|| Error::AttachmentNotFound(from.to_owned()))?;
        if from == to {
            return Ok(false);
        }
        check_name(to)?;
        if found.attachment_by_name(to).is_some() {
            return Err(Error::AttachmentExists(to.to_owned()));
        }
        let id = source.id();
        // The names that come after `from`: the new name goes to the end of the list when it is
        // added, so they are put behind it again to keep the order.
        let later: Vec<(String, kdbx::db::AttachmentId)> = found
            .attachments_named()
            .skip_while(|(name, _)| *name != from)
            .skip(1)
            .map(|(name, attachment)| (name.to_owned(), attachment.id()))
            .collect();
        let taken: Vec<String> = found
            .attachments_named()
            .map(|(name, _)| name.to_owned())
            .collect();
        self.edit_attachments(entry, |target| {
            // Every step keeps at least one name on the item, so that it cannot be dropped from the
            // pool half way (a history that keeps no versions would not hold it).
            let shared = target.add_attachment_shared(to, id);
            debug_assert!(shared.is_ok(), "the item is in the pool");
            target.remove_attachment_by_name(from);
            for (name, later_id) in later {
                let mut holder = String::from("keedex-renaming");
                while taken.contains(&holder) || holder == to {
                    holder.push('_');
                }
                let held = target.add_attachment_shared(holder.as_str(), later_id);
                debug_assert!(held.is_ok(), "the item is in the pool");
                target.remove_attachment_by_name(&name);
                let again = target.add_attachment_shared(name, later_id);
                debug_assert!(again.is_ok(), "the item is in the pool");
                target.remove_attachment_by_name(&holder);
            }
        })?;
        Ok(true)
    }

    /// Remove the attachment `name` from an entry: one tracked edit. The history version it files
    /// still holds the attachment (history keeps it), so the data leaves the database only when no
    /// version of any entry uses it any more: another entry that shares it keeps it too, and a
    /// database whose history limit keeps no versions drops it at once.
    ///
    /// Errors, with nothing changed: [`Error::EntryNotFound`], [`Error::AttachmentNotFound`].
    pub fn remove_attachment(&mut self, entry: EntryId, name: &str) -> Result<()> {
        let found = self
            .db()
            .entry(entry.to_kdbx())
            .ok_or(Error::EntryNotFound(entry))?;
        if found.attachment_by_name(name).is_none() {
            return Err(Error::AttachmentNotFound(name.to_owned()));
        }
        self.edit_attachments(entry, |target| target.remove_attachment_by_name(name))
    }

    /// Refuse data that alone is over the size a database may hold.
    fn check_size(&self, data: &[u8]) -> Result<()> {
        let limit = self.open_options().max_decompressed_bytes;
        if u64::try_from(data.len()).unwrap_or(u64::MAX) > limit {
            return Err(Error::AttachmentTooLarge { limit });
        }
        Ok(())
    }

    /// The tracked edit every write of this module is: files the old version, runs `change` on
    /// the entry, and sets the modification and access times.
    fn edit_attachments(
        &mut self,
        entry: EntryId,
        change: impl FnOnce(&mut EntryMut<'_>),
    ) -> Result<()> {
        let when = crate::edit::now();
        let db = self.db_mut();
        let Some(mut target) = db.entry_mut(entry.to_kdbx()) else {
            return Err(Error::EntryNotFound(entry));
        };
        let mut tracked = target.track_changes();
        let mut target = tracked.as_mut();
        change(&mut target);
        target.times.last_modification = Some(when);
        target.times.last_access = Some(when);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use kdbx::db::Value;

    use super::*;
    use crate::error::{NameKind, NameLocation};
    use crate::{Credentials, NewEntry};

    fn creds() -> Credentials {
        Credentials::password("collision-test")
    }

    #[test]
    fn names_are_checked() {
        for good in [
            "a",
            "a b.txt",
            " lead",
            "trail ",
            "…",
            "日本語.pdf",
            "a.b",
            "...",
            ".x",
        ] {
            check_name(good).unwrap_or_else(|e| panic!("{good:?}: {e}"));
        }
        for bad in ["", " ", "\t\n", ".", "..", "a/b", "a\\b", "/", "\\"] {
            assert!(
                matches!(check_name(bad), Err(Error::InvalidAttachmentName(ref n)) if n == bad),
                "{bad:?}"
            );
        }
        assert!(matches!(
            check_name("a\u{1}"),
            Err(Error::InvalidText {
                what: TextInput::AttachmentName
            })
        ));
    }

    /// A vault saved to a file in a scratch directory, clean, with one entry.
    fn saved_vault(tag: &str) -> (Vault, EntryId, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "keedex-attachments-unit-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut vault = Vault::create(&creds(), "Collisions").unwrap();
        let root = crate::GroupId::from_kdbx(vault.db().root().id());
        let id = vault.add_entry(root, NewEntry::new("Colliding")).unwrap();
        let path = dir.join("db.kdbx");
        vault.save_as(&path).unwrap();
        assert!(!vault.is_dirty());
        (vault, id, path)
    }

    /// What saving says about names that collide, and that it leaves everything as it was.
    fn assert_refused(
        vault: &mut Vault,
        path: &std::path::Path,
        expected_kind: NameKind,
        expected_location: NameLocation,
        expected_name: &str,
    ) {
        let on_disk = std::fs::read(path).unwrap();
        for result in [
            vault.save().map(|_| ()),
            vault.to_bytes().map(|_| ()),
            vault.prepare_save(Some(&on_disk)).map(|_| ()),
        ] {
            let error = result.unwrap_err();
            let shown = error.to_string();
            match error {
                Error::NameCollision {
                    kind,
                    location,
                    name,
                } => {
                    assert_eq!(kind, expected_kind);
                    assert_eq!(location, expected_location);
                    assert_eq!(name, expected_name);
                    // The message says which entry and which name, and what to do.
                    assert!(shown.contains(&expected_location.to_string()), "{shown}");
                    assert!(shown.contains(expected_name), "{shown}");
                    assert!(shown.contains("rename or remove"), "{shown}");
                }
                other => panic!("not reported as itself: {other}"),
            }
        }
        // Nothing was written, and the vault still holds its changes.
        assert_eq!(std::fs::read(path).unwrap(), on_disk);
        assert!(vault.is_dirty());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn saving_names_the_entry_and_the_attachment_that_collide() {
        let (mut vault, id, path) = saved_vault("attachment");
        {
            // The vault's own operations refuse control characters, so this goes in at the
            // `kdbx` layer, as a database that another program wrote would hold them.
            let mut entry = vault.db_mut().entry_mut(id.to_kdbx()).unwrap();
            entry.add_attachment("a\u{1}b.txt", Value::unprotected(vec![1]));
            entry.add_attachment("ab.txt", Value::unprotected(vec![2]));
        }
        assert_refused(
            &mut vault,
            &path,
            NameKind::Attachment,
            NameLocation::Entry(id),
            "ab.txt",
        );
    }

    #[test]
    fn saving_names_the_field_that_collides() {
        let (mut vault, id, path) = saved_vault("field");
        {
            let mut entry = vault.db_mut().entry_mut(id.to_kdbx()).unwrap();
            entry.set_unprotected("Fi\u{7}eld", "1");
            entry.set_unprotected("Field", "2");
        }
        assert_refused(
            &mut vault,
            &path,
            NameKind::Field,
            NameLocation::Entry(id),
            "Field",
        );
    }

    #[test]
    fn saving_names_the_history_version_that_collides() {
        let (mut vault, id, path) = saved_vault("history");
        {
            let mut entry = vault.db_mut().entry_mut(id.to_kdbx()).unwrap();
            entry.add_attachment("x\u{1f}y", Value::unprotected(vec![1]));
            entry.add_attachment("xy", Value::unprotected(vec![2]));
            let mut tracked = entry.track_changes();
            let mut now = tracked.as_mut();
            now.remove_attachment_by_name("x\u{1f}y");
            now.remove_attachment_by_name("xy");
        }
        assert_refused(
            &mut vault,
            &path,
            NameKind::Attachment,
            NameLocation::HistoryVersion {
                entry: id,
                version: 0,
            },
            "xy",
        );
    }

    #[test]
    fn a_collision_is_not_reported_as_a_generic_save_failure() {
        let error = Error::from(kdbx::Error::NameCollision {
            kind: kdbx::NameKind::CustomDataKey,
            location: kdbx::NameLocation::Meta,
            name: "k".into(),
        });
        assert!(matches!(
            error,
            Error::NameCollision {
                kind: NameKind::CustomDataKey,
                location: NameLocation::Database,
                ..
            }
        ));
        assert!(!matches!(error, Error::Save(_)));
    }
}
