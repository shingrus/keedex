//! The write side for history, and the database's history limits.
//!
//! An entry's history holds its older versions, oldest first. Versions are added by
//! [`Vault::update_entry`] and [`Vault::restore_history`] (through the fork's tracked edit, which
//! also drops the oldest versions when the limits of [`Vault::history_limits`] are exceeded).
//! Because an edit can shift positions, the operations here name a version by a
//! [`HistoryRef`](crate::HistoryRef): its position plus its modification time as a guard.

use kdbx::db::{self, AttachmentId, Entry, EntryRef, History, Value};

use crate::edit::{clone_data, copy_icon, now};
use crate::error::{Error, Result};
use crate::ids::EntryId;
use crate::model::HistoryRef;
use crate::read::times;
use crate::vault::Vault;

/// How much history the database keeps per entry (KeePass's `HistoryMaxItems` and
/// `HistoryMaxSize`). `None` is no limit; the file stores that as -1.
///
/// The limits are applied when a version is added: the versions with the oldest modification
/// time are dropped first, first until there are at most `max_items` of them and then until
/// they together take at most `max_size_bytes` (counted as KeePassXC counts: field names and
/// values, attachment names and data, tags, Auto-Type strings, custom data). Changing the limits
/// does not shorten the histories that exist; the next edit of an entry does.
///
/// A database file without these settings is [`HistoryLimits::unlimited`] for the vault (KeePassXC
/// would apply its defaults of 10 versions and 6 MiB when it opens such a file).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct HistoryLimits {
    /// The most versions kept per entry. `Some(0)` keeps none.
    pub max_items: Option<u32>,
    /// The most bytes the versions of an entry may take together.
    pub max_size_bytes: Option<u64>,
}

impl HistoryLimits {
    pub fn new(max_items: Option<u32>, max_size_bytes: Option<u64>) -> Self {
        Self {
            max_items,
            max_size_bytes,
        }
    }

    /// No limit on either.
    pub fn unlimited() -> Self {
        Self::default()
    }
}

/// The file's number as a limit: negative or missing is no limit.
fn limit_from_file(value: Option<isize>) -> Option<u64> {
    value.and_then(|n| u64::try_from(n).ok())
}

/// A limit as the file's number: no limit is -1.
fn limit_to_file(limit: Option<u64>) -> isize {
    limit.map_or(-1, |n| isize::try_from(n).unwrap_or(isize::MAX))
}

/// An attachment of the restored version that the entry has to be pointed at.
struct Wanted {
    name: String,
    /// The pool item of the restored version.
    id: AttachmentId,
    /// A copy of the data, taken only when the tracked edit could drop the item.
    data: Option<Value<Vec<u8>>>,
}

/// Whether two versions have the same attachments (names and data), without copying any data.
fn same_attachments(a: &EntryRef<'_>, b: &EntryRef<'_>) -> bool {
    a.attachments_named().count() == b.attachments_named().count()
        && a.attachments_named().all(|(name, attachment)| {
            b.attachment_by_name(name)
                .is_some_and(|other| other.data.get() == attachment.data.get())
        })
}

/// Whether two versions have the same content: everything an edit can change, but not the times
/// (apart from the expiry) and not the history.
fn same_content(a: &EntryRef<'_>, b: &EntryRef<'_>) -> bool {
    a.fields == b.fields
        && a.autotype == b.autotype
        && a.tags == b.tags
        && a.custom_data == b.custom_data
        && a.foreground_color == b.foreground_color
        && a.background_color == b.background_color
        && a.override_url == b.override_url
        && a.quality_check == b.quality_check
        && a.times.expires == b.times.expires
        && a.times.expiry == b.times.expiry
        && a.icon() == b.icon()
        && same_attachments(a, b)
}

impl Vault {
    /// The database's history limits.
    pub fn history_limits(&self) -> HistoryLimits {
        let meta = &self.db().meta;
        HistoryLimits {
            max_items: limit_from_file(meta.history_max_items)
                .map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
            max_size_bytes: limit_from_file(meta.history_max_size),
        }
    }

    /// Set the database's history limits (see [`HistoryLimits`]). Returns `false`, touching
    /// nothing, when they already are these.
    pub fn set_history_limits(&mut self, limits: HistoryLimits) -> bool {
        if self.history_limits() == limits {
            return false;
        }
        let meta = &mut self.db_mut().meta;
        meta.history_max_items = Some(limit_to_file(limits.max_items.map(u64::from)));
        meta.history_max_size = Some(limit_to_file(limits.max_size_bytes));
        true
    }

    /// The history version `version` names, or [`Error::HistoryNotFound`] when the position does
    /// not exist or the version there was modified at another time.
    pub(crate) fn history_version<'a>(
        &'a self,
        entry: &'a EntryRef<'a>,
        id: EntryId,
        version: HistoryRef,
    ) -> Result<EntryRef<'a>> {
        let not_found = Error::HistoryNotFound {
            entry: id,
            index: version.index,
        };
        let index = usize::try_from(version.index).map_err(|_| not_found)?;
        let found = entry.historical(index).ok_or(Error::HistoryNotFound {
            entry: id,
            index: version.index,
        })?;
        if times(&found.times).modified != version.modified {
            return Err(Error::HistoryNotFound {
                entry: id,
                index: version.index,
            });
        }
        Ok(found)
    }

    /// Make an older version of an entry the current one, as KeePassXC's "restore" does.
    ///
    /// The entry as it is now becomes a new history version (one new version, through the same
    /// tracked edit as [`Vault::update_entry`], which may drop the oldest versions if the limits
    /// are exceeded), and the content of `version` becomes current: all fields with their
    /// protection, tags, expiry, icon, attachments, colours, Auto-Type settings and custom data.
    /// The modification and access times become now; the creation time, location and the history
    /// itself are kept. The restored version stays in the history.
    ///
    /// The attachments are shared, not copied: the entry points at the same items of the
    /// database's attachment pool as the restored version does, so the pool does not grow and the
    /// file does not get bigger. An attachment the entry has already, with the same name and
    /// data, is left as it is. (If the tracked edit drops the restored version because of the
    /// history limits, and with it an item only that version used, the item is stored again from
    /// the data the vault took first; nothing is lost.)
    ///
    /// Returns `false`, touching nothing, when `version` has exactly the current content.
    ///
    /// Errors: [`Error::EntryNotFound`], [`Error::HistoryNotFound`] (no such position, or the
    /// version there has another modification time than `version.modified`).
    pub fn restore_history(&mut self, entry: EntryId, version: HistoryRef) -> Result<bool> {
        let kid = entry.to_kdbx();
        let found = self.db().entry(kid).ok_or(Error::EntryNotFound(entry))?;
        let old = self.history_version(&found, entry, version)?;
        if same_content(&found, &old) {
            return Ok(false);
        }
        // Take everything out of the restored version before the edit: the edit adds a version,
        // which can drop the very version being restored (and the pool items only it used) when
        // a limit is reached. Replacing an attachment of the entry later can free an item as
        // well. An item that only this entry's versions use is therefore at risk, so its data is
        // copied now; an item another entry uses cannot go.
        let content: Entry = (*old).clone();
        let fallback = old.builtin_icon();
        let mut wanted: Vec<Wanted> = Vec::new();
        for (name, attachment) in old.attachments_named() {
            let same_as_current = found.attachment_by_name(name).is_some_and(|current| {
                current.id() == attachment.id() || current.data.get() == attachment.data.get()
            });
            if same_as_current {
                continue;
            }
            let id = attachment.id();
            let at_risk = attachment.entries(true).all(|user| user.id() == found.id());
            wanted.push(Wanted {
                name: name.to_owned(),
                id,
                data: at_risk.then(|| clone_data(&attachment.data)),
            });
        }
        // Names the restored version does not have at all. The others are replaced by adding
        // theirs, which comes first: removing a name could free an item that a name still to be
        // added points at.
        let drop_names: Vec<String> = found
            .attachments_named()
            .map(|(name, _)| name.to_owned())
            .filter(|name| old.attachment_by_name(name).is_none())
            .collect();

        let when = now();
        let db = self.db_mut();
        let Some(mut target) = db.entry_mut(kid) else {
            return Err(Error::EntryNotFound(entry));
        };
        let mut tracked = target.track_changes();
        // Which of the items still exist now that the limits were enforced. Looked at once, before
        // anything is added: the ids of removed items are handed out again to new ones.
        let live: Vec<bool> = {
            let mut handle = tracked.as_mut();
            let pool = handle.database_mut();
            wanted
                .iter()
                .map(|item| pool.attachment(item.id).is_some())
                .collect()
        };
        let mut target = tracked.as_mut();
        target.fields = content.fields.clone();
        target.autotype = content.autotype.clone();
        target.tags = content.tags.clone();
        target.custom_data = content.custom_data.clone();
        target.foreground_color = content.foreground_color.clone();
        target.background_color = content.background_color.clone();
        target.override_url = content.override_url.clone();
        target.quality_check = content.quality_check;
        target.times.expires = content.times.expires;
        target.times.expiry = content.times.expiry;
        // (A custom icon the database no longer holds leaves the built-in number stored next to
        // it, or no icon if there is none.)
        copy_icon(&mut target, content.icon(), fallback);
        for (item, live) in wanted.into_iter().zip(live) {
            if live
                && target
                    .add_attachment_shared(item.name.clone(), item.id)
                    .is_ok()
            {
                continue;
            }
            // The item went with the version the tracked edit dropped: store the data again (or
            // share the copy a name before it just stored).
            let Some(data) = item.data else {
                debug_assert!(false, "an item that can go has its data taken first");
                continue;
            };
            let protected = data.is_protected();
            let existing = target.database_mut().find_attachment(data.get(), protected);
            match existing {
                Some(id) if target.add_attachment_shared(item.name.clone(), id).is_ok() => {}
                _ => {
                    target.add_attachment(item.name, data);
                }
            }
        }
        for name in &drop_names {
            target.remove_attachment_by_name(name);
        }
        target.times.last_modification = Some(when);
        target.times.last_access = Some(when);
        Ok(true)
    }

    /// Delete one history version. The entry itself, its modification time and the other versions
    /// are untouched (the positions after `version` move down by one).
    ///
    /// Errors: [`Error::EntryNotFound`], [`Error::HistoryNotFound`] (see
    /// [`Vault::restore_history`]).
    pub fn delete_history(&mut self, entry: EntryId, version: HistoryRef) -> Result<()> {
        let kid = entry.to_kdbx();
        let found = self.db().entry(kid).ok_or(Error::EntryNotFound(entry))?;
        self.history_version(&found, entry, version)?;
        let index = usize::try_from(version.index).unwrap_or(usize::MAX);
        let kept: Vec<Entry> = found
            .history
            .as_ref()
            .map(|history| {
                history
                    .get_entries()
                    .iter()
                    .enumerate()
                    .filter(|(position, _)| *position != index)
                    .map(|(_, old)| old.clone())
                    .collect()
            })
            .unwrap_or_default();
        self.replace_history(kid, kept);
        Ok(())
    }

    /// Delete the whole history of an entry. Returns how many versions there were; with none,
    /// nothing is touched.
    ///
    /// Errors: [`Error::EntryNotFound`].
    pub fn clear_history(&mut self, entry: EntryId) -> Result<u32> {
        let kid = entry.to_kdbx();
        let found = self.db().entry(kid).ok_or(Error::EntryNotFound(entry))?;
        let count = found
            .history
            .as_ref()
            .map_or(0, |history| history.get_entries().len());
        if count == 0 {
            return Ok(0);
        }
        self.replace_history(kid, Vec::new());
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    /// Give the entry exactly these history versions, and bring the attachments' and custom
    /// icons' references to the entry in line (versions that are gone no longer use theirs).
    fn replace_history(&mut self, entry: db::EntryId, versions: Vec<Entry>) {
        let db = self.db_mut();
        if let Some(mut target) = db.entry_mut(entry) {
            let mut history = History::default();
            for version in versions {
                history.add_entry(version);
            }
            target.history = Some(history);
        }
        db.remove_unused_attachments();
    }
}
