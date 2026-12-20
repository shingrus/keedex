//! The write side for history, and the database's history limits.
//!
//! An entry's history holds its older versions, oldest first. Versions are added by
//! [`Vault::update_entry`] and [`Vault::restore_history`] (through the fork's tracked edit, which
//! also drops the oldest versions when the limits of [`Vault::history_limits`] are exceeded).
//! Because an edit can shift positions, the operations here name a version by a
//! [`HistoryRef`](crate::HistoryRef): its position plus its modification time as a guard.

use kdbx::db::{self, Entry, EntryRef, History, Value};

use crate::edit::{clone_data, copy_icon, fallback_icon_of, now};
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
    fn history_version<'a>(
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
    /// protection, tags, expiry, icon, attachments (their data is copied), colours, Auto-Type
    /// settings and custom data. The modification and access times become now; the creation time,
    /// location and the history itself are kept. The restored version stays in the history.
    ///
    /// An attachment that is not on the entry now is added to the database's pool as a new copy of
    /// the version's data: the `keepass` fork has no way to point an entry at a pool item that
    /// another version of it uses, so the file holds that data once more until a client that
    /// stores identical data once (KeePassXC does when it saves) rewrites it. An attachment the
    /// entry has already, with the same name and data, is left as it is.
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
        // Copy everything out before the edit: the edit adds a version, which can drop the very
        // version being restored (and the attachments only it used) when a limit is reached.
        let content: Entry = (*old).clone();
        let fallback = fallback_icon_of(&content);
        let wanted: Vec<(String, Value<Vec<u8>>)> = old
            .attachments_named()
            .map(|(name, attachment)| (name.to_owned(), clone_data(&attachment.data)))
            .collect();
        let current: Vec<(String, Value<Vec<u8>>)> = found
            .attachments_named()
            .map(|(name, attachment)| (name.to_owned(), clone_data(&attachment.data)))
            .collect();

        let when = now();
        let db = self.db_mut();
        let Some(mut target) = db.entry_mut(kid) else {
            return Err(Error::EntryNotFound(entry));
        };
        let mut tracked = target.track_changes();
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
        for (name, data) in &current {
            if !wanted.iter().any(|(wanted_name, wanted_data)| {
                wanted_name == name && wanted_data.get() == data.get()
            }) {
                target.remove_attachment_by_name(name);
            }
        }
        for (name, data) in wanted {
            if !current.iter().any(|(current_name, current_data)| {
                *current_name == name && current_data.get() == data.get()
            }) {
                target.add_attachment(name, data);
            }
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
