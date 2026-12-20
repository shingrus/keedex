//! The write side for history, and the database's history limits.
//!
//! An entry's history holds its older versions, oldest first. Versions are added by
//! [`Vault::update_entry`] and [`Vault::restore_history`] (through the fork's tracked edit, which
//! also drops the oldest versions when the limits of [`Vault::history_limits`] are exceeded).
//! Because an edit can shift positions, the operations here name a version by a
//! [`HistoryRef`](crate::HistoryRef): its position plus its modification time as a guard.

use std::collections::HashSet;

use kdbx::db::{self, AttachmentId, Entry, EntryMut, EntryRef, History};
use zeroize::Zeroizing;

use crate::attachments::set_by_content;
use crate::edit::copy_icon;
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

/// An attachment of the restored version, with a copy of its bytes: the entry is pointed at the
/// pool item that holds the same bytes, looked up when it is used, never at the item the version
/// used (that item can be gone, or its id handed out again to other data, by then).
struct Wanted {
    name: String,
    data: Zeroizing<Vec<u8>>,
    protected: bool,
}

/// Whether two versions have the same attachments: the same names in the same order, with the
/// same data. Copies no data.
fn same_attachments(a: &EntryRef<'_>, b: &EntryRef<'_>) -> bool {
    a.attachments_named().count() == b.attachments_named().count()
        && a.attachments_named().zip(b.attachments_named()).all(
            |((name, attachment), (other_name, other))| {
                name == other_name && other.data.get() == attachment.data.get()
            },
        )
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
    /// The attachments are the version's, in the version's order. They are shared, not copied:
    /// the entry points at the pool items that hold the same bytes (the very items the version
    /// uses, unless the history limits dropped the version, and with it an item only it used: that
    /// one is stored again, from the bytes the vault copied before the edit), so the pool does not
    /// grow and the file does not get bigger. An attachment the entry has already, with the same
    /// name and data, is left as it is. The bytes of every attachment of the version are copied
    /// (into memory that is wiped) for the length of the call, which costs memory when they are
    /// large.
    ///
    /// Returns `false`, touching nothing, when `version` has exactly the current content (the
    /// attachments in the same order).
    ///
    /// Like every edit of an entry, a restore of an entry whose current names collide (see
    /// [`Error::NameCollision`]) files no history version; see [`Vault::update_entry`].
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
        // which can drop the very version being restored (and the pool items only it used) when a
        // limit is reached, and removing a name later can free an item as well. A freed item's id
        // is handed out again to other data, so no id is kept: the bytes of every attachment are
        // copied now, and the entry is pointed at items found by their content when it is time.
        let content: Entry = (*old).clone();
        let fallback = old.builtin_icon();
        let wanted: Vec<Wanted> = old
            .attachments_named()
            .map(|(name, attachment)| Wanted {
                name: name.to_owned(),
                data: Zeroizing::new(attachment.data.get().clone()),
                protected: attachment.data.is_protected(),
            })
            .collect();
        // Which of the version's attachments the entry has as they are (same name, same data), and
        // the entry's names in their order.
        let keep: Vec<bool> = wanted
            .iter()
            .map(|item| {
                found
                    .attachment_by_name(&item.name)
                    .is_some_and(|current| current.data.get().as_slice() == item.data.as_slice())
            })
            .collect();
        let current_names: Vec<String> = found
            .attachments_named()
            .map(|(name, _)| name.to_owned())
            .collect();
        // The order the entry's names will have once the new ones are set and the others removed:
        // a name that exists keeps its place when it is set again, a new one goes to the end.
        let mut order: Vec<&str> = current_names.iter().map(String::as_str).collect();
        for (item, keep) in wanted.iter().zip(&keep) {
            if !keep && !order.contains(&item.name.as_str()) {
                order.push(&item.name);
            }
        }
        order.retain(|name| wanted.iter().any(|item| item.name == *name));
        // From the first place where that differs from the version's order, the names are taken
        // off and set again in order.
        let reorder_from = order
            .iter()
            .zip(&wanted)
            .position(|(name, item)| *name != item.name)
            .unwrap_or(wanted.len());
        let drop_names: Vec<String> = current_names
            .iter()
            .filter(|name| old.attachment_by_name(name).is_none())
            .cloned()
            .collect();

        let set_item = |target: &mut EntryMut<'_>, item: &Wanted| {
            set_by_content(
                target,
                &item.name,
                &item.data,
                &[item.protected],
                item.protected,
            );
        };
        self.edit_entry(entry, |target| {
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
            // (A custom icon the database no longer holds leaves the built-in number stored next
            // to it, or no icon if there is none.)
            copy_icon(target, content.icon(), fallback);
            // First every name the version has (the ones that only need the data of their item
            // changed keep their place), then the names it lacks are removed: nothing that is still
            // to be set can be freed by a removal, and by content it would not matter.
            for (item, keep) in wanted.iter().zip(&keep) {
                if !keep {
                    set_item(target, item);
                }
            }
            for name in &drop_names {
                target.remove_attachment_by_name(name);
            }
            for item in &wanted[reorder_from..] {
                target.remove_attachment_by_name(&item.name);
                set_item(target, item);
            }
        })?;
        Ok(true)
    }

    /// The entries whose history holds the most attachment data, largest first, at most `n`: for
    /// each, how many bytes the history versions hold that the entry itself does not use any more
    /// (what [`Vault::clear_history`] would free; an item that several versions use counts once,
    /// and one that other entries share is counted for each entry). Entries whose history holds
    /// none are left out. For a shell that says why a database is too large to save
    /// ([`Error::SaveVerification`] with [`Error::TooLarge`]) and offers to clear those histories.
    pub fn largest_history(&self, n: u32) -> Vec<(EntryId, u64)> {
        let mut sizes: Vec<(EntryId, u64)> = Vec::new();
        for entry in self.db().iter_all_entries() {
            let Some(history) = &entry.history else {
                continue;
            };
            let current: HashSet<AttachmentId> = entry.attachments().map(|a| a.id()).collect();
            let mut seen = HashSet::new();
            let mut total = 0u64;
            for index in 0..history.get_entries().len() {
                let Some(old) = entry.historical(index) else {
                    continue;
                };
                for attachment in old.attachments() {
                    let id = attachment.id();
                    if !current.contains(&id) && seen.insert(id) {
                        total = total.saturating_add(attachment.data.get().len() as u64);
                    }
                }
            }
            if total > 0 {
                sizes.push((EntryId::from_kdbx(entry.id()), total));
            }
        }
        sizes.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        sizes.truncate(usize::try_from(n).unwrap_or(usize::MAX));
        sizes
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
