//! The write side for groups and the recycle bin: add, update, move, reorder, delete.
//!
//! The same rules as for entries apply (see `edit.rs`): validate first and change nothing on
//! failure, and an operation that changes nothing does not mark the vault dirty.

use std::collections::HashSet;

use chrono::NaiveDateTime;
use kdbx::db;
use uuid::Uuid;

use crate::edit::{
    Deletion, ExpiryChange, IconTarget, check_tags, from_unix, mark_moved, normalize_tags, now,
    resolve_icon,
};
use crate::error::{Error, MoveError, Result};
use crate::ids::{EntryId, GroupId};
use crate::model::Icon;
use crate::read::{DEFAULT_GROUP_ICON, clean_tags, icon as read_icon};
use crate::text::{TextInput, check_text};
use crate::vault::Vault;

/// The icon KeePass gives its recycle bin (a trash can).
const RECYCLE_BIN_ICON: usize = 43;
/// What KeePassXC calls the recycle bin it creates.
const RECYCLE_BIN_NAME: &str = "Recycle Bin";

// ---- tree helpers --------------------------------------------------------------------------

fn parent_of(db: &kdbx::Database, id: db::GroupId) -> Option<db::GroupId> {
    db.group(id)?.parent().map(|parent| parent.id())
}

/// How many levels the path from the root to the group has: 1 for the root itself.
fn depth_of(db: &kdbx::Database, id: db::GroupId) -> u32 {
    let mut depth = 0u32;
    let mut current = Some(id);
    while let Some(group) = current {
        depth = depth.saturating_add(1);
        current = parent_of(db, group);
    }
    depth
}

/// How many levels the subtree of the group has: 1 for a group without subgroups.
fn height_of(db: &kdbx::Database, id: db::GroupId) -> u32 {
    let mut deepest = 0u32;
    let mut stack = vec![(id, 1u32)];
    while let Some((group, level)) = stack.pop() {
        deepest = deepest.max(level);
        if let Some(found) = db.group(group) {
            stack.extend(
                found
                    .group_ids()
                    .map(|child| (child, level.saturating_add(1))),
            );
        }
    }
    deepest
}

/// Whether `group` is `ancestor` or lies somewhere below it.
pub(crate) fn is_within(db: &kdbx::Database, group: db::GroupId, ancestor: db::GroupId) -> bool {
    let mut current = Some(group);
    while let Some(id) = current {
        if id == ancestor {
            return true;
        }
        current = parent_of(db, id);
    }
    false
}

/// The ids of the group and every group below it.
fn subtree(db: &kdbx::Database, id: db::GroupId) -> Vec<db::GroupId> {
    let mut found = Vec::new();
    let mut stack = vec![id];
    while let Some(group) = stack.pop() {
        found.push(group);
        if let Some(group) = db.group(group) {
            stack.extend(group.group_ids());
        }
    }
    found
}

/// How many entries the group holds, directly and below it.
fn entries_in(db: &kdbx::Database, id: db::GroupId) -> usize {
    subtree(db, id)
        .into_iter()
        .filter_map(|group| db.group(group))
        .map(|group| group.entry_ids().count())
        .sum()
}

/// `list` with `item` moved to `index` (counted among the others; past the end means last).
fn reordered<T: Copy + PartialEq>(list: &[T], item: T, index: u32) -> Vec<T> {
    let mut rest: Vec<T> = list
        .iter()
        .copied()
        .filter(|other| *other != item)
        .collect();
    let at = usize::try_from(index).unwrap_or(usize::MAX).min(rest.len());
    rest.insert(at, item);
    rest
}

/// Create the recycle bin the way KeePassXC does: a group "Recycle Bin" under the root with the
/// trash icon (43), searching and Auto-Type switched off, recorded in the metadata.
pub(crate) fn create_recycle_bin(db: &mut kdbx::Database, when: NaiveDateTime) -> db::GroupId {
    let id = {
        let mut root = db.root_mut();
        let mut bin = root.add_group();
        bin.name = RECYCLE_BIN_NAME.to_owned();
        bin.set_icon_builtin(RECYCLE_BIN_ICON);
        bin.enable_searching = Some(false);
        bin.enable_autotype = Some(false);
        bin.id()
    };
    db.meta.recyclebin_uuid = Some(id.uuid());
    db.meta.recyclebin_changed = Some(when);
    id
}

// ---- input types ---------------------------------------------------------------------------

/// A group to add; see [`Vault::add_group`]. `Debug` says which slots are set, not what they
/// hold.
#[derive(Clone)]
#[non_exhaustive]
pub struct NewGroup {
    pub name: String,
    pub notes: String,
    /// `None` for the default folder icon.
    pub icon: Option<Icon>,
}

impl NewGroup {
    /// A group with this name, no notes and the default icon.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            notes: String::new(),
            icon: None,
        }
    }

    pub fn with_notes(mut self, notes: impl Into<String>) -> Self {
        self.notes = notes.into();
        self
    }

    pub fn with_icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }
}

impl std::fmt::Debug for NewGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewGroup")
            .field("name", &crate::secret::presence(!self.name.is_empty()))
            .field("notes", &crate::secret::presence(!self.notes.is_empty()))
            .field("icon", &self.icon)
            .finish()
    }
}

/// A group's own setting for something that can be inherited from its parent (searching).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GroupSetting {
    /// No setting of its own: the parent's applies (the root defaults to on).
    Inherit,
    Enabled,
    Disabled,
}

impl GroupSetting {
    fn as_option(self) -> Option<bool> {
        match self {
            GroupSetting::Inherit => None,
            GroupSetting::Enabled => Some(true),
            GroupSetting::Disabled => Some(false),
        }
    }
}

/// What to change about a group; see [`Vault::update_group`]. A slot left at its default, or
/// equal to the current value, changes nothing. `Debug` says which slots are set, not what they
/// hold.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct GroupChanges {
    pub name: Option<String>,
    pub notes: Option<String>,
    pub icon: Option<Icon>,
    pub expiry: Option<ExpiryChange>,
    /// The group's own tags, replacing the old ones (normalised like an entry's).
    pub tags: Option<Vec<String>>,
    /// Whether entries in this group take part in searches ([`GroupView::searchable`] shows the
    /// effective value).
    ///
    /// [`GroupView::searchable`]: crate::GroupView::searchable
    pub searching: Option<GroupSetting>,
}

impl std::fmt::Debug for GroupChanges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::secret::presence;
        f.debug_struct("GroupChanges")
            .field("name", &presence(self.name.is_some()))
            .field("notes", &presence(self.notes.is_some()))
            .field("icon", &self.icon)
            .field("expiry", &self.expiry)
            .field("tags", &self.tags.as_ref().map(Vec::len))
            .field("searching", &self.searching)
            .finish()
    }
}

impl GroupChanges {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn with_notes(mut self, notes: impl Into<String>) -> Self {
        self.notes = Some(notes.into());
        self
    }

    pub fn with_icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }

    pub fn with_expiry(mut self, change: ExpiryChange) -> Self {
        self.expiry = Some(change);
        self
    }

    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tags = Some(tags.into_iter().map(Into::into).collect());
        self
    }

    pub fn with_searching(mut self, setting: GroupSetting) -> Self {
        self.searching = Some(setting);
        self
    }
}

// ---- operations ----------------------------------------------------------------------------

impl Vault {
    /// Whether deleting puts things in the recycle bin (the database's `RecycleBinEnabled`;
    /// a file that does not say counts as on, as in KeePassXC). See
    /// [`Vault::set_recycle_bin_enabled`] and [`Vault::recycle_bin`].
    pub fn recycle_bin_enabled(&self) -> bool {
        self.db().meta.recyclebin_enabled != Some(false)
    }

    /// Turn the recycle bin on or off. Off, deleting is permanent; the bin group and what it
    /// holds stay where they are (and [`Vault::recycle_bin`] returns `None` meanwhile). The
    /// metadata's recycle-bin-changed time becomes now. Returns `false`, touching nothing, when
    /// the setting already is what was asked for.
    pub fn set_recycle_bin_enabled(&mut self, enabled: bool) -> bool {
        if self.recycle_bin_enabled() == enabled {
            return false;
        }
        let when = now();
        let meta = &mut self.db_mut().meta;
        meta.recyclebin_enabled = Some(enabled);
        meta.recyclebin_changed = Some(when);
        true
    }

    /// Whether an entry is in the recycle bin or in a group inside it, as [`Vault::delete_entry`]
    /// sees it: `false` when the database has no bin or has it switched off.
    ///
    /// Errors: [`Error::EntryNotFound`].
    pub fn is_in_recycle_bin(&self, id: EntryId) -> Result<bool> {
        let parent = self
            .db()
            .entry(id.to_kdbx())
            .ok_or(Error::EntryNotFound(id))?
            .parent()
            .id();
        Ok(self
            .bin_id()
            .is_some_and(|bin| is_within(self.db(), parent, bin)))
    }

    /// Whether deleting something that sits in `group` goes to the bin: the bin is on and the
    /// group is not the bin or inside it.
    pub(crate) fn should_recycle(&self, group: db::GroupId) -> bool {
        self.recycle_bin_enabled()
            && !self
                .bin_id()
                .is_some_and(|bin| is_within(self.db(), group, bin))
    }

    /// The bin to move something into, `None` when it has to be created first. `levels` is how
    /// many group levels the moved item adds below the bin (0 for an entry, the height of the
    /// subtree for a group): [`Error::TooDeeplyNested`] when that does not fit the depth limit.
    pub(crate) fn bin_for_recycling(&self, levels: u32) -> Result<Option<db::GroupId>> {
        let limit = self.options.max_group_depth;
        let existing = self.bin_id();
        let bin_depth = existing.map_or(2, |bin| depth_of(self.db(), bin));
        if bin_depth.saturating_add(levels) > limit {
            return Err(Error::TooDeeplyNested { limit });
        }
        Ok(existing)
    }

    /// Add a group below `parent` (at the end of its subgroups) and return its ID. Its times are
    /// all now; it starts expanded, with searching inherited.
    ///
    /// The name may be empty (as in KeePassXC, whose command line also creates a group named
    /// with a blank).
    ///
    /// Errors, with nothing changed: [`Error::GroupNotFound`], [`Error::InvalidText`] (a
    /// character a file cannot store in the name or notes), [`Error::InvalidIcon`],
    /// [`Error::TooDeeplyNested`] when the new group would be deeper than
    /// [`OpenOptions::max_group_depth`](crate::OpenOptions::max_group_depth).
    pub fn add_group(&mut self, parent: GroupId, new: NewGroup) -> Result<GroupId> {
        let db = self.db();
        if db.group(parent.to_kdbx()).is_none() {
            return Err(Error::GroupNotFound(parent));
        }
        check_text(&new.name, TextInput::GroupName)?;
        check_text(&new.notes, TextInput::GroupNotes)?;
        let limit = self.options.max_group_depth;
        if depth_of(db, parent.to_kdbx()).saturating_add(1) > limit {
            return Err(Error::TooDeeplyNested { limit });
        }
        let icon = new.icon.map(|icon| resolve_icon(db, icon)).transpose()?;

        let db = self.db_mut();
        let Some(mut parent_group) = db.group_mut(parent.to_kdbx()) else {
            return Err(Error::GroupNotFound(parent));
        };
        let mut group = parent_group.add_group();
        group.name = new.name;
        if !new.notes.is_empty() {
            group.notes = Some(new.notes);
        }
        match icon {
            Some(IconTarget::BuiltIn(index)) => group.set_icon_builtin(index),
            Some(IconTarget::Custom(id)) => {
                let result = group.set_icon_custom(id);
                debug_assert!(result.is_ok(), "the icon was checked to exist");
            }
            None => {}
        }
        Ok(GroupId::from_kdbx(group.id()))
    }

    /// Change a group. Returns `false`, touching nothing, when every slot already equals the
    /// current value; otherwise the group's modification and access times become now.
    ///
    /// Errors, with nothing changed: [`Error::GroupNotFound`], [`Error::InvalidText`] (a
    /// character a file cannot store in the name, notes or a tag), [`Error::InvalidIcon`],
    /// [`Error::InvalidTime`].
    pub fn update_group(&mut self, id: GroupId, changes: GroupChanges) -> Result<bool> {
        let kid = id.to_kdbx();
        let db = self.db();
        let group = db.group(kid).ok_or(Error::GroupNotFound(id))?;
        if let Some(name) = &changes.name {
            check_text(name, TextInput::GroupName)?;
        }
        if let Some(notes) = &changes.notes {
            check_text(notes, TextInput::GroupNotes)?;
        }
        if let Some(tags) = &changes.tags {
            check_tags(tags)?;
        }
        let icon = changes
            .icon
            .map(|icon| resolve_icon(db, icon))
            .transpose()?;
        let expiry = match changes.expiry {
            Some(ExpiryChange::Set(seconds)) => Some(Some(from_unix(seconds)?)),
            Some(ExpiryChange::Clear) => Some(None),
            None => None,
        };

        let name = changes.name.filter(|name| *name != group.name);
        let notes = changes
            .notes
            .filter(|notes| *notes != group.notes.clone().unwrap_or_default());
        let tags = changes
            .tags
            .as_deref()
            .map(normalize_tags)
            .filter(|tags| *tags != clean_tags(&group.tags));
        let searching = changes
            .searching
            .map(GroupSetting::as_option)
            .filter(|setting| *setting != group.enable_searching);
        let expiry = expiry.and_then(|wanted| {
            let expires = group.times.expires == Some(true);
            match wanted {
                Some(time) if expires && group.times.expiry == time => None,
                Some(time) => Some((true, Some(time))),
                None if !expires => None,
                None => Some((false, None)),
            }
        });
        let icon = icon.filter(|target| {
            let wanted = match target {
                IconTarget::BuiltIn(index) => u32::try_from(*index)
                    .map(Icon::BuiltIn)
                    .unwrap_or(Icon::BuiltIn(DEFAULT_GROUP_ICON)),
                IconTarget::Custom(icon) => Icon::Custom(icon.uuid()),
            };
            read_icon(group.icon(), DEFAULT_GROUP_ICON) != wanted
        });

        if name.is_none()
            && notes.is_none()
            && tags.is_none()
            && searching.is_none()
            && expiry.is_none()
            && icon.is_none()
        {
            return Ok(false);
        }

        let when = now();
        let db = self.db_mut();
        let Some(mut group) = db.group_mut(kid) else {
            return Err(Error::GroupNotFound(id));
        };
        if let Some(name) = name {
            group.name = name;
        }
        if let Some(notes) = notes {
            group.notes = (!notes.is_empty()).then_some(notes);
        }
        if let Some(tags) = tags {
            group.tags = tags;
        }
        if let Some(setting) = searching {
            group.enable_searching = setting;
        }
        if let Some((expires, time)) = expiry {
            group.times.expires = Some(expires);
            if let Some(time) = time {
                group.times.expiry = time;
            }
        }
        match icon {
            Some(IconTarget::BuiltIn(index)) => group.set_icon_builtin(index),
            Some(IconTarget::Custom(icon)) => {
                let result = group.set_icon_custom(icon);
                debug_assert!(result.is_ok(), "the icon was checked to exist");
            }
            None => {}
        }
        group.times.last_modification = Some(when);
        group.times.last_access = Some(when);
        Ok(true)
    }

    /// Move a group, with everything in it, below another group (at the end of its subgroups);
    /// its location-changed, modification and access times become now (what KeePassXC 2.7.10
    /// sets when it recycles a group, measured with `keepassxc-cli rmdir`). Returns `false`,
    /// touching nothing, when it already is a child of `to`.
    ///
    /// Errors, with nothing changed: [`Error::GroupNotFound`]; [`Error::InvalidMove`]
    /// ([`MoveError::Root`] for the root group, [`MoveError::IntoItself`] for moving a group into
    /// itself or one of its own subgroups);
    /// [`Error::TooDeeplyNested`] when the tree below `to` would exceed
    /// [`OpenOptions::max_group_depth`](crate::OpenOptions::max_group_depth).
    pub fn move_group(&mut self, id: GroupId, to: GroupId) -> Result<bool> {
        let (kid, kto) = (id.to_kdbx(), to.to_kdbx());
        let db = self.db();
        let group = db.group(kid).ok_or(Error::GroupNotFound(id))?;
        let Some(parent) = group.parent().map(|parent| parent.id()) else {
            return Err(MoveError::Root.into());
        };
        if db.group(kto).is_none() {
            return Err(Error::GroupNotFound(to));
        }
        if is_within(db, kto, kid) {
            return Err(MoveError::IntoItself.into());
        }
        let limit = self.options.max_group_depth;
        if depth_of(db, kto).saturating_add(height_of(db, kid)) > limit {
            return Err(Error::TooDeeplyNested { limit });
        }
        if parent == kto {
            return Ok(false);
        }
        let when = now();
        let db = self.db_mut();
        let Some(mut group) = db.group_mut(kid) else {
            return Err(Error::GroupNotFound(id));
        };
        if group.move_to(kto).is_err() {
            return Err(MoveError::Refused.into());
        }
        mark_moved(&mut group.times, when);
        Ok(true)
    }

    /// Take a group out of the recycle bin, with everything in it: it goes back below the group
    /// it was in when it was recycled, or below the root group when that group is gone or is
    /// itself in the bin. Returns the group it is below now. A move (see [`Vault::move_group`]).
    ///
    /// Errors, with nothing changed: [`Error::GroupNotFound`], [`Error::NotInRecycleBin`] (the
    /// group is not inside the recycle bin, or is the bin itself, or there is no bin), and what
    /// [`Vault::move_group`] returns.
    pub fn restore_group(&mut self, id: GroupId) -> Result<GroupId> {
        let kid = id.to_kdbx();
        let db = self.db();
        let group = db.group(kid).ok_or(Error::GroupNotFound(id))?;
        let Some(parent) = group.parent().map(|parent| parent.id()) else {
            return Err(Error::NotInRecycleBin);
        };
        if self.bin_id() == Some(kid) {
            return Err(Error::NotInRecycleBin);
        }
        let target = self.restore_target(parent, group.previous_parent().map(|g| g.id()))?;
        self.move_group(id, GroupId::from_kdbx(target))?;
        Ok(GroupId::from_kdbx(target))
    }

    /// Delete a group with everything in it, the way KeePassXC does (see
    /// [`Vault::delete_entry`]). With the recycle bin on, a group that is not the bin, not inside
    /// it and does not contain it is moved into the bin ([`Deletion::Recycled`]; its times are
    /// set as by [`Vault::move_group`]). Any other group is deleted for good ([`Deletion::Permanent`]): the group, its
    /// subgroups and all their entries are removed, and every one of them (the group, each
    /// subgroup, each entry) is recorded in `DeletedObjects`. If the bin itself is deleted this
    /// way, the metadata's recycle bin reference is cleared and the next delete creates a new one.
    ///
    /// Errors, with nothing changed: [`Error::GroupNotFound`], [`Error::CannotDeleteRoot`],
    /// [`Error::TooDeeplyNested`] when a group would go too deep in the bin (use
    /// [`Vault::delete_group_permanently`] then).
    pub fn delete_group(&mut self, id: GroupId) -> Result<Deletion> {
        let kid = id.to_kdbx();
        let db = self.db();
        if db.group(kid).is_none() {
            return Err(Error::GroupNotFound(id));
        }
        if kid == db.root().id() {
            return Err(Error::CannotDeleteRoot);
        }
        let bin = self.bin_id();
        let holds_bin = bin.is_some_and(|bin| is_within(db, bin, kid));
        let recycle = self.should_recycle(kid) && !holds_bin;
        if !recycle {
            self.remove_group_for_good(kid)?;
            return Ok(Deletion::Permanent);
        }
        let existing = self.bin_for_recycling(height_of(self.db(), kid))?;
        let when = now();
        let db = self.db_mut();
        let bin = existing.unwrap_or_else(|| create_recycle_bin(db, when));
        let Some(mut group) = db.group_mut(kid) else {
            return Err(Error::GroupNotFound(id));
        };
        if group.move_to(bin).is_err() {
            return Err(MoveError::Refused.into());
        }
        mark_moved(&mut group.times, when);
        Ok(Deletion::Recycled)
    }

    /// Delete a group for good whatever the recycle bin settings are, recording it and
    /// everything below it in `DeletedObjects` (see [`Vault::delete_group`]).
    ///
    /// Errors: [`Error::GroupNotFound`], [`Error::CannotDeleteRoot`].
    pub fn delete_group_permanently(&mut self, id: GroupId) -> Result<()> {
        let kid = id.to_kdbx();
        let db = self.db();
        if db.group(kid).is_none() {
            return Err(Error::GroupNotFound(id));
        }
        if kid == db.root().id() {
            return Err(Error::CannotDeleteRoot);
        }
        self.remove_group_for_good(kid)
    }

    fn remove_group_for_good(&mut self, kid: db::GroupId) -> Result<()> {
        let gone: HashSet<Uuid> = subtree(self.db(), kid)
            .into_iter()
            .map(|group| group.uuid())
            .collect();
        let db = self.db_mut();
        let Some(mut group) = db.group_mut(kid) else {
            return Err(Error::CannotDeleteRoot);
        };
        if group.track_changes().remove().is_err() {
            return Err(Error::CannotDeleteRoot);
        }
        forget_groups(db, &gone);
        Ok(())
    }

    /// Delete everything in the recycle bin for good (its entries and subgroups; the bin group
    /// stays), recording each deletion in `DeletedObjects`.
    ///
    /// Returns the number of entries that were deleted: the entries directly in the bin plus
    /// every entry inside the subgroups that were deleted with it, at any depth. The deleted
    /// groups themselves are not counted (so a bin that holds only an empty group returns 0 and
    /// still empties). Returns 0 and touches nothing when there is no bin
    /// ([`Vault::recycle_bin`]) or it is empty.
    pub fn empty_recycle_bin(&mut self) -> u32 {
        let Some(bin) = self.bin_id() else {
            return 0;
        };
        let db = self.db();
        let Some(group) = db.group(bin) else {
            return 0;
        };
        let entries: Vec<db::EntryId> = group.entry_ids().collect();
        let groups: Vec<db::GroupId> = group.group_ids().collect();
        let mut count = entries.len();
        let mut gone: HashSet<Uuid> = HashSet::new();
        for child in &groups {
            count += entries_in(db, *child);
            gone.extend(subtree(db, *child).into_iter().map(|group| group.uuid()));
        }
        if entries.is_empty() && groups.is_empty() {
            return 0;
        }
        let db = self.db_mut();
        for entry in entries {
            if let Some(mut entry) = db.entry_mut(entry) {
                entry.track_changes().remove();
            }
        }
        for child in groups {
            if let Some(mut child) = db.group_mut(child) {
                // Only fails for the root, which is never in the bin.
                let _ = child.track_changes().remove();
            }
        }
        forget_groups(db, &gone);
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// Move a group to position `new_index` among its parent's subgroups (0 is first; an index
    /// past the end means last). Returns `false`, touching nothing, when it is there already.
    /// Reordering changes no time and no other state of the group.
    ///
    /// Errors: [`Error::GroupNotFound`], [`Error::InvalidMove`] ([`MoveError::Root`]) for the root
    /// group (it has no position).
    pub fn reorder_group(&mut self, id: GroupId, new_index: u32) -> Result<bool> {
        let kid = id.to_kdbx();
        let group = self.db().group(kid).ok_or(Error::GroupNotFound(id))?;
        let Some(parent) = group.parent().map(|parent| parent.id()) else {
            return Err(MoveError::Root.into());
        };
        let current: Vec<db::GroupId> = self
            .db()
            .group(parent)
            .map(|parent| parent.group_ids().collect())
            .unwrap_or_default();
        let wanted = reordered(&current, kid, new_index);
        let Some(first) = current.iter().zip(&wanted).position(|(a, b)| a != b) else {
            return Ok(false);
        };
        let db = self.db_mut();
        // The fork has no way to reorder; moving a group to its own parent puts it last, so
        // putting the groups from the first difference on last, one by one, in the wanted order
        // gives the wanted order. The move also records the parent as the "previous parent",
        // which a reorder must not, so each group is put back as it was after its move.
        for group_id in wanted.into_iter().skip(first) {
            if let Some(mut group) = db.group_mut(group_id) {
                let before = (*group).clone();
                if group.move_to(parent).is_err() {
                    return Err(MoveError::Refused.into());
                }
                *group = before;
            }
        }
        Ok(true)
    }

    /// Move an entry to position `new_index` among the entries of its group (0 is first; an index
    /// past the end means last). Returns `false`, touching nothing, when it is there already.
    /// Reordering changes no time, adds no history and does not record a move.
    ///
    /// Errors: [`Error::EntryNotFound`].
    pub fn reorder_entry(&mut self, id: EntryId, new_index: u32) -> Result<bool> {
        let kid = id.to_kdbx();
        let entry = self.db().entry(kid).ok_or(Error::EntryNotFound(id))?;
        let parent = entry.parent().id();
        let current: Vec<db::EntryId> = self
            .db()
            .group(parent)
            .map(|parent| parent.entry_ids().collect())
            .unwrap_or_default();
        let wanted = reordered(&current, kid, new_index);
        let Some(first) = current.iter().zip(&wanted).position(|(a, b)| a != b) else {
            return Ok(false);
        };
        let db = self.db_mut();
        // See `reorder_group`.
        for entry_id in wanted.into_iter().skip(first) {
            if let Some(mut entry) = db.entry_mut(entry_id) {
                let before = (*entry).clone();
                if entry.move_to(parent).is_err() {
                    return Err(Error::GroupNotFound(GroupId::from_kdbx(parent)));
                }
                *entry = before;
            }
        }
        Ok(true)
    }

    /// Remember that a group is shown expanded or collapsed (`GroupNode::is_expanded`).
    ///
    /// This is user interface state, not content. As in KeePassXC it does not make the vault
    /// dirty by itself: the new state is kept in memory and is written the next time the vault is
    /// saved for another reason. (It goes through `Vault::db_mut_ui`, which neither marks the
    /// vault dirty nor drops the search index, because nothing a search looks at changes.)
    ///
    /// Errors: [`Error::GroupNotFound`].
    pub fn set_group_expanded(&mut self, id: GroupId, expanded: bool) -> Result<()> {
        let kid = id.to_kdbx();
        let group = self.db().group(kid).ok_or(Error::GroupNotFound(id))?;
        if group.is_expanded == expanded {
            return Ok(());
        }
        if let Some(mut group) = self.db_mut_ui().group_mut(kid) {
            group.is_expanded = expanded;
        }
        Ok(())
    }
}

/// After groups were removed: forget the metadata references to them (the fork's tracked removal
/// leaves them), and rebuild what custom icons remember about their users.
fn forget_groups(db: &mut kdbx::Database, gone: &HashSet<Uuid>) {
    let meta = &mut db.meta;
    // The ones that are settings (not just where the user was last) get a new time, so that a
    // merge with a copy that still has them knows which is the newer.
    let when = now();
    if meta
        .recyclebin_uuid
        .is_some_and(|uuid| gone.contains(&uuid))
    {
        meta.recyclebin_uuid = None;
        meta.recyclebin_changed = Some(when);
    }
    if meta
        .entry_templates_group
        .is_some_and(|uuid| gone.contains(&uuid))
    {
        meta.entry_templates_group = None;
        meta.entry_templates_group_changed = Some(when);
    }
    for reference in [
        &mut meta.last_selected_group,
        &mut meta.last_top_visible_group,
    ] {
        if reference.is_some_and(|uuid| gone.contains(&uuid)) {
            *reference = None;
        }
    }
    // Also rebuilds the icons' lists of the groups that use them, which now miss the removed ones.
    db.remove_unused_attachments();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reordering_a_list() {
        assert_eq!(reordered(&[1, 2, 3, 4], 3, 0), [3, 1, 2, 4]);
        assert_eq!(reordered(&[1, 2, 3, 4], 1, 2), [2, 3, 1, 4]);
        assert_eq!(reordered(&[1, 2, 3, 4], 1, 3), [2, 3, 4, 1]);
        assert_eq!(reordered(&[1, 2, 3, 4], 1, 99), [2, 3, 4, 1]);
        assert_eq!(reordered(&[1, 2, 3, 4], 2, 1), [1, 2, 3, 4]);
        assert_eq!(reordered(&[1], 1, 5), [1]);
    }
}
