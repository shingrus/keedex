//! The read side of [`Vault`]: groups, entry lists and entry details.
//!
//! Nothing here returns a password or the value of a protected field.

use std::collections::HashSet;

use kdbx::db::{self, Entry, EntryRef, GroupRef, fields};

use crate::ids::{EntryId, GroupId};
use crate::model::{
    AttachmentInfo, BUILT_IN_ICON_COUNT, EntrySummary, EntryView, FieldView, Filter, GroupNode,
    GroupTree, GroupView, HistoryInfo, Icon, StandardField, TagCount, Times,
};
use crate::reveal::has_totp;
use crate::vault::Vault;
use crate::{Error, Result};

pub(crate) const DEFAULT_ENTRY_ICON: u32 = 0;
pub(crate) const DEFAULT_GROUP_ICON: u32 = 48;

/// Fields that hold a one-time password secret or another key, by the names KeePassXC and the
/// KeePass 2 plugins use. The vault treats them as protected whatever the file says. This is
/// the only place that lists them. A name is hidden when it is one of [`HIDDEN_EXACT`] or starts
/// with one of [`HIDDEN_PREFIXES`].
const HIDDEN_EXACT: &[&str] = &[fields::OTP, "TOTP Seed", "KPEX_PASSKEY_PRIVATE_KEY_PEM"];
/// `TimeOtp-Secret`, `-Hex`, `-Base32`, `-Base64` (KeePass 2 TOTP) and the same four of
/// `HmacOtp-Secret` (KeePass 2 HOTP).
const HIDDEN_PREFIXES: &[&str] = &["TimeOtp-Secret", "HmacOtp-Secret"];

impl Vault {
    /// The group tree with entry counts.
    pub fn groups(&self) -> GroupTree {
        let bin = self.bin_id();
        GroupTree {
            root: node(&self.db().root(), bin),
        }
    }

    pub fn group(&self, id: GroupId) -> Result<GroupView> {
        let group = self
            .db()
            .group(id.to_kdbx())
            .ok_or(Error::GroupNotFound(id))?;
        Ok(GroupView {
            id,
            name: group.name.clone(),
            notes: group.notes.clone().unwrap_or_default(),
            icon: icon(group.icon(), DEFAULT_GROUP_ICON),
            path: self.path_of(&group),
            parent: parent_id(&group).map(GroupId::from_kdbx),
            searchable: searchable(&group),
            tags: clean_tags(&group.tags),
            times: times(&group.times),
        })
    }

    /// The recycle bin group, if the database has one. KeePass creates it when the first
    /// entry is deleted, so a fresh database has none.
    ///
    /// There is no recycle bin when the file switches it off (`RecycleBinEnabled` false), when
    /// its group ID is nil (KeePass writes that when it has none), when it names the root
    /// group, or when it names a group that does not exist. In those cases this returns `None`,
    /// no group is flagged `is_recycle_bin`, and `Filter::All` and `Filter::Tag` hide nothing.
    pub fn recycle_bin(&self) -> Option<GroupId> {
        self.bin_id().map(GroupId::from_kdbx)
    }

    pub(crate) fn bin_id(&self) -> Option<db::GroupId> {
        if self.db().meta.recyclebin_enabled == Some(false) {
            return None;
        }
        let id = self.db().meta.recyclebin_uuid.filter(|u| !u.is_nil())?;
        let bin = self.db().recycle_bin()?;
        (bin.id().uuid() == id && bin.id() != self.db().root().id()).then(|| bin.id())
    }

    /// Entries matching the filter, in the order of the file: each group's own entries first,
    /// then its subgroups depth-first. A group that does not exist matches nothing.
    pub fn entries(&self, filter: Filter) -> Vec<EntrySummary> {
        let bin = self.bin_id();
        let mut out = Vec::new();
        match filter {
            Filter::All => {
                self.collect(&self.db().root(), bin, &|_| true, &mut out);
            }
            Filter::Tag(tag) => {
                let tag = tag.trim().to_lowercase();
                if !tag.is_empty() {
                    let has_tag = |e: &Entry| e.tags.iter().any(|t| t.trim().to_lowercase() == tag);
                    self.collect(&self.db().root(), bin, &has_tag, &mut out);
                }
            }
            Filter::HasTotp => {
                self.collect(&self.db().root(), bin, &has_totp, &mut out);
            }
            Filter::InGroup(id) => {
                if let Some(group) = self.db().group(id.to_kdbx()) {
                    let path = self.path_of(&group);
                    for entry in group.entries() {
                        out.push(summarize(&entry, id, path.clone()));
                    }
                }
            }
            Filter::InGroupDeep(id) => {
                if let Some(group) = self.db().group(id.to_kdbx()) {
                    // Whatever is inside the chosen group counts, the recycle bin included.
                    self.collect(&group, None, &|_| true, &mut out);
                }
            }
        }
        out
    }

    /// How many entries `entries(filter)` returns, without building them. One rule for every
    /// count a shell shows ("All entries 214", a tag's number, a smart list's number).
    ///
    /// Note that a group's [`GroupNode::total_count`] counts what the file holds, so the root's
    /// includes the recycle bin, while `count(&Filter::All)` does not.
    pub fn count(&self, filter: &Filter) -> u32 {
        let bin = self.bin_id();
        match filter {
            Filter::All => count_matching(&self.db().root(), bin, &|_| true),
            Filter::Tag(tag) => {
                let tag = tag.trim().to_lowercase();
                if tag.is_empty() {
                    return 0;
                }
                let has_tag = |e: &Entry| e.tags.iter().any(|t| t.trim().to_lowercase() == tag);
                count_matching(&self.db().root(), bin, &has_tag)
            }
            Filter::HasTotp => count_matching(&self.db().root(), bin, &has_totp),
            Filter::InGroup(id) => self
                .db()
                .group(id.to_kdbx())
                .map_or(0, |group| count_to_u32(group.entry_ids().count())),
            Filter::InGroupDeep(id) => self
                .db()
                .group(id.to_kdbx())
                .map_or(0, |group| count_matching(&group, None, &|_| true)),
        }
    }

    /// The tags in use by entries outside the recycle bin, each with its number of entries,
    /// ordered by name ignoring case. The numbers are `count(&Filter::Tag(name))`.
    pub fn tags(&self) -> Vec<TagCount> {
        use std::collections::HashMap;
        let mut found: HashMap<String, TagCount> = HashMap::new();
        visit(&self.db().root(), self.bin_id(), &mut |entry| {
            for tag in clean_tags(&entry.tags) {
                found
                    .entry(tag.to_lowercase())
                    .or_insert_with(|| TagCount {
                        name: tag.clone(),
                        count: 0,
                    })
                    .count += 1;
            }
        });
        let mut tags: Vec<_> = found.into_iter().collect();
        tags.sort_by(|a, b| a.0.cmp(&b.0));
        tags.into_iter().map(|(_, tag)| tag).collect()
    }

    pub fn entry(&self, id: EntryId) -> Result<EntryView> {
        let entry = self
            .db()
            .entry(id.to_kdbx())
            .ok_or(Error::EntryNotFound(id))?;
        let group = entry.parent();
        let summary = summarize(&entry, GroupId::from_kdbx(group.id()), self.path_of(&group));
        let (notes, notes_hidden) = standard(&entry, fields::NOTES);

        let fields = entry
            .fields
            .iter()
            .filter(|(name, _)| !fields::KNOWN_FIELDS.contains(&name.as_str()))
            .map(|(name, value)| {
                let protected = value.is_protected() || is_always_hidden(name);
                FieldView {
                    name: name.clone(),
                    protected,
                    value: (!protected).then(|| value.get().clone()),
                }
            })
            .collect();

        let attachments = attachment_infos(&entry);

        let history = entry
            .history
            .as_ref()
            .map(|history| {
                history
                    .get_entries()
                    .iter()
                    .enumerate()
                    .map(|(index, old)| HistoryInfo {
                        index: count(index),
                        modified: times(&old.times).modified,
                        title: standard(old, fields::TITLE).0,
                        attachments: entry
                            .historical(index)
                            .map(|version| attachment_infos(&version))
                            .unwrap_or_default(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(EntryView {
            summary,
            notes,
            notes_hidden,
            fields,
            attachments,
            history,
            times: times(&entry.times),
        })
    }

    /// Names of the groups from below the root down to `group`, which is last.
    pub(crate) fn path_of(&self, group: &GroupRef<'_>) -> Vec<String> {
        let mut path = Vec::new();
        let mut current = Some(group.clone());
        while let Some(group) = current {
            let parent = parent_id(&group);
            if parent.is_some() {
                path.push(group.name.clone());
            }
            current = parent.and_then(|id| self.db().group(id));
        }
        path.reverse();
        path
    }

    /// Walk `group` and everything below it (except the `skip` group), adding the entries
    /// `keep` accepts.
    fn collect(
        &self,
        group: &GroupRef<'_>,
        skip: Option<db::GroupId>,
        keep: &dyn Fn(&Entry) -> bool,
        out: &mut Vec<EntrySummary>,
    ) {
        let mut path = self.path_of(group);
        walk(group, &mut path, skip, keep, out);
    }
}

fn walk(
    group: &GroupRef<'_>,
    path: &mut Vec<String>,
    skip: Option<db::GroupId>,
    keep: &dyn Fn(&Entry) -> bool,
    out: &mut Vec<EntrySummary>,
) {
    let id = GroupId::from_kdbx(group.id());
    for entry in group.entries() {
        if keep(&entry) {
            out.push(summarize(&entry, id, path.clone()));
        }
    }
    for child in group.groups() {
        if Some(child.id()) == skip {
            continue;
        }
        path.push(child.name.clone());
        walk(&child, path, skip, keep, out);
        path.pop();
    }
}

/// Call `f` for every entry of `group` and everything below it, except under the `skip` group.
pub(crate) fn visit(group: &GroupRef<'_>, skip: Option<db::GroupId>, f: &mut dyn FnMut(&Entry)) {
    for entry in group.entries() {
        f(&entry);
    }
    for child in group.groups() {
        if Some(child.id()) != skip {
            visit(&child, skip, f);
        }
    }
}

/// Call `f` for every entry of `group` and everything below it, recycle bin included.
pub(crate) fn visit_refs(group: &GroupRef<'_>, f: &mut dyn FnMut(&EntryRef<'_>)) {
    for entry in group.entries() {
        f(&entry);
    }
    for child in group.groups() {
        visit_refs(&child, f);
    }
}

fn count_matching(
    group: &GroupRef<'_>,
    skip: Option<db::GroupId>,
    keep: &dyn Fn(&Entry) -> bool,
) -> u32 {
    let mut n = 0u32;
    visit(group, skip, &mut |entry| {
        if keep(entry) {
            n = n.saturating_add(1);
        }
    });
    n
}

fn count_to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn node(group: &GroupRef<'_>, bin: Option<db::GroupId>) -> GroupNode {
    let children: Vec<GroupNode> = group.groups().map(|g| node(&g, bin)).collect();
    let entry_count = count(group.entry_ids().count());
    GroupNode {
        id: GroupId::from_kdbx(group.id()),
        name: group.name.clone(),
        icon: icon(group.icon(), DEFAULT_GROUP_ICON),
        entry_count,
        total_count: entry_count.saturating_add(
            children
                .iter()
                .fold(0u32, |sum, c| sum.saturating_add(c.total_count)),
        ),
        is_expanded: group.is_expanded,
        is_recycle_bin: Some(group.id()) == bin,
        children,
    }
}

/// KeePass semantics: the group's own setting, else its parent's; the root defaults to true.
pub(crate) fn searchable(group: &GroupRef<'_>) -> bool {
    let db = group.database();
    let mut current = group.clone();
    loop {
        if let Some(setting) = current.enable_searching {
            return setting;
        }
        match parent_id(&current).and_then(|id| db.group(id)) {
            Some(parent) => current = parent,
            None => return true,
        }
    }
}

fn parent_id(group: &GroupRef<'_>) -> Option<db::GroupId> {
    group.parent().map(|p| p.id())
}

pub(crate) fn summarize(
    entry: &EntryRef<'_>,
    group: GroupId,
    group_path: Vec<String>,
) -> EntrySummary {
    let (title, title_hidden) = standard(entry, fields::TITLE);
    let (username, username_hidden) = standard(entry, fields::USERNAME);
    let (url, url_hidden) = standard(entry, fields::URL);
    let hidden = [
        (StandardField::Title, title_hidden),
        (StandardField::UserName, username_hidden),
        (StandardField::Url, url_hidden),
    ]
    .into_iter()
    .filter_map(|(field, hidden)| hidden.then_some(field))
    .collect();

    EntrySummary {
        id: EntryId::from_kdbx(entry.id()),
        group,
        group_path,
        title,
        username,
        url,
        hidden,
        tags: clean_tags(&entry.tags),
        icon: icon(entry.icon(), DEFAULT_ENTRY_ICON),
        has_totp: crate::reveal::has_totp(entry),
        has_attachments: entry.attachments().next().is_some(),
        modified: times(&entry.times).modified,
        expires: times(&entry.times).expires,
    }
}

/// An item count or position as `u32`, saturating (a database cannot really hold that many).
/// The attachments of an entry or of one of its history versions: names and sizes, no data.
fn attachment_infos(entry: &EntryRef<'_>) -> Vec<AttachmentInfo> {
    entry
        .attachments_named()
        .map(|(name, attachment)| AttachmentInfo {
            name: name.to_string(),
            size: attachment.data.get().len() as u64,
        })
        .collect()
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Tags trimmed, without empty ones and without case-insensitive duplicates; the first
/// spelling of a tag stays.
pub(crate) fn clean_tags(tags: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    tags.iter()
        .map(|t| t.trim())
        .filter(|t| !t.is_empty() && seen.insert(t.to_lowercase()))
        .map(str::to_owned)
        .collect()
}

/// A standard field as plain text, and whether it was blanked because the file protects it.
/// A protected field is hidden whether or not it is empty, the same rule as for custom fields
/// and the password, so the read model never tells an empty protected value from a full one.
fn standard(entry: &Entry, name: &str) -> (String, bool) {
    match entry.fields.get(name) {
        Some(value) if value.is_protected() => (String::new(), true),
        Some(value) => (value.get().clone(), false),
        None => (String::new(), false),
    }
}

/// Whether the vault treats the field as protected whatever the file says; see
/// [`HIDDEN_EXACT`].
pub(crate) fn is_always_hidden(name: &str) -> bool {
    HIDDEN_EXACT.contains(&name) || HIDDEN_PREFIXES.iter().any(|p| name.starts_with(p))
}

pub(crate) fn icon(icon: Option<&db::Icon>, default: u32) -> Icon {
    match icon {
        Some(db::Icon::BuiltIn(index)) => Icon::BuiltIn(
            u32::try_from(*index)
                .ok()
                .filter(|&i| i < BUILT_IN_ICON_COUNT)
                .unwrap_or(default),
        ),
        Some(db::Icon::Custom(id)) => Icon::Custom(id.uuid()),
        None => Icon::BuiltIn(default),
    }
}

pub(crate) fn times(times: &db::Times) -> Times {
    Times {
        created: times.creation.map(|t| t.and_utc().timestamp()),
        modified: times.last_modification.map(|t| t.and_utc().timestamp()),
        expires: (times.expires == Some(true)).then(|| times.expiry.and_utc().timestamp()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(tags: &[&str]) -> Vec<String> {
        clean_tags(&tags.iter().map(|t| t.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn tags_lose_empty_ones_and_case_insensitive_duplicates() {
        assert_eq!(
            tags(&["Work", "", "work", " ", "Home", "WORK", " Home "]),
            ["Work", "Home"]
        );
        assert_eq!(tags(&["a b", "A B", "a  b"]), ["a b", "a  b"]);
        assert_eq!(
            tags(&["Straße", "STRASSE", "straße"]),
            ["Straße", "STRASSE"]
        );
        assert!(tags(&["", "  "]).is_empty());
        assert!(tags(&[]).is_empty());
    }

    #[test]
    fn hidden_field_names() {
        for name in [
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
        ] {
            assert!(is_always_hidden(name), "{name}");
        }
        for name in [
            "Otp",
            "My otp",
            "TOTP Settings",
            "TimeOtp-Length",
            "HmacOtp-Counter",
            "KPEX_PASSKEY_CREDENTIAL_ID",
            "Title",
        ] {
            assert!(!is_always_hidden(name), "{name}");
        }
    }

    #[test]
    fn icons_out_of_range_get_the_default() {
        assert_eq!(icon(Some(&db::Icon::BuiltIn(68)), 0), Icon::BuiltIn(68));
        assert_eq!(icon(Some(&db::Icon::BuiltIn(69)), 0), Icon::BuiltIn(0));
        assert_eq!(icon(Some(&db::Icon::BuiltIn(69)), 48), Icon::BuiltIn(48));
        assert_eq!(
            icon(Some(&db::Icon::BuiltIn(usize::MAX)), 48),
            Icon::BuiltIn(48)
        );
        assert_eq!(icon(None, 48), Icon::BuiltIn(48));
    }
}
