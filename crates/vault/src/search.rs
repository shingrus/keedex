//! Search over the entries of an open database.
//!
//! The search runs over an in-memory index of lowercased text that is built the first time a
//! search needs it and kept in the [`Vault`] until something changes the database (see
//! [`Vault::invalidate_search`]). Typing in a search box therefore costs one pass over the
//! index per keystroke and no re-lowercasing of the database.
//!
//! What is searched, per entry: title, user name, URL, tags, notes, the names of custom fields,
//! the values of custom fields that are not protected, and the names of attachments. Not
//! searched, and so never in the index: the password, any standard field the file marks as
//! protected, the values of protected custom fields, the values of the fields the vault always
//! hides (one-time password secrets and the passkey private key, see `read.rs`), and history
//! versions. Searching for a secret therefore finds nothing, which also means a search cannot be
//! used to find out which entry holds it.
//!
//! Text is compared after Unicode lowercasing (and with the Greek final sigma folded into the
//! plain one, because lowercasing a half-typed word would otherwise pick the wrong form). Text
//! is not normalised to NFC: that needs a normalisation crate, which `vault` does not depend on,
//! so a precomposed `é` and `e` plus a combining accent do not match each other.

use std::sync::OnceLock;

use kdbx::db::{EntryRef, fields};

use crate::ids::{EntryId, GroupId};
use crate::model::EntrySummary;
use crate::read::{is_always_hidden, summarize};
use crate::vault::Vault;

/// Separates the fields of one entry inside its indexed text. It is whitespace, and a search
/// term never contains whitespace, so a term cannot match across two fields.
const SEPARATOR: char = '\n';

/// The cache field of [`Vault`]: the index, built on first use.
///
/// `OnceLock` is `Send + Sync`, so `Vault` stays `Send` (and `Sync`), and `search(&self)` can
/// build the index without a lock of our own. Dropping the vault drops the index with it.
#[derive(Default)]
pub(crate) struct SearchCache(OnceLock<Index>);

/// Lowercased searchable text of every entry that is in scope.
struct Index {
    entries: Vec<Indexed>,
}

struct Indexed {
    id: EntryId,
    /// The title, then each other field, all folded, separated by [`SEPARATOR`].
    text: String,
    /// Byte length of the title at the start of `text`.
    title_len: usize,
}

impl Indexed {
    fn new(id: EntryId, title: &str, others: impl IntoIterator<Item = String>) -> Self {
        let mut text = fold(title);
        let title_len = text.len();
        for other in others {
            text.push(SEPARATOR);
            text.push_str(&other);
        }
        Self {
            id,
            text,
            title_len,
        }
    }

    fn title(&self) -> &str {
        &self.text[..self.title_len]
    }
}

impl Index {
    /// Ids of the entries in which every term (already folded) is found, best first: entries
    /// where some term is in the title, then the rest; each group ordered by folded title and
    /// then by id.
    fn find(&self, terms: &[String]) -> Vec<EntryId> {
        if terms.is_empty() {
            return Vec::new();
        }
        let mut hits: Vec<(bool, &str, EntryId)> = self
            .entries
            .iter()
            .filter(|e| terms.iter().all(|t| e.text.contains(t.as_str())))
            .map(|e| {
                let in_title = terms.iter().any(|t| e.title().contains(t.as_str()));
                (!in_title, e.title(), e.id)
            })
            .collect();
        hits.sort();
        hits.into_iter().map(|(_, _, id)| id).collect()
    }
}

/// Lowercase for comparison: Unicode lowercasing, and the final sigma `ς` as `σ`.
fn fold(text: &str) -> String {
    let lower = text.to_lowercase();
    if lower.contains('ς') {
        lower.replace('ς', "σ")
    } else {
        lower
    }
}

/// The value of a field that the file does not protect.
fn plain<'a>(entry: &'a EntryRef<'_>, name: &str) -> Option<&'a str> {
    entry
        .fields
        .get(name)
        .filter(|value| !value.is_protected())
        .map(|value| value.get().as_str())
}

fn index_entry(entry: &EntryRef<'_>) -> Indexed {
    let mut others: Vec<String> = Vec::new();
    for name in [fields::USERNAME, fields::URL] {
        others.extend(plain(entry, name).map(fold));
    }
    others.extend(entry.tags.iter().map(|tag| fold(tag.trim())));
    others.extend(plain(entry, fields::NOTES).map(fold));
    for (name, value) in &entry.fields {
        if fields::KNOWN_FIELDS.contains(&name.as_str()) {
            continue;
        }
        others.push(fold(name));
        if !value.is_protected() && !is_always_hidden(name) {
            others.push(fold(value.get()));
        }
    }
    others.extend(entry.attachments_named().map(|(name, _)| fold(name)));
    Indexed::new(
        EntryId::from_kdbx(entry.id()),
        plain(entry, fields::TITLE).unwrap_or(""),
        others,
    )
}

impl Vault {
    /// Entries that match every word of `query`, best first.
    ///
    /// The query is split on whitespace into terms. An entry matches when each term, compared
    /// case-insensitively, is part of at least one of its title, user name, URL, tags, notes,
    /// custom field names, unprotected custom field values or attachment names. Passwords,
    /// protected fields (including protected notes), one-time password secrets and history
    /// versions are never searched. An empty query, or one of only whitespace, returns nothing.
    ///
    /// Entries in the recycle bin (see [`Vault::recycle_bin`]) and in groups where searching is
    /// off are left out. A group's setting is its own `EnableSearching` if it has one, else its
    /// parent's; the root defaults to on (the same rule as `GroupView::searchable`).
    ///
    /// Entries whose title contains a term come first; within that, results are ordered by
    /// title (ignoring case) and then by id, so the order is the same on every call.
    pub fn search(&self, query: &str) -> Vec<EntrySummary> {
        let terms: Vec<String> = query.split_whitespace().map(fold).collect();
        if terms.is_empty() {
            return Vec::new();
        }
        let index = self.search.0.get_or_init(|| self.build_search_index());
        index
            .find(&terms)
            .into_iter()
            .filter_map(|id| {
                let entry = self.db.entry(id.to_kdbx())?;
                let group = entry.parent();
                Some(summarize(
                    &entry,
                    GroupId::from_kdbx(group.id()),
                    self.path_of(&group),
                ))
            })
            .collect()
    }

    /// Drop the search index; the next search rebuilds it. Every operation that changes what a
    /// search could find (an entry added, edited, moved or deleted, a group's search setting or
    /// the recycle bin changed, a merge) must call this.
    pub(crate) fn invalidate_search(&mut self) {
        self.search = SearchCache::default();
    }

    fn build_search_index(&self) -> Index {
        let bin = self.bin_id();
        let mut entries = Vec::new();
        // Each group with the search setting it inherits; the root inherits "on".
        let mut stack = vec![(self.db.root().id(), true)];
        while let Some((group_id, inherited)) = stack.pop() {
            let Some(group) = self.db.group(group_id) else {
                continue;
            };
            let enabled = group.enable_searching.unwrap_or(inherited);
            if enabled {
                entries.extend(group.entries().map(|entry| index_entry(&entry)));
            }
            for child in group.groups() {
                if Some(child.id()) != bin {
                    stack.push((child.id(), enabled));
                }
            }
        }
        Index { entries }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn id(n: u128) -> EntryId {
        EntryId::from_uuid(Uuid::from_u128(n))
    }

    fn terms(query: &str) -> Vec<String> {
        query.split_whitespace().map(fold).collect()
    }

    fn index(entries: &[(u128, &str, &[&str])]) -> Index {
        Index {
            entries: entries
                .iter()
                .map(|(n, title, others)| {
                    Indexed::new(id(*n), title, others.iter().map(|o| fold(o)))
                })
                .collect(),
        }
    }

    #[test]
    fn fold_lowercases_unicode_and_unifies_sigma() {
        assert_eq!(fold("ÜBER Straße"), "über straße");
        assert_eq!(fold("ПРИВЕТ"), "привет");
        assert_eq!(fold("ΟΔΟΣ"), "οδοσ");
        assert_eq!(fold("οδος"), "οδοσ");
        assert_eq!(fold("ΟΔΟΣΕ"), "οδοσε");
        assert_eq!(fold(""), "");
    }

    #[test]
    fn a_term_cannot_match_across_two_fields() {
        let idx = index(&[(1, "ab", &["cd"])]);
        assert!(idx.find(&terms("abcd")).is_empty());
        assert_eq!(idx.find(&terms("ab cd")), [id(1)]);
    }

    #[test]
    fn every_term_must_match_and_none_means_nothing() {
        let idx = index(&[(1, "Mail", &["alice"]), (2, "Bank", &["alice", "work"])]);
        assert_eq!(idx.find(&terms("alice")), [id(2), id(1)]);
        assert_eq!(idx.find(&terms("alice work")), [id(2)]);
        assert!(idx.find(&terms("alice nothing")).is_empty());
        assert!(idx.find(&[]).is_empty());
    }

    #[test]
    fn title_matches_come_first_then_title_then_id() {
        let idx = index(&[
            (5, "zeta", &["gold"]),
            (4, "Gold B", &[]),
            (3, "gold b", &[]),
            (2, "Alpha", &["gold"]),
            (1, "GOLD A", &[]),
        ]);
        assert_eq!(
            idx.find(&terms("gold")),
            [id(1), id(3), id(4), id(2), id(5)]
        );
        // One term in the title is enough for the title rank.
        let idx = index(&[(1, "Alpha", &["beta"]), (2, "Beta", &["alpha"])]);
        assert_eq!(idx.find(&terms("alpha beta")), [id(1), id(2)]);
    }

    #[test]
    fn the_cache_is_send_and_sync_and_resets() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Vault>();

        let credentials = kdbx::Credentials::password("x");
        let mut vault = Vault::create(&credentials, "Db").unwrap();
        assert!(vault.search.0.get().is_none());
        vault.add_entry("One", "u", "p");
        assert_eq!(vault.search("one").len(), 1);
        assert!(vault.search.0.get().is_some());
        vault.add_entry("Two one", "u", "p");
        assert!(vault.search.0.get().is_none(), "add_entry invalidates");
        assert_eq!(vault.search("one").len(), 2);
        vault.invalidate_search();
        assert!(vault.search.0.get().is_none());
    }

    #[test]
    fn the_index_holds_no_password() {
        let credentials = kdbx::Credentials::password("x");
        let mut vault = Vault::create(&credentials, "Db").unwrap();
        vault.add_entry("Title", "user", "hunter2-secret");
        assert!(vault.search("hunter2").is_empty());
        let index = vault.search.0.get().expect("built by the search");
        assert!(index.entries.iter().all(|e| !e.text.contains("hunter2")));
        assert_eq!(index.entries[0].text, "title\nuser");
    }
}
