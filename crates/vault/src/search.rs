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
//! # Memory
//!
//! The index holds lowercased copies of the user names, URLs, notes, tags, custom field names
//! and unprotected custom field values. These copies are not wiped. The database holds the same
//! values, also unwiped (see [`Vault::lock`]), so the index adds no kind of data to what is
//! already in memory, only a second copy of it. The index is dropped with the vault, and
//! whenever the database changes.
//!
//! Text is compared after Unicode lowercasing (and with the Greek final sigma folded into the
//! plain one, because lowercasing a half-typed word would otherwise pick the wrong form, and a
//! combining dot above after `i` dropped, so that `İ` matches `i`). Text
//! is not normalised to NFC: that needs a normalisation crate, which `vault` does not depend on,
//! so a precomposed `é` and `e` plus a combining accent do not match each other.

use std::sync::{Arc, Mutex, OnceLock};

use kdbx::db::{Entry, EntryRef, GroupRef, fields};

use crate::ids::{EntryId, GroupId};
use crate::model::{EntrySummary, Filter};
use crate::read::{is_always_hidden, summarize};
use crate::reveal::has_totp;
use crate::vault::Vault;

/// Separates the fields of one entry inside its indexed text. It is whitespace, and a search
/// term never contains whitespace, so a term cannot match across two fields.
const SEPARATOR: char = '\n';

/// The cache field of [`Vault`]: the index, built on first use.
///
/// `OnceLock` is `Send + Sync`, so `Vault` stays `Send` (and `Sync`), and `search(&self)` can
/// build the index without a lock of our own. Dropping the vault drops the index with it.
#[derive(Default)]
pub(crate) struct SearchCache {
    index: OnceLock<Index>,
    /// The index of the one scope the user explicitly chose to look into although a plain search
    /// leaves it out (the recycle bin, a group with searching off): the last one asked for.
    scoped: Mutex<Option<(GroupId, bool, Arc<Index>)>>,
}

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

/// Lowercase for comparison: Unicode lowercasing, the final sigma `ς` as `σ`, and a combining
/// dot above (U+0307) dropped when it directly follows an `i`. The last one is what lowercasing
/// `İ` (Turkish capital dotted I) leaves behind (`i` plus U+0307), so `istanbul` finds
/// "İstanbul", "İSTANBUL" and the decomposed "i̇stanbul" alike.
fn fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.to_lowercase().chars() {
        match c {
            'ς' => out.push('σ'),
            '\u{307}' if out.ends_with('i') => {}
            c => out.push(c),
        }
    }
    out
}

/// The most distinct terms a query may have; later ones are ignored.
const MAX_QUERY_TERMS: usize = 32;
/// The most characters a term may have; a longer one is cut at a character boundary.
const MAX_TERM_CHARS: usize = 256;

/// The folded, distinct terms of a query, capped at [`MAX_QUERY_TERMS`] terms of at most
/// [`MAX_TERM_CHARS`] characters each.
fn query_terms(query: &str) -> Vec<String> {
    let mut terms: Vec<String> = Vec::new();
    for word in query.split_whitespace() {
        if terms.len() == MAX_QUERY_TERMS {
            break;
        }
        // Cut the raw word first so that an enormous term is never folded whole, then the
        // folded one (lowercasing can make a character into two).
        let raw = word
            .char_indices()
            .nth(MAX_TERM_CHARS)
            .map_or(word, |(end, _)| &word[..end]);
        let mut term = fold(raw);
        if let Some((end, _)) = term.char_indices().nth(MAX_TERM_CHARS) {
            term.truncate(end);
        }
        if !term.is_empty() && !terms.contains(&term) {
            terms.push(term);
        }
    }
    terms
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

/// Whether an entry (in `group`) belongs to the list `scope` names. Recycle bin and searchable
/// groups are not judged here: the search index has already left those out.
fn in_scope(entry: &Entry, group: &GroupRef<'_>, scope: &Filter) -> bool {
    match scope {
        Filter::All => true,
        Filter::Tag(tag) => {
            let tag = tag.trim().to_lowercase();
            !tag.is_empty() && entry.tags.iter().any(|t| t.trim().to_lowercase() == tag)
        }
        Filter::HasTotp => has_totp(entry),
        Filter::InGroup(id) => group.id() == id.to_kdbx(),
        Filter::InGroupDeep(id) => {
            let wanted = id.to_kdbx();
            let db = group.database();
            let mut current = Some(group.clone());
            while let Some(group) = current {
                if group.id() == wanted {
                    return true;
                }
                current = group.parent().and_then(|parent| db.group(parent.id()));
            }
            false
        }
    }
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
    /// A query is limited to 32 distinct terms (repeated terms count once, later ones are
    /// ignored) of at most 256 characters each (a longer term is cut at a character boundary).
    ///
    /// Entries whose title contains a term come first; within that, results are ordered by
    /// title (ignoring case) and then by id, so the order is the same on every call.
    pub fn search(&self, query: &str) -> Vec<EntrySummary> {
        self.search_in(query, &Filter::All)
    }

    /// Like [`Vault::search`], keeping only the matches that are also in `scope`, in the same
    /// order. The scope is one of the lists [`Vault::entries`] knows: `Filter::All` is no
    /// restriction; `InGroup` and `InGroupDeep` keep the entries directly in the group, or in it
    /// and everything below; `Tag` keeps the entries with the tag; `HasTotp` those with a
    /// one-time password configuration.
    ///
    /// `Filter::All`, `Tag` and `HasTotp` leave out the recycle bin and the groups where
    /// searching is off, as `search` does. A group scope is different: when the group is the
    /// recycle bin or inside it, or is itself a group where searching is off (its own setting or
    /// the one it inherits), the user chose to look there, so its own entries are searched with
    /// the same matching and order (for `InGroupDeep`, everything below it as well, the way
    /// `entries` lists it). The index for such a scope is built on its first use and kept for
    /// the next keystrokes. A group that does not exist matches nothing.
    pub fn search_in(&self, query: &str, scope: &Filter) -> Vec<EntrySummary> {
        let terms = query_terms(query);
        if terms.is_empty() {
            return Vec::new();
        }
        if let Some((group, deep)) = self.explicit_scope(scope) {
            let index = self.scoped_index(group, deep);
            return self.summaries(index.find(&terms), |_, _| true);
        }
        let index = self.search.index.get_or_init(|| self.build_search_index());
        self.summaries(index.find(&terms), |entry, group| {
            in_scope(entry, group, scope)
        })
    }

    fn summaries(
        &self,
        ids: Vec<EntryId>,
        keep: impl Fn(&Entry, &GroupRef<'_>) -> bool,
    ) -> Vec<EntrySummary> {
        ids.into_iter()
            .filter_map(|id| {
                let entry = self.db().entry(id.to_kdbx())?;
                let group = entry.parent();
                if !keep(&entry, &group) {
                    return None;
                }
                Some(summarize(
                    &entry,
                    GroupId::from_kdbx(group.id()),
                    self.path_of(&group),
                ))
            })
            .collect()
    }

    /// The group (and whether it is searched deep) when `scope` names a group a plain search
    /// leaves out: the recycle bin or something in it, or a group with searching off.
    fn explicit_scope(&self, scope: &Filter) -> Option<(GroupId, bool)> {
        let (id, deep) = match scope {
            Filter::InGroup(id) => (*id, false),
            Filter::InGroupDeep(id) => (*id, true),
            _ => return None,
        };
        let group = self.db().group(id.to_kdbx())?;
        let bin = self.bin_id();
        let mut in_bin = false;
        let mut current = Some(group.clone());
        while let Some(g) = current {
            if Some(g.id()) == bin {
                in_bin = true;
                break;
            }
            current = g.parent().and_then(|p| self.db().group(p.id()));
        }
        (in_bin || !crate::read::searchable(&group)).then_some((id, deep))
    }

    fn scoped_index(&self, id: GroupId, deep: bool) -> Arc<Index> {
        let mut cached = self
            .search
            .scoped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((cached_id, cached_deep, index)) = cached.as_ref()
            && *cached_id == id
            && *cached_deep == deep
        {
            return Arc::clone(index);
        }
        let mut entries = Vec::new();
        if let Some(group) = self.db().group(id.to_kdbx()) {
            if deep {
                crate::read::visit_refs(&group, &mut |entry| entries.push(index_entry(entry)));
            } else {
                entries.extend(group.entries().map(|entry| index_entry(&entry)));
            }
        }
        let index = Arc::new(Index { entries });
        *cached = Some((id, deep, Arc::clone(&index)));
        index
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
        let mut stack = vec![(self.db().root().id(), true)];
        while let Some((group_id, inherited)) = stack.pop() {
            let Some(group) = self.db().group(group_id) else {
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
        query_terms(query)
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
    fn fold_drops_a_dot_above_after_i_only() {
        assert_eq!(fold("İstanbul"), "istanbul");
        assert_eq!(fold("İSTANBUL"), "istanbul");
        assert_eq!(fold("i\u{307}stanbul"), "istanbul");
        assert_eq!(fold("I\u{307}"), "i");
        // Only directly after an `i`; a dot after another letter stays.
        assert_eq!(fold("e\u{307}"), "e\u{307}");
        assert_eq!(fold("\u{307}"), "\u{307}");
        assert_eq!(fold("i\u{301}\u{307}"), "i\u{301}\u{307}");
    }

    #[test]
    fn title_len_is_measured_after_folding() {
        let entry = Indexed::new(id(1), "İstanbul", ["x".to_string()]);
        assert_eq!(entry.title(), "istanbul");
        assert_eq!(entry.text, "istanbul\nx");
    }

    #[test]
    fn query_terms_are_distinct_capped_and_cut_on_char_boundaries() {
        assert_eq!(query_terms("a A b  a\tB"), ["a", "b"]);
        assert!(query_terms("  \n").is_empty());

        let many: Vec<String> = (0..40).map(|i| format!("w{i}")).collect();
        let terms = query_terms(&many.join(" "));
        assert_eq!(terms.len(), 32);
        assert_eq!(terms[31], "w31");

        let long = "ü".repeat(300);
        let terms = query_terms(&long);
        assert_eq!(terms.len(), 1);
        assert_eq!(terms[0].chars().count(), 256);
        // Two long terms that differ only after the cut are the same term.
        let a = format!("{}a", "x".repeat(256));
        let b = format!("{}b", "x".repeat(256));
        assert_eq!(query_terms(&format!("{a} {b}")).len(), 1);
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
        assert!(vault.search.index.get().is_none());
        vault.add_test_entry("One", "u", "p");
        assert_eq!(vault.search("one").len(), 1);
        assert!(vault.search.index.get().is_some());
        vault.add_test_entry("Two one", "u", "p");
        assert!(vault.search.index.get().is_none(), "add_entry invalidates");
        assert_eq!(vault.search("one").len(), 2);
        vault.invalidate_search();
        assert!(vault.search.index.get().is_none());
    }

    #[test]
    fn db_mut_marks_dirty_and_drops_the_index() {
        let credentials = kdbx::Credentials::password("x");
        let bytes = Vault::create(&credentials, "Db")
            .unwrap()
            .to_bytes()
            .unwrap();
        let mut vault = Vault::from_bytes(&bytes, &credentials).unwrap();
        assert!(!vault.is_dirty());
        assert!(vault.search("x").is_empty());
        assert!(vault.search.index.get().is_some());
        let _ = vault.db_mut();
        assert!(vault.is_dirty());
        assert!(vault.search.index.get().is_none());
    }

    #[test]
    fn db_mut_ui_neither_dirties_the_vault_nor_drops_the_index() {
        let credentials = kdbx::Credentials::password("x");
        let bytes = Vault::create(&credentials, "Db")
            .unwrap()
            .to_bytes()
            .unwrap();
        let mut vault = Vault::from_bytes(&bytes, &credentials).unwrap();
        let _ = vault.search("anything");
        assert!(vault.search.index.get().is_some());
        let changes = vault.change_count();
        let _ = vault.db_mut_ui();
        assert!(!vault.is_dirty());
        assert_eq!(vault.change_count(), changes);
        assert!(vault.search.index.get().is_some());
    }

    #[test]
    fn the_index_holds_no_password() {
        let credentials = kdbx::Credentials::password("x");
        let mut vault = Vault::create(&credentials, "Db").unwrap();
        vault.add_test_entry("Title", "user", "hunter2-secret");
        assert!(vault.search("hunter2").is_empty());
        let index = vault.search.index.get().expect("built by the search");
        assert!(index.entries.iter().all(|e| !e.text.contains("hunter2")));
        // The empty URL and notes of the new entry are indexed as empty parts.
        assert_eq!(index.entries[0].text.trim_end(), "title\nuser");
    }
}
