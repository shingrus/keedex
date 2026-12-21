//! The entry list as a Slint model backed by Rust data.
//!
//! The vault's answer (up to thousands of [`EntrySummary`]) is moved in as it is. Slint asks
//! for a row only when it is about to draw it, so the text of a row is turned into a
//! `SharedString` for the visible rows only, and a new result costs one swap and one "reset"
//! notification instead of building a model of thousands of structs.

use std::cell::RefCell;

use slint::{Model, ModelNotify, ModelTracker, SharedString};
use vault::{EntryId, EntrySummary};

use crate::EntryRow;

/// A shown title for an entry the file gave no readable title.
pub const UNTITLED: &str = "(untitled)";

#[derive(Default)]
pub struct EntryRows {
    entries: RefCell<Vec<EntrySummary>>,
    notify: ModelNotify,
}

impl EntryRows {
    /// Show these entries instead of the ones shown now.
    pub fn replace(&self, entries: Vec<EntrySummary>) {
        *self.entries.borrow_mut() = entries;
        self.notify.reset();
    }

    pub fn clear(&self) {
        self.replace(Vec::new());
    }

    pub fn id_at(&self, row: usize) -> Option<EntryId> {
        self.entries.borrow().get(row).map(|entry| entry.id)
    }

    /// Where an entry is in the list now.
    pub fn position_of(&self, id: EntryId) -> Option<usize> {
        self.entries.borrow().iter().position(|e| e.id == id)
    }

    #[cfg(feature = "selftest")]
    pub fn len(&self) -> usize {
        self.entries.borrow().len()
    }

    #[cfg(feature = "selftest")]
    pub fn is_empty(&self) -> bool {
        self.entries.borrow().is_empty()
    }
}

/// The letter in the rounded square: the first letter or digit of the title.
pub fn letter_of(title: &str) -> String {
    title
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().collect())
        .unwrap_or_else(|| "·".into())
}

impl Model for EntryRows {
    type Data = EntryRow;

    fn row_count(&self) -> usize {
        self.entries.borrow().len()
    }

    fn row_data(&self, row: usize) -> Option<EntryRow> {
        let entries = self.entries.borrow();
        let entry = entries.get(row)?;
        let title = if entry.title.is_empty() {
            UNTITLED
        } else {
            entry.title.as_str()
        };
        Some(EntryRow {
            title: SharedString::from(title),
            user: SharedString::from(entry.username.as_str()),
            letter: letter_of(title).as_str().into(),
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
}

#[cfg(test)]
mod tests {
    use super::letter_of;

    #[test]
    fn the_letter_is_the_first_letter_or_digit_in_capitals() {
        assert_eq!(letter_of("GitHub"), "G");
        assert_eq!(letter_of("  ssh key"), "S");
        assert_eq!(letter_of("1Password"), "1");
        assert_eq!(letter_of("élan"), "É");
        assert_eq!(letter_of("***"), "·");
        assert_eq!(letter_of(""), "·");
    }
}
