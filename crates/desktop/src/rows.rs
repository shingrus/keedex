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
const UNTITLED: &str = "(untitled)";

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

    /// The title of the first row, for tests.
    pub fn first_title(&self) -> Option<String> {
        self.entries.borrow().first().map(|e| e.title.clone())
    }

    pub fn len(&self) -> usize {
        self.entries.borrow().len()
    }
}

impl Model for EntryRows {
    type Data = EntryRow;

    fn row_count(&self) -> usize {
        self.entries.borrow().len()
    }

    fn row_data(&self, row: usize) -> Option<EntryRow> {
        let entries = self.entries.borrow();
        let entry = entries.get(row)?;
        Some(EntryRow {
            title: if entry.title.is_empty() {
                UNTITLED.into()
            } else {
                SharedString::from(entry.title.as_str())
            },
            user: SharedString::from(entry.username.as_str()),
            url: SharedString::from(entry.url.as_str()),
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
}
