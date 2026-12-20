//! Comparison machinery for the round-trip tests.

pub mod model;
pub mod xmldiff;

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Present in the original, gone after saving.
    Lost,
    /// Present in both with a different value.
    Changed,
    /// Not in the original, present after saving.
    Added,
    /// Same items, different order.
    Reordered,
    /// Written differently with the same meaning: letter case of a boolean, tag separator, a
    /// default value spelled out, order of items in a set.
    Equivalent,
    /// An element with no content was dropped or added. Readers treat both the same way.
    EmptyElement,
    /// A change every save is supposed to make.
    Expected,
    /// A known difference we decided to live with. Each rule is in `roundtrip.rs` with its reason.
    Accepted,
}

impl Kind {
    /// Whether this finding fails the test.
    pub fn is_failure(self) -> bool {
        !matches!(
            self,
            Kind::Equivalent | Kind::EmptyElement | Kind::Expected | Kind::Accepted
        )
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Kind::Lost => "LOST",
            Kind::Changed => "CHANGED",
            Kind::Added => "ADDED",
            Kind::Reordered => "REORDERED",
            Kind::Equivalent => "same meaning",
            Kind::EmptyElement => "empty element",
            Kind::Expected => "expected",
            Kind::Accepted => "accepted",
        })
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub kind: Kind,
    /// Where: a readable path such as `Root/Group "Work"/Entry "Example"/String "Password"`.
    pub path: String,
    pub detail: String,
}

impl Finding {
    pub fn new(kind: Kind, path: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            kind,
            path: path.into(),
            detail: detail.into(),
        }
    }
}

/// Shorten a value for a report line, on one line.
pub fn short(value: &str) -> String {
    let flat: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if flat.chars().count() > 48 {
        format!("{}…", flat.chars().take(48).collect::<String>())
    } else {
        flat
    }
}
