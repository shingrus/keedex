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

/// Which icon the entry's tile shows, from words in its title and its address: 0 = none (the tile
/// shows the first letter instead), then 1 GitHub or another code host, 2 server or database,
/// 3 cloud, 4 mail, 5 payment card, 6 key, 7 Wi-Fi, 8 bank, 9 VPN or security, 10 terminal,
/// 11 a web address with no better match. The numbers are `Tiles.by-id` in `theme.slint`. A pure
/// function of the two texts: the same entry always gets the same tile.
pub fn tile_icon_of(title: &str, url: &str) -> i32 {
    // (icon, words). A word matches a whole token, or the token with an "s" ("payment" matches
    // "payments"). The order is the order of preference.
    const WORDS: &[(i32, &[&str])] = &[
        (1, &["github", "gitlab", "bitbucket", "gitea", "codeberg"]),
        (
            3,
            &["cloud", "aws", "azure", "gcp", "icloud", "dropbox", "s3"],
        ),
        (
            4,
            &[
                "mail",
                "email",
                "postmaster",
                "smtp",
                "imap",
                "gmail",
                "outlook",
            ],
        ),
        (
            5,
            &[
                "payment",
                "card",
                "visa",
                "mastercard",
                "stripe",
                "paypal",
                "billing",
            ],
        ),
        (7, &["wifi", "wlan", "router"]),
        (8, &["bank", "iban", "banking"]),
        (9, &["vpn", "firewall", "security", "authenticator", "2fa"]),
        (
            6,
            &["ssh", "key", "token", "gpg", "pgp", "license", "licence"],
        ),
        (
            2,
            &[
                "server", "database", "db", "sql", "mysql", "postgres", "redis", "mongo", "nas",
            ],
        ),
        (10, &["terminal", "shell", "console", "cli"]),
    ];
    fn tokens(text: &str) -> Vec<String> {
        text.to_lowercase()
            .replace("wi-fi", "wifi")
            .split(|c: char| !c.is_alphanumeric())
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .collect()
    }
    // The title decides first; the address only when the title says nothing.
    for text in [title, url] {
        let found = tokens(text);
        for (icon, words) in WORDS {
            let hit = found.iter().any(|token| {
                words
                    .iter()
                    .any(|w| token == w || token.strip_suffix('s') == Some(*w))
            });
            if hit {
                return *icon;
            }
        }
    }
    let url = url.trim().to_ascii_lowercase();
    if url.starts_with("http://") || url.starts_with("https://") {
        11
    } else {
        0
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
        let title = if entry.title.is_empty() {
            UNTITLED
        } else {
            entry.title.as_str()
        };
        Some(EntryRow {
            title: SharedString::from(title),
            user: SharedString::from(entry.username.as_str()),
            letter: letter_of(title).as_str().into(),
            icon: tile_icon_of(title, &entry.url),
        })
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
}

#[cfg(test)]
mod tests {
    use super::{letter_of, tile_icon_of};

    #[test]
    fn the_letter_is_the_first_letter_or_digit_in_capitals() {
        assert_eq!(letter_of("GitHub"), "G");
        assert_eq!(letter_of("  ssh key"), "S");
        assert_eq!(letter_of("1Password"), "1");
        assert_eq!(letter_of("élan"), "É");
        assert_eq!(letter_of("***"), "·");
        assert_eq!(letter_of(""), "·");
    }

    #[test]
    fn the_tile_icon_follows_the_words_of_the_title() {
        assert_eq!(tile_icon_of("GitHub", "https://github.com/login"), 1);
        assert_eq!(tile_icon_of("Production database", ""), 2);
        assert_eq!(
            tile_icon_of("Cloud console", "https://console.example.com"),
            3
        );
        assert_eq!(tile_icon_of("Mail admin", ""), 4);
        assert_eq!(
            tile_icon_of("Payments dashboard", "https://pay.example.com"),
            5
        );
        assert_eq!(
            tile_icon_of("SSH key, staging", "ssh://staging.example.com"),
            6
        );
        assert_eq!(tile_icon_of("Office Wi-Fi", ""), 7);
        assert_eq!(tile_icon_of("Bank", "https://bank.example"), 8);
        assert_eq!(tile_icon_of("Globex VPN", ""), 9);
        assert_eq!(tile_icon_of("Build shell", ""), 10);
    }

    #[test]
    fn the_tile_icon_uses_the_address_then_a_globe_then_the_letter() {
        // Nothing in the title: the address names the service.
        assert_eq!(tile_icon_of("Work", "https://github.com/me"), 1);
        // A web address and no better match: a globe.
        assert_eq!(
            tile_icon_of("Acme Corp portal", "https://portal.acme.example"),
            11
        );
        // Nothing to go on: the letter.
        assert_eq!(tile_icon_of("Library card number", ""), 5);
        assert_eq!(tile_icon_of("Old router", ""), 7);
        assert_eq!(tile_icon_of("Notes", ""), 0);
        assert_eq!(tile_icon_of("", ""), 0);
        // Words match whole tokens: "monkey" is not a key, "cardigan" is not a card.
        assert_eq!(tile_icon_of("Monkey", ""), 0);
        assert_eq!(tile_icon_of("Cardigan shop", ""), 0);
        // Same input, same answer.
        assert_eq!(
            tile_icon_of("Mail admin", ""),
            tile_icon_of("Mail admin", "")
        );
    }
}
