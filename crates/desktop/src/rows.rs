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

/// Which icon the entry's tile shows, from words in its title and from the host of its address (not
/// the path or the query): 0 = none (the tile shows the first letter instead), then 1 GitHub or
/// another code host, 2 server or database, 3 cloud, 4 mail, 5 payment, 6 SSH or PGP key,
/// 7 Wi-Fi, 8 bank, 9 VPN, 10 terminal program, 11 a web address with no better match. The numbers
/// are `Tiles.by-id` in `theme.slint`. Only words that mean one thing count (a brand, a host, a
/// noun like "database"): "key", "card", "shell" or "security" alone say too little, so
/// "Key West hotel" and "Social Security" keep their letter. A pure function of the two texts: the
/// same entry always gets the same tile.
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
        (5, &["payment", "mastercard", "stripe", "paypal"]),
        (7, &["wifi", "wlan"]),
        (8, &["bank", "banking"]),
        (9, &["vpn", "wireguard", "openvpn"]),
        (6, &["ssh", "gpg", "pgp"]),
        (
            2,
            &[
                "server",
                "database",
                "sql",
                "mysql",
                "postgres",
                "postgresql",
                "mariadb",
                "redis",
                "mongodb",
            ],
        ),
        (10, &["putty", "iterm", "tmux"]),
    ];
    fn tokens(text: &str) -> Vec<String> {
        text.to_lowercase()
            // The non-breaking and the plain Unicode hyphens are hyphens too.
            .replace(['\u{2010}', '\u{2011}'], "-")
            .replace("wi-fi", "wifi")
            .split(|c: char| !c.is_alphanumeric())
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .collect()
    }
    // The host of an address: after the scheme and any user name, before the path, the query or
    // the fragment. "://" is a scheme's only when it comes before all of those; an address with
    // no scheme has its host first.
    fn host_of(url: &str) -> &str {
        let url = url.trim();
        let ends = |s: &str| s.find(['/', '?', '#']).unwrap_or(s.len());
        let rest = match url.find("://") {
            Some(at) if at < ends(url) => &url[at + 3..],
            _ => url,
        };
        let authority = &rest[..ends(rest)];
        // The user name and password come before the last '@' of the authority.
        authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host)
    }
    // The title decides first; the host only when the title says nothing.
    for text in [title, host_of(url)] {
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

/// True for a text the letter spacing of the window (`Theme.tracking`) must leave alone: anything
/// outside the Latin, Greek and Cyrillic scripts with their accents and the common punctuation
/// and symbols. Letter spacing pulls apart the joined letters of Arabic, Hebrew or Indic text,
/// breaks Thai and CJK into uneven rows and splits emoji sequences, so those texts are set as the
/// font sets them.
pub fn no_tracking(text: &str) -> bool {
    !text.chars().all(|c| {
        matches!(u32::from(c),
            0x0000..=0x024F          // Latin, with the supplements and extensions A and B
            | 0x02B0..=0x02FF        // modifier letters (the Ukrainian apostrophe U+02BC)
            | 0x0300..=0x036F        // combining accents
            | 0x0370..=0x03FF        // Greek
            | 0x0400..=0x052F        // Cyrillic with the supplement
            | 0x0530..=0x058F        // Armenian
            | 0x10A0..=0x10FF        // Georgian
            | 0x1C80..=0x1CBF        // Cyrillic extended-C and Georgian extended
            | 0x1E00..=0x1EFF        // Latin extended additional (Vietnamese)
            | 0x1F00..=0x1FFF        // Greek extended
            | 0x2000..=0x200B        // spaces and the thin ones
            | 0x2010..=0x2BFF        // punctuation, currency, arrows, maths, boxes, symbols
            | 0x2C60..=0x2C7F        // Latin extended-C
            | 0x2DE0..=0x2DFF        // Cyrillic extended-A
            | 0xA640..=0xA69F        // Cyrillic extended-B
            | 0xA720..=0xA7FF        // Latin extended-D
            | 0xFE00..=0xFE0F        // variation selectors
        )
    })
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
    use super::{letter_of, no_tracking, tile_icon_of};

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
    }

    #[test]
    fn the_tile_icon_recognises_every_hyphen_of_wi_fi() {
        assert_eq!(tile_icon_of("Office Wi-Fi", ""), 7);
        assert_eq!(tile_icon_of("Office Wi\u{2011}Fi", ""), 7);
        assert_eq!(tile_icon_of("Office Wi\u{2010}Fi", ""), 7);
        assert_eq!(tile_icon_of("Office WiFi", ""), 7);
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
        assert_eq!(tile_icon_of("Notes", ""), 0);
        assert_eq!(tile_icon_of("", ""), 0);
        // Words match whole tokens: "Mailman" is not mail, "Bankruptcy" is not a bank.
        assert_eq!(tile_icon_of("Mailman", ""), 0);
        assert_eq!(tile_icon_of("Bankruptcy court", ""), 0);
        // Same input, same answer.
        assert_eq!(
            tile_icon_of("Mail admin", ""),
            tile_icon_of("Mail admin", "")
        );
    }

    #[test]
    fn a_word_that_means_many_things_gives_no_icon() {
        for title in [
            "Key West hotel",
            "Shell gas station",
            "PlayStation console",
            "Visa application",
            "Social Security",
            "DB Bahn",
            "Library card number",
            "Old router",
            "Terminal 2 parking",
        ] {
            assert_eq!(tile_icon_of(title, ""), 0, "{title}");
        }
    }

    #[test]
    fn the_address_counts_by_its_host_not_its_path_or_query() {
        // The host names the service.
        assert_eq!(tile_icon_of("Work", "https://mail.example.com/inbox"), 4);
        assert_eq!(tile_icon_of("Work", "https://user:pw@github.com:443/x"), 1);
        assert_eq!(tile_icon_of("Work", "github.com/me"), 1);
        // A word in the path, the query or the fragment says nothing: a plain globe.
        assert_eq!(tile_icon_of("Work", "https://example.com/github/login"), 11);
        assert_eq!(tile_icon_of("Work", "https://example.com/?next=mail"), 11);
        assert_eq!(tile_icon_of("Work", "https://example.com/#bank"), 11);
        // No scheme, no web address: the letter.
        assert_eq!(tile_icon_of("Work", "example.com/vpn"), 0);
        // A "://" that comes after the path or the query is not a scheme: the host is the first part.
        assert_eq!(
            tile_icon_of("Work", "example.com/r?u=https://github.com"),
            0
        );
        assert_eq!(tile_icon_of("Work", "example.com?u=https://github.com"), 0);
        assert_eq!(
            tile_icon_of("Work", "mail.example.com/r?u=https://github.com"),
            4
        );
        // The user name may hold an '@'; the host is after the last one.
        assert_eq!(
            tile_icon_of("Work", "https://me@mail.example.com@github.com/x"),
            1
        );
        assert_eq!(
            tile_icon_of("Work", "https://github.com/x@mail.example.com"),
            1
        );
    }

    #[test]
    fn spacing_is_left_off_for_joined_and_complex_scripts() {
        for text in [
            "",
            "Production database",
            "café — naïve “quotes” €5 → ok",
            "Привет, мир",
            "Γειά σου",
            "Tiếng Việt",
            "Україна: м\u{02BC}ясо, ʼn",
            "Հայերեն",
            "ქართული",
            "12:30 · 4 earlier versions",
        ] {
            assert!(!no_tracking(text), "{text}");
        }
        for text in [
            "مرحبا",
            "שלום",
            "नमस्ते",
            "สวัสดี",
            "日本語のメモ",
            "한국어",
            "Bank البنك",
            "🔑 Keys",
            "a\u{200D}b",
        ] {
            assert!(no_tracking(text), "{text}");
        }
    }
}
