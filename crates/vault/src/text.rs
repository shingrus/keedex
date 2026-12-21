//! Text a KDBX file can hold.
//!
//! A KDBX file is XML 1.0, which cannot contain most control characters, not even as a character
//! reference. Text with one of them is accepted by the reader of the `keepass` fork and read
//! back by it, but KeePassXC refuses the whole file ("XML error"). So every piece of text that
//! reaches the database through the vault's write side goes through [`check_text`] first, and a
//! text with such a character is refused with [`Error::InvalidText`] before anything changes.

use crate::error::{Error, Result};

/// Which input held a character the file cannot store. Returned inside [`Error::InvalidText`];
/// it names the input and never holds the text, which may be a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum TextInput {
    #[error("title")]
    Title,
    #[error("user name")]
    UserName,
    #[error("password")]
    Password,
    #[error("URL")]
    Url,
    #[error("notes")]
    Notes,
    #[error("tag")]
    Tag,
    #[error("custom field name")]
    FieldName,
    #[error("custom field value")]
    FieldValue,
    #[error("one-time password")]
    OneTimePassword,
    #[error("group name")]
    GroupName,
    #[error("group notes")]
    GroupNotes,
    #[error("database name")]
    DatabaseName,
    #[error("default user name")]
    DefaultUserName,
    #[error("attachment name")]
    AttachmentName,
}

/// Whether XML 1.0 allows the character in a document: tab, line feed, carriage return and
/// everything from U+0020 up except the surrogates (which `char` cannot be anyway), U+FFFE and
/// U+FFFF.
pub(crate) fn is_xml_char(c: char) -> bool {
    matches!(c,
        '\u{9}' | '\u{A}' | '\u{D}'
        | '\u{20}'..='\u{D7FF}'
        | '\u{E000}'..='\u{FFFD}'
        | '\u{10000}'..='\u{10FFFF}')
}

/// `text` without the characters a database file cannot store (the ones [`Error::InvalidText`]
/// is about): what a caller that must keep what a person typed, whatever it is, makes of it
/// instead of refusing it. A text without such a character comes back as it was.
pub fn strip_unstorable(text: &str) -> String {
    text.chars().filter(|c| is_xml_char(*c)).collect()
}

/// Whether two of the names differ, but are the same once the characters XML 1.0 cannot hold are
/// left out of them (the rule of the writer, which refuses to save such names).
pub(crate) fn names_collide<'a>(names: impl Iterator<Item = &'a str> + Clone) -> bool {
    if names.clone().all(|name| name.chars().all(is_xml_char)) {
        return false;
    }
    let mut seen = std::collections::HashSet::new();
    names
        .map(|name| name.chars().filter(|c| is_xml_char(*c)).collect::<String>())
        .any(|stripped| !seen.insert(stripped))
}

/// Whether the field names, attachment names or custom data keys of a version of an entry
/// collide (see [`names_collide`]).
pub(crate) fn entry_names_collide(entry: &kdbx::db::EntryRef<'_>) -> bool {
    let attachments: Vec<&str> = entry.attachments_named().map(|(name, _)| name).collect();
    names_collide(entry.fields.keys().map(String::as_str))
        || names_collide(attachments.iter().copied())
        || names_collide(entry.custom_data.keys().map(String::as_str))
}

/// The one place that decides whether a text can be stored: [`Error::InvalidText`] naming
/// `what` if it holds a character [`is_xml_char`] refuses.
pub(crate) fn check_text(text: &str, what: TextInput) -> Result<()> {
    if text.chars().all(is_xml_char) {
        Ok(())
    } else {
        Err(Error::InvalidText { what })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_characters_xml_forbids_are_refused_and_the_edge_ones_allowed() {
        for forbidden in (0u32..=8)
            .chain([0xB, 0xC])
            .chain(0xE..=0x1F)
            .chain([0xFFFE, 0xFFFF])
        {
            let c = char::from_u32(forbidden).unwrap();
            assert!(!is_xml_char(c), "U+{forbidden:04X}");
            assert!(matches!(
                check_text(&format!("a{c}b"), TextInput::Notes),
                Err(Error::InvalidText {
                    what: TextInput::Notes
                })
            ));
        }
        for allowed in [
            '\t',
            '\n',
            '\r',
            ' ',
            '\u{85}',
            '\u{7F}',
            '\u{9F}',
            '\u{D7FF}',
            '\u{E000}',
            '\u{FFFD}',
            '\u{10000}',
            '\u{1F600}',
            '\u{10FFFF}',
        ] {
            assert!(is_xml_char(allowed), "{allowed:?}");
        }
        assert!(check_text("", TextInput::Title).is_ok());
        assert_eq!(strip_unstorable("a\u{1}b\u{FFFE}c\td\n😀"), "abc\td\n😀");
        assert_eq!(strip_unstorable("plain"), "plain");
        assert!(check_text(&strip_unstorable("x\u{0}y\u{1F}z"), TextInput::Notes).is_ok());
        assert!(check_text("Zażółć gęślą jaźń 日本語 😀\r\n\t", TextInput::Title).is_ok());
    }

    #[test]
    fn the_error_names_the_input_and_never_the_text() {
        let error = check_text("secret\u{1}password", TextInput::Password).unwrap_err();
        let shown = format!("{error} {error:?}");
        assert!(shown.contains("password"), "{shown}");
        assert!(!shown.contains("secret"), "{shown}");
    }
}
