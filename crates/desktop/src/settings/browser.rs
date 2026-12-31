//! The browser integration's lines of the settings file (see the module above). Built only
//! where the integration is.

use std::path::Path;

use super::{read, save, with_line, without_bom};
use crate::browser::pairing::{MAX_PAIRED, Paired};

/// The browser integration's part of the settings file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrowserSettings {
    /// Whether the person switched the integration on.
    pub enabled: bool,
    /// The browsers that were allowed to connect.
    pub paired: Vec<Paired>,
}

impl BrowserSettings {
    /// Read them from the settings file of the folder; anything wrong with the file gives off
    /// and no pairing.
    pub fn load(dir: &Path) -> Self {
        read(dir).map_or_else(Self::default, |bytes| Self::parse(&bytes))
    }

    pub fn parse(bytes: &[u8]) -> Self {
        let mut settings = Self::default();
        for line in without_bom(bytes).split(|b| *b == b'\n') {
            if let Some(value) = value_of(line, "browser_integration") {
                settings.enabled = value == "on";
            } else if let Some(paired) = paired_of(line) {
                settings.paired.retain(|known| known.hash != paired.hash);
                settings.paired.push(paired);
            }
        }
        // The newest are the last lines.
        let surplus = settings.paired.len().saturating_sub(MAX_PAIRED);
        settings.paired.drain(..surplus);
        settings
    }
}

/// The value of a line that sets `name` (not a comment).
fn value_of<'a>(line: &'a [u8], name: &str) -> Option<&'a str> {
    let line = std::str::from_utf8(line).ok()?.trim();
    let (key, value) = line.split_once('=')?;
    (!line.starts_with('#') && key.trim() == name).then(|| value.trim())
}

/// The pairing a line stands for, if it is a well formed `browser` line.
fn paired_of(line: &[u8]) -> Option<Paired> {
    let value = value_of(line, "browser")?;
    let (hash, name) = value.split_once(char::is_whitespace).unwrap_or((value, ""));
    let is_hash = hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    is_hash.then(|| Paired {
        hash: hash.to_owned(),
        name: keedex_browser_proto::sanitise_browser_name(name),
    })
}

/// The lines with the `browser` lines replaced, as a set, by one for each of `paired` (where the
/// first of the old ones was, else at the end). Every other line stays, a malformed `browser`
/// line included.
pub fn with_browser_paired(old: &[u8], paired: &[Paired]) -> Vec<u8> {
    let mut lines: Vec<&[u8]> = without_bom(old).split(|b| *b == b'\n').collect();
    if lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    let at = lines.iter().position(|line| paired_of(line).is_some());
    let mut out = Vec::new();
    let ours = |out: &mut Vec<u8>| {
        for Paired { hash, name } in paired {
            let name = keedex_browser_proto::sanitise_browser_name(name);
            out.extend_from_slice(format!("browser = {hash} {name}\n").as_bytes());
        }
    };
    for (i, line) in lines.iter().enumerate() {
        if Some(i) == at {
            ours(&mut out);
        }
        if paired_of(line).is_none() {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
    }
    if at.is_none() {
        ours(&mut out);
    }
    out
}

/// Write whether the browser integration is on.
pub fn save_browser_enabled(dir: &Path, enabled: bool) -> std::io::Result<()> {
    let value = if enabled { "on" } else { "off" };
    save(dir, |old| with_line(old, "browser_integration", value))
}

/// Write the paired browsers (their key hashes and names) in place of those in the file.
pub fn save_browser_paired(dir: &Path, paired: &[Paired]) -> std::io::Result<()> {
    save(dir, |old| with_browser_paired(old, paired))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{minutes, scratch, text};
    use super::super::{FILE_NAME, Settings, save_idle};
    use super::*;

    fn paired(byte: u8, name: &str) -> Paired {
        Paired {
            hash: keedex_browser_proto::Key::from_bytes([byte; 32]).hash_hex(),
            name: name.into(),
        }
    }

    #[test]
    fn the_browser_settings_are_off_by_default_and_round_trip_beside_the_others() {
        let dir = scratch("browser");
        assert_eq!(BrowserSettings::load(&dir), BrowserSettings::default());
        save_idle(&dir, minutes(15)).unwrap();
        save_browser_enabled(&dir, true).unwrap();
        let two = [paired(1, "Chrome"), paired(2, "Google Chrome Beta")];
        save_browser_paired(&dir, &two).unwrap();
        let read = BrowserSettings::load(&dir);
        assert!(read.enabled);
        assert_eq!(read.paired, two);
        assert_eq!(Settings::load(&dir).idle, minutes(15));
        save_browser_enabled(&dir, false).unwrap();
        save_browser_paired(&dir, &two[1..]).unwrap();
        let read = BrowserSettings::load(&dir);
        assert_eq!((read.enabled, &read.paired[..]), (false, &two[1..]));
        for off in ["", "ON", "true", "1", "yes"] {
            let line = format!("browser_integration = {off}\n");
            assert!(!BrowserSettings::parse(line.as_bytes()).enabled, "{off:?}");
        }
        assert!(!BrowserSettings::parse(b"# browser_integration = on\n").enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_browser_lines_are_replaced_as_a_set_and_unknown_and_malformed_lines_stay() {
        let one = paired(1, "One");
        let two = paired(2, "Two");
        let upper = one.hash.to_uppercase();
        let old = format!(
            "# mine\nbrowser = {} Old\nother = x\nbrowser = short Bad\nbrowser = {upper} Bad\nbrowser = {} Old too\n",
            one.hash, two.hash
        );
        let written = text(with_browser_paired(
            old.as_bytes(),
            std::slice::from_ref(&two),
        ));
        assert_eq!(
            written,
            format!(
                "# mine\nbrowser = {} Two\nother = x\nbrowser = short Bad\nbrowser = {upper} Bad\n",
                two.hash
            )
        );
        assert_eq!(
            text(with_browser_paired(written.as_bytes(), &[])),
            format!("# mine\nother = x\nbrowser = short Bad\nbrowser = {upper} Bad\n")
        );
        assert_eq!(
            BrowserSettings::parse(written.as_bytes()).paired,
            std::slice::from_ref(&two)
        );
    }

    #[test]
    fn at_most_16_pairings_are_read_the_last_of_a_hash_counts_and_names_are_sanitised() {
        let mut file = String::new();
        for byte in 0..20 {
            file.push_str(&format!("browser = {} B{byte}\n", paired(byte, "").hash));
        }
        file.push_str(&format!(
            "browser = {}   My\u{202e}   Browser\n",
            paired(19, "").hash
        ));
        file.push_str(&format!("browser = {}\n", paired(18, "").hash));
        let read = BrowserSettings::parse(file.as_bytes()).paired;
        assert_eq!(read.len(), MAX_PAIRED);
        assert_eq!(read[0], paired(4, "B4"));
        assert_eq!(read[14], paired(19, "My Browser"));
        assert_eq!(read[15], paired(18, "Browser"));
    }

    #[test]
    fn only_the_hash_of_a_key_is_written() {
        let dir = scratch("browser-key");
        let raw = [0x5a_u8; 32];
        let key = keedex_browser_proto::Key::from_bytes(raw);
        let store = crate::browser::pairing::PairingStore::default();
        store.add(&key, "Chrome");
        save_browser_paired(&dir, &store.list()).unwrap();
        let file = std::fs::read(dir.join(FILE_NAME)).unwrap();
        let holds = |needle: &[u8]| file.windows(needle.len()).any(|window| window == needle);
        assert!(holds(key.hash_hex().as_bytes()));
        assert!(!holds(key.to_base64().as_bytes()));
        assert!(!holds(&raw));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
