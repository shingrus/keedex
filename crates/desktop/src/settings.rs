//! The app's own settings, read from `settings.txt` in the settings folder (the one
//! `recent::config_dir` names, beside the list of recent databases).
//!
//! The settings screen writes this file (a temporary file, then a rename, so that a failure
//! leaves the old file as it was); a person or a script may edit it too, and what the screen does
//! not know about (other lines, comments) stays as it was. The settings:
//!
//! ```text
//! idle_minutes = 3
//! clipboard_seconds = 30
//! theme = system
//! sidebar_width = 393
//! list_width = 393
//! ```
//!
//! `idle_minutes` is how many minutes without a key, a mouse press or a scroll lock the open
//! database. `0` means never lock on idle (sleep and a locked screen still lock). A file that is
//! missing, unreadable, too big, not text, or a value that is not a whole number of minutes gives
//! the default of three; more than 24 hours is 24 hours. Lines that start with `#`, empty lines
//! and keys that are not known are skipped, and when a key is given twice the last one counts.
//!
//! `clipboard_seconds` is how long a copied secret stays on the clipboard before it is cleared:
//! 10, 30, 60 or 90. Anything else (or no such line) gives the default of 30.
//!
//! The browser integration has two more, read by [`BrowserSettings`]:
//!
//! ```text
//! browser_integration = on
//! browser = 66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925 Chrome
//! ```
//!
//! `browser_integration` is `on` or off: anything but `on`, or no line, is off. A `browser` line
//! is one paired browser: the SHA-256 of its pairing key in 64 lower-case hex digits (never the
//! key), then its name. A line that is not that is ignored and stays in the file. At most 16 are
//! read, and of two with the same hash the last one counts.
//!
//! `theme` is the look: `system` (follow the operating system), `light` or `dark`. Anything else
//! (or no such line) gives `system`.
//!
//! `sidebar_width` and `list_width` are the widths of the sidebar and of the entry list as they
//! were last dragged, in whole pixels (see `panes.rs`). A number outside the pane's limits is the
//! nearest limit; anything else (or no such line) gives the default.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use crate::autolock::DEFAULT_IDLE;
use crate::browser::pairing::{MAX_PAIRED, Paired};
use crate::clipboard::CLEAR_AFTER;
use crate::panes::Pane;

const FILE_NAME: &str = "settings.txt";

/// The most that is read of the file: a few short lines are far below this.
const MAX_FILE: u64 = 64 * 1024;

/// The most minutes an idle time can be.
pub const MAX_IDLE_MINUTES: u64 = 24 * 60;

/// The times, in seconds, after which the clipboard can be set to be cleared.
const CLIPBOARD_SECONDS: [u64; 4] = [10, 30, 60, 90];

/// Which look the app has.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Theme {
    /// As the operating system has it.
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    /// The word it is written as in the file.
    fn word(self) -> &'static str {
        match self {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }

    /// The value of the window's `force-scheme` property.
    pub fn force_scheme(self) -> i32 {
        match self {
            Theme::System => 0,
            Theme::Light => 1,
            Theme::Dark => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// How long without activity locks the database; `None` never.
    pub idle: Option<Duration>,
    /// How long a copied secret stays on the clipboard.
    pub clipboard: Duration,
    /// The look of the app.
    pub theme: Theme,
    /// The width the sidebar is to have.
    pub sidebar: u32,
    /// The width the entry list is to have.
    pub list: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            idle: Some(DEFAULT_IDLE),
            clipboard: CLEAR_AFTER,
            theme: Theme::default(),
            sidebar: Pane::Sidebar.limits().start,
            list: Pane::List.limits().start,
        }
    }
}

impl Settings {
    /// Read the settings of the folder; anything wrong with the file gives the defaults.
    pub fn load(dir: &Path) -> Self {
        read(dir).map_or_else(Self::default, |bytes| Self::parse(&bytes))
    }

    pub fn parse(bytes: &[u8]) -> Self {
        let mut settings = Self::default();
        for line in without_bom(bytes).split(|b| *b == b'\n') {
            let Ok(line) = std::str::from_utf8(line) else {
                continue;
            };
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key.trim() {
                "idle_minutes" => settings.idle = idle_from(value.trim()),
                "clipboard_seconds" => settings.clipboard = clipboard_from(value.trim()),
                "theme" => settings.theme = theme_from(value.trim()),
                "sidebar_width" => settings.sidebar = width_from(Pane::Sidebar, value.trim()),
                "list_width" => settings.list = width_from(Pane::List, value.trim()),
                _ => {}
            }
        }
        settings
    }
}

/// The whole file, if it is there, readable and not too big to be ours.
fn read(dir: &Path) -> Option<Vec<u8>> {
    let file = std::fs::File::open(dir.join(FILE_NAME)).ok()?;
    let mut bytes = Vec::new();
    // One byte more than the limit is read, to know that the file is larger: a larger file is
    // not ours, and is not read cut off (a line cut in the middle would say 1 for 15).
    file.take(MAX_FILE + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= MAX_FILE).then_some(bytes)
}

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

/// The file without the byte-order mark that some editors put at its start (it is no part of the
/// first line: `trim` does not take it away).
fn without_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes)
}

/// The lines of the settings file with the idle setting written as `idle`: other lines stay as
/// they are, every line of the setting itself is replaced by one (in the place of the last), and
/// when there was none, one is added at the end.
pub fn with_idle(old: &[u8], idle: Option<Duration>) -> Vec<u8> {
    let minutes = idle.map_or(0, |idle| idle.as_secs().div_ceil(60));
    with_line(old, "idle_minutes", minutes)
}

/// The same for the clipboard setting.
pub fn with_clipboard(old: &[u8], clipboard: Duration) -> Vec<u8> {
    with_line(old, "clipboard_seconds", clipboard.as_secs())
}

/// The same for the theme.
pub fn with_theme(old: &[u8], theme: Theme) -> Vec<u8> {
    with_line(old, "theme", theme.word())
}

/// The same for a pane's width.
pub fn with_width(old: &[u8], pane: Pane, width: u32) -> Vec<u8> {
    with_line(old, width_key(pane), width)
}

/// The key a pane's width is written under.
fn width_key(pane: Pane) -> &'static str {
    match pane {
        Pane::Sidebar => "sidebar_width",
        Pane::List => "list_width",
    }
}

fn with_line(old: &[u8], name: &str, value: impl std::fmt::Display) -> Vec<u8> {
    let ours = format!("{name} = {value}");
    let is_ours = |line: &[u8]| {
        std::str::from_utf8(line)
            .ok()
            .and_then(|line| line.trim().split_once('='))
            .is_some_and(|(key, _)| key.trim() == name)
            && !line.trim_ascii_start().starts_with(b"#")
    };
    let mut lines: Vec<&[u8]> = without_bom(old).split(|b| *b == b'\n').collect();
    if lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    let last_ours = lines.iter().rposition(|line| is_ours(line));
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if is_ours(line) {
            if Some(i) == last_ours {
                out.extend_from_slice(ours.as_bytes());
                out.push(b'\n');
            }
        } else {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
    }
    if last_ours.is_none() {
        out.extend_from_slice(ours.as_bytes());
        out.push(b'\n');
    }
    out
}

/// Write the idle setting into the settings file of the folder, safely: the new file is written
/// and synced beside the old one and then renamed over it, so a failure leaves the old file whole.
pub fn save_idle(dir: &Path, idle: Option<Duration>) -> std::io::Result<()> {
    save(dir, |old| with_idle(old, idle))
}

/// The same for the clipboard setting.
pub fn save_clipboard(dir: &Path, clipboard: Duration) -> std::io::Result<()> {
    save(dir, |old| with_clipboard(old, clipboard))
}

/// The same for the theme.
pub fn save_theme(dir: &Path, theme: Theme) -> std::io::Result<()> {
    save(dir, |old| with_theme(old, theme))
}

/// The same for a pane's width.
pub fn save_width(dir: &Path, pane: Pane, width: u32) -> std::io::Result<()> {
    save(dir, |old| with_width(old, pane, width))
}

fn save(dir: &Path, change: impl FnOnce(&[u8]) -> Vec<u8>) -> std::io::Result<()> {
    // The settings screen's writer and the browser listener both write the file: one at a time,
    // or one would undo what the other added.
    static WRITING: Mutex<()> = Mutex::new(());
    let _one_at_a_time = WRITING.lock().unwrap_or_else(|e| e.into_inner());
    crate::recent::create_private_dir(dir)?;
    let target = dir.join(FILE_NAME);
    let mut old = Vec::new();
    // Only a file that is not there is an empty one. One that cannot be read is left alone, or
    // the other settings in it would be lost.
    match std::fs::File::open(&target) {
        Ok(file) => {
            file.take(MAX_FILE + 1).read_to_end(&mut old)?;
            // A file too big to be ours is not carried over (and no cut-off line of it either):
            // it is replaced.
            if old.len() as u64 > MAX_FILE {
                old.clear();
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let (temp, mut file) = crate::recent::create_temp(dir, FILE_NAME)?;
    let written = file.write_all(&change(&old)).and_then(|()| file.sync_all());
    drop(file);
    written
        .and_then(|()| std::fs::rename(&temp, &target))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&temp);
        })
}

/// What the settings screen offers for "lock after inactivity", in the order shown: 1, 3, 5, 15
/// and 30 minutes, 1 hour, never. A time that is none of these (from the file) is a "custom" one and
/// is listed in its place, so that it can be shown as chosen and kept.
pub fn idle_choices(current: Option<Duration>) -> Vec<Option<Duration>> {
    let mut list: Vec<Option<Duration>> = [1u64, 3, 5, 15, 30, 60]
        .into_iter()
        .map(|minutes| Some(Duration::from_secs(minutes * 60)))
        .collect();
    if let Some(current) = current
        && !list.contains(&Some(current))
    {
        let at = list
            .iter()
            .position(|choice| choice.is_some_and(|choice| choice > current))
            .unwrap_or(list.len());
        list.insert(at, Some(current));
    }
    list.push(None);
    list
}

/// The words for one of the choices.
pub fn idle_label(idle: Option<Duration>, custom: bool) -> String {
    let Some(idle) = idle else {
        return "Never".into();
    };
    let secs = idle.as_secs();
    if custom {
        return if secs.is_multiple_of(60) {
            format!("Custom ({} minutes)", secs / 60)
        } else {
            format!("Custom ({secs} seconds)")
        };
    }
    match secs / 60 {
        1 => "1 minute".into(),
        60 => "1 hour".into(),
        minutes => format!("{minutes} minutes"),
    }
}

/// What the settings screen offers for "clear the clipboard after", in the order shown.
pub fn clipboard_choices() -> [Duration; 4] {
    CLIPBOARD_SECONDS.map(Duration::from_secs)
}

/// The words for one of those.
pub fn clipboard_label(clipboard: Duration) -> String {
    format!("{} seconds", clipboard.as_secs())
}

/// What the settings screen offers for "theme", in the order shown.
pub fn theme_choices() -> [Theme; 3] {
    [Theme::System, Theme::Light, Theme::Dark]
}

/// The words for one of those.
pub fn theme_label(theme: Theme) -> &'static str {
    match theme {
        Theme::System => "System",
        Theme::Light => "Light",
        Theme::Dark => "Dark",
    }
}

/// The theme a value stands for: one of the words, as written in the file; anything else is the
/// default.
fn theme_from(value: &str) -> Theme {
    theme_choices()
        .into_iter()
        .find(|theme| theme.word() == value)
        .unwrap_or_default()
}

/// The width of a pane a value stands for: digits only, brought into the pane's limits. Anything
/// else is the default.
fn width_from(pane: Pane, value: &str) -> u32 {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return pane.limits().start;
    }
    // More digits than a u32 holds is a huge number: the maximum.
    pane.within(value.parse().unwrap_or(u32::MAX))
}

/// The clipboard time a value stands for: one of the choices, written in digits; anything else
/// is the default.
fn clipboard_from(value: &str) -> Duration {
    clipboard_choices()
        .into_iter()
        .find(|choice| choice.as_secs().to_string() == value)
        .unwrap_or(CLEAR_AFTER)
}

/// The idle time a value stands for: whole minutes only (digits, nothing else), `0` for never,
/// at most 24 hours. Anything else is the default.
fn idle_from(value: &str) -> Option<Duration> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Some(DEFAULT_IDLE);
    }
    // More digits than a u64 holds is a huge number: the cap.
    let minutes = value.parse::<u64>().unwrap_or(u64::MAX);
    match minutes.min(MAX_IDLE_MINUTES) {
        0 => None,
        minutes => Some(Duration::from_secs(minutes * 60)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("keedex-settings-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn text(bytes: Vec<u8>) -> String {
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn the_idle_line_is_written_in_place_and_the_rest_stays() {
        assert_eq!(text(with_idle(b"", minutes(15))), "idle_minutes = 15\n");
        assert_eq!(text(with_idle(b"", None)), "idle_minutes = 0\n");
        assert_eq!(
            text(with_idle(
                b"# mine\nidle_minutes = 1\nother = x\n",
                minutes(30)
            )),
            "# mine\nidle_minutes = 30\nother = x\n"
        );
        // Two lines of the setting become one, in the place of the last.
        assert_eq!(
            text(with_idle(
                b"idle_minutes = 1\nkeep = 1\nidle_minutes = 2",
                minutes(5)
            )),
            "keep = 1\nidle_minutes = 5\n"
        );
        // A commented line is not the setting; the setting is added.
        assert_eq!(
            text(with_idle(b"# idle_minutes = 9\n", minutes(5))),
            "# idle_minutes = 9\nidle_minutes = 5\n"
        );
        // What was written reads back.
        for idle in [minutes(1), minutes(60), minutes(7), None] {
            assert_eq!(Settings::parse(&with_idle(b"junk\n", idle)).idle, idle);
        }
    }

    #[test]
    fn the_file_round_trips_and_a_failed_write_leaves_the_old_file() {
        let dir = scratch("save");
        // No folder yet: it is made.
        save_idle(&dir, minutes(15)).unwrap();
        assert_eq!(Settings::load(&dir).idle, minutes(15));
        save_idle(&dir, None).unwrap();
        assert_eq!(Settings::load(&dir).idle, None);
        // Only the file is left in the folder: no temporary files.
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(FILE_NAME)]);
        // A custom value that is not touched stays: it is only replaced when written over.
        std::fs::write(dir.join(FILE_NAME), "idle_minutes = 20\n").unwrap();
        assert_eq!(Settings::load(&dir).idle, minutes(20));
        // A folder where the file is cannot be replaced by a file: the write fails.
        let blocked = scratch("blocked");
        std::fs::create_dir_all(blocked.join(FILE_NAME)).unwrap();
        assert!(save_idle(&blocked, minutes(5)).is_err());
        assert!(blocked.join(FILE_NAME).is_dir());
        let left: Vec<_> = std::fs::read_dir(&blocked).unwrap().collect();
        assert_eq!(left.len(), 1, "no temporary file is left behind");
        // A file that is too big is replaced, not cut and carried over.
        let big = scratch("big");
        std::fs::create_dir_all(&big).unwrap();
        let mut text = vec![b'#'; MAX_FILE as usize];
        text.extend_from_slice(b"\nkeep = me\n");
        std::fs::write(big.join(FILE_NAME), &text).unwrap();
        save_idle(&big, minutes(5)).unwrap();
        assert_eq!(
            std::fs::read_to_string(big.join(FILE_NAME)).unwrap(),
            "idle_minutes = 5\n"
        );
        let _ = std::fs::remove_dir_all(&big);
        // A "folder" that is a file: the write fails too.
        let file_as_dir = scratch("notdir");
        std::fs::write(&file_as_dir, "x").unwrap();
        assert!(save_idle(&file_as_dir, minutes(5)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&blocked);
        let _ = std::fs::remove_file(&file_as_dir);
    }

    #[test]
    fn the_choices_are_the_seven_with_a_custom_one_in_its_place() {
        let plain: Vec<_> = idle_choices(minutes(5))
            .into_iter()
            .map(|c| idle_label(c, false))
            .collect();
        assert_eq!(
            plain,
            [
                "1 minute",
                "3 minutes",
                "5 minutes",
                "15 minutes",
                "30 minutes",
                "1 hour",
                "Never"
            ]
        );
        assert_eq!(idle_choices(None).len(), 7);
        // The default is one of them, not a custom time.
        assert_eq!(idle_choices(minutes(3)), idle_choices(None));
        let with_custom = idle_choices(minutes(20));
        assert_eq!(with_custom.len(), 8);
        assert_eq!(with_custom[4], minutes(20));
        assert_eq!(idle_label(minutes(20), true), "Custom (20 minutes)");
        assert_eq!(
            idle_label(Some(Duration::from_secs(4)), true),
            "Custom (4 seconds)"
        );
        assert_eq!(
            idle_choices(minutes(1440))
                .iter()
                .position(|c| *c == minutes(1440)),
            Some(6)
        );
    }

    fn three() -> Option<Duration> {
        Some(Duration::from_secs(180))
    }

    fn minutes(n: u64) -> Option<Duration> {
        Some(Duration::from_secs(n * 60))
    }

    fn idle(text: &str) -> Option<Duration> {
        Settings::parse(text.as_bytes()).idle
    }

    #[test]
    fn the_default_is_three_minutes() {
        assert_eq!(Settings::default().idle, three());
        assert_eq!(idle(""), three());
        assert_eq!(idle("something_else = 3\n"), three());
    }

    #[test]
    fn minutes_are_read_with_or_without_spaces_comments_and_line_endings() {
        assert_eq!(idle("idle_minutes=15"), minutes(15));
        assert_eq!(idle("  idle_minutes  =  2  \r\n"), minutes(2));
        assert_eq!(idle("# how long\nidle_minutes = 10\n"), minutes(10));
        assert_eq!(idle("# idle_minutes = 10\n"), three());
        assert_eq!(idle("idle_minutes = 1\nidle_minutes = 3\n"), minutes(3));
        assert_eq!(idle("idle_minutes = 007"), minutes(7));
    }

    #[test]
    fn zero_means_never() {
        assert_eq!(idle("idle_minutes = 0"), None);
        assert_eq!(idle("idle_minutes=000"), None);
    }

    #[test]
    fn more_than_a_day_is_a_day() {
        assert_eq!(idle("idle_minutes = 1440"), minutes(1440));
        assert_eq!(idle("idle_minutes = 1441"), minutes(1440));
        assert_eq!(
            idle("idle_minutes = 99999999999999999999999999"),
            minutes(1440)
        );
    }

    #[test]
    fn what_is_not_a_whole_number_of_minutes_is_the_default() {
        for bad in ["", "-5", "+5", "5.5", "five", "5 min", "0x10", "1e3", "٣"] {
            assert_eq!(idle(&format!("idle_minutes = {bad}")), three(), "{bad:?}");
        }
        // A later bad value does not keep an earlier good one: it is the file that is unclear.
        assert_eq!(idle("idle_minutes = 3\nidle_minutes = x\n"), three());
    }

    fn clipboard(text: &str) -> u64 {
        Settings::parse(text.as_bytes()).clipboard.as_secs()
    }

    #[test]
    fn the_clipboard_time_is_one_of_the_four_or_thirty_seconds() {
        assert_eq!(Settings::default().clipboard, CLEAR_AFTER);
        // A file from before the setting.
        let old = Settings::parse(b"idle_minutes = 15\n");
        assert_eq!((old.idle, old.clipboard), (minutes(15), CLEAR_AFTER));
        for seconds in [10, 30, 60, 90] {
            assert_eq!(
                clipboard(&format!("clipboard_seconds = {seconds}")),
                seconds
            );
        }
        for bad in [
            "", "0", "11", "120", "-10", "+10", "010", "10s", "ten", "never",
        ] {
            assert_eq!(
                clipboard(&format!("clipboard_seconds = {bad}")),
                30,
                "{bad:?}"
            );
        }
        assert_eq!(
            clipboard("clipboard_seconds = 60\nclipboard_seconds = x"),
            30
        );
        assert_eq!(clipboard("# clipboard_seconds = 60\n"), 30);
    }

    #[test]
    fn the_clipboard_time_is_saved_beside_the_idle_time() {
        let dir = scratch("clipboard");
        save_idle(&dir, minutes(15)).unwrap();
        for choice in clipboard_choices() {
            save_clipboard(&dir, choice).unwrap();
            let read = Settings::load(&dir);
            assert_eq!((read.idle, read.clipboard), (minutes(15), choice));
        }
        save_idle(&dir, None).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join(FILE_NAME)).unwrap(),
            "idle_minutes = 0\nclipboard_seconds = 90\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn theme(text: &str) -> Theme {
        Settings::parse(text.as_bytes()).theme
    }

    #[test]
    fn the_theme_is_one_of_the_three_words_or_the_system() {
        assert_eq!(Settings::default().theme, Theme::System);
        assert_eq!(theme(""), Theme::System);
        // A file from before the setting.
        assert_eq!(theme("idle_minutes = 15\n"), Theme::System);
        assert_eq!(theme("theme = system"), Theme::System);
        assert_eq!(theme("theme = light"), Theme::Light);
        assert_eq!(theme("  theme=dark  \r\n"), Theme::Dark);
        for bad in ["", "Dark", "LIGHT", "blue", "dark # mine", "1"] {
            assert_eq!(theme(&format!("theme = {bad}")), Theme::System, "{bad:?}");
        }
        assert_eq!(theme("# theme = dark\n"), Theme::System);
        assert_eq!(theme("theme = light\ntheme = dark\n"), Theme::Dark);
        assert_eq!(theme("theme = dark\ntheme = x\n"), Theme::System);
    }

    #[test]
    fn the_theme_line_is_written_in_place_and_the_rest_stays() {
        assert_eq!(text(with_theme(b"", Theme::Dark)), "theme = dark\n");
        assert_eq!(
            with_theme(
                b"# theme = x\ntheme = light\n  other =  y \r\n\xff\n",
                Theme::System
            ),
            b"# theme = x\ntheme = system\n  other =  y \r\n\xff\n"
        );
    }

    #[test]
    fn the_theme_is_saved_beside_the_other_settings() {
        let dir = scratch("theme");
        save_idle(&dir, minutes(15)).unwrap();
        save_clipboard(&dir, Duration::from_secs(60)).unwrap();
        for choice in theme_choices() {
            save_theme(&dir, choice).unwrap();
            let read = Settings::load(&dir);
            assert_eq!(
                (read.idle, read.clipboard, read.theme),
                (minutes(15), Duration::from_secs(60), choice)
            );
        }
        save_idle(&dir, None).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join(FILE_NAME)).unwrap(),
            "idle_minutes = 0\nclipboard_seconds = 60\ntheme = dark\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sidebar_width(text: &str) -> u32 {
        Settings::parse(text.as_bytes()).sidebar
    }

    #[test]
    fn the_sidebar_width_is_a_number_within_the_limits_or_the_default() {
        assert_eq!(Settings::default().sidebar, 393);
        assert_eq!(sidebar_width(""), 393);
        // A file from before the setting.
        assert_eq!(sidebar_width("theme = dark\n"), 393);
        assert_eq!(sidebar_width("sidebar_width = 300"), 300);
        assert_eq!(sidebar_width("  sidebar_width=0200  \r\n"), 200);
        assert_eq!(sidebar_width("sidebar_width = 0"), 180);
        assert_eq!(sidebar_width("sidebar_width = 179"), 180);
        assert_eq!(sidebar_width("sidebar_width = 421"), 420);
        assert_eq!(
            sidebar_width("sidebar_width = 99999999999999999999999999"),
            420
        );
        for bad in ["", "-200", "+200", "200.5", "200px", "wide"] {
            assert_eq!(
                sidebar_width(&format!("sidebar_width = {bad}")),
                393,
                "{bad:?}"
            );
        }
        assert_eq!(sidebar_width("# sidebar_width = 300\n"), 393);
        assert_eq!(
            sidebar_width("sidebar_width = 300\nsidebar_width = 200\n"),
            200
        );
        assert_eq!(
            sidebar_width("sidebar_width = 300\nsidebar_width = x\n"),
            393
        );
    }

    #[test]
    fn the_sidebar_line_is_written_in_place_and_the_rest_stays() {
        assert_eq!(
            text(with_width(b"", Pane::Sidebar, 300)),
            "sidebar_width = 300\n"
        );
        assert_eq!(
            with_width(
                b"# sidebar_width = 1\nsidebar_width = 200\n  other =  y \r\n\xff\n",
                Pane::Sidebar,
                300
            ),
            b"# sidebar_width = 1\nsidebar_width = 300\n  other =  y \r\n\xff\n"
        );
    }

    #[test]
    fn the_sidebar_width_is_saved_beside_the_other_settings() {
        let dir = scratch("sidebar");
        save_idle(&dir, minutes(15)).unwrap();
        save_theme(&dir, Theme::Dark).unwrap();
        save_width(&dir, Pane::Sidebar, 300).unwrap();
        let read = Settings::load(&dir);
        assert_eq!(
            (read.idle, read.theme, read.sidebar),
            (minutes(15), Theme::Dark, 300)
        );
        save_idle(&dir, None).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join(FILE_NAME)).unwrap(),
            "idle_minutes = 0\ntheme = dark\nsidebar_width = 300\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_read_is_not_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("unreadable");
        save_idle(&dir, minutes(15)).unwrap();
        let file = dir.join(FILE_NAME);
        let mode = |m| std::fs::set_permissions(&file, std::fs::Permissions::from_mode(m));
        mode(0o000).unwrap();
        assert!(save_clipboard(&dir, Duration::from_secs(60)).is_err());
        mode(0o600).unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "idle_minutes = 15\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_byte_order_mark_is_no_part_of_the_first_line() {
        let mut bytes = b"\xEF\xBB\xBF".to_vec();
        bytes.extend_from_slice(b"idle_minutes = 8\nother = 1\n");
        assert_eq!(Settings::parse(&bytes).idle, minutes(8));
        // Writing the setting again does not leave a second line of it behind the mark.
        let written = with_idle(&bytes, minutes(12));
        assert_eq!(written, b"idle_minutes = 12\nother = 1\n");
        assert_eq!(Settings::parse(&written).idle, minutes(12));
    }

    #[test]
    fn bytes_that_are_not_text_cost_one_line_not_the_file() {
        let mut bytes = b"idle_minutes = 8\n".to_vec();
        bytes.extend_from_slice(b"\xff\xfe junk\n");
        assert_eq!(Settings::parse(&bytes).idle, minutes(8));
        assert_eq!(Settings::parse(b"\xff\xfe\x00\x01").idle, three());
    }

    #[test]
    fn a_missing_unreadable_or_oversized_file_is_the_default() {
        let dir = std::env::temp_dir().join(format!("keedex-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(Settings::load(&dir).idle, three(), "no folder");
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(Settings::load(&dir).idle, three(), "no file");
        // A folder where the file should be cannot be read.
        std::fs::create_dir_all(dir.join(FILE_NAME)).unwrap();
        assert_eq!(Settings::load(&dir).idle, three(), "unreadable");
        std::fs::remove_dir_all(dir.join(FILE_NAME)).unwrap();
        std::fs::write(dir.join(FILE_NAME), "idle_minutes = 20\n").unwrap();
        assert_eq!(Settings::load(&dir).idle, minutes(20));
        // The part of a huge file that is read has no say beyond its limit.
        let mut big = vec![b'#'; MAX_FILE as usize];
        big.extend_from_slice(b"\nidle_minutes = 20\n");
        std::fs::write(dir.join(FILE_NAME), big).unwrap();
        assert_eq!(Settings::load(&dir).idle, three());
        // A line that the limit cuts in the middle is not read as the number that is left of it:
        // 15 minutes must not turn into 1.
        let cut = "idle_minutes = 1";
        let mut cut_in_two = vec![b'#'; MAX_FILE as usize - cut.len() - 1];
        cut_in_two.push(b'\n');
        cut_in_two.extend_from_slice(cut.as_bytes());
        assert_eq!(cut_in_two.len() as u64, MAX_FILE);
        cut_in_two.extend_from_slice(b"5\n");
        std::fs::write(dir.join(FILE_NAME), &cut_in_two).unwrap();
        assert_eq!(Settings::load(&dir).idle, three());
        // One byte under the limit and exactly at it are read whole.
        let mut at_limit = vec![b'#'; MAX_FILE as usize - "\nidle_minutes = 15".len()];
        at_limit.extend_from_slice(b"\nidle_minutes = 15");
        assert_eq!(at_limit.len() as u64, MAX_FILE);
        std::fs::write(dir.join(FILE_NAME), &at_limit).unwrap();
        assert_eq!(Settings::load(&dir).idle, minutes(15));
        let _ = std::fs::remove_dir_all(&dir);
    }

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

    fn list_width(text: &str) -> u32 {
        Settings::parse(text.as_bytes()).list
    }

    #[test]
    fn the_list_width_is_a_number_within_the_limits_or_the_default() {
        assert_eq!(Settings::default().list, 393);
        assert_eq!(list_width(""), 393);
        // A file from before the setting.
        assert_eq!(list_width("sidebar_width = 300\n"), 393);
        assert_eq!(list_width("list_width = 400"), 400);
        assert_eq!(list_width("  list_width=0300  \r\n"), 300);
        assert_eq!(list_width("list_width = 0"), 240);
        assert_eq!(list_width("list_width = 239"), 240);
        assert_eq!(list_width("list_width = 521"), 520);
        assert_eq!(list_width("list_width = 99999999999999999999999999"), 520);
        for bad in ["", "-300", "+300", "300.5", "300px", "wide"] {
            assert_eq!(list_width(&format!("list_width = {bad}")), 393, "{bad:?}");
        }
        assert_eq!(list_width("# list_width = 300\n"), 393);
        assert_eq!(list_width("list_width = 300\nlist_width = 400\n"), 400);
        assert_eq!(list_width("list_width = 300\nlist_width = x\n"), 393);
    }

    #[test]
    fn the_list_line_is_written_in_place_and_the_rest_stays() {
        assert_eq!(text(with_width(b"", Pane::List, 400)), "list_width = 400\n");
        assert_eq!(
            text(with_width(
                b"# list_width = 1\nlist_width = 250\nsidebar_width = 200\n",
                Pane::List,
                400
            )),
            "# list_width = 1\nlist_width = 400\nsidebar_width = 200\n"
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

    #[test]
    fn the_two_widths_are_saved_beside_each_other() {
        let dir = scratch("widths");
        save_width(&dir, Pane::Sidebar, 300).unwrap();
        save_width(&dir, Pane::List, 400).unwrap();
        save_width(&dir, Pane::Sidebar, 200).unwrap();
        let read = Settings::load(&dir);
        assert_eq!((read.sidebar, read.list), (200, 400));
        assert_eq!(
            std::fs::read_to_string(dir.join(FILE_NAME)).unwrap(),
            "sidebar_width = 200\nlist_width = 400\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
