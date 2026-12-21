//! How facts are written for the screen: times, sizes, counts, one-time codes, where a file lives.
//!
//! Pure functions of their arguments (the clock is passed in), so they are tested without a window.
//! Nothing here looks at vault content beyond the strings it is given.

use std::path::Path;

/// 4567 as "4,567".
pub fn format_count(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// "1 entry", "2 entries".
pub fn entries_text(n: usize) -> String {
    if n == 1 {
        "1 entry".into()
    } else {
        format!("{} entries", format_count(n))
    }
}

/// How long ago, in words: "just now", "5 minutes ago", "2 hours ago", "yesterday", "3 days ago";
/// older than two weeks it is the date. A time in the future (a clock that is off) is "just now".
pub fn relative_time(now: i64, then: i64) -> String {
    let seconds = now.saturating_sub(then);
    let plural = |n: i64, unit: &str| {
        if n == 1 {
            format!("1 {unit} ago")
        } else {
            format!("{n} {unit}s ago")
        }
    };
    match seconds {
        ..60 => "just now".into(),
        60..3_600 => plural(seconds / 60, "minute"),
        3_600..86_400 => plural(seconds / 3_600, "hour"),
        86_400..172_800 => "yesterday".into(),
        172_800..1_209_600 => plural(seconds / 86_400, "day"),
        _ => format_date(then),
    }
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A Unix time as "3 Dec 2026", in UTC (there is no time zone data in the app yet; a time near
/// midnight can show the neighbouring day).
pub fn format_date(unix: i64) -> String {
    let (year, month, day) = civil_from_days(unix.div_euclid(86_400));
    format!("{day} {} {year}", MONTHS[(month - 1) as usize])
}

/// Days since 1970-01-01 to (year, month 1-12, day 1-31). Howard Hinnant's algorithm.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (year + i64::from(month <= 2), month, day)
}

/// A size in bytes as "812 B", "4.2 KB", "1.5 MB".
pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    if bytes < 1_000 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1_000.0 && unit < UNITS.len() - 1 {
        value /= 1_000.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// A one-time code in groups that are easy to read aloud: "482913" is "482 913", eight digits are
/// "1234 5678"; other lengths are left as they are.
pub fn format_code(code: &str) -> String {
    let half = code.len() / 2;
    if matches!(code.len(), 6 | 8) && code.is_ascii() {
        format!("{} {}", &code[..half], &code[half..])
    } else {
        code.to_owned()
    }
}

/// Characters that are not spaces or controls but still make an address look other than it is, or
/// split it: no-break and other Unicode spaces and separators, the line and paragraph
/// separators, the zero-width and direction marks, the bidirectional embeddings, overrides and
/// isolates, and the byte order mark.
fn is_spoofing_char(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '\u{00A0}'
                | '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{3000}'
                | '\u{FEFF}'
        )
}

/// Only a web address is opened by the app; anything else (`file:`, `ssh:`, a command, a bare
/// host name) is shown but never handed to the system. An address with a space, a control
/// character or an invisible or direction-changing character in it is not opened either: what
/// is shown could then differ from what is opened.
pub fn is_web_url(url: &str) -> bool {
    let url = url.trim();
    let lower = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    (lower.starts_with("http://") || lower.starts_with("https://"))
        && url.chars().all(|c| !c.is_control() && !is_spoofing_char(c))
        // A host follows the two slashes: not another slash, a query, a fragment or nothing.
        && url
            .find("://")
            .and_then(|i| url[i + 3..].chars().next())
            .is_some_and(|c| !matches!(c, '/' | '?' | '#' | '\\'))
}

/// Which cloud folder a path lives in, if it is recognisable by its folder names.
pub fn storage_provider(path: &Path) -> Option<&'static str> {
    let parts: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    for part in &parts {
        if part == "dropbox" || part.starts_with("dropbox (") || part == "com~apple~clouddocs" {
            return Some(if part == "com~apple~clouddocs" {
                "iCloud Drive"
            } else {
                "Dropbox"
            });
        }
        if part.starts_with("googledrive-") || part == "google drive" || part == "my drive" {
            return Some("Google Drive");
        }
        if part == "onedrive" || part.starts_with("onedrive-") || part.starts_with("onedrive - ") {
            return Some("OneDrive");
        }
        if part == "icloud drive" || part == "iclouddrive" {
            return Some("iCloud Drive");
        }
    }
    None
}

/// The folder a file is in, for people: the home folder is "~", and a long path keeps its end.
pub fn folder_label(path: &Path, home: Option<&Path>) -> String {
    let folder = path.parent().unwrap_or(path);
    let text = match home.and_then(|home| folder.strip_prefix(home).ok()) {
        Some(rest) if rest.as_os_str().is_empty() => "~".to_owned(),
        Some(rest) => format!("~/{}", rest.display()),
        None => folder.display().to_string(),
    };
    shorten_start(&text, 24)
}

fn shorten_start(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_owned();
    }
    let tail: String = text.chars().skip(count - (max - 1)).collect();
    // Start at a folder boundary, not in the middle of a name, when there is one to start at.
    match tail.find('/') {
        Some(at) if at > 0 => format!("…{}", &tail[at..]),
        _ => format!("…{tail}"),
    }
}

/// Where a file is, for people: the cloud service it is in, else its folder.
pub fn place_label(path: &Path, home: Option<&Path>) -> String {
    storage_provider(path)
        .map(str::to_owned)
        .unwrap_or_else(|| folder_label(path, home))
}

/// The line under the file name on the unlock screen: "Dropbox · changed 2 hours ago", or the
/// folder when it is not in a cloud folder; just the folder when the file's time is unknown.
pub fn where_line(path: &Path, home: Option<&Path>, modified: Option<i64>, now: i64) -> String {
    let place = place_label(path, home);
    match modified {
        Some(then) => format!("{place} · changed {}", relative_time(now, then)),
        None => place,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_get_thousands_separators() {
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1000), "1,000");
        assert_eq!(format_count(4567), "4,567");
        assert_eq!(format_count(1234567), "1,234,567");
        assert_eq!(entries_text(1), "1 entry");
        assert_eq!(entries_text(0), "0 entries");
        assert_eq!(entries_text(5000), "5,000 entries");
    }

    #[test]
    fn relative_times_read_like_a_person_would() {
        let now = 1_800_000_000;
        assert_eq!(relative_time(now, now), "just now");
        assert_eq!(relative_time(now, now - 59), "just now");
        assert_eq!(relative_time(now, now - 60), "1 minute ago");
        assert_eq!(relative_time(now, now - 5 * 60), "5 minutes ago");
        assert_eq!(relative_time(now, now - 3_599), "59 minutes ago");
        assert_eq!(relative_time(now, now - 3_600), "1 hour ago");
        assert_eq!(relative_time(now, now - 2 * 3_600 - 5), "2 hours ago");
        assert_eq!(relative_time(now, now - 86_400), "yesterday");
        assert_eq!(relative_time(now, now - 3 * 86_400), "3 days ago");
        assert_eq!(relative_time(now, now - 13 * 86_400), "13 days ago");
        // A clock that is ahead of the file's does not give a negative age.
        assert_eq!(relative_time(now, now + 500), "just now");
        // Old: the date.
        assert_eq!(relative_time(1_800_000_000, 1_764_763_200), "3 Dec 2025");
    }

    #[test]
    fn dates_are_civil_dates() {
        assert_eq!(format_date(0), "1 Jan 1970");
        assert_eq!(format_date(951_782_400), "29 Feb 2000");
        assert_eq!(format_date(1_796_342_400), "4 Dec 2026");
        assert_eq!(format_date(-86_400), "31 Dec 1969");
    }

    #[test]
    fn sizes_use_decimal_units() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(999), "999 B");
        assert_eq!(format_size(1_000), "1.0 KB");
        assert_eq!(format_size(4_200), "4.2 KB");
        assert_eq!(format_size(1_500_000), "1.5 MB");
        assert_eq!(format_size(250_000_000), "250 MB");
    }

    #[test]
    fn codes_are_grouped_in_halves() {
        assert_eq!(format_code("482913"), "482 913");
        assert_eq!(format_code("12345678"), "1234 5678");
        assert_eq!(format_code("1234567"), "1234567");
        assert_eq!(format_code(""), "");
    }

    #[test]
    fn only_web_addresses_are_opened() {
        assert!(is_web_url("https://example.com/login"));
        assert!(is_web_url("HTTP://example.com"));
        assert!(is_web_url("  https://example.com  "));
        assert!(!is_web_url("file:///etc/passwd"));
        assert!(!is_web_url("ssh://host"));
        assert!(!is_web_url("javascript:alert(1)"));
        assert!(!is_web_url("example.com"));
        assert!(!is_web_url("https://"));
        assert!(!is_web_url("https://exa mple.com"));
        assert!(!is_web_url("https:///"));
        assert!(!is_web_url("https://example.com\n--flag"));
        assert!(!is_web_url(""));
    }

    #[test]
    fn cloud_folders_are_recognised_by_name() {
        let p = |s: &str| storage_provider(Path::new(s));
        assert_eq!(p("/Users/a/Dropbox/Work.kdbx"), Some("Dropbox"));
        assert_eq!(
            p("/Users/a/Library/CloudStorage/Dropbox/x/Work.kdbx"),
            Some("Dropbox")
        );
        assert_eq!(
            p("/Users/a/Library/Mobile Documents/com~apple~CloudDocs/Work.kdbx"),
            Some("iCloud Drive")
        );
        assert_eq!(
            p("/Users/a/Library/CloudStorage/GoogleDrive-me@x.com/My Drive/Work.kdbx"),
            Some("Google Drive")
        );
        assert_eq!(p("/home/a/OneDrive - Acme/Work.kdbx"), Some("OneDrive"));
        assert_eq!(p("/home/a/OneDrive/Work.kdbx"), Some("OneDrive"));
        assert_eq!(p("/Users/a/Documents/Work.kdbx"), None);
        assert_eq!(p("/Users/a/dropbox-backups-old/Work.kdbx"), None);
    }

    #[test]
    fn a_place_is_the_cloud_service_or_the_folder() {
        let home = Path::new("/Users/a");
        assert_eq!(
            place_label(Path::new("/Users/a/Dropbox/Work.kdbx"), Some(home)),
            "Dropbox"
        );
        assert_eq!(
            place_label(Path::new("/Users/a/Documents/Work.kdbx"), Some(home)),
            "~/Documents"
        );
        assert_eq!(
            place_label(Path::new("/mnt/usb/Work.kdbx"), Some(home)),
            "/mnt/usb"
        );
    }

    #[test]
    fn the_where_line_names_the_place_and_the_age() {
        let now = 1_800_000_000;
        let home = Path::new("/Users/a");
        assert_eq!(
            where_line(
                Path::new("/Users/a/Dropbox/Work.kdbx"),
                Some(home),
                Some(now - 7_300),
                now
            ),
            "Dropbox · changed 2 hours ago"
        );
        assert_eq!(
            where_line(
                Path::new("/Users/a/Documents/Work.kdbx"),
                Some(home),
                Some(now - 30),
                now
            ),
            "~/Documents · changed just now"
        );
        assert_eq!(
            where_line(Path::new("/Users/a/Work.kdbx"), Some(home), None, now),
            "~"
        );
        assert_eq!(
            where_line(Path::new("/mnt/usb/Work.kdbx"), Some(home), None, now),
            "/mnt/usb"
        );
    }

    #[test]
    fn a_long_folder_keeps_its_end() {
        let long =
            "/very/long/path/that/goes/on/and/on/and/on/forever/and/ever/down/here/Work.kdbx";
        let label = folder_label(Path::new(long), None);
        assert!(label.starts_with('…'));
        assert!(label.ends_with("down/here"));
        assert!(label.starts_with("…/"), "{label}");
        assert!(label.chars().count() <= 24);
    }

    #[test]
    fn an_address_that_could_be_shown_as_something_else_is_not_opened() {
        for (url, what) in [
            ("https://exa\u{00A0}mple.com", "no-break space"),
            ("https://example.com\u{2028}evil", "line separator"),
            ("https://example.com\u{2029}evil", "paragraph separator"),
            ("https://example.com/\u{202A}x", "embedding"),
            (
                "https://example.com/\u{202E}moc.live",
                "right-to-left override",
            ),
            ("https://example.com/\u{2066}x", "isolate"),
            ("https://example.com/\u{2069}x", "pop isolate"),
            ("https://\u{200B}example.com", "zero-width space"),
            ("https://exa\u{200C}mple.com", "zero-width non-joiner"),
            ("https://exa\u{200E}mple.com", "left-to-right mark"),
            ("https://exa\u{200F}mple.com", "right-to-left mark"),
            ("https://example.com/\u{FEFF}", "byte order mark"),
            ("https://example\u{3000}.com", "ideographic space"),
        ] {
            assert!(!is_web_url(url), "{what}");
        }
        // Ordinary non-ASCII addresses are fine.
        assert!(is_web_url("https://bücher.example/é"));
        assert!(is_web_url("https://例え.jp/"));
    }
}
