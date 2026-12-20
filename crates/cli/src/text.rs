//! Text from a database made safe to print, the entry path syntax that is built on it, and
//! dates.

use std::io::Write;

/// Make a value from a database safe to print, and unambiguous.
///
/// The one escaping scheme of the command's output: a backslash becomes `\\`; a tab, line feed
/// and carriage return become `\t`, `\n` and `\r`; every other control character
/// ([`char::is_control`]: C0, DEL and C1, so also the escape character that starts terminal
/// escape sequences) and every Unicode bidirectional override or isolate (U+202A to U+202E,
/// U+2066 to U+2069) becomes `\u{XXXX}` with the code point in upper-case hex. Everything else
/// is kept as it is. As backslashes are escaped too, the output can be read back without
/// guessing, and it holds no tab or line break, so it cannot break the tab-separated columns or
/// the lines. [`join_path`] adds `\/` for a `/` inside a name on top of this.
pub fn escape_text(value: &str) -> String {
    let mut out = Vec::with_capacity(value.len());
    escape_into(value, &mut out);
    // Only whole UTF-8 sequences and ASCII were pushed.
    String::from_utf8(out).expect("escaped text is UTF-8")
}

/// The longest escape of one byte of input: `\u{9B}` for the two bytes of U+009B is 3 bytes
/// per input byte, `\u{7F}` for one byte is 6. A buffer of this many bytes per input byte
/// never has to grow, so no unwiped copy of a secret is left behind by a reallocation.
pub const ESCAPE_EXPANSION: usize = 6;

/// [`escape_text`], appended to a byte buffer. Writes into the buffer without temporary
/// strings, so a secret goes through no copy that the caller does not own.
pub fn escape_into(value: &str, out: &mut Vec<u8>) {
    let mut utf8 = [0u8; 4];
    for c in value.chars() {
        match c {
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\r' => out.extend_from_slice(b"\\r"),
            c if c.is_control()
                || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}') =>
            {
                // Writing to a Vec cannot fail.
                let _ = write!(out, "\\u{{{:X}}}", u32::from(c));
            }
            c => out.extend_from_slice(c.encode_utf8(&mut utf8).as_bytes()),
        }
    }
}

/// Join the names of a path with `/`, each one escaped with [`escape_text`]; a `/` inside a name
/// is then written `\/`. The result is safe to print and can be split again without guessing:
/// every `/` that is not preceded by an odd number of backslashes separates two names.
pub fn join_path(names: &[String]) -> String {
    let escaped: Vec<String> = names
        .iter()
        .map(|name| escape_text(name).replace('/', "\\/"))
        .collect();
    escaped.join("/")
}

/// The reverse of [`join_path`]: the names of a path as written by `list`. Always returns at
/// least one name (the empty string is the path of an entry with an empty title in the root).
///
/// Accepts the escapes `\\`, `\/`, `\t`, `\n`, `\r` and `\u{HEX}` (any case, 1 to 6 digits,
/// a valid character); anything else after a backslash is an error, as is a trailing backslash.
pub fn parse_path(text: &str) -> Result<Vec<String>, String> {
    let mut names = vec![String::new()];
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        let name = names.last_mut().expect("names is never empty");
        match c {
            '/' => names.push(String::new()),
            '\\' => match chars.next() {
                Some('\\') => name.push('\\'),
                Some('/') => name.push('/'),
                Some('t') => name.push('\t'),
                Some('n') => name.push('\n'),
                Some('r') => name.push('\r'),
                Some('u') => {
                    if chars.next() != Some('{') {
                        return Err("`\\u` must be followed by `{`".into());
                    }
                    let mut digits = String::new();
                    loop {
                        match chars.next() {
                            Some('}') => break,
                            Some(d) if d.is_ascii_hexdigit() && digits.len() < 6 => digits.push(d),
                            _ => return Err("malformed `\\u{...}` escape".into()),
                        }
                    }
                    let ch = u32::from_str_radix(&digits, 16)
                        .ok()
                        .and_then(char::from_u32)
                        .ok_or_else(|| "`\\u{...}` is not a valid character".to_string())?;
                    name.push(ch);
                }
                Some(other) => {
                    return Err(format!("unknown escape `\\{}`", other.escape_default()));
                }
                None => return Err("the path ends with a lone backslash".into()),
            },
            c => name.push(c),
        }
    }
    Ok(names)
}

/// A Unix time as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn format_time(unix_seconds: i64) -> String {
    let days = unix_seconds.div_euclid(86_400);
    let secs = unix_seconds.rem_euclid(86_400);
    // Civil date from a day count (H. Hinnant's algorithm), valid for the whole i64 day range
    // that fits; absurd values just print a far year.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn paths_escape_slashes_and_backslashes() {
        assert_eq!(join_path(&names(&["a", "b", "c"])), "a/b/c");
        assert_eq!(join_path(&names(&["a/b", "c"])), "a\\/b/c");
        assert_eq!(join_path(&names(&["a\\b", "c"])), "a\\\\b/c");
        assert_eq!(join_path(&names(&["a\\", "c"])), "a\\\\/c");
        assert_eq!(join_path(&names(&["only"])), "only");
        assert_eq!(join_path(&[]), "");
    }

    #[test]
    fn escape_keeps_ordinary_text() {
        assert_eq!(escape_text(""), "");
        assert_eq!(
            escape_text("Mail / Work: ünï © 日本 😀"),
            "Mail / Work: ünï © 日本 😀"
        );
    }

    #[test]
    fn escape_writes_whitespace_controls_and_backslashes() {
        assert_eq!(escape_text("a\tb"), "a\\tb");
        assert_eq!(escape_text("a\nb\rc"), "a\\nb\\rc");
        assert_eq!(escape_text("a\\b"), "a\\\\b");
        // A literal backslash-n and a line feed stay different.
        assert_ne!(escape_text("\\n"), escape_text("\n"));
        assert_eq!(escape_text("\0\u{7}\u{7F}"), "\\u{0}\\u{7}\\u{7F}");
        // C1 controls.
        assert_eq!(escape_text("\u{85}\u{9B}"), "\\u{85}\\u{9B}");
    }

    #[test]
    fn escape_neutralizes_ansi_sequences() {
        let attack = "\u{1B}[31mred\u{1B}[0m\u{1B}]0;owned\u{7}";
        let safe = escape_text(attack);
        assert_eq!(safe, "\\u{1B}[31mred\\u{1B}[0m\\u{1B}]0;owned\\u{7}");
        assert!(!safe.chars().any(char::is_control));
    }

    #[test]
    fn escape_neutralizes_bidirectional_overrides() {
        for c in ('\u{202A}'..='\u{202E}').chain('\u{2066}'..='\u{2069}') {
            let safe = escape_text(&format!("a{c}b"));
            assert_eq!(safe, format!("a\\u{{{:X}}}b", u32::from(c)));
        }
        // The neighbours of those ranges are not touched.
        assert_eq!(
            escape_text("\u{2029}\u{202F}\u{2065}\u{206A}"),
            "\u{2029}\u{202F}\u{2065}\u{206A}"
        );
    }

    #[test]
    fn paths_escape_controls_with_the_same_scheme() {
        // A title with a tab and a name with a slash and an escape sequence.
        assert_eq!(
            join_path(&names(&["Work/Mail", "bank\taccount\u{1B}[2J"])),
            "Work\\/Mail/bank\\taccount\\u{1B}[2J"
        );
        // Escaped backslashes and slashes together: the name `a\/b` is `a`, `\`, `/`, `b`.
        assert_eq!(join_path(&names(&["a\\/b", "c"])), "a\\\\\\/b/c");
        assert!(
            !join_path(&names(&["x\ny\tz"]))
                .chars()
                .any(char::is_control)
        );
    }

    #[test]
    fn escape_never_outgrows_the_reserved_expansion() {
        let worst = "\u{7F}\u{9B}\u{202E}\u{2069}\0😀\\";
        let mut out = Vec::with_capacity(worst.len() * ESCAPE_EXPANSION);
        let capacity = out.capacity();
        escape_into(worst, &mut out);
        assert_eq!(out.capacity(), capacity);
        assert!(out.len() <= worst.len() * ESCAPE_EXPANSION);
    }

    #[test]
    fn parse_path_round_trips_join_path() {
        let cases: &[&[&str]] = &[
            &["a", "b", "c"],
            &["only"],
            &[""],
            &["", ""],
            &["a/b", "c"],
            &["a\\b", "c"],
            &["a\\", "c"],
            &["a\\/b", "c"],
            &["/", "\\", "/\\/"],
            &["tab\there", "line\nbreak", "cr\rhere"],
            &[
                "bell\u{7}",
                "esc\u{1B}[31m",
                "c1\u{85}",
                "del\u{7F}",
                "nul\0",
            ],
            &["bidi\u{202E}x", "iso\u{2066}y\u{2069}"],
            &["日本/語", "😀 emoji", "Mail / Work"],
            &["literal \\n and \\t and \\u{41}", "x"],
        ];
        for case in cases {
            let original = names(case);
            let text = join_path(&original);
            assert_eq!(parse_path(&text).as_deref(), Ok(&original[..]), "{text}");
        }
    }

    #[test]
    fn parse_path_reads_what_list_prints() {
        assert_eq!(parse_path("a/b/c").unwrap(), names(&["a", "b", "c"]));
        assert_eq!(parse_path("a\\/b/c").unwrap(), names(&["a/b", "c"]));
        assert_eq!(parse_path("").unwrap(), names(&[""]));
        assert_eq!(parse_path("a/").unwrap(), names(&["a", ""]));
        // Hex digits in either case, and short forms.
        assert_eq!(
            parse_path("\\u{1b}\\u{1B}\\u{41}").unwrap(),
            names(&["\u{1B}\u{1B}A"])
        );
    }

    #[test]
    fn parse_path_rejects_malformed_escapes() {
        for bad in [
            "a\\",
            "a\\x",
            "a\\u",
            "a\\u41",
            "a\\u{",
            "a\\u{41",
            "a\\u{}",
            "a\\u{zz}",
            "a\\u{D800}",
            "a\\u{110000}",
            "a\\u{0000041}",
        ] {
            assert!(parse_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn times_are_formatted_in_utc() {
        assert_eq!(format_time(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_time(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(format_time(1_700_000_000), "2023-11-14 22:13:20 UTC");
        assert_eq!(format_time(-1), "1969-12-31 23:59:59 UTC");
        assert_eq!(format_time(4_102_444_799), "2099-12-31 23:59:59 UTC");
    }
}
