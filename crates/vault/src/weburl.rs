//! Which addresses of an entry a shell may hand to the system to open.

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_web_address_is_opened() {
        assert!(is_web_url("https://example.com/login"));
        assert!(is_web_url(" HTTP://example.com "));
        assert!(!is_web_url("tel:123"));
        assert!(!is_web_url("shortcuts://run-shortcut?name=x"));
        assert!(!is_web_url("example.com"));
        assert!(!is_web_url("https:///"));
        assert!(!is_web_url("https://exa\u{200B}mple.com"));
    }
}
