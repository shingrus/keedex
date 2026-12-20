//! `keedex`: a thin command-line shell over `vault`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use vault::{Credentials, Filter, Vault};

#[derive(Parser)]
#[command(
    name = "keedex",
    version,
    about = "KeePass-compatible password manager"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List the entries of a database (the recycle bin excluded): group path, title, user
    /// name and URL.
    ///
    /// One entry per line, three columns separated by tabs (group path and title, user name,
    /// URL). Values come from the database,
    /// so they are escaped to be safe to print and unambiguous: a backslash is written `\\`,
    /// a tab `\t`, a line feed `\n`, a carriage return `\r`, any other control character
    /// (including the escape character of terminal escape sequences) or text-direction
    /// override `\u{XXXX}`. In the path of groups and title, a `/` inside a name is written
    /// `\/`, so that the path can be split on `/`.
    List {
        /// Path of the .kdbx file.
        database: PathBuf,

        /// Key file of the database.
        #[arg(short, long)]
        key_file: Option<PathBuf>,

        /// The database has no password (key file only).
        #[arg(long)]
        no_password: bool,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("keedex: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::List {
            database,
            key_file,
            no_password,
        } => {
            let credentials = credentials(key_file, no_password)?;
            let vault = Vault::open(&database, &credentials).map_err(|e| e.to_string())?;
            for entry in vault.entries(Filter::All) {
                let mut path = entry.group_path;
                path.push(entry.title);
                println!(
                    "{}\t{}\t{}",
                    join_path(&path),
                    escape_text(&entry.username),
                    escape_text(&entry.url)
                );
            }
            Ok(())
        }
    }
}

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
fn escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control()
                || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}') =>
            {
                out.push_str(&format!("\\u{{{:X}}}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out
}

/// Join the names of a path with `/`, each one escaped with [`escape_text`]; a `/` inside a name
/// is then written `\/`. The result is safe to print and can be split again without guessing:
/// every `/` that is not preceded by an odd number of backslashes separates two names.
fn join_path(names: &[String]) -> String {
    let escaped: Vec<String> = names
        .iter()
        .map(|name| escape_text(name).replace('/', "\\/"))
        .collect();
    escaped.join("/")
}

/// The password comes from `KEEDEX_PASSWORD` when set (for scripts), otherwise from a prompt.
fn credentials(key_file: Option<PathBuf>, no_password: bool) -> Result<Credentials, String> {
    let mut credentials = Credentials::default();
    if !no_password {
        let password = match std::env::var("KEEDEX_PASSWORD") {
            Ok(password) => password,
            Err(_) => rpassword::prompt_password("Password: ").map_err(|e| e.to_string())?,
        };
        credentials = credentials.with_password(password);
    }
    if let Some(path) = key_file {
        let data =
            std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        credentials = credentials.with_key_file(data);
    }
    Ok(credentials)
}

#[cfg(test)]
mod tests {
    use super::{escape_text, join_path};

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
}
