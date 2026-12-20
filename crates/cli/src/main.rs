//! `keedex`: a thin command-line shell over `vault`. It parses arguments and prints; every
//! decision about the data is the vault's.

mod out;
mod text;

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use vault::{
    Credentials, EntryId, EntrySummary, Error, FieldRef, Filter, KdfRequest, OpenOptions,
    PasswordPolicy, StandardField, TotpError, Vault,
};
use zeroize::Zeroizing;

use crate::out::{OutError, SecretOut};
use crate::text::{escape_text, format_time, join_path, neutralize, parse_path};

/// What a protected or hidden value is shown as. Fixed, so it tells nothing of the value, not
/// even its length.
const PLACEHOLDER: &str = "********";

/// The exit codes, listed in `--help`.
mod exit {
    pub const OTHER: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const CREDENTIALS: u8 = 3;
    pub const FILE: u8 = 4;
    pub const NOT_FOUND: u8 = 5;
    pub const AMBIGUOUS: u8 = 6;
}

const EXIT_CODES_HELP: &str = "\
Exit codes:
  0  success (also when the reader of the output closes the pipe early, as `| head -1` does,
     provided at least one complete line had been written before it did)
  1  any other failure, including an entry whose one-time password configuration is invalid,
     the system clock being set before 1970, and the reader of the output closing the pipe
     before a single line was delivered (as `| true` does; nothing is printed then)
  2  usage error (bad arguments or options, --no-password without --key-file, a malformed
     escape in an entry path, a KEEDEX_PASSWORD that is not valid UTF-8, text with a control
     character a database cannot store)
  3  wrong password or key file (any file is accepted as a key file, so one that is not the
     right one gives this too)
  4  the database or key file cannot be read, or the database is damaged, or asks for more than
     the safety limits allow (key derivation memory or time, decompressed size, group nesting),
     or asks for key derivation settings that cannot be used at all (Argon2 memory of 4 TiB or
     more, or more than 4294967295 passes)
  5  entry or field not found, or the entry has no one-time password
  6  the entry path matches several entries (their IDs are printed)

The password comes from the KEEDEX_PASSWORD environment variable when it is set (for
scripts), otherwise from a prompt. An empty KEEDEX_PASSWORD is an empty password, not a
missing one; a value that is not valid UTF-8 is an error. With --no-password the variable is
not read at all, so whatever it holds is ignored. There is deliberately no password option.";

#[derive(Parser)]
#[command(
    name = "keedex",
    version,
    about = "KeePass-compatible password manager",
    after_help = EXIT_CODES_HELP
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// How to open a database: shared by the commands that need one.
#[derive(Args)]
struct Open {
    /// Path of the .kdbx file.
    database: PathBuf,

    /// Key file of the database.
    #[arg(short, long)]
    key_file: Option<PathBuf>,

    /// The database has no password (key file only). Needs --key-file. KEEDEX_PASSWORD is
    /// not read.
    #[arg(long, requires = "key_file")]
    no_password: bool,

    /// Open the database even if its key derivation is over the safety limits (memory, lanes,
    /// work or rounds). What the file asks for is printed on standard error first. Without
    /// this a file over a limit is refused (exit code 4) before the password is tried. It does
    /// not help for settings that cannot be used at all, which are refused either way.
    #[arg(long)]
    allow_kdf: bool,
}

#[derive(Subcommand)]
enum Command {
    /// List the entries of a database (the recycle bin excluded): path, user name, URL and ID.
    ///
    /// One entry per line, four columns separated by tabs: the group path and title joined
    /// with `/`, the user name, the URL and, last, the entry's ID. A value that the database
    /// protects (a hidden title, user name or URL) is shown as ********, as `show` does, so an
    /// entry with a hidden title is named by its ID. Values come from the database, so they
    /// are escaped to be safe to print and unambiguous: a backslash is written `\\`, a tab
    /// `\t`, a line feed `\n`, a carriage return `\r`, and any other control character
    /// (including the escape character of terminal escape sequences) or invisible or
    /// text-direction character `\u{XXXX}`: the bidirectional marks and overrides (U+061C,
    /// U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069), zero-width characters (U+200B to
    /// U+200D, U+2060, U+FEFF), line and paragraph separators (U+2028, U+2029), the soft hyphen
    /// (U+00AD), the combining grapheme joiner (U+034F), the Mongolian vowel separator
    /// (U+180E), the invisible operators (U+2061 to U+2064), the deprecated format characters
    /// (U+206A to U+206F), the annotation marks (U+FFF9 to U+FFFB) and the tag characters
    /// (U+E0001, U+E0020 to U+E007F). In the path of groups and title, a `/` inside a name is
    /// written `\/`, so that the path can be split on `/`.
    List {
        #[command(flatten)]
        open: Open,
    },

    /// Show the fields of one entry; protected values are shown as ********.
    ///
    /// <ENTRY> is the entry's ID (as `show` prints it) or its path as `list` prints it: the
    /// group path and the title, joined with `/`, with the same escapes (`\/`, `\\`, `\t`,
    /// `\n`, `\r`, `\u{XXXX}`). A path that matches several entries prints their IDs and
    /// exits with code 6. An entry whose title is protected is never matched by a path: it can
    /// only be named by its ID (the last column of `list`). A path with a malformed escape is
    /// refused (exit code 2) before the database is opened.
    ///
    /// An argument that is the ID of an entry in the database is always taken as that ID, so an
    /// entry whose title looks like an ID must be named by its own ID. A path that begins with
    /// `-` needs `--` before it (`keedex show db.kdbx -- -odd/title`).
    ///
    /// With --reveal or --reveal-field, prints only that value and a line feed. When standard output is not a
    /// terminal (a pipe, a file) the value is written exactly as stored. On a terminal it is
    /// written as stored too, unless it holds control or invisible characters (those `list`
    /// escapes); then it is shown escaped, backslashes included, with a warning on standard
    /// error, and piping the output gives the exact bytes.
    Show {
        #[command(flatten)]
        open: Open,

        /// ID or path of the entry.
        entry: String,

        /// Print only this field. The five standard fields, by the names title, username,
        /// password, url and notes in any letter case, always mean the standard fields, even
        /// when the entry has a custom field of that name: a script that asks for `password`
        /// gets the password. Any other NAME is a custom field, by its exact (case-sensitive)
        /// name. Use --reveal-field for a custom field that is named like a standard one.
        #[arg(long, value_name = "NAME", conflicts_with = "reveal_field")]
        reveal: Option<String>,

        /// Print only the custom field with exactly this name (case-sensitive), whatever the
        /// name: this is how to reach a custom field called `password` or `url`. The standard
        /// fields are not custom fields, so their exact names (Title, UserName, Password, URL,
        /// Notes) find nothing here (exit code 5); use --reveal for them. Cannot be combined
        /// with --reveal.
        #[arg(long, value_name = "NAME")]
        reveal_field: Option<String>,
    },

    /// Print the current one-time password of an entry and the seconds it stays valid.
    ///
    /// The code goes to standard output; the remaining seconds go to standard error, so that
    /// the output can be piped on.
    Totp {
        #[command(flatten)]
        open: Open,

        /// ID or path of the entry (see `show --help`).
        entry: String,
    },

    /// Generate random passwords. Needs no database.
    ///
    /// Without options: 20 characters from lower case, upper case, digits and symbols, each
    /// class at least once, look-alike characters (0 O o 1 l I |) left out.
    Generate(GenerateArgs),
}

#[derive(Args, Debug, Default, PartialEq, Eq)]
struct GenerateArgs {
    /// Length of each password.
    #[arg(long, value_name = "N")]
    length: Option<u32>,

    /// Do not use upper case letters.
    #[arg(long)]
    no_upper: bool,

    /// Do not use lower case letters.
    #[arg(long)]
    no_lower: bool,

    /// Do not use digits.
    #[arg(long)]
    no_digits: bool,

    /// Do not use symbols.
    #[arg(long)]
    no_symbols: bool,

    /// Leave out look-alike characters (0 O o 1 l I |). This is the default.
    #[arg(long, conflicts_with = "include_look_alikes")]
    exclude_look_alikes: bool,

    /// Allow look-alike characters.
    #[arg(long)]
    include_look_alikes: bool,

    /// Never use these characters.
    #[arg(long, value_name = "CHARS", default_value = "")]
    exclude: String,

    /// Do not insist on every enabled class appearing at least once.
    #[arg(long)]
    no_require_each_class: bool,

    /// How many passwords to print, one per line.
    #[arg(long, value_name = "N", default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=10_000))]
    count: u32,

    /// Also print the estimated strength in bits, on standard error.
    #[arg(long)]
    entropy: bool,
}

/// A failure: what to print on standard error and the exit code.
#[derive(Debug, PartialEq, Eq)]
struct Failure {
    code: u8,
    message: String,
}

impl Failure {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Exit without a message: the reader of the output went away after it had taken some of
    /// it, which is no failure.
    fn quiet() -> Self {
        Self::new(0, "")
    }

    /// Exit with this code and no message (the reader went away before taking anything).
    fn silent(code: u8) -> Self {
        Self::new(code, "")
    }
}

impl From<Error> for Failure {
    /// The vault's errors hold no secret text, so their messages are safe to print.
    fn from(error: Error) -> Self {
        let code = match &error {
            Error::NoCredentials | Error::WrongCredentials => exit::CREDENTIALS,
            // A key file that cannot be used as one is a bad file, not a wrong one.
            Error::KeyFile(_) => exit::FILE,
            // Refused before the password was looked at: a file that is not safe to open as it is
            // (a crafted file, or one with settings above the limits), not a wrong password.
            Error::Io { .. }
            | Error::InvalidFile(_)
            | Error::KdfTooExpensive { .. }
            | Error::UnsupportedKdf { .. }
            | Error::TooLarge { .. }
            | Error::TooDeeplyNested { .. } => exit::FILE,
            Error::EntryNotFound(_)
            | Error::GroupNotFound(_)
            | Error::FieldNotFound
            | Error::HistoryNotFound { .. } => exit::NOT_FOUND,
            // Saving: a changed file, an existing file, a failed verification and the like are
            // "any other failure"; a command that saves can give them codes of their own.
            Error::FileChanged
            | Error::FileExists
            | Error::Busy
            | Error::ForeignPreparedSave
            | Error::NoPath
            | Error::SaveVerification { .. }
            | Error::SaveMismatch { .. } => exit::OTHER,
            // A text the file cannot hold is bad input, like a malformed argument.
            Error::InvalidText { .. } => exit::USAGE,
            // Everything else, among it the requests the vault refuses when editing (this CLI
            // has no editing commands yet).
            _ => exit::OTHER,
        };
        let mut message = error.to_string();
        if matches!(error, Error::KdfTooExpensive { .. }) {
            message.push_str("; run again with --allow-kdf to open it anyway");
        }
        if matches!(error, Error::FileChanged) {
            message.push_str(
                "; nothing was written. The file changed on disk since it was read: open it \
                 again to see the changes that were made to it",
            );
        }
        if matches!(error, Error::Busy) {
            message.push_str("; nothing was written. Try again in a moment");
        }
        Failure::new(code, message)
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        // Help and version exit with 0, a usage error with 2.
        Err(error) => error.exit(),
    };
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            if !failure.message.is_empty() {
                report(&failure.message);
            }
            ExitCode::from(failure.code)
        }
    }
}

/// Print an error message on standard error. A message can hold text from a crafted file (an
/// XML parser's message, a path), so every line goes through [`neutralize`] first.
fn report(message: &str) {
    note(&report_text(message));
}

/// The text [`report`] writes: `keedex: ` and the message, each line neutralised, then a line
/// feed. The lines are split on line feeds only, so a lone carriage return is neutralised too.
fn report_text(message: &str) -> String {
    let mut text = String::from("keedex: ");
    for (index, line) in message.split('\n').enumerate() {
        if index > 0 {
            text.push('\n');
        }
        text.push_str(&neutralize(line));
    }
    text.push('\n');
    text
}

/// Write to standard error, ignoring a failure to do so (there is nowhere left to report it).
fn note(text: &str) {
    let _ = io::stderr().write_all(text.as_bytes());
}

fn run(cli: Cli) -> Result<(), Failure> {
    match cli.command {
        Command::List { open } => {
            let vault = open_vault(&open)?;
            let mut out = SecretOut::open().map_err(out_failure)?;
            for entry in vault.entries(Filter::All) {
                out.text(&list_line(&entry)).map_err(out_failure)?;
            }
            out.finish().map_err(out_failure)
        }
        Command::Show {
            open,
            entry,
            reveal,
            reveal_field,
        } => {
            // The argument's syntax is checked before the database is opened, so a malformed
            // escape costs no prompt and no key derivation.
            let names = parse_entry_spec(&entry)?;
            let vault = open_vault(&open)?;
            let id = resolve_entry(&vault, &entry, &names)?;
            match reveal_target(reveal.as_deref(), reveal_field.as_deref()) {
                Some(field) => reveal_field_value(&vault, id, &field),
                None => show_entry(&vault, id),
            }
        }
        Command::Totp { open, entry } => {
            let names = parse_entry_spec(&entry)?;
            let vault = open_vault(&open)?;
            let id = resolve_entry(&vault, &entry, &names)?;
            let code = vault.totp(id).map_err(totp_failure)?.ok_or_else(|| {
                Failure::new(
                    exit::NOT_FOUND,
                    "this entry has no one-time password configured",
                )
            })?;
            let mut out = SecretOut::open().map_err(out_failure)?;
            out.secret_line(code.code()).map_err(out_failure)?;
            out.finish().map_err(out_failure)?;
            note(&format!(
                "valid for {} more second{} (period {} s)\n",
                code.seconds_remaining(),
                if code.seconds_remaining() == 1 {
                    ""
                } else {
                    "s"
                },
                code.period()
            ));
            Ok(())
        }
        Command::Generate(args) => generate(&args),
    }
}

/// The failure for a one-time password that cannot be produced. A clock before 1970 is not
/// something wrong with the entry, and says so.
fn totp_failure(error: Error) -> Failure {
    match error {
        Error::Totp(TotpError::ClockBeforeEpoch) => Failure::new(
            exit::OTHER,
            "the system clock is set before 1970, so no one-time password can be computed",
        ),
        Error::Totp(reason) => Failure::new(
            exit::OTHER,
            format!("the one-time password configuration of this entry cannot be used: {reason}"),
        ),
        other => other.into(),
    }
}

/// A failure to write the output. A reader that closed the pipe after taking at least one
/// complete line is not an error; one that closed it before taking anything is a failure with
/// no message (the usual `| true`, or a reader that died before it started).
fn out_failure(error: OutError) -> Failure {
    if error.error.kind() == io::ErrorKind::BrokenPipe {
        return if error.delivered_lines > 0 {
            Failure::quiet()
        } else {
            Failure::silent(exit::OTHER)
        };
    }
    Failure::new(
        exit::OTHER,
        format!("cannot write the output: {}", error.error),
    )
}

// ---- opening ------------------------------------------------------------------------------

fn open_vault(open: &Open) -> Result<Vault, Failure> {
    // Everything that can be checked without the password comes first, so that a mistyped path
    // is reported before the user is asked for a password.
    check_readable(&open.database)?;
    let options = if open.allow_kdf {
        let request = vault::kdf_request_of_file(&open.database)?;
        note(&format!("note: this database asks for {request}\n"));
        if !request.is_runnable() {
            // No flag helps: say so now, not after the prompt.
            return Err(Error::UnsupportedKdf { request }.into());
        }
        open_options(true, &request)
    } else {
        OpenOptions::default()
    };
    let key_file = match &open.key_file {
        Some(path) => Some(read_key_file(path)?),
        None => None,
    };
    // With `--no-password` the variable is not even read, so a value that is not UTF-8 is
    // ignored too.
    let password = if open.no_password {
        None
    } else {
        password_from_env()?
    };
    let credentials = credentials(key_file, open.no_password, password)?;
    Ok(Vault::open_with(&open.database, &credentials, &options)?)
}

/// The options to open a database with: the defaults, and with `allow_kdf` the key derivation
/// limits raised just enough for what the file asks for (never lowered). Nothing else is
/// raised.
fn open_options(allow_kdf: bool, request: &KdfRequest) -> OpenOptions {
    if allow_kdf {
        OpenOptions::default().allowing_kdf(request)
    } else {
        OpenOptions::default()
    }
}

/// The database file exists and can be read.
fn check_readable(path: &Path) -> Result<(), Failure> {
    let fail =
        |e: io::Error| Failure::new(exit::FILE, format!("cannot access {}: {e}", path.display()));
    let file = std::fs::File::open(path).map_err(fail)?;
    if file.metadata().map_err(fail)?.is_dir() {
        return Err(fail(io::Error::other("is a directory")));
    }
    Ok(())
}

/// The bytes of a key file, read straight into a buffer that is wiped when dropped. The buffer
/// is sized from the file's length first, so reading does not grow it: a grown buffer would
/// leave the old, unwiped allocation behind. (A file that is not a regular file, or that grows
/// while it is read, can still make it grow.)
fn read_key_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, Failure> {
    use std::io::Read;
    let fail =
        |e: io::Error| Failure::new(exit::FILE, format!("cannot read {}: {e}", path.display()));
    let mut file = std::fs::File::open(path).map_err(fail)?;
    let length = file.metadata().map_err(fail)?.len();
    let capacity = usize::try_from(length).unwrap_or(0).saturating_add(1);
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.read_to_end(&mut bytes).map_err(fail)?;
    Ok(bytes)
}

/// The value of `KEEDEX_PASSWORD`, if set, in a buffer that is wiped when dropped. A value that
/// is not UTF-8 is an error and does not quietly turn into a prompt.
fn password_from_env() -> Result<Option<Zeroizing<String>>, Failure> {
    match std::env::var("KEEDEX_PASSWORD") {
        Ok(password) => Ok(Some(Zeroizing::new(password))),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(Failure::new(
            exit::USAGE,
            "KEEDEX_PASSWORD is not valid UTF-8",
        )),
    }
}

/// The password comes from `KEEDEX_PASSWORD` (`env`) when set (for scripts), otherwise from a
/// prompt; an empty value is an empty password. With `no_password` neither is used. There is no
/// password argument: it would show in process lists and shell history. The password stays in
/// a wiped buffer until it is moved into the `Credentials`, which wipe it in turn.
fn credentials(
    key_file: Option<Zeroizing<Vec<u8>>>,
    no_password: bool,
    env: Option<Zeroizing<String>>,
) -> Result<Credentials, Failure> {
    let mut credentials = Credentials::default();
    if !no_password {
        let mut password = match env {
            Some(password) => password,
            None => Zeroizing::new(rpassword::prompt_password("Password: ").map_err(|e| {
                Failure::new(exit::OTHER, format!("cannot read the password: {e}"))
            })?),
        };
        credentials = credentials.with_password(std::mem::take(&mut *password));
    }
    if let Some(mut data) = key_file {
        credentials = credentials.with_key_file(std::mem::take(&mut *data));
    }
    Ok(credentials)
}

// ---- entries ------------------------------------------------------------------------------

/// The path an `<entry>` argument spells, or the usage failure when its escapes are malformed.
/// An ID has no backslash, so it is a valid path too: this can run before the database is
/// opened, and [`resolve_entry`] still lets an ID win after it.
fn parse_entry_spec(spec: &str) -> Result<Vec<String>, Failure> {
    // The argument is echoed as the user typed it, with only control and invisible characters
    // neutralised: doubled backslashes would show something else than what was typed.
    parse_path(spec).map_err(|e| {
        Failure::new(
            exit::USAGE,
            format!(
                "`{}` is neither an entry ID nor a valid path: {e}",
                neutralize(spec)
            ),
        )
    })
}

/// The entry the user named: by ID when `spec` is one and an entry has it, otherwise by path
/// (`names`, from [`parse_entry_spec`]) among the entries `list` prints.
fn resolve_entry(vault: &Vault, spec: &str, names: &[String]) -> Result<EntryId, Failure> {
    if let Ok(id) = spec.parse::<EntryId>()
        && vault.entry(id).is_ok()
    {
        return Ok(id);
    }
    let typed = neutralize(spec);
    let entries = vault.entries(Filter::All);
    let matches = find_by_path(&entries, names);
    match matches.as_slice() {
        [] => Err(Failure::new(exit::NOT_FOUND, format!("no entry `{typed}`"))),
        [one] => Ok(one.id),
        many => {
            let mut message = format!(
                "`{typed}` matches {} entries; name one by its ID:",
                many.len()
            );
            for entry in many {
                message.push_str(&format!(
                    "\n  {}  {}  {}",
                    entry.id,
                    hidden_or(&entry.username, hidden(entry, StandardField::UserName)),
                    hidden_or(&entry.url, hidden(entry, StandardField::Url)),
                ));
            }
            Err(Failure::new(exit::AMBIGUOUS, message))
        }
    }
}

/// Whether the database protects this standard field of the entry.
fn hidden(entry: &EntrySummary, field: StandardField) -> bool {
    entry.hidden.contains(&field)
}

/// A value of the database made safe to print, or the placeholder when it is protected.
fn hidden_or(value: &str, is_hidden: bool) -> String {
    if is_hidden {
        PLACEHOLDER.to_string()
    } else {
        escape_text(value)
    }
}

/// One line of `list`: the path, the user name, the URL and the ID, separated by tabs. Hidden
/// values are the placeholder (as in `show`), so the entry with a hidden title still has a name
/// in the last column.
fn list_line(entry: &EntrySummary) -> String {
    format!(
        "{}\t{}\t{}\t{}\n",
        path_text(
            &entry.group_path,
            &entry.title,
            hidden(entry, StandardField::Title)
        ),
        hidden_or(&entry.username, hidden(entry, StandardField::UserName)),
        hidden_or(&entry.url, hidden(entry, StandardField::Url)),
        entry.id
    )
}

/// The entries whose group path and title are `names`. An entry whose title is protected has
/// a blank title in the summary and is never matched: it can only be named by its ID.
fn find_by_path<'a>(entries: &'a [EntrySummary], names: &[String]) -> Vec<&'a EntrySummary> {
    entries
        .iter()
        .filter(|entry| {
            let (title, groups) = match names.split_last() {
                Some(split) => split,
                None => return false,
            };
            !entry.hidden.contains(&StandardField::Title)
                && entry.title == *title
                && entry.group_path == groups
        })
        .collect()
}

/// The standard field a `--reveal` argument names, in any case.
fn standard_alias(name: &str) -> Option<FieldRef> {
    match name.to_ascii_lowercase().as_str() {
        "password" => Some(FieldRef::Password),
        "username" => Some(FieldRef::UserName),
        "url" => Some(FieldRef::Url),
        "notes" => Some(FieldRef::Notes),
        "title" => Some(FieldRef::Title),
        _ => None,
    }
}

/// The field `--reveal` or `--reveal-field` (they exclude each other) asks for.
///
/// `--reveal NAME`: the five aliases, in any letter case, are always the standard fields, so a
/// custom field called `password` in an imported database can never stand in for the real one;
/// any other NAME is a custom field by its exact name. `--reveal-field NAME` is always a
/// custom field by its exact name (the vault treats the exact standard names as not custom, so
/// they are not found there).
fn reveal_target(reveal: Option<&str>, reveal_field: Option<&str>) -> Option<FieldRef> {
    match (reveal, reveal_field) {
        (_, Some(name)) => Some(FieldRef::Custom(name.to_string())),
        (Some(name), None) => {
            Some(standard_alias(name).unwrap_or_else(|| FieldRef::Custom(name.to_string())))
        }
        (None, None) => None,
    }
}

fn reveal_field_value(vault: &Vault, id: EntryId, field: &FieldRef) -> Result<(), Failure> {
    let secret = vault.reveal(id, field).map_err(|e| match (e, field) {
        (Error::FieldNotFound, FieldRef::Custom(name)) => Failure::new(
            exit::NOT_FOUND,
            format!("the entry has no field `{}`", neutralize(name)),
        ),
        (other, _) => other.into(),
    })?;
    let mut out = SecretOut::open().map_err(out_failure)?;
    out.secret_line(secret.expose()).map_err(out_failure)?;
    out.finish().map_err(out_failure)
}

fn show_entry(vault: &Vault, id: EntryId) -> Result<(), Failure> {
    let view = vault.entry(id)?;
    let summary = &view.summary;
    let hidden = |field| summary.hidden.contains(&field);
    let shown = hidden_or;

    let mut lines = vec![
        format!(
            "Title:      {}",
            shown(&summary.title, hidden(StandardField::Title))
        ),
        format!("ID:         {}", summary.id),
        format!(
            "Path:       {}",
            path_text(
                &summary.group_path,
                &summary.title,
                hidden(StandardField::Title)
            )
        ),
        format!(
            "User name:  {}",
            shown(&summary.username, hidden(StandardField::UserName))
        ),
        format!("Password:   {PLACEHOLDER}"),
        format!(
            "URL:        {}",
            shown(&summary.url, hidden(StandardField::Url))
        ),
        format!("Notes:      {}", shown(&view.notes, view.notes_hidden)),
        format!(
            "Tags:       {}",
            summary
                .tags
                .iter()
                .map(|t| escape_text(t))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ];
    if !view.fields.is_empty() {
        lines.push("Fields:".to_string());
        for field in &view.fields {
            let value = match (&field.value, field.protected) {
                (Some(value), false) => escape_text(value),
                _ => PLACEHOLDER.to_string(),
            };
            lines.push(format!("  {}: {value}", escape_text(&field.name)));
        }
    }
    if !view.attachments.is_empty() {
        lines.push("Attachments:".to_string());
        for attachment in &view.attachments {
            lines.push(format!(
                "  {} ({} bytes)",
                escape_text(&attachment.name),
                attachment.size
            ));
        }
    }
    let time = |t: Option<i64>| t.map(format_time).unwrap_or_default();
    lines.push(format!("Created:    {}", time(view.times.created)));
    lines.push(format!("Modified:   {}", time(view.times.modified)));
    if view.times.expires.is_some() {
        lines.push(format!("Expires:    {}", time(view.times.expires)));
    }
    lines.push(format!(
        "TOTP:       {}",
        if summary.has_totp { "yes" } else { "no" }
    ));
    let versions = view.history.len();
    lines.push(format!(
        "History:    {versions} version{}",
        if versions == 1 { "" } else { "s" }
    ));

    let mut text = lines.join("\n");
    text.push('\n');
    let mut out = SecretOut::open().map_err(out_failure)?;
    out.text(&text).map_err(out_failure)?;
    out.finish().map_err(out_failure)
}

/// The path of an entry as `list` prints it; a protected title is shown as the placeholder, and
/// an entry in the root group has no leading slash.
fn path_text(group_path: &[String], title: &str, title_hidden: bool) -> String {
    let title = if title_hidden {
        PLACEHOLDER.to_string()
    } else {
        join_path(&[title.to_string()])
    };
    if group_path.is_empty() {
        title
    } else {
        format!("{}/{title}", join_path(group_path))
    }
}

// ---- generate -----------------------------------------------------------------------------

/// The vault's policy for the options: its defaults, with what the options switch off.
fn policy_from(args: &GenerateArgs) -> PasswordPolicy {
    let default = PasswordPolicy::default();
    PasswordPolicy {
        length: args
            .length
            .map_or(default.length, |n| usize::try_from(n).unwrap_or(usize::MAX)),
        lowercase: !args.no_lower,
        uppercase: !args.no_upper,
        digits: !args.no_digits,
        symbols: !args.no_symbols,
        exclude_look_alikes: if args.include_look_alikes {
            false
        } else {
            // `--exclude-look-alikes` states the default.
            default.exclude_look_alikes || args.exclude_look_alikes
        },
        exclude: args.exclude.clone(),
        require_each_class: default.require_each_class && !args.no_require_each_class,
    }
}

fn generate(args: &GenerateArgs) -> Result<(), Failure> {
    let policy = policy_from(args);
    let usage = |e: vault::GeneratorError| {
        let code = match e {
            vault::GeneratorError::Random => exit::OTHER,
            _ => exit::USAGE,
        };
        Failure::new(code, e.to_string())
    };
    let mut out = SecretOut::open().map_err(out_failure)?;
    for _ in 0..args.count {
        let password = vault::generate_password(&policy).map_err(usage)?;
        out.secret_line(password.expose()).map_err(out_failure)?;
    }
    out.finish().map_err(out_failure)?;
    if args.entropy {
        note(&format!(
            "estimated strength: {:.1} bits\n",
            vault::entropy_bits(&policy)
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault::{GroupId, Icon};

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("keedex").chain(args.iter().copied()))
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    fn summary(group_path: &[&str], title: &str, id: u128) -> EntrySummary {
        EntrySummary {
            id: EntryId::from_uuid(uuid_from(id)),
            group: GroupId::from_uuid(uuid_from(0)),
            group_path: names(group_path),
            title: title.to_string(),
            username: String::new(),
            url: String::new(),
            hidden: Vec::new(),
            tags: Vec::new(),
            icon: Icon::BuiltIn(0),
            has_totp: false,
            has_attachments: false,
            modified: None,
            expires: None,
        }
    }

    fn uuid_from(n: u128) -> uuid::Uuid {
        uuid::Uuid::from_u128(n)
    }

    // ---- entry paths ----

    #[test]
    fn a_path_finds_the_entry_it_was_printed_for() {
        let entries = vec![
            summary(&["Work/Mail", "a\\b"], "tab\there", 1),
            summary(&["Work"], "tab\there", 2),
            summary(&[], "root", 3),
        ];
        for entry in &entries {
            let mut path = entry.group_path.clone();
            path.push(entry.title.clone());
            let printed = join_path(&path);
            let parsed = parse_path(&printed).unwrap();
            let found = find_by_path(&entries, &parsed);
            assert_eq!(found.len(), 1, "{printed}");
            assert_eq!(found[0].id, entry.id);
        }
    }

    #[test]
    fn an_ambiguous_path_finds_all_candidates() {
        let entries = vec![
            summary(&["A"], "same", 1),
            summary(&["A"], "same", 2),
            summary(&["B"], "same", 3),
            summary(&["A", "same"], "x", 4),
        ];
        let found = find_by_path(&entries, &names(&["A", "same"]));
        let ids: Vec<_> = found.iter().map(|e| e.id).collect();
        assert_eq!(ids, [entries[0].id, entries[1].id]);
        assert!(find_by_path(&entries, &names(&["same"])).is_empty());
        assert!(find_by_path(&entries, &names(&["A", "nope"])).is_empty());
        assert!(find_by_path(&entries, &[]).is_empty());
    }

    #[test]
    fn a_protected_title_is_never_matched_by_a_path() {
        let mut hidden = summary(&["A"], "", 1);
        hidden.hidden = vec![StandardField::Title];
        let plain_empty = summary(&["A"], "", 2);
        let entries = vec![hidden, plain_empty];
        let found = find_by_path(&entries, &names(&["A", ""]));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, entries[1].id);
        assert!(find_by_path(&entries[..1], &names(&["A", ""])).is_empty());
    }

    #[test]
    fn reveal_aliases_map_to_standard_fields() {
        assert_eq!(standard_alias("password"), Some(FieldRef::Password));
        assert_eq!(standard_alias("Password"), Some(FieldRef::Password));
        assert_eq!(standard_alias("username"), Some(FieldRef::UserName));
        assert_eq!(standard_alias("URL"), Some(FieldRef::Url));
        assert_eq!(standard_alias("notes"), Some(FieldRef::Notes));
        assert_eq!(standard_alias("title"), Some(FieldRef::Title));
        assert_eq!(standard_alias("Recovery codes"), None);
        assert_eq!(standard_alias("otp"), None);
        assert_eq!(standard_alias("user name"), None);
    }

    #[test]
    fn reveal_names_the_standard_fields_first_and_reveal_field_never_does() {
        let custom = |name: &str| Some(FieldRef::Custom(name.to_string()));
        // `--reveal`: the five aliases, in any case, are the standard fields...
        for (name, field) in [
            ("password", FieldRef::Password),
            ("PASSWORD", FieldRef::Password),
            ("Url", FieldRef::Url),
            ("username", FieldRef::UserName),
            ("Notes", FieldRef::Notes),
            ("TITLE", FieldRef::Title),
        ] {
            assert_eq!(reveal_target(Some(name), None), Some(field), "{name}");
        }
        // ...and any other name is a custom field by its exact name.
        for name in [
            "Recovery codes",
            "otp",
            "user name",
            "passwords",
            " password",
            "",
        ] {
            assert_eq!(reveal_target(Some(name), None), custom(name), "{name:?}");
        }
        // `--reveal-field` is always custom, whatever the name.
        for name in ["password", "URL", "Password", "Account ID"] {
            assert_eq!(reveal_target(None, Some(name)), custom(name), "{name}");
        }
        assert_eq!(reveal_target(None, None), None);
    }

    #[test]
    fn reveal_and_reveal_field_conflict() {
        let error = parse(&["show", "db", "e", "--reveal", "a", "--reveal-field", "b"])
            .err()
            .unwrap();
        assert_eq!(error.exit_code(), 2);
        assert!(parse(&["show", "db", "e", "--reveal-field", "b"]).is_ok());
        let Command::Show { reveal_field, .. } =
            parse(&["show", "db", "e", "--reveal-field", "password"])
                .unwrap()
                .command
        else {
            panic!("not show")
        };
        assert_eq!(reveal_field.as_deref(), Some("password"));
    }

    #[test]
    fn list_has_four_columns_and_the_id_last() {
        let mut entry = summary(&["A", "B/C"], "title", 7);
        entry.username = "u\tser".into();
        entry.url = "https://x".into();
        assert_eq!(
            list_line(&entry),
            format!("A/B\\/C/title\tu\\tser\thttps://x\t{}\n", entry.id)
        );
        // Hidden values are the placeholder, never an empty column; the ID is still last.
        let mut entry = summary(&["Grp"], "secret", 8);
        entry.username = "secret-user".into();
        entry.url = "secret-url".into();
        entry.hidden = vec![
            StandardField::Title,
            StandardField::UserName,
            StandardField::Url,
        ];
        let line = list_line(&entry);
        assert_eq!(
            line,
            format!("Grp/********\t********\t********\t{}\n", entry.id)
        );
        assert!(!line.contains("secret"));
        let columns: Vec<_> = line.trim_end().split('\t').collect();
        assert_eq!(columns.len(), 4);
        assert_eq!(columns[3].parse::<EntryId>().unwrap(), entry.id);
        // A hidden title in the root has no leading slash.
        let mut root = summary(&[], "", 9);
        root.hidden = vec![StandardField::Title];
        assert!(list_line(&root).starts_with("********\t\t\t"));
    }

    #[test]
    fn the_path_line_has_no_leading_slash_in_the_root() {
        assert_eq!(path_text(&[], "root", false), "root");
        assert_eq!(path_text(&[], "", true), PLACEHOLDER);
        assert_eq!(path_text(&names(&["A", "B/C"]), "t", false), "A/B\\/C/t");
        assert_eq!(path_text(&names(&["A"]), "", true), "A/********");
        assert_eq!(path_text(&names(&["A"]), "t\tx", false), "A/t\\tx");
    }

    #[test]
    fn error_text_is_neutralised_line_by_line() {
        assert_eq!(report_text("plain"), "keedex: plain\n");
        assert_eq!(
            report_text("bad \u{1B}[31m\u{202E}\u{200B} thing\r\nsecond\tline\\"),
            "keedex: bad \\u{1B}[31m\\u{202E}\\u{200B} thing\\r\nsecond\\tline\\\n"
        );
        // Backslashes are kept as they are, not doubled.
        assert_eq!(report_text("no entry `a\\b`"), "keedex: no entry `a\\b`\n");
        assert!(
            !report_text("x\u{1B}y\nz\u{7}")
                .chars()
                .any(|c| c.is_control() && c != '\n')
        );
    }

    // ---- arguments ----

    #[test]
    fn list_arguments() {
        let cli = parse(&["list", "db.kdbx", "-k", "key", "--no-password"]).unwrap();
        let Command::List { open } = cli.command else {
            panic!("not list")
        };
        assert_eq!(open.database, PathBuf::from("db.kdbx"));
        assert_eq!(open.key_file, Some(PathBuf::from("key")));
        assert!(open.no_password);
    }

    #[test]
    fn show_arguments() {
        let cli = parse(&["show", "db.kdbx", "Group/Title"]).unwrap();
        let Command::Show {
            open,
            entry,
            reveal,
            reveal_field,
        } = cli.command
        else {
            panic!("not show")
        };
        assert_eq!(open.database, PathBuf::from("db.kdbx"));
        assert_eq!(
            (entry.as_str(), reveal, reveal_field),
            ("Group/Title", None, None)
        );
        assert!(!open.no_password && open.key_file.is_none() && !open.allow_kdf);

        let cli = parse(&[
            "show",
            "db.kdbx",
            "Title",
            "--reveal",
            "password",
            "--key-file",
            "k",
            "--no-password",
        ])
        .unwrap();
        let Command::Show { open, reveal, .. } = cli.command else {
            panic!("not show")
        };
        assert_eq!(reveal.as_deref(), Some("password"));
        assert!(open.no_password);
        assert_eq!(open.key_file, Some(PathBuf::from("k")));
    }

    #[test]
    fn no_password_needs_a_key_file() {
        let error = parse(&["list", "db.kdbx", "--no-password"]).err().unwrap();
        assert_eq!(error.exit_code(), 2);
        assert!(parse(&["list", "db.kdbx", "--no-password", "-k", "key"]).is_ok());
    }

    #[test]
    fn totp_arguments() {
        let cli = parse(&["totp", "db.kdbx", "Title", "-k", "k"]).unwrap();
        let Command::Totp { open, entry } = cli.command else {
            panic!("not totp")
        };
        assert_eq!(entry, "Title");
        assert_eq!(open.key_file, Some(PathBuf::from("k")));
    }

    #[test]
    fn generate_arguments() {
        let cli = parse(&["generate"]).unwrap();
        let Command::Generate(args) = cli.command else {
            panic!("not generate")
        };
        assert_eq!(args.count, 1);
        assert_eq!(args.length, None);

        let cli = parse(&[
            "generate",
            "--length",
            "32",
            "--no-upper",
            "--no-lower",
            "--no-digits",
            "--no-symbols",
            "--exclude-look-alikes",
            "--exclude",
            "xyz",
            "--no-require-each-class",
            "--count",
            "5",
            "--entropy",
        ])
        .unwrap();
        let Command::Generate(args) = cli.command else {
            panic!("not generate")
        };
        assert_eq!(args.length, Some(32));
        assert!(args.no_upper && args.no_lower && args.no_digits && args.no_symbols);
        assert!(args.exclude_look_alikes && !args.include_look_alikes);
        assert_eq!(args.exclude, "xyz");
        assert!(args.no_require_each_class && args.entropy);
        assert_eq!(args.count, 5);
    }

    #[test]
    fn bad_arguments_are_usage_errors() {
        for args in [
            &["show", "db.kdbx"][..],
            &["totp"],
            &["list"],
            &["generate", "--length", "x"],
            &["generate", "--length", "-1"],
            &["generate", "--count", "0"],
            &["generate", "--count", "10001"],
            &["generate", "--exclude-look-alikes", "--include-look-alikes"],
            &["generate", "--password", "x"],
            &["show", "db.kdbx", "e", "--password", "x"],
            &["nothing"],
            &[],
        ] {
            let error = parse(args).err().unwrap_or_else(|| panic!("{args:?}"));
            assert_eq!(error.exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn there_is_no_password_argument() {
        for command in ["list", "show", "totp"] {
            let mut cmd = <Cli as clap::CommandFactory>::command();
            let sub = cmd.find_subcommand_mut(command).unwrap();
            let help = sub.render_long_help().to_string();
            assert!(!help.contains("--password"), "{command}");
        }
    }

    #[test]
    fn help_describes_the_new_options_and_columns() {
        let mut cmd = <Cli as clap::CommandFactory>::command();
        let help_of = |cmd: &mut clap::Command, name: &str| {
            cmd.find_subcommand_mut(name)
                .unwrap()
                .render_long_help()
                .to_string()
        };
        let list = help_of(&mut cmd, "list");
        for part in [
            "four columns",
            "last, the entry's ID",
            "hidden title",
            "U+00AD",
            "U+E0020",
        ] {
            assert!(list.contains(part), "{part}\n{list}");
        }
        let show = help_of(&mut cmd, "show");
        for part in [
            "--reveal-field",
            "always mean the standard fields",
            "(Title, UserName, Password, URL",
        ] {
            assert!(show.contains(part), "{part}\n{show}");
        }
        for command in ["list", "show", "totp"] {
            let help = help_of(&mut cmd, command);
            assert!(help.contains("--allow-kdf"), "{command}");
        }
        let top = cmd.render_long_help().to_string();
        assert!(top.contains("at least one complete line"), "{top}");
    }

    #[test]
    fn help_documents_the_exit_codes() {
        let mut cmd = <Cli as clap::CommandFactory>::command();
        let help = cmd.render_long_help().to_string();
        for line in [
            "Exit codes:",
            "  3  wrong password",
            "  5  entry or field not found, or the entry has no one-time password",
            "  6  ",
            "KEEDEX_PASSWORD",
        ] {
            assert!(help.contains(line), "{line}");
        }
    }

    // ---- policy ----

    #[test]
    fn generate_defaults_are_the_vaults() {
        let Command::Generate(args) = parse(&["generate"]).unwrap().command else {
            panic!()
        };
        assert_eq!(policy_from(&args), PasswordPolicy::default());
        // `--exclude-look-alikes` states the default.
        let args = GenerateArgs {
            exclude_look_alikes: true,
            ..GenerateArgs::default()
        };
        assert_eq!(policy_from(&args), PasswordPolicy::default());
    }

    #[test]
    fn generate_options_map_onto_the_policy() {
        let args = GenerateArgs {
            length: Some(32),
            no_upper: true,
            no_digits: true,
            include_look_alikes: true,
            exclude: "ab".into(),
            no_require_each_class: true,
            ..GenerateArgs::default()
        };
        assert_eq!(
            policy_from(&args),
            PasswordPolicy {
                length: 32,
                lowercase: true,
                uppercase: false,
                digits: false,
                symbols: true,
                exclude_look_alikes: false,
                exclude: "ab".into(),
                require_each_class: false,
            }
        );
        let args = GenerateArgs {
            no_lower: true,
            no_symbols: true,
            ..GenerateArgs::default()
        };
        let policy = policy_from(&args);
        assert!(!policy.lowercase && !policy.symbols && policy.uppercase && policy.digits);
    }

    #[test]
    fn a_policy_the_vault_rejects_is_a_usage_error() {
        let args = GenerateArgs {
            no_upper: true,
            no_lower: true,
            no_digits: true,
            no_symbols: true,
            count: 1,
            ..GenerateArgs::default()
        };
        let failure = generate(&args).unwrap_err();
        assert_eq!(failure.code, exit::USAGE);
    }

    // ---- errors ----

    #[test]
    fn vault_errors_map_to_exit_codes() {
        let code = |e: Error| Failure::from(e).code;
        assert_eq!(code(Error::WrongCredentials), exit::CREDENTIALS);
        assert_eq!(code(Error::NoCredentials), exit::CREDENTIALS);
        assert_eq!(code(Error::InvalidFile("x".into())), exit::FILE);
        assert_eq!(
            code(Error::KeyFile(io::Error::other("not a key file"))),
            exit::FILE
        );
        assert_eq!(code(Error::FieldNotFound), exit::NOT_FOUND);
        assert_eq!(
            code(Error::EntryNotFound(EntryId::from_uuid(uuid_from(1)))),
            exit::NOT_FOUND
        );
        assert_eq!(code(Error::Save("x".into())), exit::OTHER);
        // Input the file cannot hold is a bad argument; the other editing refusals are failures.
        assert_eq!(
            code(Error::InvalidText {
                what: vault::TextInput::Notes
            }),
            exit::USAGE
        );
        assert_eq!(
            code(Error::InvalidMove(vault::MoveError::Root)),
            exit::OTHER
        );
        for error in [
            Error::FileChanged,
            Error::FileExists,
            Error::Busy,
            Error::ForeignPreparedSave,
            Error::NoPath,
            Error::SaveVerification {
                reason: Box::new(Error::TooLarge { limit: 1 << 30 }),
            },
            Error::SaveMismatch {
                what: "entries".into(),
                expected: 2,
                found: 1,
            },
        ] {
            assert_eq!(code(error), exit::OTHER);
        }
        let changed = Failure::from(Error::FileChanged);
        assert!(changed.message.starts_with("the file has changed on disk"));
        assert!(
            changed.message.contains("nothing was written"),
            "{}",
            changed.message
        );
        let busy = Failure::from(Error::Busy);
        assert!(
            busy.message
                .starts_with("another program is saving this database"),
            "{}",
            busy.message
        );
        assert!(
            busy.message.contains("nothing was written"),
            "{}",
            busy.message
        );
        assert!(
            !changed.message.contains("overwrite"),
            "the CLI has no overwrite: {}",
            changed.message
        );
        assert_eq!(
            code(Error::UnsupportedKdf {
                request: unrunnable()
            }),
            exit::FILE
        );
    }

    fn unrunnable() -> KdfRequest {
        KdfRequest::Argon2d {
            memory_bytes: 8 << 40,
            iterations: 2,
            parallelism: 2,
        }
    }

    #[test]
    fn an_unusable_key_derivation_is_a_clean_file_error() {
        let failure = Failure::from(Error::UnsupportedKdf {
            request: unrunnable(),
        });
        assert_eq!(failure.code, exit::FILE);
        assert_eq!(
            failure.message,
            "the key derivation settings of this database cannot be used: Argon2d with 8 TiB of \
             memory, 2 passes and 2 lanes"
        );
        assert!(!failure.message.contains("allow-kdf"));
    }

    #[test]
    fn allow_kdf_raises_the_key_derivation_limits_and_nothing_else() {
        let request = KdfRequest::Argon2id {
            memory_bytes: 3 << 30,
            iterations: 30,
            parallelism: 100,
        };
        // Without the flag the defaults, whatever the file asks for.
        assert_eq!(open_options(false, &request), OpenOptions::default());
        let allowed = open_options(true, &request);
        assert_eq!(allowed, OpenOptions::default().allowing_kdf(&request));
        assert_eq!(allowed.max_kdf_memory_bytes, 3 << 30);
        assert_eq!(allowed.max_kdf_parallelism, 100);
        assert_eq!(allowed.max_kdf_work, (3 << 20) * 30);
        let defaults = OpenOptions::default();
        assert_eq!(allowed.max_aes_rounds, defaults.max_aes_rounds);
        assert_eq!(
            allowed.max_decompressed_bytes,
            defaults.max_decompressed_bytes
        );
        assert_eq!(allowed.max_group_depth, defaults.max_group_depth);
        // A request that is within the limits changes nothing, and nothing is lowered.
        let small = KdfRequest::Aes { rounds: 10 };
        assert_eq!(open_options(true, &small), OpenOptions::default());
    }

    #[test]
    fn a_refusal_for_cost_ends_with_the_hint() {
        let failure = Failure::from(Error::KdfTooExpensive {
            request: KdfRequest::Aes {
                rounds: 600_000_000,
            },
            limit: vault::KdfLimit::AesRounds { max: 500_000_000 },
        });
        assert_eq!(failure.code, exit::FILE);
        assert!(
            failure
                .message
                .ends_with("run again with --allow-kdf to open it anyway"),
            "{}",
            failure.message
        );
        // The other refusals have no such flag.
        let failure = Failure::from(Error::TooLarge { limit: 1 << 30 });
        assert!(!failure.message.contains("allow-kdf"));
    }

    #[test]
    fn a_clock_before_1970_is_not_a_bad_entry() {
        let failure = totp_failure(Error::Totp(TotpError::ClockBeforeEpoch));
        assert_eq!(failure.code, exit::OTHER);
        assert!(
            failure
                .message
                .contains("the system clock is set before 1970")
        );
        assert!(!failure.message.contains("configuration"));
        let failure = totp_failure(Error::Totp(TotpError::InvalidBase32));
        assert!(
            failure
                .message
                .contains("configuration of this entry cannot be used")
        );
    }

    #[test]
    fn a_closed_pipe_is_quiet_only_after_a_line_was_delivered() {
        let pipe = |delivered_lines| {
            out_failure(OutError {
                error: io::ErrorKind::BrokenPipe.into(),
                delivered_lines,
            })
        };
        assert_eq!(pipe(1), Failure::quiet());
        assert_eq!(pipe(1000), Failure::quiet());
        assert_eq!(pipe(0), Failure::silent(exit::OTHER));
        let other = out_failure(OutError {
            error: io::Error::other("disk full"),
            delivered_lines: 5,
        });
        assert_eq!(other.code, exit::OTHER);
        assert!(other.message.contains("disk full"));
    }

    // ---- credentials ----

    fn zeroizing(text: &str) -> Option<Zeroizing<String>> {
        Some(Zeroizing::new(text.to_string()))
    }

    #[test]
    fn credentials_hold_what_was_given_and_nothing_with_no_password() {
        let key = || Some(Zeroizing::new(b"key bytes".to_vec()));
        let both = credentials(key(), false, zeroizing("pw")).unwrap();
        assert!(both.has_password() && both.has_key_file());
        // An empty value is a password, not a missing one.
        assert!(
            credentials(None, false, zeroizing(""))
                .unwrap()
                .has_password()
        );
        // `--no-password`: whatever the environment held is not used.
        let only_key = credentials(key(), true, zeroizing("ignored")).unwrap();
        assert!(!only_key.has_password() && only_key.has_key_file());
    }

    #[test]
    fn a_key_file_is_read_whole_into_a_buffer_sized_up_front() {
        let path = std::env::temp_dir().join(format!("keedex-keyfile-{}", std::process::id()));
        let content = vec![0xA5u8; 10_000];
        std::fs::write(&path, &content).unwrap();
        let bytes = read_key_file(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(bytes.as_slice(), content.as_slice());
        assert_eq!(bytes.capacity(), content.len() + 1);
        let missing = read_key_file(&path).unwrap_err();
        assert_eq!(missing.code, exit::FILE);
    }

    #[test]
    fn entry_paths_are_checked_without_a_database() {
        assert_eq!(parse_entry_spec("A/b").unwrap(), names(&["A", "b"]));
        let id = "01234567-89ab-cdef-0123-456789abcdef";
        assert_eq!(parse_entry_spec(id).unwrap(), names(&[id]));
        let failure = parse_entry_spec("A/bad\\x\u{1b}").unwrap_err();
        assert_eq!(failure.code, exit::USAGE);
        assert!(
            failure.message.contains("`A/bad\\x\\u{1B}`"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn files_over_the_limits_are_unreadable_files() {
        let too_expensive = Error::KdfTooExpensive {
            request: vault::KdfRequest::Argon2id {
                memory_bytes: 2 << 30,
                iterations: 3,
                parallelism: 4,
            },
            limit: vault::KdfLimit::Argon2Memory { max_bytes: 1 << 30 },
        };
        let failure = Failure::from(too_expensive);
        assert_eq!(failure.code, exit::FILE);
        assert_eq!(
            failure.message,
            "the key derivation of this database (Argon2id with 2 GiB of memory, 3 passes and \
             4 lanes) is over the memory limit of 1 GiB; run again with --allow-kdf to open it \
             anyway"
        );

        let failure = Failure::from(Error::TooLarge { limit: 1 << 30 });
        assert_eq!(failure.code, exit::FILE);
        assert_eq!(
            failure.message,
            "the database holds more than 1 GiB of data once decompressed"
        );

        let failure = Failure::from(Error::TooDeeplyNested { limit: 128 });
        assert_eq!(failure.code, exit::FILE);
        assert_eq!(
            failure.message,
            "groups are nested more than 128 levels deep"
        );
    }
}
