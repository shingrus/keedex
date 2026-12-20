//! `keedex`: a thin command-line shell over `vault`. It parses arguments and prints; every
//! decision about the data is the vault's.

mod out;
mod text;

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use vault::{
    Credentials, EntryId, EntrySummary, Error, FieldRef, Filter, PasswordPolicy, StandardField,
    Vault,
};

use crate::out::SecretOut;
use crate::text::{escape_text, format_time, join_path, parse_path};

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
  0  success
  1  any other failure
  2  usage error (bad arguments or options)
  3  wrong password or key file
  4  the database or key file cannot be read, is damaged, or asks for more than the safety
     limits allow (key derivation memory or time, decompressed size, group nesting)
  5  entry, field or one-time password not found
  6  the entry path matches several entries (their IDs are printed)

The password comes from the KEEDEX_PASSWORD environment variable when it is set (for
scripts), otherwise from a prompt. There is deliberately no password option.";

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

    /// The database has no password (key file only).
    #[arg(long)]
    no_password: bool,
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
        #[command(flatten)]
        open: Open,
    },

    /// Show the fields of one entry; protected values are shown as ********.
    ///
    /// <ENTRY> is the entry's ID (as `show` prints it) or its path as `list` prints it: the
    /// group path and the title, joined with `/`, with the same escapes (`\/`, `\\`, `\t`,
    /// `\n`, `\r`, `\u{XXXX}`). A path that matches several entries prints their IDs and
    /// exits with code 6. An entry whose title is protected can only be named by its ID.
    ///
    /// With --reveal, prints only that value and a line feed. When standard output is a
    /// terminal the value is escaped like everything else the command prints; when it is not
    /// (a pipe, a file) the value is written exactly as stored.
    Show {
        #[command(flatten)]
        open: Open,

        /// ID or path of the entry.
        entry: String,

        /// Print only this field: password, username, url, notes, title, or the name of a
        /// custom field.
        #[arg(long, value_name = "FIELD")]
        reveal: Option<String>,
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
}

impl From<Error> for Failure {
    /// The vault's errors hold no secret text, so their messages are safe to print.
    fn from(error: Error) -> Self {
        let code = match &error {
            Error::NoCredentials | Error::WrongCredentials | Error::KeyFile(_) => exit::CREDENTIALS,
            // Refused before the password was looked at: a file that is not safe to open as it is
            // (a crafted file, or one with settings above the limits), not a wrong password.
            Error::Io { .. }
            | Error::InvalidFile(_)
            | Error::KdfTooExpensive { .. }
            | Error::TooLarge { .. }
            | Error::TooDeeplyNested { .. } => exit::FILE,
            Error::EntryNotFound(_)
            | Error::GroupNotFound(_)
            | Error::FieldNotFound
            | Error::HistoryNotFound { .. } => exit::NOT_FOUND,
            _ => exit::OTHER,
        };
        Failure::new(code, error.to_string())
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
            eprintln!("keedex: {}", failure.message);
            ExitCode::from(failure.code)
        }
    }
}

fn run(cli: Cli) -> Result<(), Failure> {
    match cli.command {
        Command::List { open } => {
            let vault = open_vault(&open)?;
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
        Command::Show {
            open,
            entry,
            reveal,
        } => {
            let vault = open_vault(&open)?;
            let id = resolve_entry(&vault, &entry)?;
            match reveal {
                Some(field) => reveal_field(&vault, id, &field),
                None => show_entry(&vault, id),
            }
        }
        Command::Totp { open, entry } => {
            let vault = open_vault(&open)?;
            let id = resolve_entry(&vault, &entry)?;
            let code = vault.totp(id)?.ok_or_else(|| {
                Failure::new(
                    exit::NOT_FOUND,
                    "this entry has no one-time password configured",
                )
            })?;
            let mut out = SecretOut::open().map_err(io_failure)?;
            out.secret_line(code.code()).map_err(io_failure)?;
            drop(out);
            eprintln!(
                "valid for {} more second{} (period {} s)",
                code.seconds_remaining(),
                if code.seconds_remaining() == 1 {
                    ""
                } else {
                    "s"
                },
                code.period()
            );
            Ok(())
        }
        Command::Generate(args) => generate(&args),
    }
}

fn io_failure(error: io::Error) -> Failure {
    Failure::new(exit::OTHER, format!("cannot write the output: {error}"))
}

// ---- opening ------------------------------------------------------------------------------

fn open_vault(open: &Open) -> Result<Vault, Failure> {
    let credentials = credentials(open.key_file.as_deref(), open.no_password)?;
    Ok(Vault::open(&open.database, &credentials)?)
}

/// The password comes from `KEEDEX_PASSWORD` when set (for scripts), otherwise from a prompt.
/// There is no password argument: it would show in process lists and shell history.
fn credentials(
    key_file: Option<&std::path::Path>,
    no_password: bool,
) -> Result<Credentials, Failure> {
    let mut credentials = Credentials::default();
    if !no_password {
        let password = match std::env::var("KEEDEX_PASSWORD") {
            Ok(password) => password,
            Err(_) => rpassword::prompt_password("Password: ")
                .map_err(|e| Failure::new(exit::OTHER, format!("cannot read the password: {e}")))?,
        };
        credentials = credentials.with_password(password);
    }
    if let Some(path) = key_file {
        let data = std::fs::read(path).map_err(|e| {
            Failure::new(exit::FILE, format!("cannot read {}: {e}", path.display()))
        })?;
        credentials = credentials.with_key_file(data);
    }
    Ok(credentials)
}

// ---- entries ------------------------------------------------------------------------------

/// The entry the user named: by ID when `spec` is one and an entry has it, otherwise by path
/// among the entries `list` prints.
fn resolve_entry(vault: &Vault, spec: &str) -> Result<EntryId, Failure> {
    if let Ok(id) = spec.parse::<EntryId>()
        && vault.entry(id).is_ok()
    {
        return Ok(id);
    }
    let names = parse_path(spec).map_err(|e| {
        Failure::new(
            exit::NOT_FOUND,
            format!(
                "`{}` is neither an entry ID nor a valid path: {e}",
                escape_text(spec)
            ),
        )
    })?;
    let entries = vault.entries(Filter::All);
    let matches = find_by_path(&entries, &names);
    match matches.as_slice() {
        [] => Err(Failure::new(
            exit::NOT_FOUND,
            format!("no entry `{}`", escape_text(spec)),
        )),
        [one] => Ok(one.id),
        many => {
            let mut message = format!(
                "`{}` matches {} entries; name one by its ID:",
                escape_text(spec),
                many.len()
            );
            for entry in many {
                message.push_str(&format!(
                    "\n  {}  {}\t{}",
                    entry.id,
                    escape_text(&entry.username),
                    escape_text(&entry.url)
                ));
            }
            Err(Failure::new(exit::AMBIGUOUS, message))
        }
    }
}

/// The entries whose group path and title are `names`.
fn find_by_path<'a>(entries: &'a [EntrySummary], names: &[String]) -> Vec<&'a EntrySummary> {
    entries
        .iter()
        .filter(|entry| {
            let (title, groups) = match names.split_last() {
                Some(split) => split,
                None => return false,
            };
            entry.title == *title && entry.group_path == groups
        })
        .collect()
}

/// The field a `--reveal` argument names.
fn field_by_name(name: &str) -> FieldRef {
    match name.to_ascii_lowercase().as_str() {
        "password" => FieldRef::Password,
        "username" => FieldRef::Standard(StandardField::UserName),
        "url" => FieldRef::Standard(StandardField::Url),
        "notes" => FieldRef::Standard(StandardField::Notes),
        "title" => FieldRef::Standard(StandardField::Title),
        _ => FieldRef::Custom(name.to_string()),
    }
}

fn reveal_field(vault: &Vault, id: EntryId, name: &str) -> Result<(), Failure> {
    let secret = vault
        .reveal(id, &field_by_name(name))
        .map_err(|e| match e {
            Error::FieldNotFound => Failure::new(
                exit::NOT_FOUND,
                format!("the entry has no field `{}`", escape_text(name)),
            ),
            other => other.into(),
        })?;
    let mut out = SecretOut::open().map_err(io_failure)?;
    out.secret_line(secret.expose()).map_err(io_failure)
}

fn show_entry(vault: &Vault, id: EntryId) -> Result<(), Failure> {
    let view = vault.entry(id)?;
    let summary = &view.summary;
    let hidden = |field| summary.hidden.contains(&field);
    let shown = |value: &str, is_hidden: bool| {
        if is_hidden {
            PLACEHOLDER.to_string()
        } else {
            escape_text(value)
        }
    };

    let mut path = summary.group_path.clone();
    path.push(summary.title.clone());
    let mut lines = vec![
        format!(
            "Title:      {}",
            shown(&summary.title, hidden(StandardField::Title))
        ),
        format!("ID:         {}", summary.id),
        format!(
            "Path:       {}",
            if hidden(StandardField::Title) {
                join_path(&summary.group_path) + "/" + PLACEHOLDER
            } else {
                join_path(&path)
            }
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
    lines.push(format!("History:    {} versions", view.history.len()));

    let mut text = lines.join("\n");
    text.push('\n');
    let mut out = SecretOut::open().map_err(io_failure)?;
    out.text(&text).map_err(io_failure)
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
    let mut out = SecretOut::open().map_err(io_failure)?;
    for _ in 0..args.count {
        let password = vault::generate_password(&policy).map_err(usage)?;
        out.secret_line(password.expose()).map_err(io_failure)?;
    }
    drop(out);
    if args.entropy {
        eprintln!(
            "estimated strength: {:.1} bits",
            vault::entropy_bits(&policy)
        );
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
    fn reveal_names_map_to_fields() {
        assert_eq!(field_by_name("password"), FieldRef::Password);
        assert_eq!(field_by_name("Password"), FieldRef::Password);
        assert_eq!(
            field_by_name("username"),
            FieldRef::Standard(StandardField::UserName)
        );
        assert_eq!(field_by_name("URL"), FieldRef::Standard(StandardField::Url));
        assert_eq!(
            field_by_name("notes"),
            FieldRef::Standard(StandardField::Notes)
        );
        assert_eq!(
            field_by_name("title"),
            FieldRef::Standard(StandardField::Title)
        );
        assert_eq!(
            field_by_name("Recovery codes"),
            FieldRef::Custom("Recovery codes".into())
        );
        assert_eq!(field_by_name("otp"), FieldRef::Custom("otp".into()));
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
        } = cli.command
        else {
            panic!("not show")
        };
        assert_eq!(open.database, PathBuf::from("db.kdbx"));
        assert_eq!((entry.as_str(), reveal), ("Group/Title", None));
        assert!(!open.no_password && open.key_file.is_none());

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
    fn help_documents_the_exit_codes() {
        let mut cmd = <Cli as clap::CommandFactory>::command();
        let help = cmd.render_long_help().to_string();
        for line in [
            "Exit codes:",
            "  3  wrong password",
            "  5  entry, field",
            "  6  ",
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
        assert_eq!(code(Error::FieldNotFound), exit::NOT_FOUND);
        assert_eq!(
            code(Error::EntryNotFound(EntryId::from_uuid(uuid_from(1)))),
            exit::NOT_FOUND
        );
        assert_eq!(code(Error::Save("x".into())), exit::OTHER);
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
             4 lanes) is over the memory limit of 1 GiB"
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
