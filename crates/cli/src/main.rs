//! `keedex`: a thin command-line shell over `vault`. It parses arguments and prints; every
//! decision about the data is the vault's.

mod matching;
mod out;
mod secrets;
mod sharing;
mod text;
mod writing;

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
    pub const FILE_CHANGED: u8 = 7;
    pub const BUSY: u8 = 8;
}

const EXIT_CODES_HELP: &str = "\
Exit codes:
  0  success (also when the reader of the output closes the pipe early, as `| head -1` does,
     provided at least one complete line had been written before it did)
  1  any other failure, including an entry whose one-time password configuration is invalid,
     the system clock being set before 1970, the reader of the output closing the pipe before a
     single line was delivered (as `| true` does; nothing is printed then), an entry with that
     title already in the group (`add`, `edit`, `mv`), a group that already exists (`mkdir`
     without -p), a declined confirmation, a failure to reach 1time.io (`share`), and output
     that could not be written after the change was saved or the secret uploaded (the message
     says so)
  2  usage error (bad arguments or options, --no-password without --key-file, a malformed
     escape or an empty name in a path, a KEEDEX_PASSWORD or other secret variable that is not
     valid UTF-8, a secret that is missing, differs between the two times it was typed or is
     longer than 65536 bytes on standard input, data left on standard input after the last
     secret, text with a control character a database cannot store, a field name that cannot
     be used, a one-time password value that cannot be used, an empty new master password, a
     key file that is not a regular file, is over 16 MiB or would overwrite the database,
     `rm` or `rmdir` of something that would be deleted for good without --permanent, a
     change that would put something into the recycle bin, `share` without --yes when
     standard input is not a terminal)
  3  wrong password or key file (any file is accepted as a key file, so one that is not the
     right one gives this too), also when the master key of the file on disk was changed by
     somebody else since it was read (a save cannot merge it; nothing was written)
  4  the database or key file cannot be read or written, or the database is damaged, or asks
     for more than the safety limits allow (key derivation memory or time, decompressed size,
     group nesting), or asks for key derivation settings that cannot be used at all (Argon2
     memory of 4 TiB or more, or more than 4294967295 passes)
  5  entry, group or field not found, or the entry has no one-time password
  6  the entry or group path matches several (their IDs are printed)
  7  the database file changed on disk again while it was being saved: nothing was written; run
     the command again (writing commands). A file that changed since it was read is merged
     first, and `keedex: merged N changes from the file on disk` is printed to standard error
  8  another program holds the lock on the database for longer than 30 seconds: nothing was
     written; try again later (writing commands)

The password comes from the KEEDEX_PASSWORD environment variable when it is set (for
scripts), otherwise from a prompt. An empty KEEDEX_PASSWORD is an empty password, not a
missing one; a value that is not valid UTF-8 is an error. With --no-password the variable is
not read at all, so whatever it holds is ignored. There is deliberately no password option.

The writing commands (add, edit, rm, rmdir, mkdir, mv, passwd) save the database when, and
only when, they changed it: the file is replaced atomically, and the file it replaces is kept
as `<name>.bak` (the first save after the database was opened; --no-backup turns that off). A
command that changes nothing says so and does not save.

Secrets of the writing commands are never arguments either. Each has its own environment
variable; when that is not set it is typed twice on the terminal (nothing is echoed), and when
standard input is not a terminal it is read as one line of standard input. The secrets are
asked for in this order, and a secret that has its variable set uses up no line: the lines of
standard input go, in order, to the secrets whose variable is not set:
  1. the password of the entry (`add`, `edit --password`): KEEDEX_ENTRY_PASSWORD
  2. each --protected-field, in the order given: KEEDEX_PROTECTED_FIELD_1, _2, ...
  3. the one-time password secret or otpauth:// URI (`add --totp`, `edit --totp`):
     KEEDEX_ENTRY_TOTP
  `passwd` reads the new master password (KEEDEX_NEW_PASSWORD) and `share --passphrase` the
  passphrase (KEEDEX_SHARE_PASSPHRASE) the same way. A value on standard input cannot hold a
  line break (set its variable for that). Nothing secret is printed unless --show is given.
When any secret was read from standard input, the input must end right after the last line
that was needed (the end of the file, not a terminal): more data is a usage error (exit code
2) and nothing is saved or sent. So a variable that is set by mistake cannot silently move the
lines to other fields: it leaves a line over, and that is refused. For example, with
KEEDEX_ENTRY_PASSWORD set, `add --protected-field PIN` takes exactly one line, for the PIN.

`share` sends one field of an entry to 1time.io, which is outside this computer; it asks for
confirmation first (see `share --help`).";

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

    /// Add an entry: `Group/Sub/Title`.
    ///
    /// <PATH> is the group path and the title, joined with `/` and written as `list` prints it
    /// (`\/` for a `/` inside a name). The groups must exist, unless --create-groups makes the
    /// missing ones. An entry in the top group is just its title. Prints the new entry's ID.
    ///
    /// A single `/` at the start of the path is the top group and is dropped (`/Mail` is
    /// `Mail`); an empty name anywhere else (`a//b`, a `/` at the end) is a usage error.
    /// Nothing can be added to the recycle bin or inside it (`rm` deletes).
    ///
    /// An entry with that title in that group already existing is refused (exit code 1, the
    /// existing entry's ID is printed) unless --allow-duplicate is given. When the title of
    /// the existing entry is protected it is shown as ******** and only its ID names it.
    ///
    /// The PASSWORD is never an argument. It is read from KEEDEX_ENTRY_PASSWORD when that is set
    /// (an empty value is an empty password), otherwise typed twice on the terminal, otherwise
    /// taken as the first line of standard input. --generate makes one with the vault's default
    /// password policy (20 characters, or the LENGTH given as `--generate=30`) and prints it
    /// only with --show (on a line of its own after the ID); --empty-password gives the entry
    /// none. With either, KEEDEX_ENTRY_PASSWORD is not read and no line is used.
    ///
    /// --protected-field NAME makes a custom field that the database protects like a password;
    /// its value is read like the password: KEEDEX_PROTECTED_FIELD_<N> for the Nth
    /// --protected-field given (1, 2, ...), otherwise typed twice, otherwise the next line of
    /// standard input. --totp reads the one-time password secret (a base32 secret or an
    /// otpauth:// URI) the same way from KEEDEX_ENTRY_TOTP. The lines of standard input come
    /// in this order: the password, the protected fields, the one-time password; a secret
    /// whose variable is set takes no line, and no line may be left over (see the end of
    /// `keedex --help`).
    ///
    /// --field NAME=VALUE makes a custom field that is not protected, so the value is an
    /// argument that anybody on the machine can read; use --protected-field for anything
    /// secret.
    Add(writing::AddArgs),

    /// Change an entry: its title, user name, URL, notes, tags, custom fields, password,
    /// one-time password or group.
    ///
    /// <ENTRY> is the entry's ID or path, as for `show`. Everything given is applied as one
    /// edit: one entry in the history of the entry, however many fields change. Prints
    /// `changed`, or `nothing changed` when every value given was the entry's own already (then
    /// the database is not saved). With no option at all there is nothing to do, which is a
    /// usage error.
    ///
    /// --tag (repeatable) replaces the whole list of tags; --no-tags empties it. --field
    /// NAME=VALUE sets a custom field that is not protected (the value is an argument that
    /// anybody on the machine can read), --protected-field NAME sets one that is protected and
    /// reads its value as `add --help` describes, --remove-field NAME removes a custom field.
    /// A field of the same name that exists is replaced and keeps its place. --field does not
    /// change a field that is protected now (it would unprotect it, with its value in the
    /// arguments): use --protected-field for that; --protected-field on a field that is not
    /// protected protects it, and says so.
    ///
    /// --password is a FLAG: it changes the password, and the new value is read like the
    /// password of `add` (KEEDEX_ENTRY_PASSWORD, else typed twice, else a line of standard
    /// input), never from an argument. --generate[=LENGTH] puts a generated password in its
    /// place and prints it only with --show. --totp sets the one-time password (read from
    /// KEEDEX_ENTRY_TOTP...), --no-totp removes it. --move-to GROUP moves the entry to another
    /// group, by path (`Work/Sub`; `/` is the top group) or ID, after the edit; the recycle
    /// bin is not a place to move to (`rm` deletes).
    ///
    /// Giving the entry a title that another entry of the group already has, or moving it to a
    /// group that has one with its title, is refused unless --allow-duplicate is given.
    Edit(writing::EditArgs),

    /// Delete an entry: move it to the recycle bin, or with --permanent delete it for good.
    ///
    /// <ENTRY> is named as for `show`; an entry that is in the recycle bin has no path and is
    /// named by its ID. Prints `moved to the recycle bin` or `deleted permanently`.
    ///
    /// Deleting for good is never a surprise: where it would happen without --permanent (the
    /// entry is in the recycle bin already, or the database has the recycle bin turned off) the
    /// command refuses (exit code 2) and says why, and --permanent does it. A permanent
    /// deletion is recorded in the database, so other clients that sync with it delete the
    /// entry too.
    Rm(writing::RmArgs),

    /// Delete a group with everything in it: move it to the recycle bin, or with --permanent
    /// delete it for good.
    ///
    /// <GROUP> is a path as `Work/Sub` (a `/` inside a name is written `\/`) or an ID; `/` is
    /// the top group, which cannot be deleted. Prints `moved to the recycle bin` or `deleted
    /// permanently`.
    ///
    /// Without --permanent the command refuses (exit code 2, and says why) wherever the
    /// deletion would be for good: the recycle bin is turned off, the group is the recycle bin
    /// or is inside it, or the recycle bin is inside the group (the bin cannot go into itself,
    /// so it would be deleted with the group and everything in it). --permanent does it.
    Rmdir(writing::RmdirArgs),

    /// Make a group: `Work/Sub`. Prints the group's ID.
    ///
    /// The group's parent must exist, and so must not the group itself, unless -p is given:
    /// then missing groups on the way are made too, and a group that exists is no error (and
    /// nothing is saved). A single `/` at the start of the path is the top group and is
    /// dropped (`/Work/X` is `Work/X`); an empty name anywhere else is a usage error. Nothing
    /// is made in the recycle bin.
    Mkdir(writing::MkdirArgs),

    /// Move an entry to another group. Prints `moved` and the group, or `nothing changed`
    /// when the entry was there already.
    ///
    /// <ENTRY> is named as for `show`, <GROUP> as for `rmdir`. Moving it to a group that has an
    /// entry with its title is refused unless --allow-duplicate is given (a protected title is
    /// shown as ********, and only the ID names the other entry). The recycle bin is not a
    /// place to move to: use `rm`.
    Mv(writing::MvArgs),

    /// Change the master password and/or the key file of a database.
    ///
    /// The current password and key file open the database first (KEEDEX_PASSWORD or a prompt,
    /// and -k). Then the new password is read: from KEEDEX_NEW_PASSWORD when that is set,
    /// otherwise typed twice on the terminal, otherwise taken as a line of standard input (the
    /// current password never comes from standard input). An empty new password is refused
    /// (exit code 2): --no-new-password is the way to have none, and it needs a key file.
    /// --keep-password keeps the current password, so that only the key file changes. The key
    /// file stays as it is unless --new-key-file PATH (an existing regular file of up to 16 MiB,
    /// whatever its content, and not the database, its backup or its lock file) or
    /// --remove-key-file (the database has to have been opened with one) says otherwise. What
    /// was done is told afterwards: the password changed, set or removed, the key file added,
    /// replaced or removed.
    ///
    /// The old password still opens older copies of the database: the backup `<name>.bak` that
    /// this save makes of the file it replaces, and the version history of any cloud or sync
    /// service that holds the file. A warning says where the backup is. --delete-backup removes
    /// it after the save; copies a service holds are out of reach and have to be deleted there.
    Passwd(writing::PasswdArgs),

    /// Send one field of an entry to 1time.io and print the one-time link.
    ///
    /// By default the password; --field NAME picks another: title, username, url or notes
    /// (the standard fields, in any letter case), or the exact name of a custom field.
    /// --custom-field NAME is always a custom field, even one that is named `password`.
    ///
    /// This sends the value, encrypted on this computer with a key that is only in the link,
    /// to a service outside it. So it asks "Send the password of 'Work/Mail' to 1time.io?
    /// [y/N]" first, on the terminal; --yes answers it. Without --yes and with standard input
    /// not a terminal it refuses (exit code 2) before anything is sent. The link goes to
    /// standard output (it opens the secret, so treat it like the secret), and what was shared
    /// (the entry's path and the field's name, never the value) and for how long goes to
    /// standard error.
    ///
    /// The link works for one view and one day unless --views (1 to 10) and --expires (`90s`,
    /// `30m`, `12h`, `7d`, or seconds; up to 30 days) say otherwise. --passphrase asks for a
    /// passphrase that the reader needs besides the link; it is read like the other secrets
    /// (KEEDEX_SHARE_PASSPHRASE, else typed twice, else a line of standard input) and has to
    /// reach the reader another way.
    ///
    /// The link is the only copy of its key. If the secret was uploaded but the link cannot be
    /// written to standard output (it was closed, as `| head -0` does), the command says so on
    /// standard error (never printing the link there) and exits with code 1.
    ///
    /// For testing only, KEEDEX_TEST_SHARE_URL (for example http://127.0.0.1:PORT) replaces the
    /// server; only a loopback host is accepted, so no secret can be sent anywhere else
    /// through it.
    Share(sharing::ShareArgs),

    /// List the entries that belong to a web page's address: title, user name, `exact` or
    /// `site`, and ID.
    ///
    /// `exact` is an entry whose URL (or `KP2A_URL` field) has the page's host, `site` one with
    /// another host of the same registrable domain (`login.github.com` and `github.com`); a
    /// look-alike domain matches neither. An `http` page gets exact matches only and no `https`
    /// entry, and the recycle bin is left out. Exact matches come first, one per line, columns separated by
    /// tabs and escaped as `list` escapes them. No match, also for an address that is not
    /// `http` or `https`, prints nothing and exits with code 0. No password is ever printed.
    Match(matching::MatchArgs),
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
            | Error::TooDeeplyNested { .. }
            // The file on disk, merged at a save, cannot be used.
            | Error::DiskFile { .. }
            | Error::NotTheSameDatabase => exit::FILE,
            // Somebody else changed the master key of the file: like a wrong password.
            Error::DiskKeyChanged => exit::CREDENTIALS,
            Error::EntryNotFound(_)
            | Error::GroupNotFound(_)
            | Error::FieldNotFound
            | Error::HistoryNotFound { .. } => exit::NOT_FOUND,
            // Saving: a file that changed since it was read, or that another program is saving,
            // have codes of their own; the rest are "any other failure".
            Error::FileChanged => exit::FILE_CHANGED,
            Error::Busy => exit::BUSY,
            Error::FileExists
            | Error::ForeignPreparedSave
            | Error::NoPath
            | Error::SaveVerification { .. }
            | Error::SaveMismatch { .. } => exit::OTHER,
            // A text the file cannot hold, a field name that cannot be used and the root group
            // as the one to delete are bad input, like a malformed argument.
            Error::InvalidText { .. } | Error::InvalidFieldName(_) | Error::CannotDeleteRoot => {
                exit::USAGE
            }
            // Everything else, among it the requests the vault refuses when editing.
            _ => exit::OTHER,
        };
        let mut message = error.to_string();
        if matches!(error, Error::KdfTooExpensive { .. }) {
            message.push_str("; run again with --allow-kdf to open it anyway");
        }
        if matches!(error, Error::FileChanged) {
            message.push_str("; nothing was written; run the command again");
        }
        if matches!(
            error,
            Error::DiskKeyChanged
                | Error::DiskFile { .. }
                | Error::NotTheSameDatabase
                | Error::MergeFailed(_)
        ) {
            message.push_str("; the file on disk was not merged and nothing was written");
        }
        if matches!(error, Error::Busy) {
            message.push_str("; nothing was written; try again in a moment");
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
        Command::Add(args) => writing::add(args),
        Command::Edit(args) => writing::edit(args),
        Command::Rm(args) => writing::rm(args),
        Command::Rmdir(args) => writing::rmdir(args),
        Command::Mkdir(args) => writing::mkdir(args),
        Command::Mv(args) => writing::mv(args),
        Command::Passwd(args) => writing::passwd(args),
        Command::Share(args) => sharing::share(args),
        Command::Match(args) => matching::matching(args),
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
    let (options, key_file, password) = prepare_open(open)?;
    let credentials = credentials(key_file, open.no_password, password)?;
    Ok(Vault::open_with(&open.database, &credentials, &options)?)
}

/// What opening a database needs besides the password prompt: the options, the bytes of the key
/// file and the value of `KEEDEX_PASSWORD`.
type OpenInputs = (
    OpenOptions,
    Option<Zeroizing<Vec<u8>>>,
    Option<Zeroizing<String>>,
);

/// Everything that can be checked without the password comes first, so that a mistyped path is
/// reported before the user is asked for a password.
fn prepare_open(open: &Open) -> Result<OpenInputs, Failure> {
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
    Ok((options, key_file, password))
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

/// The largest key file that is read, in bytes. A real key file is a few hundred bytes; the
/// limit keeps a device such as `/dev/zero` or a mistaken huge file from hanging the command or
/// filling the memory.
const MAX_KEY_FILE: u64 = 16 * 1024 * 1024;

/// The bytes of a key file, read straight into a buffer that is wiped when dropped. The file has
/// to be a regular file of at most [`MAX_KEY_FILE`] bytes (anything else is a usage error). The
/// buffer is sized from the file's length first, so reading does not grow it: a grown buffer
/// would leave the old, unwiped allocation behind. (A file that grows while it is read can
/// still make it grow, by at most what the limit allows.)
fn read_key_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, Failure> {
    use std::io::Read;
    let fail =
        |e: io::Error| Failure::new(exit::FILE, format!("cannot read {}: {e}", path.display()));
    let not_regular = || {
        Failure::new(
            exit::USAGE,
            format!(
                "the key file {} is not a regular file; nothing was read",
                neutralize(&path.display().to_string())
            ),
        )
    };
    let too_big = || {
        Failure::new(
            exit::USAGE,
            format!(
                "the key file {} is larger than {} MiB; a key file is a small file",
                neutralize(&path.display().to_string()),
                MAX_KEY_FILE >> 20
            ),
        )
    };
    // Looked at before it is opened: opening a named pipe would wait for a writer.
    let before = std::fs::metadata(path).map_err(fail)?;
    if before.is_dir() {
        return Err(fail(io::Error::other("is a directory")));
    }
    if !before.is_file() {
        return Err(not_regular());
    }
    let mut file = std::fs::File::open(path).map_err(fail)?;
    let metadata = file.metadata().map_err(fail)?;
    if !metadata.is_file() {
        return Err(not_regular());
    }
    if metadata.len() > MAX_KEY_FILE {
        return Err(too_big());
    }
    let capacity = usize::try_from(metadata.len())
        .unwrap_or(0)
        .saturating_add(1);
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    (&mut file)
        .take(MAX_KEY_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(fail)?;
    if bytes.len() as u64 > MAX_KEY_FILE {
        return Err(too_big());
    }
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
    let password = master_password(no_password, env)?;
    Ok(build_credentials(password, key_file))
}

/// The master password the database is opened with: the environment's (`env`), otherwise typed;
/// none with `no_password`.
fn master_password(
    no_password: bool,
    env: Option<Zeroizing<String>>,
) -> Result<Option<Zeroizing<String>>, Failure> {
    if no_password {
        return Ok(None);
    }
    Ok(Some(match env {
        Some(password) => password,
        None => Zeroizing::new(
            rpassword::prompt_password("Password: ")
                .map_err(|e| Failure::new(exit::OTHER, format!("cannot read the password: {e}")))?,
        ),
    }))
}

/// Credentials from a password and key file bytes, moved in (the originals are left empty).
fn build_credentials(
    password: Option<Zeroizing<String>>,
    key_file: Option<Zeroizing<Vec<u8>>>,
) -> Credentials {
    let mut credentials = Credentials::default();
    if let Some(mut password) = password {
        credentials = credentials.with_password(std::mem::take(&mut *password));
    }
    if let Some(mut data) = key_file {
        credentials = credentials.with_key_file(std::mem::take(&mut *data));
    }
    credentials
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
    let mut matches = find_by_path(&entries, names);
    // A path is looked up as `list` prints it, so that every entry has a path that finds it,
    // whatever other programs named things. Failing that, one `/` at the start is the top group,
    // as for the commands that make things (`/Mail` is `Mail`).
    if matches.is_empty()
        && let Some(("", rest)) = names
            .split_first()
            .map(|(first, rest)| (first.as_str(), rest))
        && !rest.is_empty()
    {
        matches = find_by_path(&entries, rest);
    }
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

/// The value of a field, or the failure that says the entry has no such field.
fn field_secret(vault: &Vault, id: EntryId, field: &FieldRef) -> Result<vault::Secret, Failure> {
    vault.reveal(id, field).map_err(|e| match (e, field) {
        (Error::FieldNotFound, FieldRef::Custom(name)) => Failure::new(
            exit::NOT_FOUND,
            format!("the entry has no field `{}`", neutralize(name)),
        ),
        (other, _) => other.into(),
    })
}

fn reveal_field_value(vault: &Vault, id: EntryId, field: &FieldRef) -> Result<(), Failure> {
    let secret = field_secret(vault, id, field)?;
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

/// A password policy the generator cannot work with is bad input; running out of randomness is
/// not.
fn generator_failure(e: vault::GeneratorError) -> Failure {
    let code = match e {
        vault::GeneratorError::Random => exit::OTHER,
        _ => exit::USAGE,
    };
    Failure::new(code, e.to_string())
}

fn generate(args: &GenerateArgs) -> Result<(), Failure> {
    let policy = policy_from(args);
    let usage = generator_failure;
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
    use crate::text::parse_path;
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
            "  5  entry, group or field not found, or the entry has no one-time password",
            "  7  the database file changed on disk again while it was being saved: nothing was written",
            "  8  another program holds the lock",
            "  6  ",
            "KEEDEX_PASSWORD",
            "KEEDEX_ENTRY_PASSWORD",
            "KEEDEX_PROTECTED_FIELD_1",
            "KEEDEX_ENTRY_TOTP",
            "KEEDEX_NEW_PASSWORD",
            "KEEDEX_SHARE_PASSPHRASE",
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
            Error::FileExists,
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
        // A file that changed under the command, and one another program is saving, have codes
        // of their own, so that a script can run the command again.
        assert_eq!(code(Error::FileChanged), exit::FILE_CHANGED);
        assert_eq!(code(Error::Busy), exit::BUSY);
        assert_eq!((exit::FILE_CHANGED, exit::BUSY), (7, 8));
        assert_eq!(code(Error::InvalidFieldName("otp".into())), exit::USAGE);
        assert_eq!(code(Error::CannotDeleteRoot), exit::USAGE);
        let changed = Failure::from(Error::FileChanged);
        assert_eq!(
            changed.message,
            "the file has changed on disk and was not merged; nothing was written; run the \
             command again"
        );
        assert!(changed.message.starts_with("the file has changed on disk"));
        assert!(
            changed.message.contains("nothing was written"),
            "{}",
            changed.message
        );
        let busy = Failure::from(Error::Busy);
        assert_eq!(
            busy.message,
            "another program is saving this database; nothing was written; try again in a moment"
        );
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
    fn a_key_file_is_a_regular_file_of_a_sane_size() {
        let dir = std::env::temp_dir().join(format!("keedex-keysize-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let big = dir.join("big");
        std::fs::File::create(&big)
            .unwrap()
            .set_len(MAX_KEY_FILE + 1)
            .unwrap();
        let exact = dir.join("exact");
        std::fs::File::create(&exact)
            .unwrap()
            .set_len(MAX_KEY_FILE)
            .unwrap();
        let failure = read_key_file(&big).unwrap_err();
        assert_eq!(failure.code, exit::USAGE);
        assert!(failure.message.contains("larger than 16 MiB"));
        assert_eq!(read_key_file(&exact).unwrap().len() as u64, MAX_KEY_FILE);
        // A directory cannot be read: a file problem. A device is not a regular file.
        assert_eq!(read_key_file(&dir).unwrap_err().code, exit::FILE);
        #[cfg(unix)]
        for device in ["/dev/zero", "/dev/null"] {
            let failure = read_key_file(Path::new(device)).unwrap_err();
            assert_eq!(failure.code, exit::USAGE, "{device}");
            assert!(failure.message.contains("not a regular file"));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_entry_path_is_looked_up_as_printed_and_then_without_a_leading_slash() {
        let entries = [summary(&["Work"], "Mail", 1), summary(&[""], "Odd", 2)];
        // As `list` prints it: the group with an empty name gives `/Odd`.
        assert_eq!(find_by_path(&entries, &names(&["", "Odd"])).len(), 1);
        assert_eq!(find_by_path(&entries, &names(&["Work", "Mail"])).len(), 1);
        // The fallback is in `resolve_entry`, which needs a database; its parsing is here.
        assert_eq!(
            parse_entry_spec("/Work/Mail").unwrap(),
            names(&["", "Work", "Mail"])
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

    // ---- the writing commands ----

    #[test]
    fn the_writing_commands_have_help_that_says_how_secrets_are_read() {
        let mut cmd = <Cli as clap::CommandFactory>::command();
        let help_of = |cmd: &mut clap::Command, name: &str| {
            cmd.find_subcommand_mut(name)
                .unwrap_or_else(|| panic!("{name}"))
                .render_long_help()
                .to_string()
        };
        for (command, parts) in [
            (
                "add",
                &[
                    "KEEDEX_ENTRY_PASSWORD",
                    "KEEDEX_PROTECTED_FIELD_<N>",
                    "KEEDEX_ENTRY_TOTP",
                    "--allow-duplicate",
                    "--create-groups",
                    "--no-backup",
                    "--generate",
                    "--show",
                    "recycle bin",
                    "no line may be left over",
                ][..],
            ),
            (
                "edit",
                &[
                    "--password is a FLAG",
                    "--remove-field",
                    "--no-tags",
                    "--no-totp",
                    "--move-to",
                    "--no-backup",
                ][..],
            ),
            (
                "rm",
                &[
                    "--permanent",
                    "recycle bin",
                    "--no-backup",
                    "turned off",
                    "refuses (exit code 2)",
                ][..],
            ),
            (
                "rmdir",
                &[
                    "--permanent",
                    "--no-backup",
                    "is inside it",
                    "refuses (exit code 2",
                ][..],
            ),
            ("mkdir", &["-p", "--no-backup"][..]),
            ("mv", &["--allow-duplicate", "--no-backup"][..]),
            (
                "passwd",
                &[
                    "KEEDEX_NEW_PASSWORD",
                    "An empty new password is refused",
                    "the current password never comes from standard input",
                    "--new-key-file",
                    "--remove-key-file",
                    "--delete-backup",
                    "version history",
                    "--no-backup",
                ][..],
            ),
            (
                "share",
                &[
                    "[y/N]",
                    "--yes",
                    "--expires",
                    "--views",
                    "KEEDEX_SHARE_PASSPHRASE",
                    "KEEDEX_TEST_SHARE_URL",
                    "loopback",
                ][..],
            ),
        ] {
            let help = help_of(&mut cmd, command);
            for part in parts {
                assert!(help.contains(part), "{command}: {part}\n{help}");
            }
        }
    }

    #[test]
    fn a_secret_is_never_an_argument_of_a_writing_command() {
        let mut cmd = <Cli as clap::CommandFactory>::command();
        cmd.build();
        // The options that stand for a secret are flags: they take no value.
        let flag = |cmd: &mut clap::Command, command: &str, option: &str| {
            let sub = cmd.find_subcommand_mut(command).unwrap();
            let arg = sub
                .get_arguments()
                .find(|arg| arg.get_long() == Some(option))
                .unwrap_or_else(|| panic!("{command} --{option}"));
            assert_eq!(
                arg.get_num_args().unwrap().max_values(),
                0,
                "{command} --{option}"
            );
        };
        flag(&mut cmd, "edit", "password");
        flag(&mut cmd, "add", "totp");
        flag(&mut cmd, "edit", "totp");
        flag(&mut cmd, "share", "passphrase");
        // A protected field takes a name, not a value.
        for command in ["add", "edit"] {
            let sub = cmd.find_subcommand_mut(command).unwrap();
            let arg = sub
                .get_arguments()
                .find(|arg| arg.get_long() == Some("protected-field"))
                .unwrap();
            assert_eq!(arg.get_value_names().unwrap()[0].as_str(), "NAME");
        }
        // No writing command has a password, passphrase or one-time password option that takes
        // a value; `--password VALUE` is a stray argument.
        for args in [
            &["add", "db", "A/b", "--password", "x"][..],
            &["add", "db", "A/b", "--empty-password", "--password"],
            &["edit", "db", "e", "--password", "x"],
            &["edit", "db", "e", "--totp", "JBSWY3DP"],
            &["passwd", "db", "--new-password", "x"],
            &["passwd", "db", "x"],
            &["share", "db", "e", "--passphrase", "x"],
            &["share", "db", "e", "--password", "x"],
        ] {
            let error = parse(args).err().unwrap_or_else(|| panic!("{args:?}"));
            assert_eq!(error.exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn add_arguments() {
        let cli = parse(&[
            "add",
            "db.kdbx",
            "Work/Mail",
            "--username",
            "me",
            "--url",
            "https://x",
            "--notes",
            "n",
            "--tag",
            "a",
            "--tag",
            "b",
            "--field",
            "Plain=1=2",
            "--protected-field",
            "PIN",
            "--protected-field",
            "Code",
            "--generate=30",
            "--show",
            "--totp",
            "--create-groups",
            "--allow-duplicate",
            "--no-backup",
            "-k",
            "key",
        ])
        .unwrap();
        let Command::Add(args) = cli.command else {
            panic!("not add")
        };
        assert_eq!(args.open.database, PathBuf::from("db.kdbx"));
        assert_eq!(args.open.key_file, Some(PathBuf::from("key")));
        assert_eq!(args.path, "Work/Mail");
        assert_eq!(args.username.as_deref(), Some("me"));
        assert_eq!(args.tags, ["a", "b"]);
        assert_eq!(args.fields, [("Plain".to_string(), "1=2".to_string())]);
        assert_eq!(args.protected_fields, ["PIN", "Code"]);
        assert_eq!(args.generate, Some(Some(30)));
        assert!(args.show && args.totp && args.create_groups && args.allow_duplicate);
        assert!(args.save.no_backup);

        let Command::Add(args) = parse(&["add", "db", "T", "--generate"]).unwrap().command else {
            panic!()
        };
        assert_eq!(args.generate, Some(None));
        // `--generate` takes its length only with an equals sign, so it never swallows a path.
        let Command::Add(args) = parse(&["add", "db", "--generate", "T"]).unwrap().command else {
            panic!()
        };
        assert_eq!((args.generate, args.path.as_str()), (Some(None), "T"));
        let Command::Add(args) = parse(&["add", "db", "T"]).unwrap().command else {
            panic!()
        };
        assert_eq!(args.generate, None);
        assert!(!args.save.no_backup && !args.allow_duplicate);
    }

    #[test]
    fn conflicting_options_of_the_writing_commands_are_usage_errors() {
        for args in [
            &["add", "db", "T", "--generate", "--empty-password"][..],
            &["add", "db", "T", "--show"],
            &["add", "db", "T", "--generate=x"],
            &["add", "db", "T", "--field", "noequals"],
            &["add", "db", "T", "--field", "=value"],
            &["edit", "db", "e", "--password", "--generate"],
            &["edit", "db", "e", "--tag", "a", "--no-tags"],
            &["edit", "db", "e", "--totp", "--no-totp"],
            &["edit", "db", "e", "--show"],
            &["passwd", "db", "--new-key-file", "k", "--remove-key-file"],
            &["passwd", "db", "--keep-password", "--no-new-password"],
            &["share", "db", "e", "--field", "a", "--custom-field", "b"],
            &["share", "db", "e", "--views", "0"],
            &["share", "db", "e", "--views", "11"],
            &["share", "db", "e", "--expires", "31d"],
            &["share", "db", "e", "--expires", "soon"],
            &["rm", "db"],
            &["mv", "db", "e"],
            &["mkdir", "db"],
        ] {
            let error = parse(args).err().unwrap_or_else(|| panic!("{args:?}"));
            assert_eq!(error.exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn edit_arguments() {
        let cli = parse(&[
            "edit",
            "db.kdbx",
            "Work/Mail",
            "--title",
            "T",
            "--username",
            "u",
            "--url",
            "x",
            "--notes",
            "n",
            "--tag",
            "a",
            "--field",
            "A=b",
            "--protected-field",
            "PIN",
            "--remove-field",
            "Old",
            "--password",
            "--totp",
            "--move-to",
            "Other/Sub",
            "--allow-duplicate",
        ])
        .unwrap();
        let Command::Edit(args) = cli.command else {
            panic!("not edit")
        };
        assert_eq!(args.entry, "Work/Mail");
        assert_eq!(args.title.as_deref(), Some("T"));
        assert_eq!(args.tags, ["a"]);
        assert_eq!(args.remove_fields, ["Old"]);
        assert!(args.password && args.totp && !args.no_totp && args.allow_duplicate);
        assert_eq!(args.move_to.as_deref(), Some("Other/Sub"));
        let Command::Edit(args) = parse(&[
            "edit",
            "db",
            "e",
            "--generate=12",
            "--show",
            "--no-tags",
            "--no-totp",
        ])
        .unwrap()
        .command
        else {
            panic!()
        };
        assert_eq!(args.generate, Some(Some(12)));
        assert!(args.show && args.no_tags && args.no_totp && !args.password);
    }

    #[test]
    fn the_other_writing_commands_parse() {
        let Command::Rm(args) = parse(&["rm", "db", "e", "--permanent"]).unwrap().command else {
            panic!()
        };
        assert!(args.permanent);
        let Command::Rmdir(args) = parse(&["rmdir", "db", "G/H"]).unwrap().command else {
            panic!()
        };
        assert_eq!((args.group.as_str(), args.permanent), ("G/H", false));
        let Command::Mkdir(args) = parse(&["mkdir", "db", "-p", "G/H"]).unwrap().command else {
            panic!()
        };
        assert!(args.parents);
        let Command::Mv(args) = parse(&["mv", "db", "e", "/", "--no-backup"])
            .unwrap()
            .command
        else {
            panic!()
        };
        assert_eq!((args.entry.as_str(), args.group.as_str()), ("e", "/"));
        assert!(args.save.no_backup);
        let Command::Passwd(args) = parse(&[
            "passwd",
            "db",
            "--new-key-file",
            "k",
            "--keep-password",
            "--delete-backup",
        ])
        .unwrap()
        .command
        else {
            panic!()
        };
        assert_eq!(args.new_key_file, Some(PathBuf::from("k")));
        assert!(args.keep_password && args.delete_backup && !args.remove_key_file);
        let Command::Share(args) = parse(&[
            "share",
            "db",
            "e",
            "--field",
            "notes",
            "--yes",
            "--expires",
            "2h",
            "--views",
            "3",
            "--passphrase",
        ])
        .unwrap()
        .command
        else {
            panic!()
        };
        assert_eq!(
            (
                args.field.as_str(),
                args.yes,
                args.expires,
                args.views,
                args.passphrase
            ),
            ("notes", true, Some(7_200), Some(3), true)
        );
        let Command::Share(args) = parse(&["share", "db", "e"]).unwrap().command else {
            panic!()
        };
        assert_eq!(args.field, "password");
        assert!(!args.yes && args.expires.is_none() && args.views.is_none());
    }
}
