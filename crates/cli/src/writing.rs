//! The commands that change a database: `add`, `edit`, `rm`, `rmdir`, `mkdir`, `mv` and
//! `passwd`. Each opens the database, resolves what it was asked about, reads the secrets it
//! needs (see `secrets`), makes the change through the vault in memory, and only then saves
//! once. A command that changes nothing does not save, and says so.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use clap::Args;
use vault::{
    Deletion, EntryChanges, EntryId, EntrySummary, Error, FieldRef, Filter, GroupId, GroupNode,
    MergeSummary, NewEntry, NewField, NewGroup, PasswordPolicy, SaveOutcome, Secret, StandardField,
    TextInput, TotpChange, Vault,
};
use zeroize::Zeroizing;

use crate::out::{OutError, SecretOut};
use crate::secrets::{env_secret, expect_end_of_input, into_secret, read_secret};
use crate::text::{join_path, neutralize, parse_argument_path};
use crate::{
    Failure, Open, PLACEHOLDER, build_credentials, exit, generator_failure, hidden,
    master_password, note, open_vault, parse_entry_spec, prepare_open, read_key_file,
    resolve_entry,
};

// ---- arguments -----------------------------------------------------------------------------

/// How a writing command saves.
#[derive(Args, Default)]
pub struct SaveArgs {
    /// Do not keep the file that is replaced as a backup. By default the first save after the
    /// database was opened keeps the previous file as `<name>.bak` next to it (any older
    /// backup is replaced; a file named like that counts as the backup, whoever made it).
    #[arg(long)]
    pub no_backup: bool,
}

#[derive(Args)]
pub struct AddArgs {
    #[command(flatten)]
    pub open: Open,

    #[command(flatten)]
    pub save: SaveArgs,

    /// Group path and title of the new entry, as in `Work/Mail/Gmail`.
    pub path: String,

    /// User name.
    #[arg(long, value_name = "NAME")]
    pub username: Option<String>,

    /// URL.
    #[arg(long, value_name = "URL")]
    pub url: Option<String>,

    /// Notes (an argument that anybody on the machine can read).
    #[arg(long, value_name = "TEXT")]
    pub notes: Option<String>,

    /// A tag. Repeat it for more.
    #[arg(long = "tag", value_name = "TAG")]
    pub tags: Vec<String>,

    /// A custom field that is not protected. Repeat it for more. The value is an argument that
    /// anybody on the machine can read: for a secret use --protected-field.
    #[arg(long = "field", value_name = "NAME=VALUE", value_parser = parse_field)]
    pub fields: Vec<(String, String)>,

    /// A custom field that the database protects like a password. Repeat it for more. The
    /// value is read like the password (KEEDEX_PROTECTED_FIELD_<N> for the Nth one, else typed
    /// twice, else a line of standard input), never taken from the arguments.
    #[arg(long = "protected-field", value_name = "NAME")]
    pub protected_fields: Vec<String>,

    /// Generate the password with the default policy (20 characters; `--generate=LENGTH` for
    /// another length). It is printed only with --show.
    #[arg(
        long,
        value_name = "LENGTH",
        num_args = 0..=1,
        require_equals = true,
        conflicts_with = "empty_password"
    )]
    pub generate: Option<Option<u32>>,

    /// Print the generated password on a line after the ID.
    #[arg(long, requires = "generate")]
    pub show: bool,

    /// The entry has no password. Nothing is read.
    #[arg(long)]
    pub empty_password: bool,

    /// Give the entry a one-time password: its secret (base32) or an otpauth:// URI is read
    /// from KEEDEX_ENTRY_TOTP, else typed twice, else a line of standard input.
    #[arg(long)]
    pub totp: bool,

    /// Make the groups of the path that do not exist.
    #[arg(long)]
    pub create_groups: bool,

    /// Add the entry although the group has one with the same title.
    #[arg(long)]
    pub allow_duplicate: bool,
}

#[derive(Args)]
pub struct EditArgs {
    #[command(flatten)]
    pub open: Open,

    #[command(flatten)]
    pub save: SaveArgs,

    /// ID or path of the entry (see `show --help`).
    pub entry: String,

    /// New title.
    #[arg(long, value_name = "TITLE")]
    pub title: Option<String>,

    /// New user name.
    #[arg(long, value_name = "NAME")]
    pub username: Option<String>,

    /// New URL.
    #[arg(long, value_name = "URL")]
    pub url: Option<String>,

    /// New notes (an argument that anybody on the machine can read).
    #[arg(long, value_name = "TEXT")]
    pub notes: Option<String>,

    /// The tags the entry is to have, replacing the ones it has. Repeat it for more.
    #[arg(long = "tag", value_name = "TAG", conflicts_with = "no_tags")]
    pub tags: Vec<String>,

    /// Remove all tags.
    #[arg(long)]
    pub no_tags: bool,

    /// Set a custom field that is not protected (an argument that anybody on the machine can
    /// read). Repeat it for more.
    #[arg(long = "field", value_name = "NAME=VALUE", value_parser = parse_field)]
    pub fields: Vec<(String, String)>,

    /// Set a custom field that is protected; its value is read like the password of `add`.
    /// Repeat it for more.
    #[arg(long = "protected-field", value_name = "NAME")]
    pub protected_fields: Vec<String>,

    /// Remove a custom field. Repeat it for more.
    #[arg(long = "remove-field", value_name = "NAME")]
    pub remove_fields: Vec<String>,

    /// Change the password. This is a flag: the new password is read from
    /// KEEDEX_ENTRY_PASSWORD, else typed twice, else taken from a line of standard input.
    #[arg(long, conflicts_with = "generate")]
    pub password: bool,

    /// Change the password to a generated one (default policy, 20 characters;
    /// `--generate=LENGTH` for another length). It is printed only with --show.
    #[arg(long, value_name = "LENGTH", num_args = 0..=1, require_equals = true)]
    pub generate: Option<Option<u32>>,

    /// Print the generated password on a line after the result.
    #[arg(long, requires = "generate")]
    pub show: bool,

    /// Set the one-time password: its secret (base32) or an otpauth:// URI is read from
    /// KEEDEX_ENTRY_TOTP, else typed twice, else a line of standard input.
    #[arg(long, conflicts_with = "no_totp")]
    pub totp: bool,

    /// Remove the one-time password.
    #[arg(long)]
    pub no_totp: bool,

    /// Move the entry to this group (a path, an ID, or `/` for the top group).
    #[arg(long, value_name = "GROUP")]
    pub move_to: Option<String>,

    /// Allow a title or a move that gives the entry the title of another entry in its group.
    #[arg(long)]
    pub allow_duplicate: bool,
}

#[derive(Args)]
pub struct RmArgs {
    #[command(flatten)]
    pub open: Open,

    #[command(flatten)]
    pub save: SaveArgs,

    /// ID or path of the entry (see `show --help`).
    pub entry: String,

    /// Delete it for good instead of moving it to the recycle bin.
    #[arg(long)]
    pub permanent: bool,
}

#[derive(Args)]
pub struct RmdirArgs {
    #[command(flatten)]
    pub open: Open,

    #[command(flatten)]
    pub save: SaveArgs,

    /// Path or ID of the group.
    pub group: String,

    /// Delete it, with everything in it, for good instead of moving it to the recycle bin.
    #[arg(long)]
    pub permanent: bool,
}

#[derive(Args)]
pub struct MkdirArgs {
    #[command(flatten)]
    pub open: Open,

    #[command(flatten)]
    pub save: SaveArgs,

    /// Path of the new group.
    pub group: String,

    /// Make the missing groups on the way, and do not mind a group that exists.
    #[arg(short = 'p', long)]
    pub parents: bool,
}

#[derive(Args)]
pub struct MvArgs {
    #[command(flatten)]
    pub open: Open,

    #[command(flatten)]
    pub save: SaveArgs,

    /// ID or path of the entry (see `show --help`).
    pub entry: String,

    /// Path or ID of the group it goes to (`/` is the top group).
    pub group: String,

    /// Move it although the group has an entry with the same title.
    #[arg(long)]
    pub allow_duplicate: bool,
}

#[derive(Args)]
pub struct PasswdArgs {
    #[command(flatten)]
    pub open: Open,

    #[command(flatten)]
    pub save: SaveArgs,

    /// Use this file as the key file from now on (an existing regular file of up to 16 MiB;
    /// the database needs it to open). It must not be the database, its backup or its lock
    /// file.
    #[arg(long, value_name = "PATH", conflicts_with = "remove_key_file")]
    pub new_key_file: Option<PathBuf>,

    /// The database needs no key file from now on (it has to have been opened with one, -k).
    #[arg(long)]
    pub remove_key_file: bool,

    /// Keep the current password (nothing is read for a new one). Only the key file changes.
    #[arg(long, conflicts_with = "no_new_password")]
    pub keep_password: bool,

    /// The database has no password from now on (a key file is needed). Nothing is read. An
    /// empty new password is refused: this is the way to have none.
    #[arg(long)]
    pub no_new_password: bool,

    /// Delete the backup `<name>.bak` after the save: it opens with the old password.
    #[arg(long)]
    pub delete_backup: bool,
}

/// `NAME=VALUE`, split at the first `=`.
fn parse_field(text: &str) -> Result<(String, String), String> {
    match text.split_once('=') {
        Some(("", _)) => Err("the name of the field is empty".to_string()),
        Some((name, value)) => Ok((name.to_string(), value.to_string())),
        None => Err("expected NAME=VALUE".to_string()),
    }
}

// ---- failures and output -------------------------------------------------------------------

/// What an input of `add` or `edit` is called in a message about it.
fn input_name(what: TextInput) -> &'static str {
    match what {
        TextInput::Title => "the title",
        TextInput::UserName => "--username",
        TextInput::Password => "the password",
        TextInput::Url => "--url",
        TextInput::Notes => "--notes",
        TextInput::Tag => "a --tag",
        TextInput::FieldName => "a field name (--field, --protected-field or --remove-field)",
        TextInput::FieldValue => "a field value (--field or --protected-field)",
        TextInput::OneTimePassword => "the one-time password",
        TextInput::GroupName => "a group name in the path",
        _ => "an input",
    }
}

/// A vault error met while writing, as a failure that names the input at fault. The vault's
/// errors hold no secret text, so these messages are safe to print.
pub fn write_failure(error: Error) -> Failure {
    match error {
        Error::InvalidText { what } => Failure::new(
            exit::USAGE,
            format!(
                "{} holds a character a database cannot store (a control character); nothing \
                 was written",
                input_name(what)
            ),
        ),
        Error::InvalidFieldName(name) => Failure::new(
            exit::USAGE,
            format!(
                "cannot use `{}` as the name of a custom field: it must not be empty or blank, \
                 start or end with a blank, be Title, UserName, Password, URL or Notes, be one \
                 of the one-time password fields (use --totp), or be given twice; nothing was \
                 written",
                neutralize(&name)
            ),
        ),
        Error::Totp(reason) => Failure::new(
            exit::USAGE,
            format!("the one-time password cannot be used: {reason}; nothing was written"),
        ),
        other => other.into(),
    }
}

/// The failure for output that could not be written after the database had been saved (or when
/// nothing needed saving). `secret_expected` says that a secret line (a generated password) was
/// to follow the text.
///
/// The rule of the read-only commands applies as far as it can: a reader that closed the pipe
/// after taking a complete line is no failure. But what was done is never left unsaid, because
/// running the command again would do it again, and a secret that only this output would have
/// carried is never lost silently.
fn output_failure(
    error: &OutError,
    text_lines: u64,
    secret_expected: bool,
    saved: bool,
) -> Failure {
    let broken = error.error.kind() == io::ErrorKind::BrokenPipe;
    let secret_lost = secret_expected && error.delivered_lines <= text_lines;
    if broken && !secret_lost && error.delivered_lines > 0 {
        return Failure::quiet();
    }
    let mut message = if broken {
        "the output was closed before the result was written".to_string()
    } else {
        format!("cannot write the output: {}", error.error)
    };
    if saved {
        message.push_str(" (the change was saved)");
    }
    if secret_lost {
        message.push_str(
            "; the generated password was not delivered: it is only in the database, `keedex \
             show --reveal password` prints it",
        );
    }
    Failure::new(exit::OTHER, message)
}

/// Write the result line(s) of a command, and a secret line after them when one is given.
fn write_result(text: &str, secret: Option<&Secret>) -> Result<(), OutError> {
    let mut out = SecretOut::open()?;
    out.text(text)?;
    if let Some(secret) = secret {
        out.secret_line(secret.expose())?;
    }
    out.finish()
}

/// Print the result line(s) of a command, and a secret line after them when one is given.
fn emit(text: &str, secret: Option<&Secret>, saved: bool) -> Result<(), Failure> {
    let lines = text.matches('\n').count() as u64;
    write_result(text, secret)
        .map_err(|error| output_failure(&error, lines, secret.is_some(), saved))
}

/// A warning on standard error, every line neutralised.
fn warn(message: &str) {
    note(&warning_text(message));
}

/// The text [`warn`] writes: the first line after `keedex: warning: `, the others indented.
fn warning_text(message: &str) -> String {
    let mut text = String::new();
    for (index, line) in message.split('\n').enumerate() {
        text.push_str(if index == 0 {
            "keedex: warning: "
        } else {
            "  "
        });
        text.push_str(&neutralize(line));
        text.push('\n');
    }
    text
}

/// Save the vault, which has been changed, and say in plain words what became of the backup.
fn save(vault: &mut Vault, args: &SaveArgs) -> Result<(), Failure> {
    let options = vault.save_options().clone().with_backup(!args.no_backup);
    vault.set_save_options(options);
    let result = vault.save();
    // The file had been changed by somebody else: say what was taken over from it, also when the
    // save failed after that (the merge stays in memory).
    if let Some(merge) = vault.last_merge().filter(|merge| !merge.is_empty()) {
        note(&merge_line(merge, result.is_ok()));
    }
    match result.map_err(write_failure)? {
        SaveOutcome::SavedWithoutBackup => warn(
            "the database was saved, but the backup of the file it replaced could not be made \
             (the name of the backup may be too long for the file system, or it could not be \
             put in place); a backup that was there before is unchanged",
        ),
        SaveOutcome::NothingToSave => note("keedex: there was nothing to save\n"),
        _ => {}
    }
    Ok(())
}

/// The line that says a save merged the file on disk, e.g. `keedex: merged 3 changes from the
/// file on disk; 1 entry differed and the version that lost was put in the history (the history
/// limit applies to it from now on): <id>`. Ids only, nothing secret. Further lines say that the
/// key derivation or cipher settings of the file were taken over, and how many times of the file
/// were in the future and were not trusted. The versions of the vault's own that the file lacked
/// are said apart from the conflicts the line already names, and the line says whether the save
/// that followed wrote them (`saved`).
fn merge_line(merge: &MergeSummary, saved: bool) -> String {
    let changes = merge.changes();
    let mut line = String::new();
    if changes > 0 || !merge.conflicts.is_empty() {
        line = format!(
            "keedex: merged {changes} change{} from the file on disk",
            if changes == 1 { "" } else { "s" }
        );
    }
    if !merge.conflicts.is_empty() {
        let ids: Vec<String> = merge.conflicts.iter().map(ToString::to_string).collect();
        line.push_str(&format!(
            "; {} entr{} differed and the version that lost was put in the history (the history limit applies to it from now on): {}",
            ids.len(),
            if ids.len() == 1 { "y" } else { "ies" },
            ids.join(", ")
        ));
    }
    if !line.is_empty() {
        line.push('\n');
    }
    if merge.protection_adopted {
        line.push_str(
            "keedex: the key derivation or cipher settings of the file on disk were changed by another program and are kept\n",
        );
    }
    // the versions of the entries named as conflicts are told about in the conflict line
    let owed = merge.owed_versions.saturating_sub(merge.owed_in_conflicts);
    if owed > 0 {
        let (noun, verb) = if owed == 1 {
            ("version", "was")
        } else {
            ("versions", "were")
        };
        if saved {
            line.push_str(&format!(
                "keedex: {owed} {noun} of your own that the file on disk lacked {verb} put in the history and saved\n"
            ));
        } else {
            line.push_str(&format!(
                "keedex: {owed} {noun} of your own that the file on disk lacked {verb} put in the history, but the save failed: {} not in the file\n",
                if owed == 1 { "it is" } else { "they are" }
            ));
        }
    }
    if merge.implausible_times > 0 {
        line.push_str(&format!(
            "keedex: warning: {} time(s) of the file on disk lie more than a day in the future and were not trusted\n",
            merge.implausible_times,
        ));
    }
    line
}

// ---- checking the arguments before anything is asked for -----------------------------------
//
// A command that is bound to be refused is refused before the master password or a secret is
// asked for. These checks mirror what the vault refuses for text that is known from the
// arguments alone; the vault stays the judge (it checks everything again when the change is made).

/// Whether XML 1.0, which a database is, can hold the character.
fn is_xml_char(c: char) -> bool {
    matches!(c,
        '\t' | '\n' | '\r'
        | '\u{20}'..='\u{D7FF}'
        | '\u{E000}'..='\u{FFFD}'
        | '\u{10000}'..='\u{10FFFF}')
}

fn check_text(text: &str, what: TextInput) -> Result<(), Failure> {
    if text.chars().all(is_xml_char) {
        Ok(())
    } else {
        Err(write_failure(Error::InvalidText { what }))
    }
}

fn check_optional(text: &Option<String>, what: TextInput) -> Result<(), Failure> {
    text.as_deref()
        .map_or(Ok(()), |text| check_text(text, what))
}

/// A name that is the vault's own: a standard field, or one of the one-time password fields.
fn is_reserved_name(name: &str) -> bool {
    name.trim().is_empty()
        || matches!(
            name,
            "Title"
                | "UserName"
                | "Password"
                | "URL"
                | "Notes"
                | "otp"
                | "TOTP Seed"
                | "TOTP Settings"
                | "KPEX_PASSKEY_PRIVATE_KEY_PEM"
        )
        || name.starts_with("TimeOtp-")
        || name.starts_with("HmacOtp-")
}

/// The names of the custom fields that are to be set: usable, and none twice.
fn check_field_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<(), Failure> {
    let mut seen = std::collections::HashSet::new();
    for name in names {
        check_text(name, TextInput::FieldName)?;
        if is_reserved_name(name) || name != name.trim() || !seen.insert(name) {
            return Err(write_failure(Error::InvalidFieldName(name.to_string())));
        }
    }
    Ok(())
}

/// The text of what an entry is given.
fn check_entry_text(
    title: Option<&str>,
    user_name: &Option<String>,
    url: &Option<String>,
    notes: &Option<String>,
    tags: &[String],
    fields: &[(String, String)],
) -> Result<(), Failure> {
    if let Some(title) = title {
        check_text(title, TextInput::Title)?;
    }
    check_optional(user_name, TextInput::UserName)?;
    check_optional(url, TextInput::Url)?;
    check_optional(notes, TextInput::Notes)?;
    for tag in tags {
        check_text(tag, TextInput::Tag)?;
    }
    for (_, value) in fields {
        check_text(value, TextInput::FieldValue)?;
    }
    Ok(())
}

// ---- groups --------------------------------------------------------------------------------

/// The group path an argument spells: `/` is the top group (no names), a single leading `/` is
/// dropped, anything else is a path as `list` prints it; an empty name is not allowed (see
/// [`parse_argument_path`]). A malformed path is a usage error, which can be reported before the
/// database is opened.
fn parse_group_spec(spec: &str) -> Result<Vec<String>, Failure> {
    let names = parse_argument_path(spec, true).map_err(|e| {
        Failure::new(
            exit::USAGE,
            format!(
                "`{}` is neither a group ID nor a valid path: {e}",
                neutralize(spec)
            ),
        )
    })?;
    for name in &names {
        check_text(name, TextInput::GroupName)?;
    }
    Ok(names)
}

fn find_node(node: &GroupNode, id: GroupId) -> Option<&GroupNode> {
    if node.id == id {
        return Some(node);
    }
    node.children.iter().find_map(|child| find_node(child, id))
}

/// The subgroups of `parent` named `name`.
fn children_named(vault: &Vault, parent: GroupId, name: &str) -> Vec<GroupId> {
    let tree = vault.groups();
    find_node(&tree.root, parent)
        .map(|node| {
            node.children
                .iter()
                .filter(|child| child.name == name)
                .map(|child| child.id)
                .collect()
        })
        .unwrap_or_default()
}

/// More levels than a database can nest groups: a walk up the tree never goes on longer.
const MAX_WALK: usize = 1 << 16;

/// Whether `group` is `ancestor` or lies below it.
fn is_within(vault: &Vault, group: GroupId, ancestor: GroupId) -> bool {
    let mut current = Some(group);
    for _ in 0..MAX_WALK {
        match current {
            Some(id) if id == ancestor => return true,
            Some(id) => current = vault.group(id).ok().and_then(|view| view.parent),
            None => return false,
        }
    }
    false
}

/// Refuse a group that is the recycle bin or lies inside it, by the vault's own idea of where
/// the bin is, for the commands that put something into a group.
fn refuse_recycle_bin(vault: &Vault, group: GroupId) -> Result<(), Failure> {
    match vault.recycle_bin() {
        Some(bin) if is_within(vault, group, bin) => Err(Failure::new(
            exit::USAGE,
            "that is the recycle bin (or a group inside it); use rm to delete; nothing was changed",
        )),
        _ => Ok(()),
    }
}

/// The group at the path `names` below the top group. With `create`, groups that are missing are
/// made (and their paths added to `created`); otherwise a missing one is "not found". With
/// `forbid_bin`, a path that goes through the recycle bin is refused before anything is made.
fn walk_groups(
    vault: &mut Vault,
    names: &[String],
    create: bool,
    forbid_bin: bool,
    created: &mut Vec<String>,
) -> Result<GroupId, Failure> {
    let mut current = vault.groups().root.id;
    let mut walked: Vec<String> = Vec::new();
    for name in names {
        walked.push(name.clone());
        let found = children_named(vault, current, name);
        match found.as_slice() {
            [one] => {
                current = *one;
                if forbid_bin {
                    refuse_recycle_bin(vault, current)?;
                }
            }
            [] if create => {
                current = vault
                    .add_group(current, NewGroup::new(name.clone()))
                    .map_err(write_failure)?;
                created.push(join_path(&walked));
            }
            [] => {
                return Err(Failure::new(
                    exit::NOT_FOUND,
                    format!("no group `{}`", join_path(&walked)),
                ));
            }
            many => {
                let mut message = format!(
                    "`{}` matches {} groups; name one by its ID:",
                    join_path(&walked),
                    many.len()
                );
                for id in many {
                    message.push_str(&format!("\n  {id}  {}", group_text(vault, *id)));
                }
                return Err(Failure::new(exit::AMBIGUOUS, message));
            }
        }
    }
    Ok(current)
}

/// The group the user named: by ID when `spec` is one and a group has it, otherwise by path.
/// With `forbid_bin` the recycle bin, and a group inside it, are refused.
fn resolve_group(
    vault: &mut Vault,
    spec: &str,
    names: &[String],
    forbid_bin: bool,
) -> Result<GroupId, Failure> {
    if let Ok(id) = spec.parse::<GroupId>()
        && vault.group(id).is_ok()
    {
        if forbid_bin {
            refuse_recycle_bin(vault, id)?;
        }
        return Ok(id);
    }
    walk_groups(vault, names, false, forbid_bin, &mut Vec::new())
}

/// The path of a group as `list` prints it; the top group is `/`.
fn group_text(vault: &Vault, id: GroupId) -> String {
    match vault.group(id) {
        Ok(view) if !view.path.is_empty() => join_path(&view.path),
        _ => "/".to_string(),
    }
}

// ---- titles --------------------------------------------------------------------------------

/// The title of an entry as text to compare: borrowed when the database does not protect it,
/// otherwise revealed into the vault's wiped buffer. No plain copy of a protected title is ever
/// made.
enum Title<'a> {
    Plain(&'a str),
    Revealed(Secret),
}

impl Title<'_> {
    fn as_str(&self) -> &str {
        match self {
            Title::Plain(text) => text,
            Title::Revealed(secret) => secret.expose(),
        }
    }
}

fn title_of<'a>(vault: &Vault, entry: &'a EntrySummary) -> Title<'a> {
    if hidden(entry, StandardField::Title) {
        match vault.reveal(entry.id, &FieldRef::Title) {
            Ok(title) => Title::Revealed(title),
            Err(_) => Title::Plain(""),
        }
    } else {
        Title::Plain(&entry.title)
    }
}

/// An entry that has the title asked about.
struct Duplicate {
    id: EntryId,
    /// The database protects its title.
    protected: bool,
}

/// An entry of `group` that has this title, other than `except`. A protected title is revealed
/// to be compared, into a wiped buffer, and only for the entries of the one group.
fn entry_with_title(
    vault: &Vault,
    group: GroupId,
    title: &str,
    except: Option<EntryId>,
) -> Option<Duplicate> {
    vault
        .entries(Filter::InGroup(group))
        .into_iter()
        .filter(|entry| Some(entry.id) != except)
        .find(|entry| title_of(vault, entry).as_str() == title)
        .map(|entry| Duplicate {
            id: entry.id,
            protected: hidden(&entry, StandardField::Title),
        })
}

/// The refusal to make a second entry of one title in a group. `title` is shown unless
/// `title_protected` says it came from a protected title of the database, or the title of the
/// existing entry is protected: then it is the placeholder `list` shows, and the existing entry
/// is named by its ID alone.
fn duplicate_failure(
    vault: &Vault,
    group: GroupId,
    title: &str,
    title_protected: bool,
    existing: &Duplicate,
) -> Failure {
    let shown = if title_protected || existing.protected {
        PLACEHOLDER.to_string()
    } else {
        neutralize(title)
    };
    Failure::new(
        exit::OTHER,
        format!(
            "there is an entry titled `{shown}` in `{}` already ({}); give --allow-duplicate to \
             have another one",
            group_text(vault, group),
            existing.id
        ),
    )
}

// ---- add -----------------------------------------------------------------------------------

/// The password the generator makes, with the default policy and the length asked for.
fn generated(length: Option<u32>) -> Result<Secret, Failure> {
    let mut policy = PasswordPolicy::default();
    if let Some(length) = length {
        policy.length = usize::try_from(length).unwrap_or(usize::MAX);
    }
    vault::generate_password(&policy).map_err(generator_failure)
}

/// The values of the protected fields, read in the order given: the Nth from
/// `KEEDEX_PROTECTED_FIELD_<N>`, else typed, else a line of standard input.
fn protected_values(names: &[String]) -> Result<Vec<NewField>, Failure> {
    names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            let value = read_secret(
                &format!("the value of the protected field `{}`", neutralize(name)),
                &format!("KEEDEX_PROTECTED_FIELD_{}", index + 1),
            )?;
            Ok(NewField::new(name.clone(), into_secret(value), true))
        })
        .collect()
}

fn totp_value() -> Result<Secret, Failure> {
    Ok(into_secret(read_secret(
        "the one-time password secret or otpauth:// URI",
        "KEEDEX_ENTRY_TOTP",
    )?))
}

pub fn add(args: AddArgs) -> Result<(), Failure> {
    let mut names = parse_argument_path(&args.path, false).map_err(|e| {
        Failure::new(
            exit::USAGE,
            format!("`{}` is not a valid path: {e}", neutralize(&args.path)),
        )
    })?;
    let title = names.pop().expect("a path has at least one name");
    // Everything that can be refused from the arguments alone is refused before the master
    // password or a secret is asked for.
    for name in &names {
        check_text(name, TextInput::GroupName)?;
    }
    check_entry_text(
        Some(&title),
        &args.username,
        &args.url,
        &args.notes,
        &args.tags,
        &args.fields,
    )?;
    check_field_names(
        args.fields
            .iter()
            .map(|(name, _)| name.as_str())
            .chain(args.protected_fields.iter().map(String::as_str)),
    )?;
    let mut generated_password = args.generate.map(generated).transpose()?;

    let mut vault = open_vault(&args.open)?;
    let mut created = Vec::new();
    let group = walk_groups(&mut vault, &names, args.create_groups, true, &mut created)
        .map_err(|failure| missing_group_hint(failure, args.create_groups))?;
    if !args.allow_duplicate
        && let Some(existing) = entry_with_title(&vault, group, &title, None)
    {
        return Err(duplicate_failure(&vault, group, &title, false, &existing));
    }

    // Everything that can be refused is refused: only now are the secrets asked for.
    let mut shown = None;
    let password = match (generated_password.take(), args.empty_password) {
        (Some(password), _) => {
            if args.show {
                shown = Some(password.clone());
            }
            password
        }
        (None, true) => Secret::default(),
        (None, false) => into_secret(read_secret(
            "the password of the entry",
            "KEEDEX_ENTRY_PASSWORD",
        )?),
    };
    let mut entry = NewEntry::new(title)
        .with_password(password)
        .with_tags(args.tags.iter().cloned());
    if let Some(user) = &args.username {
        entry = entry.with_user_name(user.clone());
    }
    if let Some(url) = &args.url {
        entry = entry.with_url(url.clone());
    }
    if let Some(notes) = &args.notes {
        entry = entry.with_notes(notes.clone());
    }
    for (name, value) in &args.fields {
        entry = entry.with_field(NewField::new(name.clone(), value.clone(), false));
    }
    for field in protected_values(&args.protected_fields)? {
        entry = entry.with_field(field);
    }
    if args.totp {
        entry = entry.with_totp(totp_value()?);
    }
    expect_end_of_input()?;

    let id = vault.add_entry(group, entry).map_err(write_failure)?;
    save(&mut vault, &args.save)?;
    for path in &created {
        note(&format!("made the group `{}`\n", neutralize(path)));
    }
    emit(&format!("{id}\n"), shown.as_ref(), true)
}

/// A group that is missing when entries are added says how to make it.
fn missing_group_hint(failure: Failure, create: bool) -> Failure {
    if failure.code == exit::NOT_FOUND && !create {
        Failure::new(
            failure.code,
            format!(
                "{}; give --create-groups to make the groups of the path",
                failure.message
            ),
        )
    } else {
        failure
    }
}

// ---- edit ----------------------------------------------------------------------------------

pub fn edit(args: EditArgs) -> Result<(), Failure> {
    let spec = parse_entry_spec(&args.entry)?;
    let move_names = args.move_to.as_deref().map(parse_group_spec).transpose()?;
    let asks_for_something = args.title.is_some()
        || args.username.is_some()
        || args.url.is_some()
        || args.notes.is_some()
        || !args.tags.is_empty()
        || args.no_tags
        || !args.fields.is_empty()
        || !args.protected_fields.is_empty()
        || !args.remove_fields.is_empty()
        || args.password
        || args.generate.is_some()
        || args.totp
        || args.no_totp
        || args.move_to.is_some();
    if !asks_for_something {
        return Err(Failure::new(
            exit::USAGE,
            "nothing to change: give at least one option (see `keedex edit --help`)",
        ));
    }
    check_entry_text(
        args.title.as_deref(),
        &args.username,
        &args.url,
        &args.notes,
        &args.tags,
        &args.fields,
    )?;
    check_field_names(
        args.fields
            .iter()
            .map(|(name, _)| name.as_str())
            .chain(args.protected_fields.iter().map(String::as_str)),
    )?;
    for name in &args.remove_fields {
        check_text(name, TextInput::FieldName)?;
        let set_too =
            args.fields.iter().any(|(set, _)| set == name) || args.protected_fields.contains(name);
        if is_reserved_name(name) || set_too {
            return Err(write_failure(Error::InvalidFieldName(name.clone())));
        }
    }
    let mut generated_password = args.generate.map(generated).transpose()?;

    let mut vault = open_vault(&args.open)?;
    let id = resolve_entry(&vault, &args.entry, &spec)?;
    let target = match (&args.move_to, &move_names) {
        (Some(spec), Some(names)) => Some(resolve_group(&mut vault, spec, names, true)?),
        _ => None,
    };
    let view = vault.entry(id)?;
    let summary = &view.summary;

    // A protected field is not made unprotected by the way of an argument anybody can read.
    for (name, _) in &args.fields {
        if view.fields.iter().any(|f| &f.name == name && f.protected) {
            return Err(Failure::new(
                exit::USAGE,
                format!(
                    "the field `{0}` is protected, and --field would make it plain and put its \
                     value in the arguments; use --protected-field {0} (its value is read like \
                     a password); nothing was changed",
                    neutralize(name)
                ),
            ));
        }
    }
    let newly_protected: Vec<&String> = args
        .protected_fields
        .iter()
        .filter(|name| view.fields.iter().any(|f| &f.name == *name && !f.protected))
        .collect();

    // A title or a move that would put two entries of one title in a group is refused. A
    // protected title is revealed only when there is something to compare it with, and then only
    // into a wiped buffer.
    let new_group = target.unwrap_or(summary.group);
    if !args.allow_duplicate {
        let moves = new_group != summary.group;
        let check = match &args.title {
            // Moved with a new title: the new title is what counts in the new group.
            Some(title) if moves => Some((Title::Plain(title), false)),
            // Moved as it is: its own title counts.
            None if moves => Some((
                title_of(&vault, summary),
                hidden(summary, StandardField::Title),
            )),
            // Retitled where it is: only a title that differs from its own is a change.
            Some(title) if title_of(&vault, summary).as_str() != title.as_str() => {
                Some((Title::Plain(title), false))
            }
            _ => None,
        };
        if let Some((title, protected)) = check
            && let Some(existing) = entry_with_title(&vault, new_group, title.as_str(), Some(id))
        {
            return Err(duplicate_failure(
                &vault,
                new_group,
                title.as_str(),
                protected,
                &existing,
            ));
        }
    }

    let mut shown = None;
    let mut changes = EntryChanges::new();
    if let Some(title) = &args.title {
        changes = changes.with_title(title.clone());
    }
    if let Some(user) = &args.username {
        changes = changes.with_user_name(user.clone());
    }
    if let Some(url) = &args.url {
        changes = changes.with_url(url.clone());
    }
    if let Some(notes) = &args.notes {
        changes = changes.with_notes(notes.clone());
    }
    if args.no_tags {
        changes = changes.with_tags(Vec::<String>::new());
    } else if !args.tags.is_empty() {
        changes = changes.with_tags(args.tags.iter().cloned());
    }
    for (name, value) in &args.fields {
        changes = changes.set_field(NewField::new(name.clone(), value.clone(), false));
    }
    for name in &args.remove_fields {
        changes = changes.remove_field(name.clone());
    }
    // The secrets come last, in the order the help gives: the password, the protected fields,
    // the one-time password.
    if let Some(password) = generated_password.take() {
        if args.show {
            shown = Some(password.clone());
        }
        changes = changes.with_password(password);
    } else if args.password {
        changes = changes.with_password(into_secret(read_secret(
            "the new password of the entry",
            "KEEDEX_ENTRY_PASSWORD",
        )?));
    }
    for field in protected_values(&args.protected_fields)? {
        changes = changes.set_field(field);
    }
    if args.totp {
        changes = changes.with_totp(TotpChange::Set(totp_value()?));
    } else if args.no_totp {
        changes = changes.with_totp(TotpChange::Clear);
    }
    expect_end_of_input()?;

    let protected_now: Vec<String> = newly_protected.into_iter().cloned().collect();
    let updated = vault.update_entry(id, changes).map_err(write_failure)?;
    let moved = match target {
        Some(group) => vault.move_entry(id, group).map_err(write_failure)?,
        None => false,
    };
    if !(updated || moved) {
        return emit("nothing changed; the database was not saved\n", None, false);
    }
    save(&mut vault, &args.save)?;
    for name in &protected_now {
        note(&format!(
            "the field `{}` was not protected; it is protected now\n",
            neutralize(name)
        ));
    }
    emit("changed\n", shown.as_ref(), true)
}

// ---- rm, rmdir, mkdir, mv ------------------------------------------------------------------

fn deletion_text(deletion: Deletion) -> &'static str {
    match deletion {
        Deletion::Recycled => "moved to the recycle bin\n",
        // `Deletion` can grow; anything else that is not a recycling is a deletion.
        _ => "deleted permanently\n",
    }
}

/// Why deleting the entry in `group` would be for good, when it would be: the vault's rule, read
/// from its public state, so that it can be said before anything is deleted.
fn entry_permanence(vault: &Vault, group: GroupId) -> Option<&'static str> {
    if !vault.recycle_bin_enabled() {
        return Some("the database has its recycle bin turned off");
    }
    match vault.recycle_bin() {
        Some(bin) if is_within(vault, group, bin) => {
            Some("the entry is in the recycle bin already")
        }
        _ => None,
    }
}

/// Why deleting the group would be for good, when it would be.
fn group_permanence(vault: &Vault, group: GroupId) -> Option<&'static str> {
    if !vault.recycle_bin_enabled() {
        return Some("the database has its recycle bin turned off");
    }
    let bin = vault.recycle_bin()?;
    if group == bin {
        Some("it is the recycle bin itself")
    } else if is_within(vault, group, bin) {
        Some("it is inside the recycle bin already")
    } else if is_within(vault, bin, group) {
        Some(
            "the recycle bin is inside it, and the bin cannot be moved into itself, so it would \
             be deleted too, with everything in it",
        )
    } else {
        None
    }
}

/// The refusal of a deletion that would be for good when `--permanent` was not given.
fn permanence_failure(what: &str, reason: &str) -> Failure {
    Failure::new(
        exit::USAGE,
        format!(
            "this would delete {what} for good and not move it to the recycle bin, because \
             {reason}; give --permanent to delete it for good; nothing was changed"
        ),
    )
}

/// A deletion the vault reported as permanent when it was not asked to be: it should not happen
/// after the check, and nothing is saved if it does.
fn unexpected_permanence() -> Failure {
    Failure::new(
        exit::OTHER,
        "the deletion would have been permanent, which was not asked for; nothing was saved",
    )
}

pub fn rm(args: RmArgs) -> Result<(), Failure> {
    let spec = parse_entry_spec(&args.entry)?;
    let mut vault = open_vault(&args.open)?;
    let id = resolve_entry(&vault, &args.entry, &spec)?;
    let deletion = if args.permanent {
        vault
            .delete_entry_permanently(id)
            .map_err(write_failure)
            .map(|()| Deletion::Permanent)?
    } else {
        let group = vault.entry(id)?.summary.group;
        if let Some(reason) = entry_permanence(&vault, group) {
            return Err(permanence_failure("the entry", reason));
        }
        let deletion = vault.delete_entry(id).map_err(write_failure)?;
        if deletion != Deletion::Recycled {
            return Err(unexpected_permanence());
        }
        deletion
    };
    save(&mut vault, &args.save)?;
    emit(deletion_text(deletion), None, true)
}

pub fn rmdir(args: RmdirArgs) -> Result<(), Failure> {
    let names = parse_group_spec(&args.group)?;
    let mut vault = open_vault(&args.open)?;
    let id = resolve_group(&mut vault, &args.group, &names, false)?;
    let deletion = if args.permanent {
        vault
            .delete_group_permanently(id)
            .map_err(write_failure)
            .map(|()| Deletion::Permanent)?
    } else {
        if let Some(reason) = group_permanence(&vault, id)
            // The top group has no deletion at all: the vault says so.
            && id != vault.groups().root.id
        {
            let what = format!(
                "the group `{}` and everything in it",
                group_text(&vault, id)
            );
            return Err(permanence_failure(&what, reason));
        }
        let deletion = vault.delete_group(id).map_err(write_failure)?;
        if deletion != Deletion::Recycled {
            return Err(unexpected_permanence());
        }
        deletion
    };
    save(&mut vault, &args.save)?;
    emit(deletion_text(deletion), None, true)
}

pub fn mkdir(args: MkdirArgs) -> Result<(), Failure> {
    let names = parse_group_spec(&args.group)?;
    if names.is_empty() {
        return Err(Failure::new(
            exit::OTHER,
            "the top group exists already".to_string(),
        ));
    }
    let mut vault = open_vault(&args.open)?;
    let mut created = Vec::new();
    let id = if args.parents {
        walk_groups(&mut vault, &names, true, true, &mut created)?
    } else {
        // The parent has to exist, and so does not the group.
        let (name, parents) = names.split_last().expect("the path is not empty");
        let parent = walk_groups(&mut vault, parents, false, true, &mut Vec::new())?;
        let existing = children_named(&vault, parent, name);
        for group in &existing {
            refuse_recycle_bin(&vault, *group)?;
        }
        if !existing.is_empty() {
            return Err(Failure::new(
                exit::OTHER,
                format!(
                    "the group `{}` exists already; -p accepts that",
                    join_path(&names)
                ),
            ));
        }
        refuse_recycle_bin(&vault, parent)?;
        let id = vault
            .add_group(parent, NewGroup::new(name.clone()))
            .map_err(write_failure)?;
        created.push(join_path(&names));
        id
    };
    if created.is_empty() {
        note("keedex: the group exists already; nothing changed, so the database was not saved\n");
        return emit(&format!("{id}\n"), None, false);
    }
    save(&mut vault, &args.save)?;
    for path in &created {
        note(&format!("made the group `{path}`\n"));
    }
    emit(&format!("{id}\n"), None, true)
}

pub fn mv(args: MvArgs) -> Result<(), Failure> {
    let spec = parse_entry_spec(&args.entry)?;
    let names = parse_group_spec(&args.group)?;
    let mut vault = open_vault(&args.open)?;
    let id = resolve_entry(&vault, &args.entry, &spec)?;
    let group = resolve_group(&mut vault, &args.group, &names, true)?;
    let summary = vault.entry(id)?.summary;
    if group == summary.group {
        return emit("nothing changed; the entry is there already\n", None, false);
    }
    if !args.allow_duplicate {
        let title = title_of(&vault, &summary);
        if let Some(existing) = entry_with_title(&vault, group, title.as_str(), Some(id)) {
            return Err(duplicate_failure(
                &vault,
                group,
                title.as_str(),
                hidden(&summary, StandardField::Title),
                &existing,
            ));
        }
    }
    if !vault.move_entry(id, group).map_err(write_failure)? {
        return emit("nothing changed; the entry is there already\n", None, false);
    }
    save(&mut vault, &args.save)?;
    emit(
        &format!("moved to `{}`\n", group_text(&vault, group)),
        None,
        true,
    )
}

// ---- passwd --------------------------------------------------------------------------------

/// Whether two paths are the same file: the same canonical path, and on unix the same device and
/// inode (which catches a hard link, and a symbolic link whatever it is called).
fn same_file(a: &Path, b: &Path) -> bool {
    if let (Ok(a), Ok(b)) = (a.canonicalize(), b.canonicalize())
        && a == b
    {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a), Ok(b)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            return a.dev() == b.dev() && a.ino() == b.ino();
        }
    }
    false
}

/// Refuse a new key file that is the database, its backup or its lock file: the save would
/// replace the key's bytes and lock the user out of the database for good. The names are worked
/// out from the path as given and from where a symbolic link leads (the backup and the lock file
/// are next to the real file).
fn refuse_database_as_key_file(database: &Path, key: &Path) -> Result<(), Failure> {
    // A key file that cannot be reached is reported by the reading of it.
    let Ok(key_real) = key.canonicalize() else {
        return Ok(());
    };
    let mut bases = vec![database.to_path_buf()];
    if let Ok(real) = database.canonicalize()
        && real != database
    {
        bases.push(real);
    }
    let refuse = |what: &str| {
        Failure::new(
            exit::USAGE,
            format!(
                "the new key file {} is {what}: saving would replace its content and lock the \
                 database for good; nothing was changed",
                neutralize(&key.display().to_string())
            ),
        )
    };
    for base in &bases {
        if same_file(&key_real, base) {
            return Err(refuse("the database itself"));
        }
        let Some(name) = base.file_name() else {
            continue;
        };
        let mut backup = name.to_os_string();
        backup.push(".bak");
        if same_file(&key_real, &base.with_file_name(backup)) {
            return Err(refuse("the backup of the database"));
        }
        let mut lock = OsString::from(".");
        lock.push(name);
        lock.push(".lock");
        if same_file(&key_real, &base.with_file_name(lock)) {
            return Err(refuse("the lock file of the database"));
        }
        // The lock file of a name too long for the file system is named by a hash of it.
        if key_real.parent() == base.parent().and_then(|p| p.canonicalize().ok()).as_deref()
            && key_real
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".keedex-") && n.ends_with(".lock"))
        {
            return Err(refuse("a lock file of the database's folder"));
        }
    }
    Ok(())
}

/// The refusal of an empty new master password.
fn empty_new_password() -> Failure {
    Failure::new(
        exit::USAGE,
        "the new master password is empty, and a database that opens with an empty password is \
         open to anybody; give --no-new-password to have none (a key file is needed then); \
         nothing was changed",
    )
}

pub fn passwd(args: PasswdArgs) -> Result<(), Failure> {
    if args.keep_password && args.new_key_file.is_none() && !args.remove_key_file {
        return Err(Failure::new(
            exit::USAGE,
            "--keep-password changes nothing without --new-key-file or --remove-key-file",
        ));
    }
    if args.remove_key_file && args.open.key_file.is_none() {
        return Err(Failure::new(
            exit::USAGE,
            "--remove-key-file needs the database to have been opened with its key file (-k): \
             without one there is none to remove; nothing was changed",
        ));
    }
    // What the database will be protected by is known from the arguments alone, so a command
    // that would leave it with nothing, or change nothing, costs no prompt.
    let has_password = !args.no_new_password && (!args.keep_password || !args.open.no_password);
    let has_key_file =
        !args.remove_key_file && (args.new_key_file.is_some() || args.open.key_file.is_some());
    if !has_password && !has_key_file {
        return Err(Failure::new(
            exit::USAGE,
            "the database would have neither a password nor a key file; nothing was changed",
        ));
    }
    if args.no_new_password
        && args.open.no_password
        && args.new_key_file.is_none()
        && !args.remove_key_file
    {
        return Err(Failure::new(
            exit::USAGE,
            "the database has no password already, so --no-new-password changes nothing",
        ));
    }
    // An empty new password given by the environment is known now, and costs no prompt.
    if !args.keep_password
        && !args.no_new_password
        && let Some(new) = env_secret("KEEDEX_NEW_PASSWORD")?
        && new.is_empty()
    {
        return Err(empty_new_password());
    }
    // The key file to be is read first, so that a bad path costs no prompt.
    let new_key_file = match &args.new_key_file {
        Some(path) => {
            refuse_database_as_key_file(&args.open.database, path)?;
            Some(read_key_file(path)?)
        }
        None => None,
    };
    let (options, key_file, env_password) = prepare_open(&args.open)?;
    if args.keep_password && new_key_file.is_some() && new_key_file == key_file {
        return Err(Failure::new(
            exit::USAGE,
            "the new key file has the very content of the current one, so nothing would change",
        ));
    }
    let old_password = master_password(args.open.no_password, env_password)?;
    let had_password = old_password.is_some();
    let had_key_file = key_file.is_some();
    let current = build_credentials(old_password.clone(), key_file.clone());
    let mut vault = Vault::open_with(&args.open.database, &current, &options)?;
    drop(current);

    let key_file: Option<Zeroizing<Vec<u8>>> = if args.remove_key_file {
        None
    } else {
        new_key_file.or(key_file)
    };
    let password = if args.keep_password {
        old_password
    } else if args.no_new_password {
        None
    } else {
        let new = read_secret("the new master password", "KEEDEX_NEW_PASSWORD")?;
        if new.is_empty() {
            return Err(empty_new_password());
        }
        Some(new)
    };
    expect_end_of_input()?;

    let mut changed: Vec<&str> = Vec::new();
    if args.no_new_password {
        if had_password {
            changed.push("the master password was removed");
        }
    } else if !args.keep_password {
        changed.push(if had_password {
            "the master password was changed"
        } else {
            "the master password was set"
        });
    }
    if args.new_key_file.is_some() {
        changed.push(if had_key_file {
            "the key file was replaced"
        } else {
            "the key file was added"
        });
    } else if args.remove_key_file {
        changed.push("the key file was removed");
    }
    let mut what = changed.join(" and ");
    if password.is_none() {
        what.push_str("; the database is protected by the key file alone");
    }
    vault
        .set_credentials(build_credentials(password, key_file))
        .map_err(write_failure)?;
    save(&mut vault, &args.save)?;

    // The old credentials still open the copies that are not this file.
    let backup = vault.backup_path().filter(|path| path.exists());
    let mut warning =
        String::from("the old password (and key file) still open older copies of this database:");
    match (&backup, args.delete_backup) {
        (Some(path), true) => match vault.remove_backup() {
            Ok(true) => note(&format!(
                "keedex: deleted the backup {}\n",
                neutralize(&path.display().to_string())
            )),
            Ok(false) => {}
            Err(error) => {
                warning.push_str(&format!(
                    "\nthe backup {} could not be deleted: {error}",
                    path.display()
                ));
            }
        },
        (Some(path), false) => warning.push_str(&format!(
            "\nthe backup {} (--delete-backup removes it)",
            path.display()
        )),
        (None, _) => {}
    }
    warning.push_str("\nthe version history of any cloud or sync service that holds the file");
    warn(&warning);
    emit(&format!("{what}\n"), None, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_merge_line_says_when_versions_of_ours_were_filed_and_saved() {
        let mut merge = MergeSummary::default();
        assert_eq!(merge_line(&merge, true), "");
        merge.owed_versions = 1;
        assert_eq!(
            merge_line(&merge, true),
            "keedex: 1 version of your own that the file on disk lacked was put in the history and saved\n"
        );
        merge.owed_versions = 3;
        assert_eq!(
            merge_line(&merge, true),
            "keedex: 3 versions of your own that the file on disk lacked were put in the history and saved\n"
        );
    }

    #[test]
    fn the_merge_line_does_not_say_saved_when_the_save_failed() {
        let mut merge = MergeSummary::default();
        merge.owed_versions = 1;
        assert_eq!(
            merge_line(&merge, false),
            "keedex: 1 version of your own that the file on disk lacked was put in the history, but the save failed: it is not in the file\n"
        );
        merge.owed_versions = 2;
        assert_eq!(
            merge_line(&merge, false),
            "keedex: 2 versions of your own that the file on disk lacked were put in the history, but the save failed: they are not in the file\n"
        );
    }

    #[test]
    fn the_merge_line_counts_only_the_owed_versions_the_conflict_line_does_not_cover() {
        let mut merge = MergeSummary::default();
        merge.conflicts = vec![vault::EntryId::from_uuid(uuid::Uuid::from_u128(1))];
        merge.owed_versions = 1;
        merge.owed_in_conflicts = 1;
        let line = merge_line(&merge, true);
        assert!(line.contains("1 entry differed"), "{line}");
        assert!(!line.contains("of your own"), "{line}");
        merge.owed_versions = 3;
        let line = merge_line(&merge, true);
        assert!(
            line.contains("2 versions of your own that the file on disk lacked were put in the history and saved"),
            "{line}"
        );
    }

    #[test]
    fn a_field_is_split_at_the_first_equals_sign() {
        assert_eq!(
            parse_field("Name=value"),
            Ok(("Name".to_string(), "value".to_string()))
        );
        assert_eq!(
            parse_field("Name=a=b"),
            Ok(("Name".to_string(), "a=b".to_string()))
        );
        assert_eq!(
            parse_field("Name="),
            Ok(("Name".to_string(), String::new()))
        );
        assert!(parse_field("=value").is_err());
        assert!(parse_field("novalue").is_err());
    }

    #[test]
    fn the_top_group_is_a_lone_slash() {
        assert_eq!(parse_group_spec("/").unwrap(), Vec::<String>::new());
        assert_eq!(parse_group_spec("A/B").unwrap(), ["A", "B"]);
        assert_eq!(parse_group_spec("/A/B").unwrap(), ["A", "B"]);
        assert_eq!(parse_group_spec("A\\/B").unwrap(), ["A/B"]);
        let failure = parse_group_spec("A\\x").unwrap_err();
        assert_eq!(failure.code, exit::USAGE);
        for bad in ["", "//", "A//B", "A/", "/A/"] {
            let failure = parse_group_spec(bad).unwrap_err();
            assert_eq!(failure.code, exit::USAGE, "{bad:?}");
            assert!(failure.message.contains("empty name"), "{bad:?}");
        }
        // A character a file cannot hold in a group name is known without a database.
        assert_eq!(parse_group_spec("A\u{1}/B").unwrap_err().code, exit::USAGE);
    }

    #[test]
    fn what_the_arguments_hold_is_checked_the_way_the_vault_would() {
        assert!(check_text("tab\tand\nbreak ünï 😀", TextInput::Notes).is_ok());
        assert!(check_text("bell\u{7}", TextInput::Notes).is_err());
        assert!(check_text("\u{FFFE}", TextInput::Notes).is_err());
        assert!(check_field_names(["A", "B c"]).is_ok());
        for bad in [
            vec![""],
            vec![" "],
            vec!["Title"],
            vec!["URL"],
            vec!["otp"],
            vec!["TimeOtp-Secret-Base32"],
            vec![" lead"],
            vec!["A", "A"],
        ] {
            let failure = check_field_names(bad.iter().copied()).unwrap_err();
            assert_eq!(failure.code, exit::USAGE, "{bad:?}");
        }
    }

    #[test]
    fn output_that_cannot_be_written_is_quiet_only_when_nothing_is_lost() {
        let broken = |delivered_lines| OutError {
            error: io::ErrorKind::BrokenPipe.into(),
            delivered_lines,
        };
        // One line of text and no secret: a reader that took it and left is no failure; one that
        // took nothing is, and the message says the change was saved.
        assert_eq!(output_failure(&broken(1), 1, false, true), Failure::quiet());
        let failure = output_failure(&broken(0), 1, false, true);
        assert_eq!(failure.code, exit::OTHER);
        assert!(failure.message.contains("the change was saved"));
        assert!(!failure.message.contains("password"));
        // A generated password that was not delivered is never quiet, however much was.
        let failure = output_failure(&broken(1), 1, true, true);
        assert_eq!(failure.code, exit::OTHER);
        assert!(
            failure
                .message
                .contains("generated password was not delivered")
        );
        let failure = output_failure(&broken(0), 1, true, true);
        assert!(
            failure
                .message
                .contains("generated password was not delivered")
        );
        // Delivered in full: nothing to report (the error would be after the last line).
        assert_eq!(output_failure(&broken(2), 1, true, true), Failure::quiet());
        let other = output_failure(
            &OutError {
                error: io::Error::other("disk full"),
                delivered_lines: 5,
            },
            1,
            false,
            true,
        );
        assert!(other.message.contains("disk full"));
    }

    #[test]
    fn text_the_file_cannot_hold_names_the_input_and_never_the_text() {
        for what in [
            TextInput::Title,
            TextInput::UserName,
            TextInput::Password,
            TextInput::Url,
            TextInput::Notes,
            TextInput::Tag,
            TextInput::FieldName,
            TextInput::FieldValue,
            TextInput::OneTimePassword,
            TextInput::GroupName,
        ] {
            let failure = write_failure(Error::InvalidText { what });
            assert_eq!(failure.code, exit::USAGE);
            assert!(
                failure
                    .message
                    .contains("a character a database cannot store")
                    && failure.message.contains("nothing was written"),
                "{}",
                failure.message
            );
        }
        let failure = write_failure(Error::InvalidText {
            what: TextInput::Notes,
        });
        assert!(
            failure.message.starts_with("--notes holds"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn field_names_and_one_time_passwords_the_vault_refuses_are_usage_errors() {
        let failure = write_failure(Error::InvalidFieldName("otp\u{1b}".into()));
        assert_eq!(failure.code, exit::USAGE);
        assert!(
            failure.message.contains("`otp\\u{1B}`"),
            "{}",
            failure.message
        );
        let failure = write_failure(Error::Totp(vault::TotpError::InvalidBase32));
        assert_eq!(failure.code, exit::USAGE);
        assert!(failure.message.contains("one-time password"));
        // Everything else is the generic mapping.
        assert_eq!(write_failure(Error::FileChanged).code, exit::FILE_CHANGED);
        assert_eq!(write_failure(Error::Busy).code, exit::BUSY);
        assert_eq!(
            write_failure(Error::WrongCredentials).code,
            exit::CREDENTIALS
        );
    }

    #[test]
    fn a_missing_group_says_how_to_make_it_only_when_that_would_help() {
        let missing = Failure::new(exit::NOT_FOUND, "no group `A`");
        let hinted = missing_group_hint(missing, false);
        assert!(
            hinted
                .message
                .ends_with("--create-groups to make the groups of the path")
        );
        assert_eq!(hinted.code, exit::NOT_FOUND);
        let same = missing_group_hint(Failure::new(exit::NOT_FOUND, "no group `A`"), true);
        assert_eq!(same.message, "no group `A`");
        let other = missing_group_hint(Failure::new(exit::AMBIGUOUS, "x"), false);
        assert_eq!(other.message, "x");
    }

    #[test]
    fn deletions_are_described_in_words() {
        assert_eq!(
            deletion_text(Deletion::Recycled),
            "moved to the recycle bin\n"
        );
        assert_eq!(deletion_text(Deletion::Permanent), "deleted permanently\n");
    }

    #[test]
    fn the_lines_of_a_warning_are_neutralised_and_indented() {
        assert_eq!(
            warning_text("first \u{1b}[31m\nsecond\tline"),
            "keedex: warning: first \\u{1B}[31m\n  second\\tline\n"
        );
    }
}
