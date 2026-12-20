//! The commands that change a database: `add`, `edit`, `rm`, `rmdir`, `mkdir`, `mv` and
//! `passwd`. Each opens the database, resolves what it was asked about, reads the secrets it
//! needs (see `secrets`), makes the change through the vault in memory, and only then saves
//! once. A command that changes nothing does not save, and says so.

use std::path::PathBuf;

use clap::Args;
use vault::{
    Deletion, EntryChanges, EntryId, Error, FieldRef, Filter, GroupId, GroupNode, NewEntry,
    NewField, NewGroup, PasswordPolicy, SaveOutcome, Secret, StandardField, TextInput, TotpChange,
    Vault,
};
use zeroize::Zeroizing;

use crate::out::{OutError, SecretOut};
use crate::secrets::{into_secret, read_secret};
use crate::text::{join_path, neutralize, parse_path};
use crate::{
    Failure, Open, build_credentials, exit, generator_failure, hidden, master_password, note,
    open_vault, parse_entry_spec, prepare_open, read_key_file, resolve_entry,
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

    /// Use this file as the key file from now on (an existing file; the database needs it to
    /// open).
    #[arg(long, value_name = "PATH", conflicts_with = "remove_key_file")]
    pub new_key_file: Option<PathBuf>,

    /// The database needs no key file from now on.
    #[arg(long)]
    pub remove_key_file: bool,

    /// Keep the current password (nothing is read for a new one). Only the key file changes.
    #[arg(long, conflicts_with = "no_new_password")]
    pub keep_password: bool,

    /// The database has no password from now on (a key file is needed). Nothing is read.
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

/// A failure to write the output after the database had been saved (or when nothing needed
/// saving).
fn out_error(saved: bool) -> impl Fn(OutError) -> Failure {
    move |error| {
        let saved = if saved { " (the change was saved)" } else { "" };
        Failure::new(
            exit::OTHER,
            format!("cannot write the output: {}{saved}", error.error),
        )
    }
}

/// Print the result line(s) of a command, and a secret line after them when one is given.
fn emit(text: &str, secret: Option<&Secret>, saved: bool) -> Result<(), Failure> {
    let fail = out_error(saved);
    let mut out = SecretOut::open().map_err(&fail)?;
    out.text(text).map_err(&fail)?;
    if let Some(secret) = secret {
        out.secret_line(secret.expose()).map_err(&fail)?;
    }
    out.finish().map_err(&fail)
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
    match vault.save().map_err(write_failure)? {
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

// ---- groups --------------------------------------------------------------------------------

/// The group path an argument spells: `/` is the top group (no names), anything else a path as
/// `list` prints it. A malformed escape is a usage error, which can be reported before the
/// database is opened.
fn parse_group_spec(spec: &str) -> Result<Vec<String>, Failure> {
    if spec == "/" {
        return Ok(Vec::new());
    }
    parse_path(spec).map_err(|e| {
        Failure::new(
            exit::USAGE,
            format!(
                "`{}` is neither a group ID nor a valid path: {e}",
                neutralize(spec)
            ),
        )
    })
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

/// The group at the path `names` below the top group. With `create`, groups that are missing are
/// made (and their paths added to `created`); otherwise a missing one is "not found".
fn walk_groups(
    vault: &mut Vault,
    names: &[String],
    create: bool,
    created: &mut Vec<String>,
) -> Result<GroupId, Failure> {
    let mut current = vault.groups().root.id;
    let mut walked: Vec<String> = Vec::new();
    for name in names {
        walked.push(name.clone());
        let found = children_named(vault, current, name);
        match found.as_slice() {
            [one] => current = *one,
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
                    message.push_str(&format!("\n  {id}"));
                }
                return Err(Failure::new(exit::AMBIGUOUS, message));
            }
        }
    }
    Ok(current)
}

/// The group the user named: by ID when `spec` is one and a group has it, otherwise by path.
fn resolve_group(vault: &mut Vault, spec: &str, names: &[String]) -> Result<GroupId, Failure> {
    if let Ok(id) = spec.parse::<GroupId>()
        && vault.group(id).is_ok()
    {
        return Ok(id);
    }
    walk_groups(vault, names, false, &mut Vec::new())
}

/// The path of a group as `list` prints it; the top group is `/`.
fn group_text(vault: &Vault, id: GroupId) -> String {
    match vault.group(id) {
        Ok(view) if !view.path.is_empty() => join_path(&view.path),
        _ => "/".to_string(),
    }
}

/// The ID of an entry of `group` that has this title, other than `except`. A protected title is
/// read to be compared.
fn entry_with_title(
    vault: &Vault,
    group: GroupId,
    title: &str,
    except: Option<EntryId>,
) -> Option<EntryId> {
    vault
        .entries(Filter::InGroup(group))
        .into_iter()
        .filter(|entry| Some(entry.id) != except)
        .find(|entry| {
            if hidden(entry, StandardField::Title) {
                vault
                    .reveal(entry.id, &FieldRef::Title)
                    .is_ok_and(|found| found.expose() == title)
            } else {
                entry.title == title
            }
        })
        .map(|entry| entry.id)
}

fn duplicate_failure(vault: &Vault, group: GroupId, title: &str, existing: EntryId) -> Failure {
    Failure::new(
        exit::OTHER,
        format!(
            "there is an entry titled `{}` in `{}` already ({existing}); give --allow-duplicate \
             to have another one",
            neutralize(title),
            group_text(vault, group)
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
    let mut names = parse_path(&args.path).map_err(|e| {
        Failure::new(
            exit::USAGE,
            format!("`{}` is not a valid path: {e}", neutralize(&args.path)),
        )
    })?;
    let title = names.pop().expect("a path has at least one name");
    if title.is_empty() {
        return Err(Failure::new(
            exit::USAGE,
            "the path ends in a `/`: it must end with the title of the entry",
        ));
    }
    let mut vault = open_vault(&args.open)?;
    let mut created = Vec::new();
    let group = walk_groups(&mut vault, &names, args.create_groups, &mut created)
        .map_err(|failure| missing_group_hint(failure, args.create_groups))?;
    if !args.allow_duplicate
        && let Some(existing) = entry_with_title(&vault, group, &title, None)
    {
        return Err(duplicate_failure(&vault, group, &title, existing));
    }

    // Everything that can be refused is refused: only now are the secrets asked for.
    let mut shown = None;
    let password = match (&args.generate, args.empty_password) {
        (Some(length), _) => {
            let password = generated(*length)?;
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

    let id = vault.add_entry(group, entry).map_err(write_failure)?;
    save(&mut vault, &args.save)?;
    for path in &created {
        note(&format!("made the group `{path}`\n"));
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

    let mut vault = open_vault(&args.open)?;
    let id = resolve_entry(&vault, &args.entry, &spec)?;
    let target = match (&args.move_to, &move_names) {
        (Some(spec), Some(names)) => Some(resolve_group(&mut vault, spec, names)?),
        _ => None,
    };

    // A title or a move that would put two entries of one title in a group is refused.
    let summary = vault.entry(id)?.summary;
    let current_title = if hidden(&summary, StandardField::Title) {
        vault
            .reveal(id, &FieldRef::Title)
            .map(|title| title.expose().to_owned())
            .unwrap_or_default()
    } else {
        summary.title.clone()
    };
    let new_title = args.title.clone().unwrap_or_else(|| current_title.clone());
    let new_group = target.unwrap_or(summary.group);
    let relocates = new_title != current_title || new_group != summary.group;
    if relocates
        && !args.allow_duplicate
        && let Some(existing) = entry_with_title(&vault, new_group, &new_title, Some(id))
    {
        return Err(duplicate_failure(&vault, new_group, &new_title, existing));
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
    if let Some(length) = args.generate {
        let password = generated(length)?;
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

    let updated = vault.update_entry(id, changes).map_err(write_failure)?;
    let moved = match target {
        Some(group) => vault.move_entry(id, group).map_err(write_failure)?,
        None => false,
    };
    if !(updated || moved) {
        return emit("nothing changed; the database was not saved\n", None, false);
    }
    save(&mut vault, &args.save)?;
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
        vault.delete_entry(id).map_err(write_failure)?
    };
    save(&mut vault, &args.save)?;
    if deletion == Deletion::Permanent && !args.permanent {
        note(
            "keedex: the entry was in the recycle bin, or the database has no recycle bin, so it \
             was not kept\n",
        );
    }
    emit(deletion_text(deletion), None, true)
}

pub fn rmdir(args: RmdirArgs) -> Result<(), Failure> {
    let names = parse_group_spec(&args.group)?;
    let mut vault = open_vault(&args.open)?;
    let id = resolve_group(&mut vault, &args.group, &names)?;
    let deletion = if args.permanent {
        vault
            .delete_group_permanently(id)
            .map_err(write_failure)
            .map(|()| Deletion::Permanent)?
    } else {
        vault.delete_group(id).map_err(write_failure)?
    };
    save(&mut vault, &args.save)?;
    if deletion == Deletion::Permanent && !args.permanent {
        note(
            "keedex: the group was in the recycle bin, or the database has no recycle bin, so it \
             was not kept\n",
        );
    }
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
        walk_groups(&mut vault, &names, true, &mut created)?
    } else {
        // The parent has to exist, and so does not the group.
        let (name, parents) = names.split_last().expect("the path is not empty");
        let parent = walk_groups(&mut vault, parents, false, &mut Vec::new())?;
        if !children_named(&vault, parent, name).is_empty() {
            return Err(Failure::new(
                exit::OTHER,
                format!(
                    "the group `{}` exists already; -p accepts that",
                    join_path(&names)
                ),
            ));
        }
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
    let group = resolve_group(&mut vault, &args.group, &names)?;
    let summary = vault.entry(id)?.summary;
    if group == summary.group {
        return emit("nothing changed; the entry is there already\n", None, false);
    }
    if !args.allow_duplicate {
        let title = if hidden(&summary, StandardField::Title) {
            vault
                .reveal(id, &FieldRef::Title)
                .map(|title| title.expose().to_owned())
                .unwrap_or_default()
        } else {
            summary.title.clone()
        };
        if let Some(existing) = entry_with_title(&vault, group, &title, Some(id)) {
            return Err(duplicate_failure(&vault, group, &title, existing));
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

pub fn passwd(args: PasswdArgs) -> Result<(), Failure> {
    if args.keep_password && args.new_key_file.is_none() && !args.remove_key_file {
        return Err(Failure::new(
            exit::USAGE,
            "--keep-password changes nothing without --new-key-file or --remove-key-file",
        ));
    }
    // The key file to be is read first, so that a bad path costs no prompt.
    let new_key_file = match &args.new_key_file {
        Some(path) => Some(read_key_file(path)?),
        None => None,
    };
    let (options, key_file, env_password) = prepare_open(&args.open)?;
    let old_password = master_password(args.open.no_password, env_password)?;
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
        Some(read_secret(
            "the new master password",
            "KEEDEX_NEW_PASSWORD",
        )?)
    };
    if password.is_none() && key_file.is_none() {
        return Err(Failure::new(
            exit::USAGE,
            "the database would have neither a password nor a key file; nothing was changed",
        ));
    }
    let mut changed = Vec::new();
    if args.no_new_password {
        changed.push("the master password was removed");
    } else if !args.keep_password {
        changed.push("the master password was changed");
    }
    if args.new_key_file.is_some() {
        changed.push("the key file was changed");
    } else if args.remove_key_file {
        changed.push("the key file was removed");
    }
    let what = changed.join(" and ");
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
        assert_eq!(parse_group_spec("A\\/B").unwrap(), ["A/B"]);
        let failure = parse_group_spec("A\\x").unwrap_err();
        assert_eq!(failure.code, exit::USAGE);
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
