//! The editing side of the worker: what the entry form starts from and sends back, the entry
//! actions (delete, restore, empty the bin), and saving.
//!
//! Every change is a command with a request id; the answer says whether the vault took it, and if
//! not, which field of the form to blame (the vault's own message). Saving is automatic: a command
//! that changed the vault leaves it dirty, and [`Session::flush`] (called by the thread loop after
//! a batch of commands, so several changes in the queue are saved once) writes it with the vault's
//! safe save. Nothing here merges, validates a format or touches history: that is all the vault.
//!
//! # What happens when the file was changed by another program
//!
//! [`save_current`] is the one place that decides. Today the vault's `save` answers
//! `Error::FileChanged`, and this function reports it as [`FailureKind::FileChanged`]; the shell
//! then asks the user (reload from disk, or overwrite). When the vault's `save` merges the
//! changed file by itself and returns a summary, only this function changes: it passes the
//! summary on, and the `FileChanged` arm (with the two resolutions in [`Session::resolve`]) goes.

use std::path::{Path, PathBuf};

use vault::{
    EntryChanges, EntryId, Error, FieldRef, GroupId, NewEntry, NewField, Secret, TextInput,
    TotpChange, Vault,
};

use super::{Open, Session, recovery, stamp_of};
use crate::worker::{Event, Field};

// ---- the form's data ------------------------------------------------------------------------

/// Which entry a form is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormTarget {
    /// A new entry in this group (`None`: the root group).
    New {
        group: Option<GroupId>,
    },
    Edit(EntryId),
}

/// A group an entry can be put in: its name and how deep it is (to indent the list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupChoice {
    pub id: GroupId,
    pub name: String,
    pub depth: u32,
}

/// A custom field as the form starts: a protected field's value is held back until it is asked
/// for (see [`Command::ReadFormField`](super::Command)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSeed {
    pub name: String,
    pub protected: bool,
    pub value: Option<String>,
}

/// What the form starts from. The password is never in it: the form asks for it (alone) when the
/// person wants to see it, and a new entry starts without one.
#[derive(Debug)]
pub struct FormSeed {
    pub target: FormTarget,
    pub title: String,
    pub username: String,
    pub url: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub group: GroupId,
    pub groups: Vec<GroupChoice>,
    pub has_password: bool,
    pub has_totp: bool,
    pub fields: Vec<FieldSeed>,
    pub attachments: Vec<(String, u64)>,
}

/// What the user did to the one-time code in the form.
#[derive(Debug, Clone)]
pub enum TotpEdit {
    Keep,
    /// An `otpauth://` address or a base32 secret; the vault checks it.
    Set(Secret),
    Clear,
}

/// A custom field as the form sends it back.
#[derive(Debug, Clone)]
pub struct SubmitField {
    /// The name it had when the form was opened; `None` for a field added in the form.
    pub original: Option<String>,
    pub name: String,
    /// `None`: the value was not loaded or changed (a protected value that was left alone).
    pub value: Option<Secret>,
    pub protected: bool,
    pub was_protected: bool,
}

/// Everything the form sends on Save.
#[derive(Debug)]
pub struct Submit {
    pub title: String,
    pub username: String,
    pub url: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub group: GroupId,
    /// `None` leaves the password as it is (for a new entry: none).
    pub password: Option<Secret>,
    pub totp: TotpEdit,
    pub fields: Vec<SubmitField>,
    /// Names of custom fields the form had when it was opened and no longer has.
    pub removed_fields: Vec<String>,
    pub removed_attachments: Vec<String>,
    /// Files to attach; read here, at the moment of saving.
    pub added_attachments: Vec<PathBuf>,
}

/// Which place on the form an error belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormSpot {
    Title,
    UserName,
    Password,
    Url,
    Notes,
    Tags,
    Totp,
    /// A custom field, by the name it has in the form.
    Field(String),
    /// The custom fields in general (a value the vault refused, which one is not said).
    Fields,
    Attachments,
    Group,
    /// Nothing in particular.
    Form,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormError {
    pub spot: FormSpot,
    /// The vault's message.
    pub message: String,
}

/// The form's Save was not taken. The vault checks the whole form before it changes anything, so
/// a refusal changes nothing: the lists are as they were and the form can be fixed and saved
/// again, or discarded.
#[derive(Debug)]
pub struct Rejection {
    pub errors: Vec<FormError>,
}

/// Where an error of the vault belongs on the form.
pub fn spot_of(error: &Error, fields: &[SubmitField]) -> FormSpot {
    match error {
        Error::InvalidText { what } => match what {
            TextInput::Title => FormSpot::Title,
            TextInput::UserName => FormSpot::UserName,
            TextInput::Password => FormSpot::Password,
            TextInput::Url => FormSpot::Url,
            TextInput::Notes => FormSpot::Notes,
            TextInput::Tag => FormSpot::Tags,
            TextInput::OneTimePassword => FormSpot::Totp,
            TextInput::AttachmentName => FormSpot::Attachments,
            TextInput::FieldName | TextInput::FieldValue => FormSpot::Fields,
            _ => FormSpot::Form,
        },
        Error::InvalidFieldName(name) => {
            if fields.iter().any(|f| &f.name == name) {
                FormSpot::Field(name.clone())
            } else {
                FormSpot::Fields
            }
        }
        Error::FieldNotFound => FormSpot::Fields,
        Error::Totp(_) => FormSpot::Totp,
        Error::AttachmentExists(_)
        | Error::AttachmentNotFound(_)
        | Error::InvalidAttachmentName(_)
        | Error::AttachmentTooLarge { .. } => FormSpot::Attachments,
        Error::GroupNotFound(_) | Error::InvalidMove(_) => FormSpot::Group,
        _ => FormSpot::Form,
    }
}

fn error_at(error: &Error, fields: &[SubmitField]) -> FormError {
    FormError {
        spot: spot_of(error, fields),
        message: capitalised(&error.to_string()),
    }
}

/// The vault's messages start in lower case; a message shown by itself starts with a capital.
pub fn capitalised(message: &str) -> String {
    let mut chars = message.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

// ---- saving ---------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// The file was changed by another program since it was read.
    FileChanged,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveFailure {
    pub kind: FailureKind,
    /// The vault's message.
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveEvent {
    /// A save has started.
    Saving,
    Saved {
        /// The file was written but no new `.bak` could be made.
        without_backup: bool,
    },
    Failed(SaveFailure),
}

/// What to do after the vault is saved, when the user asked to leave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intent {
    Lock,
    Quit,
}

/// How the user decided about a file that was changed by another program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// Read the file again; unsaved changes are dropped.
    Reload,
    /// Save anyway; the other program's version is replaced (kept as `.bak` if the vault can).
    Overwrite,
}

/// THE place that decides what saving does when the file on disk is not the one the vault read.
///
/// Today: nothing is written and the answer is [`FailureKind::FileChanged`], for the shell to ask
/// the user. When the vault's `save` merges the two files itself (and returns a summary of what it
/// merged), this is the one function to change.
pub fn save_current(vault: &mut Vault) -> Result<vault::SaveOutcome, SaveFailure> {
    vault.save().map_err(|error| SaveFailure {
        kind: match error {
            Error::FileChanged => FailureKind::FileChanged,
            _ => FailureKind::Other,
        },
        message: plain_message(&error),
    })
}

/// What a failed save says, in plain words. The vault's own text names the temporary file it
/// could not make (`.keedex-<hex>.tmp`), which says nothing to a person: that is the folder.
pub fn plain_message(error: &Error) -> String {
    match error {
        Error::Io { path, source } => {
            let what = source.kind().to_string();
            let is_scratch = path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(".keedex-"));
            match (is_scratch, path.parent()) {
                (true, Some(folder)) => {
                    format!("Cannot write to the folder {}: {what}", folder.display())
                }
                _ => format!("Cannot write {}: {what}", path.display()),
            }
        }
        other => capitalised(&other.to_string()),
    }
}

impl Open {
    /// Save what is unsaved, telling the shell. Returns whether the vault is saved now.
    pub(super) fn save(&mut self, emit: &mut dyn FnMut(Event)) -> bool {
        emit(Event::Save(SaveEvent::Saving));
        let result = save_current(&mut self.vault);
        self.after_save(result, emit)
    }

    fn after_save(
        &mut self,
        result: Result<vault::SaveOutcome, SaveFailure>,
        emit: &mut dyn FnMut(Event),
    ) -> bool {
        match result {
            Ok(outcome) => {
                self.failure = None;
                // The file is ours now: a check of it must not call that a change.
                if let Some(path) = self.vault.path() {
                    self.stamp = stamp_of(path);
                }
                emit(Event::Save(SaveEvent::Saved {
                    without_backup: outcome == vault::SaveOutcome::SavedWithoutBackup,
                }));
                true
            }
            Err(failure) => {
                self.failure = Some(failure.clone());
                emit(Event::Save(SaveEvent::Failed(failure)));
                false
            }
        }
    }
}

impl Session {
    /// Save what the commands of this batch changed. Called after a batch (see `spawn_with`), so
    /// that several changes that were queued together are written once. A file that is waiting
    /// for the user's decision (changed by another program) is not tried again by itself.
    pub fn flush(&mut self, emit: &mut dyn FnMut(Event)) {
        let Some(open) = self.open.as_mut() else {
            return;
        };
        // Only what a command of this batch changed is saved: a save that failed is not tried
        // again by every later batch, but by "Retry" (or by the next change).
        if !std::mem::take(&mut open.wants_save) || !open.vault.is_dirty() {
            return;
        }
        if open
            .failure
            .as_ref()
            .is_some_and(|f| f.kind == FailureKind::FileChanged)
        {
            return;
        }
        open.save(emit);
    }

    /// "Retry" on a failed save.
    pub(super) fn retry_save(&mut self, emit: &mut dyn FnMut(Event)) {
        if let Some(open) = self.open.as_mut() {
            if open.vault.is_dirty() {
                open.save(emit);
            } else {
                // Nothing left to save (it was dealt with meanwhile): the failure is over.
                open.failure = None;
                emit(Event::Save(SaveEvent::Saved {
                    without_backup: false,
                }));
            }
        }
    }

    /// The user's answer to a file changed by another program.
    pub(super) fn resolve(
        &mut self,
        how: Resolution,
        confirmed: bool,
        emit: &mut dyn FnMut(Event),
    ) {
        let Some(open) = self.open.as_mut() else {
            return;
        };
        // Reading the file again drops what is unsaved: only after the person said so.
        if how == Resolution::Reload && !confirmed && open.vault.is_dirty() {
            emit(Event::ReloadNeedsConfirm);
            return;
        }
        match how {
            Resolution::Overwrite => {
                emit(Event::Save(SaveEvent::Saving));
                let result = open.vault.save_overwriting().map_err(|error| SaveFailure {
                    kind: FailureKind::Other,
                    message: plain_message(&error),
                });
                open.after_save(result, emit);
            }
            Resolution::Reload => match open.vault.reload() {
                Ok(()) => {
                    open.failure = None;
                    if let Some(path) = open.vault.path() {
                        open.stamp = stamp_of(path);
                    }
                    emit(Event::Reloaded {
                        sidebar: open.sidebar(),
                    });
                }
                Err(error) => emit(Event::EditFailed(format!(
                    "Cannot read the file again: {error}"
                ))),
            },
        }
    }

    /// Lock or quit: save first if there is anything unsaved. If that fails, the vault stays open
    /// and the shell is told, to ask the user.
    pub(super) fn close(&mut self, intent: Intent, emit: &mut dyn FnMut(Event)) {
        if let Some(open) = self.open.as_mut()
            && open.vault.is_dirty()
            && !open.save(emit)
        {
            let failure = open.failure.clone().unwrap_or(SaveFailure {
                kind: FailureKind::Other,
                message: "The database could not be saved.".into(),
            });
            emit(Event::CloseBlocked { intent, failure });
            return;
        }
        // The vault is gone: the screen can follow at once; our text leaves the clipboard after.
        self.open = None;
        emit(Event::Locked);
        emit(Event::Closed(intent));
        self.clear_clipboard_now(emit);
    }

    /// The automatic lock (see `Command::AutoLock`).
    pub(super) fn auto_lock(&mut self, emit: &mut dyn FnMut(Event)) {
        self.auto_lock_with(recovery::app_folder().as_deref(), emit);
    }

    /// [`Session::auto_lock`], with the folder for a copy that cannot go beside the file.
    pub(super) fn auto_lock_with(
        &mut self,
        fallback: Option<&std::path::Path>,
        emit: &mut dyn FnMut(Event),
    ) {
        if let Some(open) = self.open.as_mut()
            && open.vault.is_dirty()
            && !open.save(emit)
        {
            let failure = open.failure.clone().unwrap_or(SaveFailure {
                kind: FailureKind::Other,
                message: "The database could not be saved.".into(),
            });
            let database = open.vault.path().map(std::path::Path::to_path_buf);
            match recovery::keep(&mut open.vault, fallback) {
                Ok(copy) => {
                    let name = copy
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let beside =
                        database.as_deref().and_then(std::path::Path::parent) == copy.parent();
                    emit(Event::CopyKept { name, beside });
                }
                Err(_) => {
                    // Not even a copy: the vault stays open and the person is told.
                    emit(Event::CloseBlocked {
                        intent: Intent::Lock,
                        failure,
                    });
                    return;
                }
            }
        }
        self.open = None;
        emit(Event::Locked);
        emit(Event::Closed(Intent::Lock));
        self.clear_clipboard_now(emit);
    }

    // ---- the form -----------------------------------------------------------------------

    pub(super) fn open_form(
        &mut self,
        request: u64,
        target: FormTarget,
        emit: &mut dyn FnMut(Event),
    ) {
        let Some(open) = self.open.as_ref() else {
            emit(Event::FormFailed {
                request,
                message: "The database is not open.".into(),
            });
            return;
        };
        match open.form_seed(target) {
            Ok(seed) => emit(Event::FormOpened {
                request,
                seed: Box::new(seed),
            }),
            Err(message) => emit(Event::FormFailed { request, message }),
        }
    }

    pub(super) fn save_entry(
        &mut self,
        request: u64,
        target: FormTarget,
        submit: Submit,
        emit: &mut dyn FnMut(Event),
    ) {
        let Some(open) = self.open.as_mut() else {
            // The vault is gone (locked meanwhile): say so, so that nothing waits for an answer.
            emit(Event::EntryRejected {
                request,
                rejection: Rejection {
                    errors: vec![FormError {
                        spot: FormSpot::Form,
                        message: "The database is not open.".into(),
                    }],
                },
            });
            return;
        };
        match open.apply_form(target, submit) {
            Ok(entry) => {
                open.wants_save = true;
                emit(Event::EntrySaved {
                    request,
                    entry,
                    sidebar: open.sidebar(),
                });
            }
            Err(rejection) => emit(Event::EntryRejected {
                request,
                rejection: *rejection,
            }),
        }
    }

    pub(super) fn read_form_field(
        &self,
        serial: u64,
        entry: Option<EntryId>,
        field: Field,
        emit: &mut dyn FnMut(Event),
    ) {
        let secret = entry.and_then(|entry| self.open.as_ref()?.read(entry, &field));
        emit(Event::FormValue {
            serial,
            field,
            secret,
        });
    }

    // ---- entry actions ------------------------------------------------------------------

    pub(super) fn entry_action(&mut self, action: EntryAction, emit: &mut dyn FnMut(Event)) {
        // Every action is answered (the window counts it as under way until then).
        let Some(open) = self.open.as_mut() else {
            emit(Event::EditFailed("The database is not open.".into()));
            return;
        };
        match open.run_action(action) {
            Ok(Outcome::Done(notice)) => {
                open.wants_save = true;
                emit(Event::Mutated {
                    sidebar: open.sidebar(),
                    notice,
                });
            }
            // Already where it was asked to be (a second press of the same key): nothing to do.
            Ok(Outcome::Nothing) => emit(Event::ActionDone),
            Ok(Outcome::Moved) => emit(Event::EditFailed(
                "The entry was not deleted: it has moved since you were asked.".into(),
            )),
            Ok(Outcome::NoRecycleBin(entry)) => emit(Event::NoRecycleBin { entry }),
            Err(message) => emit(Event::EditFailed(message)),
        }
    }

    /// Whether the open vault holds changes that are not saved.
    pub fn has_unsaved(&self) -> bool {
        self.open.as_ref().is_some_and(|o| o.vault.is_dirty())
    }

    /// The way out without a person to ask (Cmd+Q from the system, a logout, a signal): save
    /// what is unsaved, even after an earlier failure of another kind. The vault's save never
    /// overwrites a file that changed, so that case (and any other failure) ends in a copy of
    /// the database (see the `recovery` module: next to the file, or in the app's own folder),
    /// written with the vault's own safe save; the path is the only thing said, on stderr. The
    /// next time the database is opened, the shell says that the copy is there.
    pub(super) fn save_on_the_way_out(&mut self) {
        let Some(open) = self.open.as_mut() else {
            return;
        };
        if !open.vault.is_dirty() {
            return;
        }
        if save_current(&mut open.vault).is_ok() {
            return;
        }
        match recovery::keep(&mut open.vault, recovery::app_folder().as_deref()) {
            Ok(copy) => eprintln!("the unsaved changes were kept in {}", copy.display()),
            Err(why) => eprintln!("the unsaved changes could not be kept: {why}"),
        }
    }
}

/// What the entry view's buttons ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryAction {
    /// Move to the recycle bin.
    Delete(EntryId),
    Restore(EntryId),
    /// Delete for good, after the person said yes to a question that was asked for `why`.
    DeleteForever {
        entry: EntryId,
        why: ForeverWhy,
    },
    EmptyBin,
}

/// Why the person was asked whether to delete for good; the worker looks again at command time
/// that this is still so (the entry or the bin may have changed while the question was up).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForeverWhy {
    /// The entry was in the Recycle Bin.
    InBin,
    /// The database has no recycle bin to move it to.
    NoBin,
}

/// What an entry action did.
enum Outcome {
    /// It was done; the notice is for the person.
    Done(Option<String>),
    /// Nothing was changed (it was already so).
    Nothing,
    /// Nothing was deleted: the question the person answered is about a state that is gone.
    Moved,
    /// Deleting would have been for good: nothing was deleted, the person is to be asked.
    NoRecycleBin(EntryId),
}

impl Open {
    fn run_action(&mut self, action: EntryAction) -> Result<Outcome, String> {
        let say = |error: Error| capitalised(&error.to_string());
        match action {
            // Strictly "to the bin": decided here, at the moment of the command, by the vault.
            // The vault's own delete is for good when the entry is in the bin already or the bin
            // is off, and a second press of the key (the window has not caught up yet) must never
            // be that.
            EntryAction::Delete(id) => {
                if self.vault.is_in_recycle_bin(id).map_err(say)? {
                    return Ok(Outcome::Nothing);
                }
                if !self.vault.recycle_bin_enabled() {
                    return Ok(Outcome::NoRecycleBin(id));
                }
                let title = self.title_of(id);
                match self.vault.delete_entry(id).map_err(say)? {
                    vault::Deletion::Recycled => Ok(Outcome::Done(Some(format!(
                        "“{title}” moved to the Recycle Bin"
                    )))),
                    _ => Ok(Outcome::Done(Some(format!("“{title}” deleted")))),
                }
            }
            EntryAction::Restore(id) => {
                let title = self.title_of(id);
                let group = self.vault.restore_entry(id).map_err(say)?;
                let name = self.vault.group(group).map(|g| g.name).unwrap_or_default();
                Ok(Outcome::Done(Some(format!("“{title}” restored to {name}"))))
            }
            EntryAction::DeleteForever { entry: id, why } => {
                let in_bin = self.vault.is_in_recycle_bin(id).map_err(say)?;
                let still = match why {
                    ForeverWhy::InBin => in_bin,
                    ForeverWhy::NoBin => !in_bin && !self.vault.recycle_bin_enabled(),
                };
                if !still {
                    return Ok(Outcome::Moved);
                }
                let title = self.title_of(id);
                self.vault.delete_entry_permanently(id).map_err(say)?;
                Ok(Outcome::Done(Some(format!("“{title}” deleted for good"))))
            }
            EntryAction::EmptyBin => {
                // Groups in the bin are emptied too, and not counted: say so.
                let had_groups = self.vault.recycle_bin().is_some_and(|bin| {
                    fn find(
                        node: &vault::GroupNode,
                        id: vault::GroupId,
                    ) -> Option<&vault::GroupNode> {
                        if node.id == id {
                            return Some(node);
                        }
                        node.children.iter().find_map(|c| find(c, id))
                    }
                    find(&self.vault.groups().root, bin).is_some_and(|b| !b.children.is_empty())
                });
                let count = self.vault.empty_recycle_bin();
                Ok(Outcome::Done(Some(match count {
                    _ if had_groups => "The Recycle Bin was emptied".to_owned(),
                    0 => "The Recycle Bin is empty".to_owned(),
                    1 => "1 entry deleted for good".to_owned(),
                    n => format!("{n} entries deleted for good"),
                })))
            }
        }
    }

    fn title_of(&self, id: EntryId) -> String {
        self.vault
            .entry(id)
            .map(|view| view.summary.title)
            .unwrap_or_default()
    }

    // ---- seed ---------------------------------------------------------------------------

    fn group_choices(&self) -> Vec<GroupChoice> {
        fn walk(node: &vault::GroupNode, depth: u32, out: &mut Vec<GroupChoice>) {
            out.push(GroupChoice {
                id: node.id,
                name: node.name.clone(),
                depth,
            });
            for child in node.children.iter().filter(|c| !c.is_recycle_bin) {
                walk(child, depth + 1, out);
            }
        }
        let mut out = Vec::new();
        walk(&self.vault.groups().root, 0, &mut out);
        out
    }

    pub(super) fn form_seed(&self, target: FormTarget) -> Result<FormSeed, String> {
        let groups = self.group_choices();
        match target {
            FormTarget::New { group } => {
                let root = self.vault.groups().root.id;
                let group = group
                    .filter(|g| groups.iter().any(|c| c.id == *g))
                    .unwrap_or(root);
                Ok(FormSeed {
                    target: FormTarget::New { group: Some(group) },
                    title: String::new(),
                    username: String::new(),
                    url: String::new(),
                    notes: String::new(),
                    tags: Vec::new(),
                    group,
                    groups,
                    has_password: false,
                    has_totp: false,
                    fields: Vec::new(),
                    attachments: Vec::new(),
                })
            }
            FormTarget::Edit(id) => {
                let view = self
                    .vault
                    .entry(id)
                    .map_err(|e| capitalised(&e.to_string()))?;
                if self.vault.is_in_recycle_bin(id).unwrap_or(false) {
                    return Err(
                        "An entry in the Recycle Bin cannot be edited: restore it first".into(),
                    );
                }
                // The standard text fields are shown as they are, even where the file marks one
                // as protected: the person opened the form to edit them.
                let text = |field: FieldRef| {
                    self.vault
                        .reveal(id, &field)
                        .map(|s| s.expose().to_owned())
                        .unwrap_or_default()
                };
                let has_password = self
                    .vault
                    .reveal(id, &FieldRef::Password)
                    .is_ok_and(|secret| !secret.is_empty());
                let fields = view
                    .fields
                    .iter()
                    .filter(|f| !f.is_one_time_password() && f.name != PASSKEY_FIELD)
                    .map(|f| FieldSeed {
                        name: f.name.clone(),
                        protected: f.protected,
                        value: if f.protected { None } else { f.value.clone() },
                    })
                    .collect();
                Ok(FormSeed {
                    target: FormTarget::Edit(id),
                    title: text(FieldRef::Title),
                    username: text(FieldRef::UserName),
                    url: text(FieldRef::Url),
                    notes: text(FieldRef::Notes),
                    tags: view.summary.tags.clone(),
                    group: view.summary.group,
                    groups,
                    has_password,
                    has_totp: view.summary.has_totp,
                    fields,
                    attachments: view
                        .attachments
                        .iter()
                        .map(|a| (a.name.clone(), a.size))
                        .collect(),
                })
            }
        }
    }

    // ---- save of the form ------------------------------------------------------------------

    /// Hand the form's values to the vault, in one call. The vault checks the whole request
    /// (text, fields, attachment names, the group) before it changes anything, and files one
    /// history version for it: a refusal changes nothing, and nothing is half done. The files to
    /// attach are read first, here, so one that cannot be read refuses the save as well.
    fn apply_form(
        &mut self,
        target: FormTarget,
        submit: Submit,
    ) -> Result<EntryId, Box<Rejection>> {
        let reject = |error: FormError| {
            Box::new(Rejection {
                errors: vec![error],
            })
        };
        let attachments = self
            .read_attachments(&submit.added_attachments)
            .map_err(reject)?;
        match &target {
            FormTarget::New { .. } => {
                let mut new = NewEntry::new(submit.title.clone())
                    .with_user_name(submit.username.clone())
                    .with_url(submit.url.clone())
                    .with_notes(submit.notes.clone())
                    .with_tags(submit.tags.clone());
                if let Some(password) = submit.password.clone() {
                    new = new.with_password(password);
                }
                if let TotpEdit::Set(otp) = &submit.totp {
                    new = new.with_totp(otp.clone());
                }
                for field in &submit.fields {
                    new = new.with_field(NewField::new(
                        field.name.clone(),
                        field.value.clone().unwrap_or_default(),
                        field.protected,
                    ));
                }
                for (name, data) in attachments {
                    new = new.with_attachment(name, data);
                }
                // The form's group select starts at the group asked for, and the person may have
                // changed it.
                self.vault
                    .add_entry(submit.group, new)
                    .map_err(|e| reject(error_at(&e, &submit.fields)))
            }
            FormTarget::Edit(id) => {
                let mut changes = self.changes_for(*id, &submit);
                for name in &submit.removed_attachments {
                    changes = changes.remove_attachment(name.clone());
                }
                for (name, data) in attachments {
                    changes = changes.add_attachment(name, data);
                }
                changes = changes.with_group(submit.group);
                self.vault
                    .update_entry(*id, changes)
                    .map_err(|e| reject(error_at(&e, &submit.fields)))?;
                Ok(*id)
            }
        }
    }

    /// The field changes of a form, worked out to the final set of fields: every name the form
    /// has is set to what the form says (a renamed field takes its value along, one that was not
    /// loaded is read from the vault here, so it never has to be in the form), and a name the
    /// entry had that no field of the form has any more is removed. A name that is both gone
    /// from one field and taken by another (a swap of two names, a deleted field and a new one
    /// of that name, a rename onto a deleted name) is set, never removed.
    fn changes_for(&self, id: EntryId, submit: &Submit) -> EntryChanges {
        let mut changes = EntryChanges::new()
            .with_title(submit.title.clone())
            .with_user_name(submit.username.clone())
            .with_url(submit.url.clone())
            .with_notes(submit.notes.clone())
            .with_tags(submit.tags.clone());
        if let Some(password) = submit.password.clone() {
            changes = changes.with_password(password);
        }
        match &submit.totp {
            TotpEdit::Keep => {}
            TotpEdit::Set(otp) => changes = changes.with_totp(TotpChange::Set(otp.clone())),
            TotpEdit::Clear => changes = changes.with_totp(TotpChange::Clear),
        }
        let final_names: Vec<&str> = submit.fields.iter().map(|f| f.name.as_str()).collect();
        // Names the entry had that may be gone: those no field keeps, and the old names of
        // renamed ones.
        let mut gone: Vec<&str> = submit.removed_fields.iter().map(String::as_str).collect();
        for field in &submit.fields {
            if let Some(original) = &field.original
                && *original != field.name
            {
                gone.push(original.as_str());
            }
        }
        let mut removed: Vec<&str> = Vec::new();
        for name in gone {
            if !final_names.contains(&name) && !removed.contains(&name) {
                removed.push(name);
            }
        }
        for name in removed {
            changes = changes.remove_field(name.to_owned());
        }
        for field in &submit.fields {
            match &field.original {
                Some(original) if *original == field.name => {
                    if let Some(value) = field.value.clone() {
                        changes = changes.set_field(NewField::new(
                            field.name.clone(),
                            value,
                            field.protected,
                        ));
                    } else if field.protected != field.was_protected {
                        changes =
                            changes.protect(FieldRef::Custom(field.name.clone()), field.protected);
                    }
                }
                Some(original) => {
                    let value = field.value.clone().or_else(|| {
                        self.vault
                            .reveal(id, &FieldRef::Custom(original.clone()))
                            .ok()
                    });
                    changes = changes.set_field(NewField::new(
                        field.name.clone(),
                        value.unwrap_or_default(),
                        field.protected,
                    ));
                }
                None => {
                    changes = changes.set_field(NewField::new(
                        field.name.clone(),
                        field.value.clone().unwrap_or_default(),
                        field.protected,
                    ));
                }
            }
        }
        changes
    }

    /// The files to attach, read now: `(name, bytes)`. A file that cannot be read or is larger
    /// than the vault would take refuses the whole save before anything changes.
    fn read_attachments(
        &self,
        paths: &[PathBuf],
    ) -> Result<Vec<(String, vault::SecretBytes)>, FormError> {
        let limit = self.vault.open_options().max_decompressed_bytes;
        let at_attachments = |message: String| FormError {
            spot: FormSpot::Attachments,
            message,
        };
        paths
            .iter()
            .map(|path| {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .ok_or_else(|| at_attachments(format!("{} is not a file", path.display())))?;
                read_file_limited(path, limit)
                    .map(|bytes| (name, bytes))
                    .map_err(at_attachments)
            })
            .collect()
    }
}

/// The name of the passkey's private key field: kept as it is, not shown in the form.
const PASSKEY_FIELD: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";

fn read_file_limited(path: &Path, limit: u64) -> Result<vault::SecretBytes, String> {
    use std::io::Read;
    let cannot = |e: std::io::Error| format!("Cannot read {}: {e}", path.display());
    let file = std::fs::File::open(path).map_err(cannot)?;
    let meta = file.metadata().map_err(cannot)?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > limit {
        return Err(format!(
            "{} is larger than the {} a database may hold",
            path.display(),
            present_size(limit)
        ));
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(meta.len() as usize + 1));
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(cannot)?;
    Ok(vault::SecretBytes::new(std::mem::take(&mut *bytes)))
}

fn present_size(bytes: u64) -> String {
    crate::present::format_size(bytes)
}
