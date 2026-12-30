//! The editing side of the worker: what the entry form starts from and sends back, the entry
//! actions (delete, restore, empty the bin), and saving.
//!
//! Every change is a command with a request id; the answer says whether the vault took it, and if
//! not, which field of the form to blame (the vault's own message). Saving is automatic: a command
//! that changed the vault leaves it dirty, and [`Session::flush`] (called by the thread loop after
//! a batch of commands, so several changes in the queue are saved once) writes it with the vault's
//! safe save. Nothing here merges, validates a format or touches history: that is all the vault.
//!
//! # An entry that another program changed under an open form
//!
//! A form is made from the entry as it is then ([`FormSeed::revision`]) and its Save carries that
//! revision back ([`Submit::revision`]). If the entry is not like that any more (the merge of the
//! other program's file brought a change, a move to the bin, a deletion), the worker refuses the
//! Save with a [`Stale`] answer and writes nothing: the window asks the person, who may "save
//! mine anyway" (the save carries the revision the person was told about, so a later change is refused again; the other version goes to the
//! history like any version an edit replaces) or discard what was typed. After a merge the window
//! asks [`Command::CheckForm`](super::Command) so that the person is told at once.
//!
//! # What happens when the file was changed by another program
//!
//! The vault merges it: a save that finds the file changed merges it into the database and writes
//! the result, and [`Vault::merge_from_file`] does the merge alone. Nobody is asked anything. This
//! module passes on what was merged ([`MergeNotice`], from the vault's `MergeSummary`) for the shell
//! to say, quietly, and saves at once when the merge left versions that only this vault has
//! ([`Vault::has_versions_owed_to_the_file`]). [`save_current`] is the one place that saves.
//! What can still fail: the file changes again during the save (the save is repeated a few times,
//! and then it is an ordinary failure with Retry), the master key was changed elsewhere
//! ([`FailureKind::KeyChanged`]: never overwritten; a copy is kept only when the person asks for
//! one, and a lock or quit with nobody to ask drops what is unsaved, which the unlock screen says
//! after an automatic lock), and everything a write can run into.

use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::Duration;

use vault::{
    EntryChanges, EntryId, Error, FieldRef, GroupChanges, GroupId, NewEntry, NewField, NewGroup,
    Secret, TextInput, TotpChange, Vault,
};

use super::draft::AutoForm;
use super::merge::MergeNotice;
use super::{Open, Session, recovery, stamp_of};
use crate::autolock::Reason;
use crate::worker::{Event, Field, PasswordRefusal};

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
    /// How strong the stored password is (the form says so under the masked field; the password
    /// itself does not leave the worker, and neither does its length: only the level).
    pub strength: Option<vault::Strength>,
    pub has_totp: bool,
    pub fields: Vec<FieldSeed>,
    pub attachments: Vec<(String, u64)>,
    /// What the entry was like when the form was made (see [`Open::revision_of`]); sent back
    /// with the Save, so that a change made meanwhile by another program is not undone. `None`
    /// for a new entry.
    pub revision: Option<u64>,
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
#[derive(Debug, Clone)]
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
    /// The [`FormSeed::revision`] the form started from, or, after the person was told that the
    /// entry changed and chose "Save mine anyway", the revision they were told about
    /// ([`Stale::Changed`]). When the entry is not like that any more (another program changed it,
    /// the merge of its file brought the change in), the save is refused with [`Stale::Changed`].
    /// `None`: not checked.
    pub revision: Option<u64>,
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
    /// The save was not even tried: the entry is not what the form started from.
    pub stale: Option<Stale>,
}

/// What became of the entry a form is open for, since the form was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stale {
    /// Another program changed it (and its file was merged in). `revision` is what the entry is
    /// like now: the window sends it back with "Save mine anyway", and a change made after that
    /// is refused again. `kept` says whether the version that the save replaces goes to the
    /// history.
    Changed { revision: u64, kept: Kept },
    /// It is in the Recycle Bin now.
    Binned,
    /// It is gone.
    Deleted,
}

/// Whether a version of an entry that an edit replaces is kept in its history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    Yes,
    /// The database keeps no history (a limit of 0 versions or of 0 bytes).
    No,
    /// There is a size limit that the version may not fit.
    Maybe,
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
    /// The master key of the file was changed by another program: the file cannot be merged with
    /// this vault and is never overwritten. A copy of what is here can be kept.
    KeyChanged,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveFailure {
    pub kind: FailureKind,
    /// The vault's message.
    pub message: String,
    /// What is unsaved is only what a merge left that the file lacks (versions of this device
    /// that lost to the file's): the person changed nothing, and is not told that "your changes"
    /// are not saved.
    pub owed_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveEvent {
    /// A save has started.
    Saving,
    Saved,
    Failed(SaveFailure),
    /// The save that was said to have started did not take place, and no save had failed
    /// before it: what was shown before it holds.
    Abandoned,
}

/// What to do after the vault is saved, when the user asked to leave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intent {
    Lock,
    Quit,
}

/// Who asked for a close of the vault, and which one: the window makes it, the worker carries it
/// back in every answer to that close. The window keeps what it has asked and not seen answered
/// by `serial`, and acts on an answer by what is in it, never by a guess from what else is going
/// on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    /// Unique among the closes of the app.
    pub serial: u64,
    /// A lock or a quit (an automatic close is a lock).
    pub intent: Intent,
    /// `Some(reason)`: the automatic lock, nobody asked for it; `None`: the person did.
    pub auto: Option<crate::autolock::Reason>,
}

impl Origin {
    pub fn manual(serial: u64, intent: Intent) -> Self {
        Self {
            serial,
            intent,
            auto: None,
        }
    }

    pub fn automatic(serial: u64, reason: crate::autolock::Reason) -> Self {
        Self {
            serial,
            intent: Intent::Lock,
            auto: Some(reason),
        }
    }
}

/// The form that goes along with an automatic lock.
#[derive(Debug)]
pub enum LockForm {
    /// No form with changes.
    None,
    /// The form, to be applied like a Save or kept as a draft (see `draft`).
    Form(Box<AutoForm>),
    /// A form with changes is in the window and could not be read from it. If the form's own
    /// Save (request `after_save`) took it, nothing is lost; otherwise the lock goes on and
    /// the answer says that what was typed could not be kept ([`Event::AutoLockFormLost`]).
    Unreadable { after_save: Option<u64> },
}

/// How many times in all a save is tried when the file keeps changing under it. A file that is
/// changed again during the save is merged again by the next try; a program that rewrites it all
/// the time is not waited for for ever.
const SAVE_TRIES: usize = 4;

/// How long "Save As…" waits before it reads once more a file that could not be read.
const SAVE_AS_RETRY_AFTER: Duration = Duration::from_millis(500);

/// What a save did: whether it worked, and what it merged from the file on the way (also when it
/// did not work: the merge stays in memory).
#[derive(Debug)]
pub struct SaveResult {
    pub outcome: Result<vault::SaveOutcome, SaveFailure>,
    pub merged: Option<MergeNotice>,
}

/// THE place that saves. The vault merges a file that is not the one it read or wrote last, and
/// writes the merged database; a file that changes again during the save is merged by a new try.
pub fn save_current(vault: &mut Vault) -> SaveResult {
    save_with(vault, SAVE_TRIES, Vault::save)
}

/// [`save_current`] with the vault's save and the number of tries given (for a test that makes the
/// file change under the save).
pub(super) fn save_with(
    vault: &mut Vault,
    tries: usize,
    mut save: impl FnMut(&mut Vault) -> vault::Result<vault::SaveOutcome>,
) -> SaveResult {
    let mut merged: Option<MergeNotice> = None;
    let mut tried = 0;
    let outcome = loop {
        tried += 1;
        let result = save(vault);
        add_notice(&mut merged, last_notice(vault));
        match result {
            Ok(outcome) => break Ok(outcome),
            Err(Error::FileChanged) if tried < tries => {}
            Err(Error::FileChanged) => {
                break Err(SaveFailure {
                    kind: FailureKind::Other,
                    message: "The file keeps being changed by another program.".into(),
                    owed_only: false,
                });
            }
            Err(error) => {
                break Err(SaveFailure {
                    kind: match error {
                        Error::DiskKeyChanged => FailureKind::KeyChanged,
                        _ => FailureKind::Other,
                    },
                    message: plain_message(&error),
                    owed_only: false,
                });
            }
        }
    };
    SaveResult { outcome, merged }
}

/// What to tell of the vault's last merge ([`Vault::last_merge`]), if there is something.
fn last_notice(vault: &Vault) -> Option<MergeNotice> {
    let listed = |id| !matches!(vault.is_in_recycle_bin(id), Ok(true) | Err(_));
    MergeNotice::from_summary(vault.last_merge()?, listed, keeps_no_history(vault))
}

/// Add a notice to those gathered so far.
fn add_notice(all: &mut Option<MergeNotice>, notice: Option<MergeNotice>) {
    match (all.as_mut(), notice) {
        (Some(all), Some(notice)) => all.absorb(notice),
        (None, notice) => *all = notice,
        (Some(_), None) => {}
    }
}

/// Whether the database keeps no history at all (a limit of 0 versions): a version that lost a
/// conflict is then kept nowhere. A size limit does not do that: the vault keeps the loser of a
/// conflict over a size limit (and trims the other versions to make room for it).
pub(super) fn keeps_no_history(vault: &Vault) -> bool {
    vault.history_limits().max_items == Some(0)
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
        Error::DiskKeyChanged => KEY_CHANGED.into(),
        other => capitalised(&other.to_string()),
    }
}

/// What a save that cannot go on says when the master key of the file was changed by another
/// program.
const KEY_CHANGED: &str = "The master key of this database was changed by another program, so \
                           your changes cannot be saved in it. Keedex does not overwrite it.";

/// The same, when what is unsaved is only what a merge owes to the file.
const KEY_CHANGED_OWED: &str = "The master key of this database was changed by another program, \
                                so the versions of entries from this device that the file lacks \
                                cannot be saved in it. Keedex does not overwrite it.";

/// The same, for a change of the master password, which leaves nothing unsaved behind.
const KEY_CHANGED_PASSWORD: &str = "The master key of this database was changed by another \
                                    program, so the password cannot be changed here. Keedex does \
                                    not overwrite it.";

/// What a change of the master password says when changes that wait in Keedex's own folder cannot
/// be read: after the change their copy could never be opened.
const COPY_UNREAD_PASSWORD: &str =
    "Earlier unsaved changes could not be read. The password was not changed.";

/// What a look at a changed file came to (see [`Open::merge_from_disk`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DiskMerge {
    /// Merged, or never different.
    Done,
    /// The file is not there.
    Gone,
    /// Refused: another program changed the master key.
    KeyChanged,
    /// Not merged for now: another Keedex is saving it.
    Busy,
    /// Not merged: it cannot be read (damaged, or not accessible).
    Unreadable,
}

/// Why "Save As…" left behind what another program had written to the old file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeftWhy {
    Unreadable,
    KeyChanged,
}

/// What stays on the screen after such a "Save As…".
fn left_behind_message(old: &str, new: &str, why: LeftWhy) -> String {
    let why = match why {
        LeftWhy::Unreadable => format!("{old} could not be merged"),
        LeftWhy::KeyChanged => "its master key was changed".to_owned(),
    };
    format!("Changes another program made to {old} are not in {new}: {why}.")
}

impl Open {
    /// Whether the file does not look as it did when it was last read or written.
    fn probe_changed(&self) -> bool {
        self.vault
            .path()
            .is_some_and(|path| stamp_of(path) != self.stamp)
    }

    /// Save what is unsaved, telling the shell. Returns whether the vault is saved now.
    pub(super) fn save(&mut self, emit: &mut dyn FnMut(Event)) -> bool {
        emit(Event::Save(SaveEvent::Saving));
        let result = save_current(&mut self.vault);
        self.after_save(result, emit)
    }

    fn after_save(&mut self, result: SaveResult, emit: &mut dyn FnMut(Event)) -> bool {
        // What was merged is on the screen before the save is said to be done.
        if let Some(notice) = result.merged {
            emit(Event::Merged {
                sidebar: self.sidebar(),
                notice,
            });
        }
        match result.outcome {
            Ok(_) => {
                self.failure = None;
                self.merge_refused = None;
                self.own_edits = false;
                // The file is ours now: a check of it must not call that a change.
                if let Some(path) = self.vault.path() {
                    self.stamp = stamp_of(path);
                }
                emit(Event::Save(SaveEvent::Saved));
                true
            }
            Err(mut failure) => {
                failure.owed_only = !self.own_edits && self.vault.has_versions_owed_to_the_file();
                if failure.owed_only && failure.kind == FailureKind::KeyChanged {
                    failure.message = KEY_CHANGED_OWED.into();
                }
                self.failure = Some(failure.clone());
                emit(Event::Save(SaveEvent::Failed(failure)));
                false
            }
        }
    }

    /// After [`SaveEvent::Saving`] for a save that was not made: say again how things stand.
    fn save_not_made(&self, emit: &mut dyn FnMut(Event)) {
        emit(Event::Save(match &self.failure {
            Some(failure) => SaveEvent::Failed(failure.clone()),
            None => SaveEvent::Abandoned,
        }));
    }

    /// The file on disk was changed by another program and nothing here is unsaved: merge it into
    /// the vault, and say what it brought. Whatever the merge left that the file lacks (a version
    /// of this vault's own that lost) is saved by the batch's flush. [`DiskMerge::Done`]: the file
    /// is merged (or was never different), so that it is not a change any more.
    ///
    /// A file that was refused (its master key was changed) is not read again while it looks as
    /// it did then: the merge costs a full read and a key derivation, and nothing new could come
    /// of it. It is "changed, and the person was told". A file that changes again is tried once.
    pub(super) fn merge_from_disk(&mut self, emit: &mut dyn FnMut(Event)) -> DiskMerge {
        let Some(path) = self.vault.path().map(Path::to_path_buf) else {
            return DiskMerge::Gone;
        };
        // Taken before the file is read: a change in between is then seen as one.
        let seen = stamp_of(&path);
        if seen.is_some() && seen == self.merge_refused {
            return if self.refused_for_key {
                DiskMerge::KeyChanged
            } else {
                DiskMerge::Unreadable
            };
        }
        #[cfg(test)]
        {
            self.merge_tries += 1;
        }
        match self.vault.merge_from_file() {
            Ok(summary) => {
                self.merge_refused = None;
                // A file that was gone when it was looked at (another program is replacing it)
                // has no stamp to remember: the old one stays, so that the next look finds the
                // file changed, and nothing says that it is the same.
                if seen.is_some() {
                    self.stamp = seen;
                }
                if let Some(summary) = summary {
                    let listed =
                        |id| !matches!(self.vault.is_in_recycle_bin(id), Ok(true) | Err(_));
                    if let Some(notice) =
                        MergeNotice::from_summary(&summary, listed, keeps_no_history(&self.vault))
                    {
                        emit(Event::Merged {
                            sidebar: self.sidebar(),
                            notice,
                        });
                    }
                    if self.vault.is_dirty() {
                        // Versions that only this vault has (see the vault's documentation): they
                        // are saved at once, nothing is offered.
                        self.wants_save = true;
                    }
                }
                if seen.is_some() {
                    DiskMerge::Done
                } else {
                    DiskMerge::Gone
                }
            }
            // Another Keedex is saving just now: the next look finds the file again.
            Err(Error::Busy) => DiskMerge::Busy,
            Err(error) => {
                let key_changed = matches!(error, Error::DiskKeyChanged);
                // Said once for a file, not at every look.
                if self.merge_refused != seen || seen.is_none() {
                    self.merge_refused = seen;
                    self.refused_for_key = key_changed;
                    emit(match error {
                        Error::DiskKeyChanged => Event::DiskKeyChanged,
                        other => Event::Notice(format!(
                            "Cannot merge the changes another program made to the file: {}",
                            plain_message(&other)
                        )),
                    });
                }
                if key_changed {
                    DiskMerge::KeyChanged
                } else {
                    DiskMerge::Unreadable
                }
            }
        }
    }
}

impl Open {
    /// The merge that "Save As…" makes before it leaves the old file behind. The file is read
    /// even if it was refused before: what stood in the way may be gone without the file looking
    /// any different (permissions, a cloud file that is back). A file that cannot be read is
    /// given a moment and tried once more (a sync program may be half way through writing it).
    /// The toast of a refusal is not passed on: the answer to "Save As…" says what became of it.
    fn merge_for_save_as(&mut self, emit: &mut dyn FnMut(Event)) -> DiskMerge {
        let mut told = Vec::new();
        self.merge_refused = None;
        let mut result = self.merge_from_disk(&mut |event| told.push(event));
        if result == DiskMerge::Unreadable {
            #[cfg(test)]
            if let Some(meanwhile) = self.before_retry.take() {
                meanwhile();
            }
            std::thread::sleep(SAVE_AS_RETRY_AFTER);
            told.clear();
            self.merge_refused = None;
            result = self.merge_from_disk(&mut |event| told.push(event));
        }
        // Neither is a changed master key passed on: the database is about to move to a file of
        // its own, and the app must not lock for the old one.
        for event in told {
            if !matches!(event, Event::Notice(_) | Event::DiskKeyChanged) {
                emit(event);
            }
        }
        result
    }
}

impl Session {
    /// Save what the commands of this batch changed. Called after a batch (see `spawn_with`), so
    /// that several changes that were queued together are written once. A merge that left
    /// something to write (see `Open::merge_from_disk`) is saved here too, in the same batch.
    pub fn flush(&mut self, emit: &mut dyn FnMut(Event)) {
        let Some(open) = self.open.as_mut() else {
            return;
        };
        // Only what a command of this batch changed is saved: a save that failed is not tried
        // again by every later batch, but by "Retry" (or by the next change).
        let wanted = std::mem::take(&mut open.wants_save);
        if !wanted || !(open.vault.is_dirty() || open.vault.has_waiting_copies_taken()) {
            return;
        }
        // Waiting copies that brought nothing: a save that writes nothing deletes them, and
        // there is nothing to say. The file can still have changed while the save waited for
        // the lock: what that merged, or a failure, is told like after any save.
        if !open.vault.is_dirty() && !open.probe_changed() {
            let result = save_current(&mut open.vault);
            if result.outcome.is_err() || result.merged.is_some() {
                open.after_save(result, emit);
            }
            return;
        }
        open.save(emit);
    }

    /// "Save As…" (see [`Command::SaveAs`]). A file that is already there was confirmed in the
    /// system's dialog; the vault replaces it.
    pub(super) fn save_as(&mut self, path: &Path, emit: &mut dyn FnMut(Event)) {
        let Some(open) = self.open.as_mut() else {
            return;
        };
        // The file the database is in: the ordinary save, which merges what another program
        // wrote and never overwrites a changed master key. "Save as, overwriting" would not.
        if open.vault.is_own_file(path) {
            open.save(emit);
            return;
        }
        let file_name = |path: &Path| {
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        };
        // What another program wrote to the old file goes along into the new one. While it is
        // being saved, this stops (it can be tried again). A file that cannot be read, or whose
        // master key was changed, cannot be merged, and saving elsewhere is the way out.
        let mut left_behind = None;
        emit(Event::Save(SaveEvent::Saving));
        if open.probe_changed() {
            match open.merge_for_save_as(emit) {
                DiskMerge::Busy => {
                    let old = open.vault.path().map(file_name).unwrap_or_default();
                    emit(Event::Notice(format!(
                        "Cannot save as {}: the file is being changed by another program. \
                         Still working in {old}.",
                        file_name(path)
                    )));
                    open.save_not_made(emit);
                    return;
                }
                DiskMerge::Unreadable => {
                    let old = open.vault.path().map(file_name).unwrap_or_default();
                    left_behind = Some((old, LeftWhy::Unreadable));
                }
                DiskMerge::KeyChanged => {
                    let old = open.vault.path().map(file_name).unwrap_or_default();
                    left_behind = Some((old, LeftWhy::KeyChanged));
                }
                DiskMerge::Done | DiskMerge::Gone => {}
            }
        }
        match open.vault.save_as_overwriting(path) {
            Ok(_) => {
                let path = open
                    .vault
                    .path()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| path.to_path_buf());
                open.failure = None;
                open.merge_refused = None;
                open.own_edits = false;
                open.wants_save = false;
                open.created_stamp = None;
                open.stamp = stamp_of(&path);
                let new_name = file_name(&path);
                emit(Event::SavedAs {
                    file_name: new_name.clone(),
                    path,
                });
                emit(Event::Save(SaveEvent::Saved));
                emit(Event::FileState(super::FileState::Same));
                // After the database has moved: it is about the new file.
                if let Some((old, why)) = left_behind {
                    emit(Event::LeftBehind(left_behind_message(&old, &new_name, why)));
                }
            }
            Err(error) => {
                let old = open.vault.path().map(file_name).unwrap_or_default();
                emit(Event::Notice(format!(
                    "Cannot save as {}: {}. Still working in {old}.",
                    file_name(path),
                    plain_message(&error).trim_end_matches('.')
                )));
                open.save_not_made(emit);
                // The database stays in the old file after all: the next look at it tells of
                // the changed key again.
                if matches!(left_behind, Some((_, LeftWhy::KeyChanged))) {
                    open.merge_refused = None;
                }
            }
        }
    }

    /// "Retry" on a failed save.
    pub(super) fn retry_save(&mut self, emit: &mut dyn FnMut(Event)) {
        if let Some(open) = self.open.as_mut() {
            if open.vault.is_dirty() {
                open.save(emit);
            } else {
                // Nothing left to save (it was dealt with meanwhile): the failure is over.
                open.failure = None;
                open.own_edits = false;
                // Nothing was written: a file that was refused is looked at again, so that a
                // master key that is still another is told again.
                open.merge_refused = None;
                emit(Event::Save(SaveEvent::Saved));
            }
        }
    }

    /// "Change master password" (see [`Command::ChangePassword`]). The save is the ordinary one
    /// and its bookkeeping that of any save. One that does not work is not a failed save of the
    /// database: the vault has its old password back, the dialog says why, and what the banner
    /// said before (or nothing) stands.
    ///
    /// The file is read first: if another program changed its master key, the change is refused
    /// and no copy that waits is touched. Then the copies are taken in, as at unlock, while the
    /// old key still opens them. If one is left that cannot be read, the password is not changed.
    pub(super) fn change_password(
        &mut self,
        current: &str,
        new: &str,
        emit: &mut dyn FnMut(Event),
    ) {
        let refused = |why| Event::PasswordNotChanged(why);
        let Some(open) = self.open.as_mut() else {
            emit(refused(PasswordRefusal::Failed(
                "The database is not open.".into(),
            )));
            return;
        };
        if !open.vault.password_matches(current) {
            emit(refused(PasswordRefusal::WrongPassword));
            return;
        }
        emit(Event::Save(SaveEvent::Saving));
        // Taken before the file is read: a change in between is then seen as one.
        let seen = open.vault.path().and_then(stamp_of);
        let mut merged = None;
        let mut read_first = false;
        let message = 'change: {
            // The file before the copies: a copy that the vault's key does not open is deleted,
            // which is right only while that key is still the file's. After another program
            // changed it, the copy may be the one kept with the new key.
            if let Err(error) = open.vault.merge_from_file() {
                break 'change match error {
                    Error::DiskKeyChanged => KEY_CHANGED_PASSWORD.into(),
                    other => plain_message(&other),
                };
            }
            read_first = open.vault.last_merge().is_some();
            merged = last_notice(&open.vault);
            // As late as this crate can: after the change a copy that was not taken in cannot be
            // opened. One written from here until the save is not covered (the save waits for
            // the lock and may merge the file again).
            let waiting = open.vault.take_in_waiting_copies_or_report();
            // As at unlock.
            open.own_edits |= waiting.changed;
            open.wants_save |= open.vault.has_waiting_copies_taken();
            if waiting.changed {
                // An empty notice, if the file brought nothing: the lists are made anew and
                // nothing is said.
                merged.get_or_insert_with(MergeNotice::default);
            }
            if waiting.left {
                break 'change COPY_UNREAD_PASSWORD.into();
            }
            let result = open.vault.change_password_with(new, |vault| {
                // The file is merged again if it changed since it was read just above.
                read_first |= vault.last_merge().is_some();
                add_notice(&mut merged, last_notice(vault));
                let result = save_current(vault);
                add_notice(&mut merged, result.merged);
                result.outcome
            });
            match result {
                Ok(Ok(outcome)) => {
                    open.wants_save = false;
                    let outcome = Ok(outcome);
                    open.after_save(SaveResult { outcome, merged }, emit);
                    emit(Event::PasswordChanged);
                    return;
                }
                Ok(Err(failure)) if failure.kind == FailureKind::KeyChanged => {
                    KEY_CHANGED_PASSWORD.into()
                }
                Ok(Err(failure)) => failure.message,
                Err(Error::DiskKeyChanged) => KEY_CHANGED_PASSWORD.into(),
                Err(error) => plain_message(&error),
            }
        };
        // That file is in the vault now, whatever became of the save.
        if read_first && seen.is_some() {
            open.stamp = seen;
            open.merge_refused = None;
        }
        // What was merged on the way stays in the vault, saved or not.
        if let Some(notice) = merged {
            // Versions that only this vault has are saved at once, as after any merge.
            open.wants_save |= open.vault.has_versions_owed_to_the_file();
            emit(Event::Merged {
                sidebar: open.sidebar(),
                notice,
            });
        }
        open.save_not_made(emit);
        emit(refused(PasswordRefusal::Failed(message)));
    }

    /// "Save a copy…" on a save that cannot be made (the master key was changed elsewhere): what
    /// is unsaved is kept in a file of its own (see the `recovery` module for its name and place),
    /// and the vault stays as it is, open and unsaved. With `then`, the vault is
    /// closed afterwards without a save: that is "save a copy and quit". `to` is the path the
    /// person picked for the copy, if they were asked.
    pub(super) fn save_copy(
        &mut self,
        then: Option<Origin>,
        to: Option<&Path>,
        emit: &mut dyn FnMut(Event),
    ) {
        let Some(open) = self.open.as_mut() else {
            emit(Event::CopySaved {
                then,
                result: Err("The database is not open.".into()),
            });
            return;
        };
        #[cfg(feature = "selftest")]
        if super::draft::copies_refused_for_selftest() {
            emit(Event::CopySaved {
                then,
                result: Err("The copy was refused (self-test).".into()),
            });
            return;
        }
        let fallback = self.own_folder.as_deref().map(recovery::folder_in);
        match recovery::keep_copy(&mut open.vault, fallback.as_deref(), to) {
            Ok(copy) => {
                emit(Event::CopySaved {
                    then,
                    result: Ok(copy),
                });
                if let Some(origin) = then {
                    self.finish_close(origin, emit);
                }
            }
            Err(why) => emit(Event::CopySaved {
                then,
                result: Err(why),
            }),
        }
    }

    /// Lock or quit: save first if there is anything unsaved. If that fails, the vault stays open
    /// and the shell is told, to ask the user.
    pub(super) fn close(&mut self, origin: Origin, emit: &mut dyn FnMut(Event)) {
        if let Some(open) = self.open.as_mut()
            && open.vault.is_dirty()
            && !open.save(emit)
        {
            let failure = open.failure.clone().unwrap_or(SaveFailure {
                kind: FailureKind::Other,
                message: "The database could not be saved.".into(),
                owed_only: false,
            });
            emit(Event::CloseBlocked { origin, failure });
            return;
        }
        self.finish_close(origin, emit);
    }

    /// The vault is dropped: the screen can follow at once; our text leaves the clipboard after.
    fn finish_close(&mut self, origin: Origin, emit: &mut dyn FnMut(Event)) {
        self.open = None;
        emit(Event::Locked);
        emit(Event::Closed(origin));
        self.clear_clipboard_now(emit);
    }

    /// The automatic lock as the tests ask for it: of a sleep.
    #[cfg(test)]
    pub(super) fn auto_lock_with(
        &mut self,
        form: Option<Box<AutoForm>>,
        emit: &mut dyn FnMut(Event),
    ) {
        let form = form.map_or(LockForm::None, LockForm::Form);
        self.auto_lock(
            Origin::automatic(0, crate::autolock::Reason::Sleep),
            form,
            emit,
        );
    }

    /// The automatic lock (see `Command::AutoLock`). Whatever the way it ends (locked, or
    /// blocked), whoever waits for the lock is told (see [`super::LockSignal`]).
    ///
    /// The form with changes, if there is one, is applied like a Save, or made into a draft entry
    /// when it cannot be (see `draft`): what was typed is in the vault before the save, and so in
    /// the file or, if the save fails, in the copy. The file is looked at first: a change another
    /// program made in the last moments is merged in, so that a form for an entry it changed is a
    /// draft and is not applied over it. The save is the ordinary one: a file that another program
    /// changed is merged and written, and the vault is dropped (what the merge told is the
    /// shell's to hold, see `Event::Merged`). A save that really fails (a folder that cannot be
    /// written) keeps a copy that waits in Keedex's own folder, without a word
    /// ([`Vault::keep_waiting_copy`]); and only when not even that works does the vault stay
    /// open. A form is never the reason for that: if the vault takes no draft, the lock
    /// goes on and the shell is told ([`Event::AutoLockFormLost`]).
    ///
    /// A master key that another program changed is the exception: no copy is kept (the next
    /// unlock could not open it), the vault is dropped all the same, and the shell is told what
    /// was dropped ([`Event::AutoLockKeyChanged`]). The form's report goes out before the save,
    /// so that the window lets go of the form at once; if the save then finds the changed key,
    /// [`Event::AutoLockFormLost`] follows and overrides it. In a lock made because of that key
    /// ([`Reason::KeyChanged`]) a form is not even applied.
    pub(super) fn auto_lock(
        &mut self,
        origin: Origin,
        form: LockForm,
        emit: &mut dyn FnMut(Event),
    ) {
        let had_vault = self.open.is_some();
        let mut finish = super::LockFinish::new(self.lock_signal.clone());
        self.auto_lock_steps(origin, form, emit);
        finish.outcome = if !had_vault {
            super::LockOutcome::NoVault
        } else if self.open.is_none() {
            super::LockOutcome::Dropped
        } else {
            super::LockOutcome::Blocked
        };
    }

    fn auto_lock_steps(&mut self, origin: Origin, form: LockForm, emit: &mut dyn FnMut(Event)) {
        // The form's own Save came before this lock: did it take the form?
        let saved = |request: Option<u64>| {
            request.is_some_and(|request| {
                self.open
                    .as_ref()
                    .is_some_and(|open| open.last_save == Some((request, true)))
            })
        };
        let form = match form {
            LockForm::None => None,
            LockForm::Form(form) => Some(form),
            // What was typed could not be read from the window: lost, unless its own Save took it.
            LockForm::Unreadable { after_save } => {
                if self.open.is_some() && !saved(after_save) {
                    emit(Event::AutoLockFormLost(origin));
                }
                None
            }
        };
        // The form was saved by its own Save, which came before this lock: nothing more to do.
        let saved_before = form.as_ref().is_some_and(|form| saved(form.after_save));
        // Whether the form is in the vault now (applied, or a draft) and the window was told so.
        let mut taken = false;
        if saved_before {
            emit(Event::AutoLockForm(origin, None));
        } else if let (Some(open), Some(form)) = (self.open.as_mut(), form) {
            let mut key_changed = false;
            if let Some(path) = open.vault.path().map(std::path::Path::to_path_buf)
                && stamp_of(&path) != open.stamp
            {
                key_changed = open.merge_from_disk(emit) == DiskMerge::KeyChanged;
            }
            if key_changed && origin.auto == Some(Reason::KeyChanged) {
                emit(Event::AutoLockFormLost(origin));
            } else {
                match open.apply_form(form.target.clone(), form.submit.clone()) {
                    Ok(_) => {
                        open.wants_save = true;
                        open.own_edits = true;
                        taken = true;
                        emit(Event::AutoLockForm(origin, None));
                    }
                    Err(rejection) => match open.make_draft(&form, &rejection) {
                        Ok(draft) => {
                            taken = true;
                            emit(Event::AutoLockForm(origin, Some(draft)));
                        }
                        // No draft: nothing was changed, and the lock goes on all the same.
                        Err(_) => emit(Event::AutoLockFormLost(origin)),
                    },
                }
            }
        }
        if let Some(open) = self.open.as_mut()
            && open.vault.is_dirty()
            && !open.save(emit)
        {
            let failure = open.failure.clone().unwrap_or(SaveFailure {
                kind: FailureKind::Other,
                message: "The database could not be saved.".into(),
                owed_only: false,
            });
            if failure.kind == FailureKind::KeyChanged {
                // Nothing is kept. What was said to be taken from the form is lost after all.
                if taken {
                    emit(Event::AutoLockFormLost(origin));
                }
                emit(Event::AutoLockKeyChanged {
                    origin,
                    owed_only: failure.owed_only,
                });
            } else if !matches!(open.vault.keep_waiting_copy(), Ok(true)) {
                // Not even a copy: the vault stays open and the person is told.
                emit(Event::CloseBlocked { origin, failure });
                return;
            }
        }
        self.open = None;
        emit(Event::Locked);
        emit(Event::Closed(origin));
        self.clear_clipboard_now(emit);
    }

    /// The answer to `Command::FindDraft`.
    pub(super) fn find_draft(&self, draft: super::draft::Draft, emit: &mut dyn FnMut(Event)) {
        let Some(open) = self.open.as_ref() else {
            return;
        };
        let title = open
            .vault
            .reveal(draft.entry, &FieldRef::Title)
            .ok()
            .map(|t| t.expose().to_owned())
            .filter(|_| !open.vault.is_in_recycle_bin(draft.entry).unwrap_or(true));
        emit(Event::DraftFound { draft, title });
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
                    stale: None,
                },
            });
            return;
        };
        let result = open.apply_form(target, submit);
        open.last_save = Some((request, result.is_ok()));
        let Some(open) = self.open.as_mut() else {
            return;
        };
        match result {
            Ok(entry) => {
                open.wants_save = true;
                open.own_edits = true;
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

    /// Is the entry a form is open for still what the form started from? Asked by the shell after
    /// a merge brought something in; answered by [`Event::FormChecked`].
    pub(super) fn check_form(
        &self,
        serial: u64,
        entry: EntryId,
        revision: Option<u64>,
        emit: &mut dyn FnMut(Event),
    ) {
        let Some(open) = self.open.as_ref() else {
            return;
        };
        emit(Event::FormChecked {
            serial,
            stale: open.stale(entry, revision),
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
            Ok(Outcome::Done(notice, bin)) => {
                open.wants_save = true;
                open.own_edits = true;
                emit(Event::Mutated {
                    sidebar: open.sidebar(),
                    notice,
                    bin,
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

    /// Attach files to an entry: read and checked as the form's files are, one history
    /// version for all of them, all or none, saved by the same path as any change. An entry in the recycle bin takes none.
    pub(super) fn attach_file(
        &mut self,
        entry: EntryId,
        paths: Vec<PathBuf>,
        emit: &mut dyn FnMut(Event),
    ) {
        let Some(open) = self.open.as_mut() else {
            emit(Event::EditFailed("The database is not open.".into()));
            return;
        };
        match open.attach_file(entry, &paths) {
            Ok(true) => {
                open.wants_save = true;
                open.own_edits = true;
                emit(Event::Mutated {
                    sidebar: open.sidebar(),
                    notice: None,
                    bin: None,
                });
            }
            Ok(false) => emit(Event::ActionDone),
            Err(message) => emit(Event::EditFailed(message)),
        }
    }

    // ---- group actions ------------------------------------------------------------------

    /// Answered like an entry action, and saved by the same path.
    pub(super) fn group_action(&mut self, action: GroupAction, emit: &mut dyn FnMut(Event)) {
        let Some(open) = self.open.as_mut() else {
            emit(Event::EditFailed("The database is not open.".into()));
            return;
        };
        let done = open.run_group_action(action);
        if matches!(
            done,
            Ok(GroupOutcome::Added(_)
                | GroupOutcome::Renamed
                | GroupOutcome::Moved(_)
                | GroupOutcome::Deleted(..)
                | GroupOutcome::Restored(..))
        ) {
            open.wants_save = true;
            open.own_edits = true;
        }
        match done {
            Ok(GroupOutcome::Added(group)) => emit(Event::GroupAdded {
                group,
                sidebar: open.sidebar(),
            }),
            Ok(GroupOutcome::Renamed) => emit(Event::Mutated {
                sidebar: open.sidebar(),
                notice: None,
                bin: None,
            }),
            Ok(GroupOutcome::Moved(notice)) => emit(Event::Mutated {
                sidebar: open.sidebar(),
                notice: Some(notice),
                bin: None,
            }),
            Ok(GroupOutcome::Deleted(notice, bin) | GroupOutcome::Restored(notice, bin)) => {
                emit(Event::Mutated {
                    sidebar: open.sidebar(),
                    notice: Some(notice),
                    bin,
                })
            }
            Ok(GroupOutcome::Nothing) => emit(Event::ActionDone),
            Err(message) => emit(Event::EditFailed(message)),
        }
    }

    /// Whether the open vault holds changes that are not saved.
    pub fn has_unsaved(&self) -> bool {
        self.open.as_ref().is_some_and(|o| o.vault.is_dirty())
    }

    /// The way out without a person to ask (Cmd+Q from the system, a logout, a signal): save
    /// what is unsaved, even after an earlier failure of another kind. A file that another program
    /// changed is merged and written, like at any save. When the save does not work (the folder
    /// cannot be written), a copy waits in Keedex's own folder and is taken into the database
    /// when it is opened again; nothing is said. Only a copy that cannot be kept either is said,
    /// on stderr. A file whose master key was changed elsewhere gets no copy (the next unlock
    /// could not open it) and is never overwritten.
    pub(super) fn save_on_the_way_out(&mut self) {
        let Some(open) = self.open.as_mut() else {
            return;
        };
        if !open.vault.is_dirty() {
            return;
        }
        match save_current(&mut open.vault).outcome {
            Ok(_) => return,
            Err(failure) if failure.kind == FailureKind::KeyChanged => return,
            Err(_) => {}
        }
        if let Err(why) = open.vault.keep_waiting_copy() {
            eprintln!("the unsaved changes could not be kept: {why}");
        }
    }
}

/// An entry or a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinItem {
    Entry(EntryId),
    Group(GroupId),
}

/// What a change did with the Recycle Bin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinMove {
    /// Moved into the bin: the window may offer to undo it (by restoring it). A delete for good
    /// is not one.
    In(BinItem),
    /// Restored from the bin, into (for an entry) or below (for a group) the group `to`.
    Out { item: BinItem, to: GroupId },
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

/// What the sidebar asks to do with a group.
#[derive(Clone, PartialEq, Eq)]
pub enum GroupAction {
    /// A new group, last in `parent` (`None`: the root group).
    Add {
        parent: Option<GroupId>,
        name: String,
    },
    Rename {
        group: GroupId,
        name: String,
    },
    /// Put the group, with everything in it, below `to`.
    Move {
        group: GroupId,
        to: GroupId,
    },
    /// Delete the group with everything in it, after the person said yes to a question that was
    /// asked for `why`.
    Delete {
        group: GroupId,
        why: GroupDeleteWhy,
        /// What the question said was in it: entries, and groups below it, at any depth.
        entries: u32,
        subgroups: u32,
    },
    /// Take a group out of the recycle bin, to where it was.
    Restore {
        group: GroupId,
    },
}

/// What the person was told a deleted group would become; the worker looks again at command time
/// that this is still so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupDeleteWhy {
    /// It moves to the Recycle Bin.
    ToBin,
    /// The database has no recycle bin: it is deleted for good.
    NoBin,
}

// A name is the person's data: not in debug output.
impl std::fmt::Debug for GroupAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Add { parent, .. } => f.debug_struct("Add").field("parent", parent).finish(),
            Self::Rename { group, .. } => f.debug_struct("Rename").field("group", group).finish(),
            Self::Move { group, to } => f
                .debug_struct("Move")
                .field("group", group)
                .field("to", to)
                .finish(),
            Self::Delete { group, why, .. } => f
                .debug_struct("Delete")
                .field("group", group)
                .field("why", why)
                .finish(),
            Self::Restore { group } => f.debug_struct("Restore").field("group", group).finish(),
        }
    }
}

/// What a group action did.
enum GroupOutcome {
    Added(GroupId),
    Renamed,
    /// It is below another group now; the notice is for the person.
    Moved(String),
    /// It is gone from where it was; the notice is for the person.
    Deleted(String, Option<BinMove>),
    /// It is out of the recycle bin; the notice is for the person.
    Restored(String, Option<BinMove>),
    /// Nothing was changed (a blank name, or the name the group has).
    Nothing,
}

/// What an entry action did.
enum Outcome {
    /// It was done; the notice is for the person.
    Done(Option<String>, Option<BinMove>),
    /// Nothing was changed (it was already so).
    Nothing,
    /// Nothing was deleted: the question the person answered is about a state that is gone.
    Moved,
    /// Deleting would have been for good: nothing was deleted, the person is to be asked.
    NoRecycleBin(EntryId),
}

/// How a notice names a group.
fn quoted_group(name: &str) -> String {
    if name.is_empty() {
        "The group".to_owned()
    } else {
        format!("“{name}”")
    }
}

fn find_group(node: &vault::GroupNode, id: GroupId) -> Option<&vault::GroupNode> {
    if node.id == id {
        return Some(node);
    }
    node.children.iter().find_map(|c| find_group(c, id))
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
                    vault::Deletion::Recycled => Ok(Outcome::Done(
                        Some(format!("“{title}” moved to the Recycle Bin")),
                        Some(BinMove::In(BinItem::Entry(id))),
                    )),
                    _ => Ok(Outcome::Done(Some(format!("“{title}” deleted")), None)),
                }
            }
            EntryAction::Restore(id) => {
                let title = self.title_of(id);
                let group = self.vault.restore_entry(id).map_err(say)?;
                let name = self.vault.group(group).map(|g| g.name).unwrap_or_default();
                Ok(Outcome::Done(
                    Some(format!("“{title}” restored to {name}")),
                    Some(BinMove::Out {
                        item: BinItem::Entry(id),
                        to: group,
                    }),
                ))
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
                Ok(Outcome::Done(
                    Some(format!("“{title}” deleted for good")),
                    None,
                ))
            }
            EntryAction::EmptyBin => {
                // Groups in the bin are emptied too, and not counted: say so.
                let had_groups = self.vault.recycle_bin().is_some_and(|bin| {
                    find_group(&self.vault.groups().root, bin)
                        .is_some_and(|b| !b.children.is_empty())
                });
                let count = self.vault.empty_recycle_bin();
                let notice = match count {
                    _ if had_groups => "The Recycle Bin was emptied".to_owned(),
                    0 => "The Recycle Bin is empty".to_owned(),
                    1 => "1 entry deleted for good".to_owned(),
                    n => format!("{n} entries deleted for good"),
                };
                Ok(Outcome::Done(Some(notice), None))
            }
        }
    }

    fn run_group_action(&mut self, action: GroupAction) -> Result<GroupOutcome, String> {
        let say = |error: Error| capitalised(&error.to_string());
        match action {
            GroupAction::Add { parent, name } => {
                let name = name.trim();
                if name.is_empty() {
                    return Ok(GroupOutcome::Nothing);
                }
                let parent = parent.unwrap_or_else(|| self.vault.groups().root.id);
                if self.in_bin_tree(parent) {
                    return Err("A group cannot be made in the Recycle Bin.".into());
                }
                let id = self
                    .vault
                    .add_group(parent, NewGroup::new(name))
                    .map_err(|error| match error {
                        Error::GroupNotFound(_) => "The group was not added: the group it was \
                                                    to be in is not in the database any more."
                            .to_owned(),
                        error => say(error),
                    })?;
                Ok(GroupOutcome::Added(id))
            }
            GroupAction::Rename { group, name } => {
                let trimmed = name.trim();
                if trimmed.is_empty() {
                    return Ok(GroupOutcome::Nothing);
                }
                let tree = self.vault.groups();
                if group == tree.root.id {
                    return Err("The top group cannot be renamed.".into());
                }
                if self.vault.recycle_bin() == Some(group)
                    || find_group(&tree.root, group).is_some_and(|node| node.is_recycle_bin)
                {
                    return Err("The Recycle Bin cannot be renamed.".into());
                }
                if find_group(&tree.root, group).is_none() {
                    return Err(
                        "The group was not renamed: it is not in the database any more.".into(),
                    );
                }
                // Enter on the name as it is changes nothing, even one with spaces round it.
                if find_group(&tree.root, group).is_some_and(|node| node.name == name) {
                    return Ok(GroupOutcome::Nothing);
                }
                let changes = GroupChanges::new().with_name(trimmed);
                match self.vault.update_group(group, changes).map_err(say)? {
                    true => Ok(GroupOutcome::Renamed),
                    false => Ok(GroupOutcome::Nothing),
                }
            }
            GroupAction::Move { group, to } => self.move_group(group, to),
            GroupAction::Delete {
                group,
                why,
                entries,
                subgroups,
            } => self.delete_group(group, why, (entries, subgroups)),
            GroupAction::Restore { group } => self.restore_group(group),
        }
    }

    /// Move a group below another one, looking again at command time that both are still where
    /// a move is offered: not the root, not the bin, nothing into or out of the bin.
    fn move_group(&mut self, group: GroupId, to: GroupId) -> Result<GroupOutcome, String> {
        let not = |why: &str| format!("The group was not moved: {why}.");
        let gone = || not("it is not in the database any more");
        let tree = self.vault.groups();
        if group == tree.root.id {
            return Err("The top group cannot be moved.".into());
        }
        let Some(node) = find_group(&tree.root, group) else {
            return Err(gone());
        };
        if node.is_recycle_bin || self.vault.recycle_bin() == Some(group) {
            return Err("The Recycle Bin cannot be moved.".into());
        }
        if self.in_bin_tree(group) {
            return Err(not("it is in the Recycle Bin"));
        }
        let Some(destination) = find_group(&tree.root, to) else {
            return Err(not(
                "the group it was to go into is not in the database any more",
            ));
        };
        if self.in_bin_tree(to) {
            return Err(not("the group it was to go into is in the Recycle Bin"));
        }
        let moved = self
            .vault
            .move_group(group, to)
            .map_err(|error| match error {
                Error::InvalidMove(_) => {
                    not("a group cannot be moved into itself or its own subgroup")
                }
                Error::TooDeeplyNested { .. } => not("it would be too deep in the tree"),
                Error::GroupNotFound(_) => gone(),
                _ => "The group was not moved.".to_owned(),
            })?;
        if !moved {
            return Ok(GroupOutcome::Nothing);
        }
        let name = quoted_group(&node.name);
        // A group goes by its name, as its row in the sidebar does; one without a name is told
        // by what it is.
        let into = match destination.name.as_str() {
            "" if to == tree.root.id => "the top level",
            "" => "another group",
            name => name,
        };
        Ok(GroupOutcome::Moved(format!("{name} moved to {into}")))
    }

    fn restore_group(&mut self, group: GroupId) -> Result<GroupOutcome, String> {
        let not = |why: &str| format!("The group was not restored: {why}.");
        let gone = || not("it is not in the database any more");
        let tree = self.vault.groups();
        let Some(node) = find_group(&tree.root, group) else {
            return Err(gone());
        };
        let name = quoted_group(&node.name);
        let below = self
            .vault
            .restore_group(group)
            .map_err(|error| match error {
                Error::NotInRecycleBin => not("it is not in the Recycle Bin"),
                Error::GroupNotFound(_) => gone(),
                Error::TooDeeplyNested { .. } => not("it would be too deep in the tree"),
                error => capitalised(&error.to_string()),
            })?;
        let parent = self.vault.group(below).map(|g| g.name).unwrap_or_default();
        Ok(GroupOutcome::Restored(
            format!("{name} restored to {parent}"),
            Some(BinMove::Out {
                item: BinItem::Group(group),
                to: below,
            }),
        ))
    }

    /// Delete a group, only if that still does what the person was told it would: the vault's
    /// own delete is for good when the bin is off, or the group is in the bin or holds it.
    fn delete_group(
        &mut self,
        group: GroupId,
        why: GroupDeleteWhy,
        asked: (u32, u32),
    ) -> Result<GroupOutcome, String> {
        fn groups_below(node: &vault::GroupNode) -> u32 {
            node.children.iter().fold(0, |n, c| n + 1 + groups_below(c))
        }
        fn holds_bin(node: &vault::GroupNode, bin: Option<GroupId>) -> bool {
            node.is_recycle_bin
                || Some(node.id) == bin
                || node.children.iter().any(|c| holds_bin(c, bin))
        }
        let say = |error: Error| capitalised(&error.to_string());
        let tree = self.vault.groups();
        let bin = self.vault.recycle_bin();
        if group == tree.root.id {
            return Err("The top group cannot be deleted.".into());
        }
        let Some(node) = find_group(&tree.root, group) else {
            return Err("The group was not deleted: it is not in the database any more.".into());
        };
        if node.is_recycle_bin || bin == Some(group) {
            return Err("The Recycle Bin cannot be deleted.".into());
        }
        let enabled = self.vault.recycle_bin_enabled();
        let changed = match why {
            GroupDeleteWhy::ToBin if !enabled => {
                Some("the database has no recycle bin now, so it would be gone for good")
            }
            GroupDeleteWhy::ToBin if self.in_bin_tree(group) => {
                Some("it is in the Recycle Bin now")
            }
            GroupDeleteWhy::ToBin if holds_bin(node, bin) => Some("the Recycle Bin is inside it"),
            GroupDeleteWhy::NoBin if enabled => Some("the database has a recycle bin now"),
            // A merge can bring things into the group while the question is up.
            _ if asked != (node.total_count, groups_below(node)) => {
                Some("what is in it has changed since you were asked")
            }
            _ => None,
        };
        if let Some(changed) = changed {
            return Err(format!("The group was not deleted: {changed}."));
        }
        let name = quoted_group(&node.name);
        match self.vault.delete_group(group).map_err(say)? {
            vault::Deletion::Recycled => Ok(GroupOutcome::Deleted(
                format!("{name} moved to the Recycle Bin"),
                Some(BinMove::In(BinItem::Group(group))),
            )),
            _ => Ok(GroupOutcome::Deleted(
                format!("{name} deleted for good"),
                None,
            )),
        }
    }

    /// Whether `group` is the recycle bin or inside it.
    pub(super) fn in_bin_tree(&self, group: GroupId) -> bool {
        fn walk(node: &vault::GroupNode, bin: Option<GroupId>, group: GroupId) -> bool {
            if node.is_recycle_bin || Some(node.id) == bin {
                find_group(node, group).is_some()
            } else {
                node.children.iter().any(|c| walk(c, bin, group))
            }
        }
        walk(&self.vault.groups().root, self.vault.recycle_bin(), group)
    }

    fn title_of(&self, id: EntryId) -> String {
        self.vault
            .entry(id)
            .map(|view| view.summary.title)
            .unwrap_or_default()
    }

    // ---- seed ---------------------------------------------------------------------------

    pub(super) fn group_choices(&self) -> Vec<GroupChoice> {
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
                    strength: None,
                    has_totp: false,
                    fields: Vec::new(),
                    attachments: Vec::new(),
                    revision: None,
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
                let stored = self.vault.reveal(id, &FieldRef::Password).ok();
                let has_password = stored.as_ref().is_some_and(|secret| !secret.is_empty());
                let strength = stored
                    .as_ref()
                    .and_then(|secret| vault::estimate_strength(secret.expose()))
                    .map(|found| found.strength);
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
                    strength,
                    has_totp: view.summary.has_totp,
                    fields,
                    attachments: view
                        .attachments
                        .iter()
                        .map(|a| (a.name.clone(), a.size))
                        .collect(),
                    revision: self.revision_of(id).ok(),
                })
            }
        }
    }

    /// What an entry is like, as far as a form for it cares: a number that is not the same when
    /// anything the form shows (or the entry's last modification, or its history) is different.
    /// It is worked out from the vault and never leaves the process: the password is not in it
    /// (a changed password is a modification, and so is in the time and the history), and neither
    /// is the value of a protected field. `Err` for an entry that is gone or in the recycle bin.
    pub(super) fn revision_of(&self, id: EntryId) -> Result<u64, Stale> {
        let view = self.vault.entry(id).map_err(|_| Stale::Deleted)?;
        if self.vault.is_in_recycle_bin(id).unwrap_or(false) {
            return Err(Stale::Binned);
        }
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        view.times.modified.hash(&mut hasher);
        view.history.len().hash(&mut hasher);
        for field in [
            FieldRef::Title,
            FieldRef::UserName,
            FieldRef::Url,
            FieldRef::Notes,
        ] {
            let text = self.vault.reveal(id, &field);
            text.as_ref().map(|s| s.expose()).ok().hash(&mut hasher);
        }
        view.summary.tags.hash(&mut hasher);
        view.summary.group.hash(&mut hasher);
        view.summary.has_totp.hash(&mut hasher);
        for field in &view.fields {
            field.name.hash(&mut hasher);
            field.protected.hash(&mut hasher);
            if !field.protected {
                field.value.hash(&mut hasher);
            }
        }
        for attachment in &view.attachments {
            attachment.name.hash(&mut hasher);
            attachment.size.hash(&mut hasher);
        }
        Ok(hasher.finish())
    }

    /// What became of the entry since the form was made, if anything. A binned or deleted entry
    /// is never saved to; a changed one is, when the person says so.
    fn stale(&self, id: EntryId, revision: Option<u64>) -> Option<Stale> {
        match self.revision_of(id) {
            Err(stale) => Some(stale),
            Ok(now) => revision
                .filter(|then| *then != now)
                .map(|_| Stale::Changed {
                    revision: now,
                    kept: self.replaced_version_is_kept(id),
                }),
        }
    }

    /// Whether the version of an entry that an ordinary edit replaces goes to its history. The
    /// vault applies the limits to an edit's version as to any: a limit of 0 versions or 0 bytes
    /// keeps nothing, and a size limit keeps it when it fits, which is told here from the sizes
    /// the entry shows (with room to spare); when that is not clear, it is "maybe".
    fn replaced_version_is_kept(&self, id: EntryId) -> Kept {
        let limits = self.vault.history_limits();
        if limits.max_items == Some(0) || limits.max_size_bytes == Some(0) {
            return Kept::No;
        }
        let Some(limit) = limits.max_size_bytes else {
            return Kept::Yes;
        };
        let Ok(view) = self.vault.entry(id) else {
            return Kept::Maybe;
        };
        let mut size: u64 = 1024;
        for field in [
            FieldRef::Title,
            FieldRef::UserName,
            FieldRef::Password,
            FieldRef::Url,
            FieldRef::Notes,
        ] {
            if let Ok(text) = self.vault.reveal(id, &field) {
                size += 2 * text.expose().len() as u64;
            }
        }
        for field in &view.fields {
            size += 2 * (field.name.len() + field.value.as_deref().map_or(0, str::len)) as u64;
        }
        for attachment in &view.attachments {
            size += attachment.size;
        }
        if size <= limit {
            Kept::Yes
        } else {
            Kept::Maybe
        }
    }

    /// `Ok(false)`: the entry is in the recycle bin now, nothing was done.
    fn attach_file(&mut self, id: EntryId, paths: &[PathBuf]) -> Result<bool, String> {
        let say = |error: Error| capitalised(&error.to_string());
        if self.vault.is_in_recycle_bin(id).map_err(say)? {
            return Ok(false);
        }
        let mut changes = EntryChanges::new();
        for (name, data) in self.read_attachments(paths).map_err(|e| e.message)? {
            changes = changes.add_attachment(name, data);
        }
        self.vault
            .update_entry(id, changes)
            .map_err(|e| error_at(&e, &[]).message)?;
        Ok(true)
    }

    // ---- save of the form ------------------------------------------------------------------

    /// Hand the form's values to the vault, in one call. The vault checks the whole request
    /// (text, fields, attachment names, the group) before it changes anything, and files one
    /// history version for it: a refusal changes nothing, and nothing is half done. The files to
    /// attach are read first, here, so one that cannot be read refuses the save as well.
    pub(super) fn apply_form(
        &mut self,
        target: FormTarget,
        submit: Submit,
    ) -> Result<EntryId, Box<Rejection>> {
        let reject = |error: FormError| {
            Box::new(Rejection {
                errors: vec![error],
                stale: None,
            })
        };
        // The entry is looked at first: a form made before another program changed it would
        // write all its old values over the new ones.
        if let FormTarget::Edit(id) = &target
            && let Some(stale) = self.stale(*id, submit.revision)
        {
            return Err(Box::new(Rejection {
                errors: Vec::new(),
                stale: Some(stale),
            }));
        }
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

pub(super) fn read_file_limited(path: &Path, limit: u64) -> Result<vault::SecretBytes, String> {
    use std::io::Read;
    let cannot = |e: std::io::Error| format!("Cannot read {}: {e}", path.display());
    let file = std::fs::File::open(path).map_err(cannot)?;
    let meta = file.metadata().map_err(cannot)?;
    if !meta.is_file() {
        return Err(not_a_regular_file(path));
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

pub fn not_a_regular_file(path: &Path) -> String {
    format!("{} is not a regular file", path.display())
}

fn present_size(bytes: u64) -> String {
    crate::present::format_size(bytes)
}
