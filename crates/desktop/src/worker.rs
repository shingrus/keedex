//! The worker: the thread that owns the open [`Vault`] and the commands that drive it.
//!
//! The UI thread never touches the vault. It sends [`Command`]s over a channel and receives
//! [`Event`]s through a sink closure (in the app that closure hops back to the UI thread with
//! `slint::invoke_from_event_loop`; in tests it is a plain channel). Everything slow (opening
//! with its key derivation, creating, and later saving) therefore happens here, and the window
//! stays responsive. Secrets (a revealed password, a code, what is copied) are read here, at the
//! moment they are asked for, and leave this thread only as a [`Secret`] (to be shown, until the
//! user hides it) or straight onto the clipboard, which this thread owns too.
//!
//! The split into [`Session`] (synchronous, owns the vault and the clipboard, no threads) and
//! [`spawn`] (the thread, the queue and the clock for the clipboard) keeps the logic testable
//! without a window and without timing. Later commands (edit, save) join the same enum and the
//! same `Session`; a second window (quick search) would send commands through a clone of the same
//! [`Worker`] and get its own events through its own sink.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use vault::{
    Credentials, EntryId, EntrySummary, Error, FieldRef, Filter, GroupId, GroupNode, KdfRequest,
    OpenOptions, Secret, StandardField, TagCount, Vault,
};
use zeroize::Zeroizing;

use crate::clipboard::{self, Cleared, Clip, SystemBoard};
use crate::present;

#[cfg(unix)]
mod browser;
mod draft;
mod edit;
mod merge;
mod recovery;
#[cfg(unix)]
pub use browser::{BrowserHandle, BrowserLoginAnswer, BrowserLogins};
pub use draft::{AutoForm, Draft, DraftReason, DraftSpot};
#[cfg(feature = "selftest")]
pub use draft::{
    refusals_left_for_selftest, refuse_next_drafts_for_selftest, refuse_save_copy_for_selftest,
};
pub use edit::{
    BinItem, BinMove, EntryAction, FailureKind, ForeverWhy, FormError, FormSeed, FormSpot,
    FormTarget, GroupAction, GroupChoice, GroupDeleteWhy, Intent, Kept, LockForm, Origin,
    Rejection, SaveEvent, SaveFailure, Stale, Submit, SubmitField, TotpEdit, capitalised,
    not_a_regular_file,
};
pub use merge::MergeNotice;
pub use recovery::{Place, Recovered, first_name as first_copy_name};

// The whole design rests on this: the vault is moved to the worker thread and stays there.
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<Vault>();
};

/// The largest key file that is read, in bytes. A real key file is a few hundred bytes; the limit
/// keeps a mistaken pick (a device, a huge file) from filling the memory.
const MAX_KEY_FILE: u64 = 16 * 1024 * 1024;

/// What the user typed to unlock a database.
pub struct UnlockRequest {
    /// Tells this attempt from the ones before it; echoed in the answer.
    pub id: u64,
    pub path: PathBuf,
    /// Wiped when dropped; moved into the credentials, which wipe it in turn.
    pub password: Zeroizing<String>,
    pub key_file: Option<PathBuf>,
    /// Set after the user agreed to a key derivation that is over the usual limit: that exact
    /// request is allowed this once.
    pub allow_kdf: Option<KdfRequest>,
    /// Set by the UI when the user gives up. Key derivation cannot be interrupted, so the worker
    /// finishes it, looks at this flag and drops the vault instead of announcing it.
    pub cancel: Arc<AtomicBool>,
}

/// A new database: where, and its master password.
pub struct CreateRequest {
    pub id: u64,
    pub path: PathBuf,
    pub password: Zeroizing<String>,
    pub cancel: Arc<AtomicBool>,
}

/// A field of an entry, as the UI asks for it. Custom fields are named; the UI only ever holds
/// names it was given by [`Detail`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Field {
    Password,
    UserName,
    Url,
    Notes,
    /// The current one-time code.
    Code,
    Custom(String),
}

/// Which entries the list shows, before a search narrows them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Everything but the recycle bin.
    All,
    /// Entries with a one-time code.
    Codes,
    Group {
        id: GroupId,
        /// With everything below it; otherwise only the entries directly in it.
        deep: bool,
    },
    Tag(String),
    /// The recycle bin and what is in it.
    Bin(GroupId),
    /// A group in the recycle bin, and what is in it: a list of deleted entries too.
    BinGroup(GroupId),
}

impl Scope {
    fn filter(&self) -> Filter {
        match self {
            Scope::All => Filter::All,
            Scope::Codes => Filter::HasTotp,
            Scope::Group { id, deep: true } => Filter::InGroupDeep(*id),
            Scope::Group { id, deep: false } => Filter::InGroup(*id),
            Scope::Tag(tag) => Filter::Tag(tag.clone()),
            Scope::Bin(id) | Scope::BinGroup(id) => Filter::InGroupDeep(*id),
        }
    }
}

/// What the list shows: a scope, and what is typed in the search box. A query searches the whole
/// database, or only the scope when that is the recycle bin or a group with searching off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub scope: Scope,
    pub query: String,
    /// Which request this is: the shell numbers its requests and the listing carries the number
    /// back, so the shell can tell whether the list on screen answers the latest one (see
    /// `panel::ListSync`). The worker only copies it; the list that opens a database is number 0.
    pub seq: u64,
}

pub enum Command {
    Unlock(UnlockRequest),
    Create(CreateRequest),
    /// Drop the vault, whatever it is; the clipboard is cleared if it holds our text.
    Lock,
    /// How long what is copied from now on stays on the clipboard (the setting).
    SetClipboardTime(Duration),
    /// Take our text off the clipboard now, if it is still there (a lock by itself that could not
    /// drop the vault: the secrets are not to wait on the clipboard timer).
    ClearClipboard,
    /// Drop the vault of attempt `id` only (an answer arrived that nobody wants any more).
    Discard(u64),
    /// Show this scope, narrowed by the query.
    Browse(View),
    /// Ask for what the entry view shows; `None` clears it.
    Select(Option<EntryId>),
    /// Read a field of an entry to show it.
    Reveal {
        entry: EntryId,
        field: Field,
    },
    /// Read a field of an entry and put it on the clipboard.
    Copy {
        entry: EntryId,
        field: Field,
    },
    /// The current one-time code of an entry.
    RefreshCode(EntryId),
    /// Put a password that the main screen's generator made on the clipboard, as a copied
    /// password is (concealed, cleared later). Nothing is done once the vault is gone.
    CopyGenerated(Secret),
    /// Put what is selected in the shown entry's notes on the clipboard, as a copy of the whole
    /// notes is (concealed, cleared later). Nothing is done once the vault is gone.
    CopySelection(Secret),
    /// Remember in the vault that a group is shown open or closed. Not a change: nothing to save.
    SetExpanded {
        group: GroupId,
        expanded: bool,
    },
    /// Has the file changed or gone away since it was opened? Answered by [`Event::FileState`],
    /// from a thread of its own: looking at a file on a network mount that does not answer must
    /// not hold up locking, copying or the clipboard's clearing.
    CheckFile,
    /// The answer of a file check, from the thread that made it (not sent by the UI).
    FileChecked {
        path: PathBuf,
        state: FileState,
        /// How the file looked to the check. If that is how it looks to this vault now (a save of
        /// ours came in between), it is not a change by another program.
        seen: Option<Stamp>,
    },
    /// Lock or quit: save what is unsaved first. Answered by [`Event::Closed`], or by
    /// [`Event::CloseBlocked`] when the save did not work and the vault stays open.
    Close(Origin),
    /// The automatic lock: as `Close(Lock)`, except that nobody can be asked. A file that another
    /// program changed is merged and saved, like at any save. If what is unsaved cannot be saved
    /// (a folder that cannot be written), a copy of it waits in Keedex's own folder to be taken in
    /// at the next unlock (nothing is overwritten and nothing is said), and the vault is dropped
    /// all the same. Only if not even the copy can be written is it [`Event::CloseBlocked`]. A
    /// master key that was changed elsewhere keeps no copy: the vault is dropped, and
    /// [`Event::AutoLockKeyChanged`] says what was dropped. A form with changes goes along: it is applied
    /// like a Save, or, when that cannot be done, kept as a draft entry (see `draft`); the answer
    /// is [`Event::AutoLockForm`], or [`Event::AutoLockFormLost`] when nothing of it was kept.
    AutoLock {
        origin: Origin,
        form: LockForm,
    },
    /// Is the draft that an automatic lock made in the open vault? Answered by
    /// [`Event::DraftFound`].
    FindDraft {
        draft: Draft,
    },
    // ---- editing (`Lock` above also serves "discard and lock": it saves nothing)
    /// What the entry form starts from.
    OpenForm {
        request: u64,
        target: FormTarget,
    },
    /// The form's Save.
    SaveEntry {
        request: u64,
        target: FormTarget,
        submit: Box<Submit>,
    },
    /// A value the form held back (a protected custom field, the password) because the person
    /// asked to see it. `entry` is `None` for a new entry, which has nothing stored.
    ReadFormField {
        /// The form it is for (the shell's serial number of it): the answer carries it back.
        serial: u64,
        entry: Option<EntryId>,
        field: Field,
    },
    Action(EntryAction),
    /// Attach files to an entry, outside the form (a drop on the entry's view). Answered like an
    /// entry action: by [`Event::Mutated`], [`Event::ActionDone`] or [`Event::EditFailed`].
    AttachFile {
        entry: EntryId,
        paths: Vec<PathBuf>,
    },
    /// Add, rename, move, delete or restore a group. Answered by [`Event::GroupAdded`], [`Event::Mutated`],
    /// [`Event::ActionDone`] or [`Event::EditFailed`].
    Group(GroupAction),
    /// Is the entry that a form is open for still what the form started from? Asked after a merge
    /// brought something in; answered by [`Event::FormChecked`].
    CheckForm {
        /// The form it is for (the shell's serial number of it).
        serial: u64,
        entry: EntryId,
        /// The [`FormSeed::revision`] the form started from.
        revision: Option<u64>,
    },
    /// Write the database to `path` and go on in that file; the old one is left as it is.
    /// Answered by [`Event::SavedAs`], or by [`Event::Notice`] with the database still in the old
    /// file. The vault's own path is an ordinary save.
    SaveAs {
        path: PathBuf,
    },
    /// Try the save again after it failed.
    Retry,
    /// Change the master password (the key file, if there is one, stays) and save, if `current`
    /// is the password the database has now; unsaved changes go out with that save. Answered by
    /// [`Event::PasswordChanged`] or [`Event::PasswordNotChanged`], in the latter case with the
    /// old password still the one in force. Both texts are wiped when dropped. Changes that wait
    /// in Keedex's own folder are taken in first ([`Event::Merged`] with nothing to tell, if they
    /// brought something); one that cannot be read refuses the change.
    ChangePassword {
        current: Zeroizing<String>,
        new: Zeroizing<String>,
    },
    /// Keep what is unsaved in a copy of its own, next to the database (the answer to a save that
    /// cannot be made because the master key was changed elsewhere), and with `then` close the
    /// vault afterwards without a save. With `to`, the copy is that file, which the person picked
    /// (see the `recovery` module). Answered by [`Event::CopySaved`].
    SaveCopy {
        then: Option<Origin>,
        to: Option<PathBuf>,
    },
    // ---- the browser integration (sent by a `BrowserHandle`; see `worker/browser.rs`). Each
    // carries the channel its answer goes to: nothing of it passes through the UI thread.
    /// Is a database open?
    #[cfg(unix)]
    BrowserState {
        reply: Sender<bool>,
    },
    /// The entries of a web page, without passwords. `None` while no database is open.
    #[cfg(unix)]
    BrowserLogins {
        url: String,
        reply: Sender<Option<BrowserLogins>>,
    },
    /// The password of one of them.
    #[cfg(unix)]
    BrowserLogin {
        url: String,
        /// The entry's id as text.
        entry: String,
        reply: Sender<BrowserLoginAnswer>,
    },
    /// Stop the thread (after clearing the clipboard if it is ours).
    Shutdown,
}

#[derive(Debug)]
pub enum Event {
    Unlocked(Unlocked),
    UnlockFailed {
        id: u64,
        failure: Failure,
    },
    List(Listing),
    Detail(Option<Detail>),
    /// A field to show, until the user hides it.
    Revealed {
        entry: EntryId,
        field: Field,
        secret: Secret,
    },
    Code(CodeLine),
    /// Something is on the clipboard, and will be cleared after `clears_in` if still ours.
    Copied {
        field: Field,
        clears_in: Duration,
    },
    CopyFailed(String),
    ClipboardCleared(Cleared),
    FileState(FileState),
    /// The vault was dropped.
    Locked,
    /// [`Command::ChangePassword`] worked: the file opens with the new password.
    PasswordChanged,
    /// [`Command::ChangePassword`] did not: nothing was changed.
    PasswordNotChanged(PasswordRefusal),
    /// [`Command::SaveAs`] worked: the database is in this file now.
    SavedAs {
        path: PathBuf,
        file_name: String,
    },
    /// After [`Event::SavedAs`]: the new file lacks what another program wrote to the old one.
    /// To stay on the screen until it is dismissed.
    LeftBehind(String),
    // ---- editing and saving
    /// What the entry form starts from.
    FormOpened {
        request: u64,
        seed: Box<FormSeed>,
    },
    /// A value the form asked for; `None` when there is none (a new entry, a field that went).
    FormValue {
        /// The form it was asked for (see [`Command::ReadFormField`]): a form that was closed
        /// meanwhile, and another opened, does not take it.
        serial: u64,
        field: Field,
        secret: Option<Secret>,
    },
    /// The form's Save was taken; the entry is listed under `sidebar`'s counts now.
    EntrySaved {
        request: u64,
        entry: EntryId,
        sidebar: Sidebar,
    },
    /// The form's Save was refused (or only partly taken: see [`Rejection::created`]).
    EntryRejected {
        request: u64,
        rejection: Rejection,
    },
    /// An entry action was done: the lists are out of date.
    Mutated {
        sidebar: Sidebar,
        notice: Option<String>,
        /// What it moved into or out of the Recycle Bin.
        bin: Option<BinMove>,
    },
    /// A group was added: as [`Event::Mutated`], and the new one is to be selected.
    GroupAdded {
        group: GroupId,
        sidebar: Sidebar,
    },
    /// The file that another program changed was merged into the vault (by a save, or by a look
    /// at the file with nothing unsaved): what is on screen may be out of date, and the person is
    /// told what was merged.
    Merged {
        sidebar: Sidebar,
        notice: MergeNotice,
    },
    /// The answer to [`Command::CheckForm`]: what became of the entry since the form was made
    /// (`None`: nothing).
    FormChecked {
        serial: u64,
        stale: Option<Stale>,
    },
    /// Something to say that is not an answer to anything asked, quietly.
    Notice(String),
    /// The master key of the file was changed by another program, and nothing here is unsaved: the
    /// file cannot be merged, and will not be until the database is unlocked again with the new
    /// key. Said once for a file; the shell locks for it, unless the file is as this vault knows
    /// it again first ([`Event::FileState`] `Same`).
    DiskKeyChanged,
    /// The answer to [`Command::SaveCopy`].
    CopySaved {
        /// The close that waited for the copy (the copy is made first, then the vault dropped),
        /// if there was one.
        then: Option<Origin>,
        result: Result<Recovered, String>,
    },
    /// Something the user asked for did not work (not a save: see [`Event::Save`]).
    EditFailed(String),
    /// An entry action found nothing to do (the answer to a [`Command::Action`] that changed
    /// nothing: every action is answered, by this, by [`Event::Mutated`], by
    /// [`Event::NoRecycleBin`] or by [`Event::EditFailed`]).
    ActionDone,
    /// A form could not be opened (the answer to [`Command::OpenForm`]).
    FormFailed {
        request: u64,
        message: String,
    },
    /// "Move to the Recycle Bin" would have deleted for good (the database has no bin, or has it
    /// switched off): nothing was deleted; the shell is to ask.
    NoRecycleBin {
        entry: EntryId,
    },
    /// A save started, worked, or did not.
    Save(SaveEvent),
    /// The vault was saved if it had to be, and dropped.
    Closed(Origin),
    /// The form that went with the automatic lock was taken (so the window can let go of it): it
    /// was applied as it was (`None`), or a draft was made of it. Said before the save.
    AutoLockForm(Origin, Option<Draft>),
    /// Nothing of the form that went with the automatic lock was kept: the vault took neither it
    /// nor a draft, or the save then found the master key of the file changed (this then follows
    /// an [`Event::AutoLockForm`] of the same lock and overrides it). The lock went on all the
    /// same.
    AutoLockFormLost(Origin),
    /// The save of an automatic lock found the master key of the file changed: the vault is
    /// dropped and nothing of what was unsaved is kept. `owed_only`: only versions that a merge
    /// owed to the file were unsaved; the person had changed nothing.
    AutoLockKeyChanged {
        origin: Origin,
        owed_only: bool,
    },
    /// The answer to [`Command::FindDraft`]: the draft's title if it is in the vault (and not in
    /// the recycle bin).
    DraftFound {
        draft: Draft,
        title: Option<String>,
    },
    /// The vault could not be saved, so it was not dropped.
    CloseBlocked {
        origin: Origin,
        failure: SaveFailure,
    },
}

/// Why the master password was not changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordRefusal {
    /// What was typed as the current password is not it.
    WrongPassword,
    /// It could not be saved (or the database is not there): the words for it.
    Failed(String),
}

/// Why an unlock did not work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The password or key file was wrong (the UI keeps the text, selects it, and says so).
    pub wrong_credentials: bool,
    /// The vault's own message (or the shell's, for a key file it could not read).
    pub message: String,
    /// Set when the file's key derivation is over the usual limit: what it asks for, so the UI
    /// can offer to open anyway and hand the same request back in [`UnlockRequest::allow_kdf`].
    pub kdf: Option<KdfRequest>,
    /// The failure is about the file itself or its place (it exists already, it cannot be
    /// written or read there): on the create screen the field for the place is framed. Not set
    /// for what is about the password or the database's contents.
    pub about_place: bool,
}

#[derive(Debug)]
pub struct Unlocked {
    pub id: u64,
    pub path: PathBuf,
    pub file_name: String,
    pub sidebar: Sidebar,
    /// How long opening took (read, key derivation, decrypt).
    pub open_time: Duration,
}

/// The counts and groups of the sidebar, from the vault's own counting rules.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sidebar {
    /// What "All entries" lists.
    pub all: u32,
    /// What "Codes" lists.
    pub codes: u32,
    pub tags: Vec<TagCount>,
    /// The groups, depth-first; the recycle bin is not among them.
    pub groups: Vec<GroupItem>,
    pub bin: Option<(GroupId, u32)>,
    /// The bin's row is shown open.
    pub bin_expanded: bool,
    /// The groups in the bin, depth-first, from depth 1 (below the bin's row).
    pub bin_groups: Vec<GroupItem>,
    /// Deleting moves to the recycle bin (also while no bin group has been made yet).
    pub bin_enabled: bool,
    /// The root group and its name (it has a row in `groups` only while it holds entries).
    pub root: Option<(GroupId, String)>,
}

/// One group of the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupItem {
    pub id: GroupId,
    pub name: String,
    pub depth: u32,
    /// Entries in it and below it (for the root item: directly in it).
    pub count: u32,
    pub expanded: bool,
    pub has_children: bool,
    /// The root group's own entries, which no other row lists.
    pub direct_only: bool,
    /// The recycle bin is somewhere below it (another program put it inside a group).
    pub holds_bin: bool,
    /// It is the recycle bin or inside it.
    pub in_bin: bool,
}

#[derive(Debug)]
pub struct Listing {
    pub entries: Vec<EntrySummary>,
    pub view: View,
    /// How many entries the scope has, whatever is typed.
    pub scope_count: u32,
    /// A query was looked for only in the scope, not in the whole database.
    pub in_place: bool,
    /// How long the vault call took.
    pub took: Duration,
}

/// A one-time code, as shown: grouped digits and the seconds it still has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeLine {
    pub entry: EntryId,
    pub text: String,
    pub seconds: u32,
}

/// What the entry view shows. Password and protected values are not in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detail {
    pub id: EntryId,
    pub title: String,
    pub group_path: String,
    pub username: String,
    pub url: String,
    pub notes: String,
    pub tags: Vec<String>,
    /// Custom fields, and standard fields the file marks protected; no values for protected ones.
    pub fields: Vec<DetailField>,
    pub attachments: Vec<(String, u64)>,
    pub has_password: bool,
    pub code: Option<CodeLine>,
    /// How many older versions the entry has.
    pub versions: usize,
    pub modified: Option<i64>,
    /// The entry is in the recycle bin (or in a group inside it).
    pub in_bin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailField {
    pub name: String,
    pub field: Field,
    pub protected: bool,
    /// Empty when protected.
    pub value: String,
}

/// The state of the file on disk compared with when it was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
    Same,
    Changed,
    Missing,
}

/// The open vault and what is being shown of it. All logic of the worker is here.
pub struct Session {
    open: Option<Open>,
    clip: Clip,
    /// Keedex's own folder: the locks and the waiting copies of the databases that are opened
    /// (see `vault::SaveOptions::own_folder`), and the folder for "Save a copy…" (see the
    /// `recovery` module).
    own_folder: Option<PathBuf>,
    /// Told when an automatic lock is over (see [`LockSignal`]).
    lock_signal: Option<Arc<LockSignal>>,
}

/// How an automatic lock ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockOutcome {
    /// The vault was dropped.
    Dropped,
    /// The vault is still open: the lock could not happen.
    Blocked,
    /// There was no vault to drop (an unlock that failed, a lock that came after another).
    NoVault,
}

#[derive(Debug, Default)]
struct LockState {
    asked: u64,
    finished: u64,
    last: Option<LockOutcome>,
    /// The worker thread has ended (it will answer nothing).
    gone: bool,
}

/// How many locks were asked of the worker and how many it has finished (locked, or blocked). The
/// sleep notice is answered by the shell on the UI thread, which waits for this (bounded) so that
/// the vault is gone before the computer sleeps: the worker's events reach the UI thread through
/// its event loop, which does not run while it waits, so this is the way the worker tells it
/// directly. A lock is counted from the moment it is in the worker's queue, and ends when the
/// worker has finished it or has ended itself: nobody waits for an answer that cannot come.
#[derive(Debug, Default)]
pub struct LockSignal {
    state: std::sync::Mutex<LockState>,
    changed: std::sync::Condvar,
}

impl LockSignal {
    fn state(&self) -> std::sync::MutexGuard<'_, LockState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A lock is about to be sent to the worker. [`Self::not_sent`] takes it back if the send
    /// fails.
    pub fn asked(&self) {
        self.state().asked += 1;
    }

    /// The lock that was counted by [`Self::asked`] could not be sent.
    pub fn not_sent(&self) {
        let mut state = self.state();
        state.asked = state.asked.saturating_sub(1);
        drop(state);
        self.changed.notify_all();
    }

    /// The worker has finished a lock, whatever its end.
    pub fn finished(&self, outcome: LockOutcome) {
        let mut state = self.state();
        state.finished += 1;
        state.last = Some(outcome);
        drop(state);
        self.changed.notify_all();
    }

    /// The worker thread ended: whatever was asked and not finished never will be.
    pub fn worker_ended(&self) {
        self.state().gone = true;
        self.changed.notify_all();
    }

    /// The worker thread has ended: nothing sent to it is answered any more.
    pub fn is_gone(&self) -> bool {
        self.state().gone
    }

    /// A lock was asked for and will be answered, and is not yet.
    pub fn pending(&self) -> bool {
        let state = self.state();
        !state.gone && state.asked > state.finished
    }

    /// How many locks have been sent to the worker so far (one that could not be sent is not
    /// counted). A caller that looks before and after something sees whether a lock was sent
    /// meanwhile, even one that is finished already.
    pub fn asked_total(&self) -> u64 {
        self.state().asked
    }

    /// How the lock that finished last ended.
    pub fn last_outcome(&self) -> Option<LockOutcome> {
        self.state().last
    }

    /// Wait until no lock is pending, at most `limit`. Whether none is.
    pub fn wait_idle(&self, limit: Duration) -> bool {
        let guard = self.state();
        let (guard, _) = self
            .changed
            .wait_timeout_while(guard, limit, |state| {
                !state.gone && state.asked > state.finished
            })
            .unwrap_or_else(|e| e.into_inner());
        guard.gone || guard.asked <= guard.finished
    }
}

/// Tells [`LockSignal`] that a lock is finished, however the code that ran it ends (a panic
/// included).
pub(crate) struct LockFinish {
    signal: Option<Arc<LockSignal>>,
    pub(crate) outcome: LockOutcome,
}

impl LockFinish {
    pub(crate) fn new(signal: Option<Arc<LockSignal>>) -> Self {
        // Until the lock says otherwise, it did not drop the vault.
        Self {
            signal,
            outcome: LockOutcome::Blocked,
        }
    }
}

impl Drop for LockFinish {
    fn drop(&mut self) {
        if let Some(signal) = &self.signal {
            signal.finished(self.outcome);
        }
    }
}

/// Tells [`LockSignal`] that the worker thread is over, however it ends.
struct WorkerEnd(Arc<LockSignal>);

impl Drop for WorkerEnd {
    fn drop(&mut self) {
        self.0.worker_ended();
    }
}

impl Default for Session {
    fn default() -> Self {
        Self::with_board(Box::new(SystemBoard::default()))
    }
}

struct Open {
    id: u64,
    vault: Vault,
    /// Why the last save did not work, until one does (or the file is read again).
    failure: Option<SaveFailure>,
    /// A command changed the vault and the batch it was in has not saved yet.
    wants_save: bool,
    /// The file as it was when it was read (or written, for a new database).
    stamp: Option<Stamp>,
    /// For a database written by this very attempt: how its file looked right after. The file is
    /// removed again only if it still looks like that when the attempt is abandoned.
    created_stamp: Option<Stamp>,
    /// How the file looked when merging it was refused and the person was told: not read again
    /// and not told again while it looks the same.
    merge_refused: Option<Stamp>,
    /// Whether that refusal was for a changed master key.
    refused_for_key: bool,
    /// The person changed something (a form's Save, an entry action) that no save has written
    /// yet. A vault that is unsaved without this holds only versions a merge owes to the file.
    own_edits: bool,
    /// The form's Save that was run last, and whether the vault took it: an automatic lock that
    /// was sent after it knows whether the form it carries was saved already. It belongs to this
    /// open vault: request numbers start again at 1 with the next window, so a note from an
    /// earlier database must never be taken for one of this.
    last_save: Option<(u64, bool)>,
    /// How many times a merge from the file was really tried (a test counts them).
    #[cfg(test)]
    merge_tries: u32,
    /// What a test does between the two times "Save As…" reads a file that cannot be read.
    #[cfg(test)]
    before_retry: Option<Box<dyn FnOnce() + Send>>,
}

/// Where the file is and how it looked when the database was opened: what a file check needs,
/// away from the worker thread.
#[derive(Debug, Clone)]
pub struct FileProbe {
    path: PathBuf,
    opened_as: Option<Stamp>,
}

impl FileProbe {
    /// Look at the file now. This can block for as long as the file system does.
    #[cfg(test)]
    pub fn state(&self) -> FileState {
        self.look().0
    }

    /// The state, and the file as it looked.
    fn look(&self) -> (FileState, Option<Stamp>) {
        let seen = stamp_of(&self.path);
        let state = match (seen, self.opened_as) {
            (None, _) => FileState::Missing,
            (Some(now), Some(then)) if now != then => FileState::Changed,
            _ => FileState::Same,
        };
        (state, seen)
    }
}

/// What identifies a file's content cheaply: when it was written and how long it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    modified: SystemTime,
    len: u64,
}

fn stamp_of(path: &Path) -> Option<Stamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some(Stamp {
        modified: meta.modified().ok()?,
        len: meta.len(),
    })
}

impl Session {
    pub fn with_board(board: Box<dyn clipboard::Board>) -> Self {
        // A test never reaches the real settings folder: it names a folder of its own
        // (`with_own_folder`), or has none.
        #[cfg(test)]
        let folder = None;
        #[cfg(not(test))]
        let folder = crate::recent::config_dir();
        Self::with_own_folder(board, folder)
    }

    /// A session with `folder` as Keedex's own folder.
    pub fn with_own_folder(board: Box<dyn clipboard::Board>, folder: Option<PathBuf>) -> Self {
        Self {
            open: None,
            clip: Clip::new(board),
            own_folder: folder,
            lock_signal: None,
        }
    }

    /// Have `vault` lock its saves, and keep its waiting copies, in the own folder.
    fn use_own_folder(&self, vault: &mut Vault) {
        let options = vault.save_options().clone();
        vault.set_save_options(options.with_own_folder(self.own_folder.clone()));
    }

    #[cfg(test)]
    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// When the worker must wake up without a command: to clear the clipboard.
    pub fn deadline(&self) -> Option<Instant> {
        self.clip.deadline()
    }

    /// Do what is due at `now` (clearing the clipboard).
    pub fn tick(&mut self, now: Instant, emit: &mut dyn FnMut(Event)) {
        if let Some(cleared) = self.clip.clear_if_due(now) {
            emit(Event::ClipboardCleared(cleared));
        }
    }

    pub fn handle(&mut self, command: Command, emit: &mut dyn FnMut(Event)) {
        match command {
            Command::Unlock(request) => self.unlock(request, emit),
            Command::Create(request) => self.create(request, emit),
            Command::Lock => {
                // Dropping wipes the master password and the protected values.
                self.open = None;
                self.clear_clipboard_now(emit);
                emit(Event::Locked);
            }
            Command::ClearClipboard => self.clear_clipboard_now(emit),
            Command::SetClipboardTime(time) => self.clip.set_clear_after(time),
            Command::FindDraft { draft } => self.find_draft(draft, emit),
            Command::Discard(id) => {
                if self.open.as_ref().is_some_and(|open| open.id == id)
                    && let Some(open) = self.open.take()
                {
                    open.remove_if_created_here();
                }
            }
            Command::Browse(view) => {
                if let Some(open) = &self.open {
                    emit(Event::List(open.browse(view)));
                }
            }
            Command::Select(id) => {
                let detail = id.and_then(|id| self.open.as_ref()?.detail(id));
                emit(Event::Detail(detail));
            }
            Command::Reveal { entry, field } => {
                if let Some(secret) = self.open.as_ref().and_then(|o| o.read(entry, &field)) {
                    emit(Event::Revealed {
                        entry,
                        field,
                        secret,
                    });
                }
            }
            Command::Copy { entry, field } => self.copy(entry, field, emit),
            Command::CopyGenerated(secret) => {
                if self.open.is_some() {
                    self.put_on_clipboard(&secret, Field::Password, emit);
                }
            }
            Command::CopySelection(secret) => {
                if self.open.is_some() && !secret.is_empty() {
                    self.put_on_clipboard(&secret, Field::Notes, emit);
                }
            }
            Command::RefreshCode(entry) => {
                if let Some(code) = self.open.as_ref().and_then(|o| o.code(entry)) {
                    emit(Event::Code(code));
                }
            }
            Command::SetExpanded { group, expanded } => {
                if let Some(open) = &mut self.open {
                    // A group that is gone (or a vault that refuses) is not worth a message.
                    let _ = open.vault.set_group_expanded(group, expanded);
                }
            }
            // Looked at by the thread loop, which does not wait for the file (see `spawn_with`).
            Command::CheckFile => {}
            Command::FileChecked { path, state, seen } => {
                // Only for the database that is open now: a check that outlived a lock says nothing.
                let is_open_file = self
                    .open
                    .as_ref()
                    .and_then(|open| open.vault.path())
                    .is_some_and(|open_path| open_path == path);
                if is_open_file {
                    // A save of ours since the check began made the file look like this.
                    let ours = seen.is_some() && seen == self.open.as_ref().and_then(|o| o.stamp);
                    let mut state = if state == FileState::Changed && ours {
                        FileState::Same
                    } else {
                        state
                    };
                    if state == FileState::Changed
                        && let Some(open) = self.open.as_mut()
                    {
                        if !open.vault.is_dirty() {
                            // Nothing unsaved: the file is merged in, and the person is told.
                            if open.merge_from_disk(emit) == edit::DiskMerge::Done {
                                state = FileState::Same;
                            }
                        } else if open.failure.is_none() {
                            // Unsaved changes whose save is yet to come: the save merges.
                            open.wants_save = true;
                        }
                    }
                    emit(Event::FileState(state));
                }
            }
            Command::Close(origin) => self.close(origin, emit),
            Command::AutoLock { origin, form } => self.auto_lock(origin, form, emit),
            Command::OpenForm { request, target } => self.open_form(request, target, emit),
            Command::SaveEntry {
                request,
                target,
                submit,
            } => self.save_entry(request, target, *submit, emit),
            Command::ReadFormField {
                serial,
                entry,
                field,
            } => self.read_form_field(serial, entry, field, emit),
            Command::Action(action) => self.entry_action(action, emit),
            Command::AttachFile { entry, paths } => self.attach_file(entry, paths, emit),
            Command::Group(action) => self.group_action(action, emit),
            Command::CheckForm {
                serial,
                entry,
                revision,
            } => self.check_form(serial, entry, revision, emit),
            Command::SaveAs { path } => self.save_as(&path, emit),
            Command::Retry => self.retry_save(emit),
            Command::ChangePassword { current, new } => self.change_password(&current, &new, emit),
            Command::SaveCopy { then, to } => self.save_copy(then, to.as_deref(), emit),
            // Nothing is emitted, selected or copied: the answer goes to who asked. (A send
            // that fails is one that stopped waiting.)
            #[cfg(unix)]
            Command::BrowserState { reply } => {
                let _ = reply.send(self.open.is_some());
            }
            #[cfg(unix)]
            Command::BrowserLogins { url, reply } => {
                let _ = reply.send(self.browser_logins(&url));
            }
            #[cfg(unix)]
            Command::BrowserLogin { url, entry, reply } => {
                let _ = reply.send(self.browser_login(&url, &entry));
            }
            Command::Shutdown => {
                self.save_on_the_way_out();
                self.open = None;
                self.clear_clipboard_now(emit);
            }
        }
    }

    /// On lock and on quit: our text comes off the clipboard now, even when it cannot be read to
    /// compare (see the clipboard module).
    fn clear_clipboard_now(&mut self, emit: &mut dyn FnMut(Event)) {
        if self.clip.is_holding() {
            emit(Event::ClipboardCleared(self.clip.clear_now()));
        }
    }

    /// What to compare the file on disk with, to be used away from this thread.
    pub fn file_probe(&self) -> Option<FileProbe> {
        let open = self.open.as_ref()?;
        Some(FileProbe {
            path: open.vault.path()?.to_path_buf(),
            opened_as: open.stamp,
        })
    }

    fn copy(&mut self, entry: EntryId, field: Field, emit: &mut dyn FnMut(Event)) {
        let Some(open) = &self.open else { return };
        let Some(secret) = open.read(entry, &field) else {
            emit(Event::CopyFailed("There is nothing to copy.".into()));
            return;
        };
        if secret.is_empty() {
            emit(Event::CopyFailed("This field is empty.".into()));
            return;
        }
        self.put_on_clipboard(&secret, field, emit);
    }

    fn put_on_clipboard(&mut self, secret: &Secret, field: Field, emit: &mut dyn FnMut(Event)) {
        match self.clip.put(secret.expose(), Instant::now()) {
            Ok(()) => emit(Event::Copied {
                field,
                clears_in: self.clip.clear_after(),
            }),
            Err(message) => emit(Event::CopyFailed(format!("Cannot copy: {message}"))),
        }
    }

    fn unlock(&mut self, request: UnlockRequest, emit: &mut dyn FnMut(Event)) {
        // One vault at a time; a new attempt replaces whatever is open.
        self.open = None;
        let id = request.id;
        let started = Instant::now();
        let cancel = request.cancel.clone();
        // The file's stamp is taken before it is read: a change between the two is then seen
        // as a change, not hidden.
        let stamp = stamp_of(&request.path);
        match open_vault(request) {
            _ if cancel.load(Ordering::SeqCst) => {} // nobody is waiting; the vault drops here
            Ok(mut vault) => {
                self.use_own_folder(&mut vault);
                self.announce(id, vault, started, false, stamp, emit);
            }
            Err(failure) => emit(Event::UnlockFailed { id, failure }),
        }
    }

    /// Make a new database file and open it. The vault that was just written is the open one:
    /// the key is not derived a second time.
    fn create(&mut self, request: CreateRequest, emit: &mut dyn FnMut(Event)) {
        self.open = None;
        let started = Instant::now();
        let CreateRequest {
            id,
            path,
            mut password,
            cancel,
        } = request;
        // A file with this name is never replaced from here, whatever the save dialog asked:
        // checked before any key derivation runs, and here, not on the UI thread.
        if path.symlink_metadata().is_ok() {
            emit(Event::UnlockFailed {
                id,
                failure: Failure {
                    wrong_credentials: false,
                    message: "A file with this name already exists. Choose another name.".into(),
                    kdf: None,
                    about_place: true,
                },
            });
            return;
        }
        let credentials = Credentials::password(std::mem::take(&mut *password));
        let name = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Database".into());
        let made = Vault::create(&credentials, &name).and_then(|mut vault| {
            // Given up while the key was being derived: nothing is written.
            if cancel.load(Ordering::SeqCst) {
                return Ok(None);
            }
            self.use_own_folder(&mut vault);
            // `save_as` refuses a file that exists, so a file it wrote is ours.
            vault.save_as(&path)?;
            Ok(Some(vault))
        });
        match made {
            Ok(Some(vault)) if cancel.load(Ordering::SeqCst) => {
                // Given up while it was written: the file this attempt made goes again.
                if stamp_of(&path).is_some() {
                    let _ = std::fs::remove_file(&path);
                }
                drop(vault);
            }
            Ok(Some(vault)) => self.announce(id, vault, started, true, None, emit),
            Ok(None) => {}
            Err(error) => emit(Event::UnlockFailed {
                id,
                failure: failure(error),
            }),
        }
    }

    /// `created` is set for a database this attempt has just written; `stamp` is the file's
    /// stamp from before it was read (taken now for a created file, which nobody else knows yet).
    fn announce(
        &mut self,
        id: u64,
        mut vault: Vault,
        started: Instant,
        created: bool,
        stamp: Option<Stamp>,
        emit: &mut dyn FnMut(Event),
    ) {
        let open_time = started.elapsed();
        let path = vault.path().map(Path::to_path_buf).unwrap_or_default();
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stamp = if created { stamp_of(&path) } else { stamp };
        // Before the lists are made: what waited for this database is part of it, and the save
        // that follows this batch writes it.
        let merged = vault.take_in_waiting_copies();
        let open = Open {
            id,
            failure: None,
            wants_save: vault.has_waiting_copies_taken(),
            stamp,
            created_stamp: created.then_some(stamp).flatten(),
            merge_refused: None,
            refused_for_key: false,
            own_edits: merged,
            last_save: None,
            #[cfg(test)]
            merge_tries: 0,
            #[cfg(test)]
            before_retry: None,
            vault,
        };
        let sidebar = open.sidebar();
        let listing = open.browse(View {
            scope: Scope::All,
            query: String::new(),
            seq: 0,
        });
        emit(Event::Unlocked(Unlocked {
            id,
            path,
            file_name,
            sidebar,
            open_time,
        }));
        emit(Event::List(listing));
        self.open = Some(open);
    }
}

impl Open {
    fn sidebar(&self) -> Sidebar {
        let tree = self.vault.groups();
        let mut groups = Vec::new();
        let root = &tree.root;
        if root.entry_count > 0 {
            groups.push(GroupItem {
                id: root.id,
                name: root.name.clone(),
                depth: 0,
                count: root.entry_count,
                expanded: false,
                has_children: false,
                direct_only: true,
                holds_bin: false,
                in_bin: false,
            });
        }
        let mut bin = None;
        let mut bin_expanded = false;
        let mut bin_groups = Vec::new();
        for child in &root.children {
            if child.is_recycle_bin {
                bin = Some((child.id, child.total_count));
                bin_expanded = child.is_expanded;
                for below in &child.children {
                    walk_groups(below, 1, true, &mut bin_groups);
                }
            } else {
                walk_groups(child, 0, false, &mut groups);
            }
        }
        Sidebar {
            all: self.vault.count(&Filter::All),
            codes: self.vault.count(&Filter::HasTotp),
            tags: self.vault.tags(),
            groups,
            bin,
            bin_expanded,
            bin_groups,
            bin_enabled: self.vault.recycle_bin_enabled(),
            root: Some((root.id, root.name.clone())),
        }
    }

    fn browse(&self, view: View) -> Listing {
        let started = Instant::now();
        let filter = view.scope.filter();
        let query = view.query.trim();
        // A plain search leaves out the recycle bin and a group with searching off (its own
        // setting or an inherited one): a query typed there looks in that place.
        let in_place = !query.is_empty()
            && match &view.scope {
                Scope::Bin(_) | Scope::BinGroup(_) => true,
                Scope::Group { id, .. } => self.vault.group(*id).is_ok_and(|g| !g.searchable),
                _ => false,
            };
        let entries = if query.is_empty() {
            self.vault.entries(filter.clone())
        } else if in_place {
            self.vault.search_in(query, &filter)
        } else {
            // A typed name is looked for in the whole database, wherever the person stands.
            self.vault.search(query)
        };
        Listing {
            entries,
            scope_count: self.vault.count(&filter),
            in_place,
            took: started.elapsed(),
            view,
        }
    }

    fn detail(&self, id: EntryId) -> Option<Detail> {
        let view = self.vault.entry(id).ok()?;
        let summary = view.summary;
        let in_bin = self.vault.is_in_recycle_bin(id).unwrap_or(false);
        let mut fields = Vec::new();
        for hidden in &summary.hidden {
            let (name, field) = match hidden {
                StandardField::UserName => ("Username", Field::UserName),
                StandardField::Url => ("URL", Field::Url),
                _ => continue,
            };
            fields.push(DetailField {
                name: name.into(),
                field,
                protected: true,
                value: String::new(),
            });
        }
        if view.notes_hidden {
            fields.push(DetailField {
                name: "Notes".into(),
                field: Field::Notes,
                protected: true,
                value: String::new(),
            });
        }
        for custom in view
            .fields
            .into_iter()
            .filter(|f| !f.is_one_time_password())
        {
            fields.push(DetailField {
                field: Field::Custom(custom.name.clone()),
                name: custom.name,
                protected: custom.protected,
                value: custom.value.unwrap_or_default(),
            });
        }
        let has_password = self
            .vault
            .reveal(id, &FieldRef::Password)
            .is_ok_and(|secret| !secret.is_empty());
        Some(Detail {
            id,
            title: summary.title,
            group_path: summary.group_path.join(" / "),
            username: summary.username,
            url: summary.url,
            notes: view.notes,
            tags: summary.tags,
            fields,
            attachments: view
                .attachments
                .into_iter()
                .map(|a| (a.name, a.size))
                .collect(),
            has_password,
            code: if summary.has_totp {
                self.code(id).or_else(|| {
                    Some(CodeLine {
                        entry: id,
                        text: "—".into(),
                        seconds: 0,
                    })
                })
            } else {
                None
            },
            versions: view.history.len(),
            modified: view.times.modified,
            in_bin,
        })
    }

    /// A field's value, for showing or copying.
    fn read(&self, entry: EntryId, field: &Field) -> Option<Secret> {
        let reference = match field {
            Field::Password => FieldRef::Password,
            Field::UserName => FieldRef::UserName,
            Field::Url => FieldRef::Url,
            Field::Notes => FieldRef::Notes,
            Field::Custom(name) => FieldRef::Custom(name.clone()),
            Field::Code => {
                let code = self.vault.totp(entry).ok()??;
                return Some(Secret::new(code.code().to_owned()));
            }
        };
        self.vault.reveal(entry, &reference).ok()
    }

    fn code(&self, entry: EntryId) -> Option<CodeLine> {
        let code = self.vault.totp(entry).ok()??;
        Some(CodeLine {
            entry,
            text: present::format_code(code.code()),
            seconds: u32::try_from(code.seconds_remaining()).unwrap_or(0),
        })
    }

    /// An abandoned create: the file this attempt wrote goes, unless it has been touched since.
    fn remove_if_created_here(&self) {
        let (Some(path), Some(made)) = (self.vault.path(), self.created_stamp) else {
            return;
        };
        if stamp_of(path) == Some(made) {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn walk_groups(node: &GroupNode, depth: u32, in_bin: bool, out: &mut Vec<GroupItem>) {
    fn holds_bin(node: &GroupNode) -> bool {
        node.children
            .iter()
            .any(|c| c.is_recycle_bin || holds_bin(c))
    }
    let in_bin = in_bin || node.is_recycle_bin;
    out.push(GroupItem {
        id: node.id,
        name: node.name.clone(),
        depth,
        count: node.total_count,
        expanded: node.is_expanded,
        has_children: !node.children.is_empty(),
        direct_only: false,
        holds_bin: !in_bin && holds_bin(node),
        in_bin,
    });
    for child in &node.children {
        walk_groups(child, depth + 1, in_bin, out);
    }
}

fn open_vault(request: UnlockRequest) -> Result<Vault, Failure> {
    let UnlockRequest {
        path,
        mut password,
        key_file,
        allow_kdf,
        ..
    } = request;
    // Moved, not copied: `password` is left empty and wiped on drop, the credentials wipe theirs.
    let mut credentials = Credentials::password(std::mem::take(&mut *password));
    if let Some(key_file) = key_file {
        let mut bytes = read_key_file(&key_file)?;
        credentials = credentials.with_key_file(std::mem::take(&mut *bytes));
    }
    let mut options = OpenOptions::default();
    if let Some(request) = &allow_kdf {
        options = options.allowing_kdf(request);
    }
    Vault::open_with(&path, &credentials, &options).map_err(failure)
}

fn failure(error: Error) -> Failure {
    Failure {
        wrong_credentials: matches!(error, Error::WrongCredentials),
        about_place: matches!(error, Error::Io { .. }),
        kdf: match &error {
            Error::KdfTooExpensive { request, .. } => Some(*request),
            _ => None,
        },
        message: error.to_string(),
    }
}

/// The bytes of a key file in a buffer that is wiped when dropped. Only a regular file of a sane
/// size is read, and the buffer is sized up front so reading does not leave an unwiped, grown-out
/// copy behind.
fn read_key_file(path: &std::path::Path) -> Result<Zeroizing<Vec<u8>>, Failure> {
    use std::io::Read;
    let fail = |message: String| Failure {
        wrong_credentials: false,
        kdf: None,
        about_place: false,
        message,
    };
    let cannot =
        |e: std::io::Error| fail(format!("cannot read the key file {}: {e}", path.display()));
    let metadata = std::fs::metadata(path).map_err(cannot)?;
    if !metadata.is_file() {
        return Err(fail(format!(
            "the key file {} is not a regular file",
            path.display()
        )));
    }
    if metadata.len() > MAX_KEY_FILE {
        return Err(fail(format!(
            "the key file {} is larger than {} MiB",
            path.display(),
            MAX_KEY_FILE >> 20
        )));
    }
    let capacity = usize::try_from(metadata.len())
        .unwrap_or(0)
        .saturating_add(1);
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    std::fs::File::open(path)
        .map_err(cannot)?
        .take(MAX_KEY_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(cannot)?;
    if bytes.len() as u64 > MAX_KEY_FILE {
        return Err(fail(format!(
            "the key file {} is larger than {} MiB",
            path.display(),
            MAX_KEY_FILE >> 20
        )));
    }
    Ok(bytes)
}

/// The longest the way out waits for the worker when something is unsaved: a save queued behind
/// another can take its time, and what is not saved is lost.
pub const SAVE_WAIT: Duration = Duration::from_secs(15);

/// The handle the UI keeps: send commands, never wait for them.
#[derive(Clone)]
pub struct Worker {
    tx: Sender<Command>,
    done: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    /// Commands that change the vault, or may (the answer of a file check merges a changed file
    /// and saves what that owes), sent and not yet finished (their batch is saved and over).
    queued: Arc<AtomicUsize>,
    /// The vault held unsaved changes at the end of the thread's last batch.
    dirty: Arc<AtomicBool>,
    /// Automatic locks asked and finished.
    lock_signal: Arc<LockSignal>,
}

impl Worker {
    /// What tells that the automatic locks that were sent are over.
    pub fn lock_signal(&self) -> &Arc<LockSignal> {
        &self.lock_signal
    }

    /// Send a command. Whether it was sent: `false` when the thread has ended, and nothing will
    /// answer it.
    pub fn send(&self, command: Command) -> bool {
        let is_lock = matches!(command, Command::AutoLock { .. });
        if is_lock {
            self.lock_signal.asked();
        }
        // A command that will change the vault is counted from here until the thread has run it
        // and saved after it, so that something queued is never missed by `has_unsaved`.
        let changes = changes_vault(&command);
        if changes {
            self.queued.fetch_add(1, Ordering::SeqCst);
        }
        // The thread ends when every sender is gone, or when it panics: a failed send means the
        // process is shutting down, or the thread is gone.
        if self.tx.send(command).is_err() {
            if changes {
                self.queued.fetch_sub(1, Ordering::SeqCst);
            }
            if is_lock {
                self.lock_signal.not_sent();
            }
            return false;
        }
        true
    }

    /// Whether something is waiting to be saved: a command that changes the vault (or a look at
    /// the file that may merge it, and so owe it a save) is queued or running, or the vault holds
    /// changes that are not saved. On the way out the worker is given time for it.
    pub fn has_unsaved(&self) -> bool {
        self.queued.load(Ordering::SeqCst) > 0 || self.dirty.load(Ordering::SeqCst)
    }

    /// Whether a command that changes the vault (or a look at the file that may merge it) is
    /// queued or running: [`Self::has_unsaved`] without the changes the vault already holds.
    pub fn has_queued(&self) -> bool {
        self.queued.load(Ordering::SeqCst) > 0
    }

    /// Ask the thread to finish (clearing the clipboard if it is still ours, and saving what is
    /// unsaved) and wait for it: `wait`, or [`SAVE_WAIT`] when something is unsaved. Returns
    /// whether it finished.
    pub fn shutdown(&self, wait: Duration) -> bool {
        let wait = if self.has_unsaved() {
            wait.max(SAVE_WAIT)
        } else {
            wait
        };
        self.send(Command::Shutdown);
        let (lock, condvar) = &*self.done;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let (guard, _) = condvar
            .wait_timeout_while(guard, wait, |finished| !*finished)
            .unwrap_or_else(|e| e.into_inner());
        *guard
    }
}

/// Start the worker thread. `sink` is called on that thread for every event.
///
/// Commands that were queued up while the thread was busy are looked at together: of several
/// that ask for a list (typing "g", "gi", "git" while a slow call runs), only the last is run,
/// and of several detail requests only the last. Everything else runs in order.
pub fn spawn(sink: impl Fn(Event) + Send + 'static) -> Worker {
    spawn_with(sink, Session::default)
}

/// [`spawn`] with the session made on the new thread by `make` (a test gives it a fake clipboard).
pub fn spawn_with(
    sink: impl Fn(Event) + Send + 'static,
    make: impl FnOnce() -> Session + Send + 'static,
) -> Worker {
    let (tx, rx) = mpsc::channel::<Command>();
    let answer = tx.clone();
    let done = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let signal = done.clone();
    let queued = Arc::new(AtomicUsize::new(0));
    let queued_count = queued.clone();
    let dirty = Arc::new(AtomicBool::new(false));
    let dirty_flag = dirty.clone();
    let lock_signal = Arc::new(LockSignal::default());
    let lock_signal_for_thread = lock_signal.clone();
    thread::Builder::new()
        .name("vault-worker".into())
        .spawn(move || {
            // Whatever the way out (a panic too), nobody waits for this thread's answers.
            let _end = WorkerEnd(lock_signal_for_thread.clone());
            let mut session = make();
            session.lock_signal = Some(lock_signal_for_thread);
            let mut emit = |event| sink(event);
            // At most one file check is in flight: a mount that does not answer costs one
            // short-lived thread, not one every few seconds.
            let checking = Arc::new(AtomicBool::new(false));
            'run: loop {
                // Sleep until a command comes, or until the clipboard is due to be cleared.
                let first = match session.deadline() {
                    Some(at) => match rx.recv_timeout(at.saturating_duration_since(Instant::now()))
                    {
                        Ok(command) => command,
                        Err(RecvTimeoutError::Timeout) => {
                            session.tick(Instant::now(), &mut emit);
                            continue;
                        }
                        Err(RecvTimeoutError::Disconnected) => break,
                    },
                    None => match rx.recv() {
                        Ok(command) => command,
                        Err(_) => break,
                    },
                };
                let mut batch = vec![first];
                batch.extend(rx.try_iter());
                let changing = batch.iter().filter(|c| changes_vault(c)).count();
                for command in coalesce(batch) {
                    if matches!(command, Command::CheckFile) {
                        start_file_check(&session, &checking, &answer, &queued_count);
                        continue;
                    }
                    let shutdown = matches!(command, Command::Shutdown);
                    session.handle(command, &mut emit);
                    if shutdown {
                        break 'run;
                    }
                }
                // What this batch changed is saved once, after all of it.
                session.flush(&mut emit);
                // The flag first, then the count: there is no moment when neither says so.
                dirty_flag.store(session.has_unsaved(), Ordering::SeqCst);
                queued_count.fetch_sub(changing, Ordering::SeqCst);
                session.tick(Instant::now(), &mut emit);
            }
            // Whatever the way out, a secret of ours does not outlive the thread.
            session.handle(Command::Shutdown, &mut emit);
            let (lock, condvar) = &*signal;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            condvar.notify_all();
        })
        .expect("the worker thread starts");
    Worker {
        tx,
        done,
        queued,
        dirty,
        lock_signal,
    }
}

/// Look at the open database's file on a thread of its own and send the answer back to the
/// worker as [`Command::FileChecked`]. Does nothing while the previous check is still running.
fn start_file_check(
    session: &Session,
    checking: &Arc<AtomicBool>,
    answer: &Sender<Command>,
    queued: &Arc<AtomicUsize>,
) {
    let Some(probe) = session.file_probe() else {
        return;
    };
    if checking.swap(true, Ordering::SeqCst) {
        return;
    }
    let checking = checking.clone();
    let answer = answer.clone();
    let queued = queued.clone();
    let started = thread::Builder::new().name("file-check".into()).spawn({
        let checking = checking.clone();
        move || {
            let (state, seen) = probe.look();
            // The answer may merge a file and save what that owes (a key derivation, a write): it
            // counts as unsaved work from the moment it is sent, so that a quit that comes
            // meanwhile gives the worker time for it (see `Worker::has_unsaved`).
            queued.fetch_add(1, Ordering::SeqCst);
            let sent = answer.send(Command::FileChecked {
                path: probe.path,
                state,
                seen,
            });
            if sent.is_err() {
                queued.fetch_sub(1, Ordering::SeqCst);
            }
            checking.store(false, Ordering::SeqCst);
        }
    });
    if started.is_err() {
        checking.store(false, Ordering::SeqCst);
    }
}

/// Drop the commands that a later one in the batch makes pointless.
/// Whether a command can change the vault (and so leave something to save).
fn changes_vault(command: &Command) -> bool {
    // A look at the file that found it changed merges it, and saves what that owes.
    matches!(
        command,
        Command::SaveEntry { .. }
            | Command::Action(_)
            | Command::AttachFile { .. }
            | Command::Group(_)
            | Command::FileChecked { .. }
            | Command::SaveAs { .. }
            | Command::ChangePassword { .. }
    )
}

fn coalesce(batch: Vec<Command>) -> Vec<Command> {
    #[derive(PartialEq)]
    enum Kind {
        List,
        Detail,
        Code,
        File,
        /// A browser's question: it changes nothing, so it does not end a stretch either.
        #[cfg(unix)]
        Aside,
        Other,
    }
    fn kind(command: &Command) -> Kind {
        match command {
            Command::Browse(_) => Kind::List,
            Command::Select(_) => Kind::Detail,
            Command::RefreshCode(_) => Kind::Code,
            Command::CheckFile => Kind::File,
            #[cfg(unix)]
            Command::BrowserState { .. }
            | Command::BrowserLogins { .. }
            | Command::BrowserLogin { .. } => Kind::Aside,
            _ => Kind::Other,
        }
    }
    // A command that changes who has the vault ends the stretch a later list could replace.
    // A code is asked for per entry (the entry pane and the open form may ask for two).
    let mut keep = vec![true; batch.len()];
    let mut seen = [false; 4];
    let mut seen_codes: Vec<EntryId> = Vec::new();
    for (index, command) in batch.iter().enumerate().rev() {
        let slot = match kind(command) {
            Kind::List => 0,
            Kind::Detail => 1,
            Kind::Code => {
                if let Command::RefreshCode(entry) = command {
                    keep[index] = !seen_codes.contains(entry);
                    if keep[index] {
                        seen_codes.push(*entry);
                    }
                }
                continue;
            }
            Kind::File => 3,
            #[cfg(unix)]
            Kind::Aside => continue,
            Kind::Other => {
                seen = [false; 4];
                seen_codes.clear();
                continue;
            }
        };
        keep[index] = !seen[slot];
        seen[slot] = true;
    }
    batch
        .into_iter()
        .zip(keep)
        .filter_map(|(command, keep)| keep.then_some(command))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::edit::save_current;
    use super::*;
    use crate::clipboard::fake::FakeBoard;
    use std::sync::mpsc::channel;
    use std::thread;
    use vault::{NewEntry, NewField, NewGroup};

    const PASSWORD: &str = "correct horse";
    const OTP: &str = "otpauth://totp/Example:ann?secret=JBSWY3DPEHPK3PXP&issuer=Example";

    struct Fixture {
        path: PathBuf,
        root: GroupId,
        work: GroupId,
        deep: GroupId,
        wiki: EntryId,
        mail: EntryId,
        bin: GroupId,
    }

    /// root: Bank; Work: Git server, Wiki (notes, custom fields, an attachment); Deep (in Work):
    /// Vault of secrets, Mail (a code); one entry in the recycle bin.
    fn database(dir: &Path) -> Fixture {
        let creds = Credentials::password(PASSWORD);
        let mut vault = Vault::create(&creds, "Test").unwrap();
        let root = vault.groups().root.id;
        let work = vault.add_group(root, NewGroup::new("Work")).unwrap();
        let deep = vault.add_group(work, NewGroup::new("Deep")).unwrap();
        let mut wiki = None;
        let mut mail = None;
        for (group, title, user, url) in [
            (root, "Bank", "ann", "https://bank.example"),
            (work, "Git server", "ann@work", "https://git.example"),
            (work, "Wiki", "ann", "ssh://wiki.example"),
            (deep, "Vault of secrets", "root", "https://deep.example"),
            (deep, "Mail", "ann@work", "https://mail.example"),
        ] {
            let mut new = NewEntry::new(title)
                .with_user_name(user)
                .with_url(url)
                .with_password("hunter2-very-secret")
                .with_tags(["tagged"]);
            if title == "Wiki" {
                new = new
                    .with_notes("line one\nline two")
                    .with_field(NewField::new("Pin", "1234", false))
                    .with_field(NewField::new("Recovery", "r-e-c-o-v", true));
            }
            if title == "Mail" {
                new = new.with_totp(OTP);
            }
            let id = vault.add_entry(group, new).unwrap();
            match title {
                "Wiki" => wiki = Some(id),
                "Mail" => mail = Some(id),
                _ => {}
            }
        }
        let old = vault
            .add_entry(root, NewEntry::new("Old").with_password("old-pw"))
            .unwrap();
        vault.delete_entry(old).unwrap();
        let bin = vault.recycle_bin().unwrap();
        let path = dir.join("test.kdbx");
        vault.save_as(&path).unwrap();
        Fixture {
            path,
            root,
            work,
            deep,
            wiki: wiki.unwrap(),
            mail: mail.unwrap(),
            bin,
        }
    }

    /// A scratch directory that is removed when it goes out of scope.
    struct TempDir(PathBuf);

    impl std::ops::Deref for TempDir {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            // A test that made its folder read-only and failed leaves it so: made writable first.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            }
            let _ = std::fs::remove_dir_all(&self.0);
            // The run's folder goes with the last test (it is not removed while it holds one).
            let _ = std::fs::remove_dir(tests_root());
        }
    }

    /// The folder of this run of the tests: its name has the process and a number from the clock,
    /// so that nothing else that is in the system's temporary folder (another run, a cleanup
    /// that goes by a name) shares a path with a test.
    fn tests_root() -> &'static Path {
        use std::sync::OnceLock;
        static ROOT: OnceLock<PathBuf> = OnceLock::new();
        ROOT.get_or_init(|| {
            let nonce = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            std::env::temp_dir().join(format!(
                "kdx-worker-tests-{}-{nonce:08x}",
                std::process::id()
            ))
        })
    }

    /// A directory of its own for one test. `name` says what for; a second use of the same name
    /// in the same run is a different directory.
    fn temp_dir(name: &str) -> TempDir {
        use std::sync::atomic::AtomicU32;
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = tests_root().join(format!("{name}-{}", NEXT.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&dir)
            .unwrap_or_else(|e| panic!("cannot make the test folder {}: {e}", dir.display()));
        TempDir(dir)
    }

    fn request(path: &Path, password: &str) -> UnlockRequest {
        UnlockRequest {
            id: 1,
            path: path.to_path_buf(),
            password: Zeroizing::new(password.to_string()),
            key_file: None,
            allow_kdf: None,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    fn run(session: &mut Session, command: Command) -> Vec<Event> {
        let mut events = Vec::new();
        session.handle(command, &mut |event| events.push(event));
        events
    }

    fn session() -> (Session, FakeBoard) {
        let board = FakeBoard::default();
        (Session::with_board(Box::new(board.clone())), board)
    }

    fn unlocked(dir: &Path) -> (Session, FakeBoard, Fixture) {
        let fixture = database(dir);
        let (mut session, board) = session();
        run(
            &mut session,
            Command::Unlock(request(&fixture.path, PASSWORD)),
        );
        assert!(session.is_open());
        (session, board, fixture)
    }

    /// As `unlocked`, with `own` as Keedex's own folder (the locks and the waiting copies).
    fn unlocked_with(dir: &Path, own: &Path) -> (Session, FakeBoard, Fixture) {
        let fixture = database(dir);
        let board = FakeBoard::default();
        let mut session =
            Session::with_own_folder(Box::new(board.clone()), Some(own.to_path_buf()));
        run(
            &mut session,
            Command::Unlock(request(&fixture.path, PASSWORD)),
        );
        assert!(session.is_open());
        (session, board, fixture)
    }

    /// The copies that wait in the own folder `own`.
    fn waiting_copies(own: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(own.join("unsaved"))
            .map(|entries| entries.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default()
    }

    fn view(scope: Scope, query: &str) -> Command {
        Command::Browse(View {
            scope,
            query: query.into(),
            seq: 0,
        })
    }

    fn list(events: Vec<Event>) -> Listing {
        match events.into_iter().next() {
            Some(Event::List(listing)) => listing,
            other => panic!("expected a list, got {other:?}"),
        }
    }

    fn titles(listing: &Listing) -> Vec<&str> {
        let mut titles: Vec<_> = listing.entries.iter().map(|e| e.title.as_str()).collect();
        titles.sort_unstable();
        titles
    }

    #[test]
    fn a_query_in_a_group_with_searching_off_looks_in_that_group() {
        let dir = temp_dir("search-off");
        let (mut session, _board, f) = unlocked(&dir);
        let mut off = vault::GroupChanges::default();
        off.searching = Some(vault::GroupSetting::Disabled);
        let open = session.open.as_mut().unwrap();
        open.vault.update_group(f.work, off).unwrap();
        let group = |id| Scope::Group { id, deep: true };

        // Work has it off, and Deep inherits that.
        for id in [f.work, f.deep] {
            let found = list(run(&mut session, view(group(id), "mail")));
            assert_eq!(titles(&found), ["Mail"]);
            assert!(found.in_place);
        }
        // From anywhere else the plain search leaves it out.
        for scope in [Scope::All, group(f.root)] {
            let found = list(run(&mut session, view(scope, "mail")));
            assert!(found.entries.is_empty());
            assert!(!found.in_place);
        }
        let empty = list(run(&mut session, view(group(f.work), "  ")));
        assert!(!empty.in_place, "nothing typed, nothing searched");
    }

    #[test]
    fn unlocking_reports_one_rule_for_every_count() {
        let dir = temp_dir("unlock");
        let fixture = database(&dir);
        let (mut session, _) = session();
        let events = run(
            &mut session,
            Command::Unlock(request(&fixture.path, PASSWORD)),
        );
        let [Event::Unlocked(unlocked), Event::List(listing)] = &events[..] else {
            panic!("expected Unlocked then List, got {events:?}");
        };
        assert_eq!(unlocked.file_name, "test.kdbx");
        assert_eq!(unlocked.path, fixture.path);
        let side = &unlocked.sidebar;
        // Five entries outside the recycle bin: the sidebar, the list and the scope agree.
        assert_eq!(side.all, 5);
        assert_eq!(listing.entries.len(), 5);
        assert_eq!(listing.scope_count, 5);
        assert_eq!(side.codes, 1);
        assert_eq!(
            side.tags,
            [TagCount {
                name: "tagged".into(),
                count: 5
            }]
        );
        assert_eq!(side.bin, Some((fixture.bin, 1)));
        let names: Vec<_> = side
            .groups
            .iter()
            .map(|g| (g.name.as_str(), g.depth, g.count, g.direct_only))
            .collect();
        // The root's own entry (Bank) has a row, the groups follow, the bin is apart.
        assert_eq!(
            names,
            [
                ("Test", 0, 1, true),
                ("Work", 0, 4, false),
                ("Deep", 1, 2, false)
            ]
        );
        assert!(side.groups[1].has_children && !side.groups[2].has_children);
    }

    #[test]
    fn a_wrong_password_is_reported_and_leaves_nothing_open() {
        let dir = temp_dir("wrong");
        let fixture = database(&dir);
        let (mut session, _) = session();
        let events = run(
            &mut session,
            Command::Unlock(request(&fixture.path, "nope")),
        );
        let [Event::UnlockFailed { id: 1, failure }] = &events[..] else {
            panic!("expected one failure, got {events:?}");
        };
        assert!(failure.wrong_credentials);
        assert!(failure.kdf.is_none());
        assert!(!failure.about_place);
        assert_eq!(failure.message, "wrong password or key file");
        assert!(!session.is_open());
    }

    #[test]
    fn other_errors_carry_the_vaults_message() {
        let dir = temp_dir("missing");
        let (mut session, _) = session();
        let events = run(
            &mut session,
            Command::Unlock(request(&dir.join("absent.kdbx"), PASSWORD)),
        );
        let [Event::UnlockFailed { failure, .. }] = &events[..] else {
            panic!("expected one failure, got {events:?}");
        };
        assert!(!failure.wrong_credentials);
        assert!(
            failure.message.contains("absent.kdbx"),
            "{}",
            failure.message
        );
        // A file that is not there is about the place.
        assert!(failure.about_place);

        let damaged = dir.join("damaged.kdbx");
        std::fs::write(&damaged, b"this is not a database").unwrap();
        let events = run(&mut session, Command::Unlock(request(&damaged, PASSWORD)));
        let [Event::UnlockFailed { failure, .. }] = &events[..] else {
            panic!("expected one failure, got {events:?}");
        };
        assert!(!failure.wrong_credentials);
        assert!(
            failure.message.starts_with("not a readable KDBX"),
            "{}",
            failure.message
        );
        // A file that is damaged is about its contents, not its place.
        assert!(!failure.about_place);
    }

    #[test]
    fn a_missing_key_file_is_reported_before_the_vault_is_touched() {
        let dir = temp_dir("keyfile");
        let fixture = database(&dir);
        let (mut session, _) = session();
        let mut req = request(&fixture.path, PASSWORD);
        req.key_file = Some(dir.join("no.key"));
        let events = run(&mut session, Command::Unlock(req));
        let [Event::UnlockFailed { failure, .. }] = &events[..] else {
            panic!("expected one failure, got {events:?}");
        };
        assert!(!failure.wrong_credentials);
        assert!(failure.message.contains("no.key"), "{}", failure.message);
    }

    #[test]
    fn a_cancelled_unlock_announces_nothing_and_keeps_nothing() {
        let dir = temp_dir("cancel");
        let fixture = database(&dir);
        let (mut session, _) = session();
        let req = request(&fixture.path, PASSWORD);
        req.cancel.store(true, Ordering::SeqCst);
        assert!(run(&mut session, Command::Unlock(req)).is_empty());
        assert!(!session.is_open());
    }

    #[test]
    fn discard_drops_only_the_named_attempt() {
        let dir = temp_dir("discard");
        let (mut session, _, _) = unlocked(&dir);
        run(&mut session, Command::Discard(2));
        assert!(session.is_open());
        run(&mut session, Command::Discard(1));
        assert!(!session.is_open());
    }

    #[test]
    fn creating_a_database_writes_the_file_and_opens_it() {
        let dir = temp_dir("create");
        let path = dir.join("fresh.kdbx");
        let (mut session, _) = session();
        let events = run(
            &mut session,
            Command::Create(CreateRequest {
                id: 7,
                path: path.clone(),
                password: Zeroizing::new("a new password".into()),
                cancel: Arc::new(AtomicBool::new(false)),
            }),
        );
        let [Event::Unlocked(unlocked), Event::List(listing)] = &events[..] else {
            panic!("expected Unlocked then List, got {events:?}");
        };
        assert_eq!(unlocked.id, 7);
        assert_eq!(unlocked.file_name, "fresh.kdbx");
        assert_eq!(unlocked.sidebar.all, 0);
        assert!(listing.entries.is_empty());
        assert!(session.is_open());
        // The file opens again with that password and not with another.
        let (mut other, _) = session_pair();
        assert!(matches!(
            &run(
                &mut other,
                Command::Unlock(request(&path, "a new password"))
            )[0],
            Event::Unlocked(_)
        ));
        // A second create over the same file is refused and says why.
        let events = run(
            &mut session,
            Command::Create(CreateRequest {
                id: 8,
                path,
                password: Zeroizing::new("x".into()),
                cancel: Arc::new(AtomicBool::new(false)),
            }),
        );
        let [Event::UnlockFailed { id: 8, failure }] = &events[..] else {
            panic!("expected a failure, got {events:?}");
        };
        assert!(!failure.message.is_empty());
        // It is the place that is refused: the create screen frames its field.
        assert!(failure.about_place);
    }

    fn session_pair() -> (Session, FakeBoard) {
        session()
    }

    #[test]
    fn scopes_filter_and_a_query_searches_everything_but_from_the_bin() {
        let dir = temp_dir("lists");
        let (mut session, _, f) = unlocked(&dir);

        let work = list(run(
            &mut session,
            view(
                Scope::Group {
                    id: f.work,
                    deep: true,
                },
                "",
            ),
        ));
        assert_eq!(work.entries.len(), 4);
        assert_eq!(work.scope_count, 4);
        let deep = list(run(
            &mut session,
            view(
                Scope::Group {
                    id: f.deep,
                    deep: true,
                },
                "",
            ),
        ));
        assert_eq!(deep.entries.len(), 2);
        let direct = list(run(
            &mut session,
            view(
                Scope::Group {
                    id: f.root,
                    deep: false,
                },
                "",
            ),
        ));
        assert_eq!(titles(&direct), ["Bank"]);
        let codes = list(run(&mut session, view(Scope::Codes, "")));
        assert_eq!(titles(&codes), ["Mail"]);
        let tagged = list(run(&mut session, view(Scope::Tag("TAGGED".into()), "")));
        assert_eq!(tagged.entries.len(), 5);
        let bin = list(run(&mut session, view(Scope::Bin(f.bin), "")));
        assert_eq!(titles(&bin), ["Old"]);
        assert_eq!(bin.scope_count, 1);

        // "ann@work" is in Git server, directly in Work, and in Mail, in Deep: with Deep selected
        // the query still finds both.
        let wider = list(run(
            &mut session,
            view(
                Scope::Group {
                    id: f.deep,
                    deep: true,
                },
                "ann@work",
            ),
        ));
        assert_eq!(titles(&wider), ["Git server", "Mail"]);
        assert_eq!(
            wider.scope_count, 2,
            "the count is the scope's, not the search's"
        );
        // The recycle bin is searched only from the bin, and then nothing else is.
        let in_bin = list(run(&mut session, view(Scope::Bin(f.bin), "old")));
        assert_eq!(titles(&in_bin), ["Old"]);
        let not_in_bin = list(run(&mut session, view(Scope::Bin(f.bin), "bank")));
        assert!(not_in_bin.entries.is_empty());
        for scope in [Scope::All, Scope::Codes, Scope::Tag("tagged".into())] {
            assert!(
                list(run(&mut session, view(scope, "old")))
                    .entries
                    .is_empty()
            );
        }
        let from_group = list(run(
            &mut session,
            view(
                Scope::Group {
                    id: f.work,
                    deep: true,
                },
                "old",
            ),
        ));
        assert!(from_group.entries.is_empty());
        // A blank query is no query.
        let blank = list(run(
            &mut session,
            view(
                Scope::Group {
                    id: f.deep,
                    deep: true,
                },
                "   ",
            ),
        ));
        assert_eq!(blank.entries.len(), 2);
        // "All entries" searches everything too.
        let all = list(run(&mut session, view(Scope::All, "bank")));
        assert_eq!(titles(&all), ["Bank"]);
    }

    #[test]
    fn the_detail_has_everything_but_secrets() {
        let dir = temp_dir("detail");
        let (mut session, _, f) = unlocked(&dir);
        let events = run(&mut session, Command::Select(Some(f.wiki)));
        let [Event::Detail(Some(detail))] = &events[..] else {
            panic!("expected a detail, got {events:?}");
        };
        assert_eq!(detail.title, "Wiki");
        assert_eq!(detail.group_path, "Work");
        assert_eq!(detail.notes, "line one\nline two");
        assert_eq!(detail.username, "ann");
        assert_eq!(detail.tags, ["tagged"]);
        assert!(detail.has_password);
        assert!(detail.code.is_none());
        assert_eq!(detail.versions, 0);
        let fields: Vec<_> = detail
            .fields
            .iter()
            .map(|f| (f.name.as_str(), f.protected, f.value.as_str()))
            .collect();
        assert_eq!(fields, [("Pin", false, "1234"), ("Recovery", true, "")]);
        let text = format!("{detail:?}");
        assert!(
            !text.contains("hunter2") && !text.contains("r-e-c-o-v"),
            "{text}"
        );
        assert!(matches!(
            &run(&mut session, Command::Select(None))[..],
            [Event::Detail(None)]
        ));
    }

    #[test]
    fn an_entry_with_a_code_shows_it_grouped_with_the_seconds_left() {
        let dir = temp_dir("code");
        let (mut session, _, f) = unlocked(&dir);
        let events = run(&mut session, Command::Select(Some(f.mail)));
        let [Event::Detail(Some(detail))] = &events[..] else {
            panic!("no detail");
        };
        let code = detail.code.as_ref().unwrap();
        assert_eq!(code.text.len(), 7, "{code:?}");
        assert_eq!(code.text.as_bytes()[3], b' ');
        assert!((1..=30).contains(&code.seconds), "{code:?}");
        let events = run(&mut session, Command::RefreshCode(f.mail));
        assert!(matches!(&events[..], [Event::Code(c)] if c.entry == f.mail));
        // An entry without a code gets no answer.
        assert!(run(&mut session, Command::RefreshCode(f.wiki)).is_empty());
    }

    #[test]
    fn reveal_reads_the_secret_when_asked_and_only_then() {
        let dir = temp_dir("reveal");
        let (mut session, _, f) = unlocked(&dir);
        let events = run(
            &mut session,
            Command::Reveal {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        let [
            Event::Revealed {
                secret,
                field: Field::Password,
                ..
            },
        ] = &events[..]
        else {
            panic!("expected a secret, got {events:?}");
        };
        assert_eq!(secret.expose(), "hunter2-very-secret");
        assert!(
            !format!("{events:?}").contains("hunter2"),
            "Debug must not show it"
        );
        let events = run(
            &mut session,
            Command::Reveal {
                entry: f.wiki,
                field: Field::Custom("Recovery".into()),
            },
        );
        let [Event::Revealed { secret, .. }] = &events[..] else {
            panic!("expected a secret");
        };
        assert_eq!(secret.expose(), "r-e-c-o-v");
    }

    #[test]
    fn copy_puts_the_secret_on_the_clipboard_concealed_and_the_event_has_none_of_it() {
        let dir = temp_dir("copy");
        let (mut session, board, f) = unlocked(&dir);
        let events = run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        assert!(matches!(
            &events[..],
            [Event::Copied { field: Field::Password, clears_in }] if *clears_in == clipboard::CLEAR_AFTER
        ));
        assert!(!format!("{events:?}").contains("hunter2"));
        assert_eq!(
            board.0.borrow().text.as_deref(),
            Some("hunter2-very-secret")
        );
        assert!(board.0.borrow().concealed);
        assert!(session.deadline().is_some());

        // The user name, and the code (digits without the space).
        run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::UserName,
            },
        );
        assert_eq!(board.0.borrow().text.as_deref(), Some("ann"));
        run(
            &mut session,
            Command::Copy {
                entry: f.mail,
                field: Field::Code,
            },
        );
        let text = board.0.borrow().text.clone().unwrap();
        assert_eq!(text.len(), 6);
        assert!(text.bytes().all(|b| b.is_ascii_digit()));

        // Nothing to copy, or no clipboard: said, not silent.
        let events = run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Code,
            },
        );
        assert!(matches!(&events[..], [Event::CopyFailed(_)]));
        board.0.borrow_mut().fail = true;
        let events = run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        assert!(matches!(&events[..], [Event::CopyFailed(m)] if m.contains("no clipboard")));
    }

    #[test]
    fn the_clipboard_is_cleared_when_due_but_only_if_it_is_still_ours() {
        let dir = temp_dir("clear");
        let (mut session, board, f) = unlocked(&dir);
        run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        let mut events = Vec::new();
        session.tick(Instant::now(), &mut |e| events.push(e));
        assert!(events.is_empty(), "not yet");
        session.tick(Instant::now() + clipboard::CLEAR_AFTER, &mut |e| {
            events.push(e)
        });
        assert!(matches!(
            &events[..],
            [Event::ClipboardCleared(Cleared::Yes)]
        ));
        assert_eq!(board.0.borrow().text, None);

        run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        board.0.borrow_mut().text = Some("mine".into());
        let mut events = Vec::new();
        session.tick(Instant::now() + clipboard::CLEAR_AFTER, &mut |e| {
            events.push(e)
        });
        assert!(matches!(
            &events[..],
            [Event::ClipboardCleared(Cleared::NotOurs)]
        ));
        assert_eq!(board.0.borrow().text.as_deref(), Some("mine"));
    }

    #[test]
    fn a_copy_is_cleared_after_the_time_that_was_set() {
        let dir = temp_dir("clear-time");
        let (mut session, board, f) = unlocked(&dir);
        let time = Duration::from_secs(90);
        run(&mut session, Command::SetClipboardTime(time));
        let events = run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        assert!(matches!(
            &events[..],
            [Event::Copied { clears_in, .. }] if *clears_in == time
        ));
        let mut events = Vec::new();
        session.tick(Instant::now() + clipboard::CLEAR_AFTER, &mut |e| {
            events.push(e)
        });
        assert!(events.is_empty(), "not after the default time");
        session.tick(Instant::now() + time, &mut |e| events.push(e));
        assert!(matches!(
            &events[..],
            [Event::ClipboardCleared(Cleared::Yes)]
        ));
        assert_eq!(board.0.borrow().text, None);
    }

    #[test]
    fn a_generated_password_is_copied_like_a_password_and_not_once_locked() {
        let dir = temp_dir("generated");
        let (mut session, board, _f) = unlocked(&dir);
        let copy = || Command::CopyGenerated(Secret::from("made-up-4-this-test"));
        let events = run(&mut session, copy());
        assert!(matches!(
            &events[..],
            [Event::Copied {
                field: Field::Password,
                ..
            }]
        ));
        assert_eq!(
            board.0.borrow().text.as_deref(),
            Some("made-up-4-this-test")
        );
        assert!(board.0.borrow().concealed);
        assert!(session.deadline().is_some());

        run(&mut session, Command::Lock);
        assert_eq!(board.0.borrow().text, None);
        assert!(run(&mut session, copy()).is_empty());
        assert_eq!(board.0.borrow().text, None);
    }

    #[test]
    fn a_selection_of_the_notes_is_copied_like_the_notes_and_not_once_locked() {
        let dir = temp_dir("selection");
        let (mut session, board, _f) = unlocked(&dir);
        let copy = || Command::CopySelection(Secret::from("made-up line\nof a note"));
        let events = run(&mut session, copy());
        assert!(matches!(
            &events[..],
            [Event::Copied {
                field: Field::Notes,
                ..
            }]
        ));
        assert!(!format!("{events:?}").contains("made-up"));
        assert!(!format!("{:?}", Secret::from("made-up")).contains("made-up"));
        assert_eq!(
            board.0.borrow().text.as_deref(),
            Some("made-up line\nof a note")
        );
        assert!(board.0.borrow().concealed);

        let mut ticked = Vec::new();
        session.tick(Instant::now() + clipboard::CLEAR_AFTER, &mut |e| {
            ticked.push(e)
        });
        assert!(matches!(
            &ticked[..],
            [Event::ClipboardCleared(Cleared::Yes)]
        ));
        assert_eq!(board.0.borrow().text, None);

        run(&mut session, copy());
        run(&mut session, Command::Lock);
        assert_eq!(board.0.borrow().text, None);
        assert!(run(&mut session, copy()).is_empty());
        assert_eq!(board.0.borrow().text, None);
    }

    #[test]
    fn an_empty_selection_copies_nothing_and_leaves_the_clipboard() {
        let dir = temp_dir("selection-empty");
        let (mut session, board, _f) = unlocked(&dir);
        board.0.borrow_mut().text = Some("somebody else's".into());
        let empty = || Command::CopySelection(Secret::from(""));
        assert!(run(&mut session, empty()).is_empty());
        assert_eq!(board.0.borrow().text.as_deref(), Some("somebody else's"));
        assert!(session.deadline().is_none());
    }

    #[test]
    fn locking_clears_our_clipboard_text_and_drops_the_vault() {
        let dir = temp_dir("lock");
        let (mut session, board, f) = unlocked(&dir);
        run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        let events = run(&mut session, Command::Lock);
        assert!(matches!(
            &events[..],
            [Event::ClipboardCleared(Cleared::Yes), Event::Locked]
        ));
        assert_eq!(board.0.borrow().text, None);
        assert!(!session.is_open());
        // Later commands do nothing.
        assert!(run(&mut session, view(Scope::All, "bank")).is_empty());
        assert!(run(&mut session, Command::Select(Some(f.wiki))).len() == 1); // only "no detail"
        assert!(
            run(
                &mut session,
                Command::Copy {
                    entry: f.wiki,
                    field: Field::Password
                }
            )
            .is_empty()
        );
        // A lock with nothing on the clipboard says only that it locked.
        assert!(matches!(
            &run(&mut session, Command::Lock)[..],
            [Event::Locked]
        ));
    }

    #[test]
    fn expanding_a_group_is_remembered_by_the_vault_and_is_not_a_change() {
        let dir = temp_dir("expand");
        let (mut session, _, f) = unlocked(&dir);
        run(
            &mut session,
            Command::SetExpanded {
                group: f.work,
                expanded: true,
            },
        );
        let open = session.open.as_ref().unwrap();
        assert!(!open.vault.is_dirty());
        let side = open.sidebar();
        assert!(
            side.groups
                .iter()
                .find(|g| g.name == "Work")
                .unwrap()
                .expanded
        );
    }

    #[test]
    fn the_file_changing_or_going_away_is_noticed() {
        let dir = temp_dir("file");
        let (mut session, _, f) = unlocked(&dir);
        // A check is a probe that is run away from the worker thread; the session only hands
        // out what to compare and takes the answer back.
        let state = |session: &Session| session.file_probe().expect("a database is open").state();
        assert_eq!(state(&session), FileState::Same);
        let mut bytes = std::fs::read(&f.path).unwrap();
        bytes.push(0);
        std::fs::write(&f.path, bytes).unwrap();
        assert_eq!(state(&session), FileState::Changed);
        std::fs::remove_file(&f.path).unwrap();
        assert_eq!(state(&session), FileState::Missing);
        // The vault is still open and usable: nothing crashes.
        assert!(!run(&mut session, view(Scope::All, "")).is_empty());
    }

    #[test]
    fn the_answer_of_a_file_check_counts_only_for_the_database_that_is_open() {
        let dir = temp_dir("filecheck");
        let (mut session, _, f) = unlocked(&dir);
        let answer = |path: &Path, state| Command::FileChecked {
            path: path.to_path_buf(),
            state,
            seen: None,
        };
        // A file that looks changed but holds what the vault has: looked at, and the same.
        assert!(matches!(
            &run(&mut session, answer(&f.path, FileState::Changed))[..],
            [Event::FileState(FileState::Same)]
        ));
        assert!(matches!(
            &run(&mut session, answer(&f.path, FileState::Missing))[..],
            [Event::FileState(FileState::Missing)]
        ));
        // Another file's answer, or one that arrives after a lock, says nothing.
        assert!(
            run(
                &mut session,
                answer(&dir.join("other.kdbx"), FileState::Missing)
            )
            .is_empty()
        );
        run(&mut session, Command::Lock);
        assert!(run(&mut session, answer(&f.path, FileState::Missing)).is_empty());
        assert!(session.file_probe().is_none());
    }

    #[test]
    fn the_file_is_stamped_before_it_is_read() {
        // A change that lands between the stamp and the read must show up as a change.
        let dir = temp_dir("stamp");
        let f = database(&dir);
        let before = stamp_of(&f.path).unwrap();
        let mut bytes = std::fs::read(&f.path).unwrap();
        bytes.push(0);
        std::fs::write(&f.path, bytes).unwrap();
        // Stamp taken first (as `unlock` does), file replaced, then opened: the probe sees it.
        let probe = FileProbe {
            path: f.path.clone(),
            opened_as: Some(before),
        };
        assert_eq!(probe.state(), FileState::Changed);
    }

    #[test]
    fn a_create_that_would_replace_a_file_is_refused_before_any_key_derivation() {
        let dir = temp_dir("exists");
        let path = dir.join("mine.kdbx");
        std::fs::write(&path, b"not to be touched").unwrap();
        let (mut session, _) = session();
        let started = Instant::now();
        let events = run(&mut session, create_request(&path, 1, false));
        match &events[..] {
            [Event::UnlockFailed { id: 1, failure }] => assert_eq!(
                failure.message,
                "A file with this name already exists. Choose another name."
            ),
            other => panic!("{other:?}"),
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"not to be touched");
        assert!(!session.is_open());
        // No key was derived (that takes far longer than a stat).
        assert!(started.elapsed() < Duration::from_millis(300));
        // A symbolic link counts as a file with that name, whatever it points at.
        #[cfg(unix)]
        {
            let link = dir.join("link.kdbx");
            std::os::unix::fs::symlink(dir.join("nowhere"), &link).unwrap();
            let events = run(&mut session, create_request(&link, 2, false));
            assert!(matches!(&events[..], [Event::UnlockFailed { id: 2, .. }]));
        }
    }

    fn create_request(path: &Path, id: u64, cancelled: bool) -> Command {
        Command::Create(CreateRequest {
            id,
            path: path.to_path_buf(),
            password: Zeroizing::new("a new password".into()),
            cancel: Arc::new(AtomicBool::new(cancelled)),
        })
    }

    #[test]
    fn a_create_that_is_given_up_leaves_no_file_and_the_name_can_be_used_again() {
        let dir = temp_dir("cancelcreate");
        let path = dir.join("new.kdbx");
        let (mut session, _) = session();
        // Cancelled while the key was being derived: nothing is written, nothing is announced.
        assert!(run(&mut session, create_request(&path, 1, true)).is_empty());
        assert!(!path.exists());
        assert!(!session.is_open());
        // The retry works.
        let events = run(&mut session, create_request(&path, 2, false));
        assert!(matches!(&events[0], Event::Unlocked(u) if u.id == 2));
        assert!(path.exists());
    }

    #[test]
    fn a_create_whose_answer_nobody_wants_removes_the_file_it_wrote() {
        let dir = temp_dir("discardcreate");
        let path = dir.join("new.kdbx");
        let (mut session, _) = session();
        let events = run(&mut session, create_request(&path, 7, false));
        assert!(matches!(&events[0], Event::Unlocked(u) if u.id == 7));
        assert!(path.exists());
        // The UI had given up in the meantime and says so.
        run(&mut session, Command::Discard(7));
        assert!(!session.is_open());
        assert!(!path.exists(), "the file this attempt made is gone again");
    }

    #[test]
    fn an_abandoned_create_does_not_remove_a_file_that_was_changed_since() {
        let dir = temp_dir("discardchanged");
        let path = dir.join("new.kdbx");
        let (mut session, _) = session();
        run(&mut session, create_request(&path, 7, false));
        // Somebody else wrote to it: not certain to be ours any more.
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(b"more");
        std::fs::write(&path, bytes).unwrap();
        run(&mut session, Command::Discard(7));
        assert!(path.exists());
    }

    #[test]
    fn locking_a_created_database_keeps_its_file() {
        let dir = temp_dir("lockcreated");
        let path = dir.join("new.kdbx");
        let (mut session, _) = session();
        run(&mut session, create_request(&path, 1, false));
        run(&mut session, Command::Lock);
        assert!(path.exists());
        // Discard of a database that was opened (not created) never removes anything.
        let f = database(&dir);
        run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        run(&mut session, Command::Discard(1));
        assert!(f.path.exists());
    }

    /// The header of a database file with its Argon2 parallelism set to `lanes` (and the memory
    /// and passes small), the hash of the header made right. The HMAC after it is then stale, so
    /// the file can only ever fail the key check: it is for testing what happens before that.
    fn with_argon2_lanes(path: &Path, lanes: u32) {
        use sha2::Digest as _;
        let mut data = std::fs::read(path).unwrap();
        let mut pos = 12;
        let (start, _len) = loop {
            let kind = data[pos];
            let len = u32::from_le_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
            if kind == 11 {
                break (pos + 5, len);
            }
            assert_ne!(kind, 0, "no KDF parameters");
            pos += 5 + len;
        };
        // The variant dictionary: version (2 bytes), then type, name length, name, value length,
        // value, ... and a zero type at the end.
        let mut at = start + 2;
        while data[at] != 0 {
            let kind = data[at];
            let name_len = u32::from_le_bytes(data[at + 1..at + 5].try_into().unwrap()) as usize;
            let name = data[at + 5..at + 5 + name_len].to_vec();
            let value_at = at + 5 + name_len + 4;
            let value_len = u32::from_le_bytes(
                data[at + 5 + name_len..at + 9 + name_len]
                    .try_into()
                    .unwrap(),
            ) as usize;
            match (name.as_slice(), kind) {
                (b"P", 4) => data[value_at..value_at + 4].copy_from_slice(&lanes.to_le_bytes()),
                (b"M", 5) => {
                    let bytes = 8u64 * 1024 * u64::from(lanes.max(1));
                    data[value_at..value_at + 8].copy_from_slice(&bytes.to_le_bytes());
                }
                (b"I", 5) => data[value_at..value_at + 8].copy_from_slice(&1u64.to_le_bytes()),
                _ => {}
            }
            at = value_at + value_len;
        }
        // End of the header: the field type 0 and its data, then the SHA-256 of all that.
        let mut end = 12;
        loop {
            let kind = data[end];
            let len = u32::from_le_bytes(data[end + 1..end + 5].try_into().unwrap()) as usize;
            end += 5 + len;
            if kind == 0 {
                break;
            }
        }
        let hash = sha2::Sha256::digest(&data[..end]);
        data[end..end + 32].copy_from_slice(&hash);
        std::fs::write(path, data).unwrap();
    }

    #[test]
    fn a_key_derivation_over_the_limit_is_refused_until_it_is_allowed_for_that_request() {
        let dir = temp_dir("kdf");
        let f = database(&dir);
        with_argon2_lanes(&f.path, 65); // the limit is 64 lanes
        let (mut session, _) = session();
        let events = run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        let request_over = match &events[..] {
            [Event::UnlockFailed { failure, .. }] => {
                assert!(!failure.wrong_credentials);
                assert!(
                    failure.message.contains("65 lanes") || failure.message.contains("limit"),
                    "{}",
                    failure.message
                );
                failure
                    .kdf
                    .expect("the request that was refused is handed back")
            }
            other => panic!("{other:?}"),
        };
        assert!(!session.is_open());
        // Allowed for that request (and only that): the derivation runs, and the stale HMAC
        // of the doctored header makes the key wrong. That is past the limit, which is the point.
        let mut allowed = request(&f.path, PASSWORD);
        allowed.allow_kdf = Some(request_over);
        let events = run(&mut session, Command::Unlock(allowed));
        match &events[..] {
            [Event::UnlockFailed { failure, .. }] => {
                assert!(failure.wrong_credentials, "{}", failure.message);
                assert!(failure.kdf.is_none());
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_clipboard_that_cannot_be_read_at_the_deadline_is_retried_and_then_reported() {
        let dir = temp_dir("clipretry");
        let (mut session, board, f) = unlocked(&dir);
        run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        board.0.borrow_mut().busy_reads = u32::MAX;
        let mut now = session.deadline().expect("a deadline is set");
        let mut events = Vec::new();
        for _ in 0..100 {
            session.tick(now, &mut |e| events.push(e));
            if !events.is_empty() {
                break;
            }
            // The worker would sleep until the next try.
            now = session.deadline().expect("the retry is scheduled");
        }
        assert!(
            matches!(&events[..], [Event::ClipboardCleared(Cleared::GaveUp)]),
            "{events:?}"
        );
        assert!(board.0.borrow().reads > 2, "it tried more than once");
        assert!(session.deadline().is_none());
    }

    #[test]
    fn locking_clears_the_clipboard_even_when_it_cannot_be_read() {
        let dir = temp_dir("lockunreadable");
        let (mut session, board, f) = unlocked(&dir);
        run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        board.0.borrow_mut().busy_reads = 1;
        let events = run(&mut session, Command::Lock);
        assert!(
            matches!(
                &events[..],
                [Event::ClipboardCleared(Cleared::Yes), Event::Locked]
            ),
            "{events:?}"
        );
        assert_eq!(board.0.borrow().text, None);
    }

    #[test]
    fn a_key_file_must_be_a_regular_file_of_a_sane_size() {
        let dir = temp_dir("keyfile-limits");
        // A folder is not a key file.
        let failure = read_key_file(&dir).unwrap_err();
        assert!(
            failure.message.contains("not a regular file"),
            "{}",
            failure.message
        );
        assert!(!failure.wrong_credentials);
        // A missing one is a plain read error, naming the file.
        let failure = read_key_file(&dir.join("missing.key")).unwrap_err();
        assert!(
            failure.message.contains("cannot read the key file"),
            "{}",
            failure.message
        );
        // A file over the limit is refused without reading it.
        let big = dir.join("big.key");
        let file = std::fs::File::create(&big).unwrap();
        file.set_len(MAX_KEY_FILE + 1).unwrap();
        drop(file);
        let failure = read_key_file(&big).unwrap_err();
        assert!(
            failure.message.contains("larger than 16 MiB"),
            "{}",
            failure.message
        );
        // At the limit it is read, and what is read is the content.
        let ok = dir.join("ok.key");
        std::fs::write(&ok, b"key file bytes").unwrap();
        assert_eq!(&**read_key_file(&ok).unwrap(), b"key file bytes");
        // Through the unlock request the same refusals arrive as a failure, not a crash.
        let f = database(&dir);
        let (mut session, _) = session();
        let mut with_key = request(&f.path, PASSWORD);
        with_key.key_file = Some(big);
        let events = run(&mut session, Command::Unlock(with_key));
        assert!(
            matches!(&events[..], [Event::UnlockFailed { failure, .. }] if !failure.wrong_credentials)
        );
    }

    #[test]
    fn queued_commands_collapse_to_the_last_of_their_kind_but_a_lock_in_between_is_kept() {
        let browse = |q: &str| view(Scope::All, q);
        let batch = vec![
            browse("g"),
            browse("gi"),
            Command::Select(None),
            browse("git"),
            Command::CheckFile,
            Command::Lock,
            browse("x"),
            browse("xy"),
        ];
        let kept: Vec<String> = coalesce(batch)
            .into_iter()
            .map(|c| match c {
                Command::Browse(v) => format!("browse {}", v.query),
                Command::Select(_) => "select".into(),
                Command::CheckFile => "check".into(),
                Command::Lock => "lock".into(),
                _ => "other".into(),
            })
            .collect();
        assert_eq!(kept, ["select", "browse git", "check", "lock", "browse xy"]);
    }

    #[test]
    fn a_listing_carries_the_number_of_the_request_it_answers() {
        let dir = temp_dir("seq");
        let (mut session, _, _) = unlocked(&dir);
        let numbered = |query: &str, seq: u64| {
            Command::Browse(View {
                scope: Scope::All,
                query: query.into(),
                seq,
            })
        };
        // Three requests queue up and only the last is answered: the answer says which it is, so
        // that the shell knows the list on screen is the latest one.
        let kept = coalesce(vec![
            numbered("w", 1),
            numbered("wi", 2),
            numbered("wik", 3),
        ]);
        assert_eq!(kept.len(), 1);
        let events = run(&mut session, kept.into_iter().next().unwrap());
        let listing = list(events);
        assert_eq!((listing.view.seq, listing.view.query.as_str()), (3, "wik"));
        // A request made after is answered with its own number.
        let listing = list(run(&mut session, numbered("", 4)));
        assert_eq!(listing.view.seq, 4);
    }

    #[test]
    fn queued_code_requests_collapse_per_entry() {
        let dir = temp_dir("codes");
        let f = database(&dir);
        let batch = vec![
            Command::RefreshCode(f.mail),
            Command::RefreshCode(f.wiki),
            Command::RefreshCode(f.mail),
            Command::Lock,
            Command::RefreshCode(f.mail),
            Command::RefreshCode(f.mail),
        ];
        let kept: Vec<_> = coalesce(batch)
            .into_iter()
            .map(|c| match c {
                Command::RefreshCode(e) if e == f.mail => "mail",
                Command::RefreshCode(_) => "wiki",
                Command::Lock => "lock",
                _ => "other",
            })
            .collect();
        assert_eq!(kept, ["wiki", "mail", "lock", "mail"]);
    }

    #[test]
    fn the_thread_answers_through_the_sink_clears_the_clipboard_on_its_own_and_shuts_down() {
        let dir = temp_dir("thread");
        let fixture = database(&dir);
        let (tx, rx) = channel();
        // The fake clipboard is not Send; the session is made on the worker thread, and the
        // clipboard's state is looked at through events only.
        let worker = spawn_with(
            move |event| {
                let _ = tx.send(event);
            },
            || Session::with_board(Box::new(FakeBoard::default())),
        );
        let started = Instant::now();
        worker.send(Command::Unlock(request(&fixture.path, PASSWORD)));
        // `send` returned at once; the key derivation runs on the other thread.
        assert!(started.elapsed() < Duration::from_millis(100));
        let first = rx.recv_timeout(Duration::from_secs(60)).unwrap();
        assert!(matches!(first, Event::Unlocked(_)));
        assert!(matches!(rx.recv().unwrap(), Event::List(_)));
        worker.send(Command::Copy {
            entry: fixture.wiki,
            field: Field::Password,
        });
        assert!(matches!(rx.recv().unwrap(), Event::Copied { .. }));
        // Quitting with our text on the clipboard clears it before the thread ends.
        assert!(worker.shutdown(Duration::from_secs(10)));
        let mut rest = Vec::new();
        while let Ok(event) = rx.try_recv() {
            rest.push(event);
        }
        assert!(
            rest.iter()
                .any(|e| matches!(e, Event::ClipboardCleared(Cleared::Yes))),
            "{rest:?}"
        );
    }

    // ---- editing and saving ------------------------------------------------------------------

    fn creds() -> Credentials {
        Credentials::password(PASSWORD)
    }

    fn reopened(path: &Path) -> Vault {
        Vault::open(path, &creds()).unwrap_or_else(|e| {
            panic!("cannot open {}: {e} ({})", path.display(), listing_of(path))
        })
    }

    /// What is in the folder of `path`, for the message of a test that cannot find its file.
    fn listing_of(path: &Path) -> String {
        let Some(folder) = path.parent() else {
            return "no folder".into();
        };
        match std::fs::read_dir(folder) {
            Ok(entries) => {
                let mut names: Vec<String> = entries
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect();
                names.sort();
                format!("the folder holds {names:?}")
            }
            Err(e) => format!("the folder {} cannot be read: {e}", folder.display()),
        }
    }

    fn secret(text: &str) -> Secret {
        Secret::new(text.to_owned())
    }

    /// A submit that leaves everything of `entry` as it is, to change one thing in.
    fn same_as(session: &Session, entry: EntryId) -> Submit {
        let seed = session
            .open
            .as_ref()
            .unwrap()
            .form_seed(FormTarget::Edit(entry))
            .unwrap();
        Submit {
            title: seed.title,
            username: seed.username,
            url: seed.url,
            notes: seed.notes,
            tags: seed.tags,
            group: seed.group,
            password: None,
            totp: TotpEdit::Keep,
            fields: seed
                .fields
                .iter()
                .map(|f| SubmitField {
                    original: Some(f.name.clone()),
                    name: f.name.clone(),
                    value: f.value.as_deref().map(secret),
                    protected: f.protected,
                    was_protected: f.protected,
                })
                .collect(),
            removed_fields: Vec::new(),
            removed_attachments: Vec::new(),
            added_attachments: Vec::new(),
            revision: seed.revision,
        }
    }

    fn save_entry(session: &mut Session, target: FormTarget, submit: Submit) -> Vec<Event> {
        run(
            session,
            Command::SaveEntry {
                request: 7,
                target,
                submit: Box::new(submit),
            },
        )
    }

    /// What the batch loop does after a batch.
    fn flushed(session: &mut Session) -> Vec<Event> {
        let mut events = Vec::new();
        session.flush(&mut |event| events.push(event));
        events
    }

    fn saves(events: &[Event]) -> Vec<SaveEvent> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::Save(s) => Some(s.clone()),
                _ => None,
            })
            .collect()
    }

    fn seed_of(events: Vec<Event>) -> FormSeed {
        match events.into_iter().next() {
            Some(Event::FormOpened { seed, .. }) => *seed,
            other => panic!("not a form: {other:?}"),
        }
    }

    #[test]
    fn a_form_for_a_new_entry_is_empty_in_the_group_asked_for_and_has_no_password() {
        let dir = temp_dir("form-new");
        let (mut session, _, f) = unlocked(&dir);
        let seed = seed_of(run(
            &mut session,
            Command::OpenForm {
                request: 1,
                target: FormTarget::New {
                    group: Some(f.deep),
                },
            },
        ));
        assert_eq!(seed.group, f.deep);
        assert!(seed.title.is_empty() && seed.fields.is_empty() && seed.tags.is_empty());
        assert!(!seed.has_password && !seed.has_totp);
        // The recycle bin is not a place to put an entry; the others are, with their depth.
        let names: Vec<_> = seed
            .groups
            .iter()
            .map(|g| (g.name.as_str(), g.depth))
            .collect();
        assert!(
            names.contains(&("Work", 1)) && names.contains(&("Deep", 2)),
            "{names:?}"
        );
        assert!(seed.groups.iter().all(|g| g.id != f.bin));
        // A group that is gone is replaced by the root.
        let gone = GroupId::from_uuid(uuid::Uuid::from_bytes([9; 16]));
        let seed = seed_of(run(
            &mut session,
            Command::OpenForm {
                request: 2,
                target: FormTarget::New { group: Some(gone) },
            },
        ));
        assert_eq!(seed.group, f.root);
    }

    #[test]
    fn a_form_for_an_entry_has_its_text_but_none_of_its_secrets() {
        let dir = temp_dir("form-edit");
        let (mut session, _, f) = unlocked(&dir);
        let seed = seed_of(run(
            &mut session,
            Command::OpenForm {
                request: 1,
                target: FormTarget::Edit(f.wiki),
            },
        ));
        assert_eq!(seed.title, "Wiki");
        assert_eq!(seed.notes, "line one\nline two");
        assert_eq!(seed.group, f.work);
        assert!(seed.has_password);
        let pin = seed.fields.iter().find(|x| x.name == "Pin").unwrap();
        assert_eq!(pin.value.as_deref(), Some("1234"));
        let recovery = seed.fields.iter().find(|x| x.name == "Recovery").unwrap();
        assert!(recovery.protected && recovery.value.is_none());
        let shown = format!("{seed:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("r-e-c-o-v"),
            "{shown}"
        );
        // The one value that is asked for comes alone.
        let events = run(
            &mut session,
            Command::ReadFormField {
                serial: 7,
                entry: Some(f.wiki),
                field: Field::Custom("Recovery".into()),
            },
        );
        assert!(
            matches!(&events[..], [Event::FormValue { secret: Some(s), .. }] if s.expose() == "r-e-c-o-v")
        );
        // A new entry has nothing to read.
        let events = run(
            &mut session,
            Command::ReadFormField {
                serial: 7,
                entry: None,
                field: Field::Password,
            },
        );
        assert!(matches!(
            &events[..],
            [Event::FormValue { secret: None, .. }]
        ));
    }

    #[test]
    fn saving_a_new_entry_adds_it_and_the_flush_writes_the_file() {
        let dir = temp_dir("save-new");
        let (mut session, _, f) = unlocked(&dir);
        let attach = dir.join("note.txt");
        std::fs::write(&attach, b"attached bytes").unwrap();
        let submit = Submit {
            title: "Router".into(),
            username: "admin".into(),
            url: "https://router.local".into(),
            notes: "second\nline".into(),
            tags: vec!["home".into()],
            group: f.deep,
            password: Some(secret("n3w-passw0rd")),
            totp: TotpEdit::Set(secret(OTP)),
            fields: vec![SubmitField {
                original: None,
                name: "Serial".into(),
                value: Some(secret("SN-1")),
                protected: true,
                was_protected: false,
            }],
            removed_fields: vec![],
            removed_attachments: vec![],
            added_attachments: vec![attach],
            revision: None,
        };
        let events = save_entry(
            &mut session,
            FormTarget::New {
                group: Some(f.deep),
            },
            submit,
        );
        let Some(Event::EntrySaved { entry, sidebar, .. }) = events.into_iter().next() else {
            panic!("not saved");
        };
        assert_eq!(sidebar.all, 6);
        // Nothing is on disk until the batch's flush.
        assert_eq!(reopened(&f.path).count(&vault::Filter::All), 5);
        let events = flushed(&mut session);
        assert_eq!(saves(&events), [SaveEvent::Saving, SaveEvent::Saved]);
        assert!(flushed(&mut session).is_empty(), "nothing more to save");
        let saved = reopened(&f.path);
        let view = saved.entry(entry).unwrap();
        assert_eq!(view.summary.title, "Router");
        assert_eq!(view.summary.group, f.deep);
        assert!(view.summary.has_totp);
        assert_eq!(
            saved.reveal(entry, &FieldRef::Password).unwrap().expose(),
            "n3w-passw0rd"
        );
        assert_eq!(
            saved.reveal(entry, &FieldRef::Notes).unwrap().expose(),
            "second\nline"
        );
        assert_eq!(
            saved
                .reveal(entry, &FieldRef::Custom("Serial".into()))
                .unwrap()
                .expose(),
            "SN-1"
        );
        assert_eq!(
            saved.attachment(entry, "note.txt").unwrap().expose(),
            b"attached bytes"
        );
    }

    #[test]
    fn saving_an_edit_changes_each_kind_of_field_and_leaves_what_was_not_touched() {
        let dir = temp_dir("save-edit");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Wiki (new)".into();
        submit.group = f.deep;
        submit.tags = vec!["tagged".into(), "extra".into()];
        // The protected value was never in the form: renamed, it is moved by the worker.
        let recovery = submit
            .fields
            .iter_mut()
            .find(|x| x.name == "Recovery")
            .unwrap();
        recovery.name = "Recovery key".into();
        assert!(recovery.value.is_none());
        // A removed field, a new one.
        submit.removed_fields = vec!["Pin".into()];
        submit.fields.retain(|x| x.name != "Pin");
        submit.fields.push(SubmitField {
            original: None,
            name: "Added".into(),
            value: Some(secret("v")),
            protected: false,
            was_protected: false,
        });
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        assert!(matches!(events[0], Event::EntrySaved { .. }), "{events:?}");
        flushed(&mut session);
        let saved = reopened(&f.path);
        assert_eq!(saved.entry(f.wiki).unwrap().summary.title, "Wiki (new)");
        assert_eq!(saved.entry(f.wiki).unwrap().summary.group, f.deep);
        // Untouched: the password.
        assert_eq!(
            saved.reveal(f.wiki, &FieldRef::Password).unwrap().expose(),
            "hunter2-very-secret"
        );
        assert_eq!(
            saved
                .reveal(f.wiki, &FieldRef::Custom("Recovery key".into()))
                .unwrap()
                .expose(),
            "r-e-c-o-v"
        );
        assert!(
            saved
                .reveal(f.wiki, &FieldRef::Custom("Recovery".into()))
                .is_err()
        );
        assert!(
            saved
                .reveal(f.wiki, &FieldRef::Custom("Pin".into()))
                .is_err()
        );
        assert_eq!(
            saved
                .reveal(f.wiki, &FieldRef::Custom("Added".into()))
                .unwrap()
                .expose(),
            "v"
        );
        // The one-time code: replaced, then removed.
        let mut submit = same_as(&session, f.mail);
        submit.totp = TotpEdit::Clear;
        save_entry(&mut session, FormTarget::Edit(f.mail), submit);
        flushed(&mut session);
        assert!(!reopened(&f.path).entry(f.mail).unwrap().summary.has_totp);
        // A protected field made plain without its value being loaded keeps its value.
        let mut submit = same_as(&session, f.wiki);
        for field in &mut submit.fields {
            if field.name == "Recovery key" {
                field.protected = false;
                field.value = None;
            }
        }
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        flushed(&mut session);
        let saved = reopened(&f.path);
        let view = saved.entry(f.wiki).unwrap();
        let field = view
            .fields
            .iter()
            .find(|x| x.name == "Recovery key")
            .unwrap();
        assert!(!field.protected);
        assert_eq!(field.value.as_deref(), Some("r-e-c-o-v"));
    }

    #[test]
    fn attachments_are_added_and_removed_with_the_save() {
        let dir = temp_dir("save-attach");
        let (mut session, _, f) = unlocked(&dir);
        {
            let open = session.open.as_mut().unwrap();
            open.vault
                .add_attachment(f.wiki, "old.txt", b"old bytes")
                .unwrap();
            open.wants_save = true;
        }
        flushed(&mut session);
        let seed = session
            .open
            .as_ref()
            .unwrap()
            .form_seed(FormTarget::Edit(f.wiki))
            .unwrap();
        let (existing, _) = seed.attachments.first().cloned().expect("the Wiki has one");
        assert_eq!(existing, "old.txt");
        let new = dir.join("fresh.bin");
        std::fs::write(&new, [1u8, 2, 3]).unwrap();
        let mut submit = same_as(&session, f.wiki);
        submit.removed_attachments = vec![existing.clone()];
        submit.added_attachments = vec![new];
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        assert!(matches!(events[0], Event::EntrySaved { .. }), "{events:?}");
        flushed(&mut session);
        let saved = reopened(&f.path);
        assert!(saved.attachment(f.wiki, &existing).is_err());
        assert_eq!(
            saved.attachment(f.wiki, "fresh.bin").unwrap().expose(),
            &[1u8, 2, 3]
        );
    }

    #[test]
    fn a_file_dropped_on_an_entry_is_attached_and_saved_and_a_refused_one_changes_nothing() {
        let dir = temp_dir("drop-attach");
        let (mut session, _, f) = unlocked(&dir);
        let file = dir.join("scan.bin");
        std::fs::write(&file, [1u8, 2, 3]).unwrap();
        let attach = |entry, path: &std::path::Path| Command::AttachFile {
            entry,
            paths: vec![path.to_path_buf()],
        };
        // A file that is not there, and an entry in the recycle bin.
        let events = run(&mut session, attach(f.wiki, &dir.join("not-there")));
        assert!(matches!(&events[..], [Event::EditFailed(_)]), "{events:?}");
        assert!(!session.open.as_ref().unwrap().vault.is_dirty());

        let versions = |session: &Session| {
            let open = session.open.as_ref().unwrap();
            open.vault.entry(f.wiki).unwrap().history.len()
        };
        let before = versions(&session);
        let events = run(&mut session, attach(f.wiki, &file));
        assert_eq!(versions(&session), before + 1);
        assert!(matches!(&events[..], [Event::Mutated { .. }]), "{events:?}");
        assert_eq!(
            saves(&flushed(&mut session)).last(),
            Some(&SaveEvent::Saved)
        );
        assert_eq!(
            reopened(&f.path)
                .attachment(f.wiki, "scan.bin")
                .unwrap()
                .expose(),
            &[1u8, 2, 3]
        );
        // The same name again is refused, as in the form.
        let events = run(&mut session, attach(f.wiki, &file));
        assert!(matches!(&events[..], [Event::EditFailed(_)]), "{events:?}");

        run(&mut session, Command::Action(EntryAction::Delete(f.wiki)));
        flushed(&mut session);
        let other = dir.join("other.bin");
        std::fs::write(&other, [4u8]).unwrap();
        let events = run(&mut session, attach(f.wiki, &other));
        assert!(matches!(&events[..], [Event::ActionDone]), "{events:?}");
        assert!(!session.open.as_ref().unwrap().vault.is_dirty());
    }

    #[test]
    fn files_dropped_together_are_one_version_and_a_folder_or_a_large_file_refuses_them_all() {
        let dir = temp_dir("drop-many");
        let (mut session, _, f) = unlocked(&dir);
        let (one, two, folder) = (dir.join("one.bin"), dir.join("two.bin"), dir.join("folder"));
        std::fs::write(&one, [1u8]).unwrap();
        std::fs::write(&two, [2u8; 32]).unwrap();
        std::fs::create_dir(&folder).unwrap();
        let attach = |paths: &[&PathBuf]| Command::AttachFile {
            entry: f.wiki,
            paths: paths.iter().map(|p| (*p).clone()).collect(),
        };
        let versions = |session: &Session| {
            let open = session.open.as_ref().unwrap();
            open.vault.entry(f.wiki).unwrap().history.len()
        };
        let before = versions(&session);
        let refused = |session: &mut Session, command| {
            let events = run(session, command);
            assert!(matches!(&events[..], [Event::EditFailed(_)]), "{events:?}");
            assert!(!session.open.as_ref().unwrap().vault.is_dirty());
            assert_eq!(versions(session), before);
        };
        refused(&mut session, attach(&[&one, &folder]));
        // A limit that the second file is over.
        let open = session.open.as_mut().unwrap();
        let options = open.vault.open_options().clone();
        let mut small = options.clone();
        small.max_decompressed_bytes = 16;
        open.vault.set_open_options(small);
        refused(&mut session, attach(&[&one, &two]));
        session
            .open
            .as_mut()
            .unwrap()
            .vault
            .set_open_options(options);

        let events = run(&mut session, attach(&[&one, &two]));
        assert!(matches!(&events[..], [Event::Mutated { .. }]), "{events:?}");
        assert_eq!(versions(&session), before + 1);
        let view = session.open.as_ref().unwrap().vault.entry(f.wiki).unwrap();
        for name in ["one.bin", "two.bin"] {
            assert!(view.attachments.iter().any(|a| a.name == name), "{name}");
        }
    }

    #[test]
    fn what_the_vault_refuses_comes_back_at_its_field_and_changes_nothing() {
        let dir = temp_dir("save-refused");
        let (mut session, _, f) = unlocked(&dir);
        // A one-time code that is not one.
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Changed".into();
        submit.totp = TotpEdit::Set(secret("not an otp at all !!"));
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let Some(Event::EntryRejected { rejection, .. }) = events.into_iter().next() else {
            panic!("not refused");
        };
        assert_eq!(rejection.errors.len(), 1);
        assert_eq!(rejection.errors[0].spot, FormSpot::Totp);
        assert!(!rejection.errors[0].message.is_empty());
        // Nothing changed, not even the title that was fine; nothing to save.
        let open = session.open.as_ref().unwrap();
        assert_eq!(open.vault.entry(f.wiki).unwrap().summary.title, "Wiki");
        assert!(!open.vault.is_dirty());
        assert!(flushed(&mut session).is_empty());
        // A field name the vault refuses is blamed on that field.
        let mut submit = same_as(&session, f.wiki);
        submit.fields.push(SubmitField {
            original: None,
            name: "Title".into(),
            value: Some(secret("x")),
            protected: false,
            was_protected: false,
        });
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let Some(Event::EntryRejected { rejection, .. }) = events.into_iter().next() else {
            panic!("not refused");
        };
        assert_eq!(rejection.errors[0].spot, FormSpot::Field("Title".into()));
        // A file that cannot be read refuses the whole save before anything is changed.
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Changed".into();
        submit.added_attachments = vec![dir.join("not-there.txt")];
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let Some(Event::EntryRejected { rejection, .. }) = events.into_iter().next() else {
            panic!("not refused");
        };
        assert_eq!(rejection.errors[0].spot, FormSpot::Attachments);
        let open = session.open.as_ref().unwrap();
        assert_eq!(open.vault.entry(f.wiki).unwrap().summary.title, "Wiki");
        assert!(!open.vault.is_dirty());
    }

    fn add(parent: Option<GroupId>, name: &str) -> Command {
        Command::Group(GroupAction::Add {
            parent,
            name: name.into(),
        })
    }

    fn rename(group: GroupId, name: &str) -> Command {
        Command::Group(GroupAction::Rename {
            group,
            name: name.into(),
        })
    }

    #[test]
    fn groups_are_added_and_renamed_and_saved() {
        let dir = temp_dir("groups");
        let (mut session, _, f) = unlocked(&dir);
        let events = run(&mut session, add(Some(f.work), "Servers"));
        let [Event::GroupAdded { group, sidebar }] = &events[..] else {
            panic!("{events:?}");
        };
        let added = *group;
        assert!(sidebar.groups.iter().any(|g| g.id == added && g.depth == 1));
        assert!(matches!(
            &saves(&flushed(&mut session))[..],
            [.., SaveEvent::Saved]
        ));

        let events = run(&mut session, add(None, "Top"));
        let [Event::GroupAdded { group, sidebar }] = &events[..] else {
            panic!("{events:?}");
        };
        assert!(
            sidebar
                .groups
                .iter()
                .any(|g| g.id == *group && g.depth == 0)
        );
        flushed(&mut session);

        let events = run(&mut session, rename(added, "Hosts"));
        assert!(
            matches!(&events[..], [Event::Mutated { notice: None, sidebar, .. }]
                if sidebar.groups.iter().any(|g| g.id == added && g.name == "Hosts")),
            "{events:?}"
        );
        flushed(&mut session);
        assert!(!session.open.as_ref().unwrap().vault.is_dirty());
    }

    #[test]
    fn the_same_name_and_a_blank_one_change_nothing() {
        let dir = temp_dir("groups-same");
        let (mut session, _, f) = unlocked(&dir);
        for command in [
            rename(f.work, "Work"),
            rename(f.work, "  "),
            add(Some(f.work), " \t "),
        ] {
            let events = run(&mut session, command);
            assert!(matches!(&events[..], [Event::ActionDone]), "{events:?}");
            assert!(!session.open.as_ref().unwrap().vault.is_dirty());
            assert!(saves(&flushed(&mut session)).is_empty());
        }
    }

    /// A delete as the window asks it, with what is in the group now.
    fn delete_in(session: &Session, group: GroupId, why: GroupDeleteWhy) -> Command {
        let sidebar = session.open.as_ref().unwrap().sidebar();
        let at = sidebar.groups.iter().position(|g| g.id == group);
        let (entries, subgroups) = at.map_or((0, 0), |at| {
            let depth = sidebar.groups[at].depth;
            let below = sidebar.groups[at + 1..]
                .iter()
                .take_while(|g| g.depth > depth)
                .count();
            (sidebar.groups[at].count, below as u32)
        });
        Command::Group(GroupAction::Delete {
            group,
            why,
            entries,
            subgroups,
        })
    }

    #[test]
    fn a_group_goes_to_the_bin_with_what_is_in_it() {
        let dir = temp_dir("groups-bin");
        let (mut session, _, f) = unlocked(&dir);
        let events = {
            let command = delete_in(&session, f.work, GroupDeleteWhy::ToBin);
            run(&mut session, command)
        };
        assert!(
            matches!(&events[..], [Event::Mutated { notice: Some(n), sidebar, .. }]
                if n == "“Work” moved to the Recycle Bin"
                    && sidebar.groups.iter().all(|g| g.id != f.work && g.id != f.deep)),
            "{events:?}"
        );
        assert!(matches!(
            &saves(&flushed(&mut session))[..],
            [.., SaveEvent::Saved]
        ));
        let open = session.open.as_ref().unwrap();
        assert!(!open.vault.is_dirty());
        assert!(open.in_bin_tree(f.work) && open.in_bin_tree(f.deep));
        for entry in [f.wiki, f.mail] {
            assert!(open.vault.is_in_recycle_bin(entry).unwrap());
        }
    }

    #[test]
    fn without_a_bin_a_group_is_deleted_for_good() {
        let dir = temp_dir("groups-for-good");
        let (mut session, _, f) = unlocked(&dir);
        session
            .open
            .as_mut()
            .unwrap()
            .vault
            .set_recycle_bin_enabled(false);
        let events = {
            let command = delete_in(&session, f.work, GroupDeleteWhy::NoBin);
            run(&mut session, command)
        };
        assert!(
            matches!(&events[..], [Event::Mutated { notice: Some(n), .. }]
                if n == "“Work” deleted for good"),
            "{events:?}"
        );
        flushed(&mut session);
        let open = session.open.as_ref().unwrap();
        assert!(open.vault.entry(f.wiki).is_err() && open.vault.entry(f.mail).is_err());
        assert!(open.vault.group(f.deep).is_err());
    }

    #[test]
    fn a_delete_that_would_not_do_what_was_asked_does_nothing() {
        let dir = temp_dir("groups-why");
        let (mut session, _, f) = unlocked(&dir);
        let refused = |session: &mut Session, command| {
            let events = run(session, command);
            assert!(matches!(&events[..], [Event::EditFailed(_)]), "{events:?}");
            assert!(saves(&flushed(session)).is_empty());
        };
        // The top group, the bin, a group that is not there.
        let command = delete_in(&session, f.root, GroupDeleteWhy::ToBin);
        refused(&mut session, command);
        let command = delete_in(&session, f.bin, GroupDeleteWhy::ToBin);
        refused(&mut session, command);
        let gone = GroupId::from_uuid(uuid::Uuid::from_bytes([0xee; 16]));
        let command = delete_in(&session, gone, GroupDeleteWhy::ToBin);
        refused(&mut session, command);
        let command = delete_in(&session, f.root, GroupDeleteWhy::NoBin);
        refused(&mut session, command);
        // Asked "for good" where there is a bin.
        let command = delete_in(&session, f.work, GroupDeleteWhy::NoBin);
        refused(&mut session, command);
        // A group that is in the bin by now.
        let inner = {
            let open = session.open.as_mut().unwrap();
            let inner = open
                .vault
                .add_group(f.bin, vault::NewGroup::new("Old"))
                .unwrap();
            assert!(save_current(&mut open.vault).outcome.is_ok());
            inner
        };
        let command = delete_in(&session, inner, GroupDeleteWhy::ToBin);
        refused(&mut session, command);
        // A group that holds the bin.
        {
            let open = session.open.as_mut().unwrap();
            assert!(open.vault.move_group(f.bin, f.work).unwrap());
            assert!(save_current(&mut open.vault).outcome.is_ok());
        }
        let command = delete_in(&session, f.work, GroupDeleteWhy::ToBin);
        refused(&mut session, command);
        // Asked "to the bin" where there is none by now.
        {
            let open = session.open.as_mut().unwrap();
            open.vault.set_recycle_bin_enabled(false);
            assert!(save_current(&mut open.vault).outcome.is_ok());
        }
        let command = delete_in(&session, f.deep, GroupDeleteWhy::ToBin);
        refused(&mut session, command);
        let open = session.open.as_ref().unwrap();
        for entry in [f.wiki, f.mail] {
            assert!(open.vault.entry(entry).is_ok());
        }
    }

    #[test]
    fn a_group_that_changed_since_the_question_is_not_deleted() {
        for why in [GroupDeleteWhy::ToBin, GroupDeleteWhy::NoBin] {
            for subgroup in [false, true] {
                let dir = temp_dir("groups-changed");
                let (mut session, _, f) = unlocked(&dir);
                let vault = &mut session.open.as_mut().unwrap().vault;
                if why == GroupDeleteWhy::NoBin {
                    vault.set_recycle_bin_enabled(false);
                }
                let command = delete_in(&session, f.work, why);
                let vault = &mut session.open.as_mut().unwrap().vault;
                if subgroup {
                    vault
                        .add_group(f.deep, vault::NewGroup::new("Came in"))
                        .unwrap();
                } else {
                    vault.add_entry(f.deep, NewEntry::new("Came in")).unwrap();
                }
                let events = run(&mut session, command);
                assert!(
                    matches!(&events[..], [Event::EditFailed(m)] if m.contains("has changed")),
                    "{events:?}"
                );
                assert!(session.open.as_ref().unwrap().vault.group(f.work).is_ok());
            }
        }
    }

    #[test]
    fn a_group_deleted_for_good_is_not_in_the_file() {
        let dir = temp_dir("groups-reopen");
        let (mut session, _, f) = unlocked(&dir);
        session
            .open
            .as_mut()
            .unwrap()
            .vault
            .set_recycle_bin_enabled(false);
        let command = delete_in(&session, f.work, GroupDeleteWhy::NoBin);
        run(&mut session, command);
        assert!(matches!(
            &saves(&flushed(&mut session))[..],
            [.., SaveEvent::Saved]
        ));
        let (mut again, _) = self::session();
        run(&mut again, Command::Unlock(request(&f.path, PASSWORD)));
        let vault = &again.open.as_ref().unwrap().vault;
        assert!(vault.group(f.work).is_err() && vault.group(f.deep).is_err());
        assert!(vault.entry(f.wiki).is_err() && vault.entry(f.mail).is_err());
    }

    #[test]
    fn a_group_too_deep_for_the_bin_stays() {
        let dir = temp_dir("groups-deep");
        let (mut session, _, f) = unlocked(&dir);
        let top = {
            let vault = &mut session.open.as_mut().unwrap().vault;
            let top = vault
                .add_group(f.root, vault::NewGroup::new("Chain"))
                .unwrap();
            let mut last = top;
            while let Ok(next) = vault.add_group(last, vault::NewGroup::new("Link")) {
                last = next;
            }
            assert!(save_current(vault).outcome.is_ok());
            top
        };
        let command = delete_in(&session, top, GroupDeleteWhy::ToBin);
        let events = run(&mut session, command);
        assert!(matches!(&events[..], [Event::EditFailed(_)]), "{events:?}");
        let open = session.open.as_ref().unwrap();
        assert!(!open.vault.is_dirty() && !open.in_bin_tree(top));
    }

    #[test]
    fn a_bin_inside_a_group_takes_no_delete() {
        let dir = temp_dir("groups-nested-bin");
        let (mut session, _, f) = unlocked(&dir);
        let vault = &mut session.open.as_mut().unwrap().vault;
        assert!(vault.move_group(f.bin, f.deep).unwrap());
        let sidebar = session.open.as_ref().unwrap().sidebar();
        assert_eq!(sidebar.bin, None);
        let flags = |id| {
            let g = sidebar.groups.iter().find(|g| g.id == id).unwrap();
            (g.holds_bin, g.in_bin)
        };
        assert_eq!(flags(f.work), (true, false));
        assert_eq!(flags(f.deep), (true, false));
        assert_eq!(flags(f.bin), (false, true));
    }

    fn move_to(group: GroupId, to: GroupId) -> Command {
        Command::Group(GroupAction::Move { group, to })
    }

    #[test]
    fn a_group_is_moved_and_saved() {
        let dir = temp_dir("groups-move");
        let (mut session, _, f) = unlocked(&dir);
        let top = session.open.as_ref().unwrap().vault.groups().root.name;
        let events = run(&mut session, move_to(f.deep, f.root));
        let notice = format!("“Deep” moved to {top}");
        assert!(
            matches!(&events[..], [Event::Mutated { notice: Some(n), sidebar, .. }]
                if *n == notice && sidebar.groups.iter().any(|g| g.id == f.deep && g.depth == 0)),
            "{events:?}"
        );
        assert!(matches!(
            &saves(&flushed(&mut session))[..],
            [.., SaveEvent::Saved]
        ));
        let events = run(&mut session, move_to(f.deep, f.work));
        assert!(
            matches!(&events[..], [Event::Mutated { notice: Some(n), .. }]
                if n == "“Deep” moved to Work"),
            "{events:?}"
        );
        flushed(&mut session);
        let vault = &session.open.as_ref().unwrap().vault;
        assert!(!vault.is_dirty());
        assert_eq!(vault.group(f.deep).unwrap().parent, Some(f.work));

        // Where it is already: nothing to save, nothing to say.
        let events = run(&mut session, move_to(f.deep, f.work));
        assert!(matches!(&events[..], [Event::ActionDone]), "{events:?}");
        assert!(!session.open.as_ref().unwrap().vault.is_dirty());
        assert!(saves(&flushed(&mut session)).is_empty());
    }

    #[test]
    fn a_move_that_cannot_be_made_changes_nothing() {
        let dir = temp_dir("groups-move-refused");
        let (mut session, _, f) = unlocked(&dir);
        let (binned, chain) = {
            let vault = &mut session.open.as_mut().unwrap().vault;
            let binned = vault.add_group(f.bin, vault::NewGroup::new("Old")).unwrap();
            let mut chain = f.root;
            while let Ok(next) = vault.add_group(chain, vault::NewGroup::new("Link")) {
                chain = next;
            }
            assert!(save_current(vault).outcome.is_ok());
            (binned, chain)
        };
        let gone = GroupId::from_uuid(uuid::Uuid::from_bytes([0xee; 16]));
        for (group, to, why) in [
            (f.root, f.work, "The top group cannot be moved."),
            (f.bin, f.work, "The Recycle Bin cannot be moved."),
            (binned, f.work, "it is in the Recycle Bin."),
            (f.work, f.bin, "go into is in the Recycle Bin."),
            (f.work, binned, "go into is in the Recycle Bin."),
            (gone, f.work, "it is not in the database any more."),
            (f.work, gone, "go into is not in the database any more."),
            (f.work, f.work, "into itself or its own subgroup."),
            (f.work, f.deep, "into itself or its own subgroup."),
            (f.work, chain, "it would be too deep in the tree."),
        ] {
            let events = run(&mut session, move_to(group, to));
            assert!(
                matches!(&events[..], [Event::EditFailed(m)] if m.ends_with(why)),
                "{why}: {events:?}"
            );
            assert!(!session.open.as_ref().unwrap().vault.is_dirty(), "{why}");
            assert!(saves(&flushed(&mut session)).is_empty(), "{why}");
        }
    }

    #[test]
    fn a_nested_bin_is_not_moved_into_or_out_of_but_its_holder_moves() {
        let dir = temp_dir("groups-move-nested-bin");
        let (mut session, _, f) = unlocked(&dir);
        let (old, below, other) = {
            let vault = &mut session.open.as_mut().unwrap().vault;
            assert!(vault.move_group(f.bin, f.deep).unwrap());
            let old = vault.add_group(f.bin, vault::NewGroup::new("Old")).unwrap();
            let below = vault.add_group(old, vault::NewGroup::new("Below")).unwrap();
            let other = vault
                .add_group(f.root, vault::NewGroup::new("Other"))
                .unwrap();
            assert!(save_current(vault).outcome.is_ok());
            (old, below, other)
        };
        for (group, to, why) in [
            (old, other, "it is in the Recycle Bin."),
            (below, other, "it is in the Recycle Bin."),
            (other, f.bin, "go into is in the Recycle Bin."),
            (other, old, "go into is in the Recycle Bin."),
            (other, below, "go into is in the Recycle Bin."),
        ] {
            let events = run(&mut session, move_to(group, to));
            assert!(
                matches!(&events[..], [Event::EditFailed(m)] if m.ends_with(why)),
                "{why}: {events:?}"
            );
            assert!(!session.open.as_ref().unwrap().vault.is_dirty(), "{why}");
        }
        // Decided: a group that holds the bin may be moved, the bin going with it.
        let events = run(&mut session, move_to(f.work, other));
        assert!(
            matches!(&events[..], [Event::Mutated { notice: Some(n), .. }]
                if n == "“Work” moved to Other"),
            "{events:?}"
        );
        let open = session.open.as_ref().unwrap();
        assert_eq!(open.vault.group(f.work).unwrap().parent, Some(other));
        assert!(open.in_bin_tree(old));
    }

    #[test]
    fn a_top_group_without_a_name_is_the_top_level_in_the_notice() {
        let dir = temp_dir("groups-move-unnamed");
        let (mut session, _, f) = unlocked(&dir);
        let vault = &mut session.open.as_mut().unwrap().vault;
        vault
            .update_group(f.root, vault::GroupChanges::new().with_name(""))
            .unwrap();
        let events = run(&mut session, move_to(f.deep, f.root));
        assert!(
            matches!(&events[..], [Event::Mutated { notice: Some(n), .. }]
                if n == "“Deep” moved to the top level"),
            "{events:?}"
        );
    }

    fn restore(group: GroupId) -> Command {
        Command::Group(GroupAction::Restore { group })
    }

    #[test]
    fn a_deleted_group_goes_back_where_it_was() {
        let dir = temp_dir("groups-restore");
        let (mut session, _, f) = unlocked(&dir);
        let command = delete_in(&session, f.deep, GroupDeleteWhy::ToBin);
        run(&mut session, command);
        flushed(&mut session);
        let sidebar = session.open.as_ref().unwrap().sidebar();
        assert!(
            sidebar
                .bin_groups
                .iter()
                .any(|g| g.id == f.deep && g.depth == 1 && g.count == 2 && g.in_bin)
        );
        // Its entries are the list of a group in the bin, and searched there.
        let open = session.open.as_ref().unwrap();
        for query in ["", "mail"] {
            let listing = open.browse(View {
                scope: Scope::BinGroup(f.deep),
                query: query.into(),
                seq: 1,
            });
            assert_eq!(listing.scope_count, 2);
            assert!(listing.entries.iter().any(|e| e.id == f.mail), "{query}");
        }
        let events = run(&mut session, restore(f.deep));
        assert!(
            matches!(&events[..], [Event::Mutated { notice: Some(n), sidebar, .. }]
                if n == "“Deep” restored to Work" && sidebar.bin_groups.is_empty()),
            "{events:?}"
        );
        assert!(matches!(
            &saves(&flushed(&mut session))[..],
            [.., SaveEvent::Saved]
        ));
        let vault = &session.open.as_ref().unwrap().vault;
        assert!(!vault.is_in_recycle_bin(f.mail).unwrap());
        assert_eq!(vault.group(f.deep).unwrap().parent, Some(f.work));
    }

    #[test]
    fn a_group_whose_old_place_is_gone_goes_below_the_top_group() {
        let dir = temp_dir("groups-restore-root");
        let (mut session, _, f) = unlocked(&dir);
        for group in [f.deep, f.work] {
            let command = delete_in(&session, group, GroupDeleteWhy::ToBin);
            run(&mut session, command);
        }
        // "Work", where "Deep" was, is itself in the bin.
        let events = run(&mut session, restore(f.deep));
        assert!(
            matches!(&events[..], [Event::Mutated { notice: Some(n), .. }]
                if n.starts_with("“Deep” restored to ")),
            "{events:?}"
        );
        let vault = &session.open.as_ref().unwrap().vault;
        assert_eq!(vault.group(f.deep).unwrap().parent, Some(f.root));
    }

    #[test]
    fn only_a_group_in_the_bin_is_restored() {
        let dir = temp_dir("groups-restore-refused");
        let (mut session, _, f) = unlocked(&dir);
        let gone = GroupId::from_uuid(uuid::Uuid::from_bytes([0xee; 16]));
        for group in [f.work, f.bin, f.root, gone] {
            let events = run(&mut session, restore(group));
            assert!(
                matches!(&events[..], [Event::EditFailed(m)]
                    if m.starts_with("The group was not restored: ") && m.ends_with('.')),
                "{events:?}"
            );
            assert!(!session.open.as_ref().unwrap().vault.is_dirty());
        }
    }

    #[test]
    fn a_group_is_restored_after_a_lock() {
        let dir = temp_dir("groups-restore-reopen");
        let (mut session, _, f) = unlocked(&dir);
        let command = delete_in(&session, f.deep, GroupDeleteWhy::ToBin);
        run(&mut session, command);
        flushed(&mut session);
        run(&mut session, Command::Lock);
        assert!(session.open.is_none());
        run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        run(&mut session, restore(f.deep));
        flushed(&mut session);
        run(&mut session, Command::Lock);
        run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        let vault = &session.open.as_ref().unwrap().vault;
        assert_eq!(vault.group(f.deep).unwrap().parent, Some(f.work));
        assert!(!vault.is_in_recycle_bin(f.mail).unwrap());
    }

    #[test]
    fn a_restore_that_would_be_too_deep_changes_nothing() {
        let dir = temp_dir("groups-restore-deep");
        let (mut session, _, f) = unlocked(&dir);
        let command = delete_in(&session, f.deep, GroupDeleteWhy::ToBin);
        run(&mut session, command);
        // "Work", where it was, goes to the deepest level there is.
        let vault = &mut session.open.as_mut().unwrap().vault;
        let mut chain = vec![f.root];
        while let Ok(next) = vault.add_group(chain[chain.len() - 1], vault::NewGroup::new("Link")) {
            chain.push(next);
        }
        assert!(vault.move_group(f.work, chain[chain.len() - 2]).unwrap());
        assert!(save_current(vault).outcome.is_ok());
        let events = run(&mut session, restore(f.deep));
        assert!(
            matches!(&events[..], [Event::EditFailed(m)]
                if m == "The group was not restored: it would be too deep in the tree."),
            "{events:?}"
        );
        let open = session.open.as_ref().unwrap();
        assert!(!open.vault.is_dirty() && open.in_bin_tree(f.deep));
    }

    #[test]
    fn a_bin_with_only_a_group_is_emptied() {
        let dir = temp_dir("groups-empty-only");
        let (mut session, _, f) = unlocked(&dir);
        let vault = &mut session.open.as_mut().unwrap().vault;
        vault.empty_recycle_bin();
        let bare = vault
            .add_group(f.root, vault::NewGroup::new("Bare"))
            .unwrap();
        let command = delete_in(&session, bare, GroupDeleteWhy::ToBin);
        run(&mut session, command);
        let events = run(&mut session, Command::Action(EntryAction::EmptyBin));
        assert!(
            matches!(&events[..], [Event::Mutated { notice: Some(n), sidebar, .. }]
                if n == "The Recycle Bin was emptied" && sidebar.bin_groups.is_empty()),
            "{events:?}"
        );
        flushed(&mut session);
        run(&mut session, Command::Lock);
        run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        assert!(session.open.as_ref().unwrap().vault.group(bare).is_err());
    }

    #[test]
    fn a_new_entry_form_with_no_group_asked_for_starts_in_the_top_group() {
        let dir = temp_dir("groups-new-entry");
        let (mut session, _, f) = unlocked(&dir);
        let events = run(
            &mut session,
            Command::OpenForm {
                request: 1,
                target: FormTarget::New { group: None },
            },
        );
        assert_eq!(seed_of(events).group, f.root);
    }

    #[test]
    fn group_names_are_trimmed() {
        let dir = temp_dir("groups-trim");
        let (mut session, _, f) = unlocked(&dir);
        let events = run(&mut session, add(None, "  Servers \t"));
        let [Event::GroupAdded { group, sidebar }] = &events[..] else {
            panic!("{events:?}");
        };
        let added = *group;
        assert!(sidebar.groups.iter().any(|g| g.name == "Servers"));
        flushed(&mut session);
        // The same name once trimmed is no change.
        let events = run(&mut session, rename(added, " Servers "));
        assert!(matches!(&events[..], [Event::ActionDone]), "{events:?}");
        assert!(!session.open.as_ref().unwrap().vault.is_dirty());
        let events = run(&mut session, rename(f.work, " Jobs "));
        assert!(
            matches!(&events[..], [Event::Mutated { sidebar, .. }]
                if sidebar.groups.iter().any(|g| g.name == "Jobs")),
            "{events:?}"
        );
    }

    #[test]
    fn a_group_that_does_not_exist_is_one_failure() {
        let dir = temp_dir("groups-gone");
        let (mut session, _, _) = unlocked(&dir);
        let gone = GroupId::from_uuid(uuid::Uuid::from_bytes([0xee; 16]));
        for command in [rename(gone, "Other"), add(Some(gone), "Inside")] {
            let events = run(&mut session, command);
            assert!(matches!(&events[..], [Event::EditFailed(_)]), "{events:?}");
            assert!(!session.open.as_ref().unwrap().vault.is_dirty());
        }
    }

    #[test]
    fn a_group_command_does_not_print_the_name() {
        let id = GroupId::from_uuid(uuid::Uuid::from_bytes([1; 16]));
        for command in [add(Some(id), "Hush-hush"), rename(id, "Hush-hush")] {
            // (`Command` has no `Debug` as a whole: what it carries is what could be printed.)
            let Command::Group(action) = command else {
                panic!("not a group command");
            };
            let printed = format!("{action:?}");
            assert!(!printed.contains("Hush"), "{printed}");
        }
    }

    #[test]
    fn the_top_group_and_the_recycle_bin_are_left_alone() {
        let dir = temp_dir("groups-refused");
        let (mut session, _, f) = unlocked(&dir);
        for command in [
            rename(f.root, "Other"),
            rename(f.bin, "Trash"),
            add(Some(f.bin), "Inside"),
        ] {
            let events = run(&mut session, command);
            assert!(matches!(&events[..], [Event::EditFailed(_)]), "{events:?}");
            assert!(!session.open.as_ref().unwrap().vault.is_dirty());
        }
        // A group inside the bin takes no new group either.
        let inner = {
            let open = session.open.as_mut().unwrap();
            open.vault
                .add_group(f.bin, vault::NewGroup::new("Old"))
                .unwrap()
        };
        let events = run(&mut session, add(Some(inner), "Deeper"));
        assert!(matches!(&events[..], [Event::EditFailed(_)]), "{events:?}");
        // What the vault refuses is said as for an entry.
        let events = run(&mut session, add(None, "a\u{0}b"));
        assert!(matches!(&events[..], [Event::EditFailed(_)]), "{events:?}");
    }

    /// What the answer to an action says about the Recycle Bin (`None` too for a refusal).
    fn bin_move(events: &[Event]) -> Option<BinMove> {
        events.iter().find_map(|event| match event {
            Event::Mutated { bin, .. } => *bin,
            _ => None,
        })
    }

    /// Undo is the restore of what the delete said it moved to the bin.
    fn undo(offered: Option<BinMove>) -> Command {
        match offered {
            Some(BinMove::In(BinItem::Entry(id))) => Command::Action(EntryAction::Restore(id)),
            Some(BinMove::In(BinItem::Group(group))) => restore(group),
            other => panic!("nothing to undo: {other:?}"),
        }
    }

    #[test]
    fn a_deleted_entry_can_be_undone() {
        let dir = temp_dir("undo-entry");
        let (mut session, _, f) = unlocked(&dir);
        let offered = bin_move(&run(
            &mut session,
            Command::Action(EntryAction::Delete(f.wiki)),
        ));
        assert_eq!(offered, Some(BinMove::In(BinItem::Entry(f.wiki))));
        flushed(&mut session);
        let events = run(&mut session, undo(offered));
        assert_eq!(
            bin_move(&events),
            Some(BinMove::Out {
                item: BinItem::Entry(f.wiki),
                to: f.work
            })
        );
        flushed(&mut session);
        let vault = reopened(&f.path);
        assert_eq!(vault.entry(f.wiki).unwrap().summary.group, f.work);
        assert!(!vault.is_in_recycle_bin(f.wiki).unwrap());
        // It is not in the bin any more: a second undo is refused.
        let events = run(&mut session, undo(offered));
        assert!(
            matches!(&events[..], [Event::EditFailed(m)] if m.contains("not in the recycle bin")),
            "{events:?}"
        );
    }

    #[test]
    fn a_deleted_group_can_be_undone_with_its_entries() {
        let dir = temp_dir("undo-group");
        let (mut session, _, f) = unlocked(&dir);
        let command = delete_in(&session, f.work, GroupDeleteWhy::ToBin);
        let offered = bin_move(&run(&mut session, command));
        assert_eq!(offered, Some(BinMove::In(BinItem::Group(f.work))));
        flushed(&mut session);
        let events = run(&mut session, undo(offered));
        assert_eq!(
            bin_move(&events),
            Some(BinMove::Out {
                item: BinItem::Group(f.work),
                to: f.root
            })
        );
        flushed(&mut session);
        let vault = reopened(&f.path);
        for (entry, group) in [(f.wiki, f.work), (f.mail, f.deep)] {
            assert_eq!(vault.entry(entry).unwrap().summary.group, group);
            assert!(!vault.is_in_recycle_bin(entry).unwrap());
        }
        let events = run(&mut session, undo(offered));
        assert!(
            matches!(&events[..], [Event::EditFailed(m)] if m.contains("not in the Recycle Bin")),
            "{events:?}"
        );
    }

    #[test]
    fn a_delete_for_good_offers_no_undo() {
        let dir = temp_dir("undo-for-good");
        let (mut session, _, f) = unlocked(&dir);
        run(&mut session, Command::Action(EntryAction::Delete(f.wiki)));
        let events = run(
            &mut session,
            Command::Action(EntryAction::DeleteForever {
                entry: f.wiki,
                why: ForeverWhy::InBin,
            }),
        );
        assert!(matches!(&events[..], [Event::Mutated { bin: None, .. }]));
        // Without a Recycle Bin, for an entry and for a group.
        session
            .open
            .as_mut()
            .unwrap()
            .vault
            .set_recycle_bin_enabled(false);
        let events = run(
            &mut session,
            Command::Action(EntryAction::DeleteForever {
                entry: f.mail,
                why: ForeverWhy::NoBin,
            }),
        );
        assert!(
            matches!(&events[..], [Event::Mutated { bin: None, .. }]),
            "{events:?}"
        );
        let command = delete_in(&session, f.work, GroupDeleteWhy::NoBin);
        let events = run(&mut session, command);
        assert!(
            matches!(&events[..], [Event::Mutated { bin: None, .. }]),
            "{events:?}"
        );
    }

    #[test]
    fn deleting_what_is_in_the_bin_or_emptying_it_offers_no_undo() {
        let dir = temp_dir("undo-bin");
        let (mut session, _, f) = unlocked(&dir);
        run(&mut session, Command::Action(EntryAction::Delete(f.wiki)));
        // In the bin already: nothing moves.
        let events = run(&mut session, Command::Action(EntryAction::Delete(f.wiki)));
        assert!(matches!(&events[..], [Event::ActionDone]), "{events:?}");
        let events = run(&mut session, Command::Action(EntryAction::EmptyBin));
        assert!(
            matches!(&events[..], [Event::Mutated { bin: None, .. }]),
            "{events:?}"
        );
    }

    #[test]
    fn entry_actions_move_to_the_bin_restore_and_delete_for_good() {
        let dir = temp_dir("actions");
        let (mut session, _, f) = unlocked(&dir);
        let events = run(&mut session, Command::Action(EntryAction::Delete(f.wiki)));
        assert!(
            matches!(&events[0], Event::Mutated { notice: Some(n), sidebar, .. } if n.contains("Recycle Bin") && sidebar.bin.unwrap().1 == 2)
        );
        flushed(&mut session);
        let events = run(&mut session, Command::Select(Some(f.wiki)));
        let Some(Event::Detail(Some(detail))) = events.into_iter().next() else {
            panic!("no detail");
        };
        assert!(detail.in_bin, "an entry in the bin says so");
        // Back to where it was.
        let events = run(&mut session, Command::Action(EntryAction::Restore(f.wiki)));
        assert!(
            matches!(&events[0], Event::Mutated { notice: Some(n), .. } if n.contains("Work")),
            "{events:?}"
        );
        flushed(&mut session);
        assert_eq!(
            reopened(&f.path).entry(f.wiki).unwrap().summary.group,
            f.work
        );
        // Deleted again, then for good; and the bin is emptied.
        run(&mut session, Command::Action(EntryAction::Delete(f.wiki)));
        run(
            &mut session,
            Command::Action(EntryAction::DeleteForever {
                entry: f.wiki,
                why: ForeverWhy::InBin,
            }),
        );
        flushed(&mut session);
        assert!(reopened(&f.path).entry(f.wiki).is_err());
        let events = run(&mut session, Command::Action(EntryAction::EmptyBin));
        assert!(
            matches!(&events[0], Event::Mutated { notice: Some(n), sidebar, .. } if n.contains("deleted for good") && sidebar.bin.unwrap().1 == 0),
            "{events:?}"
        );
        // An entry that is not in the bin is not restored.
        let events = run(&mut session, Command::Action(EntryAction::Restore(f.mail)));
        assert!(
            matches!(&events[0], Event::EditFailed(m) if m.contains("recycle bin")),
            "{events:?}"
        );
    }

    /// Make a folder one that cannot be written into (`on`), or writable again.
    #[cfg(unix)]
    fn read_only(dir: &Path, on: bool) {
        use std::os::unix::fs::PermissionsExt;
        let mode = if on { 0o555 } else { 0o755 };
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|e| panic!("cannot set {mode:o} on {}: {e}", dir.display()));
    }

    /// The same with an entry in the folder's ACL that denies Everyone (`*S-1-1-0`, its id in any
    /// language of the system) adding files and folders: Windows has no permission bits, and the
    /// read-only attribute of a folder does not stop writing into it. The entry is not inherited
    /// and does not deny deleting, so the test's folder can still be removed.
    #[cfg(windows)]
    fn read_only(dir: &Path, on: bool) {
        let change = if on {
            ["/deny", "*S-1-1-0:(WD,AD)"]
        } else {
            ["/remove:d", "*S-1-1-0"]
        };
        let output = std::process::Command::new("icacls")
            .arg(dir)
            .args(change)
            .output()
            .unwrap_or_else(|e| panic!("cannot run icacls: {e}"));
        assert!(
            output.status.success(),
            "icacls {change:?} on {}: {}",
            dir.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn a_save_that_fails_stays_failed_until_retry_and_is_not_tried_by_every_batch() {
        let dir = temp_dir("save-fail");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Renamed".into();
        read_only(&dir, true);
        // Running as root makes a read-only folder writable: nothing to prove then.
        if std::fs::File::create(dir.join("probe")).is_ok() {
            read_only(&dir, false);
            return;
        }
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = flushed(&mut session);
        let [SaveEvent::Saving, SaveEvent::Failed(failure)] = &saves(&events)[..] else {
            panic!("{events:?}");
        };
        assert_eq!(failure.kind, FailureKind::Other);
        assert!(!failure.message.is_empty());
        // The vault is still dirty and usable; later batches do not try again by themselves.
        assert!(session.open.as_ref().unwrap().vault.is_dirty());
        assert!(flushed(&mut session).is_empty());
        let events = run(&mut session, Command::Select(Some(f.wiki)));
        assert!(matches!(events[0], Event::Detail(Some(_))));
        // Retry while it still fails: the same failure again.
        let events = run(&mut session, Command::Retry);
        assert!(matches!(
            &saves(&events)[..],
            [SaveEvent::Saving, SaveEvent::Failed(_)]
        ));
        // The folder works again: Retry saves.
        read_only(&dir, false);
        let events = run(&mut session, Command::Retry);
        assert_eq!(saves(&events), [SaveEvent::Saving, SaveEvent::Saved]);
        assert_eq!(
            reopened(&f.path).entry(f.wiki).unwrap().summary.title,
            "Renamed"
        );
        // A retry with nothing left to save says it is saved.
        let events = run(&mut session, Command::Retry);
        assert!(matches!(&saves(&events)[..], [SaveEvent::Saved]));
    }

    /// The file is changed by another program: a second vault saves it.
    fn other_program_adds(path: &Path, title: &str) {
        let mut other = reopened(path);
        let root = other.groups().root.id;
        other.add_entry(root, NewEntry::new(title)).unwrap();
        other
            .save()
            .unwrap_or_else(|e| panic!("the other program cannot save: {e}"));
    }

    /// Another program changes the title of an entry and saves.
    fn other_program_renames(path: &Path, entry: EntryId, title: &str) {
        let mut other = reopened(path);
        other
            .update_entry(entry, vault::EntryChanges::new().with_title(title))
            .unwrap();
        other
            .save()
            .unwrap_or_else(|e| panic!("the other program cannot save: {e}"));
    }

    /// The times of the file have a resolution of a second: the next change is a later one.
    fn a_second_later() {
        std::thread::sleep(Duration::from_millis(1100));
    }

    fn history_titles(vault: &Vault, entry: EntryId) -> Vec<String> {
        vault
            .entry(entry)
            .unwrap()
            .history
            .into_iter()
            .map(|h| h.title)
            .collect()
    }

    fn merged(events: &[Event]) -> Vec<(&Sidebar, &MergeNotice)> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::Merged { sidebar, notice } => Some((sidebar, notice)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_save_merges_a_file_that_another_program_changed_and_says_what_it_brought() {
        let dir = temp_dir("changed-merge");
        let (mut session, _, f) = unlocked(&dir);
        other_program_adds(&f.path, "From elsewhere");
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = flushed(&mut session);
        // The save is not refused and nobody is asked: it merges, writes, and tells.
        assert_eq!(
            saves(&events),
            [SaveEvent::Saving, SaveEvent::Saved],
            "{events:?}"
        );
        let [(sidebar, notice)] = &merged(&events)[..] else {
            panic!("{events:?}");
        };
        assert_eq!(sidebar.all, 6, "the other program's entry is counted");
        assert_eq!(
            (notice.added, notice.updated, notice.conflicts()),
            (1, 0, 0)
        );
        assert_eq!(
            notice.toast().as_deref(),
            Some("Merged changes from another program: 1 entry added")
        );
        assert!(!notice.needs_banner());
        // What was told comes before the save is said to be done.
        assert!(matches!(events[1], Event::Merged { .. }), "{events:?}");
        // The file has both.
        let saved = reopened(&f.path);
        assert_eq!(saved.count(&vault::Filter::All), 6);
        assert_eq!(saved.entry(f.wiki).unwrap().summary.title, "Mine");
        assert!(!session.open.as_ref().unwrap().vault.is_dirty());
        // The next change merges nothing and says nothing of it.
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine again".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = flushed(&mut session);
        assert!(merged(&events).is_empty(), "{events:?}");
    }

    #[test]
    fn an_entry_changed_here_and_elsewhere_is_a_conflict_with_both_versions_kept() {
        let dir = temp_dir("changed-conflict");
        let (mut session, _, f) = unlocked(&dir);
        other_program_renames(&f.path, f.wiki, "Theirs");
        a_second_later();
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = flushed(&mut session);
        assert!(
            matches!(saves(&events).last(), Some(SaveEvent::Saved)),
            "{events:?}"
        );
        let [(_, notice)] = &merged(&events)[..] else {
            panic!("{events:?}");
        };
        assert_eq!(notice.conflicts(), 1);
        assert_eq!(notice.conflicts_listed, [f.wiki]);
        assert!(notice.needs_banner());
        assert_eq!(notice.toast(), None, "a conflict is a banner, not a toast");
        assert_eq!(
            notice.banner().as_deref(),
            Some(
                "1 entry was changed here and in another program. The newer version was kept; \
                 the other is in its history."
            )
        );
        // The newer (mine) is the entry; the other program's is in the history, in the file.
        let saved = reopened(&f.path);
        assert_eq!(saved.entry(f.wiki).unwrap().summary.title, "Mine");
        assert!(history_titles(&saved, f.wiki).contains(&"Theirs".to_owned()));
        assert!(!session.open.as_ref().unwrap().vault.is_dirty());
    }

    #[test]
    fn a_version_of_mine_that_lost_is_in_the_history_of_the_file_that_is_written() {
        let dir = temp_dir("changed-owed-save");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        a_second_later();
        // The other program's edit is the newer one, and is in the file before mine is written.
        other_program_renames(&f.path, f.wiki, "Theirs");
        let events = flushed(&mut session);
        let [(_, notice)] = &merged(&events)[..] else {
            panic!("{events:?}");
        };
        assert_eq!(notice.conflicts(), 1, "{events:?}");
        let open = session.open.as_ref().unwrap();
        assert!(!open.vault.is_dirty());
        assert!(!open.vault.has_versions_owed_to_the_file());
        let saved = reopened(&f.path);
        assert_eq!(saved.entry(f.wiki).unwrap().summary.title, "Theirs");
        assert!(
            history_titles(&saved, f.wiki).contains(&"Mine".to_owned()),
            "my version is in the file's history: {:?}",
            history_titles(&saved, f.wiki)
        );
    }

    /// A stale device that read the file before "Mine" was saved edits the entry later, and its
    /// file replaces the one on disk: what is on disk has no "Mine", and is newer than it.
    fn stale_device_replaces_the_file(stale: &mut Vault, entry: EntryId) {
        a_second_later();
        stale
            .update_entry(entry, vault::EntryChanges::new().with_title("Stale device"))
            .unwrap();
        stale
            .save_overwriting()
            .unwrap_or_else(|e| panic!("the stale device cannot save: {e}"));
    }

    #[test]
    fn a_merge_that_leaves_a_version_owed_to_the_file_is_saved_in_the_same_batch() {
        let dir = temp_dir("changed-owed-clean");
        let f = database(&dir);
        let mut stale = reopened(&f.path);
        other_program_renames(&f.path, f.wiki, "Mine");
        let (mut session, _) = session();
        run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        stale_device_replaces_the_file(&mut stale, f.wiki);
        let saved = reopened(&f.path);
        assert_eq!(saved.entry(f.wiki).unwrap().summary.title, "Stale device");
        assert!(!history_titles(&saved, f.wiki).contains(&"Mine".to_owned()));
        // Nothing is unsaved here: the file is looked at, merged, and saved, all in one batch.
        let probe = session.file_probe().unwrap();
        let mut events = run(
            &mut session,
            Command::FileChecked {
                path: f.path.clone(),
                state: probe.state(),
                seen: None,
            },
        );
        {
            let open = session.open.as_ref().unwrap();
            assert!(open.vault.has_versions_owed_to_the_file());
            assert!(open.vault.is_dirty());
        }
        events.extend(flushed(&mut session));
        assert!(
            matches!(
                &events[..],
                [Event::Merged { .. }, Event::FileState(FileState::Same), ..]
            ),
            "{events:?}"
        );
        assert_eq!(
            saves(&events),
            [SaveEvent::Saving, SaveEvent::Saved],
            "{events:?}"
        );
        let open = session.open.as_ref().unwrap();
        assert!(!open.vault.is_dirty());
        assert!(!open.vault.has_versions_owed_to_the_file());
        let saved = reopened(&f.path);
        assert_eq!(saved.entry(f.wiki).unwrap().summary.title, "Stale device");
        assert!(
            history_titles(&saved, f.wiki).contains(&"Mine".to_owned()),
            "{:?}",
            history_titles(&saved, f.wiki)
        );
    }

    #[test]
    fn the_thread_saves_what_a_merge_owes_without_being_asked() {
        let dir = temp_dir("changed-owed-thread");
        let f = database(&dir);
        let mut stale = reopened(&f.path);
        other_program_renames(&f.path, f.wiki, "Mine");
        let (tx, rx) = channel();
        let worker = spawn_with(
            move |event| {
                let _ = tx.send(event);
            },
            || Session::with_board(Box::new(FakeBoard::default())),
        );
        worker.send(Command::Unlock(request(&f.path, PASSWORD)));
        let next = |what: &str| rx.recv_timeout(Duration::from_secs(60)).expect(what);
        while !matches!(next("unlocked"), Event::List(_)) {}
        stale_device_replaces_the_file(&mut stale, f.wiki);
        // The worker looks at the file by itself: it merges, and saves, with nobody to answer.
        worker.send(Command::CheckFile);
        let mut seen = Vec::new();
        loop {
            let event = next("saved after the merge");
            let done = matches!(event, Event::Save(SaveEvent::Saved));
            seen.push(event);
            if done {
                break;
            }
        }
        let kinds: Vec<&str> = seen
            .iter()
            .map(|e| match e {
                Event::Merged { .. } => "merged",
                Event::FileState(FileState::Same) => "same",
                Event::Save(SaveEvent::Saving) => "saving",
                Event::Save(SaveEvent::Saved) => "saved",
                _ => "other",
            })
            .collect();
        assert_eq!(kinds, ["merged", "same", "saving", "saved"], "{seen:?}");
        assert!(worker.shutdown(Duration::from_secs(10)));
        assert!(history_titles(&reopened(&f.path), f.wiki).contains(&"Mine".to_owned()));
    }

    #[test]
    fn a_file_changed_while_nothing_is_unsaved_is_merged_and_quietly_told() {
        let dir = temp_dir("changed-clean");
        let (mut session, _, f) = unlocked(&dir);
        // The entry that is open is changed by the other program, and another one deleted.
        let events = run(&mut session, Command::Select(Some(f.wiki)));
        assert!(matches!(&events[0], Event::Detail(Some(d)) if d.title == "Wiki"));
        {
            let mut other = reopened(&f.path);
            let root = other.groups().root.id;
            other
                .add_entry(root, NewEntry::new("From elsewhere"))
                .unwrap();
            other
                .update_entry(
                    f.wiki,
                    vault::EntryChanges::new().with_title("Wiki, edited elsewhere"),
                )
                .unwrap();
            other.delete_entry_permanently(f.mail).unwrap();
            other.save().unwrap();
        }
        let probe = session.file_probe().unwrap();
        let events = run(
            &mut session,
            Command::FileChecked {
                path: f.path.clone(),
                state: probe.state(),
                seen: None,
            },
        );
        let [(sidebar, notice)] = &merged(&events)[..] else {
            panic!("{events:?}");
        };
        assert_eq!(sidebar.all, 5, "one came, one went");
        assert_eq!((notice.added, notice.updated, notice.deleted), (1, 1, 1));
        assert_eq!(notice.conflicts(), 0);
        assert_eq!(
            notice.toast().as_deref(),
            Some(
                "Merged changes from another program: 1 entry updated, 1 entry added, 1 entry deleted"
            )
        );
        // It is known now: the check says so, and nothing is unsaved or saved.
        assert!(
            matches!(events.last(), Some(Event::FileState(FileState::Same))),
            "{events:?}"
        );
        assert!(!session.open.as_ref().unwrap().vault.is_dirty());
        assert!(flushed(&mut session).is_empty());
        // The entry that was open is asked for again: changed, and the deleted one is gone.
        let events = run(&mut session, Command::Select(Some(f.wiki)));
        assert!(
            matches!(&events[0], Event::Detail(Some(d)) if d.title == "Wiki, edited elsewhere"),
            "{events:?}"
        );
        let events = run(&mut session, Command::Select(Some(f.mail)));
        assert!(matches!(&events[0], Event::Detail(None)), "{events:?}");
        // With something unsaved the save comes first, and it merges: no second merge here.
        other_program_adds(&f.path, "Another one");
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let probe = session.file_probe().unwrap();
        let events = run(
            &mut session,
            Command::FileChecked {
                path: f.path.clone(),
                state: probe.state(),
                seen: None,
            },
        );
        assert!(merged(&events).is_empty(), "{events:?}");
        let events = flushed(&mut session);
        assert_eq!(merged(&events).len(), 1, "{events:?}");
        assert_eq!(reopened(&f.path).count(&vault::Filter::All), 6);
    }

    #[test]
    fn a_file_that_cannot_be_merged_is_told_once_and_not_overwritten() {
        let dir = temp_dir("changed-garbage");
        let (mut session, _, f) = unlocked(&dir);
        std::fs::write(&f.path, b"somebody else wrote this").unwrap();
        let check = |session: &mut Session| {
            let probe = session.file_probe().unwrap();
            run(
                session,
                Command::FileChecked {
                    path: f.path.clone(),
                    state: probe.state(),
                    seen: None,
                },
            )
        };
        let events = check(&mut session);
        assert!(
            matches!(&events[..], [Event::Notice(m), Event::FileState(FileState::Changed)] if m.starts_with("Cannot merge")),
            "{events:?}"
        );
        // Not said again for the same file.
        let events = check(&mut session);
        assert!(
            matches!(&events[..], [Event::FileState(FileState::Changed)]),
            "{events:?}"
        );
        assert_eq!(std::fs::read(&f.path).unwrap(), b"somebody else wrote this");
    }

    #[test]
    fn a_save_that_finds_the_file_changed_again_is_tried_again_and_then_fails_plainly() {
        let dir = temp_dir("changed-again");
        let (mut session, _, f) = unlocked(&dir);
        let open = session.open.as_mut().unwrap();
        // The file changes under the first two saves (the vault says so), for real: another
        // program writes it each time, and not under the third, which merges all of it.
        other_program_adds(&f.path, "From elsewhere");
        open.vault
            .update_entry(f.wiki, vault::EntryChanges::new().with_title("Mine"))
            .unwrap();
        let mut calls = 0;
        let result = edit::save_with(&mut open.vault, 4, |vault| {
            calls += 1;
            if calls < 3 {
                other_program_adds(&f.path, &format!("Again {calls}"));
                Err(Error::FileChanged)
            } else {
                vault.save()
            }
        });
        assert_eq!(calls, 3);
        assert!(result.outcome.is_ok(), "{result:?}");
        assert_eq!(result.merged.as_ref().map(|n| n.added), Some(3));
        assert_eq!(reopened(&f.path).count(&vault::Filter::All), 8);
        // A file that never stops changing: a bounded number of tries, then an ordinary failure
        // (Retry), not a question and not an overwrite.
        open.vault
            .update_entry(f.wiki, vault::EntryChanges::new().with_title("Mine again"))
            .unwrap();
        let mut calls = 0;
        let result = edit::save_with(&mut open.vault, 4, |_| {
            calls += 1;
            Err(Error::FileChanged)
        });
        assert_eq!(calls, 4);
        let failure = result.outcome.unwrap_err();
        assert_eq!(failure.kind, FailureKind::Other);
        assert_eq!(
            failure.message,
            "The file keeps being changed by another program."
        );
        assert!(open.vault.is_dirty());
    }

    #[test]
    fn lock_and_quit_save_first_and_when_that_fails_the_vault_stays_open() {
        let dir = temp_dir("close");
        let dir2 = temp_dir("close-2");
        let dir3 = temp_dir("close-3");
        let dir4 = temp_dir("close-4");
        let dir5 = temp_dir("close-5");
        let (mut session, _, _f) = unlocked(&dir);
        // Nothing unsaved: it closes at once.
        let events = run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Lock)),
        );
        assert!(
            matches!(
                &events[..],
                [
                    Event::Locked,
                    Event::Closed(Origin {
                        intent: Intent::Lock,
                        ..
                    }),
                    ..
                ]
            ),
            "{events:?}"
        );
        assert!(!session.is_open());
        // Unsaved and the save works: saved, then closed.
        let (mut session, _, f2) = unlocked(&dir2);
        let mut submit = same_as(&session, f2.wiki);
        submit.title = "Saved on lock".into();
        save_entry(&mut session, FormTarget::Edit(f2.wiki), submit);
        let events = run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Quit)),
        );
        assert!(matches!(saves(&events).last(), Some(SaveEvent::Saved)));
        assert!(matches!(
            events.last(),
            Some(Event::Closed(Origin {
                intent: Intent::Quit,
                ..
            }))
        ));
        assert!(!session.is_open());
        assert_eq!(
            reopened(&f2.path).entry(f2.wiki).unwrap().summary.title,
            "Saved on lock"
        );
        // Unsaved and the save fails: not closed, the person is told.
        let (mut session, _, f3) = unlocked(&dir3);
        let mut submit = same_as(&session, f3.wiki);
        submit.title = "Not saved".into();
        save_entry(&mut session, FormTarget::Edit(f3.wiki), submit);
        read_only(&dir3, true);
        if std::fs::File::create(dir3.join("probe")).is_ok() {
            read_only(&dir3, false);
            return;
        }
        let events = run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Lock)),
        );
        assert!(
            matches!(events.last(), Some(Event::CloseBlocked { origin: Origin { intent: Intent::Lock, .. }, failure }) if failure.kind == FailureKind::Other),
            "{events:?}"
        );
        assert!(
            session.is_open(),
            "the vault is still there, with its changes"
        );
        assert!(session.open.as_ref().unwrap().vault.is_dirty());
        // Fixed: closing now saves and closes.
        read_only(&dir3, false);
        let events = run(&mut session, Command::Retry);
        assert!(matches!(saves(&events).last(), Some(SaveEvent::Saved)));
        let events = run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Lock)),
        );
        assert!(matches!(
            events.last(),
            Some(Event::Closed(Origin {
                intent: Intent::Lock,
                ..
            }))
        ));
        // A file changed by another program does not block it: it is merged, saved, and the
        // vault locks; the file has both.
        let (mut session, _, f4) = unlocked(&dir4);
        other_program_adds(&f4.path, "Elsewhere");
        let mut submit = same_as(&session, f4.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f4.wiki), submit);
        let events = run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Lock)),
        );
        assert_eq!(merged(&events).len(), 1, "{events:?}");
        assert!(
            matches!(saves(&events).last(), Some(SaveEvent::Saved)),
            "{events:?}"
        );
        assert!(
            matches!(
                &events[events.len() - 2..],
                [
                    Event::Locked,
                    Event::Closed(Origin {
                        intent: Intent::Lock,
                        ..
                    })
                ]
            ),
            "{events:?}"
        );
        assert!(!session.is_open());
        let saved = reopened(&f4.path);
        assert_eq!(saved.entry(f4.wiki).unwrap().summary.title, "Mine");
        assert_eq!(saved.count(&vault::Filter::All), 6);
        // "Discard and lock": the plain lock drops what is unsaved.
        let (mut session, _, f5) = unlocked(&dir5);
        let mut submit = same_as(&session, f5.wiki);
        submit.title = "Dropped".into();
        save_entry(&mut session, FormTarget::Edit(f5.wiki), submit);
        run(&mut session, Command::Lock);
        assert!(!session.is_open());
        assert_eq!(
            reopened(&f5.path).entry(f5.wiki).unwrap().summary.title,
            "Wiki"
        );
    }

    // ---- Cmd+L (`Close(Lock)`) saves or stays open; the automatic lock (`AutoLock`) always locks ----

    #[test]
    fn a_manual_lock_saves_what_is_unsaved_then_locks_and_clears_our_text_off_the_clipboard() {
        let dir = temp_dir("auto-lock-saves");
        let (mut session, board, f) = unlocked(&dir);
        run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        assert!(board.0.borrow().text.is_some());
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Changed before the idle lock".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        // Nothing has been written yet: the lock is what writes it.
        assert_ne!(
            reopened(&f.path).entry(f.wiki).unwrap().summary.title,
            "Changed before the idle lock"
        );
        let events = run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Lock)),
        );
        assert!(
            matches!(
                &events[..],
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Saved),
                    Event::Locked,
                    Event::Closed(Origin {
                        intent: Intent::Lock,
                        ..
                    }),
                    Event::ClipboardCleared(Cleared::Yes),
                ]
            ),
            "{events:?}"
        );
        assert!(!session.is_open());
        assert_eq!(
            reopened(&f.path).entry(f.wiki).unwrap().summary.title,
            "Changed before the idle lock"
        );
        assert_eq!(board.0.borrow().text, None);
    }

    #[test]
    fn a_manual_lock_over_a_file_with_another_master_key_keeps_the_vault_and_overwrites_nothing() {
        let dir = temp_dir("lock-key-changed");
        let (mut session, board, f) = unlocked(&dir);
        run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        other_program_changes_the_key(&f.path);
        let theirs = std::fs::read(&f.path).unwrap();
        let folder = || {
            let mut names: Vec<_> = std::fs::read_dir(&*dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };
        let before = folder();
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Lock)),
        );
        assert!(
            matches!(
                &events[..],
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Failed(_)),
                    Event::CloseBlocked { origin: Origin { intent: Intent::Lock, .. }, failure },
                ] if failure.kind == FailureKind::KeyChanged
            ),
            "{events:?}"
        );
        // The vault is still there with its change, the file is the other program's, byte for
        // byte, and nothing else was left in the folder (no temporary file).
        assert!(session.is_open());
        assert!(session.open.as_ref().unwrap().vault.is_dirty());
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
        assert_eq!(
            folder(),
            before,
            "no temporary file or other copy was added"
        );
        // A lock that could not happen does not leave the secrets on the clipboard: the shell
        // asks for that apart, and nothing else changes.
        assert!(board.0.borrow().text.is_some());
        let events = run(&mut session, Command::ClearClipboard);
        assert!(
            matches!(&events[..], [Event::ClipboardCleared(Cleared::Yes)]),
            "{events:?}"
        );
        assert_eq!(board.0.borrow().text, None);
        assert!(session.is_open() && session.open.as_ref().unwrap().vault.is_dirty());
        // Asked again with nothing of ours on it: silence.
        assert!(run(&mut session, Command::ClearClipboard).is_empty());
        // Tried again later, the same answer: still nothing is overwritten.
        let events = run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Lock)),
        );
        assert!(matches!(events.last(), Some(Event::CloseBlocked { .. })));
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
        assert_eq!(folder(), before);
    }

    fn run_auto_lock(session: &mut Session) -> Vec<Event> {
        let mut events = Vec::new();
        session.auto_lock_with(None, &mut |event| events.push(event));
        events
    }

    #[test]
    fn an_automatic_lock_merges_a_file_another_program_changed_and_keeps_no_copy() {
        let dir = temp_dir("auto-lock-merges");
        let app = temp_dir("auto-lock-merges-app");
        let (mut session, board, f) = unlocked_with(&dir, &app);
        run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        other_program_adds(&f.path, "Elsewhere");
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine, unsaved".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = run_auto_lock(&mut session);
        // A save like any other: it merges, writes, and the vault is dropped. No copy.
        assert!(
            matches!(
                &events[..],
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Merged { .. },
                    Event::Save(SaveEvent::Saved),
                    Event::Locked,
                    Event::Closed(Origin {
                        intent: Intent::Lock,
                        ..
                    }),
                    Event::ClipboardCleared(Cleared::Yes),
                ]
            ),
            "{events:?}"
        );
        assert!(!session.is_open(), "the vault is dropped");
        assert_eq!(board.0.borrow().text, None);
        let saved = reopened(&f.path);
        assert_eq!(saved.entry(f.wiki).unwrap().summary.title, "Mine, unsaved");
        assert!(
            saved
                .entries(vault::Filter::All)
                .iter()
                .any(|e| e.title == "Elsewhere"),
            "the other program's entry is kept"
        );
        assert!(recovered_copies(&dir).is_empty(), "no copy was needed");
        assert!(waiting_copies(&app).is_empty());
    }

    #[test]
    fn a_conflict_merged_by_an_automatic_lock_is_told_without_titles_and_loses_nothing() {
        let dir = temp_dir("auto-lock-conflict");
        let (mut session, _, f) = unlocked(&dir);
        a_second_later();
        other_program_renames(&f.path, f.wiki, "Theirs");
        a_second_later();
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = run_auto_lock(&mut session);
        assert!(
            matches!(
                events.last(),
                Some(Event::ClipboardCleared(_))
                    | Some(Event::Closed(Origin {
                        intent: Intent::Lock,
                        ..
                    }))
            ),
            "{events:?}"
        );
        assert!(!session.is_open());
        let notices = merged(&events);
        assert_eq!(notices.len(), 1, "{events:?}");
        assert_eq!(notices[0].1.conflicts(), 1);
        // The words for the unlock screen name no entry.
        let line = notices[0].1.lock_note().expect("a conflict is told");
        assert!(line.starts_with("Changes from another program were merged before locking;"));
        assert!(!line.contains("Mine") && !line.contains("Theirs"), "{line}");
        // The newer version is the entry; the other is in its history.
        let saved = reopened(&f.path);
        let entry = saved.entry(f.wiki).unwrap();
        assert_eq!(entry.summary.title, "Mine");
        assert!(history_titles(&saved, f.wiki).contains(&"Theirs".to_string()));
        assert!(recovered_copies(&dir).is_empty());
    }

    #[test]
    fn an_automatic_lock_over_a_file_with_another_master_key_keeps_nothing_and_the_file_alone() {
        let dir = temp_dir("auto-lock-key");
        let app = temp_dir("auto-lock-key-app");
        let (mut session, board, f) = unlocked_with(&dir, &app);
        run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        other_program_changes_the_key(&f.path);
        let theirs = std::fs::read(&f.path).unwrap();
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine, unsaved".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = run_auto_lock(&mut session);
        // What the unlock screen's note says of it is what the lock itself reports.
        assert!(
            matches!(
                &events[..],
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Failed(failure)),
                    Event::AutoLockKeyChanged {
                        owed_only: false,
                        ..
                    },
                    Event::Locked,
                    Event::Closed(Origin {
                        intent: Intent::Lock,
                        ..
                    }),
                    Event::ClipboardCleared(Cleared::Yes),
                ] if failure.kind == FailureKind::KeyChanged
            ),
            "{events:?}"
        );
        assert!(!session.is_open(), "the vault is dropped");
        assert_eq!(board.0.borrow().text, None);
        // The other program's file is as they left it; no copy is kept anywhere.
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
        assert!(recovered_copies(&dir).is_empty());
        assert!(waiting_copies(&app).is_empty());
    }

    /// What a lock that keeps nothing of a form says: it is lost, and no draft, nothing
    /// applied, is said.
    fn assert_form_lost(events: &[Event]) {
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::AutoLockFormLost(_))),
            "{events:?}"
        );
        assert!(
            !events.iter().any(|e| matches!(e, Event::AutoLockForm(..))),
            "{events:?}"
        );
        assert!(
            events.iter().any(|e| matches!(e, Event::Closed(_))),
            "the lock always happens: {events:?}"
        );
    }

    /// The window is told that the form was taken before the save (so that it lets go of it at
    /// once), and that it is lost after all once the save finds the changed key.
    fn assert_form_taken_then_lost(events: &[Event]) {
        let at = |wanted: fn(&Event) -> bool| {
            events
                .iter()
                .position(wanted)
                .unwrap_or_else(|| panic!("{events:?}"))
        };
        let taken = at(|e| matches!(e, Event::AutoLockForm(..)));
        let saving = at(|e| matches!(e, Event::Save(SaveEvent::Saving)));
        let failed = at(|e| matches!(e, Event::Save(SaveEvent::Failed(_))));
        let lost = at(|e| matches!(e, Event::AutoLockFormLost(_)));
        let dropped = at(|e| {
            matches!(
                e,
                Event::AutoLockKeyChanged {
                    owed_only: false,
                    ..
                }
            )
        });
        let closed = at(|e| matches!(e, Event::Closed(_)));
        assert!(
            taken < saving && failed < lost && lost < closed && dropped < closed,
            "{events:?}"
        );
    }

    #[test]
    fn a_form_applied_by_a_lock_over_a_changed_master_key_is_reported_as_lost() {
        let dir = temp_dir("auto-lock-key-form");
        let app = temp_dir("auto-lock-key-form-app");
        let (mut session, _, f) = unlocked_with(&dir, &app);
        other_program_changes_the_key(&f.path);
        let theirs = std::fs::read(&f.path).unwrap();
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Typed".into();
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        assert_form_taken_then_lost(&events);
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::AutoLockForm(_, None))),
            "{events:?}"
        );
        assert!(!session.is_open());
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
        assert!(waiting_copies(&app).is_empty());
    }

    #[test]
    fn a_draft_made_by_a_lock_over_a_changed_master_key_is_reported_as_lost() {
        let dir = temp_dir("auto-lock-key-draft");
        let app = temp_dir("auto-lock-key-draft-app");
        let (mut session, _, f) = unlocked_with(&dir, &app);
        let mut submit = same_as(&session, f.wiki);
        other_program_renames(&f.path, f.wiki, "Theirs");
        file_checked(&mut session, &f.path);
        other_program_changes_the_key(&f.path);
        let theirs = std::fs::read(&f.path).unwrap();
        submit.title = "Typed".into();
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        assert_form_taken_then_lost(&events);
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::AutoLockForm(_, Some(_)))),
            "{events:?}"
        );
        assert!(!session.is_open());
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
        assert!(waiting_copies(&app).is_empty());
    }

    #[test]
    fn a_lock_made_for_the_changed_key_does_not_apply_the_form() {
        let dir = temp_dir("key-lock-form");
        let app = temp_dir("key-lock-form-app");
        let (mut session, _, f) = unlocked_with(&dir, &app);
        other_program_changes_the_key(&f.path);
        let theirs = std::fs::read(&f.path).unwrap();
        file_checked(&mut session, &f.path);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Typed".into();
        let mut events = Vec::new();
        session.auto_lock(
            Origin::automatic(1, crate::autolock::Reason::KeyChanged),
            LockForm::Form(Box::new(AutoForm {
                target: FormTarget::Edit(f.wiki),
                submit,
                after_save: None,
            })),
            &mut |event| events.push(event),
        );
        assert_form_lost(&events);
        // Nothing became unsaved, so no save: the note says nothing of a change that was not
        // saved.
        assert!(saves(&events).is_empty(), "{events:?}");
        assert!(!session.is_open());
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
        assert!(waiting_copies(&app).is_empty());
    }

    fn told_dropped(events: &[Event]) -> Vec<bool> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::AutoLockKeyChanged { owed_only, .. } => Some(*owed_only),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_lock_over_a_clean_vault_after_a_save_as_that_failed_on_the_key_reports_nothing_dropped() {
        let dir = temp_dir("key-clean-save-as");
        let (mut session, _, f) = unlocked(&dir);
        other_program_changes_the_key(&f.path);
        // "Save As…" onto the same file is the ordinary save: it fails, with nothing unsaved.
        let events = run(
            &mut session,
            Command::SaveAs {
                path: f.path.clone(),
            },
        );
        assert!(
            matches!(
                saves(&events).last(),
                Some(SaveEvent::Failed(failure)) if failure.kind == FailureKind::KeyChanged
            ),
            "{events:?}"
        );
        assert!(!session.has_unsaved());
        let events = run_auto_lock(&mut session);
        assert!(saves(&events).is_empty(), "{events:?}");
        assert!(told_dropped(&events).is_empty(), "{events:?}");
        assert!(!session.is_open());
    }

    #[test]
    fn a_lock_that_drops_only_owed_versions_over_a_changed_key_reports_them_as_owed() {
        let dir = temp_dir("owed-key-lock");
        let app = temp_dir("owed-key-lock-app");
        let f = database(&dir);
        let mut stale = reopened(&f.path);
        other_program_renames(&f.path, f.wiki, "Mine");
        let board = FakeBoard::default();
        let mut session = Session::with_own_folder(Box::new(board), Some(app.to_path_buf()));
        run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        stale_device_replaces_the_file(&mut stale, f.wiki);
        file_checked(&mut session, &f.path);
        assert!(
            session
                .open
                .as_ref()
                .unwrap()
                .vault
                .has_versions_owed_to_the_file()
        );
        other_program_changes_the_key(&f.path);
        let theirs = std::fs::read(&f.path).unwrap();
        let events = run_auto_lock(&mut session);
        assert_eq!(told_dropped(&events), [true], "{events:?}");
        assert!(!session.is_open());
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
        assert!(waiting_copies(&app).is_empty());
    }

    #[test]
    fn a_lock_over_a_changed_key_locks_when_keedex_cannot_keep_copies() {
        let dir = temp_dir("key-lock-no-folder");
        let spare = temp_dir("key-lock-no-folder-app");
        // The folder of the copies cannot be made: there is a file of that name.
        std::fs::write(spare.join("unsaved"), b"").unwrap();
        let (mut session, _, f) = unlocked_with(&dir, &spare);
        other_program_changes_the_key(&f.path);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = run_auto_lock(&mut session);
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::CloseBlocked { .. })),
            "{events:?}"
        );
        assert_eq!(told_dropped(&events), [false], "{events:?}");
        assert!(!session.is_open());
    }

    #[test]
    fn save_as_does_not_tell_of_the_old_files_key_unless_it_stays_there() {
        let dir = temp_dir("key-save-as");
        let other = temp_dir("key-save-as-other");
        let (mut session, _, f) = unlocked(&dir);
        other_program_changes_the_key(&f.path);
        read_only(&other, true);
        if std::fs::File::create(other.join(".probe")).is_ok() {
            read_only(&other, false);
            return;
        }
        let told = |events: &[Event]| events.iter().any(|e| matches!(e, Event::DiskKeyChanged));
        // It fails: the database stays in the old file, and the next look tells of the key.
        let events = run(
            &mut session,
            Command::SaveAs {
                path: other.join("new.kdbx"),
            },
        );
        read_only(&other, false);
        assert!(!told(&events), "{events:?}");
        let events = file_checked(&mut session, &f.path);
        assert!(told(&events), "{events:?}");
        // It works: nothing is said of the old file's key but that it was left behind.
        let events = run(
            &mut session,
            Command::SaveAs {
                path: other.join("new.kdbx"),
            },
        );
        assert!(
            events.iter().any(|e| matches!(e, Event::SavedAs { .. })),
            "{events:?}"
        );
        assert!(!told(&events), "{events:?}");
    }

    #[test]
    fn a_try_again_that_wrote_nothing_has_the_changed_key_told_again() {
        let dir = temp_dir("key-retry-clean");
        let (mut session, _, f) = unlocked(&dir);
        other_program_changes_the_key(&f.path);
        file_checked(&mut session, &f.path);
        run(
            &mut session,
            Command::SaveAs {
                path: f.path.clone(),
            },
        );
        run(&mut session, Command::Retry);
        let events = file_checked(&mut session, &f.path);
        assert!(
            events.iter().any(|e| matches!(e, Event::DiskKeyChanged)),
            "{events:?}"
        );
    }

    #[test]
    fn a_draft_is_still_told_when_the_save_fails_for_another_reason() {
        let dir = temp_dir("auto-lock-waits-draft");
        let app = temp_dir("auto-lock-waits-draft-app");
        let (mut session, _, f) = unlocked_with(&dir, &app);
        let mut submit = same_as(&session, f.wiki);
        other_program_renames(&f.path, f.wiki, "Theirs");
        file_checked(&mut session, &f.path);
        submit.title = "Typed".into();
        read_only(&dir, true);
        if std::fs::File::create(dir.join(".probe")).is_ok() {
            read_only(&dir, false);
            return;
        }
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        read_only(&dir, false);
        made_draft(&events);
        assert!(!session.is_open());
        assert_eq!(waiting_copies(&app).len(), 1);
    }

    #[test]
    fn an_automatic_lock_whose_save_fails_is_silent_and_the_next_unlock_has_the_changes() {
        let dir = temp_dir("auto-lock-waits");
        let app = temp_dir("auto-lock-waits-app");
        let (mut session, _, f) = unlocked_with(&dir, &app);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Waited".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        read_only(&dir, true);
        if std::fs::File::create(dir.join(".probe")).is_ok() {
            // Running as a user for whom a read-only folder is no obstacle.
            read_only(&dir, false);
            return;
        }
        let events = run_auto_lock(&mut session);
        read_only(&dir, false);
        assert!(
            matches!(
                &events[..],
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Failed(_)),
                    Event::Locked,
                    Event::Closed(_),
                    ..
                ]
            ),
            "{events:?}"
        );
        assert!(!session.is_open());
        assert_eq!(waiting_copies(&app).len(), 1);

        let mut events = run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        events.extend(flushed(&mut session));
        assert!(
            matches!(events.first(), Some(Event::Unlocked(_))),
            "{events:?}"
        );
        assert!(merged(&events).is_empty(), "nothing is said: {events:?}");
        assert!(!session.has_unsaved());
        assert_eq!(
            reopened(&f.path).entry(f.wiki).unwrap().summary.title,
            "Waited"
        );
        assert!(waiting_copies(&app).is_empty(), "the copy is gone");
    }

    #[test]
    fn a_silent_save_after_taking_copies_still_tells_what_it_merged() {
        let dir = temp_dir("waiting-merged");
        let app = temp_dir("waiting-merged-app");
        let (mut session, _, f) = unlocked_with(&dir, &app);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Waited".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let theirs = std::fs::read(&f.path).unwrap();
        read_only(&dir, true);
        if std::fs::File::create(dir.join(".probe")).is_ok() {
            read_only(&dir, false);
            return;
        }
        run_auto_lock(&mut session);
        read_only(&dir, false);
        let copies = waiting_copies(&app);
        assert_eq!(copies.len(), 1, "{copies:?}");
        assert_ne!(std::fs::read(&copies[0]).unwrap(), theirs);
        // The file gets what the copy holds, so that the copy brings nothing.
        std::fs::copy(&copies[0], &f.path).unwrap();

        run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        assert!(!session.open.as_ref().unwrap().vault.is_dirty());
        // A file that is written while the save waits for the lock: the stamp still says that
        // nothing changed.
        other_program_adds(&f.path, "Elsewhere");
        session.open.as_mut().unwrap().stamp = stamp_of(&f.path);
        let events = flushed(&mut session);
        assert_eq!(merged(&events).len(), 1, "{events:?}");
        assert_eq!(saves(&events), [SaveEvent::Saved], "{events:?}");
        assert!(waiting_copies(&app).is_empty());
    }

    #[test]
    fn an_automatic_lock_with_nothing_unsaved_is_just_a_lock() {
        let dir = temp_dir("auto-lock-clean");
        let (mut session, _, f) = unlocked(&dir);
        let events = run_auto_lock(&mut session);
        assert!(
            matches!(
                &events[..],
                [
                    Event::Locked,
                    Event::Closed(Origin {
                        intent: Intent::Lock,
                        ..
                    }),
                    Event::ClipboardCleared(_)
                ] | [
                    Event::Locked,
                    Event::Closed(Origin {
                        intent: Intent::Lock,
                        ..
                    })
                ]
            ),
            "{events:?}"
        );
        assert!(!session.is_open());
        let _ = f;
    }

    #[test]
    fn an_automatic_lock_that_cannot_even_keep_a_copy_leaves_the_vault_open() {
        let dir = temp_dir("auto-lock-nocopy");
        let spare = temp_dir("auto-lock-nocopy-app");
        // Keedex's own folder cannot be made: there is a file of that name.
        let app = spare.join("own");
        std::fs::write(&app, b"").unwrap();
        let (mut session, _, f) = unlocked_with(&dir, &app);
        let before = std::fs::read(&f.path).unwrap();
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Cannot be kept".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        read_only(&dir, true);
        if std::fs::File::create(dir.join(".probe")).is_ok() {
            // Running as a user for whom a read-only folder is no obstacle.
            read_only(&dir, false);
            return;
        }
        let events = run_auto_lock(&mut session);
        read_only(&dir, false);
        assert!(
            matches!(
                &events[..],
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Failed(_)),
                    Event::CloseBlocked {
                        origin: Origin {
                            intent: Intent::Lock,
                            ..
                        },
                        ..
                    },
                ]
            ),
            "{events:?}"
        );
        assert!(session.is_open() && session.open.as_ref().unwrap().vault.is_dirty());
        assert_eq!(
            std::fs::read(&f.path).unwrap(),
            before,
            "nothing overwritten"
        );
        assert!(recovered_copies(&dir).is_empty());
    }

    // ---- a form that the automatic lock takes along: applied, or kept as a draft -------------------

    fn auto_lock_with_form(
        session: &mut Session,
        target: FormTarget,
        submit: Submit,
    ) -> Vec<Event> {
        let mut events = Vec::new();
        session.auto_lock_with(
            Some(Box::new(AutoForm {
                target,
                submit,
                after_save: None,
            })),
            &mut |event| events.push(event),
        );
        events
    }

    /// The draft that the events say was made; the lock must have happened.
    fn made_draft(events: &[Event]) -> Draft {
        assert!(
            events.iter().any(|e| matches!(
                e,
                Event::Closed(Origin {
                    intent: Intent::Lock,
                    ..
                })
            )),
            "the lock always happens: {events:?}"
        );
        events
            .iter()
            .find_map(|e| match e {
                Event::AutoLockForm(_, Some(draft)) => Some(draft.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no draft was made: {events:?}"))
    }

    /// The entry titled `title` in the file, with all it holds.
    fn in_file(path: &Path, title: &str) -> (Vault, EntryId) {
        let file = reopened(path);
        let id = file
            .entries(vault::Filter::All)
            .into_iter()
            .find(|e| e.title == title)
            .unwrap_or_else(|| panic!("no entry titled {title:?} in the file"))
            .id;
        (file, id)
    }

    fn text_of(file: &Vault, id: EntryId, field: FieldRef) -> String {
        file.reveal(id, &field)
            .map(|s| s.expose().to_owned())
            .unwrap_or_default()
    }

    fn custom_names(file: &Vault, id: EntryId) -> Vec<(String, bool)> {
        file.entry(id)
            .unwrap()
            .fields
            .into_iter()
            .filter(|f| !f.is_one_time_password())
            .map(|f| (f.name, f.protected))
            .collect()
    }

    #[test]
    fn a_form_that_can_be_applied_is_applied_and_makes_no_draft() {
        let dir = temp_dir("draft-none");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.notes = "edited at the lock".into();
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        assert!(
            matches!(events[0], Event::AutoLockForm(_, None)),
            "{events:?}"
        );
        assert!(events.iter().any(|e| matches!(
            e,
            Event::Closed(Origin {
                intent: Intent::Lock,
                ..
            })
        )));
        let saved = reopened(&f.path);
        assert_eq!(
            text_of(&saved, f.wiki, FieldRef::Notes),
            "edited at the lock"
        );
        assert!(
            !saved
                .entries(vault::Filter::All)
                .iter()
                .any(|e| e.title.contains("(unsaved draft)"))
        );
    }

    #[test]
    fn an_entry_another_program_changed_is_not_touched_and_what_was_typed_is_a_draft() {
        let dir = temp_dir("draft-changed");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        other_program_renames(&f.path, f.wiki, "Theirs");
        file_checked(&mut session, &f.path);
        submit.title = "Wiki, typed".into();
        submit.notes = "typed while it changed".into();
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        let draft = made_draft(&events);
        assert_eq!(draft.reason, DraftReason::Changed);
        assert_eq!(draft.skipped_attachments, 0);
        let (file, id) = in_file(&f.path, "Wiki, typed (unsaved draft)");
        assert_eq!(id, draft.entry);
        // The entry the form was for is the other program's, untouched.
        assert_eq!(text_of(&file, f.wiki, FieldRef::Title), "Theirs");
        assert_eq!(
            text_of(&file, f.wiki, FieldRef::Notes),
            "line one\nline two"
        );
        // The draft is a complete entry: typed texts, the entry's password (the form did not touch
        // it), its custom fields (the protected one was not loaded in the form), its group.
        assert_eq!(
            text_of(&file, id, FieldRef::Notes),
            "typed while it changed"
        );
        assert_eq!(text_of(&file, id, FieldRef::UserName), "ann");
        assert_eq!(
            text_of(&file, id, FieldRef::Password),
            "hunter2-very-secret"
        );
        assert_eq!(
            custom_names(&file, id),
            [("Pin".to_owned(), false), ("Recovery".to_owned(), true)]
        );
        assert_eq!(
            text_of(&file, id, FieldRef::Custom("Recovery".into())),
            "r-e-c-o-v"
        );
        assert_eq!(file.entry(id).unwrap().summary.group, f.work);
        assert!(!session.is_open());
    }

    #[test]
    fn a_typed_password_is_the_drafts_and_the_entrys_stays_with_the_entry() {
        let dir = temp_dir("draft-password");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        other_program_renames(&f.path, f.wiki, "Theirs");
        file_checked(&mut session, &f.path);
        submit.password = Some(secret("typed-new-password"));
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        let draft = made_draft(&events);
        let file = reopened(&f.path);
        assert_eq!(
            text_of(&file, draft.entry, FieldRef::Password),
            "typed-new-password"
        );
        assert_eq!(
            text_of(&file, f.wiki, FieldRef::Password),
            "hunter2-very-secret"
        );
    }

    #[test]
    fn an_entry_another_program_binned_or_deleted_is_not_brought_back_and_is_kept_as_a_draft() {
        // Binned: the entry is still there (in the bin) and gives what the form did not touch.
        let dir = temp_dir("draft-binned");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.mail);
        let mut other = reopened(&f.path);
        other.delete_entry(f.mail).unwrap();
        other.save().unwrap();
        file_checked(&mut session, &f.path);
        submit.notes = "typed".into();
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.mail), submit);
        let draft = made_draft(&events);
        assert_eq!(draft.reason, DraftReason::Binned);
        let file = reopened(&f.path);
        assert!(file.is_in_recycle_bin(f.mail).unwrap());
        assert!(!file.is_in_recycle_bin(draft.entry).unwrap());
        assert_eq!(text_of(&file, draft.entry, FieldRef::Notes), "typed");
        assert_eq!(
            text_of(&file, draft.entry, FieldRef::Title),
            "Mail (unsaved draft)"
        );
        assert_eq!(file.entry(draft.entry).unwrap().summary.group, f.deep);
        // The code the form left alone comes from the entry.
        assert!(file.entry(draft.entry).unwrap().summary.has_totp);

        // Deleted: nothing of the entry is left to take; the typed texts are all there is.
        let dir = temp_dir("draft-deleted");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.mail);
        let mut other = reopened(&f.path);
        other.delete_entry_permanently(f.mail).unwrap();
        other.save().unwrap();
        file_checked(&mut session, &f.path);
        submit.notes = "typed".into();
        submit.username = "typed-user".into();
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.mail), submit);
        let draft = made_draft(&events);
        assert_eq!(draft.reason, DraftReason::Deleted);
        let file = reopened(&f.path);
        assert!(file.entry(f.mail).is_err());
        assert_eq!(
            text_of(&file, draft.entry, FieldRef::UserName),
            "typed-user"
        );
        assert_eq!(text_of(&file, draft.entry, FieldRef::Notes), "typed");
        assert_eq!(text_of(&file, draft.entry, FieldRef::Password), "");
        assert_eq!(file.entry(draft.entry).unwrap().summary.group, f.deep);
    }

    #[test]
    fn a_form_asking_about_a_changed_entry_is_never_applied_over_it() {
        // The window sends a revision nobody has when the form is still asking its question.
        let dir = temp_dir("draft-asking");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.revision = Some(u64::MAX);
        submit.notes = "typed".into();
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        let draft = made_draft(&events);
        assert!(matches!(draft.reason, DraftReason::Changed), "{draft:?}");
        let file = reopened(&f.path);
        assert_eq!(
            text_of(&file, f.wiki, FieldRef::Notes),
            "line one\nline two"
        );
    }

    #[test]
    fn texts_with_characters_that_cannot_be_stored_are_made_storable_and_the_entry_is_untouched() {
        let dir = temp_dir("draft-unstorable");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Ti\u{1}tle".into();
        submit.username = "us\u{2}er".into();
        submit.url = "https://ex\u{3}ample.org".into();
        submit.notes = "no\u{FFFE}tes\nsecond line".into();
        submit.tags = vec!["ta\u{1}g".into(), "Tag".into(), "".into()];
        submit.password = Some(secret("pa\u{1}ss"));
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        let draft = made_draft(&events);
        let DraftReason::Adjusted(spots) = &draft.reason else {
            panic!("{draft:?}");
        };
        assert_eq!(
            spots,
            &[
                DraftSpot::Title,
                DraftSpot::UserName,
                DraftSpot::Url,
                DraftSpot::Notes,
                DraftSpot::Tags,
                DraftSpot::Password
            ]
        );
        let file = reopened(&f.path);
        let id = draft.entry;
        assert_eq!(text_of(&file, id, FieldRef::Title), "Title (unsaved draft)");
        assert_eq!(text_of(&file, id, FieldRef::UserName), "user");
        assert_eq!(text_of(&file, id, FieldRef::Url), "https://example.org");
        assert_eq!(text_of(&file, id, FieldRef::Notes), "notes\nsecond line");
        assert_eq!(text_of(&file, id, FieldRef::Password), "pass");
        // The two tags are the same once the character is gone: one remains.
        assert_eq!(file.entry(id).unwrap().summary.tags, ["tag"]);
        assert_eq!(text_of(&file, f.wiki, FieldRef::Title), "Wiki");
    }

    #[test]
    fn the_title_is_the_typed_one_or_the_entrys_or_untitled() {
        let dir = temp_dir("draft-titles");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "   ".into();
        submit.notes = "bad\u{1}notes".into();
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        let draft = made_draft(&events);
        assert_eq!(
            text_of(&reopened(&f.path), draft.entry, FieldRef::Title),
            "Wiki (unsaved draft)"
        );
        let dir = temp_dir("draft-untitled");
        let (mut session, _, f) = unlocked(&dir);
        let submit = Submit {
            title: String::new(),
            username: "u".into(),
            url: String::new(),
            notes: "bad\u{1}notes".into(),
            tags: vec![],
            group: f.deep,
            password: Some(secret("pw")),
            totp: TotpEdit::Keep,
            fields: vec![],
            removed_fields: vec![],
            removed_attachments: vec![],
            added_attachments: vec![],
            revision: None,
        };
        let events = auto_lock_with_form(
            &mut session,
            FormTarget::New {
                group: Some(f.deep),
            },
            submit,
        );
        let draft = made_draft(&events);
        let file = reopened(&f.path);
        assert_eq!(
            text_of(&file, draft.entry, FieldRef::Title),
            "Untitled (unsaved draft)"
        );
        assert_eq!(file.entry(draft.entry).unwrap().summary.group, f.deep);
    }

    #[test]
    fn a_code_that_is_not_valid_is_kept_as_typed_in_a_protected_field() {
        let dir = temp_dir("draft-code");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.mail);
        submit.totp = TotpEdit::Set(secret("this is not a code"));
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.mail), submit);
        let draft = made_draft(&events);
        assert_eq!(draft.reason, DraftReason::Adjusted(vec![DraftSpot::Code]));
        let file = reopened(&f.path);
        let id = draft.entry;
        assert!(!file.entry(id).unwrap().summary.has_totp);
        assert_eq!(
            custom_names(&file, id),
            [(draft::CODE_FIELD.to_owned(), true)]
        );
        assert_eq!(
            text_of(&file, id, FieldRef::Custom(draft::CODE_FIELD.into())),
            "this is not a code"
        );
        // The mail entry keeps its own code.
        assert!(file.entry(f.mail).unwrap().summary.has_totp);
    }

    #[test]
    fn a_valid_code_goes_into_the_draft_as_a_code() {
        let dir = temp_dir("draft-valid-code");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.totp = TotpEdit::Set(secret(OTP));
        submit.notes = "bad\u{1}notes".into();
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        let draft = made_draft(&events);
        let file = reopened(&f.path);
        assert!(file.entry(draft.entry).unwrap().summary.has_totp);
        assert_eq!(draft.reason, DraftReason::Adjusted(vec![DraftSpot::Notes]));
    }

    #[test]
    fn files_that_cannot_be_read_are_skipped_and_counted_and_the_notes_are_left_alone() {
        let dir = temp_dir("draft-files");
        let (mut session, _, f) = unlocked(&dir);
        let good = dir.join("readable.txt");
        std::fs::write(&good, b"hello").unwrap();
        let mut submit = same_as(&session, f.wiki);
        submit.notes = "typed notes\u{1}".into();
        submit.added_attachments = vec![
            good.clone(),
            dir.join("missing-one.bin"),
            dir.join("missing-two.bin"),
        ];
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        let draft = made_draft(&events);
        assert_eq!(draft.skipped_attachments, 2);
        let DraftReason::Adjusted(spots) = &draft.reason else {
            panic!("{draft:?}");
        };
        assert!(spots.contains(&DraftSpot::Attachments), "{spots:?}");
        let file = reopened(&f.path);
        assert_eq!(text_of(&file, draft.entry, FieldRef::Notes), "typed notes");
        let view = file.entry(draft.entry).unwrap();
        assert_eq!(
            view.attachments
                .iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>(),
            ["readable.txt"]
        );
        assert_eq!(
            file.attachment(draft.entry, "readable.txt")
                .unwrap()
                .expose(),
            b"hello"
        );
    }

    #[test]
    fn two_files_of_one_name_are_both_kept_under_names_of_their_own() {
        let dir = temp_dir("draft-names");
        let other = temp_dir("draft-names-b");
        let (mut session, _, f) = unlocked(&dir);
        std::fs::write(dir.join("same.txt"), b"one").unwrap();
        std::fs::write(other.join("same.txt"), b"two").unwrap();
        let mut submit = same_as(&session, f.wiki);
        submit.notes = "bad\u{1}".into();
        submit.added_attachments = vec![dir.join("same.txt"), other.join("same.txt")];
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        let draft = made_draft(&events);
        assert_eq!(draft.skipped_attachments, 0);
        let file = reopened(&f.path);
        let mut names: Vec<String> = file
            .entry(draft.entry)
            .unwrap()
            .attachments
            .into_iter()
            .map(|a| a.name)
            .collect();
        names.sort();
        assert_eq!(names, ["same.txt".to_owned(), "same.txt 2".to_owned()]);
    }

    #[test]
    fn custom_fields_get_names_the_vault_takes_and_nothing_is_lost() {
        let dir = temp_dir("draft-fields");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        let field = |name: &str, value: &str, protected: bool| SubmitField {
            original: None,
            name: name.into(),
            value: Some(secret(value)),
            protected,
            was_protected: false,
        };
        submit.fields = vec![
            field("Pin", "1", false),
            field("Pin", "2", false),
            field("Title", "3", false),
            field("", "4", false),
            field("ba\u{1}d", "5\u{2}", true),
            field("  padded  ", "6", false),
            // Nothing in it: not a field.
            field("", "", false),
        ];
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        let draft = made_draft(&events);
        assert_eq!(draft.reason, DraftReason::Adjusted(vec![DraftSpot::Fields]));
        let file = reopened(&f.path);
        let id = draft.entry;
        let names = custom_names(&file, id);
        assert_eq!(
            names,
            [
                ("Pin".to_owned(), false),
                ("Pin 2".to_owned(), false),
                ("Field Title".to_owned(), false),
                ("Field".to_owned(), false),
                ("bad".to_owned(), true),
                ("padded".to_owned(), false),
            ]
        );
        assert_eq!(text_of(&file, id, FieldRef::Custom("bad".into())), "5");
        assert_eq!(text_of(&file, id, FieldRef::Custom("Pin 2".into())), "2");
    }

    #[test]
    fn a_group_that_cannot_be_used_is_the_entrys_and_a_new_entrys_is_the_root() {
        let dir = temp_dir("draft-group");
        let (mut session, _, f) = unlocked(&dir);
        let gone = GroupId::from_uuid(uuid::Uuid::from_bytes([9; 16]));
        let mut submit = same_as(&session, f.wiki);
        submit.group = gone;
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        let draft = made_draft(&events);
        assert_eq!(draft.reason, DraftReason::Adjusted(vec![DraftSpot::Group]));
        assert_eq!(
            reopened(&f.path).entry(draft.entry).unwrap().summary.group,
            f.work
        );
        // A new entry has no group of its own to fall back to: the root.
        let dir = temp_dir("draft-group-new");
        let (mut session, _, f) = unlocked(&dir);
        let submit = Submit {
            title: "New".into(),
            username: String::new(),
            url: String::new(),
            notes: String::new(),
            tags: vec![],
            group: gone,
            password: None,
            totp: TotpEdit::Keep,
            fields: vec![],
            removed_fields: vec![],
            removed_attachments: vec![],
            added_attachments: vec![],
            revision: None,
        };
        let events = auto_lock_with_form(&mut session, FormTarget::New { group: None }, submit);
        let draft = made_draft(&events);
        assert_eq!(
            reopened(&f.path).entry(draft.entry).unwrap().summary.group,
            f.root
        );
    }

    #[test]
    fn what_goes_back_to_the_window_has_no_text_of_the_vault() {
        let dir = temp_dir("draft-no-text");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "A secret title".into();
        submit.notes = "secret\u{1}notes".into();
        submit.password = Some(secret("secret-password"));
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        let shown = format!("{events:?}");
        for text in ["secret title", "secret", "hunter2", "Wiki", "ann"] {
            assert!(!shown.contains(text), "{text:?} in {shown}");
        }
    }

    #[test]
    fn a_draft_whose_save_fails_is_in_the_copy_and_never_only_in_memory() {
        let dir = temp_dir("draft-copy");
        let app = temp_dir("draft-copy-app");
        let (mut session, _, f) = unlocked_with(&dir, &app);
        let mut submit = same_as(&session, f.wiki);
        submit.notes = "kept in the copy\u{1}".into();
        read_only(&dir, true);
        if std::fs::File::create(dir.join(".probe")).is_ok() {
            read_only(&dir, false);
            return;
        }
        let before = std::fs::read(&f.path).unwrap();
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        read_only(&dir, false);
        let draft = made_draft(&events);
        let copies = waiting_copies(&app);
        assert_eq!(copies.len(), 1, "{copies:?}");
        assert_eq!(
            std::fs::read(&f.path).unwrap(),
            before,
            "the file is as it was"
        );
        let copy = reopened(&copies[0]);
        assert_eq!(
            text_of(&copy, draft.entry, FieldRef::Notes),
            "kept in the copy"
        );
        assert!(!session.is_open());
    }

    // ---- a draft that cannot be refused: what the entry holds is cleaned like what was typed -------

    /// What an entry written by another program can hold that this vault would refuse to write.
    #[derive(Clone, Copy, Default)]
    struct Odd {
        /// A control character in the password (protected values may hold one in a file).
        password: bool,
        /// The same in a protected custom field.
        field: bool,
        /// An attachment named `a/b`, and one named `..`.
        attachment: bool,
        /// A one-time code that is not one.
        code: bool,
    }

    /// A database with one entry, "Odd", as `odd` says; the session over it, and the entry.
    fn odd_session(dir: &Path, odd: Odd) -> (Session, PathBuf, EntryId) {
        use kdbx::db::Value;
        let mut db = kdbx::new_database("Odd");
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected("Title", "Odd");
                e.set_unprotected("UserName", "ann");
                let password = if odd.password { "pa\u{1}ss" } else { "plain" };
                e.fields
                    .insert("Password".to_owned(), Value::protected(password));
                let secret = if odd.field { "x\u{1}y" } else { "xy" };
                e.fields
                    .insert("Secret".to_owned(), Value::protected(secret));
                if odd.attachment {
                    e.add_attachment("a/b", Value::protected(b"one".to_vec()));
                    e.add_attachment("..", Value::protected(b"two".to_vec()));
                } else {
                    e.add_attachment("a.txt", Value::protected(b"one".to_vec()));
                }
                if odd.code {
                    e.fields
                        .insert("otp".to_owned(), Value::protected("not a valid code!!"));
                }
            })
            .id();
        let creds = Credentials::password(PASSWORD);
        let path = dir.join("odd.kdbx");
        std::fs::write(&path, kdbx::save(&db, &creds).unwrap()).unwrap();
        let (mut session, _) = session();
        run(&mut session, Command::Unlock(request(&path, PASSWORD)));
        assert!(session.is_open());
        (session, path, EntryId::from_uuid(id.uuid()))
    }

    fn attachment_names(file: &Vault, id: EntryId) -> Vec<String> {
        let mut names: Vec<String> = file
            .entry(id)
            .unwrap()
            .attachments
            .into_iter()
            .map(|a| a.name)
            .collect();
        names.sort();
        names
    }

    /// The other program renames the entry, and this session learns it (a form made before is
    /// stale).
    fn entry_changed_elsewhere(session: &mut Session, path: &Path, entry: EntryId) {
        other_program_renames(path, entry, "Theirs, a longer title");
        file_checked(session, path);
    }

    #[test]
    fn values_taken_from_the_entry_are_cleaned_and_the_draft_is_taken_for_a_stale_form() {
        for (which, odd) in [
            (
                "password",
                Odd {
                    password: true,
                    ..Odd::default()
                },
            ),
            (
                "field",
                Odd {
                    field: true,
                    ..Odd::default()
                },
            ),
            (
                "attachment",
                Odd {
                    attachment: true,
                    ..Odd::default()
                },
            ),
        ] {
            let dir = temp_dir(&format!("draft-odd-stale-{which}"));
            let (mut session, path, id) = odd_session(&dir, odd);
            let submit = same_as(&session, id);
            entry_changed_elsewhere(&mut session, &path, id);
            let events = auto_lock_with_form(&mut session, FormTarget::Edit(id), submit);
            let draft = made_draft(&events);
            assert_eq!(draft.reason, DraftReason::Changed, "{which}");
            let file = reopened(&path);
            let d = draft.entry;
            // (What the merge of the other program's change made of the original depends on the
            // clocks of the two writers, which tick in whole seconds: the draft is what is seen.)
            assert_eq!(
                text_of(&file, d, FieldRef::Password),
                if odd.password { "pass" } else { "plain" }
            );
            assert_eq!(text_of(&file, d, FieldRef::Custom("Secret".into())), "xy");
            let expected: &[&str] = if odd.attachment {
                &["a_b", "attachment"]
            } else {
                &["a.txt"]
            };
            assert_eq!(attachment_names(&file, d), expected, "{which}");
            assert_eq!(draft.skipped_attachments, 0, "{which}");
        }
    }

    #[test]
    fn values_taken_from_the_entry_are_cleaned_and_the_draft_is_taken_for_a_refused_text() {
        let dir = temp_dir("draft-odd-refused");
        let odd = Odd {
            password: true,
            field: true,
            attachment: true,
            code: false,
        };
        let (mut session, path, id) = odd_session(&dir, odd);
        let mut submit = same_as(&session, id);
        submit.notes = "bad\u{1}notes".into();
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(id), submit);
        let draft = made_draft(&events);
        let DraftReason::Adjusted(spots) = &draft.reason else {
            panic!("{draft:?}");
        };
        for spot in [
            DraftSpot::Notes,
            DraftSpot::Password,
            DraftSpot::Fields,
            DraftSpot::Attachments,
        ] {
            assert!(spots.contains(&spot), "{spot:?} in {spots:?}");
        }
        let file = reopened(&path);
        assert_eq!(text_of(&file, draft.entry, FieldRef::Password), "pass");
        assert_eq!(
            text_of(&file, draft.entry, FieldRef::Custom("Secret".into())),
            "xy"
        );
        assert_eq!(
            attachment_names(&file, draft.entry),
            ["a_b".to_owned(), "attachment".to_owned()]
        );
        assert_eq!(
            file.attachment(draft.entry, "a_b").unwrap().expose(),
            b"one"
        );
        // The entry itself is not touched.
        assert_eq!(text_of(&file, id, FieldRef::Notes), "");
    }

    #[test]
    fn a_broken_code_of_the_entry_is_dropped_alone_and_the_added_files_stay() {
        let dir = temp_dir("draft-broken-code");
        let (mut session, path, id) = odd_session(
            &dir,
            Odd {
                code: true,
                ..Odd::default()
            },
        );
        let good = dir.join("added.txt");
        std::fs::write(&good, b"added").unwrap();
        let mut submit = same_as(&session, id);
        submit.notes = "bad\u{1}notes".into();
        submit.added_attachments = vec![good, dir.join("missing.bin")];
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(id), submit);
        let draft = made_draft(&events);
        let DraftReason::Adjusted(spots) = &draft.reason else {
            panic!("{draft:?}");
        };
        let file = reopened(&path);
        assert!(spots.contains(&DraftSpot::Code), "{spots:?}");
        assert!(!file.entry(draft.entry).unwrap().summary.has_totp);
        // The file that could be read stays, with the entry's own file; the one that could not
        // is counted once.
        assert_eq!(
            attachment_names(&file, draft.entry),
            ["a.txt".to_owned(), "added.txt".to_owned()]
        );
        assert_eq!(draft.skipped_attachments, 1);
        assert_eq!(text_of(&file, draft.entry, FieldRef::Notes), "badnotes");
    }

    #[test]
    fn when_the_draft_is_refused_the_lock_goes_on_and_says_so() {
        let dir = temp_dir("draft-lost");
        let (mut session, path, id) = odd_session(&dir, Odd::default());
        let before = reopened(&path).entry(id).unwrap().summary.title;
        let mut submit = same_as(&session, id);
        submit.notes = "typed notes\u{1}".into();
        // The draft is refused for a reason that no step of the ladder answers.
        draft::REFUSE_NEXT.with(|n| n.set(1));
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(id), submit);
        draft::REFUSE_NEXT.with(|n| n.set(0));
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::AutoLockFormLost(_))),
            "{events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::CloseBlocked { .. })),
            "a form never holds the lock back: {events:?}"
        );
        assert!(events.iter().any(|e| matches!(
            e,
            Event::Closed(Origin {
                intent: Intent::Lock,
                ..
            })
        )));
        assert!(!session.is_open());
        let file = reopened(&path);
        assert_eq!(file.entry(id).unwrap().summary.title, before);
        assert_eq!(
            file.entries(vault::Filter::All).len(),
            1,
            "no draft was made"
        );
    }

    #[test]
    fn a_file_that_another_program_changed_a_moment_ago_is_looked_at_before_the_form_is_applied() {
        let dir = temp_dir("draft-merge-first");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.notes = "typed".into();
        // The other program changes the entry; no look at the file has happened since.
        other_program_renames(&f.path, f.wiki, "Theirs, in the last seconds");
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        let draft = made_draft(&events);
        assert_eq!(draft.reason, DraftReason::Changed);
        let file = reopened(&f.path);
        assert_eq!(
            text_of(&file, f.wiki, FieldRef::Title),
            "Theirs, in the last seconds"
        );
        assert_eq!(
            text_of(&file, f.wiki, FieldRef::Notes),
            "line one\nline two"
        );
        assert_eq!(text_of(&file, draft.entry, FieldRef::Notes), "typed");
    }

    #[test]
    fn the_automatic_lock_keeps_its_copy_in_the_folder_of_its_session() {
        let dir = temp_dir("auto-lock-session-folder");
        let app = temp_dir("auto-lock-session-folder-app");
        let fixture = database(&dir);
        let board = FakeBoard::default();
        let mut session = Session::with_own_folder(Box::new(board), Some(app.to_path_buf()));
        run(
            &mut session,
            Command::Unlock(request(&fixture.path, PASSWORD)),
        );
        let mut submit = same_as(&session, fixture.wiki);
        submit.title = "Kept in the session's folder".into();
        save_entry(&mut session, FormTarget::Edit(fixture.wiki), submit);
        read_only(&dir, true);
        if std::fs::File::create(dir.join(".probe")).is_ok() {
            read_only(&dir, false);
            return;
        }
        let events = run(
            &mut session,
            Command::AutoLock {
                origin: Origin::automatic(1, crate::autolock::Reason::Sleep),
                form: LockForm::None,
            },
        );
        read_only(&dir, false);
        assert_eq!(waiting_copies(&app).len(), 1, "{events:?}");
        assert!(!session.is_open());
    }

    #[test]
    fn whoever_waits_for_a_lock_is_told_when_the_worker_has_finished_it() {
        let signal = Arc::new(LockSignal::default());
        // Nothing asked: nothing to wait for.
        assert!(!signal.pending());
        assert!(signal.wait_idle(Duration::from_millis(1)));
        // A lock that is asked for and not finished: the wait runs out.
        signal.asked();
        assert!(signal.pending());
        assert!(!signal.wait_idle(Duration::from_millis(30)));
        // The worker finishes it from its own thread: the wait ends with the answer.
        let worker = signal.clone();
        let finisher = thread::spawn(move || worker.finished(LockOutcome::Dropped));
        assert!(signal.wait_idle(Duration::from_secs(20)));
        finisher.join().unwrap();
        assert!(!signal.pending());
        assert_eq!(signal.last_outcome(), Some(LockOutcome::Dropped));
    }

    #[test]
    fn a_lock_that_could_not_be_sent_and_a_worker_that_is_gone_are_not_waited_for() {
        let signal = LockSignal::default();
        signal.asked();
        signal.not_sent();
        assert!(!signal.pending());
        signal.asked();
        assert!(signal.pending());
        signal.worker_ended();
        assert!(!signal.pending(), "nothing will answer");
        assert!(
            signal.wait_idle(Duration::from_secs(20)),
            "and it is known at once"
        );
    }

    #[test]
    fn a_lock_that_ends_without_saying_how_is_blocked() {
        // The way a panic in the middle of a lock ends: the guard is dropped as it is.
        let signal = Arc::new(LockSignal::default());
        signal.asked();
        drop(LockFinish::new(Some(signal.clone())));
        assert!(!signal.pending());
        assert_eq!(signal.last_outcome(), Some(LockOutcome::Blocked));
    }

    #[test]
    fn the_worker_tells_how_each_automatic_lock_ended() {
        let dir = temp_dir("lock-outcome");
        let fixture = database(&dir);
        let (events_tx, _events) = channel::<Event>();
        let worker = spawn_with(
            move |event| {
                let _ = events_tx.send(event);
            },
            || Session::with_own_folder(Box::new(FakeBoard::default()), None),
        );
        // No vault: it just says so.
        worker.send(Command::AutoLock {
            origin: Origin::automatic(1, crate::autolock::Reason::Sleep),
            form: LockForm::None,
        });
        assert!(worker.lock_signal().wait_idle(Duration::from_secs(20)));
        assert_eq!(
            worker.lock_signal().last_outcome(),
            Some(LockOutcome::NoVault)
        );
        // An unlock and a lock sent right behind it: the lock runs after it and drops the vault.
        worker.send(Command::Unlock(request(&fixture.path, PASSWORD)));
        worker.send(Command::AutoLock {
            origin: Origin::automatic(1, crate::autolock::Reason::Sleep),
            form: LockForm::None,
        });
        assert!(worker.lock_signal().wait_idle(Duration::from_secs(60)));
        assert_eq!(
            worker.lock_signal().last_outcome(),
            Some(LockOutcome::Dropped)
        );
        assert!(!worker.lock_signal().pending());
    }

    #[test]
    fn a_lock_behind_an_unlock_that_failed_just_says_it_is_finished() {
        let dir = temp_dir("lock-after-failed-unlock");
        let fixture = database(&dir);
        let (events_tx, events) = channel::<Event>();
        let worker = spawn_with(
            move |event| {
                let _ = events_tx.send(event);
            },
            || Session::with_own_folder(Box::new(FakeBoard::default()), None),
        );
        worker.send(Command::Unlock(request(&fixture.path, "not the password")));
        worker.send(Command::AutoLock {
            origin: Origin::automatic(1, crate::autolock::Reason::Sleep),
            form: LockForm::None,
        });
        assert!(worker.lock_signal().wait_idle(Duration::from_secs(60)));
        assert_eq!(
            worker.lock_signal().last_outcome(),
            Some(LockOutcome::NoVault)
        );
        let told: Vec<Event> = events.try_iter().collect();
        assert!(
            told.iter().any(|e| matches!(e, Event::UnlockFailed { .. })),
            "{told:?}"
        );
        assert!(!told.iter().any(|e| matches!(e, Event::CloseBlocked { .. })));
    }

    #[test]
    fn a_worker_that_ended_or_never_started_leaves_nobody_waiting() {
        // A worker whose thread ends at once (its session cannot be made).
        let worker = spawn_with(|_| {}, || panic!("no session"));
        for _ in 0..50 {
            worker.send(Command::AutoLock {
                origin: Origin::automatic(1, crate::autolock::Reason::Sleep),
                form: LockForm::None,
            });
            thread::sleep(Duration::from_millis(10));
        }
        assert!(worker.lock_signal().wait_idle(Duration::from_secs(20)));
        assert!(!worker.lock_signal().pending());
        // A worker that was shut down: a lock sent after it is not counted for ever.
        let (events_tx, _events) = channel::<Event>();
        let worker = spawn_with(
            move |event| {
                let _ = events_tx.send(event);
            },
            || Session::with_own_folder(Box::new(FakeBoard::default()), None),
        );
        assert!(worker.shutdown(Duration::from_secs(20)));
        worker.send(Command::AutoLock {
            origin: Origin::automatic(1, crate::autolock::Reason::Sleep),
            form: LockForm::None,
        });
        assert!(worker.lock_signal().wait_idle(Duration::from_secs(20)));
        assert!(!worker.lock_signal().pending());
        // And one that is behind a Shutdown in the same batch.
        let (events_tx, _events) = channel::<Event>();
        let worker = spawn_with(
            move |event| {
                let _ = events_tx.send(event);
            },
            || Session::with_own_folder(Box::new(FakeBoard::default()), None),
        );
        worker.send(Command::Shutdown);
        worker.send(Command::AutoLock {
            origin: Origin::automatic(1, crate::autolock::Reason::Sleep),
            form: LockForm::None,
        });
        assert!(worker.lock_signal().wait_idle(Duration::from_secs(20)));
    }

    // ---- custom fields the vault refuses ------------------------------------------------------------

    fn new_field(name: &str, value: &str, protected: bool) -> SubmitField {
        SubmitField {
            original: None,
            name: name.into(),
            value: Some(secret(value)),
            protected,
            was_protected: false,
        }
    }

    /// A form for a new entry with these fields and a title, and nothing else.
    fn new_entry_form(title: &str, fields: Vec<SubmitField>) -> Submit {
        Submit {
            title: title.into(),
            username: "ann".into(),
            url: "https://example.org".into(),
            notes: "typed notes".into(),
            tags: vec!["one".into()],
            group: GroupId::from_uuid(uuid::Uuid::nil()),
            password: Some(secret("typed-password")),
            totp: TotpEdit::Keep,
            fields,
            removed_fields: vec![],
            removed_attachments: vec![],
            added_attachments: vec![],
            revision: None,
        }
    }

    fn typed_fields() -> Vec<SubmitField> {
        vec![
            new_field("TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP", true),
            new_field("HmacOtp-Counter", "7", false),
            new_field("Notes", "a standard name", false),
            new_field("", "no name at all", false),
            new_field("same", "first", false),
            new_field("same", "second", true),
        ]
    }

    fn root_group(session: &Session) -> GroupId {
        session.open.as_ref().unwrap().vault.groups().root.id
    }

    #[test]
    fn custom_fields_with_names_the_vault_refuses_are_in_the_draft_with_every_value() {
        let dir = temp_dir("draft-field-names");
        let (mut session, path, _) = odd_session(&dir, Odd::default());
        let mut submit = new_entry_form("A new one", typed_fields());
        submit.group = root_group(&session);
        let events = auto_lock_with_form(&mut session, FormTarget::New { group: None }, submit);
        let draft = made_draft(&events);
        assert!(
            matches!(&draft.reason, DraftReason::Adjusted(spots) if spots.contains(&DraftSpot::Fields)),
            "{draft:?}"
        );
        let file = reopened(&path);
        let d = draft.entry;
        let field = |name: &str| text_of(&file, d, FieldRef::Custom(name.into()));
        assert_eq!(field("Field TimeOtp-Secret-Base32"), "JBSWY3DPEHPK3PXP");
        assert_eq!(field("Field HmacOtp-Counter"), "7");
        assert_eq!(field("Field Notes"), "a standard name");
        assert_eq!(field("Field"), "no name at all");
        assert_eq!(field("same"), "first");
        assert_eq!(field("same 2"), "second");
        // The password the form held, and the rest of what was typed.
        assert_eq!(text_of(&file, d, FieldRef::Password), "typed-password");
        assert_eq!(text_of(&file, d, FieldRef::Notes), "typed notes");
        // The one that was a code by its name is no code.
        assert!(!file.entry(d).unwrap().summary.has_totp);
    }

    #[test]
    fn the_files_of_the_entry_that_are_not_in_the_draft_are_counted_apart_from_the_added_ones() {
        let dir = temp_dir("draft-files-left");
        let (mut session, path, id) = odd_session(&dir, Odd::default());
        let good = dir.join("added.txt");
        std::fs::write(&good, b"added").unwrap();
        // A file of the entry that cannot be read is left out and counted: it is in the entry.
        let mut submit = same_as(&session, id);
        submit.notes = "bad\u{1}notes".into();
        submit.added_attachments = vec![good.clone(), dir.join("missing.bin")];
        draft::UNREADABLE_KEPT.with(|n| n.set(true));
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(id), submit);
        draft::UNREADABLE_KEPT.with(|n| n.set(false));
        let draft = made_draft(&events);
        assert_eq!(draft.entry_files_left, 1);
        assert_eq!(
            draft.skipped_attachments, 1,
            "only the added file that is not there"
        );
        let file = reopened(&path);
        assert_eq!(
            attachment_names(&file, draft.entry),
            ["added.txt".to_owned()]
        );
        assert!(
            matches!(&draft.reason, DraftReason::Adjusted(spots) if spots.contains(&DraftSpot::Attachments))
        );
        // The entry itself keeps its file.
        assert_eq!(attachment_names(&file, id), ["a.txt".to_owned()]);
    }

    /// The lock with a form of `entry` while the vault refuses the next `refusals` drafts for a
    /// file; every one of them must have been tried.
    fn auto_lock_with_files_refused(
        session: &mut Session,
        entry: EntryId,
        submit: Submit,
        refusals: usize,
    ) -> Draft {
        draft::REFUSE_NEXT_FILES.with(|n| n.set(refusals));
        let events = auto_lock_with_form(session, FormTarget::Edit(entry), submit);
        let left = draft::REFUSE_NEXT_FILES.with(|n| n.replace(0));
        assert_eq!(left, 0, "not every refusal was met: {events:?}");
        assert!(!session.is_open());
        made_draft(&events)
    }

    #[test]
    fn a_draft_refused_for_a_file_leaves_the_files_of_the_entry_out_and_keeps_the_added_ones() {
        let dir = temp_dir("draft-refused-kept");
        let (mut session, path, id) = odd_session(&dir, Odd::default());
        let added = dir.join("added.txt");
        std::fs::write(&added, b"added").unwrap();
        let mut submit = same_as(&session, id);
        submit.notes = "bad\u{1}notes".into();
        submit.added_attachments = vec![added];
        let draft = auto_lock_with_files_refused(&mut session, id, submit, 1);
        assert_eq!(draft.entry_files_left, 1);
        assert_eq!(draft.skipped_attachments, 0);
        assert_eq!(
            draft.reason,
            DraftReason::Adjusted(vec![DraftSpot::Notes, DraftSpot::Attachments])
        );
        let file = reopened(&path);
        let d = draft.entry;
        assert_eq!(attachment_names(&file, d), ["added.txt".to_owned()]);
        assert_eq!(file.attachment(d, "added.txt").unwrap().expose(), b"added");
        assert_eq!(text_of(&file, d, FieldRef::Notes), "badnotes");
        assert_eq!(text_of(&file, d, FieldRef::UserName), "ann");
        assert_eq!(text_of(&file, d, FieldRef::Password), "plain");
        assert_eq!(attachment_names(&file, id), ["a.txt".to_owned()]);
    }

    #[test]
    fn a_draft_refused_for_a_file_with_none_of_the_entry_leaves_the_added_files_out() {
        let dir = temp_dir("draft-refused-added");
        let (mut session, path, id) = odd_session(&dir, Odd::default());
        let added = dir.join("added.txt");
        std::fs::write(&added, b"added").unwrap();
        let mut submit = same_as(&session, id);
        submit.notes = "bad\u{1}notes".into();
        submit.removed_attachments = vec!["a.txt".to_owned()];
        submit.added_attachments = vec![added];
        let draft = auto_lock_with_files_refused(&mut session, id, submit, 1);
        assert_eq!(draft.entry_files_left, 0);
        assert_eq!(draft.skipped_attachments, 1);
        assert_eq!(
            draft.reason,
            DraftReason::Adjusted(vec![DraftSpot::Notes, DraftSpot::Attachments])
        );
        let file = reopened(&path);
        assert!(attachment_names(&file, draft.entry).is_empty());
        assert_eq!(text_of(&file, draft.entry, FieldRef::Notes), "badnotes");
        assert_eq!(attachment_names(&file, id), ["a.txt".to_owned()]);
    }

    #[test]
    fn a_draft_refused_twice_for_a_file_holds_no_file_and_counts_both_kinds() {
        let dir = temp_dir("draft-refused-twice");
        // Two files of the entry and three added ones: the two counts cannot be mistaken.
        let odd = Odd {
            attachment: true,
            ..Odd::default()
        };
        let (mut session, path, id) = odd_session(&dir, odd);
        let added: Vec<PathBuf> = ["one.txt", "two.txt", "three.txt"]
            .iter()
            .map(|name| {
                let path = dir.join(name);
                std::fs::write(&path, name.as_bytes()).unwrap();
                path
            })
            .collect();
        let mut submit = same_as(&session, id);
        submit.notes = "bad\u{1}notes".into();
        submit.added_attachments = added;
        let draft = auto_lock_with_files_refused(&mut session, id, submit, 2);
        assert_eq!(draft.entry_files_left, 2);
        assert_eq!(draft.skipped_attachments, 3);
        assert!(
            matches!(&draft.reason, DraftReason::Adjusted(spots) if spots.contains(&DraftSpot::Attachments)),
            "{draft:?}"
        );
        let file = reopened(&path);
        assert!(attachment_names(&file, draft.entry).is_empty());
        assert_eq!(text_of(&file, draft.entry, FieldRef::Notes), "badnotes");
        assert_eq!(
            attachment_names(&file, id),
            ["..".to_owned(), "a/b".to_owned()]
        );
    }

    #[test]
    fn a_code_kept_in_the_native_fields_of_the_entry_is_in_the_draft_as_a_code() {
        let dir = temp_dir("draft-native-code");
        let mut db = kdbx::new_database("Native");
        let id = db
            .root_mut()
            .add_entry()
            .edit(|e| {
                e.set_unprotected("Title", "Native code");
                e.set_protected("TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP");
                e.set_unprotected("TimeOtp-Period", "60");
                e.set_unprotected("TimeOtp-Length", "8");
            })
            .id();
        let id = EntryId::from_uuid(id.uuid());
        let creds = Credentials::password(PASSWORD);
        let path = dir.join("native.kdbx");
        std::fs::write(&path, kdbx::save(&db, &creds).unwrap()).unwrap();
        let (mut session, _) = self::session();
        run(&mut session, Command::Unlock(request(&path, PASSWORD)));
        let mut submit = same_as(&session, id);
        submit.notes = "bad\u{1}notes".into();
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(id), submit);
        let draft = made_draft(&events);
        let file = reopened(&path);
        // The same codes, with the same digits and period.
        for at in [59, 1_700_000_000] {
            let want = file.totp_at(id, at).unwrap().unwrap();
            let got = file.totp_at(draft.entry, at).unwrap().unwrap();
            assert_eq!(
                (want.code(), want.digits(), want.period()),
                (got.code(), got.digits(), got.period())
            );
        }
        assert_eq!(file.totp_at(id, 59).unwrap().unwrap().digits(), 8);
    }

    // ---- a lock sent behind the form's own Save ------------------------------------------------

    #[test]
    fn a_form_that_its_own_save_took_is_not_applied_again_by_the_lock_behind_it() {
        let dir = temp_dir("lock-after-save-ok");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Saved once".into();
        // The Save (request 7) runs first, then the lock with the same form.
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit.clone());
        assert!(events.iter().any(|e| matches!(e, Event::EntrySaved { .. })));
        let mut events = Vec::new();
        session.auto_lock_with(
            Some(Box::new(AutoForm {
                target: FormTarget::Edit(f.wiki),
                submit: submit.clone(),
                after_save: Some(7),
            })),
            &mut |event| events.push(event),
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::AutoLockForm(_, None))),
            "{events:?}"
        );
        let file = reopened(&f.path);
        assert_eq!(text_of(&file, f.wiki, FieldRef::Title), "Saved once");
        assert!(
            !file
                .entries(vault::Filter::All)
                .iter()
                .any(|e| e.title.contains("unsaved draft")),
            "no draft of a form that was saved"
        );
        // Without the number of the Save, the same form is stale: that is what the number is for.
        let dir = temp_dir("lock-after-save-ok-2");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Saved once".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit.clone());
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        assert_eq!(made_draft(&events).reason, DraftReason::Changed);
    }

    #[test]
    fn every_answer_to_a_close_carries_the_origin_it_was_asked_with() {
        let dir = temp_dir("origin-echo");
        let (mut session, _, f) = unlocked(&dir);
        other_program_changes_the_key(&f.path);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        flushed(&mut session);
        // A close by hand that is blocked: the answer is the one that was asked.
        let manual = Origin::manual(41, Intent::Quit);
        let events = run(&mut session, Command::Close(manual));
        assert!(
            matches!(events.last(), Some(Event::CloseBlocked { origin, .. }) if *origin == manual),
            "{events:?}"
        );
        // A copy for a close by hand: its answer and the close that follows it.
        let events = run(
            &mut session,
            Command::SaveCopy {
                then: Some(manual),
                to: None,
            },
        );
        assert!(
            matches!(events.first(), Some(Event::CopySaved { then: Some(o), result: Ok(_) }) if *o == manual),
            "{events:?}"
        );
        assert!(
            matches!(events.last(), Some(Event::Closed(o)) if *o == manual),
            "{events:?}"
        );
        // A close that finds nothing to lock still answers with its own origin.
        let auto = Origin::automatic(42, crate::autolock::Reason::Sleep);
        let events = run(
            &mut session,
            Command::AutoLock {
                origin: auto,
                form: LockForm::None,
            },
        );
        assert!(
            matches!(events.last(), Some(Event::Closed(o)) if *o == auto),
            "{events:?}"
        );
        // An automatic lock with a form over a changed master key: every answer of it carries
        // its origin.
        let dir = temp_dir("origin-echo-2");
        let app = temp_dir("origin-echo-2-app");
        let (mut session, _, f) = unlocked_with(&dir, &app);
        other_program_changes_the_key(&f.path);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        flushed(&mut session);
        let mut typed = same_as(&session, f.mail);
        typed.title = "Typed".into();
        let auto = Origin::automatic(43, crate::autolock::Reason::Sleep);
        let events = run(
            &mut session,
            Command::AutoLock {
                origin: auto,
                form: LockForm::Form(Box::new(AutoForm {
                    target: FormTarget::Edit(f.mail),
                    submit: typed,
                    after_save: None,
                })),
            },
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::AutoLockFormLost(o) if *o == auto)),
            "{events:?}"
        );
        assert!(
            matches!(events.last(), Some(Event::Closed(o)) if *o == auto),
            "{events:?}"
        );
        assert!(
            events.iter().all(|e| match e {
                Event::AutoLockForm(o, _) | Event::AutoLockFormLost(o) | Event::Closed(o) =>
                    *o == auto,
                Event::AutoLockKeyChanged { origin, .. } => *origin == auto,
                Event::CloseBlocked { origin, .. } => *origin == auto,
                _ => true,
            }),
            "{events:?}"
        );
    }

    #[test]
    fn a_form_that_could_not_be_read_is_lost_unless_its_own_save_took_it() {
        let auto = Origin::automatic(9, crate::autolock::Reason::Sleep);
        let lost = |events: &[Event]| {
            events
                .iter()
                .any(|e| matches!(e, Event::AutoLockFormLost(o) if *o == auto))
        };
        // No Save of its own: lost.
        let dir = temp_dir("unreadable-none");
        let (mut session, _, _f) = unlocked(&dir);
        let events = run(
            &mut session,
            Command::AutoLock {
                origin: auto,
                form: LockForm::Unreadable { after_save: None },
            },
        );
        assert!(lost(&events), "{events:?}");
        assert!(!session.is_open(), "the lock went on");
        // Its own Save took it (request 7): nothing is lost.
        let dir = temp_dir("unreadable-taken");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Saved once".into();
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        assert!(events.iter().any(|e| matches!(e, Event::EntrySaved { .. })));
        let events = run(
            &mut session,
            Command::AutoLock {
                origin: auto,
                form: LockForm::Unreadable {
                    after_save: Some(7),
                },
            },
        );
        assert!(!lost(&events), "{events:?}");
        assert!(!session.is_open());
        // Its own Save refused it: lost.
        let dir = temp_dir("unreadable-refused");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.notes = "bad\u{1}notes".into();
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::EntryRejected { .. }))
        );
        let events = run(
            &mut session,
            Command::AutoLock {
                origin: auto,
                form: LockForm::Unreadable {
                    after_save: Some(7),
                },
            },
        );
        assert!(lost(&events), "{events:?}");
        // Nothing open: nothing is said to be lost.
        let events = run(
            &mut session,
            Command::AutoLock {
                origin: auto,
                form: LockForm::Unreadable { after_save: None },
            },
        );
        assert!(!lost(&events), "{events:?}");
    }

    #[test]
    fn a_command_sent_to_a_worker_that_has_ended_says_it_was_not_sent() {
        let (events_tx, _events) = channel::<Event>();
        let worker = spawn_with(
            move |event| {
                let _ = events_tx.send(event);
            },
            || Session::with_own_folder(Box::new(FakeBoard::default()), None),
        );
        assert!(worker.send(Command::ClearClipboard));
        assert!(!worker.lock_signal().is_gone());
        worker.shutdown(Duration::from_secs(20));
        // The thread is over (the receiver goes with it): nothing is accepted, a lock is not
        // counted as asked, and nobody waits for it.
        let started = Instant::now();
        let mut sent = true;
        while sent && started.elapsed() < Duration::from_secs(10) {
            sent = worker.send(Command::AutoLock {
                origin: Origin::automatic(1, crate::autolock::Reason::Sleep),
                form: LockForm::None,
            });
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!sent, "a send to a worker that has ended must fail");
        assert!(worker.lock_signal().is_gone());
        assert!(!worker.lock_signal().pending());
        assert!(!worker.send(Command::Close(Origin::manual(2, Intent::Lock))));
    }

    #[test]
    fn a_save_of_an_earlier_database_is_not_taken_for_one_of_this_one() {
        // Request numbers start at 1 with every window of forms: Save number 7 of the first
        // database must not make the form of the next one (also number 7) count as saved.
        let dir = temp_dir("last-save-sessions");
        let (mut session, _, f) = unlocked(&dir);
        let mut first = same_as(&session, f.wiki);
        first.title = "First".into();
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), first);
        assert!(events.iter().any(|e| matches!(e, Event::EntrySaved { .. })));
        run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Lock)),
        );
        run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        let mut second = same_as(&session, f.wiki);
        second.title = "Second".into();
        let mut events = Vec::new();
        session.auto_lock_with(
            Some(Box::new(AutoForm {
                target: FormTarget::Edit(f.wiki),
                submit: second,
                after_save: Some(7),
            })),
            &mut |event| events.push(event),
        );
        // (Applied or skipped, the lock says `AutoLockForm(None)`: the file says which.)
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::AutoLockForm(_, None))),
            "{events:?}"
        );
        let file = reopened(&f.path);
        assert_eq!(
            text_of(&file, f.wiki, FieldRef::Title),
            "Second",
            "the form was skipped as saved by a Save of another database"
        );
    }

    #[test]
    fn a_form_that_its_own_save_refused_is_kept_as_a_draft_by_the_lock_behind_it() {
        let dir = temp_dir("lock-after-save-refused");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.notes = "bad\u{1}notes".into();
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit.clone());
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::EntryRejected { .. }))
        );
        let mut events = Vec::new();
        session.auto_lock_with(
            Some(Box::new(AutoForm {
                target: FormTarget::Edit(f.wiki),
                submit,
                after_save: Some(7),
            })),
            &mut |event| events.push(event),
        );
        let draft = made_draft(&events);
        let file = reopened(&f.path);
        assert_eq!(text_of(&file, draft.entry, FieldRef::Notes), "badnotes");
        assert_eq!(
            text_of(&file, f.wiki, FieldRef::Notes),
            "line one\nline two",
            "the entry is as it was"
        );
    }

    #[test]
    fn a_draft_is_found_again_after_an_unlock_and_not_when_it_went_to_a_copy() {
        let dir = temp_dir("draft-find");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.notes = "bad\u{1}".into();
        let events = auto_lock_with_form(&mut session, FormTarget::Edit(f.wiki), submit);
        let draft = made_draft(&events);
        let (mut session, _) = self::session();
        run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        let events = run(
            &mut session,
            Command::FindDraft {
                draft: draft.clone(),
            },
        );
        assert!(
            matches!(&events[..], [Event::DraftFound { title: Some(t), .. }] if t == "Wiki (unsaved draft)"),
            "{events:?}"
        );
        let gone = Draft {
            entry: f.mail,
            ..draft
        };
        // An entry that is not a draft of this vault is found by id all the same; one that does
        // not exist is not.
        let none = Draft {
            entry: EntryId::from_uuid(uuid::Uuid::from_bytes([7; 16])),
            ..gone
        };
        let events = run(&mut session, Command::FindDraft { draft: none });
        assert!(
            matches!(&events[..], [Event::DraftFound { title: None, .. }]),
            "{events:?}"
        );
    }

    #[test]
    fn a_quit_saves_what_is_unsaved_and_merges_a_file_that_another_program_changed() {
        let dir = temp_dir("shutdown-save");
        let dir_b = temp_dir("shutdown-save-b");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Saved at quit".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        run(&mut session, Command::Shutdown);
        assert_eq!(
            reopened(&f.path).entry(f.wiki).unwrap().summary.title,
            "Saved at quit"
        );
        // A file that was changed meanwhile is merged: after the quit the file has both.
        let (mut session, _, f) = unlocked(&dir_b);
        other_program_adds(&f.path, "Elsewhere");
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        run(&mut session, Command::Shutdown);
        let saved = reopened(&f.path);
        assert_eq!(saved.entry(f.wiki).unwrap().summary.title, "Mine");
        assert_eq!(saved.count(&vault::Filter::All), 6);
        assert!(recovered_copies(&dir_b).is_empty(), "no copy was needed");
    }

    #[test]
    fn edits_are_never_dropped_or_reordered_by_the_batching() {
        let browse = |q: &str| view(Scope::All, q);
        let id = EntryId::from_uuid(uuid::Uuid::from_bytes([1; 16]));
        let batch = vec![
            browse("a"),
            Command::Action(EntryAction::Delete(id)),
            browse("b"),
            Command::Action(EntryAction::Restore(id)),
            Command::Select(Some(id)),
            Command::Retry,
            Command::Select(None),
            browse("c"),
        ];
        let kept: Vec<String> = coalesce(batch)
            .into_iter()
            .map(|c| match c {
                Command::Browse(v) => format!("browse {}", v.query),
                Command::Select(_) => "select".into(),
                Command::Action(EntryAction::Delete(_)) => "delete".into(),
                Command::Action(EntryAction::Restore(_)) => "restore".into(),
                Command::Retry => "retry".into(),
                _ => "other".into(),
            })
            .collect();
        // Only a list or an entry that a later one of the same kind replaces, with nothing that
        // changes the vault between them, is dropped.
        assert_eq!(
            kept,
            [
                "browse a", "delete", "browse b", "restore", "select", "retry", "select",
                "browse c"
            ]
        );
    }

    /// Several changes that wait behind a slow command (the unlock) form one batch: one save
    /// after all of it, not one for each.
    #[test]
    fn the_thread_saves_once_after_a_batch_of_changes() {
        let dir = temp_dir("thread-save");
        let fixture = database(&dir);
        let (tx, rx) = channel();
        let worker = spawn_with(
            move |event| {
                let _ = tx.send(event);
            },
            || Session::with_board(Box::new(FakeBoard::default())),
        );
        worker.send(Command::Unlock(request(&fixture.path, PASSWORD)));
        // These are sent while the unlock still runs: they come as one batch.
        worker.send(Command::Action(EntryAction::Delete(fixture.wiki)));
        worker.send(Command::Action(EntryAction::Delete(fixture.mail)));
        assert!(worker.has_unsaved(), "the way out is told to wait");
        let mut seen = Vec::new();
        loop {
            let event = rx.recv_timeout(Duration::from_secs(60)).unwrap();
            let done = matches!(event, Event::Save(SaveEvent::Saved | SaveEvent::Failed(_)));
            seen.push(event);
            if done {
                break;
            }
        }
        // Whatever else the thread says in the next second is looked at too: a second save would
        // show up here.
        while let Ok(event) = rx.recv_timeout(Duration::from_secs(1)) {
            seen.push(event);
        }
        let started = seen
            .iter()
            .filter(|e| matches!(e, Event::Save(SaveEvent::Saving)))
            .count();
        let saved = seen
            .iter()
            .filter(|e| matches!(e, Event::Save(SaveEvent::Saved)))
            .count();
        let mutated = seen
            .iter()
            .filter(|e| matches!(e, Event::Mutated { .. }))
            .count();
        let failed = seen
            .iter()
            .filter(|e| matches!(e, Event::Save(SaveEvent::Failed(_))))
            .count();
        assert_eq!(
            (mutated, started, saved, failed),
            (2, 1, 1, 0),
            "two changes, one save: {seen:?}"
        );
        assert!(!worker.has_unsaved());
        assert!(worker.shutdown(Duration::from_secs(10)));
        let file = reopened(&fixture.path);
        assert_ne!(
            file.entry(fixture.wiki).unwrap().summary.group,
            fixture.work
        );
        assert!(file.is_in_recycle_bin(fixture.wiki).unwrap());
        assert!(file.is_in_recycle_bin(fixture.mail).unwrap());
    }

    #[test]
    fn delete_only_ever_moves_to_the_bin_and_a_second_one_does_nothing() {
        let dir = temp_dir("double-delete");
        let (mut session, _, f) = unlocked(&dir);
        let events = run(&mut session, Command::Action(EntryAction::Delete(f.wiki)));
        assert!(
            matches!(&events[..], [Event::Mutated { notice: Some(n), .. }] if n.contains("Recycle Bin")),
            "{events:?}"
        );
        let events = run(&mut session, Command::Action(EntryAction::Delete(f.wiki)));
        assert!(
            matches!(&events[..], [Event::ActionDone]),
            "the second changes nothing and is answered: {events:?}"
        );
        let open = session.open.as_ref().unwrap();
        assert!(open.vault.entry(f.wiki).is_ok(), "still there");
        assert!(open.vault.is_in_recycle_bin(f.wiki).unwrap());
        // An entry that was in the bin from the start is the same.
        let old = open
            .vault
            .entries(vault::Filter::InGroupDeep(f.bin))
            .into_iter()
            .find(|e| e.title == "Old")
            .unwrap()
            .id;
        let events = run(&mut session, Command::Action(EntryAction::Delete(old)));
        assert!(matches!(&events[..], [Event::ActionDone]), "{events:?}");
        assert!(session.open.as_ref().unwrap().vault.entry(old).is_ok());
        // Only the question for good deletes it.
        let events = run(
            &mut session,
            Command::Action(EntryAction::DeleteForever {
                entry: old,
                why: ForeverWhy::InBin,
            }),
        );
        assert!(matches!(&events[..], [Event::Mutated { .. }]), "{events:?}");
        assert!(session.open.as_ref().unwrap().vault.entry(old).is_err());
    }

    #[test]
    fn delete_with_no_recycle_bin_deletes_nothing_and_asks() {
        let dir = temp_dir("no-bin");
        let (mut session, _, f) = unlocked(&dir);
        session
            .open
            .as_mut()
            .unwrap()
            .vault
            .set_recycle_bin_enabled(false);
        // The switch itself is a change of the vault; saved, so that what follows starts clean.
        session.open.as_mut().unwrap().wants_save = true;
        flushed(&mut session);
        assert!(!session.has_unsaved());
        assert!(
            !session.open.as_ref().unwrap().sidebar().bin_enabled,
            "the window is told, and asks the question for good at once"
        );
        let events = run(&mut session, Command::Action(EntryAction::Delete(f.wiki)));
        assert!(
            matches!(&events[..], [Event::NoRecycleBin { entry }] if *entry == f.wiki),
            "{events:?}"
        );
        let open = session.open.as_ref().unwrap();
        assert!(open.vault.entry(f.wiki).is_ok(), "nothing was deleted");
        assert!(!open.vault.is_dirty(), "nothing was changed");
        assert!(!open.wants_save, "no save is asked for");
        assert!(flushed(&mut session).is_empty(), "no save was started");
        // The person said yes.
        let events = run(
            &mut session,
            Command::Action(EntryAction::DeleteForever {
                entry: f.wiki,
                why: ForeverWhy::NoBin,
            }),
        );
        assert!(matches!(&events[..], [Event::Mutated { .. }]));
        assert!(session.open.as_ref().unwrap().vault.entry(f.wiki).is_err());
    }

    #[test]
    fn an_entry_in_the_bin_is_not_opened_for_editing() {
        let dir = temp_dir("bin-edit");
        let (mut session, _, f) = unlocked(&dir);
        let old = session
            .open
            .as_ref()
            .unwrap()
            .vault
            .entries(vault::Filter::InGroupDeep(f.bin))[0]
            .id;
        let events = run(
            &mut session,
            Command::OpenForm {
                request: 41,
                target: FormTarget::Edit(old),
            },
        );
        assert!(
            matches!(&events[..], [Event::FormFailed { request: 41, message }] if message.contains("Recycle Bin")),
            "{events:?}"
        );
        // And the entry that is not there at all.
        run(
            &mut session,
            Command::Action(EntryAction::DeleteForever {
                entry: old,
                why: ForeverWhy::InBin,
            }),
        );
        let events = run(
            &mut session,
            Command::OpenForm {
                request: 42,
                target: FormTarget::Edit(old),
            },
        );
        assert!(
            matches!(&events[..], [Event::FormFailed { request: 42, .. }]),
            "{events:?}"
        );
    }

    #[test]
    fn saving_with_no_vault_is_answered_not_ignored() {
        let (mut session, _) = session();
        let submit = Submit {
            title: "x".into(),
            username: String::new(),
            url: String::new(),
            notes: String::new(),
            tags: Vec::new(),
            group: GroupId::from_uuid(uuid::Uuid::from_bytes([9; 16])),
            password: None,
            totp: TotpEdit::Keep,
            fields: Vec::new(),
            removed_fields: Vec::new(),
            removed_attachments: Vec::new(),
            added_attachments: Vec::new(),
            revision: None,
        };
        let events = save_entry(&mut session, FormTarget::New { group: None }, submit);
        assert!(
            matches!(&events[..], [Event::EntryRejected { request: 7, .. }]),
            "{events:?}"
        );
    }

    fn recovered_copies(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name().is_some_and(|n| {
                    let n = n.to_string_lossy();
                    n.contains(".recovered-") && !n.ends_with(".lock")
                })
            })
            .collect()
    }

    #[test]
    fn the_way_out_saves_after_an_earlier_failure_of_another_kind() {
        let dir = temp_dir("way-out-other");
        let (mut session, _, f) = unlocked(&dir);
        read_only(&dir, true);
        if std::fs::File::create(dir.join(".probe")).is_ok() {
            read_only(&dir, false);
            return; // not a place where a folder can be made unwritable (root)
        }
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = flushed(&mut session);
        let [SaveEvent::Saving, SaveEvent::Failed(failure)] = &saves(&events)[..] else {
            read_only(&dir, false);
            panic!("{events:?}");
        };
        assert_eq!(failure.kind, FailureKind::Other);
        let message = failure.message.clone();
        assert!(
            message.starts_with("Cannot write to the folder") && !message.contains(".keedex-"),
            "{message}"
        );
        // The folder works again; nobody pressed Retry: leaving saves.
        read_only(&dir, false);
        assert!(session.has_unsaved());
        run(&mut session, Command::Shutdown);
        assert_eq!(
            reopened(&f.path).entry(f.wiki).unwrap().summary.title,
            "Mine"
        );
        assert!(recovered_copies(&dir).is_empty(), "no copy was needed");
    }

    /// Another program changes the master key of the file.
    fn other_program_changes_the_key(path: &Path) {
        let mut other = reopened(path);
        other
            .set_credentials(Credentials::password("a new master key"))
            .unwrap();
        other
            .save()
            .unwrap_or_else(|e| panic!("the other program cannot save: {e}"));
    }

    fn opens_with_the_new_key(path: &Path) -> Vault {
        Vault::open(path, &Credentials::password("a new master key"))
            .unwrap_or_else(|e| panic!("cannot open {} with the new key: {e}", path.display()))
    }

    #[test]
    fn the_way_out_never_overwrites_a_file_whose_key_changed_and_keeps_no_copy() {
        let dir = temp_dir("way-out-key");
        let app = temp_dir("way-out-key-app");
        let (mut session, _, f) = unlocked_with(&dir, &app);
        other_program_changes_the_key(&f.path);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        run(&mut session, Command::Shutdown);
        // The other program's file is as it was.
        let theirs = opens_with_the_new_key(&f.path);
        assert_eq!(theirs.entry(f.wiki).unwrap().summary.title, "Wiki");
        // And nothing of ours is kept: no next unlock could open it.
        assert!(recovered_copies(&dir).is_empty());
        assert!(waiting_copies(&app).is_empty());
    }

    #[test]
    fn a_save_whose_file_has_another_master_key_is_never_an_overwrite_and_a_copy_is_on_request() {
        let dir = temp_dir("key-changed");
        let (mut session, _, f) = unlocked(&dir);
        other_program_changes_the_key(&f.path);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = flushed(&mut session);
        let [SaveEvent::Saving, SaveEvent::Failed(failure)] = &saves(&events)[..] else {
            panic!("{events:?}");
        };
        assert_eq!(failure.kind, FailureKind::KeyChanged);
        assert!(failure.message.contains("master key"), "{failure:?}");
        assert!(merged(&events).is_empty());
        // Nothing was written; the next change tries again, and fails the same way.
        assert_eq!(
            opens_with_the_new_key(&f.path)
                .entry(f.wiki)
                .unwrap()
                .summary
                .title,
            "Wiki"
        );
        let events = run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Quit)),
        );
        assert!(
            matches!(events.last(), Some(Event::CloseBlocked { failure, .. }) if failure.kind == FailureKind::KeyChanged),
            "{events:?}"
        );
        // A copy on request: the vault stays open, unsaved, and on its own file.
        let events = run(
            &mut session,
            Command::SaveCopy {
                then: None,
                to: None,
            },
        );
        let [
            Event::CopySaved {
                result: Ok(copy), ..
            },
        ] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert!(
            copy.place == Place::Beside && copy.name.contains(".recovered-"),
            "{copy:?}"
        );
        let copy_path = dir.join(&copy.name);
        assert_eq!(
            reopened(&copy_path).entry(f.wiki).unwrap().summary.title,
            "Mine"
        );
        {
            let open = session.open.as_ref().unwrap();
            assert!(open.vault.is_dirty());
            assert_eq!(open.vault.path(), Some(f.path.as_path()));
        }
        // "Save a copy and quit": a copy, then the vault is dropped without another save.
        let events = run(
            &mut session,
            Command::SaveCopy {
                then: Some(Origin::manual(1, Intent::Quit)),
                to: None,
            },
        );
        assert!(
            matches!(
                &events[..],
                [
                    Event::CopySaved { result: Ok(_), .. },
                    Event::Locked,
                    Event::Closed(Origin {
                        intent: Intent::Quit,
                        ..
                    })
                ]
            ),
            "{events:?}"
        );
        assert!(!session.is_open());
        assert_eq!(
            opens_with_the_new_key(&f.path)
                .entry(f.wiki)
                .unwrap()
                .summary
                .title,
            "Wiki"
        );
        // Two copies in the same second are two files, both next to the database: a taken name
        // is not a reason to go to the other folder, and no copy replaces another.
        let mut names: Vec<String> = recovered_copies(&dir)
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        names.sort();
        assert_eq!(names.len(), 2, "{names:?}");
        assert_ne!(names[0], names[1]);
    }

    #[test]
    fn a_key_changed_elsewhere_is_told_once_when_nothing_is_unsaved() {
        let dir = temp_dir("key-changed-clean");
        let (mut session, _, f) = unlocked(&dir);
        other_program_changes_the_key(&f.path);
        let probe = session.file_probe().unwrap();
        let events = run(
            &mut session,
            Command::FileChecked {
                path: f.path.clone(),
                state: probe.state(),
                seen: None,
            },
        );
        assert!(
            matches!(
                &events[..],
                [Event::DiskKeyChanged, Event::FileState(FileState::Changed)]
            ),
            "{events:?}"
        );
        // Not said again, and not read again: the file looks as it did when it was refused.
        for _ in 0..3 {
            let probe = session.file_probe().unwrap();
            let events = run(
                &mut session,
                Command::FileChecked {
                    path: f.path.clone(),
                    state: probe.state(),
                    seen: None,
                },
            );
            assert!(
                matches!(&events[..], [Event::FileState(FileState::Changed)]),
                "{events:?}"
            );
        }
        assert_eq!(session.open.as_ref().unwrap().merge_tries, 1);
        // Nothing to keep a copy of.
        let events = run(
            &mut session,
            Command::SaveCopy {
                then: None,
                to: None,
            },
        );
        assert!(
            matches!(&events[..], [Event::CopySaved { result: Err(_), .. }]),
            "{events:?}"
        );
    }

    #[test]
    fn a_check_that_saw_our_own_save_is_not_a_change_by_another_program() {
        let dir = temp_dir("own-save-check");
        let (mut session, _, f) = unlocked(&dir);
        let probe = session.file_probe().unwrap();
        let mut submit = same_as(&session, f.wiki);
        submit.title = "A longer title than before".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        flushed(&mut session);
        // The check began before the save and looked after it.
        let (state, seen) = probe.look();
        assert_eq!(state, FileState::Changed);
        let events = run(
            &mut session,
            Command::FileChecked {
                path: f.path.clone(),
                state,
                seen,
            },
        );
        assert!(
            matches!(&events[..], [Event::FileState(FileState::Same)]),
            "{events:?}"
        );
        // A change by another program after the save is still one...
        other_program_adds(&f.path, "From elsewhere");
        let (state, seen) = session.file_probe().unwrap().look();
        let (_, stale) = (state, seen);
        let events = run(
            &mut session,
            Command::FileChecked {
                path: f.path.clone(),
                state: FileState::Changed,
                seen: stale,
            },
        );
        // ... and with nothing unsaved it is merged, and so known.
        assert!(
            matches!(
                &events[..],
                [Event::Merged { .. }, Event::FileState(FileState::Same)]
            ),
            "{events:?}"
        );
    }

    #[test]
    fn emptying_a_bin_that_holds_groups_says_so() {
        let dir = temp_dir("empty-bin-groups");
        let (mut session, _, f) = unlocked(&dir);
        let events = run(&mut session, Command::Action(EntryAction::EmptyBin));
        assert!(
            matches!(&events[..], [Event::Mutated { notice: Some(n), .. }] if n == "1 entry deleted for good"),
            "{events:?}"
        );
        let group = {
            let open = session.open.as_mut().unwrap();
            let group = open
                .vault
                .add_group(f.root, NewGroup::new("Old things"))
                .unwrap();
            open.vault.delete_group(group).unwrap();
            group
        };
        let _ = group;
        let events = run(&mut session, Command::Action(EntryAction::EmptyBin));
        assert!(
            matches!(&events[..], [Event::Mutated { notice: Some(n), .. }] if n == "The Recycle Bin was emptied"),
            "{events:?}"
        );
    }

    #[test]
    fn a_failed_save_names_the_folder_and_not_the_temporary_file() {
        let error = Error::Io {
            path: PathBuf::from("/data/vaults/.keedex-0123456789abcdef.tmp"),
            source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        };
        assert_eq!(
            super::edit::plain_message(&error),
            "Cannot write to the folder /data/vaults: permission denied"
        );
        let error = Error::Io {
            path: PathBuf::from("/data/vaults/main.kdbx"),
            source: std::io::Error::from_raw_os_error(2),
        };
        let text = super::edit::plain_message(&error);
        assert!(text.starts_with("Cannot write /data/vaults/main.kdbx: "));
        assert!(!text.contains("os error"), "{text}");
    }

    // ---- the form's custom fields: names that move ----------------------------------------

    /// The custom fields of the entry as they are in the open vault: name, value, protected.
    fn custom_fields(session: &Session, entry: EntryId) -> Vec<(String, String, bool)> {
        let open = session.open.as_ref().unwrap();
        let mut out: Vec<_> = open
            .vault
            .entry(entry)
            .unwrap()
            .fields
            .iter()
            .map(|f| {
                let value = open
                    .vault
                    .reveal(entry, &vault::FieldRef::Custom(f.name.clone()))
                    .unwrap()
                    .expose()
                    .to_owned();
                (f.name.clone(), value, f.protected)
            })
            .collect();
        out.sort();
        out
    }

    fn field(
        original: Option<&str>,
        name: &str,
        value: Option<&str>,
        protected: bool,
    ) -> SubmitField {
        SubmitField {
            original: original.map(str::to_owned),
            name: name.into(),
            value: value.map(secret),
            protected,
            was_protected: original == Some("Recovery"),
        }
    }

    #[test]
    fn two_fields_can_swap_their_names() {
        let dir = temp_dir("swap-names");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        // Pin (plain, 1234) takes the name Recovery; Recovery (protected, not loaded) takes Pin.
        submit.fields = vec![
            field(Some("Pin"), "Recovery", Some("1234"), false),
            field(Some("Recovery"), "Pin", None, true),
        ];
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        assert!(matches!(&events[0], Event::EntrySaved { .. }), "{events:?}");
        assert_eq!(
            custom_fields(&session, f.wiki),
            [
                ("Pin".to_owned(), "r-e-c-o-v".to_owned(), true),
                ("Recovery".to_owned(), "1234".to_owned(), false),
            ]
        );
    }

    #[test]
    fn a_field_deleted_and_a_new_one_of_that_name_added() {
        let dir = temp_dir("delete-add-same");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.removed_fields = vec!["Pin".into()];
        submit.fields = vec![
            field(Some("Recovery"), "Recovery", None, true),
            field(None, "Pin", Some("9999"), false),
        ];
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        assert!(matches!(&events[0], Event::EntrySaved { .. }), "{events:?}");
        assert_eq!(
            custom_fields(&session, f.wiki),
            [
                ("Pin".to_owned(), "9999".to_owned(), false),
                ("Recovery".to_owned(), "r-e-c-o-v".to_owned(), true),
            ]
        );
    }

    #[test]
    fn a_field_deleted_and_another_renamed_to_its_name() {
        let dir = temp_dir("delete-rename-onto");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.removed_fields = vec!["Pin".into()];
        submit.fields = vec![field(Some("Recovery"), "Pin", None, true)];
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        assert!(matches!(&events[0], Event::EntrySaved { .. }), "{events:?}");
        assert_eq!(
            custom_fields(&session, f.wiki),
            [("Pin".to_owned(), "r-e-c-o-v".to_owned(), true)]
        );
    }

    #[test]
    fn a_save_is_one_vault_call_a_refusal_changes_nothing_and_one_history_version() {
        let dir = temp_dir("one-call");
        let (mut session, _, f) = unlocked(&dir);
        let attach = dir.join("late.txt");
        std::fs::write(&attach, b"late").unwrap();
        // A refused one: a one-time code that is not one, with a title, a group, and a file that
        // would otherwise have gone in.
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Changed".into();
        submit.group = f.deep;
        submit.added_attachments = vec![attach.clone()];
        submit.totp = TotpEdit::Set(secret("not an otp at all !!"));
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        assert!(
            matches!(&events[..], [Event::EntryRejected { .. }]),
            "{events:?}"
        );
        let open = session.open.as_ref().unwrap();
        let view = open.vault.entry(f.wiki).unwrap();
        assert_eq!(view.summary.title, "Wiki");
        assert_eq!(view.summary.group, f.work, "not moved");
        assert!(!view.attachments.iter().any(|a| a.name == "late.txt"));
        assert!(!open.vault.is_dirty());
        // The same without the bad code: all of it, and one version in the history.
        let versions = open.vault.entry(f.wiki).unwrap().history.len();
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Changed".into();
        submit.group = f.deep;
        submit.added_attachments = vec![attach];
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        assert!(matches!(&events[0], Event::EntrySaved { .. }), "{events:?}");
        let view = session.open.as_ref().unwrap().vault.entry(f.wiki).unwrap();
        assert_eq!(view.summary.title, "Changed");
        assert_eq!(view.summary.group, f.deep);
        assert!(view.attachments.iter().any(|a| a.name == "late.txt"));
        assert_eq!(view.history.len(), versions + 1);
    }

    #[test]
    fn a_delete_for_good_is_checked_again_when_it_arrives() {
        let dir = temp_dir("forever-recheck");
        let (mut session, _, f) = unlocked(&dir);
        // Asked as "in the bin", but the entry is not there (it was restored meanwhile).
        let events = run(
            &mut session,
            Command::Action(EntryAction::DeleteForever {
                entry: f.wiki,
                why: ForeverWhy::InBin,
            }),
        );
        assert!(
            matches!(&events[..], [Event::EditFailed(m)] if m.contains("not deleted")),
            "{events:?}"
        );
        assert!(session.open.as_ref().unwrap().vault.entry(f.wiki).is_ok());
        // Asked as "no bin", but there is one.
        let events = run(
            &mut session,
            Command::Action(EntryAction::DeleteForever {
                entry: f.wiki,
                why: ForeverWhy::NoBin,
            }),
        );
        assert!(
            matches!(&events[..], [Event::EditFailed(m)] if m.contains("not deleted")),
            "{events:?}"
        );
        assert!(session.open.as_ref().unwrap().vault.entry(f.wiki).is_ok());
        assert!(!session.open.as_ref().unwrap().vault.is_dirty());
        // Asked as "no bin" and the bin is off, but the entry is in a bin that was there: still
        // not deleted (the entry has to be outside any bin; with the switch off the vault does
        // not count one).
        let open = session.open.as_mut().unwrap();
        open.vault.delete_entry(f.wiki).unwrap();
        open.vault.set_recycle_bin_enabled(false);
        let events = run(
            &mut session,
            Command::Action(EntryAction::DeleteForever {
                entry: f.wiki,
                why: ForeverWhy::InBin,
            }),
        );
        assert!(
            matches!(&events[..], [Event::EditFailed(_)]),
            "with the bin off, nothing is 'in the bin': {events:?}"
        );
        assert!(session.open.as_ref().unwrap().vault.entry(f.wiki).is_ok());
    }

    #[test]
    fn every_entry_action_is_answered_even_with_no_vault() {
        let (mut session, _) = session();
        let events = run(&mut session, Command::Action(EntryAction::EmptyBin));
        assert!(matches!(&events[..], [Event::EditFailed(_)]), "{events:?}");
        let events = run(
            &mut session,
            Command::OpenForm {
                request: 5,
                target: FormTarget::New { group: None },
            },
        );
        assert!(
            matches!(&events[..], [Event::FormFailed { request: 5, .. }]),
            "{events:?}"
        );
    }

    /// The thread says "something is unsaved" for as long as a changing command is queued or
    /// running, also in the moment between two batches, when the vault is clean.
    #[test]
    fn something_queued_is_unsaved_even_between_two_batches() {
        use std::sync::Mutex;
        use std::sync::mpsc::{Receiver, channel, sync_channel};
        let dir = temp_dir("unsaved-queued");
        let fixture = database(&dir);
        let (tx, rx) = channel::<Event>();
        // The sink holds the thread inside a batch until the test lets it go.
        let (gate_tx, gate_rx) = sync_channel::<()>(0);
        let gate: Mutex<Receiver<()>> = Mutex::new(gate_rx);
        let worker = spawn_with(
            move |event| {
                let hold = matches!(event, Event::List(_) | Event::Mutated { .. });
                let _ = tx.send(event);
                if hold {
                    let _ = gate.lock().unwrap().recv();
                }
            },
            || Session::with_board(Box::new(FakeBoard::default())),
        );
        assert!(!worker.has_unsaved());
        worker.send(Command::Unlock(request(&fixture.path, PASSWORD)));
        // Held in the first batch (the list of the unlock was said, the batch is not over).
        loop {
            if matches!(
                rx.recv_timeout(Duration::from_secs(60)).unwrap(),
                Event::List(_)
            ) {
                break;
            }
        }
        worker.send(Command::Action(EntryAction::Delete(fixture.wiki)));
        assert!(worker.has_unsaved(), "queued behind the running batch");
        gate_tx.send(()).unwrap();
        // The second batch runs: held when it says what it did, before the save.
        loop {
            if matches!(
                rx.recv_timeout(Duration::from_secs(60)).unwrap(),
                Event::Mutated { .. }
            ) {
                break;
            }
        }
        assert!(worker.has_unsaved(), "running, not saved yet");
        gate_tx.send(()).unwrap();
        // Saved, and the thread idle: nothing is unsaved any more.
        loop {
            if matches!(
                rx.recv_timeout(Duration::from_secs(60)).unwrap(),
                Event::Save(SaveEvent::Saved)
            ) {
                break;
            }
        }
        let started = Instant::now();
        while worker.has_unsaved() {
            assert!(started.elapsed() < Duration::from_secs(10), "stays unsaved");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(worker.shutdown(Duration::from_secs(10)));
    }

    // ---- an entry that another program changed under an open form --------------------------------

    /// The look at the file that the thread makes now and then, answered in the session.
    fn file_checked(session: &mut Session, path: &Path) -> Vec<Event> {
        let probe = session.file_probe().unwrap();
        run(
            session,
            Command::FileChecked {
                path: path.to_path_buf(),
                state: probe.state(),
                seen: None,
            },
        )
    }

    /// What the form of `entry` (made with `revision`) is told now.
    fn checked_form(session: &mut Session, entry: EntryId, revision: Option<u64>) -> Option<Stale> {
        let events = run(
            session,
            Command::CheckForm {
                serial: 5,
                entry,
                revision,
            },
        );
        match &events[..] {
            [Event::FormChecked { serial: 5, stale }] => *stale,
            other => panic!("{other:?}"),
        }
    }

    /// The revision that a form was told about (it is `Stale::Changed`).
    fn changed_revision(stale: Option<Stale>) -> u64 {
        match stale {
            Some(Stale::Changed { revision, .. }) => revision,
            other => panic!("expected a changed entry, got {other:?}"),
        }
    }

    fn rejected_as(events: &[Event]) -> Option<Stale> {
        match events {
            [Event::EntryRejected { rejection, .. }] => rejection.stale,
            other => panic!("expected a rejection, got {other:?}"),
        }
    }

    #[test]
    fn a_form_made_before_another_program_changed_the_entry_does_not_undo_that_change() {
        let dir = temp_dir("stale-changed");
        let (mut session, _, f) = unlocked(&dir);
        // The form is open on the wiki; another program renames it and the file is merged.
        let mut mine = same_as(&session, f.wiki);
        let revision = mine.revision;
        assert!(revision.is_some());
        other_program_renames(&f.path, f.wiki, "Theirs");
        assert_eq!(
            checked_form(&mut session, f.wiki, revision),
            None,
            "not merged yet"
        );
        let events = file_checked(&mut session, &f.path);
        assert_eq!(merged(&events).len(), 1, "{events:?}");
        // The form is told at once, before anything is saved.
        assert!(matches!(
            checked_form(&mut session, f.wiki, revision),
            Some(Stale::Changed {
                kept: Kept::Yes,
                ..
            })
        ));
        // Its Save is refused, and nothing is written over what the other program did.
        mine.notes = "typed while it changed".into();
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), mine);
        assert!(matches!(rejected_as(&events), Some(Stale::Changed { .. })));
        assert!(flushed(&mut session).is_empty(), "nothing to save");
        let open = session.open.as_ref().unwrap();
        assert!(!open.vault.is_dirty());
        let entry = open.vault.entry(f.wiki).unwrap();
        assert_eq!(entry.summary.title, "Theirs");
        assert_eq!(entry.notes, "line one\nline two");
    }

    #[test]
    fn save_mine_anyway_writes_the_form_and_the_other_version_goes_to_the_history() {
        let dir = temp_dir("stale-overwrite");
        let (mut session, _, f) = unlocked(&dir);
        let mut mine = same_as(&session, f.wiki);
        other_program_renames(&f.path, f.wiki, "Theirs");
        file_checked(&mut session, &f.path);
        mine.notes = "typed while it changed".into();
        // The person was told (the form asked) and chose "Save mine anyway": the save carries the
        // revision they were told about.
        mine.revision = Some(changed_revision(checked_form(
            &mut session,
            f.wiki,
            mine.revision,
        )));
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), mine);
        assert!(
            matches!(&events[..], [Event::EntrySaved { .. }]),
            "{events:?}"
        );
        let events = flushed(&mut session);
        assert!(
            matches!(saves(&events).last(), Some(SaveEvent::Saved)),
            "{events:?}"
        );
        let saved = reopened(&f.path);
        let entry = saved.entry(f.wiki).unwrap();
        // The form's values are the entry's now (all of them, as with any edit)...
        assert_eq!(entry.summary.title, "Wiki");
        assert_eq!(entry.notes, "typed while it changed");
        // ...and the version the other program made is in the history.
        assert!(
            history_titles(&saved, f.wiki).contains(&"Theirs".to_owned()),
            "{:?}",
            history_titles(&saved, f.wiki)
        );
    }

    #[test]
    fn a_form_for_an_entry_that_another_program_binned_or_deleted_is_never_saved() {
        let dir = temp_dir("stale-gone");
        let (mut session, _, f) = unlocked(&dir);
        let mut for_wiki = same_as(&session, f.wiki);
        let wiki_revision = for_wiki.revision;
        let mut for_mail = same_as(&session, f.mail);
        let mail_revision = for_mail.revision;
        // Another program puts the wiki in the bin and deletes the mail for good.
        let mut other = reopened(&f.path);
        other.delete_entry(f.wiki).unwrap();
        other.delete_entry_permanently(f.mail).unwrap();
        other.save().unwrap();
        file_checked(&mut session, &f.path);
        assert_eq!(
            checked_form(&mut session, f.wiki, wiki_revision),
            Some(Stale::Binned)
        );
        assert_eq!(
            checked_form(&mut session, f.mail, mail_revision),
            Some(Stale::Deleted)
        );
        // "Save mine anyway" does not take an entry out of the bin or bring a deleted one back.
        for_wiki.title = "Back from the bin?".into();
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), for_wiki);
        assert_eq!(rejected_as(&events), Some(Stale::Binned));
        for_mail.title = "Back from the dead?".into();
        let events = save_entry(&mut session, FormTarget::Edit(f.mail), for_mail);
        assert_eq!(rejected_as(&events), Some(Stale::Deleted));
        let open = session.open.as_ref().unwrap();
        assert!(!open.vault.is_dirty());
        assert!(open.vault.is_in_recycle_bin(f.wiki).unwrap());
        assert_eq!(open.vault.entry(f.wiki).unwrap().summary.title, "Wiki");
        assert!(open.vault.entry(f.mail).is_err());
    }

    #[test]
    fn an_unrelated_change_of_the_file_leaves_a_form_as_it_is() {
        let dir = temp_dir("stale-unrelated");
        let (mut session, _, f) = unlocked(&dir);
        let mut mine = same_as(&session, f.wiki);
        let revision = mine.revision;
        other_program_adds(&f.path, "Another entry");
        let events = file_checked(&mut session, &f.path);
        assert_eq!(merged(&events).len(), 1, "{events:?}");
        assert_eq!(checked_form(&mut session, f.wiki, revision), None);
        mine.title = "Mine".into();
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), mine);
        assert!(
            matches!(&events[..], [Event::EntrySaved { .. }]),
            "{events:?}"
        );
    }

    #[test]
    fn a_merge_inside_a_save_refuses_the_form_of_an_entry_it_changed() {
        let dir = temp_dir("stale-in-save");
        let (mut session, _, f) = unlocked(&dir);
        // The form of the wiki is open (made now); the person's delete of another entry is
        // saved in the meantime, and that save merges what another program did to the wiki.
        let mut for_wiki = same_as(&session, f.wiki);
        other_program_renames(&f.path, f.wiki, "Theirs");
        let events = run(&mut session, Command::Action(EntryAction::Delete(f.mail)));
        assert!(matches!(&events[..], [Event::Mutated { .. }]), "{events:?}");
        let events = flushed(&mut session);
        assert_eq!(merged(&events).len(), 1, "the save merged: {events:?}");
        for_wiki.title = "Mine".into();
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), for_wiki);
        assert!(matches!(rejected_as(&events), Some(Stale::Changed { .. })));
        assert_eq!(
            session
                .open
                .as_ref()
                .unwrap()
                .vault
                .entry(f.wiki)
                .unwrap()
                .summary
                .title,
            "Theirs"
        );
    }

    // ---- a file that cannot be merged is not read at every look ----------------------------------

    #[test]
    fn a_file_that_was_refused_is_not_read_again_until_it_changes() {
        let dir = temp_dir("refused-once");
        let (mut session, _, f) = unlocked(&dir);
        other_program_changes_the_key(&f.path);
        for _ in 0..5 {
            file_checked(&mut session, &f.path);
        }
        assert_eq!(session.open.as_ref().unwrap().merge_tries, 1);
        // The file changes again (the key is changed once more): one more try, and one more word
        // of it.
        let mut other = opens_with_the_new_key(&f.path);
        other
            .set_credentials(Credentials::password("a newer master key"))
            .unwrap();
        other.save().unwrap();
        let events = file_checked(&mut session, &f.path);
        assert!(
            matches!(
                &events[..],
                [Event::DiskKeyChanged, Event::FileState(FileState::Changed)]
            ),
            "{events:?}"
        );
        assert_eq!(session.open.as_ref().unwrap().merge_tries, 2);
        file_checked(&mut session, &f.path);
        assert_eq!(session.open.as_ref().unwrap().merge_tries, 2);
    }

    #[test]
    fn a_file_that_is_missing_when_it_is_merged_is_not_taken_for_the_same() {
        let dir = temp_dir("merge-missing");
        let (mut session, _, f) = unlocked(&dir);
        other_program_adds(&f.path, "From elsewhere");
        let before = session.open.as_ref().unwrap().stamp;
        // The look found the file changed; by the time it is merged another program is
        // replacing it, and it is not there.
        let moved = dir.join("moved-away.kdbx");
        std::fs::rename(&f.path, &moved).unwrap();
        let events = run(
            &mut session,
            Command::FileChecked {
                path: f.path.clone(),
                state: FileState::Changed,
                seen: None,
            },
        );
        assert!(
            matches!(&events[..], [Event::FileState(FileState::Changed)]),
            "{events:?}"
        );
        assert_eq!(session.open.as_ref().unwrap().stamp, before);
        // The file is back: the next look merges it, and only then is it the same.
        std::fs::rename(&moved, &f.path).unwrap();
        let events = file_checked(&mut session, &f.path);
        assert_eq!(merged(&events).len(), 1, "{events:?}");
        assert!(
            matches!(events.last(), Some(Event::FileState(FileState::Same))),
            "{events:?}"
        );
        assert_eq!(
            session.open.as_ref().unwrap().stamp,
            stamp_of(&f.path),
            "the stamp is the file's now"
        );
    }

    // ---- the way out waits for a merge that is on its way ----------------------------------------

    #[test]
    fn a_change_of_the_master_password_counts_as_unsaved_work_until_it_is_done() {
        let change = || Command::ChangePassword {
            current: Zeroizing::new(PASSWORD.to_owned()),
            new: Zeroizing::new("the new one".to_owned()),
        };
        assert!(changes_vault(&change()));
        let dir = temp_dir("change-counts");
        let f = database(&dir);
        let (tx, rx) = channel();
        let worker = spawn_with(
            move |event| {
                let _ = tx.send(event);
            },
            || Session::with_board(Box::new(FakeBoard::default())),
        );
        worker.send(Command::Unlock(request(&f.path, PASSWORD)));
        let next = |what: &str| rx.recv_timeout(Duration::from_secs(60)).expect(what);
        while !matches!(next("unlocked"), Event::List(_)) {}
        assert!(!worker.has_unsaved());
        // A quit now must give the save the long wait.
        worker.send(change());
        assert!(worker.has_unsaved());
        while !matches!(next("changed"), Event::PasswordChanged) {}
        let started = Instant::now();
        while worker.has_unsaved() {
            assert!(started.elapsed() < Duration::from_secs(20), "stays unsaved");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(worker.shutdown(Duration::from_secs(10)));
    }

    #[test]
    fn a_look_at_the_file_counts_as_unsaved_work_until_it_is_dealt_with() {
        assert!(changes_vault(&Command::FileChecked {
            path: PathBuf::new(),
            state: FileState::Changed,
            seen: None,
        }));
        let dir = temp_dir("check-counts");
        let f = database(&dir);
        let mut stale = reopened(&f.path);
        other_program_renames(&f.path, f.wiki, "Mine");
        let (tx, rx) = channel();
        let worker = spawn_with(
            move |event| {
                let _ = tx.send(event);
            },
            || Session::with_board(Box::new(FakeBoard::default())),
        );
        worker.send(Command::Unlock(request(&f.path, PASSWORD)));
        let next = |what: &str| rx.recv_timeout(Duration::from_secs(60)).expect(what);
        while !matches!(next("unlocked"), Event::List(_)) {}
        stale_device_replaces_the_file(&mut stale, f.wiki);
        assert!(!worker.has_unsaved());
        // The answer of a look at the file is on its way: the merge and the save that it owes
        // must not be cut short by a quit, whose wait is 3 s when nothing is unsaved.
        worker.send(Command::FileChecked {
            path: f.path.clone(),
            state: FileState::Changed,
            seen: None,
        });
        assert!(worker.has_unsaved());
        // The thread's own look at the file counts as well, and the count goes back to nothing.
        worker.send(Command::CheckFile);
        let mut saved = false;
        while !saved {
            saved = matches!(next("saved after the merge"), Event::Save(SaveEvent::Saved));
        }
        let started = Instant::now();
        while worker.has_unsaved() {
            assert!(started.elapsed() < Duration::from_secs(20), "stays unsaved");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(worker.shutdown(Duration::from_secs(10)));
        assert!(history_titles(&reopened(&f.path), f.wiki).contains(&"Mine".to_owned()));
    }

    // ---- what a merge tells, from the vault -------------------------------------------------------

    #[test]
    fn a_conflict_in_a_database_that_keeps_no_history_says_that_nothing_kept_the_other_version() {
        let dir = temp_dir("no-history");
        let f = database(&dir);
        {
            let mut v = reopened(&f.path);
            assert!(v.set_history_limits(vault::HistoryLimits::new(Some(0), None)));
            v.save().unwrap();
        }
        let (mut session, _) = session();
        run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        other_program_renames(&f.path, f.wiki, "Theirs");
        let mut mine = same_as(&session, f.wiki);
        mine.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), mine);
        let events = flushed(&mut session);
        let notices = merged(&events);
        assert_eq!(notices.len(), 1, "{events:?}");
        let notice = notices[0].1;
        assert_eq!(notice.conflicts(), 1);
        assert!(notice.no_history);
        let text = notice.banner().unwrap();
        assert!(text.contains("keeps no history"), "{text}");
        assert!(!text.contains("in its history"), "{text}");
    }

    #[test]
    fn a_save_that_finds_the_same_conflict_twice_counts_it_once() {
        let dir = temp_dir("conflict-twice");
        let (mut session, _, f) = unlocked(&dir);
        let open = session.open.as_mut().unwrap();
        a_second_later();
        other_program_renames(&f.path, f.wiki, "Theirs");
        a_second_later();
        open.vault
            .update_entry(f.wiki, vault::EntryChanges::new().with_title("Mine"))
            .unwrap();
        // The first try merges and then (the file changing under it, as the vault would say) is
        // asked to go on: the second finds the conflict's entry again in the merge it makes.
        let mut calls = 0;
        let result = edit::save_with(&mut open.vault, 3, |vault| {
            calls += 1;
            if calls == 1 {
                vault.merge_from_file().unwrap();
                Err(Error::FileChanged)
            } else {
                vault.save()
            }
        });
        assert!(result.outcome.is_ok(), "{result:?}");
        let notice = result.merged.expect("a merge was made");
        assert_eq!(notice.conflicts(), 1, "{notice:?}");
    }

    // ---- what the way out says -------------------------------------------------------------------

    #[test]
    fn a_save_that_fails_with_only_owed_versions_does_not_blame_changes_of_the_person() {
        let dir = temp_dir("owed-only");
        let f = database(&dir);
        let mut stale = reopened(&f.path);
        other_program_renames(&f.path, f.wiki, "Mine");
        let (mut session, _) = session();
        run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        stale_device_replaces_the_file(&mut stale, f.wiki);
        file_checked(&mut session, &f.path);
        assert!(
            session
                .open
                .as_ref()
                .unwrap()
                .vault
                .has_versions_owed_to_the_file()
        );
        // The save of what is owed cannot be made (the folder is read-only).
        read_only(&dir, true);
        if std::fs::File::create(dir.join(".probe")).is_ok() {
            read_only(&dir, false);
            return; // not a place where a folder can be made unwritable (root)
        }
        let events = run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Quit)),
        );
        read_only(&dir, false);
        let Some(Event::CloseBlocked { failure, .. }) = events.last() else {
            panic!("{events:?}");
        };
        assert!(failure.owed_only, "{failure:?}");
        // A person's own change makes it "your changes" again.
        let mut submit = same_as(&session, f.mail);
        submit.title = "Typed".into();
        save_entry(&mut session, FormTarget::Edit(f.mail), submit);
        read_only(&dir, true);
        let events = run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Quit)),
        );
        read_only(&dir, false);
        let Some(Event::CloseBlocked { failure, .. }) = events.last() else {
            panic!("{events:?}");
        };
        assert!(!failure.owed_only, "{failure:?}");
    }

    #[test]
    fn a_second_change_made_while_the_form_says_the_entry_changed_is_refused_again() {
        let dir = temp_dir("stale-twice");
        let (mut session, _, f) = unlocked(&dir);
        let mut mine = same_as(&session, f.wiki);
        mine.notes = "typed while it changed".into();
        other_program_renames(&f.path, f.wiki, "Theirs");
        file_checked(&mut session, &f.path);
        let first = changed_revision(checked_form(&mut session, f.wiki, mine.revision));
        // The form says so; the person has not answered. The other program changes it again.
        a_second_later();
        other_program_renames(&f.path, f.wiki, "Theirs again");
        file_checked(&mut session, &f.path);
        // Asked against what the person was told about, the form hears of the newer change.
        let second = changed_revision(checked_form(&mut session, f.wiki, Some(first)));
        assert_ne!(first, second);
        assert_eq!(checked_form(&mut session, f.wiki, Some(second)), None);
        // "Save mine anyway" on the first answer is refused again, with the newer revision...
        mine.revision = Some(first);
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), mine.clone());
        assert_eq!(changed_revision(rejected_as(&events)), second);
        assert!(!session.open.as_ref().unwrap().vault.is_dirty());
        assert_eq!(
            session
                .open
                .as_ref()
                .unwrap()
                .vault
                .entry(f.wiki)
                .unwrap()
                .summary
                .title,
            "Theirs again"
        );
        // ...and taken once the person has been told about that one too.
        mine.revision = Some(second);
        let events = save_entry(&mut session, FormTarget::Edit(f.wiki), mine);
        assert!(
            matches!(&events[..], [Event::EntrySaved { .. }]),
            "{events:?}"
        );
        // A later move to the bin is another answer altogether.
        let mut other = reopened(&f.path);
        other.delete_entry(f.mail).unwrap();
        other.save().unwrap();
        file_checked(&mut session, &f.path);
        let events = flushed(&mut session);
        assert!(!saves(&events).is_empty(), "{events:?}");
    }

    #[test]
    fn a_later_bin_or_delete_changes_what_a_form_that_was_told_of_a_change_hears() {
        let dir = temp_dir("stale-then-gone");
        let (mut session, _, f) = unlocked(&dir);
        let mine = same_as(&session, f.wiki);
        other_program_renames(&f.path, f.wiki, "Theirs");
        file_checked(&mut session, &f.path);
        let told = changed_revision(checked_form(&mut session, f.wiki, mine.revision));
        a_second_later();
        let mut other = reopened(&f.path);
        other.delete_entry(f.wiki).unwrap();
        other.save().unwrap();
        file_checked(&mut session, &f.path);
        assert_eq!(
            checked_form(&mut session, f.wiki, Some(told)),
            Some(Stale::Binned)
        );
    }

    #[test]
    fn the_form_knows_whether_the_version_it_replaces_goes_to_the_history() {
        let dir = temp_dir("stale-kept");
        let f = database(&dir);
        let round = std::cell::Cell::new(0);
        let kept_with = |limits: vault::HistoryLimits| {
            round.set(round.get() + 1);
            let mut v = reopened(&f.path);
            assert!(v.set_history_limits(limits));
            v.save().unwrap();
            let (mut session, _) = session();
            run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
            let mine = same_as(&session, f.wiki);
            a_second_later();
            other_program_renames(&f.path, f.wiki, &format!("Theirs {}", round.get()));
            file_checked(&mut session, &f.path);
            match checked_form(&mut session, f.wiki, mine.revision) {
                Some(Stale::Changed { kept, .. }) => kept,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(kept_with(vault::HistoryLimits::new(None, None)), Kept::Yes);
        assert_eq!(
            kept_with(vault::HistoryLimits::new(Some(10), Some(6 * 1024 * 1024))),
            Kept::Yes
        );
        assert_eq!(
            kept_with(vault::HistoryLimits::new(Some(0), None)),
            Kept::No
        );
        assert_eq!(
            kept_with(vault::HistoryLimits::new(None, Some(0))),
            Kept::No
        );
        // A size limit that the entry may not fit.
        assert_eq!(
            kept_with(vault::HistoryLimits::new(None, Some(50))),
            Kept::Maybe
        );
    }

    #[test]
    fn a_size_limit_is_not_a_database_that_keeps_no_history() {
        let dir = temp_dir("size-limit-history");
        let f = database(&dir);
        {
            let mut v = reopened(&f.path);
            assert!(v.set_history_limits(vault::HistoryLimits::new(None, Some(10))));
            v.save().unwrap();
            assert!(!super::edit::keeps_no_history(&v));
            assert!(v.set_history_limits(vault::HistoryLimits::new(Some(0), None)));
            assert!(super::edit::keeps_no_history(&v));
        }
    }

    #[test]
    fn a_changed_master_key_with_only_owed_versions_says_so() {
        let dir = temp_dir("owed-key");
        let f = database(&dir);
        let mut stale = reopened(&f.path);
        other_program_renames(&f.path, f.wiki, "Mine");
        let (mut session, _) = session();
        run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        stale_device_replaces_the_file(&mut stale, f.wiki);
        file_checked(&mut session, &f.path);
        other_program_changes_the_key(&f.path);
        let events = run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Quit)),
        );
        let Some(Event::CloseBlocked { failure, .. }) = events.last() else {
            panic!("{events:?}");
        };
        assert_eq!(failure.kind, FailureKind::KeyChanged, "{failure:?}");
        assert!(failure.owed_only, "{failure:?}");
        assert!(
            failure
                .message
                .contains("versions of entries from this device"),
            "{}",
            failure.message
        );
        assert!(
            !failure.message.contains("your changes"),
            "{}",
            failure.message
        );
        // With a change of the person's own, it is "your changes".
        let mut submit = same_as(&session, f.mail);
        submit.title = "Typed".into();
        save_entry(&mut session, FormTarget::Edit(f.mail), submit);
        let events = run(
            &mut session,
            Command::Close(Origin::manual(1, Intent::Quit)),
        );
        let Some(Event::CloseBlocked { failure, .. }) = events.last() else {
            panic!("{events:?}");
        };
        assert!(
            !failure.owed_only && failure.message.contains("your changes"),
            "{failure:?}"
        );
    }

    #[test]
    fn a_copy_asked_for_without_an_open_database_is_answered() {
        let (mut session, _) = session();
        let events = run(
            &mut session,
            Command::SaveCopy {
                then: None,
                to: None,
            },
        );
        assert!(
            matches!(&events[..], [Event::CopySaved { result: Err(_), .. }]),
            "{events:?}"
        );
    }

    #[test]
    fn a_copy_that_cannot_be_next_to_the_database_goes_to_the_folder_the_session_was_given() {
        let dir = temp_dir("session-folder");
        let spare = temp_dir("session-spare");
        let (mut session, _, f) = unlocked(&dir);
        session.own_folder = Some(spare.to_path_buf());
        other_program_changes_the_key(&f.path);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        flushed(&mut session);
        // Next to the database cannot be written: its folder is gone (another program moved it).
        std::fs::remove_dir_all(&*dir).unwrap();
        // So the copy goes to the folder the session has, never to the real settings folder.
        let events = run(
            &mut session,
            Command::SaveCopy {
                then: None,
                to: None,
            },
        );
        let [
            Event::CopySaved {
                result: Ok(copy), ..
            },
        ] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(copy.place, Place::Own, "{copy:?}");
        assert!(spare.join("recovered").join(&copy.name).exists());
    }

    #[test]
    fn a_copy_to_a_picked_path_is_that_file_and_never_replaces_one() {
        let dir = temp_dir("picked");
        let elsewhere = temp_dir("picked-elsewhere");
        let (mut session, _, f) = unlocked(&dir);
        other_program_changes_the_key(&f.path);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        flushed(&mut session);
        let mut copy_to = |to: &Path, then| {
            run(
                &mut session,
                Command::SaveCopy {
                    then,
                    to: Some(to.to_path_buf()),
                },
            )
        };
        // A file that is there is left as it was, and the database is such a file.
        let taken = elsewhere.join("taken.kdbx");
        std::fs::write(&taken, b"theirs").unwrap();
        for path in [&taken, &f.path] {
            let before = std::fs::read(path).unwrap();
            let events = copy_to(path, Some(Origin::manual(1, Intent::Quit)));
            assert!(
                matches!(&events[..], [Event::CopySaved { result: Err(why), .. }]
                    if why.starts_with("Cannot write ") && why.ends_with("entity already exists")),
                "{events:?}"
            );
            assert_eq!(std::fs::read(path).unwrap(), before);
        }
        // Another folder, and the database's own: the copy is exactly there.
        for (to, place) in [
            (
                elsewhere.join("Mine.kdbx"),
                Place::Picked(elsewhere.join("Mine.kdbx")),
            ),
            (dir.join("Mine.kdbx"), Place::Beside),
        ] {
            let events = copy_to(&to, None);
            let [
                Event::CopySaved {
                    result: Ok(copy), ..
                },
            ] = &events[..]
            else {
                panic!("{events:?}");
            };
            assert_eq!((copy.name.as_str(), &copy.place), ("Mine.kdbx", &place));
            assert_eq!(reopened(&to).entry(f.wiki).unwrap().summary.title, "Mine");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&to).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
        }
        // With a lock or quit behind it, the vault is then closed.
        let events = copy_to(
            &elsewhere.join("Last.kdbx"),
            Some(Origin::manual(2, Intent::Lock)),
        );
        assert!(
            matches!(
                &events[..],
                [
                    Event::CopySaved { result: Ok(_), .. },
                    Event::Locked,
                    Event::Closed(_)
                ]
            ),
            "{events:?}"
        );
        assert!(!session.is_open());
    }

    fn delete_entry(session: &mut Session, entry: EntryId) {
        run(session, Command::Action(EntryAction::Delete(entry)));
        session.flush(&mut |_| {});
    }

    fn is_deleted(path: &Path, entry: EntryId) -> bool {
        let vault = Vault::open(path, &Credentials::password(PASSWORD)).unwrap();
        vault.is_in_recycle_bin(entry).unwrap()
    }

    #[test]
    fn save_as_moves_to_the_new_file_and_leaves_the_old_one() {
        let dir = temp_dir("save-as");
        let (mut session, _board, f) = unlocked(&dir);
        let old = std::fs::read(&f.path).unwrap();
        let new = dir.join("copy.kdbx");

        let events = run(&mut session, Command::SaveAs { path: new.clone() });
        let [
            Event::Save(SaveEvent::Saving),
            Event::SavedAs {
                path, file_name, ..
            },
            Event::Save(SaveEvent::Saved),
            Event::FileState(FileState::Same),
        ] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(path, &new);
        assert_eq!(file_name, "copy.kdbx");
        let probe = session.file_probe().unwrap();
        assert_eq!(probe.path, new);
        assert_eq!(probe.state(), FileState::Same);

        // Later saves go to the new file.
        delete_entry(&mut session, f.wiki);
        assert!(is_deleted(&new, f.wiki));
        assert_eq!(std::fs::read(&f.path).unwrap(), old);
    }

    #[test]
    fn save_as_that_fails_stays_on_the_old_file() {
        let dir = temp_dir("save-as-fails");
        let (mut session, _board, f) = unlocked(&dir);
        let old = std::fs::read(&f.path).unwrap();
        let new = dir.join("no-such-folder").join("copy.kdbx");

        let events = run(&mut session, Command::SaveAs { path: new.clone() });
        let [
            Event::Save(SaveEvent::Saving),
            Event::Notice(message),
            Event::Save(SaveEvent::Abandoned),
        ] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert!(message.starts_with("Cannot save as copy.kdbx"), "{message}");
        assert!(
            message.ends_with("Still working in test.kdbx."),
            "{message}"
        );
        assert_eq!(session.file_probe().unwrap().path, f.path);
        assert!(!session.has_unsaved());
        assert_eq!(std::fs::read(&f.path).unwrap(), old);
        assert!(!new.exists());

        delete_entry(&mut session, f.wiki);
        assert!(is_deleted(&f.path, f.wiki));
    }

    #[test]
    fn save_as_onto_the_own_file_does_not_overwrite_a_changed_master_key() {
        let dir = temp_dir("save-as-own");
        let (mut session, _board, f) = unlocked(&dir);
        // Another program changes the master key.
        let mut other = Vault::open(&f.path, &Credentials::password(PASSWORD)).unwrap();
        other
            .set_credentials(Credentials::password("another key"))
            .unwrap();
        other.save().unwrap();
        let theirs = std::fs::read(&f.path).unwrap();
        run(&mut session, Command::Action(EntryAction::Delete(f.wiki)));

        let events = run(
            &mut session,
            Command::SaveAs {
                path: f.path.clone(),
            },
        );
        assert!(
            events.iter().any(|e| matches!(
                e,
                Event::Save(SaveEvent::Failed(failure)) if failure.kind == FailureKind::KeyChanged
            )),
            "{events:?}"
        );
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
    }

    fn change_password(session: &mut Session, current: &str, new: &str) -> Vec<Event> {
        run(
            session,
            Command::ChangePassword {
                current: Zeroizing::new(current.to_owned()),
                new: Zeroizing::new(new.to_owned()),
            },
        )
    }

    fn refusal(events: &[Event]) -> PasswordRefusal {
        events
            .iter()
            .find_map(|e| match e {
                Event::PasswordNotChanged(why) => Some(why.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no refusal in {events:?}"))
    }

    fn opens_with(path: &Path, password: &str) -> bool {
        Vault::open(path, &Credentials::password(password)).is_ok()
    }

    /// Every name in the folder, hidden ones too, sorted.
    fn folder_names(folder: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(folder)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_changed_master_password_is_the_one_every_later_save_and_unlock_uses() {
        let dir = temp_dir("change-password");
        let (mut session, _board, f) = unlocked(&dir);
        let names = folder_names(&dir);
        let events = change_password(&mut session, PASSWORD, "the new one");
        assert!(
            matches!(
                events.as_slice(),
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Saved),
                    Event::PasswordChanged
                ]
            ),
            "{events:?}"
        );
        assert!(!session.has_unsaved());
        // Our own write is not taken for a change by another program.
        assert_eq!(session.file_probe().unwrap().state(), FileState::Same);
        assert!(opens_with(&f.path, "the new one"));
        assert!(!opens_with(&f.path, PASSWORD));
        // No copy of the old file is left: nothing new, and nothing opens with the old password.
        assert_eq!(folder_names(&dir), names);
        for name in folder_names(&dir) {
            assert!(!opens_with(&dir.join(&name), PASSWORD), "{name}");
        }

        // The next ordinary save.
        delete_entry(&mut session, f.wiki);
        let vault = Vault::open(&f.path, &Credentials::password("the new one")).unwrap();
        assert!(vault.is_in_recycle_bin(f.wiki).unwrap());

        // A merge of what another program wrote with the new password, and the next unlock.
        let mut other = Vault::open(&f.path, &Credentials::password("the new one")).unwrap();
        let root = other.groups().root.id;
        other
            .add_entry(root, vault::NewEntry::new("From elsewhere"))
            .unwrap();
        other.save().unwrap();
        delete_entry(&mut session, f.mail);
        assert!(!session.has_unsaved());
        let merged = Vault::open(&f.path, &Credentials::password("the new one")).unwrap();
        assert!(
            merged
                .entries(Filter::All)
                .iter()
                .any(|e| e.title == "From elsewhere"),
        );
        run(&mut session, Command::Lock);
        let events = run(
            &mut session,
            Command::Unlock(request(&f.path, "the new one")),
        );
        assert!(matches!(events[0], Event::Unlocked(_)), "{events:?}");
    }

    #[test]
    fn a_wrong_current_password_or_an_empty_new_one_changes_nothing() {
        let dir = temp_dir("change-password-refused");
        let (mut session, _board, f) = unlocked(&dir);
        let before = std::fs::read(&f.path).unwrap();

        let events = change_password(&mut session, "not it", "the new one");
        assert_eq!(refusal(&events), PasswordRefusal::WrongPassword);
        assert_eq!(events.len(), 1, "no save was tried: {events:?}");

        let events = change_password(&mut session, PASSWORD, "");
        assert!(
            matches!(refusal(&events), PasswordRefusal::Failed(_)),
            "{events:?}"
        );
        assert!(!session.has_unsaved());
        assert_eq!(std::fs::read(&f.path).unwrap(), before);
        // The vault still has the old one.
        let events = change_password(&mut session, "the new one", "another");
        assert_eq!(refusal(&events), PasswordRefusal::WrongPassword);

        run(&mut session, Command::Lock);
        let events = change_password(&mut session, PASSWORD, "the new one");
        assert!(
            matches!(refusal(&events), PasswordRefusal::Failed(_)),
            "{events:?}"
        );
        assert_eq!(std::fs::read(&f.path).unwrap(), before);
    }

    #[test]
    fn a_password_change_on_a_database_with_a_key_file_keeps_it() {
        let dir = temp_dir("change-password-key-file");
        let key = dir.join("test.key");
        std::fs::write(&key, b"some key file content").unwrap();
        let credentials = |password: &str| {
            Credentials::password(password).with_key_file(b"some key file content".to_vec())
        };
        let path = dir.join("keyed.kdbx");
        Vault::create(&credentials(PASSWORD), "Keyed")
            .unwrap()
            .save_as(&path)
            .unwrap();
        let (mut session, _board) = session();
        let mut unlock = request(&path, PASSWORD);
        unlock.key_file = Some(key);
        run(&mut session, Command::Unlock(unlock));

        let events = change_password(&mut session, PASSWORD, "the new one");
        assert!(events.iter().any(|e| matches!(e, Event::PasswordChanged)));
        assert!(Vault::open(&path, &credentials("the new one")).is_ok());
        assert!(!opens_with(&path, "the new one"));
        assert!(Vault::open(&path, &credentials(PASSWORD)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_password_change_that_cannot_be_saved_leaves_the_old_password_and_the_unsaved_changes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("change-password-failed");
        let (mut session, _board, f) = unlocked(&dir);
        let before = std::fs::read(&f.path).unwrap();
        std::fs::set_permissions(&*dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        if std::fs::write(dir.join("probe"), b"x").is_ok() {
            return; // root writes anyway
        }

        // Nothing unsaved: nothing is left behind, not even a failed save.
        let events = change_password(&mut session, PASSWORD, "the new one");
        assert!(
            matches!(
                events.as_slice(),
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Abandoned),
                    Event::PasswordNotChanged(PasswordRefusal::Failed(message))
                ] if message.starts_with("Cannot write")
            ),
            "{events:?}"
        );
        assert!(!session.has_unsaved());
        assert_eq!(std::fs::read(&f.path).unwrap(), before);

        // With a save that has failed already: it is said again, and stays unsaved.
        run(&mut session, Command::Action(EntryAction::Delete(f.wiki)));
        flushed(&mut session);
        let events = change_password(&mut session, PASSWORD, "the new one");
        assert!(
            matches!(
                events.as_slice(),
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Failed(_)),
                    Event::PasswordNotChanged(_)
                ]
            ),
            "{events:?}"
        );
        assert!(session.has_unsaved());

        // Once the folder can be written, the next save uses the old password.
        std::fs::set_permissions(&*dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        run(&mut session, Command::Retry);
        assert!(!session.has_unsaved());
        assert!(is_deleted(&f.path, f.wiki), "opens with the old password");
        assert!(!opens_with(&f.path, "the new one"));
    }

    #[test]
    fn unsaved_changes_go_out_with_the_password_change() {
        let dir = temp_dir("change-password-unsaved");
        let (mut session, _board, f) = unlocked(&dir);
        // In one batch: the change to an entry is not flushed yet.
        run(&mut session, Command::Action(EntryAction::Delete(f.wiki)));
        assert!(session.has_unsaved());
        change_password(&mut session, PASSWORD, "the new one");
        assert!(!session.has_unsaved());
        assert!(flushed(&mut session).is_empty());
        let vault = Vault::open(&f.path, &Credentials::password("the new one")).unwrap();
        assert!(vault.is_in_recycle_bin(f.wiki).unwrap());
    }

    #[test]
    fn a_password_change_takes_in_what_another_program_wrote_and_says_so() {
        let dir = temp_dir("change-password-merge");
        let (mut session, _board, f) = unlocked(&dir);
        add_elsewhere(&f.path, "From elsewhere");
        let events = change_password(&mut session, PASSWORD, "the new one");
        assert!(
            matches!(
                events.as_slice(),
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Merged { .. },
                    Event::Save(SaveEvent::Saved),
                    Event::PasswordChanged
                ]
            ),
            "{events:?}"
        );
        assert_eq!(session.file_probe().unwrap().state(), FileState::Same);
        let vault = Vault::open(&f.path, &Credentials::password("the new one")).unwrap();
        assert!(
            vault
                .entries(Filter::All)
                .iter()
                .any(|e| e.title == "From elsewhere")
        );
    }

    #[test]
    fn a_password_change_does_not_overwrite_a_changed_master_key() {
        let dir = temp_dir("change-password-elsewhere");
        let (mut session, _board, f) = unlocked(&dir);
        let mut other = Vault::open(&f.path, &Credentials::password(PASSWORD)).unwrap();
        other.change_password("another key").unwrap();
        let theirs = std::fs::read(&f.path).unwrap();

        let events = change_password(&mut session, PASSWORD, "the new one");
        assert!(
            matches!(
                refusal(&events),
                PasswordRefusal::Failed(message) if message.contains("cannot be changed here")
            ),
            "{events:?}"
        );
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
        assert!(!session.has_unsaved());
    }

    /// Leave a copy that waits for the database at `path`, as a lock that cannot save does:
    /// with an entry `title` that the file does not have. Returns the copy.
    fn keep_copy_with(path: &Path, own: &Path, title: &str) -> PathBuf {
        keep_copy_of(reopened(path), own, title)
    }

    /// [`keep_copy_with`] from a vault that is open already, under whatever key it has.
    fn keep_copy_of(mut vault: Vault, own: &Path, title: &str) -> PathBuf {
        let before = waiting_copies(own);
        let options = vault.save_options().clone();
        vault.set_save_options(options.with_own_folder(Some(own.to_path_buf())));
        let root = vault.groups().root.id;
        vault.add_entry(root, vault::NewEntry::new(title)).unwrap();
        assert!(vault.keep_waiting_copy().unwrap());
        let new: Vec<_> = waiting_copies(own)
            .into_iter()
            .filter(|copy| !before.contains(copy))
            .collect();
        assert_eq!(new.len(), 1, "{new:?}");
        new.into_iter().next().unwrap()
    }

    /// Cut a copy short: its header opens with the password, its data does not, so it is not
    /// taken for one of another key.
    fn damage(copy: &Path) -> Vec<u8> {
        let mut bytes = std::fs::read(copy).unwrap();
        bytes.truncate(bytes.len() - 40);
        std::fs::write(copy, &bytes).unwrap();
        bytes
    }

    const COPY_UNREAD: &str =
        "Earlier unsaved changes could not be read. The password was not changed.";

    #[test]
    fn a_password_change_is_refused_over_a_copy_that_cannot_be_read() {
        let dir = temp_dir("change-password-damaged-copy");
        let own = temp_dir("change-password-damaged-copy-own");
        let (mut session, _board, f) = unlocked_with(&dir, &own);
        let copy = keep_copy_with(&f.path, &own, "Only in the copy");
        let kept = damage(&copy);
        let before = std::fs::read(&f.path).unwrap();

        let events = change_password(&mut session, PASSWORD, "the new one");
        assert!(
            matches!(
                events.as_slice(),
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Abandoned),
                    Event::PasswordNotChanged(PasswordRefusal::Failed(message))
                ] if message == COPY_UNREAD
            ),
            "{events:?}"
        );
        assert!(flushed(&mut session).is_empty());
        assert!(!session.has_unsaved());
        assert_eq!(std::fs::read(&f.path).unwrap(), before);
        assert!(opens_with(&f.path, PASSWORD));
        assert!(!opens_with(&f.path, "the new one"));
        assert_eq!(waiting_copies(&own), std::slice::from_ref(&copy));
        assert_eq!(std::fs::read(&copy).unwrap(), kept);
        // The vault has the old password too.
        let events = change_password(&mut session, "the new one", "another");
        assert_eq!(refusal(&events), PasswordRefusal::WrongPassword);
    }

    #[test]
    fn a_password_change_takes_in_a_waiting_copy_first() {
        let dir = temp_dir("change-password-copy");
        let own = temp_dir("change-password-copy-own");
        let (mut session, _board, f) = unlocked_with(&dir, &own);
        keep_copy_with(&f.path, &own, "Only in the copy");

        let events = change_password(&mut session, PASSWORD, "the new one");
        assert!(
            matches!(
                events.as_slice(),
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Merged { notice, .. },
                    Event::Save(SaveEvent::Saved),
                    Event::PasswordChanged
                ] if *notice == MergeNotice::default()
            ),
            "{events:?}"
        );
        assert!(flushed(&mut session).is_empty());
        assert!(!session.has_unsaved());
        assert!(waiting_copies(&own).is_empty(), "the copy is gone");
        let vault = Vault::open(&f.path, &Credentials::password("the new one")).unwrap();
        assert!(
            vault
                .entries(Filter::All)
                .iter()
                .any(|e| e.title == "Only in the copy")
        );
        assert!(!opens_with(&f.path, PASSWORD));
    }

    #[test]
    fn a_password_change_with_no_copy_waiting_goes_on() {
        let dir = temp_dir("change-password-no-copy");
        let own = temp_dir("change-password-no-copy-own");
        let (mut session, _board, f) = unlocked_with(&dir, &own);

        let events = change_password(&mut session, PASSWORD, "the new one");
        assert!(
            matches!(
                events.as_slice(),
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Saved),
                    Event::PasswordChanged
                ]
            ),
            "{events:?}"
        );
        assert!(opens_with(&f.path, "the new one"));
    }

    #[test]
    fn a_refused_password_change_keeps_what_a_good_copy_brought() {
        let dir = temp_dir("change-password-two-copies");
        let own = temp_dir("change-password-two-copies-own");
        let (mut session, _board, f) = unlocked_with(&dir, &own);
        keep_copy_with(&f.path, &own, "From the good copy");
        let damaged = keep_copy_with(&f.path, &own, "From the damaged copy");
        let kept = damage(&damaged);
        let before = std::fs::read(&f.path).unwrap();

        let events = change_password(&mut session, PASSWORD, "the new one");
        assert!(
            matches!(
                events.as_slice(),
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Merged { .. },
                    Event::Save(SaveEvent::Abandoned),
                    Event::PasswordNotChanged(PasswordRefusal::Failed(message))
                ] if message == COPY_UNREAD
            ),
            "{events:?}"
        );
        // The refusal writes nothing; the save after the batch writes what was taken in.
        assert_eq!(std::fs::read(&f.path).unwrap(), before);
        assert_eq!(waiting_copies(&own).len(), 2);
        assert!(session.has_unsaved());
        let listing = list(run(&mut session, view(Scope::All, "")));
        assert!(titles(&listing).contains(&"From the good copy"));

        assert_eq!(
            saves(&flushed(&mut session)),
            [SaveEvent::Saving, SaveEvent::Saved]
        );
        assert!(!session.has_unsaved());
        assert!(has_entry(&f.path, "From the good copy"));
        assert!(!opens_with(&f.path, "the new one"));
        assert_eq!(waiting_copies(&own), std::slice::from_ref(&damaged));
        assert_eq!(std::fs::read(&damaged).unwrap(), kept);
    }

    #[cfg(unix)]
    #[test]
    fn a_password_change_that_cannot_be_saved_keeps_the_copy_it_took_in() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("change-password-copy-failed");
        let own = temp_dir("change-password-copy-failed-own");
        let (mut session, _board, f) = unlocked_with(&dir, &own);
        keep_copy_with(&f.path, &own, "Only in the copy");
        std::fs::set_permissions(&*dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        if std::fs::write(dir.join("probe"), b"x").is_ok() {
            return; // root writes anyway
        }

        let events = change_password(&mut session, PASSWORD, "the new one");
        assert!(
            matches!(refusal(&events), PasswordRefusal::Failed(_)),
            "{events:?}"
        );
        assert!(session.has_unsaved());
        assert_eq!(waiting_copies(&own).len(), 1);

        // The save after the batch fails like any other.
        let events = flushed(&mut session);
        assert!(
            matches!(
                events.as_slice(),
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Failed(_))
                ]
            ),
            "{events:?}"
        );
        assert!(session.has_unsaved());
        assert_eq!(waiting_copies(&own).len(), 1);

        // Once the folder can be written, the next save uses the old password.
        std::fs::set_permissions(&*dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        run(&mut session, Command::Retry);
        assert!(!session.has_unsaved());
        assert!(has_entry(&f.path, "Only in the copy"));
        assert!(waiting_copies(&own).is_empty());
    }

    #[test]
    fn a_password_change_over_a_key_changed_elsewhere_leaves_the_waiting_copy() {
        let dir = temp_dir("change-password-copy-new-key");
        let own = temp_dir("change-password-copy-new-key-own");
        let (mut session, _board, f) = unlocked_with(&dir, &own);
        // Another program gives the file a new key, then keeps a copy under that key.
        let mut other = reopened(&f.path);
        other.change_password("another key").unwrap();
        let theirs = std::fs::read(&f.path).unwrap();
        let copy = keep_copy_of(other, &own, "Only in the copy");
        let kept = std::fs::read(&copy).unwrap();

        let events = change_password(&mut session, PASSWORD, "the new one");
        assert!(
            matches!(
                events.as_slice(),
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Abandoned),
                    Event::PasswordNotChanged(PasswordRefusal::Failed(message))
                ] if message.contains("cannot be changed here")
            ),
            "{events:?}"
        );
        assert!(flushed(&mut session).is_empty());
        assert!(!session.has_unsaved());
        assert_eq!(waiting_copies(&own), std::slice::from_ref(&copy));
        assert_eq!(std::fs::read(&copy).unwrap(), kept);
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
    }

    /// Another program adds an entry to the file.
    fn add_elsewhere(path: &Path, title: &str) {
        let mut other = Vault::open(path, &Credentials::password(PASSWORD)).unwrap();
        let root = other.groups().root.id;
        other.add_entry(root, vault::NewEntry::new(title)).unwrap();
        other.save().unwrap();
    }

    fn has_entry(path: &Path, title: &str) -> bool {
        let (mut session, _board) = session();
        run(&mut session, Command::Unlock(request(path, PASSWORD)));
        let listing = list(run(&mut session, view(Scope::All, "")));
        titles(&listing).contains(&title)
    }

    #[test]
    fn save_as_over_another_file_replaces_it_and_keeps_no_copy() {
        let dir = temp_dir("save-as-over");
        let (mut session, _board, f) = unlocked(&dir);
        let other = dir.join("other.kdbx");
        Vault::create(&Credentials::password("unrelated"), "Other")
            .unwrap()
            .save_as(&other)
            .unwrap();
        let replaced = std::fs::read(&other).unwrap();
        let names = folder_names(&dir);

        let events = run(
            &mut session,
            Command::SaveAs {
                path: other.clone(),
            },
        );
        assert!(matches!(events[1], Event::SavedAs { .. }), "{events:?}");
        assert_eq!(folder_names(&dir), names, "no copy of the replaced file");
        assert_ne!(std::fs::read(&other).unwrap(), replaced);
        Vault::open(&other, &Credentials::password(PASSWORD)).unwrap();
        assert_eq!(session.file_probe().unwrap().path, other);
        assert!(f.path.exists());
    }

    #[test]
    fn save_as_takes_along_what_another_program_wrote_to_the_old_file() {
        let dir = temp_dir("save-as-merge");
        let (mut session, _board, f) = unlocked(&dir);
        add_elsewhere(&f.path, "Added elsewhere");
        let theirs = std::fs::read(&f.path).unwrap();
        let new = dir.join("copy.kdbx");

        let events = run(&mut session, Command::SaveAs { path: new.clone() });
        assert!(
            events.iter().any(|e| matches!(e, Event::SavedAs { .. })),
            "{events:?}"
        );
        assert!(has_entry(&new, "Added elsewhere"));
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
    }

    #[test]
    fn save_as_works_when_the_old_files_master_key_was_changed() {
        let dir = temp_dir("save-as-new-key");
        let (mut session, _board, f) = unlocked(&dir);
        let mut other = Vault::open(&f.path, &Credentials::password(PASSWORD)).unwrap();
        other
            .set_credentials(Credentials::password("another key"))
            .unwrap();
        other.save().unwrap();
        let theirs = std::fs::read(&f.path).unwrap();
        let new = dir.join("copy.kdbx");

        let events = run(&mut session, Command::SaveAs { path: new.clone() });
        assert!(
            events.iter().any(|e| matches!(e, Event::SavedAs { .. })),
            "{events:?}"
        );
        // The banner about the master key is taken back by `Same`; the lasting message follows.
        let [
            ..,
            Event::Save(SaveEvent::Saved),
            Event::FileState(FileState::Same),
            Event::LeftBehind(message),
        ] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(
            message,
            "Changes another program made to test.kdbx are not in copy.kdbx: its master key \
             was changed."
        );
        Vault::open(&new, &Credentials::password(PASSWORD)).unwrap();
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
    }

    /// The old file was overwritten with what cannot be read: saving elsewhere is the way to
    /// rescue the open database, and the person is told what is not in the new file.
    #[test]
    fn save_as_goes_on_when_the_changed_old_file_cannot_be_read() {
        let dir = temp_dir("save-as-unreadable");
        let (mut session, _board, f) = unlocked(&dir);
        std::fs::write(&f.path, b"garbage").unwrap();
        let new = dir.join("copy.kdbx");

        // A first try that fails remembers the refusal of the file; the next reads it again.
        run(
            &mut session,
            Command::SaveAs {
                path: dir.join("no-such-folder").join("copy.kdbx"),
            },
        );
        assert_eq!(session.open.as_ref().unwrap().merge_tries, 2);
        let events = run(&mut session, Command::SaveAs { path: new.clone() });
        assert_eq!(session.open.as_ref().unwrap().merge_tries, 4);
        // The message is last, after the database has moved, and no toast goes with it.
        let [
            Event::Save(SaveEvent::Saving),
            Event::SavedAs { .. },
            Event::Save(SaveEvent::Saved),
            Event::FileState(FileState::Same),
            Event::LeftBehind(message),
        ] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(
            message,
            "Changes another program made to test.kdbx are not in copy.kdbx: test.kdbx could \
             not be merged."
        );
        assert_eq!(session.file_probe().unwrap().path, new);
        assert!(has_entry(&new, "Wiki"));
        assert_eq!(std::fs::read(&f.path).unwrap(), b"garbage");
    }

    #[test]
    fn save_as_takes_along_a_file_that_can_be_read_the_second_time() {
        let dir = temp_dir("save-as-second-try");
        let (mut session, _board, f) = unlocked(&dir);
        add_elsewhere(&f.path, "Added elsewhere");
        let whole = std::fs::read(&f.path).unwrap();
        // Half written when it is read first.
        std::fs::write(&f.path, &whole[..whole.len() / 2]).unwrap();
        let path = f.path.clone();
        session.open.as_mut().unwrap().before_retry = Some(Box::new(move || {
            std::fs::write(path, whole).unwrap();
        }));
        let new = dir.join("copy.kdbx");

        let events = run(&mut session, Command::SaveAs { path: new.clone() });
        assert!(
            events.iter().any(|e| matches!(e, Event::SavedAs { .. })),
            "{events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::LeftBehind(_) | Event::Notice(_))),
            "{events:?}"
        );
        assert_eq!(session.open.as_ref().unwrap().merge_tries, 2);
        assert!(has_entry(&new, "Added elsewhere"));
    }

    #[cfg(unix)]
    #[test]
    fn save_as_reads_again_a_file_that_was_refused_and_looks_the_same() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("save-as-permissions");
        let (mut session, _board, f) = unlocked(&dir);
        add_elsewhere(&f.path, "Added elsewhere");
        let mode = |mode| {
            std::fs::set_permissions(&f.path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o000);
        file_checked(&mut session, &f.path);
        assert!(session.open.as_ref().unwrap().merge_refused.is_some());
        mode(0o600);
        let new = dir.join("copy.kdbx");

        let events = run(&mut session, Command::SaveAs { path: new.clone() });
        assert!(
            !events.iter().any(|e| matches!(e, Event::LeftBehind(_))),
            "{events:?}"
        );
        assert!(has_entry(&new, "Added elsewhere"));
    }

    #[test]
    fn save_as_stops_while_another_program_is_saving_the_old_file() {
        let dir = temp_dir("save-as-busy");
        let app = temp_dir("save-as-busy-app");
        let (mut session, _board, f) = unlocked_with(&dir, &app);
        add_elsewhere(&f.path, "Added elsewhere");
        // The other program holds the lock of a save.
        // (Every lock there can be: which one the file has is not for the test to know.)
        std::fs::create_dir_all(app.join("locks")).unwrap();
        let _locks: Vec<std::fs::File> = (0..64)
            .map(|slot| {
                let lock = std::fs::File::create(app.join(format!("locks/{slot:02x}.lock")));
                let lock = lock.unwrap();
                lock.lock().unwrap();
                lock
            })
            .collect();
        let vault = &mut session.open.as_mut().unwrap().vault;
        let mut options = vault.save_options().clone();
        options.lock_timeout = std::time::Duration::ZERO;
        vault.set_save_options(options);
        let new = dir.join("copy.kdbx");

        let events = run(&mut session, Command::SaveAs { path: new.clone() });
        assert!(
            events.iter().any(|e| matches!(
                e,
                Event::Notice(message) if message
                    == "Cannot save as copy.kdbx: the file is being changed by another program. \
                        Still working in test.kdbx."
            )),
            "{events:?}"
        );
        assert_eq!(
            saves(&events),
            [SaveEvent::Saving, SaveEvent::Abandoned],
            "{events:?}"
        );
        assert!(!new.exists());
        assert_eq!(session.file_probe().unwrap().path, f.path);
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_save_as_keeps_the_unsaved_changes_for_the_old_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("save-as-dirty");
        let (mut session, _board, f) = unlocked(&dir);
        let mode = |mode| {
            std::fs::set_permissions(&*dir, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o555);
        delete_entry(&mut session, f.wiki);
        assert!(session.has_unsaved());

        let events = run(
            &mut session,
            Command::SaveAs {
                path: dir.join("copy.kdbx"),
            },
        );
        // The failure that was showing is what shows again, not "Saving…".
        assert!(
            matches!(
                &events[..],
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Notice(_),
                    Event::Save(SaveEvent::Failed(_)),
                ]
            ),
            "{events:?}"
        );
        assert!(session.has_unsaved());

        mode(0o755);
        run(&mut session, Command::Retry);
        assert!(!session.has_unsaved());
        assert!(is_deleted(&f.path, f.wiki));
        assert!(!dir.join("copy.kdbx").exists());
    }

    #[cfg(unix)]
    mod browser_questions {
        use super::*;

        fn ask<T>(session: &mut Session, command: impl FnOnce(Sender<T>) -> Command) -> T {
            let (reply, answer) = mpsc::channel();
            let events = run(session, command(reply));
            assert!(events.is_empty(), "nothing reaches the UI: {events:?}");
            answer.try_recv().expect("an answer")
        }

        fn browser_logins(session: &mut Session, url: &str) -> Option<BrowserLogins> {
            let url = url.to_owned();
            ask(session, |reply| Command::BrowserLogins { url, reply })
        }

        fn browser_login(session: &mut Session, url: &str, entry: &str) -> BrowserLoginAnswer {
            let (url, entry) = (url.to_owned(), entry.to_owned());
            ask(session, |reply| Command::BrowserLogin { url, entry, reply })
        }

        #[test]
        fn a_browser_is_told_nothing_while_no_database_is_open() {
            let dir = temp_dir("browser-locked");
            let (mut session, _) = session();
            let locked = |session: &mut Session| {
                assert!(!ask(session, |reply| Command::BrowserState { reply }));
                assert!(browser_logins(session, "https://bank.example/").is_none());
                let id = "01234567-89ab-cdef-0123-456789abcdef";
                assert!(matches!(
                    browser_login(session, "https://bank.example/", id),
                    BrowserLoginAnswer::Locked
                ));
            };
            locked(&mut session);
            let f = database(&dir);
            run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
            assert!(ask(&mut session, |reply| Command::BrowserState { reply }));
            run(&mut session, Command::Lock);
            locked(&mut session);
        }

        #[test]
        fn a_page_lists_its_entries_and_a_password_is_given_only_for_a_matching_page() {
            let dir = temp_dir("browser-open");
            let (mut session, board, _) = unlocked(&dir);
            let found = browser_logins(&mut session, "https://mail.example/in").unwrap();
            let page = found.page.unwrap();
            assert_eq!((page.host.as_str(), page.site), ("mail.example", None));
            assert_eq!(found.matches.len(), 1);
            let mail = &found.matches[0];
            assert_eq!(
                (mail.title.as_str(), mail.user_name.as_str()),
                ("Mail", "ann@work")
            );
            assert!(!format!("{:?}", found.matches).contains("hunter2"));
            let id = mail.id.to_string();

            let answer = browser_login(&mut session, "https://mail.example/", &id);
            assert!(!format!("{answer:?}").contains("hunter2"));
            let BrowserLoginAnswer::Found {
                user_name,
                password,
                kind,
            } = answer
            else {
                panic!("no password for the entry's own page");
            };
            assert_eq!(user_name, "ann@work");
            assert_eq!(password.expose(), "hunter2-very-secret");
            assert_eq!(kind, vault::MatchKind::ExactHost);

            for (url, entry) in [
                ("https://bank.example/", id.as_str()),
                ("https://mail.example.evil.io/", &id),
                ("http://mail.example/", &id),
                ("about:blank", &id),
                ("https://mail.example/", "not an id"),
                ("https://mail.example/", ""),
                (
                    "https://mail.example/",
                    "01234567-89ab-cdef-0123-456789abcdef",
                ),
            ] {
                assert!(
                    matches!(
                        browser_login(&mut session, url, entry),
                        BrowserLoginAnswer::NoMatch
                    ),
                    "{url} {entry}"
                );
            }
            let none = browser_logins(&mut session, "file:///x").unwrap();
            assert!(none.page.is_none() && none.matches.is_empty());
            assert_eq!(board.0.borrow().text, None, "nothing was copied");
            assert!(session.deadline().is_none());
        }

        #[test]
        fn a_browsers_question_does_not_keep_a_list_request_from_being_dropped() {
            let (reply, _answer) = mpsc::channel();
            let kept = coalesce(vec![
                view(Scope::All, "g"),
                Command::BrowserState {
                    reply: reply.clone(),
                },
                view(Scope::All, "gi"),
                Command::BrowserState { reply },
            ]);
            assert_eq!(kept.len(), 3);
            assert!(matches!(&kept[1], Command::Browse(v) if v.query == "gi"));
            assert!(!changes_vault(&kept[0]));
        }

        #[test]
        fn a_handle_asks_the_thread_and_takes_a_thread_that_is_gone_for_locked() {
            let dir = temp_dir("browser-handle");
            let f = database(&dir);
            let worker = spawn_with(
                |_| {},
                || Session::with_board(Box::new(FakeBoard::default())),
            );
            let handle = worker.browser_handle();
            assert!(!handle.is_open());
            worker.send(Command::Unlock(request(&f.path, PASSWORD)));
            assert!(handle.is_open(), "answered after the unlock");
            assert_eq!(
                handle
                    .logins("https://bank.example/")
                    .unwrap()
                    .matches
                    .len(),
                1
            );
            assert!(worker.shutdown(Duration::from_secs(10)));
            assert!(!handle.is_open());
            assert!(handle.logins("https://bank.example/").is_none());
            assert!(matches!(
                handle.login("https://bank.example/", "x"),
                BrowserLoginAnswer::Locked
            ));
        }
    }
}
