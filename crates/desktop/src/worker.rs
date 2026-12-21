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

mod edit;
mod recovery;
pub use edit::{
    EntryAction, FailureKind, ForeverWhy, FormError, FormSeed, FormSpot, FormTarget, GroupChoice,
    Intent, Rejection, Resolution, SaveEvent, SaveFailure, Submit, SubmitField, TotpEdit,
    capitalised,
};
pub use recovery::Recovered;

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
}

impl Scope {
    fn filter(&self) -> Filter {
        match self {
            Scope::All => Filter::All,
            Scope::Codes => Filter::HasTotp,
            Scope::Group { id, deep: true } => Filter::InGroupDeep(*id),
            Scope::Group { id, deep: false } => Filter::InGroup(*id),
            Scope::Tag(tag) => Filter::Tag(tag.clone()),
            Scope::Bin(id) => Filter::InGroupDeep(*id),
        }
    }
}

/// What the list shows: a scope, and what is typed in the search box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub scope: Scope,
    pub query: String,
    /// Search everything, not only the scope.
    pub everywhere: bool,
}

pub enum Command {
    Unlock(UnlockRequest),
    Create(CreateRequest),
    /// Drop the vault, whatever it is; the clipboard is cleared if it holds our text.
    Lock,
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
    Close(Intent),
    /// The automatic lock: as `Close(Lock)`, except that nobody can be asked. If what is unsaved
    /// cannot be saved, a copy of it is kept beside the file (or in the app's folder; nothing is
    /// overwritten), announced by [`Event::CopyKept`], and the vault is dropped all the same. Only
    /// if not even the copy can be written is it [`Event::CloseBlocked`].
    AutoLock,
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
    /// Try the save again after it failed.
    Retry,
    /// What to do about a file that was changed by another program. `confirmed` says that the
    /// person was asked (and said yes); a reload that was not asked about is not done while the
    /// vault holds unsaved changes (the answer is [`Event::ReloadNeedsConfirm`]).
    Resolve {
        how: Resolution,
        confirmed: bool,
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
    },
    /// The file was read again: everything on screen is out of date.
    Reloaded {
        sidebar: Sidebar,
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
    /// A reload that was not confirmed was refused because the vault holds unsaved changes.
    ReloadNeedsConfirm,
    /// A save started, worked, or did not.
    Save(SaveEvent),
    /// The vault was saved if it had to be, and dropped.
    Closed(Intent),
    /// An automatic lock could not save, and kept the unsaved changes in a copy of its own: the
    /// file's name, and whether it is beside the database (and not in the app's own folder). The
    /// vault is dropped right after (`Locked`, `Closed`).
    CopyKept {
        name: String,
        beside: bool,
    },
    /// The vault could not be saved, so it was not dropped.
    CloseBlocked {
        intent: Intent,
        failure: SaveFailure,
    },
    /// The file was changed by another program while nothing in the vault was unsaved.
    FileChangedClean,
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
}

#[derive(Debug)]
pub struct Unlocked {
    pub id: u64,
    /// Copies of this database that an earlier session kept (see the `recovery` module).
    pub recovered: Vec<Recovered>,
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
}

#[derive(Debug)]
pub struct Listing {
    pub entries: Vec<EntrySummary>,
    pub view: View,
    /// How many entries the scope has, whatever is typed.
    pub scope_count: u32,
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
        Self {
            open: None,
            clip: Clip::new(board),
        }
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
                    let state = if state == FileState::Changed && ours {
                        FileState::Same
                    } else {
                        state
                    };
                    emit(Event::FileState(state));
                    // Nothing unsaved: the person can simply be offered to read the file again.
                    // With unsaved changes the question comes at the next save instead.
                    if state == FileState::Changed
                        && self.open.as_ref().is_some_and(|o| !o.vault.is_dirty())
                    {
                        emit(Event::FileChangedClean);
                    }
                }
            }
            Command::Close(intent) => self.close(intent, emit),
            Command::AutoLock => self.auto_lock(emit),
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
            Command::Retry => self.retry_save(emit),
            Command::Resolve { how, confirmed } => self.resolve(how, confirmed, emit),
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
        match self.clip.put(secret.expose(), Instant::now()) {
            Ok(()) => emit(Event::Copied {
                field,
                clears_in: clipboard::CLEAR_AFTER,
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
            Ok(vault) => self.announce(id, vault, started, false, stamp, emit),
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
        vault: Vault,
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
        let open = Open {
            id,
            failure: None,
            wants_save: false,
            stamp,
            created_stamp: created.then_some(stamp).flatten(),
            vault,
        };
        let sidebar = open.sidebar();
        let listing = open.browse(View {
            scope: Scope::All,
            query: String::new(),
            everywhere: false,
        });
        let recovered = recovery::find(&path, recovery::app_folder().as_deref());
        emit(Event::Unlocked(Unlocked {
            id,
            recovered,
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
            });
        }
        let mut bin = None;
        for child in &root.children {
            if child.is_recycle_bin {
                bin = Some((child.id, child.total_count));
            } else {
                walk_groups(child, 0, &mut groups);
            }
        }
        Sidebar {
            all: self.vault.count(&Filter::All),
            codes: self.vault.count(&Filter::HasTotp),
            tags: self.vault.tags(),
            groups,
            bin,
        }
    }

    fn browse(&self, view: View) -> Listing {
        let started = Instant::now();
        let filter = view.scope.filter();
        let query = view.query.trim();
        let entries = if query.is_empty() {
            self.vault.entries(filter.clone())
        } else if view.everywhere || view.scope == Scope::All {
            self.vault.search(query)
        } else {
            self.vault.search_in(query, &filter)
        };
        Listing {
            entries,
            scope_count: self.vault.count(&filter),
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
                StandardField::Url => ("Address", Field::Url),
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

fn walk_groups(node: &GroupNode, depth: u32, out: &mut Vec<GroupItem>) {
    out.push(GroupItem {
        id: node.id,
        name: node.name.clone(),
        depth,
        count: node.total_count,
        expanded: node.is_expanded,
        has_children: !node.children.is_empty(),
        direct_only: false,
    });
    for child in &node.children {
        walk_groups(child, depth + 1, out);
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
    /// Commands that change the vault, sent and not yet finished (their batch is saved and over).
    queued: Arc<AtomicUsize>,
    /// The vault held unsaved changes at the end of the thread's last batch.
    dirty: Arc<AtomicBool>,
}

impl Worker {
    pub fn send(&self, command: Command) {
        // A command that will change the vault is counted from here until the thread has run it
        // and saved after it, so that something queued is never missed by `has_unsaved`.
        let changes = changes_vault(&command);
        if changes {
            self.queued.fetch_add(1, Ordering::SeqCst);
        }
        // The thread only ends when every sender is gone, so a failed send means the process is
        // shutting down.
        if self.tx.send(command).is_err() && changes {
            self.queued.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Whether something is waiting to be saved: a command that changes the vault is queued or
    /// running, or the vault holds changes that are not saved. On the way out the worker is given
    /// time for it.
    pub fn has_unsaved(&self) -> bool {
        self.queued.load(Ordering::SeqCst) > 0 || self.dirty.load(Ordering::SeqCst)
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
    thread::Builder::new()
        .name("vault-worker".into())
        .spawn(move || {
            let mut session = make();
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
                        start_file_check(&session, &checking, &answer);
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
    }
}

/// Look at the open database's file on a thread of its own and send the answer back to the
/// worker as [`Command::FileChecked`]. Does nothing while the previous check is still running.
fn start_file_check(session: &Session, checking: &Arc<AtomicBool>, answer: &Sender<Command>) {
    let Some(probe) = session.file_probe() else {
        return;
    };
    if checking.swap(true, Ordering::SeqCst) {
        return;
    }
    let checking = checking.clone();
    let answer = answer.clone();
    let started = thread::Builder::new().name("file-check".into()).spawn({
        let checking = checking.clone();
        move || {
            let (state, seen) = probe.look();
            let _ = answer.send(Command::FileChecked {
                path: probe.path,
                state,
                seen,
            });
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
    matches!(
        command,
        Command::SaveEntry { .. } | Command::Action(_) | Command::Resolve { .. }
    )
}

fn coalesce(batch: Vec<Command>) -> Vec<Command> {
    #[derive(PartialEq)]
    enum Kind {
        List,
        Detail,
        Code,
        File,
        Other,
    }
    fn kind(command: &Command) -> Kind {
        match command {
            Command::Browse(_) => Kind::List,
            Command::Select(_) => Kind::Detail,
            Command::RefreshCode(_) => Kind::Code,
            Command::CheckFile => Kind::File,
            _ => Kind::Other,
        }
    }
    // A command that changes who has the vault ends the stretch a later list could replace.
    let mut keep = vec![true; batch.len()];
    let mut seen = [false; 4];
    for (index, command) in batch.iter().enumerate().rev() {
        let slot = match kind(command) {
            Kind::List => 0,
            Kind::Detail => 1,
            Kind::Code => 2,
            Kind::File => 3,
            Kind::Other => {
                seen = [false; 4];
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
    use super::*;
    use crate::clipboard::fake::FakeBoard;
    use std::sync::mpsc::channel;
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
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(name: &str) -> TempDir {
        let dir =
            std::env::temp_dir().join(format!("keedex-desktop-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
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

    fn view(scope: Scope, query: &str, everywhere: bool) -> Command {
        Command::Browse(View {
            scope,
            query: query.into(),
            everywhere,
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
    }

    fn session_pair() -> (Session, FakeBoard) {
        session()
    }

    #[test]
    fn scopes_filter_and_a_query_searches_within_the_scope_unless_widened() {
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
                false,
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
                false,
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
                false,
            ),
        ));
        assert_eq!(titles(&direct), ["Bank"]);
        let codes = list(run(&mut session, view(Scope::Codes, "", false)));
        assert_eq!(titles(&codes), ["Mail"]);
        let tagged = list(run(
            &mut session,
            view(Scope::Tag("TAGGED".into()), "", false),
        ));
        assert_eq!(tagged.entries.len(), 5);
        let bin = list(run(&mut session, view(Scope::Bin(f.bin), "", false)));
        assert_eq!(titles(&bin), ["Old"]);
        assert_eq!(bin.scope_count, 1);

        // "ann@work" is in Git server and Mail, both in Work; Bank's "ann" is not a match.
        let within = list(run(
            &mut session,
            view(
                Scope::Group {
                    id: f.deep,
                    deep: true,
                },
                "ann@work",
                false,
            ),
        ));
        assert_eq!(titles(&within), ["Mail"]);
        let wider = list(run(
            &mut session,
            view(
                Scope::Group {
                    id: f.deep,
                    deep: true,
                },
                "ann@work",
                true,
            ),
        ));
        assert_eq!(titles(&wider), ["Git server", "Mail"]);
        assert_eq!(
            wider.scope_count, 2,
            "the count is the scope's, not the search's"
        );
        // A blank query is no query.
        let blank = list(run(
            &mut session,
            view(
                Scope::Group {
                    id: f.deep,
                    deep: true,
                },
                "   ",
                false,
            ),
        ));
        assert_eq!(blank.entries.len(), 2);
        // Showing all entries searches everything.
        let all = list(run(&mut session, view(Scope::All, "bank", false)));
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
        assert!(run(&mut session, view(Scope::All, "bank", false)).is_empty());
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
        assert!(!run(&mut session, view(Scope::All, "", false)).is_empty());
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
        assert!(matches!(
            &run(&mut session, answer(&f.path, FileState::Changed))[..],
            [
                Event::FileState(FileState::Changed),
                Event::FileChangedClean
            ]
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
        let browse = |q: &str| view(Scope::All, q, false);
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
        Vault::open(path, &creds()).unwrap()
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
        assert_eq!(
            saves(&events),
            [
                SaveEvent::Saving,
                SaveEvent::Saved {
                    without_backup: false
                }
            ]
        );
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

    #[test]
    fn entry_actions_move_to_the_bin_restore_and_delete_for_good() {
        let dir = temp_dir("actions");
        let (mut session, _, f) = unlocked(&dir);
        let events = run(&mut session, Command::Action(EntryAction::Delete(f.wiki)));
        assert!(
            matches!(&events[0], Event::Mutated { notice: Some(n), sidebar } if n.contains("Recycle Bin") && sidebar.bin.unwrap().1 == 2)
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
            matches!(&events[0], Event::Mutated { notice: Some(n), sidebar } if n.contains("deleted for good") && sidebar.bin.unwrap().1 == 0),
            "{events:?}"
        );
        // An entry that is not in the bin is not restored.
        let events = run(&mut session, Command::Action(EntryAction::Restore(f.mail)));
        assert!(
            matches!(&events[0], Event::EditFailed(m) if m.contains("recycle bin")),
            "{events:?}"
        );
    }

    #[cfg(unix)]
    fn read_only(dir: &Path, on: bool) {
        use std::os::unix::fs::PermissionsExt;
        let mode = if on { 0o555 } else { 0o755 };
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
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
        assert_eq!(
            saves(&events),
            [
                SaveEvent::Saving,
                SaveEvent::Saved {
                    without_backup: false
                }
            ]
        );
        assert_eq!(
            reopened(&f.path).entry(f.wiki).unwrap().summary.title,
            "Renamed"
        );
        // A retry with nothing left to save says it is saved.
        let events = run(&mut session, Command::Retry);
        assert!(matches!(&saves(&events)[..], [SaveEvent::Saved { .. }]));
    }

    /// The file is changed by another program: a second vault saves it.
    fn other_program_adds(path: &Path, title: &str) {
        let mut other = reopened(path);
        let root = other.groups().root.id;
        other.add_entry(root, NewEntry::new(title)).unwrap();
        other.save().unwrap();
    }

    #[test]
    fn a_file_changed_by_another_program_waits_for_the_persons_decision_overwrite() {
        let dir = temp_dir("changed-overwrite");
        let (mut session, _, f) = unlocked(&dir);
        other_program_adds(&f.path, "From elsewhere");
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = flushed(&mut session);
        let [SaveEvent::Saving, SaveEvent::Failed(failure)] = &saves(&events)[..] else {
            panic!("{events:?}");
        };
        assert_eq!(failure.kind, FailureKind::FileChanged);
        // Nothing was written: the other program's file is as it was.
        assert_eq!(reopened(&f.path).count(&vault::Filter::All), 6);
        assert_eq!(
            reopened(&f.path).entry(f.wiki).unwrap().summary.title,
            "Wiki"
        );
        // It is not tried again by the next change either, until the person decides.
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine, again".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        assert!(flushed(&mut session).is_empty());
        let events = run(
            &mut session,
            Command::Resolve {
                how: Resolution::Overwrite,
                confirmed: true,
            },
        );
        assert_eq!(
            saves(&events),
            [
                SaveEvent::Saving,
                SaveEvent::Saved {
                    without_backup: false
                }
            ]
        );
        let saved = reopened(&f.path);
        assert_eq!(saved.entry(f.wiki).unwrap().summary.title, "Mine, again");
        assert_eq!(
            saved.count(&vault::Filter::All),
            5,
            "the other program's entry is gone"
        );
    }

    #[test]
    fn a_file_changed_by_another_program_waits_for_the_persons_decision_reload() {
        let dir = temp_dir("changed-reload");
        let (mut session, _, f) = unlocked(&dir);
        other_program_adds(&f.path, "From elsewhere");
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        flushed(&mut session);
        let events = run(
            &mut session,
            Command::Resolve {
                how: Resolution::Reload,
                confirmed: true,
            },
        );
        let Some(Event::Reloaded { sidebar }) = events.into_iter().next() else {
            panic!("not reloaded");
        };
        assert_eq!(sidebar.all, 6, "the other program's entry is here");
        let open = session.open.as_ref().unwrap();
        assert!(!open.vault.is_dirty());
        assert_eq!(
            open.vault.entry(f.wiki).unwrap().summary.title,
            "Wiki",
            "mine is dropped"
        );
        // And saving works again.
        let mut submit = same_as(&session, f.wiki);
        submit.title = "After".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = flushed(&mut session);
        assert!(
            matches!(saves(&events).last(), Some(SaveEvent::Saved { .. })),
            "{events:?}"
        );
    }

    #[test]
    fn a_file_changed_while_nothing_is_unsaved_offers_a_reload_only_then() {
        let dir = temp_dir("changed-clean");
        let (mut session, _, f) = unlocked(&dir);
        other_program_adds(&f.path, "From elsewhere");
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
            events.iter().any(|e| matches!(e, Event::FileChangedClean)),
            "{events:?}"
        );
        // With something unsaved the question comes at the next save instead.
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = run(
            &mut session,
            Command::FileChecked {
                path: f.path.clone(),
                state: probe.state(),
                seen: None,
            },
        );
        assert!(
            !events.iter().any(|e| matches!(e, Event::FileChangedClean)),
            "{events:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn lock_and_quit_save_first_and_when_that_fails_the_vault_stays_open() {
        let dir = temp_dir("close");
        let dir2 = temp_dir("close-2");
        let dir3 = temp_dir("close-3");
        let dir4 = temp_dir("close-4");
        let (mut session, _, _f) = unlocked(&dir);
        // Nothing unsaved: it closes at once.
        let events = run(&mut session, Command::Close(Intent::Lock));
        assert!(
            matches!(
                &events[..],
                [Event::Locked, Event::Closed(Intent::Lock), ..]
            ),
            "{events:?}"
        );
        assert!(!session.is_open());
        // Unsaved and the save works: saved, then closed.
        let (mut session, _, f2) = unlocked(&dir2);
        let mut submit = same_as(&session, f2.wiki);
        submit.title = "Saved on lock".into();
        save_entry(&mut session, FormTarget::Edit(f2.wiki), submit);
        let events = run(&mut session, Command::Close(Intent::Quit));
        assert!(matches!(
            saves(&events).last(),
            Some(SaveEvent::Saved { .. })
        ));
        assert!(matches!(events.last(), Some(Event::Closed(Intent::Quit))));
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
        let events = run(&mut session, Command::Close(Intent::Lock));
        assert!(
            matches!(events.last(), Some(Event::CloseBlocked { intent: Intent::Lock, failure }) if failure.kind == FailureKind::Other),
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
        assert!(matches!(
            saves(&events).last(),
            Some(SaveEvent::Saved { .. })
        ));
        let events = run(&mut session, Command::Close(Intent::Lock));
        assert!(matches!(events.last(), Some(Event::Closed(Intent::Lock))));
        // A file changed by another program blocks it too, as a changed file.
        let (mut session, _, f4) = unlocked(&dir4);
        other_program_adds(&f4.path, "Elsewhere");
        let mut submit = same_as(&session, f4.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f4.wiki), submit);
        let events = run(&mut session, Command::Close(Intent::Lock));
        assert!(
            matches!(events.last(), Some(Event::CloseBlocked { failure, .. }) if failure.kind == FailureKind::FileChanged),
            "{events:?}"
        );
        // "Discard and lock": the plain lock drops what is unsaved.
        run(&mut session, Command::Lock);
        assert!(!session.is_open());
    }

    // ---- Cmd+L (`Close(Lock)`) saves or stays open; the automatic lock (`AutoLock`) keeps a copy ----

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
        let events = run(&mut session, Command::Close(Intent::Lock));
        assert!(
            matches!(
                &events[..],
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Saved { .. }),
                    Event::Locked,
                    Event::Closed(Intent::Lock),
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
    fn a_manual_lock_over_a_file_changed_on_disk_keeps_the_vault_and_overwrites_nothing() {
        let dir = temp_dir("auto-lock-changed");
        let (mut session, board, f) = unlocked(&dir);
        run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        other_program_adds(&f.path, "Elsewhere");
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
        let events = run(&mut session, Command::Close(Intent::Lock));
        assert!(
            matches!(
                &events[..],
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Failed(_)),
                    Event::CloseBlocked { intent: Intent::Lock, failure },
                ] if failure.kind == FailureKind::FileChanged
            ),
            "{events:?}"
        );
        // The vault is still there with its change, the file is the other program's, byte for
        // byte, and nothing else was left in the folder (no backup, no temporary file).
        assert!(session.is_open());
        assert!(session.open.as_ref().unwrap().vault.is_dirty());
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
        assert_eq!(
            folder(),
            before,
            "no backup and no temporary file was added"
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
        let events = run(&mut session, Command::Close(Intent::Lock));
        assert!(matches!(events.last(), Some(Event::CloseBlocked { .. })));
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
        assert_eq!(folder(), before);
    }

    fn run_auto_lock(session: &mut Session, fallback: Option<&Path>) -> Vec<Event> {
        let mut events = Vec::new();
        session.auto_lock_with(fallback, &mut |event| events.push(event));
        events
    }

    #[test]
    fn an_automatic_lock_that_cannot_save_keeps_a_copy_and_locks_all_the_same() {
        let dir = temp_dir("auto-lock-copy");
        let app = temp_dir("auto-lock-copy-app");
        let (mut session, board, f) = unlocked(&dir);
        run(
            &mut session,
            Command::Copy {
                entry: f.wiki,
                field: Field::Password,
            },
        );
        other_program_adds(&f.path, "Elsewhere");
        let theirs = std::fs::read(&f.path).unwrap();
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine, unsaved".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = run_auto_lock(&mut session, Some(&app));
        let name = match &events[..] {
            [
                Event::Save(SaveEvent::Saving),
                Event::Save(SaveEvent::Failed(failure)),
                Event::CopyKept { name, beside: true },
                Event::Locked,
                Event::Closed(Intent::Lock),
                Event::ClipboardCleared(Cleared::Yes),
            ] if failure.kind == FailureKind::FileChanged => name.clone(),
            other => panic!("{other:?}"),
        };
        assert!(!session.is_open(), "the vault is dropped");
        assert_eq!(board.0.borrow().text, None);
        // The other program's file is as they left it; the changes are in a copy beside it.
        assert_eq!(std::fs::read(&f.path).unwrap(), theirs);
        let copy = dir.join(&name);
        assert!(name.contains(".recovered-"), "{name}");
        assert_eq!(
            reopened(&copy).entry(f.wiki).unwrap().summary.title,
            "Mine, unsaved"
        );
        // It is what the next unlock announces.
        let found = recovery::find(&f.path, Some(&app));
        assert!(found.iter().any(|r| r.name == name && r.beside));
    }

    #[cfg(unix)]
    #[test]
    fn a_copy_that_cannot_go_beside_the_file_goes_to_the_app_folder_and_says_so() {
        let dir = temp_dir("auto-lock-copy-far");
        let app = temp_dir("auto-lock-copy-far-app");
        let (mut session, _, f) = unlocked(&dir);
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Kept far away".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        read_only(&dir, true);
        if std::fs::File::create(dir.join(".probe")).is_ok() {
            // Running as a user for whom a read-only folder is no obstacle.
            read_only(&dir, false);
            return;
        }
        let events = run_auto_lock(&mut session, Some(&app));
        read_only(&dir, false);
        let name = match &events[..] {
            [
                Event::Save(SaveEvent::Saving),
                Event::Save(SaveEvent::Failed(_)),
                Event::CopyKept {
                    name,
                    beside: false,
                },
                Event::Locked,
                Event::Closed(Intent::Lock),
                ..,
            ] => name.clone(),
            other => panic!("{other:?}"),
        };
        assert!(recovered_copies(&dir).is_empty(), "nothing beside the file");
        assert_eq!(
            reopened(&app.join(&name))
                .entry(f.wiki)
                .unwrap()
                .summary
                .title,
            "Kept far away"
        );
        let found = recovery::find(&f.path, Some(&app));
        assert!(found.iter().any(|r| r.name == name && !r.beside));
    }

    #[test]
    fn an_automatic_lock_with_nothing_unsaved_is_just_a_lock() {
        let dir = temp_dir("auto-lock-clean");
        let (mut session, _, f) = unlocked(&dir);
        let events = run_auto_lock(&mut session, None);
        assert!(
            matches!(
                &events[..],
                [
                    Event::Locked,
                    Event::Closed(Intent::Lock),
                    Event::ClipboardCleared(_)
                ] | [Event::Locked, Event::Closed(Intent::Lock)]
            ),
            "{events:?}"
        );
        assert!(!session.is_open());
        let _ = f;
    }

    #[test]
    fn an_automatic_lock_that_cannot_even_keep_a_copy_leaves_the_vault_open() {
        let dir = temp_dir("auto-lock-nocopy");
        let (mut session, _, f) = unlocked(&dir);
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
        let events = run_auto_lock(&mut session, None);
        read_only(&dir, false);
        assert!(
            matches!(
                &events[..],
                [
                    Event::Save(SaveEvent::Saving),
                    Event::Save(SaveEvent::Failed(_)),
                    Event::CloseBlocked {
                        intent: Intent::Lock,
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

    // ---- a form that the automatic lock applies and the vault refuses ------------------------------

    /// What the automatic lock does with a form: send it; if it is refused, take out what was
    /// refused and send it once more. Returns what was left out and the entry that was saved.
    fn applied_with_leave_out(
        session: &mut Session,
        target: FormTarget,
        title: &str,
        group: GroupId,
        make: impl Fn(&Session) -> Submit,
    ) -> Option<(Vec<crate::form::LeftOut>, EntryId)> {
        let first = make(session);
        let events = save_entry(session, target.clone(), first);
        let Some(Event::EntryRejected { rejection, .. }) = events.into_iter().next() else {
            panic!("the first try was to be refused");
        };
        let mut second = make(session);
        let left = crate::form::leave_out_refused(&mut second, &rejection.errors, title, group);
        let events = save_entry(session, target, second);
        match events.into_iter().next() {
            Some(Event::EntrySaved { entry, .. }) => Some((left, entry)),
            Some(Event::EntryRejected { .. }) => None,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_refused_one_time_code_is_left_out_and_the_rest_is_saved_with_the_old_code() {
        let dir = temp_dir("auto-form-totp");
        let (mut session, _, f) = unlocked(&dir);
        let (left, entry) = applied_with_leave_out(
            &mut session,
            FormTarget::Edit(f.mail),
            "Mail",
            f.deep,
            |s| {
                let mut submit = same_as(s, f.mail);
                submit.title = "Mail, edited".into();
                submit.username = "edited-user".into();
                submit.notes = "edited notes".into();
                submit.tags = vec!["edited".into()];
                submit.password = Some(secret("edited-passw0rd"));
                submit.totp = TotpEdit::Set(secret("this is not a code"));
                submit
            },
        )
        .expect("the second try is taken");
        assert_eq!(left, [crate::form::LeftOut::Totp]);
        flushed(&mut session);
        let saved = reopened(&f.path);
        let view = saved.entry(entry).unwrap();
        assert_eq!(view.summary.title, "Mail, edited");
        assert_eq!(view.summary.username, "edited-user");
        assert!(view.summary.has_totp, "the old code stays");
        assert_eq!(view.summary.tags, ["edited"]);
        assert_eq!(
            saved.reveal(entry, &FieldRef::Password).unwrap().expose(),
            "edited-passw0rd"
        );
        assert_eq!(
            saved.reveal(entry, &FieldRef::Notes).unwrap().expose(),
            "edited notes"
        );
    }

    #[test]
    fn an_attachment_that_cannot_be_read_is_left_out_and_the_rest_is_saved() {
        let dir = temp_dir("auto-form-attach");
        let (mut session, _, f) = unlocked(&dir);
        let good = dir.join("good.txt");
        std::fs::write(&good, b"readable").unwrap();
        let missing = dir.join("missing.txt");
        let (left, entry) = applied_with_leave_out(
            &mut session,
            FormTarget::Edit(f.wiki),
            "Wiki",
            f.work,
            |s| {
                let mut submit = same_as(s, f.wiki);
                submit.notes = "notes with an attachment that is gone".into();
                submit.added_attachments = vec![missing.clone(), good.clone()];
                submit
            },
        )
        .expect("the second try is taken");
        assert_eq!(left, [crate::form::LeftOut::UnreadableAttachment]);
        flushed(&mut session);
        let saved = reopened(&f.path);
        assert_eq!(
            saved.reveal(entry, &FieldRef::Notes).unwrap().expose(),
            "notes with an attachment that is gone"
        );
        let names: Vec<String> = saved
            .entry(entry)
            .unwrap()
            .attachments
            .iter()
            .map(|a| a.name.clone())
            .collect();
        assert!(names.contains(&"good.txt".to_owned()), "{names:?}");
        assert!(!names.contains(&"missing.txt".to_owned()), "{names:?}");
    }

    #[test]
    fn a_custom_field_the_vault_refuses_is_left_out_and_the_others_are_saved() {
        for (i, bad_name) in ["", "bad\u{1}name", "Title", "Pin"].into_iter().enumerate() {
            let dir = temp_dir(&format!("auto-form-field-{i}"));
            let (mut session, _, f) = unlocked(&dir);
            let (left, entry) = applied_with_leave_out(
                &mut session,
                FormTarget::Edit(f.wiki),
                "Wiki",
                f.work,
                |s| {
                    let mut submit = same_as(s, f.wiki);
                    submit.notes = format!("notes for {bad_name:?}");
                    submit.fields.push(SubmitField {
                        original: None,
                        name: bad_name.into(),
                        value: Some(secret("v")),
                        protected: false,
                        was_protected: false,
                    });
                    submit.fields.push(SubmitField {
                        original: None,
                        name: "Fine".into(),
                        value: Some(secret("fine value")),
                        protected: false,
                        was_protected: false,
                    });
                    submit
                },
            )
            .unwrap_or_else(|| panic!("the second try is taken for {bad_name:?}"));
            assert_eq!(left, [crate::form::LeftOut::Field], "{bad_name:?}");
            flushed(&mut session);
            let saved = reopened(&f.path);
            assert_eq!(
                saved.reveal(entry, &FieldRef::Notes).unwrap().expose(),
                format!("notes for {bad_name:?}")
            );
            assert_eq!(
                saved
                    .reveal(entry, &FieldRef::Custom("Fine".into()))
                    .unwrap_or_else(|e| panic!("{bad_name:?}: {e:?}"))
                    .expose(),
                "fine value"
            );
            // The entry's own fields are all still there.
            let seed = session
                .open
                .as_ref()
                .unwrap()
                .form_seed(FormTarget::Edit(f.wiki))
                .unwrap();
            assert!(seed.fields.iter().any(|x| x.name == "Fine"));
            // (A name the entry already has is a duplicate: its own field stays, with its value.)
            let own = seed.fields.iter().filter(|x| x.name == bad_name).count();
            assert_eq!(own, usize::from(bad_name == "Pin"), "{bad_name:?}");
            assert!(seed.fields.iter().any(|x| x.name == "Recovery"));
        }
    }

    #[test]
    fn a_title_the_vault_refuses_is_the_one_the_entry_has_and_a_new_one_is_untitled() {
        let dir = temp_dir("auto-form-title");
        let (mut session, _, f) = unlocked(&dir);
        let (left, entry) = applied_with_leave_out(
            &mut session,
            FormTarget::Edit(f.wiki),
            "Wiki",
            f.work,
            |s| {
                let mut submit = same_as(s, f.wiki);
                submit.title = "bad\u{1}title".into();
                submit.notes = "new notes".into();
                submit
            },
        )
        .expect("the second try is taken");
        assert_eq!(left, [crate::form::LeftOut::Title]);
        flushed(&mut session);
        let saved = reopened(&f.path);
        assert_eq!(saved.entry(entry).unwrap().summary.title, "Wiki");
        assert_eq!(
            saved.reveal(entry, &FieldRef::Notes).unwrap().expose(),
            "new notes"
        );
        // A new entry with a title that is no good gets "Untitled".
        let (left, entry) = applied_with_leave_out(
            &mut session,
            FormTarget::New {
                group: Some(f.deep),
            },
            "Untitled",
            f.deep,
            |_| Submit {
                title: "bad\u{1}title".into(),
                username: "who".into(),
                url: String::new(),
                notes: String::new(),
                tags: vec![],
                group: f.deep,
                password: Some(secret("pw-of-the-new-one")),
                totp: TotpEdit::Keep,
                fields: vec![],
                removed_fields: vec![],
                removed_attachments: vec![],
                added_attachments: vec![],
            },
        )
        .expect("the second try is taken");
        assert_eq!(left, [crate::form::LeftOut::Title]);
        flushed(&mut session);
        let saved = reopened(&f.path);
        assert_eq!(saved.entry(entry).unwrap().summary.title, "Untitled");
        assert_eq!(
            saved.reveal(entry, &FieldRef::Password).unwrap().expose(),
            "pw-of-the-new-one"
        );
    }

    #[test]
    fn a_group_the_vault_refuses_is_the_one_the_entry_is_in() {
        let dir = temp_dir("auto-form-group");
        let (mut session, _, f) = unlocked(&dir);
        let gone = GroupId::from_uuid(uuid::Uuid::from_bytes([9; 16]));
        let (left, entry) = applied_with_leave_out(
            &mut session,
            FormTarget::Edit(f.wiki),
            "Wiki",
            f.work,
            |s| {
                let mut submit = same_as(s, f.wiki);
                submit.group = gone;
                submit.notes = "moved nowhere".into();
                submit
            },
        )
        .expect("the second try is taken");
        assert_eq!(left, [crate::form::LeftOut::Group]);
        flushed(&mut session);
        let saved = reopened(&f.path);
        assert_eq!(saved.entry(entry).unwrap().summary.group, f.work);
    }

    #[test]
    fn a_form_that_is_refused_again_after_the_leave_out_is_not_saved_at_all() {
        let dir = temp_dir("auto-form-still");
        let (mut session, _, f) = unlocked(&dir);
        let before = reopened(&f.path).entry(f.wiki).unwrap().summary.title;
        let taken = applied_with_leave_out(
            &mut session,
            FormTarget::Edit(f.wiki),
            "Wiki",
            f.work,
            |s| {
                let mut submit = same_as(s, f.wiki);
                // A user name that cannot be saved, and a code that cannot either: the code is
                // left out, the user name is not, and the vault says no again.
                submit.username = "bad\u{1}name".into();
                submit.totp = TotpEdit::Set(secret("this is not a code"));
                submit.title = "Not saved".into();
                submit
            },
        );
        assert!(taken.is_none());
        flushed(&mut session);
        assert_eq!(
            reopened(&f.path).entry(f.wiki).unwrap().summary.title,
            before
        );
        assert!(!session.open.as_ref().unwrap().vault.is_dirty());
    }

    #[test]
    fn a_quit_saves_what_is_unsaved_when_it_can_but_never_overwrites_a_changed_file() {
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
        // A file that was changed meanwhile is left as the other program made it.
        let (mut session, _, f) = unlocked(&dir_b);
        other_program_adds(&f.path, "Elsewhere");
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Lost".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        run(&mut session, Command::Shutdown);
        let saved = reopened(&f.path);
        assert_eq!(saved.entry(f.wiki).unwrap().summary.title, "Wiki");
        assert!(saved.count(&vault::Filter::All) > 5);
    }

    #[test]
    fn edits_are_never_dropped_or_reordered_by_the_batching() {
        let browse = |q: &str| view(Scope::All, q, false);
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
            let done = matches!(
                event,
                Event::Save(SaveEvent::Saved { .. } | SaveEvent::Failed(_))
            );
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
            .filter(|e| matches!(e, Event::Save(SaveEvent::Saved { .. })))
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
        };
        let events = save_entry(&mut session, FormTarget::New { group: None }, submit);
        assert!(
            matches!(&events[..], [Event::EntryRejected { request: 7, .. }]),
            "{events:?}"
        );
    }

    #[test]
    fn a_reload_that_the_person_was_not_asked_about_waits_when_something_is_unsaved() {
        let dir = temp_dir("reload-asked");
        let (mut session, _, f) = unlocked(&dir);
        // Nothing unsaved: a reload goes ahead.
        let events = run(
            &mut session,
            Command::Resolve {
                how: Resolution::Reload,
                confirmed: false,
            },
        );
        assert!(
            matches!(&events[..], [Event::Reloaded { .. }]),
            "{events:?}"
        );
        // With unsaved changes it asks first, and drops nothing.
        other_program_adds(&f.path, "From elsewhere");
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        let events = run(
            &mut session,
            Command::Resolve {
                how: Resolution::Reload,
                confirmed: false,
            },
        );
        assert!(
            matches!(&events[..], [Event::ReloadNeedsConfirm]),
            "{events:?}"
        );
        let open = session.open.as_ref().unwrap();
        assert!(open.vault.is_dirty());
        assert_eq!(open.vault.entry(f.wiki).unwrap().summary.title, "Mine");
        // Asked and answered: it goes ahead.
        let events = run(
            &mut session,
            Command::Resolve {
                how: Resolution::Reload,
                confirmed: true,
            },
        );
        assert!(
            matches!(&events[..], [Event::Reloaded { .. }]),
            "{events:?}"
        );
        assert!(!session.open.as_ref().unwrap().vault.is_dirty());
    }

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[cfg(unix)]
    #[test]
    fn the_way_out_never_overwrites_a_changed_file_and_keeps_a_copy_next_to_it() {
        let dir = temp_dir("way-out-changed");
        let (mut session, _, f) = unlocked(&dir);
        other_program_adds(&f.path, "From elsewhere");
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        flushed(&mut session);
        run(&mut session, Command::Shutdown);
        // The other program's file is as it was.
        let theirs = reopened(&f.path);
        assert_eq!(theirs.entry(f.wiki).unwrap().summary.title, "Wiki");
        assert_eq!(theirs.count(&vault::Filter::All), 6);
        // And what was ours is in a file of its own.
        let copies = recovered_copies(&dir);
        assert_eq!(copies.len(), 1, "{copies:?}");
        let mine = reopened(&copies[0]);
        assert_eq!(mine.entry(f.wiki).unwrap().summary.title, "Mine");
        assert_eq!(mine.count(&vault::Filter::All), 5);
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
        // A change by another program after the save is still one.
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
        assert!(
            matches!(&events[..], [Event::FileState(FileState::Changed), ..]),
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

    #[test]
    fn a_kept_copy_is_found_by_name_beside_the_database_and_in_the_apps_folder() {
        let dir = temp_dir("recovery-find");
        let f = database(&dir);
        let app = dir.join("app").join("recovered");
        std::fs::create_dir_all(&app).unwrap();
        for name in [
            "test.recovered-100.kdbx",
            "test.recovered-300.kdbx",
            "test.recovered-200.kdbx.lock",
            "test.recovered-abc.kdbx",
            "other.recovered-150.kdbx",
            ".test.recovered-300.kdbx.lock",
        ] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        std::fs::write(app.join("test.recovered-200.kdbx"), b"x").unwrap();
        let found = recovery::find(&f.path, Some(&app));
        let names: Vec<_> = found.iter().map(|r| (r.name.as_str(), r.beside)).collect();
        assert_eq!(
            names,
            [
                ("test.recovered-100.kdbx", true),
                ("test.recovered-200.kdbx", false),
                ("test.recovered-300.kdbx", true),
            ]
        );
        // And an unlock says so.
        let (mut session, _) = session();
        let events = run(&mut session, Command::Unlock(request(&f.path, PASSWORD)));
        let Some(Event::Unlocked(unlocked)) = events.first() else {
            panic!("{events:?}")
        };
        assert!(
            unlocked
                .recovered
                .iter()
                .any(|r| r.name == "test.recovered-300.kdbx" && r.beside),
            "{:?}",
            unlocked.recovered
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_copy_that_cannot_go_beside_the_database_goes_to_the_apps_folder() {
        let dir = temp_dir("recovery-fallback");
        let (mut session, _, f) = unlocked(&dir);
        let other = temp_dir("recovery-app-folder");
        let app = other.join("recovered");
        let mut submit = same_as(&session, f.wiki);
        submit.title = "Mine".into();
        save_entry(&mut session, FormTarget::Edit(f.wiki), submit);
        read_only(&dir, true);
        if std::fs::File::create(dir.join(".probe")).is_ok() {
            read_only(&dir, false);
            return;
        }
        let kept = recovery::keep(&mut session.open.as_mut().unwrap().vault, Some(&app));
        read_only(&dir, false);
        let kept = kept.expect("the copy went to the fallback");
        assert!(kept.starts_with(&app), "{kept:?}");
        assert_eq!(reopened(&kept).entry(f.wiki).unwrap().summary.title, "Mine");
        assert!(
            recovered_copies(&dir).is_empty(),
            "nothing beside the database"
        );
        let found = recovery::find(&f.path, Some(&app));
        assert_eq!(found.len(), 1);
        assert!(!found[0].beside);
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
                Event::Save(SaveEvent::Saved { .. })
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
}
