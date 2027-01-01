//! The controller's editing half: the entry form, the entry actions (delete, restore), the
//! save state with its banners, and leaving (lock, quit) while something is unsaved.
//!
//! What the form holds. The window's `FormData` holds what the person sees and types, nothing
//! else: the password of an existing entry, the values of its protected custom fields are *not*
//! in it until the person asks to see one (the worker is asked for that one value, and it goes
//! away again when the reveal times out, if it was not changed). When the form closes, locks or
//! the app quits, `FormData` is replaced by an empty one, so the models and strings are freed. Slint
//! frees a string without zeroing it: the limit is the same as for the unlock field (see the notes
//! at the top of `app.rs`). Everything that this module holds itself, apart from Slint's strings,
//! is in [`Wiped`] buffers, zeroed on drop.
//!
//! The save state is the worker's: every change is a command, the worker saves once after a
//! batch of them (`Session::flush`) and says `Saving`, `Saved` or `Failed`. This module shows that:
//! a quiet line in the sidebar, and a banner that stays until the problem is resolved.

use std::collections::HashMap;

use super::closes::Blocked;
use super::password_change;
use super::*;
use crate::autolock::{FormStatus, Plan, Situation};
#[cfg(unix)]
use crate::browser::PairAnswer;
use crate::form::{
    AttachValues, FieldValues, FormState, FormValues, GeneratorSettings, Otp, PasswordEdit, Wiped,
    with_tag,
};
use crate::worker::first_copy_name;
use crate::worker::{
    AutoForm, Draft, DraftReason, DraftSpot, LockForm, MergeNotice, Origin, Place, Recovered,
};
use crate::worker::{
    BinItem, BinMove, EntryAction, FailureKind, ForeverWhy, FormError, FormSeed, FormSpot,
    FormTarget, GroupAction, GroupDeleteWhy, Intent, Kept, Rejection, SaveEvent, SaveFailure,
    Stale,
};
use crate::{BannerData, ConfirmData, FormAttachItem, FormData, FormFieldItem};

/// A request for the form's code that has had no answer for this long is asked again.
const CODE_REASK: Duration = Duration::from_secs(10);

/// What the form says about an entry that another program changed, binned or deleted, and
/// whether the person has a choice ("Save mine anyway") or only the way out.
fn stale_text(stale: Stale) -> (&'static str, bool) {
    match stale {
        Stale::Changed { kept, .. } => (
            match kept {
                Kept::Yes => {
                    "This entry was changed by another program while you were editing it. \
                         Saving yours keeps the other version in the entry’s history."
                }
                Kept::No => {
                    "This entry was changed by another program while you were editing it. \
                         Saving yours replaces the other version. This database keeps no \
                         history, so the other version will be lost."
                }
                Kept::Maybe => {
                    "This entry was changed by another program while you were editing it. \
                         Saving yours replaces the other version, and the size limit of this \
                         database’s history may not keep it."
                }
            },
            true,
        ),
        Stale::Binned => (
            "This entry was moved to the Recycle Bin by another program while you were \
                 editing it, so your changes cannot be saved. Restore it first to edit it.",
            false,
        ),
        Stale::Deleted => (
            "This entry was deleted by another program while you were editing it, so your \
                 changes cannot be saved.",
            false,
        ),
    }
}

/// How a failed save begins: with nothing but versions that a merge owes to the file, the person
/// changed nothing and is not told that their changes are not saved.
fn not_saved(owed_only: bool) -> &'static str {
    if owed_only {
        "Versions of entries from this device that the file lacks are not saved."
    } else {
        "Your changes are not saved."
    }
}

/// Whether the settings, the list of shortcuts, the generator or the change of the master password
/// are over the window.
fn dialog_open(ui: &MainWindow) -> bool {
    ui.get_has_settings()
        || ui.get_has_shortcuts()
        || ui.get_generator().open
        || ui.get_has_password_change()
}

/// Whether a quit waits for the Save panel. If so it is taken from the panel, whose answer is then
/// for nothing: the automatic lock carries the quit out.
fn take_quit_from_panel(panel: &mut Option<Option<Intent>>) -> bool {
    let quit = matches!(panel, Some(Some(Intent::Quit)));
    if quit {
        *panel = None;
    }
    quit
}

/// The notice about a copy that was made.
fn copy_saved_text(copy: &Recovered, home: Option<&Path>) -> String {
    let place = match &copy.place {
        Place::Beside => "next to the database".to_owned(),
        Place::Own => "in Keedex's own folder".to_owned(),
        Place::Picked(path) => format!("in {}", present::folder_label(path, home)),
    };
    format!(
        "Your unsaved changes were kept in {}, {place}. It opens with the master key you used \
         here (the old one).",
        copy.name
    )
}

/// The title and the text of the question when a lock or quit could not save first. The reason
/// of a changed master key (`key_changed`) already says what is not saved, in the same words as
/// the title.
fn close_blocked_text(
    owed_only: bool,
    key_changed: bool,
    reason: &str,
    leaving: &str,
) -> (&'static str, String) {
    if owed_only {
        let lead = if key_changed {
            String::new()
        } else {
            "Versions of entries from this device that the file lacks are not written to it yet. "
                .to_owned()
        };
        (
            "Some versions are not saved yet",
            format!("{lead}{reason} If you discard and {leaving}, those versions are lost."),
        )
    } else {
        ("Your changes are not saved", reason.to_owned())
    }
}

/// What the save line and the banner say.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) enum SaveStatus {
    /// Nothing to say (nothing was changed since the database was opened).
    #[default]
    Idle,
    Saving,
    Saved,
    Failed(SaveFailure),
}

/// What a confirmation is about.
#[derive(Debug)]
pub(super) enum Confirm {
    /// The form has changes; then do `After`.
    DiscardForm(After),
    /// "Move to the Recycle Bin": asked, so that one slip does not move an entry.
    /// The three questions about one entry carry its title as it was when asked (empty: not
    /// known).
    DeleteToBin(EntryId, String),
    DeleteForever(EntryId, String),
    /// "Move to the Recycle Bin" in a database that has none: deleting would be for good.
    DeleteNoBin(EntryId, String),
    EmptyBin,
    /// "Delete" of a group, with its name and what was in it when asked.
    DeleteGroup {
        group: GroupId,
        why: GroupDeleteWhy,
        name: String,
        entries: u32,
        subgroups: u32,
    },
    /// A lock or quit could not save first.
    CloseBlocked {
        intent: Intent,
        /// The master key was changed by another program: all that can be done is keep a copy.
        key_changed: bool,
        /// What is unsaved is only what a merge left that the file lacks: the person changed
        /// nothing, and is not told that their changes are not saved.
        owed_only: bool,
    },
    /// A browser asks to be connected. The answer is taken when the person gives it; a question
    /// that goes away unanswered drops it ("unavailable").
    #[cfg(unix)]
    ConnectBrowser {
        name: String,
        answer: Option<PairAnswer>,
    },
}

/// What a button of the browser's question says: 0 "Don't connect", 1 "Connect".
#[cfg(unix)]
fn connect_answer(which: i32) -> Option<bool> {
    match which {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// The question before a browser is connected. `name` is only what the asker calls itself: it is
/// cut short and kept to one line.
#[cfg(unix)]
fn connect_question(name: &str) -> ConfirmData {
    const MOST: usize = 40;
    let mut chars = name
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c });
    let mut short: String = chars.by_ref().take(MOST).collect();
    if chars.next().is_some() {
        short.push('…');
    }
    if short.is_empty() {
        short.push_str("this browser");
    }
    let mut message = format!("{short} will be able to ask for the logins of the site you are on.");
    if let Some(first) = message.chars().next() {
        message.replace_range(..first.len_utf8(), &first.to_uppercase().to_string());
    }
    ConfirmData {
        title: format!("Connect {short} to Keedex?").as_str().into(),
        message: message.as_str().into(),
        primary: "Connect".into(),
        secondary: SharedString::new(),
        cancel: "Don't connect".into(),
        danger: false,
    }
}

/// How a question names its entry. A long title is cut, so that the dialog's buttons stay in the
/// window, and a line break in it is a space.
fn named(title: &str) -> String {
    named_as(title, "this entry")
}

/// As [`named`], with what an empty name is called.
pub(super) fn named_as(title: &str, unnamed: &str) -> String {
    const MOST: usize = 80;
    if title.is_empty() {
        return unnamed.to_owned();
    }
    let mut chars = title.chars().map(|c| if c.is_control() { ' ' } else { c });
    let mut name: String = chars.by_ref().take(MOST).collect();
    if chars.next().is_some() {
        name.push('…');
    }
    format!("“{name}”")
}

/// The question before a group is deleted.
fn delete_group_question(
    name: &str,
    entries: u32,
    subgroups: u32,
    why: GroupDeleteWhy,
) -> ConfirmData {
    let counted = |count: u32, one: &str, many: &str| match count {
        0 => None,
        1 => Some(format!("1 {one}")),
        n => Some(format!("{} {many}", present::format_count(n as usize))),
    };
    let held: Vec<String> = [
        counted(entries, "entry", "entries"),
        counted(subgroups, "subgroup", "subgroups"),
    ]
    .into_iter()
    .flatten()
    .collect();
    // One thing "goes", more than one "go".
    let one = u64::from(entries) + u64::from(subgroups) == 1;
    let held = held.join(" and ");
    let name = named_as(name, "this group");
    let (title, message, primary, danger) = match why {
        GroupDeleteWhy::ToBin => (
            format!("Move {name} to the Recycle Bin?"),
            if held.is_empty() {
                "The group is empty. You can restore it from the Recycle Bin.".to_owned()
            } else {
                let goes = if one { "goes" } else { "go" };
                format!("{held} {goes} with it. You can restore them from the Recycle Bin.")
            },
            "Move to Recycle Bin",
            false,
        ),
        GroupDeleteWhy::NoBin => (
            format!("Delete {name} for good?"),
            if held.is_empty() {
                "The group is empty. This database has no recycle bin, so it cannot be brought \
                 back."
                    .to_owned()
            } else {
                let is = if one { "is" } else { "are" };
                format!(
                    "{held} {is} deleted with it. This database has no recycle bin, so they \
                     cannot be brought back."
                )
            },
            "Delete permanently",
            true,
        ),
    };
    ConfirmData {
        title: title.as_str().into(),
        message: message.as_str().into(),
        primary: primary.into(),
        secondary: SharedString::new(),
        cancel: "Cancel".into(),
        danger,
    }
}

/// What a button of the banner does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BannerAct {
    /// Try the save again.
    Retry,
    /// Keep what is unsaved in a copy of its own.
    SaveCopy,
    /// Go to an entry that was changed here and in another program.
    ShowConflicts,
    DismissMerge,
    DismissLeftBehind,
    /// Go to the draft that the automatic lock made.
    ShowDraft,
    DismissDraft,
}

/// What to do once the form's changes have been given up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum After {
    CloseForm,
    Leave(Intent),
}

/// A revealed value in the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reveal {
    Password,
    Otp,
    Field(usize),
}

#[derive(Default)]
pub(super) struct Editing {
    form: Option<FormState>,
    /// The request for a form that has not come yet.
    opening: Option<u64>,
    next_request: u64,
    /// Which form the window has: counted up for every form that opens. What is on its way to
    /// the window for an earlier form (a value that was asked for, the size of a chosen file)
    /// is dropped when it comes back with another number.
    serial: u64,
    /// Entry actions sent and not answered yet (every one is answered).
    actions: u32,
    /// A lock or quit that was asked for while the form's save was on its way: it goes on when
    /// the answer is in (the form is then closed, or shows what was refused).
    leave_after_save: Option<Intent>,
    reveals: Vec<(Reveal, Instant)>,
    /// When the form's request for the code of the entry it edits was sent, while no answer has
    /// come (see `start_form_code`): there is one such request at a time.
    code_asked: Option<Instant>,
    /// The stored password, as it was fetched to be shown: to tell it from what was typed.
    fetched_password: Option<Wiped>,
    /// Likewise for protected custom fields, by the name they had when the form opened.
    fetched_fields: HashMap<String, Wiped>,
    /// A protected field that is to become plain when its value arrives.
    pending_unprotect: Option<String>,
    save: SaveStatus,
    /// What `save` was when the last save started: it comes back if that save is not made.
    before_saving: SaveStatus,
    /// What merging a file that another program changed told that stays on the screen: entries
    /// changed on both sides, times that were not believed. Until it is dismissed.
    merge: Option<MergeNotice>,
    /// Which of its conflicts "Show" went to last.
    merge_cursor: usize,
    /// What "Save As…" could not take along from the old file. Said in a banner until it is
    /// dismissed (or the database is closed).
    left_behind: Option<String>,
    /// What merges told while a lock or quit was under way: kept until it is known whether the
    /// vault closes (then it does not matter) or is blocked (then the person is told).
    held_merge: Option<MergeNotice>,
    /// A change of the master password that was answered while a lock or quit was on its way:
    /// whether it was made. Said on the unlock screen, or once the vault turns out to stay open.
    pub(super) held_password: Option<bool>,
    /// The file has another master key than this vault: it cannot be merged. The app locks for
    /// it as soon as nothing is unsaved (see `lock_if_key_changed`).
    disk_key_changed: bool,
    /// A look at whether the lock for it is due is on its way (see `key_lock_after`).
    key_lock_scheduled: bool,
    /// "Save a copy…" has been asked of the worker and is not answered yet, or its Save panel is
    /// up.
    copying: bool,
    /// The Save panel of "Save a copy" is up, with the lock or quit that waits for it, if one does.
    copy_panel: Option<Option<Intent>>,
    confirm: Option<Confirm>,
    /// The automatic lock could not drop the vault (not even a copy could be kept): the banner
    /// says so, until a save works.
    lock_blocked: bool,
    /// The worker thread has ended: nothing can be saved or locked any more.
    worker_gone: bool,
    /// A lock or quit that was to be asked in the usual way while another question was up: it
    /// goes on when that one is answered.
    leave_after_question: Option<Intent>,
    /// Drafts that the automatic lock made of forms that could not be applied, said in a banner
    /// (the first of them) until each is dismissed.
    drafts: Vec<DraftNotice>,
}

impl Editing {
    /// Another program changed the master key of the open file.
    pub(super) fn disk_key_changed(&self) -> bool {
        self.disk_key_changed
    }

    /// Whether a look at the lock for it is to be scheduled (none is on its way yet).
    pub(super) fn schedule_key_lock(&mut self) -> bool {
        !std::mem::replace(&mut self.key_lock_scheduled, true)
    }

    /// The scheduled look is being made.
    pub(super) fn key_lock_looked_at(&mut self) {
        self.key_lock_scheduled = false;
    }
}

/// A draft entry that the automatic lock made, as the banner tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DraftNotice {
    draft: Draft,
    title: String,
}

/// Why a form was kept as a draft, in words (for the banner).
fn draft_why(reason: &DraftReason) -> String {
    let spot = |spot: &DraftSpot| match spot {
        DraftSpot::Title => "the title had characters that cannot be stored",
        DraftSpot::UserName => "the user name had characters that cannot be stored",
        DraftSpot::Password => "the password had characters that cannot be stored",
        DraftSpot::Url => "the address had characters that cannot be stored",
        DraftSpot::Notes => "the notes had characters that cannot be stored",
        DraftSpot::Tags => "a tag had characters that cannot be stored",
        DraftSpot::Code => "the one-time code was not valid",
        DraftSpot::Fields => "a field had a name or characters that cannot be stored",
        DraftSpot::Attachments => "a file could not be attached",
        DraftSpot::Group => "the group could not be used",
        DraftSpot::Other => "the database did not accept it",
    };
    match reason {
        DraftReason::Changed => "the entry was changed by another program".into(),
        DraftReason::Binned => "the entry was moved to the Recycle Bin by another program".into(),
        DraftReason::Deleted => "the entry was deleted by another program".into(),
        DraftReason::Adjusted(spots) => spots.iter().map(spot).collect::<Vec<_>>().join("; "),
    }
}

/// The banner's words for a draft.
fn draft_message(notice: &DraftNotice) -> String {
    let mut text = format!(
        "What you were editing could not be saved as it was: {}. It was kept as a new entry, \
         “{}”.",
        draft_why(&notice.draft.reason),
        notice.title
    );
    let skipped = notice.draft.skipped_attachments;
    if skipped > 0 {
        text.push_str(&format!(
            " {skipped} {} you added could not be kept and {} left out.",
            if skipped == 1 { "file" } else { "files" },
            if skipped == 1 { "was" } else { "were" }
        ));
    }
    // The entry's own files that are not in the draft are still in the entry.
    let left = notice.draft.entry_files_left;
    if left > 0 {
        text.push_str(&format!(
            " {left} {} of the entry {} not copied to the draft; {} still in the entry.",
            if left == 1 { "file" } else { "files" },
            if left == 1 { "was" } else { "were" },
            if left == 1 { "it is" } else { "they are" }
        ));
    }
    text
}

/// The values the form holds, read from the window.
fn read_values(d: &FormData, had_totp: bool) -> FormValues {
    FormValues {
        title: Wiped::new(&d.title),
        username: Wiped::new(&d.username),
        url: Wiped::new(&d.url),
        notes: Wiped::new(&d.notes),
        // A tag typed and not confirmed with Return is a tag all the same.
        tags: with_tag(
            &d.tags.iter().map(|t| t.to_string()).collect::<Vec<_>>(),
            &d.tag_draft,
        ),
        group: usize::try_from(d.group_index).unwrap_or(0),
        password: if d.password_loaded {
            PasswordEdit::Value(Wiped::new(&d.password))
        } else {
            PasswordEdit::Untouched
        },
        otp: match d.otp_state {
            0 => Otp::Absent,
            1 => Otp::Kept,
            2 if d.otp_text.is_empty() => {
                if had_totp {
                    Otp::Kept
                } else {
                    Otp::Absent
                }
            }
            2 => Otp::Entering(Wiped::new(&d.otp_text)),
            _ => Otp::Removed,
        },
        fields: d
            .fields
            .iter()
            .map(|f| FieldValues {
                original: (!f.original_name.is_empty()).then(|| f.original_name.to_string()),
                name: f.name.to_string(),
                value: (f.loaded || !f.protected).then(|| Wiped::new(&f.value)),
                protected: f.protected,
                was_protected: f.was_protected,
            })
            .collect(),
        attachments: d
            .attachments
            .iter()
            .map(|a| AttachValues {
                name: a.name.to_string(),
                size: a.size.to_string(),
                source: a.added.then(|| PathBuf::from(a.source.as_str())),
                removed: a.removed,
            })
            .collect(),
    }
}

fn indented(name: &str, depth: u32) -> SharedString {
    format!("{}{name}", "    ".repeat(depth as usize)).into()
}

/// The full path of each group of a depth-first list, as the worker lists them: the root group
/// at depth 0 (named like the database), the groups the person made from depth 1. The path is
/// "Work / Email" for the group Email inside Work: the root is left out (the database is not a
/// part of where an entry is), and the root itself is just its own name. Two groups of the same
/// name are told apart by it.
fn group_paths<'a>(groups: impl IntoIterator<Item = (&'a str, u32)>) -> Vec<String> {
    let mut stack: Vec<&str> = Vec::new();
    groups
        .into_iter()
        .map(|(name, depth)| {
            stack.truncate(depth as usize);
            stack.push(name);
            if depth == 0 {
                name.to_owned()
            } else {
                stack[1..].join(" / ")
            }
        })
        .collect()
}

fn strings(items: &[String]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(
        items
            .iter()
            .map(|t| SharedString::from(t.as_str()))
            .collect::<Vec<_>>(),
    ))
}

/// A new password with these settings, or the vault's words on why not.
fn generate(settings: &GeneratorSettings) -> Result<vault::Secret, String> {
    vault::generate_password(&settings.policy())
        .map_err(|e| crate::worker::capitalised(&e.to_string()))
}

/// The stored password the eye asked for goes into the form, shown. Not when the form has a
/// password by now (typed or generated while the answer was on its way): that one stays.
fn put_fetched_password(d: &mut FormData, value: &str) -> bool {
    if d.password_loaded {
        return false;
    }
    d.password = value.into();
    d.password_loaded = true;
    d.password_shown = true;
    let (level, words) = strength_of(value);
    d.strength_level = level;
    d.strength_text = words.as_str().into();
    true
}

/// The same for a custom field: a value the form has by now stays, and true says the stored one
/// was put in. With `unprotect` (the lock button asked for the value) the field turns plain either
/// way: the button was pressed, whichever value the field holds.
fn put_fetched_field(item: &mut FormFieldItem, value: &str, unprotect: bool) -> bool {
    let put = !item.loaded;
    if put {
        item.value = value.into();
        item.loaded = true;
        item.shown = true;
    }
    if unprotect {
        // Plain now, so the value is shown as it is and is not fetched again.
        item.protected = false;
        item.shown = false;
    }
    put
}

/// What a generator's panel shows for these settings: the preview with the level and the words of
/// its strength, or no preview, level 0 and why not.
pub(super) fn preview_of(settings: &GeneratorSettings) -> (SharedString, i32, SharedString) {
    match generate(settings) {
        Ok(secret) => {
            let (level, words) = strength_of(secret.expose());
            (secret.expose().into(), level, words.as_str().into())
        }
        Err(message) => (SharedString::new(), 0, message.as_str().into()),
    }
}

/// What the strength bar says about a text: its level (0 for none) and its words.
pub(super) fn strength_of(text: &str) -> (i32, String) {
    strength_words(vault::estimate_strength(text))
}

/// The same for what was found already.
fn strength_words(found: Option<vault::StrengthEstimate>) -> (i32, String) {
    match found {
        None => (0, String::new()),
        Some(found) => (
            strength_level(found.strength),
            format!("{} · {} characters", found.strength.label(), found.length),
        ),
    }
}

fn strength_level(strength: vault::Strength) -> i32 {
    match strength {
        vault::Strength::Weak => 1,
        vault::Strength::Fair => 2,
        vault::Strength::Good => 3,
        _ => 4,
    }
}

/// What the line says about the stored password while it is still masked and not in the window:
/// the level and its word only, not how long it is.
fn stored_strength_words(found: Option<vault::Strength>) -> (i32, String) {
    match found {
        None => (0, String::new()),
        Some(strength) => (strength_level(strength), strength.label().to_owned()),
    }
}

/// What the form's Copy of the password sends, if anything. A password the form holds (`loaded`)
/// is the current one, even when empty (then there is nothing to copy); otherwise the stored one
/// of the entry is copied by the worker.
fn form_password_copy(
    entry: Option<EntryId>,
    loaded: bool,
    stored: bool,
    text: &str,
) -> Option<Command> {
    if loaded {
        return (!text.is_empty()).then(|| Command::CopyGenerated(vault::Secret::from(text)));
    }
    entry.filter(|_| stored).map(|entry| Command::Copy {
        entry,
        field: Field::Password,
    })
}

/// The window's form for what the worker sent.
fn form_data(seed: &FormSeed) -> FormData {
    let stored_strength = stored_strength_words(seed.strength);
    FormData {
        is_new: matches!(seed.target, FormTarget::New { .. }),
        letter: rows::letter_of(&seed.title).as_str().into(),
        icon: rows::tile_icon_of(&seed.title, &seed.url),
        title: seed.title.as_str().into(),
        username: seed.username.as_str().into(),
        password: SharedString::new(),
        password_loaded: false,
        password_stored: seed.has_password,
        password_shown: false,
        url: seed.url.as_str().into(),
        notes: seed.notes.as_str().into(),
        tags: strings(&seed.tags),
        tag_draft: SharedString::new(),
        groups: ModelRc::new(VecModel::from(
            seed.groups
                .iter()
                .map(|g| indented(&g.name, g.depth))
                .collect::<Vec<_>>(),
        )),
        group_names: ModelRc::new(VecModel::from(
            seed.groups
                .iter()
                .map(|g| SharedString::from(g.name.as_str()))
                .collect::<Vec<_>>(),
        )),
        group_depths: ModelRc::new(VecModel::from(
            seed.groups
                .iter()
                // The groups the person made sit at the root's own indent, theirs one step in.
                .map(|g| (g.depth as i32 - 1).max(0))
                .collect::<Vec<_>>(),
        )),
        group_paths: ModelRc::new(VecModel::from(
            group_paths(seed.groups.iter().map(|g| (g.name.as_str(), g.depth)))
                .into_iter()
                .map(SharedString::from)
                .collect::<Vec<_>>(),
        )),
        group_index: seed
            .groups
            .iter()
            .position(|g| g.id == seed.group)
            .unwrap_or(0) as i32,
        otp_state: i32::from(seed.has_totp),
        otp_text: SharedString::new(),
        otp_shown: false,
        fields: ModelRc::new(VecModel::from(
            seed.fields
                .iter()
                .map(|f| FormFieldItem {
                    name: f.name.as_str().into(),
                    value: f.value.as_deref().unwrap_or("").into(),
                    protected: f.protected,
                    loaded: f.value.is_some(),
                    shown: false,
                    original_name: f.name.as_str().into(),
                    was_protected: f.protected,
                    error: SharedString::new(),
                })
                .collect::<Vec<_>>(),
        )),
        attachments: ModelRc::new(VecModel::from(
            seed.attachments
                .iter()
                .map(|(name, size)| FormAttachItem {
                    name: name.as_str().into(),
                    size: present::format_size(*size).as_str().into(),
                    added: false,
                    removed: false,
                    source: SharedString::new(),
                })
                .collect::<Vec<_>>(),
        )),
        strength_level: stored_strength.0,
        strength_text: stored_strength.1.as_str().into(),
        ..FormData::default()
    }
}

impl App {
    // ---- opening the form ------------------------------------------------------------------

    pub(super) fn can_start_editing(&self) -> bool {
        if self.under_dialog() {
            return false;
        }
        let e = self.editing.borrow();
        matches!(*self.phase.borrow(), Phase::Open)
            && e.form.is_none()
            && e.opening.is_none()
            && e.confirm.is_none()
            && !self.closing()
            && e.actions == 0
    }

    /// A question is up, or a form or a lock/quit is on its way: what the entry actions and
    /// shortcuts do is held back until that is settled.
    pub(super) fn is_busy(&self) -> bool {
        let e = self.editing.borrow();
        e.confirm.is_some() || e.opening.is_some() || self.closing() || e.actions > 0 || e.copying
    }

    /// A dialog is over the main screen: nothing under it is edited, however the request came.
    fn under_dialog(&self) -> bool {
        self.ui.upgrade().is_some_and(|ui| dialog_open(&ui))
    }

    /// Whether a question can be put to the person now: not while another is up, or a form is
    /// open or on its way (what the worker asked about would be asked on top of it), or a lock
    /// or quit is under way. The worker's question is then dropped, and nothing was done.
    pub(super) fn can_ask(&self) -> bool {
        let e = self.editing.borrow();
        e.confirm.is_none() && e.form.is_none() && e.opening.is_none() && !self.closing()
    }

    /// Whether a file dropped now must not be attached: a dialog or a question is up, or a form
    /// is on its way, a copy is being saved, or a lock or quit is under way.
    pub(super) fn attach_blocked(&self) -> bool {
        let e = self.editing.borrow();
        self.under_dialog()
            || e.confirm.is_some()
            || e.opening.is_some()
            || e.copying
            || self.closing()
    }

    /// Attach files to an entry, outside the form. Counted and answered like an entry action.
    pub(super) fn send_attach(&self, entry: EntryId, paths: Vec<PathBuf>) {
        self.drop_move();
        self.editing.borrow_mut().actions += 1;
        self.worker.send(Command::AttachFile { entry, paths });
    }

    /// Send an entry action. The window counts it as under way until its answer comes.
    fn send_action(&self, action: EntryAction) {
        self.drop_move();
        self.editing.borrow_mut().actions += 1;
        self.worker.send(Command::Action(action));
    }

    /// Send a group action: counted like an entry action, and answered like one.
    pub(super) fn send_group_action(&self, action: GroupAction) {
        self.editing.borrow_mut().actions += 1;
        self.worker.send(Command::Group(action));
    }

    fn action_answered(&self) {
        let mut e = self.editing.borrow_mut();
        e.actions = e.actions.saturating_sub(1);
    }

    fn request_id(&self) -> u64 {
        let mut e = self.editing.borrow_mut();
        e.next_request += 1;
        e.next_request
    }

    pub(super) fn new_entry(&self) {
        if !self.can_start_editing() {
            return;
        }
        // In the group that is open, if one is; anywhere else, in the root group.
        let group = {
            let b = self.browsing.borrow();
            new_entry_group(b.scope_target.as_ref(), &b.sidebar)
        };
        self.open_form(FormTarget::New { group });
    }

    pub(super) fn edit_entry(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !self.can_start_editing() || !ui.get_has_detail() || ui.get_detail().in_bin {
            return;
        }
        let Some(id) = self.shown_entry() else { return };
        self.open_form(FormTarget::Edit(id));
    }

    fn open_form(&self, target: FormTarget) {
        self.drop_group_edit();
        let request = self.request_id();
        self.editing.borrow_mut().opening = Some(request);
        self.worker.send(Command::OpenForm { request, target });
    }

    fn apply_form_opened(&self, ui: &MainWindow, request: u64, seed: FormSeed) {
        if self.editing.borrow().opening != Some(request) {
            return;
        }
        self.forget_revealed();
        self.drop_undo();
        // A new entry arrives with a password made by the generator (with its default settings,
        // whatever the dialog was last set to): masked, and part of what the form
        // starts from, so an untouched form is not a change. The person can clear it or make
        // another.
        let starting_password = if matches!(seed.target, FormTarget::New { .. }) {
            generate(&GeneratorSettings::default()).ok()
        } else {
            None
        };
        let data = {
            let mut e = self.editing.borrow_mut();
            e.opening = None;
            e.serial += 1;
            let mut data = form_data(&seed);
            let stored_strength = (data.strength_level, data.strength_text.to_string());
            if let Some(password) = &starting_password {
                data.password = password.expose().into();
                data.password_loaded = true;
                let (level, words) = strength_of(password.expose());
                data.strength_level = level;
                data.strength_text = words.as_str().into();
            }
            let had_totp = seed.has_totp;
            e.form = Some(FormState {
                target: seed.target.clone(),
                groups: seed.groups.clone(),
                original: read_values(&data, had_totp),
                original_fields: seed.fields.iter().map(|f| f.name.clone()).collect(),
                had_totp,
                saving: None,
                revision: seed.revision,
                acknowledged: None,
                stale: None,
                stored_strength,
            });
            e.reveals.clear();
            e.fetched_password = None;
            e.fetched_fields.clear();
            e.pending_unprotect = None;
            data
        };
        // The form takes the keyboard: no dialog stays over it.
        self.close_settings_quietly(ui);
        self.shut_generator(ui);
        ui.set_form(data);
        ui.set_form_busy(false);
        ui.set_editing(true);
        // A copy key of the list that was waiting for a listing is not carried out behind the form.
        self.list_sync.borrow_mut().drop_pending();
        match seed.target {
            FormTarget::Edit(id) if seed.has_totp => self.start_form_code(ui, id),
            _ => self.stop_form_code(ui),
        }
        ui.set_form_focus_ticket(ui.get_form_focus_ticket().wrapping_add(1));
        self.observe(Observed::FormOpened);
    }

    // ---- the one-time code of the entry being edited ---------------------------------------

    /// The form shows the current code of the entry it edits, asked for here every second for as
    /// long as the form is open, whatever the list and the entry pane show (the sidebar can be
    /// clicked while the form is open, and the entry pane then goes).
    ///
    /// * One request is on its way at a time: if the worker is busy (a save, a merge) nothing
    ///   piles up behind it. A request that stays unanswered for `CODE_REASK` is sent again (the
    ///   entry may have lost its code, and have got one again since).
    /// * A code goes off the screen when its own time runs out (`CodeLine::seconds`), and not
    ///   before: a worker that is busy for a while does not take a valid code away.
    /// * No code is on view while the secrets of the form are masked by an automatic lock (until
    ///   the person is back, see `form_code_allowed`) or while a lock or quit is on its way.
    fn start_form_code(&self, ui: &MainWindow, entry: EntryId) {
        ui.set_form_code_text(SharedString::new());
        self.form_code_expiry.stop();
        self.editing.borrow_mut().code_asked = None;
        self.ask_form_code(entry);
        let weak = self.ui.clone();
        self.form_code_timer
            .start(TimerMode::Repeated, Duration::from_secs(1), move || {
                let (Some(ui), Some(app)) = (weak.upgrade(), super::current()) else {
                    return;
                };
                let asked = match app.editing.borrow().form.as_ref().map(|f| &f.target) {
                    Some(FormTarget::Edit(id)) => Some(*id),
                    _ => None,
                };
                let Some(id) = asked else {
                    app.stop_form_code(&ui);
                    return;
                };
                if !app.form_code_allowed() {
                    app.blank_form_code(&ui);
                    return;
                }
                app.ask_form_code(id);
            });
    }

    /// Ask the worker for the code, unless an earlier request is still unanswered.
    fn ask_form_code(&self, entry: EntryId) {
        {
            let mut e = self.editing.borrow_mut();
            if e.code_asked.is_some_and(|at| at.elapsed() < CODE_REASK) {
                return;
            }
            e.code_asked = Some(Instant::now());
        }
        self.worker.send(Command::RefreshCode(entry));
    }

    /// May the form show a code now?
    ///
    /// A code that was held (see `hold_form_code`) is let go when the person has done something in
    /// the window since the automatic lock gave up (`person_back`, set by `App::activity` and
    /// cleared by `auto_lock_blocked`), and the mask is clear again (the same moment the other
    /// secrets of the form may be shown again).
    fn form_code_allowed(&self) -> bool {
        if self.closing() {
            return false;
        }
        if self.form_code_held.get() {
            if self.person_back.get() && !self.auto_masked.get() {
                self.form_code_held.set(false);
            } else {
                return false;
            }
        }
        true
    }

    /// Take the code off the screen (the form goes on asking for none).
    pub(super) fn blank_form_code(&self, ui: &MainWindow) {
        self.form_code_expiry.stop();
        ui.set_form_code_text(SharedString::new());
    }

    fn stop_form_code(&self, ui: &MainWindow) {
        self.form_code_timer.stop();
        self.editing.borrow_mut().code_asked = None;
        self.blank_form_code(ui);
    }

    /// A code from the worker: is it the one the form edits? Then the form shows it (for the
    /// seconds it has left, and not longer).
    pub(super) fn apply_form_code(&self, ui: &MainWindow, code: &CodeLine) -> bool {
        {
            let mut e = self.editing.borrow_mut();
            let mine = matches!(e.form.as_ref().map(|f| &f.target), Some(FormTarget::Edit(id)) if *id == code.entry);
            if !mine || !self.form_code_timer.running() {
                return false;
            }
            e.code_asked = None;
        }
        if !self.form_code_allowed() {
            self.blank_form_code(ui);
            return false;
        }
        ui.set_form_code_text(code.text.as_str().into());
        let weak = self.ui.clone();
        self.form_code_expiry.start(
            TimerMode::SingleShot,
            Duration::from_secs(u64::from(code.seconds)),
            move || {
                if let (Some(ui), Some(app)) = (weak.upgrade(), super::current()) {
                    app.blank_form_code(&ui);
                }
            },
        );
        true
    }

    /// An automatic lock masked the form's secrets: the code goes with them, and stays off until
    /// `release_form_code` (the person is back and the mask is clear).
    pub(super) fn hold_form_code(&self, ui: &MainWindow) {
        self.form_code_held.set(true);
        self.person_back.set(false);
        self.blank_form_code(ui);
    }

    // ---- reading the form --------------------------------------------------------------------

    /// What the form holds now, with a value that was only fetched to be shown (and not changed)
    /// counted as not loaded.
    fn current_values(&self, ui: &MainWindow) -> Option<(FormValues, bool)> {
        let e = self.editing.borrow();
        let form = e.form.as_ref()?;
        let mut values = read_values(&ui.get_form(), form.had_totp);
        if let PasswordEdit::Value(w) = &values.password
            && e.fetched_password.as_ref() == Some(w)
        {
            values.password = PasswordEdit::Untouched;
        }
        for field in &mut values.fields {
            if let (Some(original), Some(value)) = (&field.original, &field.value)
                && field.was_protected
                && e.fetched_fields.get(original) == Some(value)
            {
                field.value = None;
            }
        }
        let changed = values.is_changed_from(&form.original);
        Some((values, changed))
    }

    pub(super) fn form_is_changed(&self) -> bool {
        self.ui
            .upgrade()
            .and_then(|ui| self.current_values(&ui))
            .is_some_and(|(_, changed)| changed)
    }

    pub(super) fn form_is_open(&self) -> bool {
        self.editing.borrow().form.is_some()
    }

    // ---- closing the form -------------------------------------------------------------------

    /// Take everything the form held out of the window and out of this module.
    fn close_form(&self, ui: &MainWindow) {
        {
            let mut e = self.editing.borrow_mut();
            e.form = None;
            e.opening = None;
            e.reveals.clear();
            e.fetched_password = None;
            e.fetched_fields.clear();
            e.pending_unprotect = None;
        }
        self.shut_form_generator(ui);
        // A field of this form must not take the keys in a later one.
        ui.set_refocus_target(-1);
        self.form_reveal_timer.stop();
        self.stop_form_code(ui);
        ui.set_editing(false);
        // A new, empty form: the models and the strings the old one held are dropped.
        ui.set_form(FormData::default());
        ui.set_form_busy(false);
        bump_refocus(ui);
        self.observe(Observed::FormClosed);
        // A lock that was held back for this form is looked at again, once this is over.
        self.auto_soon();
    }

    pub(super) fn form_cancel(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        {
            let e = self.editing.borrow();
            if e.confirm.is_some() || e.form.as_ref().is_none_or(|f| f.saving.is_some()) {
                return;
            }
        }
        if self.form_is_changed() {
            self.ask(Confirm::DiscardForm(After::CloseForm));
        } else {
            self.close_form(&ui);
        }
    }

    // ---- saving the form ---------------------------------------------------------------------

    pub(super) fn form_save(&self) {
        self.save_form(false);
    }

    /// The form's Save. With `overwrite` the person has been told that another program changed
    /// the entry meanwhile, and wants theirs ("Save mine anyway").
    fn save_form(&self, overwrite: bool) {
        let Some(ui) = self.ui.upgrade() else { return };
        {
            // A question is up, or a lock or quit is on its way: the form takes no Save.
            let e = self.editing.borrow();
            if e.confirm.is_some() || self.closing() {
                return;
            }
        }
        let Some((values, changed)) = self.current_values(&ui) else {
            return;
        };
        let (target, groups, original_fields, revision) = {
            let e = self.editing.borrow();
            let Some(form) = e.form.as_ref() else { return };
            // What another program did to the entry is answered first (the form says so).
            if form.saving.is_some() || (form.stale.is_some() && !overwrite) {
                return;
            }
            (
                form.target.clone(),
                form.groups.clone(),
                form.original_fields.clone(),
                // What the person was told about, if they were: a change made after that is
                // refused again.
                form.acknowledged.or(form.revision),
            )
        };
        // Nothing was changed in an entry that exists: nothing to save.
        if !changed && matches!(target, FormTarget::Edit(_)) {
            self.close_form(&ui);
            return;
        }
        let Some(mut submit) = values.submit(&groups, &original_fields) else {
            self.show_general_error(&ui, "There is no group to put the entry in.");
            return;
        };
        submit.revision = revision;
        let request = self.request_id();
        if let Some(form) = self.editing.borrow_mut().form.as_mut() {
            form.saving = Some(request);
            form.stale = None;
        }
        self.clear_form_errors(&ui);
        ui.set_form_busy(true);
        self.worker.send(Command::SaveEntry {
            request,
            target,
            submit: Box::new(submit),
        });
    }

    fn clear_form_errors(&self, ui: &MainWindow) {
        let mut d = ui.get_form();
        d.title_error = SharedString::new();
        d.username_error = SharedString::new();
        d.password_error = SharedString::new();
        d.url_error = SharedString::new();
        d.notes_error = SharedString::new();
        d.tags_error = SharedString::new();
        d.otp_error = SharedString::new();
        d.fields_error = SharedString::new();
        d.attachments_error = SharedString::new();
        d.group_error = SharedString::new();
        d.general_error = SharedString::new();
        d.stale = SharedString::new();
        d.stale_choice = false;
        for i in 0..d.fields.row_count() {
            if let Some(mut item) = d.fields.row_data(i)
                && !item.error.is_empty()
            {
                item.error = SharedString::new();
                d.fields.set_row_data(i, item);
            }
        }
        ui.set_form(d);
    }

    fn show_general_error(&self, ui: &MainWindow, message: &str) {
        let mut d = ui.get_form();
        d.general_error = message.into();
        ui.set_form(d);
    }

    fn apply_entry_saved(&self, ui: &MainWindow, request: u64, entry: EntryId, sidebar: Sidebar) {
        let ours = self
            .editing
            .borrow()
            .form
            .as_ref()
            .is_some_and(|f| f.saving == Some(request));
        if !ours {
            return;
        }
        self.close_form(ui);
        self.apply_sidebar(sidebar);
        // The saved entry is the one shown (a new entry too, if the list has it).
        self.panel.borrow_mut().select(Some(entry));
        self.forget_revealed();
        self.worker.send(Command::Select(Some(entry)));
        self.browse();
        self.observe(Observed::EntrySaved);
        self.continue_leave();
    }

    /// A lock or quit that waited for the form's save goes on now.
    fn continue_leave(&self) {
        let waiting = self.editing.borrow_mut().leave_after_save.take();
        if let Some(intent) = waiting {
            self.leave(intent);
        }
    }

    fn apply_entry_rejected(&self, ui: &MainWindow, request: u64, rejection: Rejection) {
        let ours = self
            .editing
            .borrow()
            .form
            .as_ref()
            .is_some_and(|f| f.saving == Some(request));
        if !ours {
            return;
        }
        if let Some(form) = self.editing.borrow_mut().form.as_mut() {
            form.saving = None;
        }
        if let Some(stale) = rejection.stale {
            // Nothing was tried: the entry is not what the form started from.
            self.free_form_unless_closing(ui);
            self.set_stale(ui, stale);
            self.observe(Observed::EntryRejected);
            self.continue_leave();
            return;
        }
        let mut d = ui.get_form();
        for FormError { spot, message } in rejection.errors {
            let message: SharedString = message.as_str().into();
            match spot {
                FormSpot::Title => d.title_error = message,
                FormSpot::UserName => d.username_error = message,
                FormSpot::Password => d.password_error = message,
                FormSpot::Url => d.url_error = message,
                FormSpot::Notes => d.notes_error = message,
                FormSpot::Tags => d.tags_error = message,
                FormSpot::Totp => d.otp_error = message,
                FormSpot::Field(name) => {
                    let at = (0..d.fields.row_count()).find(|&i| {
                        d.fields
                            .row_data(i)
                            .is_some_and(|f| f.name == name.as_str())
                    });
                    match at.and_then(|i| d.fields.row_data(i).map(|f| (i, f))) {
                        Some((i, mut item)) => {
                            item.error = message;
                            d.fields.set_row_data(i, item);
                        }
                        None => d.fields_error = message,
                    }
                }
                FormSpot::Fields => d.fields_error = message,
                FormSpot::Attachments => d.attachments_error = message,
                FormSpot::Group => d.group_error = message,
                FormSpot::Form => d.general_error = message,
            }
        }
        ui.set_form(d);
        self.free_form_unless_closing(ui);
        self.observe(Observed::EntryRejected);
        self.continue_leave();
    }

    /// The form takes edits again, unless a lock or quit is on its way: the form is closed by
    /// it (or the draft of it is made from what is there now, an automatic lock), and what is
    /// typed meanwhile would be lost.
    fn free_form_unless_closing(&self, ui: &MainWindow) {
        let closing = self.closing();
        ui.set_form_busy(closing);
        self.observe(Observed::FormBusy { busy: closing });
    }

    // ---- an entry that another program changed under the form ----------------------------------

    /// After a merge: is the entry the form is open for still what the form started from? The
    /// worker answers with [`Event::FormChecked`].
    fn check_open_form(&self) {
        let e = self.editing.borrow();
        let Some(form) = e.form.as_ref() else { return };
        let FormTarget::Edit(entry) = form.target else {
            return;
        };
        if form.saving.is_some() || e.opening.is_some() {
            return;
        }
        // Also while the form already says that the entry changed: a later change, or the entry
        // going to the bin or being deleted, changes what is said. The check is against what the
        // person was told about.
        self.worker.send(Command::CheckForm {
            serial: e.serial,
            entry,
            revision: form.acknowledged.or(form.revision),
        });
    }

    fn apply_form_checked(&self, ui: &MainWindow, serial: u64, stale: Option<Stale>) {
        let ours = {
            let e = self.editing.borrow();
            e.serial == serial
                && e.opening.is_none()
                && e.form
                    .as_ref()
                    .is_some_and(|f| f.saving.is_none() && f.stale != stale)
        };
        if let (true, Some(stale)) = (ours, stale) {
            self.set_stale(ui, stale);
        }
    }

    /// Say in the form that another program changed, binned or deleted the entry. What the
    /// person typed stays where it is until they say what to do. A form with nothing typed
    /// has nothing to lose: it starts again from the entry as it is now.
    fn set_stale(&self, ui: &MainWindow, stale: Stale) {
        let Some(entry) = self
            .editing
            .borrow()
            .form
            .as_ref()
            .and_then(FormState::entry)
        else {
            return;
        };
        if matches!(stale, Stale::Changed { .. }) && !self.form_is_changed() {
            ui.set_form_busy(true);
            self.open_form(FormTarget::Edit(entry));
            self.toast(
                "This entry was changed by another program. The form shows the new version.",
            );
            return;
        }
        // An entry that is gone has no code any more: none is shown for it (and none asked for).
        if matches!(stale, Stale::Deleted) {
            self.stop_form_code(ui);
        }
        let (text, choice) = stale_text(stale);
        if let Some(form) = self.editing.borrow_mut().form.as_mut() {
            form.stale = Some(stale);
            if let Stale::Changed { revision, .. } = stale {
                form.acknowledged = Some(revision);
            }
        }
        let mut d = ui.get_form();
        d.stale = text.into();
        d.stale_choice = choice;
        ui.set_form(d);
        self.observe(Observed::FormStale(stale));
    }

    /// The form's answer to what was said about the entry: 1 "Save mine anyway", 2 "Discard my
    /// changes" (the form starts again from the entry as it is now, or closes if it is gone).
    pub(super) fn form_stale_answer(&self, which: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let (stale, entry) = {
            let e = self.editing.borrow();
            if e.confirm.is_some() || self.closing() {
                return;
            }
            let Some(form) = e.form.as_ref() else { return };
            if form.saving.is_some() {
                return;
            }
            let Some(stale) = form.stale else { return };
            (stale, form.entry())
        };
        match (which, stale, entry) {
            (1, Stale::Changed { .. }, _) => self.save_form(true),
            (2, Stale::Changed { .. }, Some(entry)) => {
                // What was typed goes, because the person said so.
                ui.set_form_busy(true);
                self.open_form(FormTarget::Edit(entry));
            }
            (2, _, _) => self.close_form(&ui),
            _ => {}
        }
    }

    // ---- what the person types ---------------------------------------------------------------

    /// Something with an error next to it was edited: the error goes away.
    pub(super) fn form_typed(&self, what: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let mut d = ui.get_form();
        match what {
            1 => {
                d.title_error = SharedString::new();
                d.letter = rows::letter_of(&d.title).as_str().into();
                d.icon = rows::tile_icon_of(&d.title, &d.url);
            }
            2 => d.username_error = SharedString::new(),
            3 => {
                d.url_error = SharedString::new();
                d.icon = rows::tile_icon_of(&d.title, &d.url);
            }
            4 => d.notes_error = SharedString::new(),
            5 => d.fields_error = SharedString::new(),
            _ => {}
        }
        ui.set_form(d);
    }

    pub(super) fn form_password_edited(&self, text: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        let mut d = ui.get_form();
        // What was typed is the password now, whatever the form held before.
        d.password_loaded = true;
        d.password_error = SharedString::new();
        let (level, words) = strength_of(text);
        d.strength_level = level;
        d.strength_text = words.as_str().into();
        ui.set_form(d);
    }

    pub(super) fn form_otp_action(&self, what: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let had = self
            .editing
            .borrow()
            .form
            .as_ref()
            .is_some_and(|f| f.had_totp);
        let mut d = ui.get_form();
        d.otp_error = SharedString::new();
        match what {
            1 => {
                d.otp_state = 2;
                d.otp_text = SharedString::new();
                d.otp_shown = false;
            }
            2 => d.otp_state = 3,
            3 => d.otp_state = 1,
            _ => {
                d.otp_state = i32::from(had);
                d.otp_text = SharedString::new();
                d.otp_shown = false;
            }
        }
        self.editing
            .borrow_mut()
            .reveals
            .retain(|(r, _)| *r != Reveal::Otp);
        ui.set_form(d);
    }

    pub(super) fn form_otp_edited(&self, _text: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        let mut d = ui.get_form();
        d.otp_error = SharedString::new();
        ui.set_form(d);
    }

    pub(super) fn form_field_edited(&self, index: i32, _text: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        let d = ui.get_form();
        let Some(i) = usize::try_from(index).ok() else {
            return;
        };
        // A value that was typed is the value, whatever was fetched before it.
        if let Some(mut item) = d.fields.row_data(i) {
            item.loaded = true;
            item.error = SharedString::new();
            d.fields.set_row_data(i, item);
        }
    }

    pub(super) fn form_field_protect(&self, index: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let d = ui.get_form();
        let Some((i, item)) = usize::try_from(index)
            .ok()
            .and_then(|i| d.fields.row_data(i).map(|f| (i, f)))
        else {
            return;
        };
        // A protected value that is not in the form is fetched first: it is going to be shown.
        if item.protected && !item.loaded && !item.original_name.is_empty() {
            self.editing.borrow_mut().pending_unprotect = Some(item.original_name.to_string());
            self.fetch_field(Field::Custom(item.original_name.to_string()));
            return;
        }
        {
            let mut e = self.editing.borrow_mut();
            if e.pending_unprotect.as_deref() == Some(item.original_name.as_str()) {
                e.pending_unprotect = None;
            }
        }
        let mut item = item;
        item.protected = !item.protected;
        item.shown = false;
        d.fields.set_row_data(i, item);
        self.forget_field_reveal(i);
    }

    pub(super) fn form_add_field(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let d = ui.get_form();
        if let Some(model) = d.fields.as_any().downcast_ref::<VecModel<FormFieldItem>>() {
            model.push(FormFieldItem {
                name: SharedString::new(),
                value: SharedString::new(),
                protected: false,
                loaded: true,
                shown: false,
                original_name: SharedString::new(),
                was_protected: false,
                error: SharedString::new(),
            });
        }
    }

    pub(super) fn form_remove_field(&self, index: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let d = ui.get_form();
        let Some(i) = usize::try_from(index).ok() else {
            return;
        };
        if let Some(model) = d.fields.as_any().downcast_ref::<VecModel<FormFieldItem>>()
            && i < model.row_count()
        {
            model.remove(i);
        }
        // Later fields moved up: what was revealed is hidden again rather than followed.
        self.hide_all_form_reveals(&ui);
    }

    pub(super) fn form_add_tag(&self, text: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        let mut d = ui.get_form();
        let current: Vec<String> = d.tags.iter().map(|t| t.to_string()).collect();
        let next = with_tag(&current, text);
        if next.len() != current.len() {
            d.tags = strings(&next);
        }
        d.tag_draft = SharedString::new();
        d.tags_error = SharedString::new();
        ui.set_form(d);
    }

    pub(super) fn form_remove_tag(&self, index: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let mut d = ui.get_form();
        let mut current: Vec<String> = d.tags.iter().map(|t| t.to_string()).collect();
        if let Ok(i) = usize::try_from(index)
            && i < current.len()
        {
            current.remove(i);
            d.tags = strings(&current);
            ui.set_form(d);
        }
    }

    // ---- copying ---------------------------------------------------------------------------

    /// The password field's Copy: what the form has (typed, generated or fetched), else the
    /// stored password of the entry, which is read by the worker and never comes to the window.
    /// The same clipboard path as the entry view's Copy either way.
    pub(super) fn form_copy_password(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let entry = {
            let e = self.editing.borrow();
            let Some(form) = e.form.as_ref() else { return };
            form.entry()
        };
        self.list_sync.borrow_mut().drop_pending();
        let d = ui.get_form();
        if let Some(command) = form_password_copy(
            entry,
            d.password_loaded,
            d.password_stored,
            d.password.as_str(),
        ) {
            self.worker.send(command);
        }
    }

    /// Which form is open, for a file dropped on it.
    pub(super) fn form_serial(&self) -> u64 {
        self.editing.borrow().serial
    }

    // ---- attachments -------------------------------------------------------------------------

    pub(super) fn form_attach(&self) {
        if !self.form_is_open() {
            return;
        }
        let weak = Rc::downgrade(&current().expect("the app is installed"));
        let Some(ui) = self.ui.upgrade() else { return };
        let dialog = over_window(rfd::AsyncFileDialog::new().set_title("Attach a file"), &ui);
        let serial = self.editing.borrow().serial;
        let _ = slint::spawn_local(async move {
            if let (Some(file), Some(app)) = (dialog.pick_file().await, weak.upgrade()) {
                // For the form that was open when the dialog was asked for.
                app.attachment_chosen_for(serial, file.path().to_path_buf());
            }
        });
    }

    /// A file was chosen to be attached. The row is in the form at once (the worker reads the
    /// file itself when the form is saved, so Save never leaves it out); its size is asked on a
    /// helper thread (a file on a network mount can take its time) and put in the row when known.
    /// A choice made for another form than the one open now is dropped.
    #[cfg(feature = "selftest")]
    pub fn attachment_chosen(&self, path: PathBuf) {
        self.attachment_chosen_for(self.editing.borrow().serial, path);
    }

    pub(super) fn attachment_chosen_for(&self, serial: u64, path: PathBuf) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !self.form_is_open() || self.editing.borrow().serial != serial {
            return;
        }
        // The save that is on its way has the files the form had when it was sent: a file that
        // came now would not be in it.
        if self
            .editing
            .borrow()
            .form
            .as_ref()
            .is_some_and(|f| f.saving.is_some())
        {
            self.toast("The entry is being saved");
            return;
        }
        let d = ui.get_form();
        let source: SharedString = path.to_string_lossy().as_ref().into();
        // The same file twice is one attachment.
        if d.attachments.iter().any(|a| a.added && a.source == source) {
            return;
        }
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        if let Some(model) = d
            .attachments
            .as_any()
            .downcast_ref::<VecModel<FormAttachItem>>()
        {
            model.push(FormAttachItem {
                name: name.as_str().into(),
                size: SharedString::new(),
                added: true,
                removed: false,
                source,
            });
        }
        let _ = std::thread::Builder::new()
            .name("attachment-size".into())
            .spawn(move || {
                let meta = std::fs::metadata(&path).ok();
                let folder = meta.as_ref().is_some_and(|m| !m.is_file());
                let size = meta.map(|m| m.len());
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = current() {
                        if folder {
                            app.attachment_refused(serial, &path);
                        } else {
                            app.attachment_known(serial, path, size);
                        }
                    }
                });
            });
    }

    /// A folder (or anything else that is not a file) does not stay in the form's list.
    fn attachment_refused(&self, serial: u64, path: &Path) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !self.form_is_open() || self.editing.borrow().serial != serial {
            return;
        }
        let source: SharedString = path.to_string_lossy().as_ref().into();
        let attachments = ui.get_form().attachments;
        if let Some(model) = attachments
            .as_any()
            .downcast_ref::<VecModel<FormAttachItem>>()
            && let Some(i) = model.iter().position(|a| a.added && a.source == source)
        {
            model.remove(i);
            self.toast(&crate::worker::not_a_regular_file(path));
        }
    }

    fn attachment_known(&self, serial: u64, path: PathBuf, size: Option<u64>) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !self.form_is_open() || self.editing.borrow().serial != serial {
            return;
        }
        let d = ui.get_form();
        let source: SharedString = path.to_string_lossy().as_ref().into();
        let text: SharedString = size
            .map_or_else(String::new, present::format_size)
            .as_str()
            .into();
        for i in 0..d.attachments.row_count() {
            if let Some(mut item) = d.attachments.row_data(i)
                && item.added
                && item.source == source
            {
                item.size = text;
                d.attachments.set_row_data(i, item);
                break;
            }
        }
    }

    /// The button of an attachment's row: an attachment of the entry is marked to be removed (or
    /// kept again); one that was only chosen is dropped from the form.
    pub(super) fn form_attachment_action(&self, index: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let d = ui.get_form();
        let Some(i) = usize::try_from(index).ok() else {
            return;
        };
        let Some(mut item) = d.attachments.row_data(i) else {
            return;
        };
        if item.added {
            if let Some(model) = d
                .attachments
                .as_any()
                .downcast_ref::<VecModel<FormAttachItem>>()
            {
                model.remove(i);
            }
        } else {
            item.removed = !item.removed;
            d.attachments.set_row_data(i, item);
        }
    }

    // ---- showing secrets in the form -----------------------------------------------------------

    fn fetch_field(&self, field: Field) {
        let (serial, entry) = {
            let e = self.editing.borrow();
            (e.serial, e.form.as_ref().and_then(FormState::entry))
        };
        self.worker.send(Command::ReadFormField {
            serial,
            entry,
            field,
        });
    }

    pub(super) fn form_toggle_reveal(&self, what: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let mut d = ui.get_form();
        match what {
            1 => {
                if d.password_shown {
                    ui.set_form(d);
                    self.hide_form_reveal(&ui, Reveal::Password);
                    return;
                }
                if !d.password_loaded && d.password_stored {
                    self.fetch_field(Field::Password);
                    return;
                }
                d.password_shown = true;
                ui.set_form(d);
                self.note_reveal(Reveal::Password);
            }
            2 => {
                if d.otp_shown {
                    ui.set_form(d);
                    self.hide_form_reveal(&ui, Reveal::Otp);
                    return;
                }
                d.otp_shown = true;
                ui.set_form(d);
                self.note_reveal(Reveal::Otp);
            }
            n if n >= 100 => {
                let Ok(i) = usize::try_from(n - 100) else {
                    return;
                };
                let Some(mut item) = d.fields.row_data(i) else {
                    return;
                };
                if item.shown {
                    ui.set_form(d);
                    self.hide_form_reveal(&ui, Reveal::Field(i));
                    return;
                }
                if item.protected && !item.loaded && !item.original_name.is_empty() {
                    self.fetch_field(Field::Custom(item.original_name.to_string()));
                    return;
                }
                item.shown = true;
                d.fields.set_row_data(i, item);
                self.note_reveal(Reveal::Field(i));
            }
            _ => {}
        }
    }

    /// The worker sent a value the form asked for.
    fn apply_form_value(
        &self,
        ui: &MainWindow,
        serial: u64,
        field: Field,
        secret: Option<vault::Secret>,
    ) {
        {
            let e = self.editing.borrow();
            if e.form.is_none() || e.serial != serial {
                return;
            }
        }
        let Some(secret) = secret else {
            self.toast("Cannot read that value");
            return;
        };
        let mut d = ui.get_form();
        match field {
            Field::Password => {
                if !put_fetched_password(&mut d, secret.expose()) {
                    return;
                }
                self.editing.borrow_mut().fetched_password = Some(Wiped::new(secret.expose()));
                ui.set_form(d);
                self.note_reveal(Reveal::Password);
            }
            Field::Custom(name) => {
                let at = (0..d.fields.row_count()).find(|&i| {
                    d.fields
                        .row_data(i)
                        .is_some_and(|f| f.original_name == name.as_str())
                });
                let Some((i, mut item)) = at.and_then(|i| d.fields.row_data(i).map(|f| (i, f)))
                else {
                    return;
                };
                let unprotect = self.editing.borrow().pending_unprotect.as_deref() == Some(&name);
                let put = put_fetched_field(&mut item, secret.expose(), unprotect);
                {
                    let mut e = self.editing.borrow_mut();
                    if put {
                        e.fetched_fields
                            .insert(name.clone(), Wiped::new(secret.expose()));
                    }
                    if unprotect {
                        e.pending_unprotect = None;
                    }
                }
                if put || unprotect {
                    d.fields.set_row_data(i, item);
                }
                if unprotect {
                    self.forget_field_reveal(i);
                } else if put {
                    self.note_reveal(Reveal::Field(i));
                }
            }
            _ => {}
        }
    }

    fn note_reveal(&self, what: Reveal) {
        {
            let mut e = self.editing.borrow_mut();
            e.reveals.retain(|(r, _)| *r != what);
            e.reveals.push((what, Instant::now() + REVEAL_FOR));
        }
        self.arm_form_reveal_timer();
    }

    fn arm_form_reveal_timer(&self) {
        let next = self
            .editing
            .borrow()
            .reveals
            .iter()
            .map(|(_, at)| *at)
            .min();
        match next {
            None => self.form_reveal_timer.stop(),
            Some(at) => {
                let weak = self.ui.clone();
                self.form_reveal_timer.start(
                    TimerMode::SingleShot,
                    at.saturating_duration_since(Instant::now()),
                    move || {
                        if weak.upgrade().is_some()
                            && let Some(app) = current()
                        {
                            app.hide_expired_form_reveals();
                        }
                    },
                );
            }
        }
    }

    fn hide_expired_form_reveals(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let now = Instant::now();
        let due: Vec<Reveal> = self
            .editing
            .borrow()
            .reveals
            .iter()
            .filter(|(_, at)| *at <= now)
            .map(|(r, _)| *r)
            .collect();
        for reveal in due {
            self.hide_form_reveal(&ui, reveal);
        }
        self.arm_form_reveal_timer();
    }

    fn hide_all_form_reveals(&self, ui: &MainWindow) {
        let all: Vec<Reveal> = self
            .editing
            .borrow()
            .reveals
            .iter()
            .map(|(r, _)| *r)
            .collect();
        for reveal in all {
            self.hide_form_reveal(ui, reveal);
        }
        // Whatever else is shown (a plain flag set by hand) goes too.
        let d = ui.get_form();
        for i in 0..d.fields.row_count() {
            if let Some(mut item) = d.fields.row_data(i)
                && item.shown
            {
                item.shown = false;
                d.fields.set_row_data(i, item);
            }
        }
    }

    fn forget_field_reveal(&self, index: usize) {
        self.editing
            .borrow_mut()
            .reveals
            .retain(|(r, _)| *r != Reveal::Field(index));
        self.arm_form_reveal_timer();
    }

    /// Hide a value in the form. A value that was only fetched (and not changed) leaves the
    /// window again; one that was typed stays in its field, masked.
    fn hide_form_reveal(&self, ui: &MainWindow, what: Reveal) {
        self.editing
            .borrow_mut()
            .reveals
            .retain(|(r, _)| *r != what);
        let mut d = ui.get_form();
        match what {
            Reveal::Password => {
                d.password_shown = false;
                let fetched = self.editing.borrow().fetched_password.clone();
                if fetched.is_some_and(|w| w.as_str() == d.password.as_str()) {
                    d.password = SharedString::new();
                    d.password_loaded = false;
                    let (level, words) = self
                        .editing
                        .borrow()
                        .form
                        .as_ref()
                        .map(|f| f.stored_strength.clone())
                        .unwrap_or_default();
                    d.strength_level = level;
                    d.strength_text = words.as_str().into();
                    self.editing.borrow_mut().fetched_password = None;
                }
                ui.set_form(d);
            }
            Reveal::Otp => {
                d.otp_shown = false;
                ui.set_form(d);
            }
            Reveal::Field(i) => {
                if let Some(mut item) = d.fields.row_data(i) {
                    item.shown = false;
                    let original = item.original_name.to_string();
                    let fetched = self.editing.borrow().fetched_fields.get(&original).cloned();
                    if item.protected && fetched.is_some_and(|w| w.as_str() == item.value.as_str())
                    {
                        item.value = SharedString::new();
                        item.loaded = false;
                        self.editing.borrow_mut().fetched_fields.remove(&original);
                    }
                    d.fields.set_row_data(i, item);
                }
            }
        }
        self.arm_form_reveal_timer();
    }

    // ---- the generator -----------------------------------------------------------------------

    fn set_new_password(&self, ui: &MainWindow, text: &str) {
        let mut d = ui.get_form();
        d.password = text.into();
        d.password_loaded = true;
        d.password_shown = true;
        d.password_error = SharedString::new();
        let (level, words) = strength_of(text);
        d.strength_level = level;
        d.strength_text = words.as_str().into();
        ui.set_form(d);
        self.note_reveal(Reveal::Password);
    }

    /// "Accept" of the generator's dialog: `text` goes into the password (0) or into custom
    /// field `target - 1`.
    pub(super) fn use_generated(&self, ui: &MainWindow, target: i32, text: &str) {
        match usize::try_from(target - 1).ok() {
            Some(i) => self.set_new_field_value(ui, i, text),
            None => self.set_new_password(ui, text),
        }
    }

    /// As typing into the value of custom field `i`; a protected one is shown too, as a generated
    /// password is.
    fn set_new_field_value(&self, ui: &MainWindow, i: usize, text: &str) {
        let d = ui.get_form();
        let Some(mut item) = d.fields.row_data(i) else {
            return;
        };
        item.value = text.into();
        item.loaded = true;
        item.error = SharedString::new();
        let protected = item.protected;
        if protected {
            item.shown = true;
        }
        d.fields.set_row_data(i, item);
        if protected {
            self.note_reveal(Reveal::Field(i));
        }
    }

    // ---- entry actions -----------------------------------------------------------------------

    pub(super) fn delete_entry(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if self.under_dialog()
            || self.is_busy()
            || self.form_is_open()
            || !ui.get_has_detail()
            || ui.get_detail().in_bin
        {
            return;
        }
        if let Some(id) = self.shown_entry() {
            // Without a Recycle Bin the one question is the one that says it is for good.
            let recycles = self.browsing.borrow().sidebar.bin_enabled;
            let title = ui.get_detail().title.into();
            self.ask(if recycles {
                Confirm::DeleteToBin(id, title)
            } else {
                Confirm::DeleteNoBin(id, title)
            });
        }
    }

    pub(super) fn restore_entry(&self) {
        if self.under_dialog() || self.is_busy() || self.form_is_open() {
            return;
        }
        if let Some(id) = self.shown_entry() {
            self.send_action(EntryAction::Restore(id));
        }
    }

    /// The Undo button of the notice, or Cmd+Z while it shows: restore what the last delete
    /// moved to the Recycle Bin. The worker looks whether it is still there.
    pub(super) fn undo_delete(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if self.is_busy() || self.form_is_open() || dialog_open(&ui) {
            return;
        }
        let Some(item) = self.undo.get() else { return };
        self.drop_undo();
        self.toast_timer.stop();
        ui.set_toast(SharedString::new());
        self.undoing.set(Some((item, self.browsing.borrow().picks)));
        match item {
            BinItem::Entry(id) => self.send_action(EntryAction::Restore(id)),
            BinItem::Group(group) => self.send_group_action(GroupAction::Restore { group }),
        }
    }

    /// Whether the notice of a delete may get its Undo now: not on the way out, nor under a
    /// form, a question or a dialog, nor while a group is being named or moved.
    fn can_offer_undo(&self, ui: &MainWindow) -> bool {
        let b = self.browsing.borrow();
        self.can_ask() && !dialog_open(ui) && b.group_edit.is_none() && b.moving.is_none()
    }

    pub(super) fn delete_forever(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if self.under_dialog()
            || self.is_busy()
            || self.form_is_open()
            || !ui.get_has_detail()
            || !ui.get_detail().in_bin
        {
            return;
        }
        if let Some(id) = self.shown_entry() {
            self.ask(Confirm::DeleteForever(id, ui.get_detail().title.into()));
        }
    }

    /// The title of `entry` as the window has it: in the entry view, else in the list; empty if
    /// it is in neither.
    fn title_of(&self, ui: &MainWindow, entry: EntryId) -> String {
        if self.shown_entry() == Some(entry) {
            return ui.get_detail().title.into();
        }
        self.rows
            .position_of(entry)
            .and_then(|row| self.rows.row_data(row))
            .map(|row| row.title.into())
            .unwrap_or_default()
    }

    pub(super) fn empty_bin(&self) {
        if self.under_dialog()
            || self.is_busy()
            || self.form_is_open()
            || self.browsing.borrow().sidebar.bin.is_none()
        {
            return;
        }
        self.ask(Confirm::EmptyBin);
    }

    /// What is shown is out of date (an action was done, or a merge brought changes): take the
    /// new counts, list again, and ask again for the entry that is open (it may have changed, and
    /// it may be gone: then its details do not come, and the panel closes).
    fn refresh_lists(&self, sidebar: Sidebar) {
        self.apply_sidebar(sidebar);
        self.browse();
        let selected = self.panel.borrow().selected();
        if selected.is_some() {
            self.set_selected(selected);
        }
    }

    pub(super) fn apply_mutated(&self, sidebar: Sidebar, notice: Option<String>) {
        self.refresh_lists(sidebar);
        if let Some(notice) = notice {
            self.toast(&notice);
        }
        self.observe(Observed::Mutated);
    }

    /// The sidebar changed under the shell (an entry came, went or moved): take its counts, keep
    /// what was open (by name, not by position), and open "All entries" if what was open is gone.
    fn apply_sidebar(&self, sidebar: Sidebar) {
        let opened = {
            let mut b = self.browsing.borrow_mut();
            let carried = carry_over(&b.sidebar, &b.expanded, b.scope_target.clone(), sidebar);
            b.sidebar = carried.sidebar;
            b.expanded = carried.expanded;
            b.scope_target = Some(carried.target);
            carried.opened
        };
        for group in opened {
            self.worker.send(Command::SetExpanded {
                group,
                expanded: true,
            });
        }
        // A name typed for a group that is gone (or for a new one in it) is given up.
        let gone = {
            let b = self.browsing.borrow();
            b.group_edit
                .is_some_and(|edit| !edit_survives(edit, &b.sidebar))
        };
        if gone {
            self.drop_group_name();
        }
        // And a move of a group that is gone, or in the recycle bin now.
        {
            let mut b = self.browsing.borrow_mut();
            if b.moving.is_some_and(|id| !move_survives(id, &b.sidebar)) {
                b.moving = None;
            }
        }
        self.rebuild_side();
    }

    // ---- saving: the line, the banner ----------------------------------------------------------

    fn apply_save(&self, event: SaveEvent) {
        let restored = event == SaveEvent::Abandoned;
        let status = match event {
            SaveEvent::Saving => {
                let mut e = self.editing.borrow_mut();
                e.before_saving = e.save.clone();
                SaveStatus::Saving
            }
            SaveEvent::Abandoned => self.editing.borrow().before_saving.clone(),
            SaveEvent::Saved => {
                let mut e = self.editing.borrow_mut();
                e.lock_blocked = false;
                // The file took a save: its master key is this vault's again.
                e.disk_key_changed = false;
                SaveStatus::Saved
            }
            SaveEvent::Failed(failure) => SaveStatus::Failed(failure),
        };
        // What an abandoned save brings back is not news.
        let observed = match &status {
            _ if restored => None,
            SaveStatus::Saved => Some(Observed::Saved),
            SaveStatus::Failed(f) => Some(Observed::SaveFailed {
                key_changed: f.kind == FailureKind::KeyChanged,
            }),
            _ => None,
        };
        {
            let mut e = self.editing.borrow_mut();
            e.save = status;
        }
        self.refresh_chrome();
        if let Some(observed) = observed {
            self.observe(observed);
        }
    }

    /// The sidebar's save line and the banner, from the save state.
    pub(super) fn refresh_chrome(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let e = self.editing.borrow();
        let (text, problem) = match &e.save {
            SaveStatus::Idle => ("", false),
            SaveStatus::Saving => ("Saving…", false),
            SaveStatus::Saved => ("Saved", false),
            SaveStatus::Failed(_) => ("Not saved", true),
        };
        drop(e);
        ui.set_save_text(text.into());
        ui.set_save_problem(problem);
        ui.set_banner(self.banner_plan().0);
    }

    /// What the banner says and what its buttons do, from the state: a failed save first (it is
    /// the one thing that is not all right), then what a merge told.
    fn banner_plan(&self) -> (BannerData, [Option<BannerAct>; 2]) {
        let e = self.editing.borrow();
        let plan = |kind: i32,
                    message: &str,
                    first: Option<(&str, BannerAct)>,
                    second: Option<(&str, BannerAct)>| {
            (
                BannerData {
                    kind,
                    message: message.into(),
                    action1: first.map_or_else(SharedString::new, |(label, _)| label.into()),
                    action2: second.map_or_else(SharedString::new, |(label, _)| label.into()),
                },
                [first.map(|(_, act)| act), second.map(|(_, act)| act)],
            )
        };
        if e.worker_gone {
            return plan(
                2,
                "Keedex's background work has stopped, so the database can no longer be saved or \
                 locked from here. Close Keedex and open it again.",
                None,
                None,
            );
        }
        if let SaveStatus::Failed(f) = &e.save {
            // An automatic lock that could not drop the vault says so first: the person must see
            // that the database is still open.
            let lead = if e.lock_blocked {
                "Keedex could not lock the database. "
            } else {
                ""
            };
            return if f.kind == FailureKind::KeyChanged {
                // The key may be put back: trying again is offered next to the copy.
                plan(
                    2,
                    &format!("{lead}{}", f.message),
                    Some(("Save a copy…", BannerAct::SaveCopy)),
                    Some(("Try again", BannerAct::Retry)),
                )
            } else {
                plan(
                    2,
                    &format!("{lead}{} {}", not_saved(f.owed_only), f.message),
                    Some(("Retry", BannerAct::Retry)),
                    None,
                )
            };
        }
        if let Some(message) = &e.left_behind {
            return plan(
                1,
                message,
                Some(("Dismiss", BannerAct::DismissLeftBehind)),
                None,
            );
        }
        if let Some(notice) = e.drafts.first() {
            let more = e.drafts.len() - 1;
            let mut message = draft_message(notice);
            if more > 0 {
                message.push_str(&format!(
                    " {more} more {} like it {} waiting.",
                    if more == 1 { "draft" } else { "drafts" },
                    if more == 1 { "is" } else { "are" }
                ));
            }
            return plan(
                1,
                &message,
                Some(("Show", BannerAct::ShowDraft)),
                Some(("Dismiss", BannerAct::DismissDraft)),
            );
        }
        if let Some(notice) = &e.merge
            && let Some(message) = notice.banner()
        {
            return if notice.conflicts_listed.is_empty() {
                plan(
                    1,
                    &message,
                    Some(("Dismiss", BannerAct::DismissMerge)),
                    None,
                )
            } else {
                plan(
                    1,
                    &message,
                    Some(("Show", BannerAct::ShowConflicts)),
                    Some(("Dismiss", BannerAct::DismissMerge)),
                )
            };
        }
        (BannerData::default(), [None, None])
    }

    pub(super) fn banner_action(&self, which: i32) {
        if self.is_busy() {
            return;
        }
        let acts = self.banner_plan().1;
        let act = usize::try_from(which - 1)
            .ok()
            .and_then(|i| acts.get(i).copied().flatten());
        match act {
            Some(BannerAct::Retry) => {
                self.worker.send(Command::Retry);
            }
            Some(BannerAct::SaveCopy) => {
                if bookmark::sandboxed() {
                    self.pick_copy_place(None);
                } else {
                    // One copy at a time: a second click does not make a second file.
                    self.editing.borrow_mut().copying = true;
                    self.worker.send(Command::SaveCopy {
                        then: None,
                        to: None,
                    });
                }
            }
            Some(BannerAct::ShowConflicts) => self.show_conflicts(),
            Some(BannerAct::DismissMerge) => {
                {
                    let mut e = self.editing.borrow_mut();
                    e.merge = None;
                    e.merge_cursor = 0;
                }
                self.refresh_chrome();
            }
            Some(BannerAct::DismissLeftBehind) => {
                self.editing.borrow_mut().left_behind = None;
                self.refresh_chrome();
            }
            Some(BannerAct::ShowDraft) => self.show_draft(),
            Some(BannerAct::DismissDraft) => {
                {
                    let mut e = self.editing.borrow_mut();
                    if !e.drafts.is_empty() {
                        e.drafts.remove(0);
                    }
                }
                self.refresh_chrome();
            }
            None => {}
        }
    }

    /// "Show" on the notice about entries that were changed here and in another program: all
    /// entries are listed, and the first of them is chosen; pressing it again goes to the next.
    fn show_conflicts(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if self.form_is_open() {
            self.toast("Finish editing this entry first.");
            return;
        }
        let id = {
            let mut e = self.editing.borrow_mut();
            let Some(listed) = e.merge.as_ref().map(|m| m.conflicts_listed.clone()) else {
                return;
            };
            if listed.is_empty() {
                return;
            }
            let at = e.merge_cursor % listed.len();
            e.merge_cursor = at + 1;
            listed[at]
        };
        {
            let mut b = self.browsing.borrow_mut();
            b.scope_target = Some(Target::All);
            b.query.clear();
        }
        // A copy key of the list that was waiting for a listing is not carried out after this.
        self.list_sync.borrow_mut().drop_pending();
        // The search box is emptied too (it keeps its own text).
        ui.set_clear_search_ticket(ui.get_clear_search_ticket().wrapping_add(1));
        self.rebuild_side();
        self.set_selected(Some(id));
        self.browse();
    }

    // ---- the draft that the automatic lock made ---------------------------------------------

    /// The worker could not keep even a draft of the form: the lock goes on, and the unlock
    /// screen says so in one fixed line. The form stays in the window until the lock is done:
    /// if the lock ends blocked, the vault is open and what was typed is still where it was.
    fn auto_form_lost(&self, origin: Origin) {
        // This may follow a report that the form was taken (see `Event::AutoLockFormLost`):
        // then the draft of it is gone with the vault, and is not to be announced.
        let mut draft = None;
        self.report_of(origin, |report| draft = report.lose_form());
        if let Some(entry) = draft {
            self.pending_draft
                .borrow_mut()
                .retain(|pending| pending.draft.entry != entry);
        }
        self.observe(Observed::AutoLockFormLost);
    }

    /// The form that went with the automatic lock was taken by the worker: applied as it was, or
    /// kept as a draft. The window lets go of it (nothing is asked), and what is needed to tell
    /// the person after the next unlock is kept: an entry id and a reason, nothing of the vault.
    fn auto_form_taken(&self, ui: &MainWindow, origin: Origin, draft: Option<Draft>) {
        // The form is let go of only for a lock that is known: an answer of one that is not
        // (stale, or sent while the registry was in use) leaves the window's form where it is.
        // A draft that was made is told all the same: it is in the vault.
        if self.closes.borrow().knows(origin.serial) && self.form_is_open() {
            self.close_form(ui);
        }
        let made = draft.is_some();
        if let Some(draft) = draft {
            self.report_of(origin, |report| report.draft = Some(draft.entry));
            // A draft that was not told yet stays: a second lock before the first was told
            // makes a second one.
            self.pending_draft.borrow_mut().push(PendingDraft {
                path: self.path.borrow().clone(),
                draft,
            });
        }
        self.observe(Observed::AutoLockFormTaken { draft: made });
    }

    /// The database is open (again): ask the worker about the draft that the last automatic lock
    /// made in it, if it was for this database.
    pub(super) fn announce_pending_draft(&self) {
        let pending = self.pending_draft.borrow().clone();
        for pending in pending {
            if pending.path != *self.path.borrow() {
                continue;
            }
            self.worker.send(Command::FindDraft {
                draft: pending.draft,
            });
        }
    }

    /// The worker found the draft in the open vault (`None`: it is not there, because the save
    /// went to a copy): it is chosen in "All entries" and the banner says why it is there.
    fn draft_found(&self, ui: &MainWindow, draft: Draft, title: Option<String>) {
        // A lock that is on its way (a sleep came while the database was being unlocked) takes
        // the database away again: the draft stays to be told until an unlock that stays open.
        if self.closing() {
            return;
        }
        // This one is told now; the others (if any) are told as their answers come.
        self.pending_draft
            .borrow_mut()
            .retain(|pending| pending.draft.entry != draft.entry);
        let Some(title) = title else { return };
        let entry = draft.entry;
        // The newest is shown; an older one that was not dismissed waits behind it.
        {
            let mut e = self.editing.borrow_mut();
            e.drafts.retain(|notice| notice.draft.entry != entry);
            e.drafts.insert(0, DraftNotice { draft, title });
        }
        self.refresh_chrome();
        self.select_in_all(ui, entry);
        self.observe(Observed::DraftAnnounced);
    }

    /// "Show" on the banner of the draft.
    fn show_draft(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if self.form_is_open() {
            self.toast("Finish editing this entry first.");
            return;
        }
        let entry = self.editing.borrow().drafts.first().map(|d| d.draft.entry);
        if let Some(entry) = entry {
            self.select_in_all(&ui, entry);
        }
    }

    /// The list is "All entries" with no search, and `entry` is chosen.
    fn select_in_all(&self, ui: &MainWindow, entry: EntryId) {
        {
            let mut b = self.browsing.borrow_mut();
            b.scope_target = Some(Target::All);
            b.query.clear();
        }
        self.list_sync.borrow_mut().drop_pending();
        ui.set_clear_search_ticket(ui.get_clear_search_ticket().wrapping_add(1));
        self.rebuild_side();
        self.set_selected(Some(entry));
        self.browse();
    }

    // ---- questions ---------------------------------------------------------------------------

    pub(super) fn ask(&self, what: Confirm) {
        let Some(ui) = self.ui.upgrade() else { return };
        self.drop_move();
        self.drop_undo();
        // A question is asked of the person alone: the settings sheet and the generator go.
        self.close_settings_quietly(&ui);
        self.shut_generator(&ui);
        self.close_password_change_quietly(&ui);
        let leaving = |intent: Intent| match intent {
            Intent::Lock => "lock",
            Intent::Quit => "quit",
        };
        let data = match &what {
            Confirm::DiscardForm(After::CloseForm) => ConfirmData {
                title: "Discard your changes?".into(),
                message: "The changes to this entry have not been saved.".into(),
                primary: "Discard changes".into(),
                secondary: SharedString::new(),
                cancel: "Keep editing".into(),
                danger: true,
            },
            Confirm::DiscardForm(After::Leave(intent)) => ConfirmData {
                title: format!("Discard your changes and {}?", leaving(*intent))
                    .as_str()
                    .into(),
                message: "The changes to the entry you are editing have not been saved.".into(),
                primary: format!("Discard and {}", leaving(*intent)).as_str().into(),
                secondary: SharedString::new(),
                cancel: "Keep editing".into(),
                danger: true,
            },
            Confirm::DeleteToBin(_, title) => ConfirmData {
                title: format!("Move {} to the Recycle Bin?", named(title))
                    .as_str()
                    .into(),
                message: "You can restore it from the Recycle Bin.".into(),
                primary: "Move to Recycle Bin".into(),
                secondary: SharedString::new(),
                cancel: "Cancel".into(),
                danger: false,
            },
            Confirm::DeleteForever(_, title) => ConfirmData {
                title: format!("Delete {} for good?", named(title)).as_str().into(),
                message: "It is removed from the Recycle Bin and cannot be brought back.".into(),
                primary: "Delete permanently".into(),
                secondary: SharedString::new(),
                cancel: "Cancel".into(),
                danger: true,
            },
            Confirm::DeleteNoBin(_, title) => ConfirmData {
                title: format!("Delete {} for good?", named(title)).as_str().into(),
                message:
                    "This database has no recycle bin, so the entry would be deleted for good \
                          and cannot be brought back."
                        .into(),
                primary: "Delete permanently".into(),
                secondary: SharedString::new(),
                cancel: "Cancel".into(),
                danger: true,
            },
            Confirm::EmptyBin => ConfirmData {
                title: "Empty the Recycle Bin?".into(),
                message: "Everything in it is deleted for good and cannot be brought back.".into(),
                primary: "Empty the bin".into(),
                secondary: SharedString::new(),
                cancel: "Cancel".into(),
                danger: true,
            },
            Confirm::DeleteGroup {
                why,
                name,
                entries,
                subgroups,
                ..
            } => delete_group_question(name, *entries, *subgroups, *why),
            Confirm::CloseBlocked {
                intent,
                key_changed,
                owed_only,
            } => ConfirmData {
                title: close_blocked_text(*owed_only, *key_changed, "", "")
                    .0
                    .into(),
                message: match &self.editing.borrow().save {
                    SaveStatus::Failed(f) => {
                        close_blocked_text(*owed_only, *key_changed, &f.message, leaving(*intent))
                            .1
                            .as_str()
                            .into()
                    }
                    _ => "The database could not be saved.".into(),
                },
                primary: if *key_changed {
                    format!("Save a copy and {}", leaving(*intent))
                } else {
                    "Save again".to_owned()
                }
                .as_str()
                .into(),
                secondary: format!("Discard and {}", leaving(*intent)).as_str().into(),
                cancel: "Cancel".into(),
                danger: false,
            },
            #[cfg(unix)]
            Confirm::ConnectBrowser { name, .. } => connect_question(name),
        };
        // Lock stays available over a browser's question (see the menu bar and the dialog).
        #[cfg(unix)]
        ui.set_confirm_is_browser(matches!(what, Confirm::ConnectBrowser { .. }));
        self.editing.borrow_mut().confirm = Some(what);
        ui.set_confirm(data);
        ui.set_has_confirm(true);
        // Nor behind a question.
        self.list_sync.borrow_mut().drop_pending();
        self.observe(Observed::Asked);
    }

    /// A lock or quit that is to be asked in the usual way (an automatic close ended blocked, and
    /// the person had asked for it meanwhile). If a question is up already, it is not lost: if
    /// that one is for the same, it is that question; if it is another, this goes on when that
    /// one is answered.
    fn leave_when_free_to_ask(&self, intent: Intent) {
        self.drop_connect_question();
        let up = match &self.editing.borrow().confirm {
            None => None,
            Some(
                Confirm::CloseBlocked { intent: asked, .. }
                | Confirm::DiscardForm(After::Leave(asked)),
            ) if *asked == intent => Some(true),
            Some(_) => Some(false),
        };
        match up {
            None => self.leave(intent),
            Some(true) => {}
            Some(false) => {
                let mut e = self.editing.borrow_mut();
                // A quit is not given up for a lock.
                if e.leave_after_question != Some(Intent::Quit) {
                    e.leave_after_question = Some(intent);
                }
            }
        }
    }

    /// 1 the primary answer, 2 the second one, 0 cancel.
    pub(super) fn confirm_answer(&self, which: i32) {
        // With a Save panel up, the question is not answered until the panel is.
        if !self.answer_question(which) {
            self.go_on_after_question();
        }
    }

    /// What waited for the question to be answered goes on.
    fn go_on_after_question(&self) {
        let waiting = self.editing.borrow_mut().leave_after_question.take();
        match waiting {
            Some(Intent::Quit) => self.quit_requested(),
            Some(Intent::Lock) if matches!(*self.phase.borrow(), Phase::Open) => {
                self.leave(Intent::Lock);
            }
            _ => {}
        }
    }

    /// Whether the answer put up a Save panel.
    fn answer_question(&self, which: i32) -> bool {
        let Some(ui) = self.ui.upgrade() else {
            return false;
        };
        let Some(what) = self.editing.borrow_mut().confirm.take() else {
            return false;
        };
        ui.set_has_confirm(false);
        ui.set_confirm(ConfirmData::default());
        bump_refocus(&ui);
        // Not one of the database's questions: "Don't connect" calls off nothing else.
        #[cfg(unix)]
        if let Confirm::ConnectBrowser { answer, .. } = what {
            // Anything else leaves it to be dropped, unanswered.
            if let Some(connect) = connect_answer(which)
                && let Some(answer) = answer
            {
                answer.answer(connect);
            }
            return false;
        }
        if which == 0 {
            // Cancelled: a lock or quit that was waiting is off.
            self.open_after_lock.borrow_mut().take();
            return false;
        }
        // A lock or quit that is on its way already (an automatic one came while this was up):
        // the answer is a wish, not a second close.
        if let Confirm::DiscardForm(After::Leave(intent)) | Confirm::CloseBlocked { intent, .. } =
            &what
            && self.closing()
        {
            self.closes.borrow_mut().wants(*intent);
            return false;
        }
        match what {
            Confirm::DiscardForm(After::CloseForm) => self.close_form(&ui),
            Confirm::DiscardForm(After::Leave(intent)) => {
                self.close_form(&ui);
                self.begin_close(intent);
            }
            Confirm::DeleteToBin(entry, _) => self.send_action(EntryAction::Delete(entry)),
            Confirm::DeleteForever(entry, _) => self.send_action(EntryAction::DeleteForever {
                entry,
                why: ForeverWhy::InBin,
            }),
            Confirm::DeleteNoBin(entry, _) => self.send_action(EntryAction::DeleteForever {
                entry,
                why: ForeverWhy::NoBin,
            }),
            Confirm::EmptyBin => self.send_action(EntryAction::EmptyBin),
            Confirm::DeleteGroup {
                group,
                why,
                entries,
                subgroups,
                ..
            } => self.send_group_action(GroupAction::Delete {
                group,
                why,
                entries,
                subgroups,
            }),
            // Answered above.
            #[cfg(unix)]
            Confirm::ConnectBrowser { .. } => {}
            Confirm::CloseBlocked {
                intent,
                key_changed,
                ..
            } => {
                if which == 1 {
                    if key_changed && bookmark::sandboxed() {
                        if self.pick_copy_place(Some(intent)) {
                            return true;
                        }
                        // No panel: as the question's own Cancel, the lock or quit is off.
                        self.open_after_lock.borrow_mut().take();
                    } else if key_changed {
                        // Closes the vault when the copy is made, without another save.
                        self.close_with_copy(&ui, intent, None);
                    } else {
                        self.worker.send(Command::Retry);
                        self.begin_close(intent);
                    }
                } else {
                    // Give the changes up: the vault is dropped as it is.
                    self.worker.send(Command::Lock);
                    let origin = self.ask_close(intent, None);
                    self.closed(&ui, origin);
                }
            }
        }
        false
    }

    /// "Save a copy and lock" (or quit): the worker closes the vault once the copy is made,
    /// without another save.
    fn close_with_copy(&self, ui: &MainWindow, intent: Intent, to: Option<PathBuf>) {
        self.editing.borrow_mut().copying = true;
        let origin = self.ask_close(intent, None);
        ui.set_form_busy(true);
        self.send_close(
            origin,
            Command::SaveCopy {
                then: Some(origin),
                to,
            },
        );
    }

    /// "Save a copy" in the sandbox, where nothing can be written next to the database: the person
    /// says where in the system's Save panel. `close` is the lock or quit that waits for the copy.
    /// Whether the panel is up.
    fn pick_copy_place(&self, close: Option<Intent>) -> bool {
        let Some(ui) = self.ui.upgrade() else {
            return false;
        };
        let Some(from) = self.path.borrow().clone() else {
            return false;
        };
        // One copy at a time: there is no second panel.
        if std::mem::replace(&mut self.editing.borrow_mut().copying, true) {
            return false;
        }
        let mut dialog = rfd::AsyncFileDialog::new()
            .set_title("Save a copy")
            .add_filter("KeePass database", &["kdbx"]);
        if let Some(name) = first_copy_name(&from) {
            dialog = dialog.set_file_name(name);
        }
        if let Some(folder) = from.parent() {
            dialog = dialog.set_directory(folder);
        }
        let dialog = over_window(dialog, &ui);
        self.editing.borrow_mut().copy_panel = Some(close);
        // A lock or quit waits for the panel: the database is no browser's while it does.
        self.sync_browser_state();
        // The number of the next unlock: it moves on if the database is opened again.
        let session = self.next_attempt.get();
        let weak = Rc::downgrade(&current().expect("the app is installed"));
        let _ = slint::spawn_local(async move {
            let picked = dialog.save_file().await;
            if let Some(app) = weak.upgrade() {
                let to = picked.map(|file| file.path().to_path_buf());
                app.copy_place_picked(session, &from, to);
            }
        });
        true
    }

    /// The Save panel was answered (`to` is `None` for Cancel). The answer is for the database the
    /// panel was opened for, if it is still open and not about to be closed.
    fn copy_place_picked(&self, session: u64, from: &Path, to: Option<PathBuf>) {
        if self.next_attempt.get() != session || !matches!(*self.phase.borrow(), Phase::Open) {
            return;
        }
        let Some(ui) = self.ui.upgrade() else { return };
        let panel = {
            let mut editing = self.editing.borrow_mut();
            editing.copying = false;
            editing.copy_panel.take()
        };
        // Gone: an automatic lock has taken over the quit that waited for this panel.
        let Some(close) = panel else { return };
        if !self.closing() && self.path.borrow().as_deref() == Some(from) {
            match (to, close) {
                (Some(to), Some(intent)) => self.close_with_copy(&ui, intent, Some(to)),
                (Some(to), None) => {
                    self.editing.borrow_mut().copying = true;
                    self.worker.send(Command::SaveCopy {
                        then: None,
                        to: Some(to),
                    });
                }
                // As the question's own Cancel: the lock or quit is off.
                (None, Some(_)) => {
                    self.open_after_lock.borrow_mut().take();
                }
                (None, None) => {}
            }
        }
        if close.is_some() {
            self.go_on_after_question();
        }
        // Cancel calls the lock or quit off: the database is on the screen again.
        self.sync_browser_state();
    }

    // ---- leaving -----------------------------------------------------------------------------

    /// Lock or quit. An entry form with changes asks first; then the worker saves what is unsaved
    /// and drops the vault (or says why not).
    pub(super) fn leave(&self, intent: Intent) {
        // A half-typed group name is not a change to ask about: it is dropped.
        self.drop_group_edit();
        // A lock or a quit ends what can be undone.
        self.drop_undo();
        if let Some(ui) = self.ui.upgrade() {
            self.shut_generator(&ui);
            self.close_password_change_quietly(&ui);
        }
        // A browser's question never holds a lock or quit back.
        self.drop_connect_question();
        {
            let e = self.editing.borrow();
            if e.confirm.is_some() {
                return;
            }
        }
        if self.closing() {
            // A quit or a lock by hand asked for while an automatic lock is on its way is not
            // lost: it is done when that lock has answered (locked: the quit is carried out;
            // blocked: the usual way follows, which asks).
            self.closes.borrow_mut().wants(intent);
            return;
        }
        // The form's save is on its way: what it did is not known yet, so nothing is asked about
        // discarding it. The lock or quit goes on when the answer is in.
        if self
            .editing
            .borrow()
            .form
            .as_ref()
            .is_some_and(|f| f.saving.is_some())
        {
            self.editing.borrow_mut().leave_after_save = Some(intent);
            self.sync_browser_state();
            return;
        }
        if let Some(ui) = self.ui.upgrade() {
            self.close_settings_quietly(&ui);
        }
        if self.form_is_changed() {
            self.ask(Confirm::DiscardForm(After::Leave(intent)));
        } else {
            self.begin_close(intent);
        }
    }

    /// A lock or quit by hand: the worker saves what is unsaved and drops the vault (or says why
    /// not).
    pub(super) fn begin_close(&self, intent: Intent) {
        let origin = self.ask_close(intent, None);
        self.close_sent();
        self.send_close(origin, Command::Close(origin));
    }

    /// A close is on its way: a form that is still there (it had no changes) takes no more edits.
    pub(super) fn close_sent(&self) {
        // Every lock and quit comes through here (or through `leave`).
        self.drop_group_edit();
        if let Some(ui) = self.ui.upgrade() {
            // Typed passwords are secrets: a lock drops them, it never keeps them as a draft.
            self.close_password_change_quietly(&ui);
            ui.set_form_busy(true);
        }
    }

    /// The automatic lock goes to the worker, with a form if there is one (see `autolocking`).
    pub(super) fn begin_auto_close(&self, reason: Reason, form: LockForm) {
        let origin = self.ask_close(Intent::Lock, Some(reason));
        self.close_sent();
        self.send_close(origin, Command::AutoLock { origin, form });
    }

    /// The window was asked to close.
    pub(super) fn close_requested(&self) -> slint::CloseRequestResponse {
        if !matches!(*self.phase.borrow(), Phase::Open) {
            self.drop_connect_question();
            return slint::CloseRequestResponse::HideWindow;
        }
        self.leave(Intent::Quit);
        slint::CloseRequestResponse::KeepWindowShown
    }

    /// Quit from the application menu (Cmd+Q): as closing the window.
    pub(super) fn quit_requested(&self) {
        if !matches!(*self.phase.borrow(), Phase::Open) {
            self.drop_connect_question();
            if let Some(ui) = self.ui.upgrade() {
                let _ = ui.hide();
            }
            return;
        }
        self.leave(Intent::Quit);
    }

    /// The vault is dropped by the close `origin` (saved first if there was anything unsaved):
    /// the screen follows. An answer of a close that is not known (it is stale, or the session
    /// is over) changes nothing.
    fn closed(&self, ui: &MainWindow, origin: Origin) {
        // Everything that belongs to the session is forgotten here; what the unlock screen
        // needs is taken first.
        let Some(done) = self.closes.borrow_mut().closed(origin) else {
            return;
        };
        match origin.intent {
            Intent::Lock => {
                // The file picked by File, Open… (not for a lock by itself: nobody is there).
                // Taken before `close_main`, which forgets it.
                let picked = self.open_after_lock.borrow_mut().take();
                let picked = picked.filter(|_| done.reason.is_none());
                // A lock by itself says why, on the unlock screen, until the next unlock.
                // What a merge told while the lock was on its way is not shown on the unlock
                // screen (nothing about entries stays on view), except what was decided for the
                // person: entries that were changed in both places (counted, no title).
                let merged = self.editing.borrow_mut().held_merge.take();
                let note = done.reason.map(|reason| {
                    super::autolocking::lock_note(reason, merged.as_ref(), &done.report)
                });
                // Which password to unlock with is not to be guessed.
                let note = match self.editing.borrow_mut().held_password.take() {
                    Some(changed) => {
                        let line = password_change::outcome_line(changed);
                        Some(note.map_or_else(|| line.to_owned(), |n| format!("{n}\n{line}")))
                    }
                    None => note,
                };
                self.close_main(ui);
                super::autolocking::show_lock_note(ui, note.unwrap_or_default().as_str());
                let path = picked.or_else(|| self.path.borrow().clone());
                match path {
                    Some(path) => self.show_unlock(path),
                    None => self.show_home(),
                }
                self.observe(Observed::Locked);
                // A quit that was asked for meanwhile: the vault is locked, so it is done.
                if done.quit {
                    self.finish_quit(ui);
                }
            }
            Intent::Quit => {
                self.close_main(ui);
                // The self-test keeps its window: the unlock screen is what is left of it.
                #[cfg(feature = "selftest")]
                if self.keep_window_on_quit.get() {
                    let path = self.path.borrow().clone();
                    match path {
                        Some(path) => self.show_unlock(path),
                        None => self.show_home(),
                    }
                }
                self.finish_quit(ui);
            }
        }
    }

    /// The quit that was asked for during an automatic lock, once the lock is done.
    fn finish_quit(&self, ui: &MainWindow) {
        self.observe(Observed::QuitCarriedOut);
        #[cfg(feature = "selftest")]
        if self.keep_window_on_quit.get() {
            return;
        }
        self.stop_browsers();
        let _ = ui.hide();
    }

    /// Everything of editing goes: the form, the question, the banner, the state of saving.
    pub(super) fn reset_editing(&self, ui: &MainWindow) {
        *self.editing.borrow_mut() = Editing::default();
        self.form_reveal_timer.stop();
        self.stop_form_code(ui);
        ui.set_editing(false);
        ui.set_form(FormData::default());
        ui.set_form_busy(false);
        ui.set_has_confirm(false);
        ui.set_confirm(ConfirmData::default());
        ui.set_banner(BannerData::default());
        ui.set_save_text(SharedString::new());
        ui.set_save_problem(false);
        ui.set_in_bin_list(false);
        ui.set_bin_has_entries(false);
    }

    // ---- what the worker says about editing -----------------------------------------------------

    pub(super) fn apply_editing(&self, ui: &MainWindow, event: Event) {
        match event {
            Event::FormOpened { request, seed } => self.apply_form_opened(ui, request, *seed),
            Event::FormValue {
                serial,
                field,
                secret,
            } => self.apply_form_value(ui, serial, field, secret),
            Event::FormFailed { request, message } => {
                if self.editing.borrow().opening == Some(request) {
                    self.editing.borrow_mut().opening = None;
                    // A form that was waiting to start again from its entry is not waiting any more.
                    ui.set_form_busy(false);
                }
                self.toast(&message);
            }
            Event::FormChecked { serial, stale } => self.apply_form_checked(ui, serial, stale),
            Event::DiskKeyChanged => {
                self.editing.borrow_mut().disk_key_changed = true;
                self.observe(Observed::DiskKeyChanged);
                // After this event, not inside it.
                self.key_lock_after(Duration::ZERO);
            }
            Event::NoRecycleBin { entry } => {
                self.action_answered();
                if self.can_ask() {
                    self.ask(Confirm::DeleteNoBin(entry, self.title_of(ui, entry)));
                }
            }
            Event::ActionDone => self.action_answered(),
            Event::EntrySaved {
                request,
                entry,
                sidebar,
            } => self.apply_entry_saved(ui, request, entry, sidebar),
            Event::EntryRejected { request, rejection } => {
                self.apply_entry_rejected(ui, request, rejection);
            }
            Event::Mutated {
                sidebar,
                notice,
                bin,
            } => {
                self.action_answered();
                let offer = match bin {
                    Some(BinMove::In(item)) => notice.clone().map(|notice| (notice, item)),
                    _ => None,
                };
                self.apply_mutated(sidebar, notice);
                if let Some((notice, item)) = offer
                    && self.can_offer_undo(ui)
                {
                    self.show_toast(&notice, Some(item));
                }
                if let Some(BinMove::Out { item, to }) = bin
                    && let Some((undone, picks)) = self.undoing.get()
                    && undone == item
                {
                    self.undoing.set(None);
                    // Not if the person picked something else since Undo was pressed.
                    let now = self.browsing.borrow().picks;
                    if picks == now && !self.closing() {
                        match item {
                            BinItem::Group(group) => self.show_group(group),
                            // Selected when the list that was just asked for arrives.
                            BinItem::Entry(entry) => self.reselect.set(Some(Reselect {
                                entry,
                                group: Some(to),
                                seq: self.list_sync.borrow().asked(),
                                picks: now,
                            })),
                        }
                    }
                }
                // A restored group that is the one selected has moved in the sidebar.
                if let Some(BinMove::Out {
                    item: BinItem::Group(group),
                    ..
                }) = bin
                {
                    self.reveal_selected_group(ui, group);
                }
            }
            Event::GroupAdded { group, sidebar } => {
                self.action_answered();
                self.apply_group_added(group, sidebar);
            }
            Event::Merged { sidebar, notice } => self.apply_merged(sidebar, notice),
            Event::Notice(message) => self.toast(&message),
            Event::LeftBehind(message) => {
                {
                    let mut e = self.editing.borrow_mut();
                    // One that is still up stays said: it is about another file.
                    match &mut e.left_behind {
                        Some(shown) => *shown = format!("{shown} {message}"),
                        None => e.left_behind = Some(message),
                    }
                }
                self.refresh_chrome();
            }
            Event::CopySaved { then, result } => self.apply_copy_saved(ui, then, result),
            Event::EditFailed(message) => {
                self.undoing.set(None);
                self.action_answered();
                self.toast(&message);
            }
            Event::Save(event) => self.apply_save(event),
            Event::AutoLockForm(origin, draft) => self.auto_form_taken(ui, origin, draft),
            Event::AutoLockFormLost(origin) => self.auto_form_lost(origin),
            Event::AutoLockKeyChanged { origin, owed_only } => {
                self.report_of(origin, |report| report.dropped_for_key(owed_only));
            }
            Event::DraftFound { draft, title } => self.draft_found(ui, draft, title),
            Event::Closed(origin) => self.closed(ui, origin),
            Event::CloseBlocked { origin, failure } => self.close_blocked(ui, origin, failure),
            _ => {}
        }
    }

    /// A close could not drop the vault. What happens is decided by the origin in the answer (see
    /// `closes`): an automatic one is told by a banner, never by a question; one by hand asks,
    /// unless an automatic close behind it is still to answer.
    fn close_blocked(&self, ui: &MainWindow, origin: Origin, failure: SaveFailure) {
        let blocked = self.closes.borrow_mut().blocked(origin);
        match blocked {
            Blocked::Unknown => {}
            // The lock behind answers next, and its answer is the end of it.
            Blocked::Hold => self.observe(Observed::CloseBlockedHeld),
            Blocked::Auto { reason, then } => {
                self.open_after_lock.borrow_mut().take();
                ui.set_form_busy(self.closing());
                {
                    let mut e = self.editing.borrow_mut();
                    e.save = SaveStatus::Failed(failure);
                    e.lock_blocked = true;
                }
                self.release_held_merge();
                self.refresh_chrome();
                self.auto_lock_blocked(ui, reason);
                // A draft that was made lives in the open vault: it is told now.
                self.announce_pending_draft();
                // What was asked for meanwhile (or held) takes the usual way (it asks). A sleep or
                // a screen lock that came while this lock was on its way is not waited for: it is
                // tried at once.
                match then {
                    Some(intent) => self.leave_when_free_to_ask(intent),
                    None if !self.closing() => self.auto_check(),
                    None => {}
                }
            }
            Blocked::Question { intent } => {
                ui.set_form_busy(false);
                let key_changed = failure.kind == FailureKind::KeyChanged;
                let owed_only = failure.owed_only;
                self.editing.borrow_mut().save = SaveStatus::Failed(failure);
                // The vault stays open: what merges told while it was being closed is said now.
                self.release_held_merge();
                self.refresh_chrome();
                self.ask(Confirm::CloseBlocked {
                    intent,
                    key_changed,
                    owed_only,
                });
                self.observe(Observed::CloseBlocked);
            }
        }
    }
}

#[cfg(unix)]
impl App {
    // ---- the browser's question (see `browsers`) --------------------------------------------------

    /// Whether a browser's "Connect?" can be put to the person now. Careful: any doubt is a no
    /// (the browser is told "unavailable" and may ask again).
    pub(super) fn can_ask_to_connect(&self, ui: &MainWindow) -> bool {
        let screen_allows = match ui.get_screen() {
            Screen::Unlock => {
                matches!(*self.phase.borrow(), Phase::Closed) && !ui.get_busy() && !self.closing()
            }
            Screen::Main => {
                let browsing_busy = {
                    let b = self.browsing.borrow();
                    b.group_edit.is_some() || b.moving.is_some()
                };
                matches!(*self.phase.borrow(), Phase::Open)
                    && self.can_ask()
                    && !self.is_busy()
                    && !browsing_busy
                    && !self.lock_pending_unattended()
            }
            _ => false,
        };
        screen_allows
            // A file panel of the app has the keyboard (seen only while the app is in front).
            && !Self::dialog_has_keys(ui)
            && !ui.get_switching()
            && !ui.get_has_confirm()
            && !ui.get_generator().open
            && !ui.get_has_password_change()
    }

    /// Take a browser's question down unanswered, if it is the one that is up.
    pub(super) fn drop_connect_question(&self) {
        let dropped = {
            let Ok(mut e) = self.editing.try_borrow_mut() else {
                return;
            };
            if !matches!(e.confirm, Some(Confirm::ConnectBrowser { .. })) {
                return;
            }
            e.confirm.take()
        };
        drop(dropped);
        if let Some(ui) = self.ui.upgrade() {
            ui.set_has_confirm(false);
            ui.set_confirm(ConfirmData::default());
            bump_refocus(&ui);
        }
    }

    /// An automatic lock masked the screen and waits, or could not drop the vault and nobody
    /// has been at the window since.
    fn lock_pending_unattended(&self) -> bool {
        self.editing.try_borrow().map_or(true, |e| {
            browsers::lock_pending(
                self.auto_masked.get(),
                e.lock_blocked,
                self.person_back.get(),
            )
        })
    }

    /// Whether the window shows an open database that nothing is closing: what a browser may be
    /// answered from (see `Visibility::set_hidden`). Any doubt is a no.
    pub(super) fn database_shown(&self) -> bool {
        let Some(ui) = self.ui.upgrade() else {
            return false;
        };
        let Ok(e) = self.editing.try_borrow() else {
            return false;
        };
        // A lock or quit waits for the form's save, or for the Save panel of "Save a copy".
        let deferred = e.leave_after_save.is_some() || matches!(e.copy_panel, Some(Some(_)));
        let lock_blocked = e.lock_blocked;
        drop(e);
        let closes_known = self.closes.try_borrow_mut().is_ok();
        browsers::is_shown(browsers::Shown {
            main_screen: ui.get_screen() == Screen::Main,
            phase_open: self
                .phase
                .try_borrow()
                .is_ok_and(|phase| matches!(*phase, Phase::Open)),
            closes_known,
            leaving: !closes_known || self.closing(),
            deferred,
            auto_masked: self.auto_masked.get(),
            lock_blocked,
            person_back: self.person_back.get(),
        })
    }
}

impl App {
    // ---- for the automatic lock (see `autolocking`) ----------------------------------------------

    /// A question is up, or a lock or quit is on its way.
    pub(super) fn leaving_or_asking(&self) -> bool {
        let e = self.editing.borrow();
        e.confirm.is_some() || self.closing()
    }

    /// What the form is, for the automatic lock's plan.
    pub(super) fn auto_situation(&self, ui: &MainWindow) -> Situation {
        let (form, question, form_requested, closing) = {
            let e = self.editing.borrow();
            let form = e.form.as_ref().map(|f| f.saving.is_some());
            (
                form,
                e.confirm.is_some(),
                e.opening.is_some(),
                self.closing(),
            )
        };
        let form = match form {
            None => FormStatus::None,
            Some(true) => FormStatus::Saving,
            Some(false) if self.form_is_changed() => FormStatus::Changed,
            Some(false) => FormStatus::Unchanged,
        };
        Situation {
            form,
            question,
            sheet: dialog_open(ui),
            form_requested,
            closing,
        }
    }

    /// Answer the question that is up as "Cancel", give up a form that was asked for and has not
    /// come, and close a form that is open (the plan decided this is right).
    /// Whether the question that was dismissed was one for a quit: the lock that follows is then
    /// to carry the quit out if it drops the vault (see `closes`).
    pub(super) fn clear_for_auto_lock(
        &self,
        ui: &MainWindow,
        plan: &Plan,
        close_form: bool,
    ) -> bool {
        let mut quit_dismissed = false;
        self.drop_undo();
        if plan.drop_form_request {
            self.editing.borrow_mut().opening = None;
        }
        if plan.dismiss_question {
            let dismissed = self.editing.borrow_mut().confirm.take();
            if let Some(question) = dismissed {
                quit_dismissed = matches!(
                    question,
                    Confirm::CloseBlocked {
                        intent: Intent::Quit,
                        ..
                    } | Confirm::DiscardForm(After::Leave(Intent::Quit))
                );
                ui.set_has_confirm(false);
                ui.set_confirm(ConfirmData::default());
            }
        }
        if plan.close_sheet {
            self.close_settings_quietly(ui);
            self.shut_generator(ui);
            self.close_password_change_quietly(ui);
        }
        if close_form && self.form_is_open() {
            self.close_form(ui);
        }
        // A quit that waits for the Save panel is no question any more, and is not lost either.
        quit_dismissed |= take_quit_from_panel(&mut self.editing.borrow_mut().copy_panel);
        quit_dismissed
    }

    /// Whether a form is open and the request number of its own Save, if one is on its way: read
    /// with a shared borrow. `None` when the editing state is in use for writing.
    pub(super) fn form_and_saving(&self) -> Option<(bool, Option<u64>)> {
        let e = self.editing.try_borrow().ok()?;
        Some((
            e.form.is_some(),
            e.form.as_ref().and_then(|form| form.saving),
        ))
    }

    /// The worker has ended: the banner says so.
    pub(super) fn set_worker_gone(&self) -> bool {
        match self.editing.try_borrow_mut() {
            Ok(mut e) => {
                e.worker_gone = true;
                true
            }
            Err(_) => false,
        }
    }

    /// The request number of the form's own Save `None` also
    /// when the editing state is in use.
    pub(super) fn saving_request(&self) -> Option<u64> {
        self.editing
            .try_borrow()
            .ok()
            .and_then(|e| e.form.as_ref().and_then(|form| form.saving))
    }

    /// The form with changes, for the lock to take along (see `worker::draft`): it is applied as a
    /// Save would, or kept as a draft entry; either way nothing that was typed is lost. `None`
    /// when no form can be made of the window (no group at all).
    pub(super) fn auto_form(&self, ui: &MainWindow) -> Option<Box<AutoForm>> {
        let (values, _) = self.current_values(ui)?;
        let e = self.editing.borrow();
        let form = e.form.as_ref()?;
        let mut submit = values.submit_for_lock(&form.groups, &form.original_fields)?;
        // As at the form's Save: the entry must be what the form started from (or what the
        // person was told about); if it is not, the worker makes a draft.
        submit.revision = if form.stale.is_some() {
            // The form is asking about an entry another program changed: not answered, so
            // never applied over it.
            Some(u64::MAX)
        } else {
            form.acknowledged.or(form.revision)
        };
        Some(Box::new(AutoForm {
            target: form.target.clone(),
            submit,
            // A Save that is on its way is queued before the lock that this goes with.
            after_save: form.saving,
        }))
    }

    /// Mask every secret the open form shows, and close the generator (its preview is a password),
    /// form or not. What was typed stays in the form; it is only not on view.
    pub(super) fn mask_form_secrets(&self, ui: &MainWindow) {
        self.shut_generator(ui);
        if !self.form_is_open() {
            return;
        }
        // The one-time code is a secret of the form too.
        self.hold_form_code(ui);
        let d = ui.get_form();
        let on_view = d.password_shown
            || d.otp_shown
            || d.fields.iter().any(|f| f.shown)
            || !self.editing.borrow().reveals.is_empty();
        if !on_view {
            return;
        }
        self.hide_all_form_reveals(ui);
        let mut d = ui.get_form();
        d.password_shown = false;
        d.otp_shown = false;
        ui.set_form(d);
    }

    /// The file that another program changed was merged into the vault: the lists and the open
    /// entry are asked for again, and the person is told what was merged, quietly.
    fn apply_merged(&self, sidebar: Sidebar, notice: MergeNotice) {
        self.refresh_lists(sidebar);
        if self.closing() {
            // On the way out the screen is about to go: what is told is kept, and said only if
            // the vault turns out to stay open (see `release_held_merge`).
            let mut e = self.editing.borrow_mut();
            match &mut e.held_merge {
                Some(held) => held.absorb(notice),
                None => e.held_merge = Some(notice),
            }
        } else {
            self.tell_merge(notice);
        }
        // An entry that is open in the form may be one of those that were changed.
        self.check_open_form();
        self.observe(Observed::Merged);
    }

    /// Say what a merge brought: a toast, and a banner for what must stay on the screen.
    fn tell_merge(&self, notice: MergeNotice) {
        if let Some(toast) = notice.toast() {
            self.toast(&toast);
        }
        if notice.needs_banner() {
            {
                let mut e = self.editing.borrow_mut();
                match &mut e.merge {
                    Some(shown) => shown.absorb(notice),
                    None => e.merge = Some(notice),
                }
            }
            self.refresh_chrome();
        }
    }

    /// The file is as this vault knows it again: a master key that another program changed is no
    /// reason to lock any more.
    pub(super) fn file_is_as_known(&self) {
        self.editing.borrow_mut().disk_key_changed = false;
    }

    /// The lock for a changed master key, if it is due: see `autolocking::locks_for_changed_key`.
    pub(super) fn key_change_is_due(&self) -> bool {
        let closing = self.closing();
        // What is unsaved is the worker's to say: the banner may be older than the vault.
        let unsaved = self.worker.has_unsaved();
        let e = self.editing.borrow();
        let under_way = closing || e.form.as_ref().is_some_and(|f| f.saving.is_some());
        super::autolocking::locks_for_changed_key(e.disk_key_changed, unsaved, under_way)
    }

    /// A lock or quit that was under way did not close the vault: what merges told meanwhile is
    /// said now.
    fn release_held_merge(&self) {
        let held = self.editing.borrow_mut().held_merge.take();
        if let Some(notice) = held {
            self.tell_merge(notice);
        }
        let password = self.editing.borrow_mut().held_password.take();
        if let Some(changed) = password {
            self.toast(password_change::outcome_line(changed));
        }
    }

    fn apply_copy_saved(
        &self,
        ui: &MainWindow,
        then: Option<Origin>,
        result: Result<Recovered, String>,
    ) {
        self.editing.borrow_mut().copying = false;
        match result {
            Ok(copy) => {
                // When the vault is being closed, the copy is the last thing: no notice is
                // shown for it.
                if !self.closing() {
                    self.toast(&copy_saved_text(&copy, dirs::home_dir().as_deref()));
                }
            }
            Err(why) => {
                if then.is_some() {
                    self.open_after_lock.borrow_mut().take();
                }
                // The close that waited for the copy is off (an automatic close behind it, if
                // there is one, is still on its way and answers for itself): what merges told
                // meanwhile is said now, unless that one is going to close the vault.
                let known = match then {
                    Some(origin) => self.closes.borrow_mut().copy_failed(origin),
                    None => true,
                };
                if known {
                    // Only a close that waited for the copy is off: the form of a Save that is
                    // on its way (a copy asked for from the banner) is not given back here.
                    if then.is_some() {
                        ui.set_form_busy(self.closing());
                        if !self.closing() {
                            self.release_held_merge();
                        }
                    }
                    self.toast(&format!("Cannot save a copy: {why}"));
                }
            }
        }
        self.observe(Observed::CopySaved);
    }

    // ---- for the self-test ---------------------------------------------------------------------

    /// A quit that an automatic lock carries out does not hide the window (so that the test goes
    /// on to say what it saw).
    #[cfg(feature = "selftest")]
    pub fn test_keep_window_on_quit(&self) {
        self.keep_window_on_quit.set(true);
    }

    /// The form forgets the groups it was made with (it can then not be made into something that
    /// goes along with a lock).
    #[cfg(feature = "selftest")]
    pub fn test_forget_form_groups(&self) {
        if let Some(form) = self.editing.borrow_mut().form.as_mut() {
            form.groups.clear();
        }
    }

    /// The window's part of the next system notice panics (to see that nothing unwinds into the
    /// system, and that the lock goes on all the same).
    #[cfg(feature = "selftest")]
    pub fn test_panic_in_next_notice(&self) {
        self.panic_in_notice.set(true);
    }

    /// Whether a lock or quit is on its way (asked of the worker and not answered).
    #[cfg(feature = "selftest")]
    pub fn test_closing(&self) -> bool {
        self.closing()
    }

    /// Wait for the worker to finish the locks that were sent (without letting the event loop
    /// run: the worker's answers stay queued).
    #[cfg(feature = "selftest")]
    pub fn test_wait_for_locks(&self) -> bool {
        self.worker.lock_signal().wait_idle(Duration::from_secs(20))
    }

    /// Hold the editing state, as a callback of the app that the system's notice came in the
    /// middle of would (the self-test).
    #[cfg(feature = "selftest")]
    pub fn test_hold_state(&self) -> impl Sized + '_ {
        self.editing.borrow_mut()
    }

    /// Hold the editing state and the registry of closes, both for writing.
    #[cfg(feature = "selftest")]
    pub fn test_hold_state_and_closes(&self) -> impl Sized + '_ {
        (self.editing.borrow_mut(), self.closes.borrow_mut())
    }

    /// Hold the editing state for reading only, and the registry of closes for writing: what a
    /// callback that only looks at the form would hold.
    #[cfg(feature = "selftest")]
    pub fn test_hold_state_shared(&self) -> impl Sized + '_ {
        (self.editing.borrow(), self.closes.borrow_mut())
    }

    /// Make an automatic close known, as a lock that was sent would be (the self-test applies
    /// the answers of the worker by hand).
    #[cfg(feature = "selftest")]
    pub fn test_ask_auto_close(&self) -> Origin {
        self.ask_close(Intent::Lock, Some(Reason::Sleep))
    }

    /// Forget what was asked of the worker.
    #[cfg(feature = "selftest")]
    pub fn test_end_session(&self) {
        self.closes.borrow_mut().end_session();
    }

    /// Quit from the menu (Cmd+Q).
    #[cfg(feature = "selftest")]
    pub fn test_quit(&self) {
        self.quit_requested();
    }

    /// Change what the form holds, as typing would. Callbacks that typing triggers are called by
    /// the test itself.
    #[cfg(feature = "selftest")]
    pub fn test_edit_form(&self, change: impl FnOnce(&mut FormData)) {
        if let Some(ui) = self.ui.upgrade() {
            let mut d = ui.get_form();
            change(&mut d);
            ui.set_form(d);
        }
    }

    /// Put one of the mockups' states of screens 11, 12 and 14 on the window (a question over
    /// it, or a banner at its top), made by the same functions as the real ones, with the words
    /// the mockup has: a save that failed, a master key changed by another program, a merge that
    /// needs an answer, a draft. Every earlier state is
    /// taken away first; "none" only does that. The questions are not answered by this.
    #[cfg(feature = "selftest")]
    pub fn test_show_state(&self, which: &str) {
        // Any entry of the list: nothing is done to it, the questions are not answered.
        let Some(id) = self.rows.id_at(0) else { return };
        let key_changed = "The master key of this database was changed by another program, so \
                           your changes cannot be saved in it. Keedex does not overwrite it.";
        let busy_file = "The file keeps being changed by another program.";
        let failed = |kind: FailureKind, message: &str, owed_only: bool| {
            SaveStatus::Failed(SaveFailure {
                kind,
                message: message.into(),
                owed_only,
            })
        };
        if self.editing.borrow().confirm.is_some() {
            self.confirm_answer(0);
        }
        {
            let mut e = self.editing.borrow_mut();
            e.save = SaveStatus::Idle;
            e.merge = None;
            e.left_behind = None;
            e.drafts.clear();
            e.lock_blocked = false;
        }
        let blocked = |key_changed: bool, owed_only: bool| Confirm::CloseBlocked {
            intent: Intent::Lock,
            key_changed,
            owed_only,
        };
        let saved = SaveStatus::Saved;
        let Some(ui) = self.ui.upgrade() else { return };
        let title = self.title_of(&ui, id);
        match which {
            "saved" => self.editing.borrow_mut().save = saved,
            "confirm-to-bin" => self.ask(Confirm::DeleteToBin(id, title)),
            "confirm-bin" => self.ask(Confirm::DeleteForever(id, title)),
            "confirm-no-bin" => self.ask(Confirm::DeleteNoBin(id, title)),
            "confirm-empty-bin" => self.ask(Confirm::EmptyBin),
            "confirm-discard" => self.ask(Confirm::DiscardForm(After::CloseForm)),
            "confirm-discard-lock" => self.ask(Confirm::DiscardForm(After::Leave(Intent::Lock))),
            "confirm-blocked" => {
                self.editing.borrow_mut().save = failed(FailureKind::Other, busy_file, false);
                self.ask(blocked(false, false));
            }
            "confirm-blocked-key" => {
                self.editing.borrow_mut().save =
                    failed(FailureKind::KeyChanged, key_changed, false);
                self.ask(blocked(true, false));
            }
            "confirm-blocked-owed" => {
                self.editing.borrow_mut().save = failed(FailureKind::Other, busy_file, true);
                self.ask(blocked(false, true));
            }
            "banner-save-failed" => {
                self.editing.borrow_mut().save = failed(FailureKind::Other, busy_file, false);
            }
            "banner-merge-conflict" => {
                let mut e = self.editing.borrow_mut();
                e.save = saved;
                e.merge = Some(MergeNotice {
                    conflict_ids: vec![id],
                    conflicts_listed: vec![id],
                    ..MergeNotice::default()
                });
            }
            "banner-key-changed" => {
                self.editing.borrow_mut().save =
                    failed(FailureKind::KeyChanged, key_changed, false);
            }
            "banner-draft" => {
                let mut e = self.editing.borrow_mut();
                e.save = saved;
                e.drafts = vec![DraftNotice {
                    draft: Draft {
                        entry: id,
                        reason: DraftReason::Changed,
                        skipped_attachments: 0,
                        entry_files_left: 0,
                    },
                    title: "Production database (draft)".into(),
                }];
            }
            _ => {}
        }
        self.refresh_chrome();
    }

    #[cfg(feature = "selftest")]
    pub fn test_pending_confirm(&self) -> Option<String> {
        self.editing
            .borrow()
            .confirm
            .as_ref()
            .map(|c| format!("{c:?}"))
    }
}

/// Give the focus back to what the main screen would have it (the window does it from a timer).
pub(super) fn bump_refocus(ui: &MainWindow) {
    ui.set_refocus_ticket(ui.get_refocus_ticket().wrapping_add(1));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn the_question_for_a_browser_names_it_and_keeps_the_name_short() {
        let asked = connect_question("Chrome");
        assert_eq!(asked.title, "Connect Chrome to Keedex?");
        assert_eq!(
            asked.message,
            "Chrome will be able to ask for the logins of the site you are on."
        );
        assert_eq!(asked.primary, "Connect");
        assert_eq!(asked.cancel, "Don't connect");
        assert_eq!(asked.secondary, "");
        assert!(!asked.danger);
        let long = connect_question(&format!("a\nb{}", "x".repeat(100)));
        assert_eq!(
            long.title,
            format!("Connect a b{}… to Keedex?", "x".repeat(37)).as_str()
        );
        let unnamed = connect_question("  ");
        assert_eq!(unnamed.title, "Connect this browser to Keedex?");
        assert!(unnamed.message.starts_with("This browser will"));
    }

    #[test]
    fn the_form_copies_what_it_holds_and_leaves_the_stored_password_to_the_worker() {
        let id = EntryId::from_uuid(uuid::Uuid::from_bytes([1; 16]));
        // Typed or generated, saved or not (a new entry has no id).
        for entry in [None, Some(id)] {
            assert!(matches!(
                form_password_copy(entry, true, entry.is_some(), "made-up"),
                Some(Command::CopyGenerated(s)) if s.expose() == "made-up"
            ));
            // Cleared in the form: the stored one is not copied in its place.
            assert!(form_password_copy(entry, true, true, "").is_none());
        }
        assert!(matches!(
            form_password_copy(Some(id), false, true, ""),
            Some(Command::Copy { entry, field: Field::Password }) if entry == id
        ));
        assert!(form_password_copy(Some(id), false, false, "").is_none());
        assert!(form_password_copy(None, false, false, "").is_none());
    }

    #[test]
    fn only_a_quit_that_waits_for_the_save_panel_is_taken_by_the_automatic_lock() {
        for left in [None, Some(None), Some(Some(Intent::Lock))] {
            let mut panel = left;
            assert!(!take_quit_from_panel(&mut panel), "{left:?}");
            assert_eq!(panel, left);
        }
        let mut panel = Some(Some(Intent::Quit));
        assert!(take_quit_from_panel(&mut panel));
        assert_eq!(panel, None);
        // Once only.
        assert!(!take_quit_from_panel(&mut panel));
    }

    #[test]
    fn a_copy_notice_says_which_folder_it_is_in() {
        let home = Path::new("/Users/pat");
        let text = |place| {
            let name = "Work.recovered-1.kdbx".to_owned();
            copy_saved_text(&Recovered { name, place }, Some(home))
        };
        let said = |place: &str| {
            format!(
                "Your unsaved changes were kept in Work.recovered-1.kdbx, {place}. It opens with \
                 the master key you used here (the old one)."
            )
        };
        assert_eq!(text(Place::Beside), said("next to the database"));
        assert_eq!(text(Place::Own), said("in Keedex's own folder"));
        assert_eq!(
            text(Place::Picked(home.join("Backups/Work.recovered-1.kdbx"))),
            said("in ~/Backups")
        );
    }

    #[test]
    fn the_question_for_a_group_counts_what_goes_with_it() {
        let to_bin = |entries, subgroups| {
            delete_group_question("Banking", entries, subgroups, GroupDeleteWhy::ToBin)
        };
        let asked = to_bin(12, 2);
        assert_eq!(asked.title, "Move “Banking” to the Recycle Bin?");
        assert_eq!(asked.primary, "Move to Recycle Bin");
        assert!(!asked.danger);
        for (entries, subgroups, message) in [
            (12, 2, "12 entries and 2 subgroups go with it."),
            (1, 1, "1 entry and 1 subgroup go with it."),
            (1, 0, "1 entry goes with it."),
            (3, 0, "3 entries go with it."),
            (0, 1, "1 subgroup goes with it."),
            (0, 4, "4 subgroups go with it."),
        ] {
            assert_eq!(
                to_bin(entries, subgroups).message,
                format!("{message} You can restore them from the Recycle Bin.").as_str()
            );
        }
        assert_eq!(
            to_bin(0, 0).message,
            "The group is empty. You can restore it from the Recycle Bin."
        );

        let for_good = |entries, subgroups| {
            delete_group_question("Banking", entries, subgroups, GroupDeleteWhy::NoBin)
        };
        let asked = for_good(12, 2);
        assert_eq!(asked.title, "Delete “Banking” for good?");
        assert_eq!(asked.primary, "Delete permanently");
        assert!(asked.danger);
        assert_eq!(
            asked.message,
            "12 entries and 2 subgroups are deleted with it. This database has no recycle bin, \
             so they cannot be brought back."
        );
        assert!(
            for_good(1, 0)
                .message
                .starts_with("1 entry is deleted with it.")
        );
        assert_eq!(
            for_good(0, 0).message,
            "The group is empty. This database has no recycle bin, so it cannot be brought back."
        );
        let unnamed = delete_group_question("", 0, 0, GroupDeleteWhy::ToBin);
        assert_eq!(unnamed.title, "Move this group to the Recycle Bin?");
    }

    fn notice(skipped: usize, left: usize) -> DraftNotice {
        DraftNotice {
            draft: Draft {
                entry: EntryId::from_uuid(uuid::Uuid::from_bytes([1; 16])),
                reason: DraftReason::Changed,
                skipped_attachments: skipped,
                entry_files_left: left,
            },
            title: "T (unsaved draft)".into(),
        }
    }

    #[test]
    fn a_late_stored_password_does_not_replace_one_the_form_has() {
        let mut d = FormData::default();
        assert!(put_fetched_password(&mut d, "stored"));
        assert_eq!(d.password, "stored");
        assert!(d.password_loaded && d.password_shown);

        let mut d = FormData {
            password: "typed".into(),
            password_loaded: true,
            ..FormData::default()
        };
        let before = d.clone();
        assert!(!put_fetched_password(&mut d, "stored"));
        assert!(d == before);
    }

    #[test]
    fn a_late_stored_value_does_not_replace_a_field_s_new_one() {
        let waiting = FormFieldItem {
            protected: true,
            ..FormFieldItem::default()
        };
        let mut item = waiting.clone();
        assert!(put_fetched_field(&mut item, "stored", false));
        assert_eq!(item.value, "stored");
        assert!(item.loaded && item.shown && item.protected);
        let mut item = waiting.clone();
        assert!(put_fetched_field(&mut item, "stored", true));
        assert_eq!(item.value, "stored");
        assert!(item.loaded && !item.shown && !item.protected);

        let typed = FormFieldItem {
            value: "typed".into(),
            loaded: true,
            ..waiting
        };
        let mut item = typed.clone();
        assert!(!put_fetched_field(&mut item, "stored", false));
        assert!(item == typed);
        // "Make plain" is still done, to the new value.
        assert!(!put_fetched_field(&mut item, "stored", true));
        assert_eq!(item.value, "typed");
        assert!(!item.protected);
    }

    #[test]
    fn the_banner_of_a_draft_tells_files_that_were_lost_apart_from_files_that_are_in_the_entry() {
        let none = draft_message(&notice(0, 0));
        assert!(!none.contains("file"), "{none}");
        let added = draft_message(&notice(2, 0));
        assert!(
            added.ends_with("2 files you added could not be kept and were left out."),
            "{added}"
        );
        // The entry's own files are not "left out" for good: they are still in the entry.
        let left = draft_message(&notice(0, 1));
        assert!(
            left.ends_with(
                "1 file of the entry was not copied to the draft; it is still in the entry."
            ),
            "{left}"
        );
        assert!(!left.contains("could not be kept"), "{left}");
        let both = draft_message(&notice(1, 3));
        assert!(both.contains("1 file you added could not be kept and was left out."));
        assert!(both.contains(
            "3 files of the entry were not copied to the draft; they are still in the entry."
        ));
    }

    #[test]
    fn a_blocked_close_with_only_owed_versions_does_not_say_that_changes_are_not_saved() {
        let reason = "Cannot write to the folder /x: permission denied";
        let (title, text) = close_blocked_text(false, false, reason, "quit");
        assert_eq!(title, "Your changes are not saved");
        assert_eq!(text, reason);
        let (title, text) = close_blocked_text(true, false, reason, "quit");
        assert!(!title.contains("changes"), "{title}");
        assert!(!text.contains("changes are not saved"), "{text}");
        assert!(
            text.contains("from this device that the file lacks"),
            "{text}"
        );
        assert!(text.contains(reason), "{text}");
        // What Discard loses is said.
        assert!(
            text.ends_with("If you discard and quit, those versions are lost."),
            "{text}"
        );
        // The banner for a failed save: the same two ways.
        assert_eq!(not_saved(false), "Your changes are not saved.");
        assert!(not_saved(true).starts_with("Versions of entries from this device"));
        assert!(!not_saved(true).contains("Your changes"));
    }

    #[test]
    fn the_form_says_truthfully_whether_the_other_version_is_kept() {
        let said = |kept| stale_text(Stale::Changed { revision: 1, kept }).0;
        assert!(said(Kept::Yes).contains("keeps the other version in the entry’s history"));
        let no = said(Kept::No);
        assert!(no.contains("keeps no history"), "{no}");
        assert!(no.contains("will be lost"), "{no}");
        assert!(!no.contains("keeps the other version"), "{no}");
        let maybe = said(Kept::Maybe);
        assert!(maybe.contains("may not keep it"), "{maybe}");
        assert!(!maybe.contains("keeps the other version"), "{maybe}");
        for kept in [Kept::Yes, Kept::No, Kept::Maybe] {
            assert!(
                stale_text(Stale::Changed { revision: 1, kept }).1,
                "a choice"
            );
        }
        assert!(!stale_text(Stale::Binned).1);
        assert!(!stale_text(Stale::Deleted).1);
    }

    #[test]
    fn a_changed_master_key_with_only_owed_versions_says_so_in_the_title_and_the_text() {
        // What the worker's failure says then (see `KEY_CHANGED_OWED`).
        let reason = "The master key of this database was changed by another program, so the \
                      versions of entries from this device that the file lacks cannot be saved in it.";
        let (title, text) = close_blocked_text(true, true, reason, "lock");
        assert_eq!(title, "Some versions are not saved yet");
        assert!(text.starts_with("The master key"), "{text}");
        assert!(!text.contains("your changes"), "{text}");
        assert!(!text.contains("not written to it yet"), "said once: {text}");
        assert!(text.ends_with("If you discard and lock, those versions are lost."));
        // With changes of the person's own, it is "your changes" in both.
        let (title, text) =
            close_blocked_text(false, true, "…so your changes cannot be saved.", "lock");
        assert_eq!(title, "Your changes are not saved");
        assert!(text.contains("your changes"), "{text}");
    }

    #[test]
    fn a_group_path_names_the_groups_above_it_without_the_root() {
        // The depths the worker gives: the root at 0, the groups of the person from 1.
        let groups = [
            ("Vault", 0),
            ("Work", 1),
            ("Email", 2),
            ("Archive", 3),
            ("Personal", 1),
            ("Email", 2),
        ];
        assert_eq!(
            group_paths(groups),
            [
                "Vault",
                "Work",
                "Work / Email",
                "Work / Email / Archive",
                "Personal",
                "Personal / Email"
            ]
        );
    }
}
