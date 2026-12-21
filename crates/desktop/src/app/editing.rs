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

use super::*;
use crate::autolock::{FormStatus, Plan, Situation};
use crate::form::{
    AttachValues, FieldValues, FormState, FormValues, GeneratorSettings, Otp, PasswordEdit, Wiped,
    with_tag,
};
use crate::worker::Recovered;
use crate::worker::{
    EntryAction, FailureKind, ForeverWhy, FormError, FormSeed, FormSpot, FormTarget, Intent,
    Rejection, Resolution, SaveEvent, SaveFailure,
};
use crate::{BannerData, ConfirmData, FormAttachItem, FormData, FormFieldItem};

/// Copies that were dismissed in this run of the app.
static DISMISSED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// What the banner says about copies that an earlier session kept (the newest is named).
fn recovery_message(found: &[Recovered]) -> String {
    let Some(last) = found.last() else {
        return String::new();
    };
    let place = if last.beside {
        "next to the database"
    } else {
        "in Keedex's own folder"
    };
    let more = match found.len() {
        1 => String::new(),
        n => format!(" ({} more copies were kept earlier)", n - 1),
    };
    format!(
        "Unsaved changes from an earlier session were kept in {}, {place}.{more}",
        last.name
    )
}

/// What the save line and the banner say.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) enum SaveStatus {
    /// Nothing to say (nothing was changed since the database was opened).
    #[default]
    Idle,
    Saving,
    Saved {
        without_backup: bool,
    },
    Failed(SaveFailure),
}

/// What a confirmation is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Confirm {
    /// The form has changes; then do `After`.
    DiscardForm(After),
    DeleteForever(EntryId),
    /// "Move to the Recycle Bin" in a database that has none: deleting would be for good.
    DeleteNoBin(EntryId),
    EmptyBin,
    Reload,
    Overwrite,
    /// A lock or quit could not save first.
    CloseBlocked {
        intent: Intent,
        file_changed: bool,
    },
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
    /// Copies of this database that an earlier session kept, and that were not dismissed.
    recovered: Vec<Recovered>,
    generator: GeneratorSettings,
    reveals: Vec<(Reveal, Instant)>,
    /// The stored password, as it was fetched to be shown: to tell it from what was typed.
    fetched_password: Option<Wiped>,
    /// Likewise for protected custom fields, by the name they had when the form opened.
    fetched_fields: HashMap<String, Wiped>,
    /// A protected field that is to become plain when its value arrives.
    pending_unprotect: Option<String>,
    save: SaveStatus,
    /// The file was changed by another program while nothing was unsaved.
    clean_change: bool,
    confirm: Option<Confirm>,
    /// A lock or quit has been asked of the worker and is not answered yet.
    closing: Option<Intent>,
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

fn strings(items: &[String]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(
        items
            .iter()
            .map(|t| SharedString::from(t.as_str()))
            .collect::<Vec<_>>(),
    ))
}

/// What the strength bar says about a text: its level (0 for none) and its words.
fn strength_of(text: &str) -> (i32, String) {
    match vault::estimate_strength(text) {
        None => (0, String::new()),
        Some(found) => {
            let level = match found.strength {
                vault::Strength::Weak => 1,
                vault::Strength::Fair => 2,
                vault::Strength::Good => 3,
                _ => 4,
            };
            (
                level,
                format!("{} · {} characters", found.strength.label(), found.length),
            )
        }
    }
}

/// The window's form for what the worker sent.
fn form_data(seed: &FormSeed, settings: &GeneratorSettings) -> FormData {
    FormData {
        is_new: matches!(seed.target, FormTarget::New { .. }),
        letter: rows::letter_of(&seed.title).as_str().into(),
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
        strength_level: 0,
        strength_text: SharedString::new(),
        gen_open: false,
        gen_length: settings.length as i32,
        gen_lower: settings.lowercase,
        gen_upper: settings.uppercase,
        gen_digits: settings.digits,
        gen_symbols: settings.symbols,
        gen_avoid: settings.avoid_look_alikes,
        gen_preview: SharedString::new(),
        gen_info: SharedString::new(),
        ..FormData::default()
    }
}

impl App {
    // ---- opening the form ------------------------------------------------------------------

    fn can_start_editing(&self) -> bool {
        let e = self.editing.borrow();
        matches!(*self.phase.borrow(), Phase::Open)
            && e.form.is_none()
            && e.opening.is_none()
            && e.confirm.is_none()
            && e.closing.is_none()
            && e.actions == 0
    }

    /// A question is up, or a form or a lock/quit is on its way: what the entry actions and
    /// shortcuts do is held back until that is settled.
    fn is_busy(&self) -> bool {
        let e = self.editing.borrow();
        e.confirm.is_some() || e.opening.is_some() || e.closing.is_some() || e.actions > 0
    }

    /// Whether a question can be put to the person now: not while another is up, or a form is
    /// open or on its way (what the worker asked about would be asked on top of it), or a lock
    /// or quit is under way. The worker's question is then dropped, and nothing was done.
    fn can_ask(&self) -> bool {
        let e = self.editing.borrow();
        e.confirm.is_none() && e.form.is_none() && e.opening.is_none() && e.closing.is_none()
    }

    /// Send an entry action. The window counts it as under way until its answer comes.
    fn send_action(&self, action: EntryAction) {
        self.editing.borrow_mut().actions += 1;
        self.worker.send(Command::Action(action));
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
            match b.scope_target {
                Some(Target::Group { index }) => b.sidebar.groups.get(index).map(|g| g.id),
                _ => None,
            }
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
        let request = self.request_id();
        self.editing.borrow_mut().opening = Some(request);
        self.worker.send(Command::OpenForm { request, target });
    }

    fn apply_form_opened(&self, ui: &MainWindow, request: u64, seed: FormSeed) {
        if self.editing.borrow().opening != Some(request) {
            return;
        }
        self.forget_revealed();
        // A new entry arrives with a password made by the generator (with its default settings:
        // a form that closes takes its settings with it): masked, and part of what the form
        // starts from, so an untouched form is not a change. The person can clear it or make
        // another.
        let starting_password = if matches!(seed.target, FormTarget::New { .. }) {
            self.generated().ok()
        } else {
            None
        };
        let data = {
            let mut e = self.editing.borrow_mut();
            e.opening = None;
            e.serial += 1;
            let mut data = form_data(&seed, &e.generator);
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
            });
            e.reveals.clear();
            e.fetched_password = None;
            e.fetched_fields.clear();
            e.pending_unprotect = None;
            data
        };
        ui.set_form(data);
        ui.set_form_busy(false);
        ui.set_editing(true);
        ui.set_form_focus_ticket(ui.get_form_focus_ticket().wrapping_add(1));
        self.observe(Observed::FormOpened);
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
            e.generator = GeneratorSettings::default();
        }
        self.form_reveal_timer.stop();
        // A form that is gone is no longer being applied for a lock.
        self.auto_apply.set(None);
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
        let Some(ui) = self.ui.upgrade() else { return };
        {
            // A question is up, or a lock or quit is on its way: the form takes no Save.
            let e = self.editing.borrow();
            if e.confirm.is_some() || e.closing.is_some() {
                return;
            }
        }
        let Some((values, changed)) = self.current_values(&ui) else {
            return;
        };
        let (target, groups, original_fields) = {
            let e = self.editing.borrow();
            let Some(form) = e.form.as_ref() else { return };
            if form.saving.is_some() {
                return;
            }
            (
                form.target.clone(),
                form.groups.clone(),
                form.original_fields.clone(),
            )
        };
        // Nothing was changed in an entry that exists: nothing to save.
        if !changed && matches!(target, FormTarget::Edit(_)) {
            self.close_form(&ui);
            return;
        }
        let Some(submit) = values.submit(&groups, &original_fields) else {
            self.show_general_error(&ui, "There is no group to put the entry in.");
            return;
        };
        let request = self.request_id();
        if let Some(form) = self.editing.borrow_mut().form.as_mut() {
            form.saving = Some(request);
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
        if self.auto_apply.get() == Some(request) {
            self.auto_apply.set(None);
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
        if self.auto_apply.get() == Some(request) {
            // The form was being applied for an automatic lock and the vault refuses it: it is
            // sent once more without what was refused. If that is refused too (or there is
            // nothing to leave out), its changes are dropped. The unlock screen says which (see
            // `autolocking`).
            self.auto_apply.set(None);
            let first_try = self.auto_left_out.borrow().is_none();
            if first_try && self.auto_retry_form(ui, &rejection) {
                return;
            }
            self.auto_drop_form(ui);
            // A quit that waited for this form's answer goes on.
            self.continue_leave();
            return;
        }
        if let Some(form) = self.editing.borrow_mut().form.as_mut() {
            form.saving = None;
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
        ui.set_form_busy(false);
        self.observe(Observed::EntryRejected);
        self.continue_leave();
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
            }
            2 => d.username_error = SharedString::new(),
            3 => d.url_error = SharedString::new(),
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

    // ---- attachments -------------------------------------------------------------------------

    pub(super) fn form_attach(&self) {
        if !self.form_is_open() {
            return;
        }
        let weak = Rc::downgrade(&current().expect("the app is installed"));
        let serial = self.editing.borrow().serial;
        let _ = slint::spawn_local(async move {
            let dialog = rfd::AsyncFileDialog::new().set_title("Attach a file");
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

    fn attachment_chosen_for(&self, serial: u64, path: PathBuf) {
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
                let size = std::fs::metadata(&path).map(|m| m.len()).ok();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = current() {
                        app.attachment_known(serial, path, size);
                    }
                });
            });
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
                d.password = secret.expose().into();
                d.password_loaded = true;
                d.password_shown = true;
                let (level, words) = strength_of(secret.expose());
                d.strength_level = level;
                d.strength_text = words.as_str().into();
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
                item.value = secret.expose().into();
                item.loaded = true;
                let unprotect = self.editing.borrow().pending_unprotect.as_deref() == Some(&name);
                {
                    let mut e = self.editing.borrow_mut();
                    e.fetched_fields
                        .insert(name.clone(), Wiped::new(secret.expose()));
                    if unprotect {
                        e.pending_unprotect = None;
                    }
                }
                if unprotect {
                    // Plain now, so the value is shown as it is and is not fetched again.
                    item.protected = false;
                    item.shown = false;
                    d.fields.set_row_data(i, item);
                } else {
                    item.shown = true;
                    d.fields.set_row_data(i, item);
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
                    d.strength_level = 0;
                    d.strength_text = SharedString::new();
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

    /// A new password with the generator's settings: the preview, or the vault's words on why not.
    fn generated(&self) -> Result<vault::Secret, String> {
        let policy = self.editing.borrow().generator.policy();
        vault::generate_password(&policy).map_err(|e| crate::worker::capitalised(&e.to_string()))
    }

    pub(super) fn form_generate(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !self.form_is_open() {
            return;
        }
        match self.generated() {
            Ok(secret) => self.set_new_password(&ui, secret.expose()),
            Err(message) => {
                let mut d = ui.get_form();
                d.password_error = message.as_str().into();
                ui.set_form(d);
            }
        }
    }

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

    pub(super) fn form_toggle_generator(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let mut d = ui.get_form();
        d.gen_open = !d.gen_open;
        if d.gen_open {
            self.fill_preview(&mut d);
        } else {
            d.gen_preview = SharedString::new();
            d.gen_info = SharedString::new();
        }
        ui.set_form(d);
    }

    fn fill_preview(&self, d: &mut FormData) {
        match self.generated() {
            Ok(secret) => {
                d.gen_preview = secret.expose().into();
                d.gen_info = strength_of(secret.expose()).1.as_str().into();
            }
            Err(message) => {
                d.gen_preview = SharedString::new();
                d.gen_info = message.as_str().into();
            }
        }
    }

    /// 0 another one, 1 shorter, 2 longer, 3 lower case, 4 upper case, 5 digits, 6 symbols,
    /// 7 leave out look-alikes.
    pub(super) fn form_generator_changed(&self, what: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let mut d = ui.get_form();
        {
            let mut e = self.editing.borrow_mut();
            let g = &mut e.generator;
            match what {
                1 => g.length = g.stepped(-1),
                2 => g.length = g.stepped(1),
                3 => g.lowercase = !g.lowercase,
                4 => g.uppercase = !g.uppercase,
                5 => g.digits = !g.digits,
                6 => g.symbols = !g.symbols,
                7 => g.avoid_look_alikes = !g.avoid_look_alikes,
                _ => {}
            }
            d.gen_length = g.length as i32;
            d.gen_lower = g.lowercase;
            d.gen_upper = g.uppercase;
            d.gen_digits = g.digits;
            d.gen_symbols = g.symbols;
            d.gen_avoid = g.avoid_look_alikes;
        }
        self.fill_preview(&mut d);
        ui.set_form(d);
    }

    pub(super) fn form_use_generated(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let d = ui.get_form();
        if d.gen_preview.is_empty() {
            return;
        }
        let text = d.gen_preview.to_string();
        let mut d = d;
        d.gen_open = false;
        d.gen_preview = SharedString::new();
        d.gen_info = SharedString::new();
        ui.set_form(d);
        self.set_new_password(&ui, &text);
    }

    // ---- entry actions -----------------------------------------------------------------------

    pub(super) fn delete_entry(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if self.is_busy() || self.form_is_open() || !ui.get_has_detail() || ui.get_detail().in_bin {
            return;
        }
        if let Some(id) = self.shown_entry() {
            self.send_action(EntryAction::Delete(id));
        }
    }

    pub(super) fn restore_entry(&self) {
        if self.is_busy() || self.form_is_open() {
            return;
        }
        if let Some(id) = self.shown_entry() {
            self.send_action(EntryAction::Restore(id));
        }
    }

    pub(super) fn delete_forever(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if self.is_busy() || self.form_is_open() || !ui.get_has_detail() || !ui.get_detail().in_bin
        {
            return;
        }
        if let Some(id) = self.shown_entry() {
            self.ask(Confirm::DeleteForever(id));
        }
    }

    pub(super) fn empty_bin(&self) {
        if self.is_busy() || self.form_is_open() || self.browsing.borrow().sidebar.bin.is_none() {
            return;
        }
        self.ask(Confirm::EmptyBin);
    }

    /// The lists are out of date: take the new sidebar, and look at the list and the entry again.
    fn apply_mutated(&self, sidebar: Sidebar, notice: Option<String>) {
        self.apply_sidebar(sidebar);
        self.browse();
        let selected = self.panel.borrow().selected();
        if selected.is_some() {
            self.set_selected(selected);
        }
        if let Some(notice) = notice {
            self.toast(&notice);
        }
        self.observe(Observed::Mutated);
    }

    /// The sidebar changed under the shell (an entry came, went or moved): take its counts, keep
    /// what was open (by name, not by position), and open "All entries" if what was open is gone.
    fn apply_sidebar(&self, sidebar: Sidebar) {
        {
            let mut b = self.browsing.borrow_mut();
            let was_open: HashMap<GroupId, bool> = b
                .sidebar
                .groups
                .iter()
                .zip(b.expanded.iter())
                .map(|(g, open)| (g.id, *open))
                .collect();
            let old_group = match b.scope_target {
                Some(Target::Group { index }) => b.sidebar.groups.get(index).map(|g| g.id),
                _ => None,
            };
            let target = match b.scope_target.clone() {
                Some(Target::Group { .. }) => old_group
                    .and_then(|id| sidebar.groups.iter().position(|g| g.id == id))
                    .map_or(Target::All, |index| Target::Group { index }),
                Some(Target::Tag(tag)) => {
                    if sidebar.tags.iter().any(|t| t.name == tag) {
                        Target::Tag(tag)
                    } else {
                        Target::All
                    }
                }
                Some(Target::Bin(_)) => sidebar.bin.map_or(Target::All, |(id, _)| Target::Bin(id)),
                other => other.unwrap_or(Target::All),
            };
            b.expanded = sidebar
                .groups
                .iter()
                .map(|g| was_open.get(&g.id).copied().unwrap_or(g.expanded))
                .collect();
            b.sidebar = sidebar;
            if b.scope_target.as_ref() != Some(&target) {
                b.everywhere = false;
            }
            b.scope_target = Some(target);
        }
        self.rebuild_side();
    }

    // ---- saving: the line, the banner ----------------------------------------------------------

    fn apply_save(&self, event: SaveEvent) {
        let status = match event {
            SaveEvent::Saving => SaveStatus::Saving,
            SaveEvent::Saved { without_backup } => SaveStatus::Saved { without_backup },
            SaveEvent::Failed(failure) => SaveStatus::Failed(failure),
        };
        let observed = match &status {
            SaveStatus::Saved { .. } => Some(Observed::Saved),
            SaveStatus::Failed(f) => Some(Observed::SaveFailed {
                file_changed: f.kind == FailureKind::FileChanged,
            }),
            _ => None,
        };
        {
            let mut e = self.editing.borrow_mut();
            if matches!(status, SaveStatus::Saved { .. }) {
                e.clean_change = false;
            }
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
            SaveStatus::Saved {
                without_backup: false,
            } => ("Saved", false),
            SaveStatus::Saved {
                without_backup: true,
            } => ("Saved · no backup copy", false),
            SaveStatus::Failed(_) => ("Not saved", true),
        };
        let banner = match &e.save {
            SaveStatus::Failed(f) if f.kind == FailureKind::FileChanged => BannerData {
                kind: 2,
                message: "The file was changed by another program. Your changes are not saved."
                    .into(),
                action1: "Reload from disk".into(),
                action2: "Overwrite".into(),
            },
            SaveStatus::Failed(f) => BannerData {
                kind: 2,
                message: format!("Your changes are not saved. {}", f.message)
                    .as_str()
                    .into(),
                action1: "Retry".into(),
                action2: SharedString::new(),
            },
            _ if e.clean_change => BannerData {
                kind: 1,
                message: "The file was changed by another program.".into(),
                action1: "Reload".into(),
                action2: SharedString::new(),
            },
            _ if !e.recovered.is_empty() => BannerData {
                kind: 1,
                message: recovery_message(&e.recovered).as_str().into(),
                action1: "Dismiss".into(),
                action2: SharedString::new(),
            },
            _ => BannerData::default(),
        };
        drop(e);
        ui.set_save_text(text.into());
        ui.set_save_problem(problem);
        ui.set_banner(banner);
    }

    pub(super) fn banner_action(&self, which: i32) {
        if self.is_busy() {
            return;
        }
        let status = self.editing.borrow().save.clone();
        match status {
            SaveStatus::Failed(f) if f.kind == FailureKind::FileChanged => match which {
                1 => self.ask(Confirm::Reload),
                2 => self.ask(Confirm::Overwrite),
                _ => {}
            },
            SaveStatus::Failed(_) => {
                if which == 1 {
                    self.worker.send(Command::Retry);
                }
            }
            _ => {
                if which == 1 && self.editing.borrow().clean_change {
                    if self.form_is_changed() {
                        self.ask(Confirm::Reload);
                    } else {
                        self.worker.send(Command::Resolve {
                            how: Resolution::Reload,
                            confirmed: false,
                        });
                    }
                } else if which == 1 && !self.editing.borrow().recovered.is_empty() {
                    self.dismiss_recovered();
                }
            }
        }
    }

    // ---- copies that an earlier session kept -------------------------------------------------

    /// The copies of this database that an earlier session kept: said in a banner (until it is
    /// dismissed, which lasts until the app ends; no file is touched).
    pub(super) fn set_recovered(&self, found: Vec<Recovered>) {
        let dismissed = DISMISSED.lock().unwrap_or_else(|e| e.into_inner());
        let shown: Vec<Recovered> = found
            .into_iter()
            .filter(|r| !dismissed.contains(&r.name))
            .collect();
        drop(dismissed);
        self.editing.borrow_mut().recovered = shown;
        self.refresh_chrome();
    }

    fn dismiss_recovered(&self) {
        let names: Vec<String> = std::mem::take(&mut self.editing.borrow_mut().recovered)
            .into_iter()
            .map(|r| r.name)
            .collect();
        DISMISSED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(names);
        self.refresh_chrome();
    }

    // ---- questions ---------------------------------------------------------------------------

    pub(super) fn ask(&self, what: Confirm) {
        let Some(ui) = self.ui.upgrade() else { return };
        // A question is asked of the person alone: the settings sheet goes.
        self.close_settings_quietly(&ui);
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
            Confirm::DeleteForever(_) => ConfirmData {
                title: "Delete this entry for good?".into(),
                message: "It is removed from the Recycle Bin and cannot be brought back.".into(),
                primary: "Delete permanently".into(),
                secondary: SharedString::new(),
                cancel: "Cancel".into(),
                danger: true,
            },
            Confirm::DeleteNoBin(_) => ConfirmData {
                title: "Delete this entry for good?".into(),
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
            Confirm::Reload => ConfirmData {
                title: "Reload the file from disk?".into(),
                message: "Changes made here since the last save are lost, and so is any entry you \
                          are editing. The database cannot tell how many changes that is."
                    .into(),
                primary: "Reload from disk".into(),
                secondary: SharedString::new(),
                cancel: "Cancel".into(),
                danger: true,
            },
            Confirm::Overwrite => ConfirmData {
                title: "Overwrite the file?".into(),
                message: "The file on disk is replaced with this version. What the other program \
                          changed in it is lost (the previous file is kept as a backup if that \
                          is possible)."
                    .into(),
                primary: "Overwrite".into(),
                secondary: SharedString::new(),
                cancel: "Cancel".into(),
                danger: true,
            },
            Confirm::CloseBlocked {
                intent,
                file_changed,
            } => ConfirmData {
                title: "Your changes are not saved".into(),
                message: if *file_changed {
                    "The file was changed by another program, so it was not overwritten.".into()
                } else {
                    match &self.editing.borrow().save {
                        SaveStatus::Failed(f) => f.message.as_str().into(),
                        _ => "The database could not be saved.".into(),
                    }
                },
                primary: if *file_changed {
                    "Overwrite and ".to_owned() + leaving(*intent)
                } else {
                    "Save again".to_owned()
                }
                .as_str()
                .into(),
                secondary: format!("Discard and {}", leaving(*intent)).as_str().into(),
                cancel: "Cancel".into(),
                danger: false,
            },
        };
        self.editing.borrow_mut().confirm = Some(what);
        ui.set_confirm(data);
        ui.set_has_confirm(true);
        self.observe(Observed::Asked);
    }

    /// 1 the primary answer, 2 the second one, 0 cancel.
    pub(super) fn confirm_answer(&self, which: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        let Some(what) = self.editing.borrow_mut().confirm.take() else {
            return;
        };
        ui.set_has_confirm(false);
        ui.set_confirm(ConfirmData::default());
        bump_refocus(&ui);
        if which == 0 {
            // Cancelled: a lock or quit that was waiting is off.
            return;
        }
        match what {
            Confirm::DiscardForm(After::CloseForm) => self.close_form(&ui),
            Confirm::DiscardForm(After::Leave(intent)) => {
                self.close_form(&ui);
                self.begin_close(intent);
            }
            Confirm::DeleteForever(entry) => self.send_action(EntryAction::DeleteForever {
                entry,
                why: ForeverWhy::InBin,
            }),
            Confirm::DeleteNoBin(entry) => self.send_action(EntryAction::DeleteForever {
                entry,
                why: ForeverWhy::NoBin,
            }),
            Confirm::EmptyBin => self.send_action(EntryAction::EmptyBin),
            Confirm::Reload => self.worker.send(Command::Resolve {
                how: Resolution::Reload,
                confirmed: true,
            }),
            Confirm::Overwrite => self.worker.send(Command::Resolve {
                how: Resolution::Overwrite,
                confirmed: true,
            }),
            Confirm::CloseBlocked {
                intent,
                file_changed,
            } => {
                if which == 1 {
                    self.worker.send(if file_changed {
                        Command::Resolve {
                            how: Resolution::Overwrite,
                            confirmed: true,
                        }
                    } else {
                        Command::Retry
                    });
                    self.begin_close(intent);
                } else {
                    // Give the changes up: the vault is dropped as it is.
                    self.worker.send(Command::Lock);
                    self.finish_close(&ui, intent);
                }
            }
        }
    }

    // ---- leaving -----------------------------------------------------------------------------

    /// Lock or quit. An entry form with changes asks first; then the worker saves what is unsaved
    /// and drops the vault (or says why not).
    pub(super) fn leave(&self, intent: Intent) {
        {
            let e = self.editing.borrow();
            if e.confirm.is_some() {
                return;
            }
            if e.closing.is_some() {
                // A quit asked for while an automatic lock is on its way is not lost: it is done
                // when the lock has answered.
                if intent == Intent::Quit && self.auto_closing.get().is_some() {
                    self.quit_after_auto.set(true);
                }
                return;
            }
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

    pub(super) fn begin_close(&self, intent: Intent) {
        self.editing.borrow_mut().closing = Some(intent);
        // A form that is still there (it had no changes) takes no more edits meanwhile.
        if let Some(ui) = self.ui.upgrade() {
            ui.set_form_busy(true);
        }
        self.worker.send(Command::Close(intent));
    }

    /// The automatic lock goes to the worker (see `autolocking`).
    pub(super) fn begin_auto_close(&self) {
        self.editing.borrow_mut().closing = Some(Intent::Lock);
        if let Some(ui) = self.ui.upgrade() {
            ui.set_form_busy(true);
        }
        self.worker.send(Command::AutoLock);
    }

    /// The window was asked to close.
    pub(super) fn close_requested(&self) -> slint::CloseRequestResponse {
        if !matches!(*self.phase.borrow(), Phase::Open) {
            return slint::CloseRequestResponse::HideWindow;
        }
        self.leave(Intent::Quit);
        slint::CloseRequestResponse::KeepWindowShown
    }

    /// Quit from the application menu (Cmd+Q): as closing the window.
    pub(super) fn quit_requested(&self) {
        if !matches!(*self.phase.borrow(), Phase::Open) {
            if let Some(ui) = self.ui.upgrade() {
                let _ = ui.hide();
            }
            return;
        }
        self.leave(Intent::Quit);
    }

    /// The vault is dropped (saved first if there was anything unsaved): the screen follows.
    fn finish_close(&self, ui: &MainWindow, intent: Intent) {
        self.editing.borrow_mut().closing = None;
        match intent {
            Intent::Lock => {
                // A lock by itself says why, on the unlock screen, until the next unlock.
                let note = self.auto_closing.take().map(|reason| {
                    let mut note = reason.note();
                    if let Some((name, beside)) = self.auto_kept.take() {
                        let place = if beside {
                            ""
                        } else {
                            " in Keedex's own folder"
                        };
                        note.push_str(&format!(
                            "\nUnsaved changes were kept in a copy{place}: {name}"
                        ));
                    }
                    if let Some((title, left_out)) = self.auto_left_out.take() {
                        note.push('\n');
                        note.push_str(&crate::form::left_out_note(&title, &left_out));
                    }
                    if let Some(title) = self.auto_dropped.take() {
                        note.push_str(&format!(
                            "\nUnsaved changes to \"{title}\" were not valid and were not kept."
                        ));
                    }
                    note
                });
                self.close_main(ui);
                ui.set_lock_note(note.unwrap_or_default().as_str().into());
                let path = self.path.borrow().clone();
                match path {
                    Some(path) => self.show_unlock(path),
                    None => self.show_first_run(),
                }
                self.observe(Observed::Locked);
                // A quit that was asked for meanwhile: the vault is locked, so it is done.
                if self.quit_after_auto.take() {
                    let _ = ui.hide();
                }
            }
            Intent::Quit => {
                self.close_main(ui);
                let _ = ui.hide();
            }
        }
    }

    /// Everything of editing goes: the form, the question, the banner, the state of saving.
    pub(super) fn reset_editing(&self, ui: &MainWindow) {
        *self.editing.borrow_mut() = Editing::default();
        self.auto_apply.set(None);
        self.form_reveal_timer.stop();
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
                }
                self.toast(&message);
            }
            Event::NoRecycleBin { entry } => {
                self.action_answered();
                if self.can_ask() {
                    self.ask(Confirm::DeleteNoBin(entry));
                }
            }
            Event::ActionDone => self.action_answered(),
            Event::ReloadNeedsConfirm => {
                if self.can_ask() {
                    self.ask(Confirm::Reload);
                }
            }
            Event::EntrySaved {
                request,
                entry,
                sidebar,
            } => self.apply_entry_saved(ui, request, entry, sidebar),
            Event::EntryRejected { request, rejection } => {
                self.apply_entry_rejected(ui, request, rejection);
            }
            Event::Mutated { sidebar, notice } => {
                self.action_answered();
                self.apply_mutated(sidebar, notice);
            }
            Event::Reloaded { sidebar } => {
                self.editing.borrow_mut().clean_change = false;
                if self.form_is_open() {
                    self.close_form(ui);
                }
                self.apply_mutated(sidebar, None);
                self.editing.borrow_mut().save = SaveStatus::Idle;
                self.refresh_chrome();
                self.toast("Reloaded from disk");
                self.observe(Observed::Reloaded);
            }
            Event::EditFailed(message) => {
                self.action_answered();
                self.toast(&message);
            }
            Event::Save(event) => self.apply_save(event),
            Event::CopyKept { name, beside } => {
                *self.auto_kept.borrow_mut() = Some((name, beside));
            }
            Event::Closed(intent) => self.finish_close(ui, intent),
            Event::CloseBlocked { intent, failure } => {
                self.editing.borrow_mut().closing = None;
                ui.set_form_busy(false);
                // A lock by itself asks nobody: the banner says what is wrong (see `autolocking`).
                if let Some(reason) = self.auto_closing.take() {
                    self.editing.borrow_mut().save = SaveStatus::Failed(failure);
                    self.refresh_chrome();
                    self.auto_lock_blocked(ui, reason);
                    // A quit that was asked for meanwhile takes the usual way (it asks).
                    if self.quit_after_auto.take() {
                        self.leave(Intent::Quit);
                    }
                    return;
                }
                let file_changed = failure.kind == FailureKind::FileChanged;
                self.editing.borrow_mut().save = SaveStatus::Failed(failure);
                self.refresh_chrome();
                self.ask(Confirm::CloseBlocked {
                    intent,
                    file_changed,
                });
                self.observe(Observed::CloseBlocked);
            }
            Event::FileChangedClean => {
                self.editing.borrow_mut().clean_change = true;
                self.refresh_chrome();
            }
            _ => {}
        }
    }

    // ---- for the automatic lock (see `autolocking`) ----------------------------------------------

    /// A question is up, or a lock or quit is on its way.
    pub(super) fn leaving_or_asking(&self) -> bool {
        let e = self.editing.borrow();
        e.confirm.is_some() || e.closing.is_some()
    }

    /// What the form is, for the automatic lock's plan.
    pub(super) fn auto_situation(&self, ui: &MainWindow, retry: bool) -> Situation {
        let (form, question, form_requested, closing) = {
            let e = self.editing.borrow();
            let form = e.form.as_ref().map(|f| f.saving.is_some());
            (
                form,
                e.confirm.is_some(),
                e.opening.is_some(),
                e.closing.is_some(),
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
            sheet: ui.get_has_settings(),
            form_requested,
            closing,
            retry,
        }
    }

    /// Answer the question that is up as "Cancel", give up a form that was asked for and has not
    /// come, and close a form that is open (the plan decided this is right).
    pub(super) fn clear_for_auto_lock(&self, ui: &MainWindow, plan: &Plan, close_form: bool) {
        if plan.drop_form_request {
            self.editing.borrow_mut().opening = None;
        }
        if plan.dismiss_question && self.editing.borrow_mut().confirm.take().is_some() {
            ui.set_has_confirm(false);
            ui.set_confirm(ConfirmData::default());
        }
        if plan.close_sheet {
            self.close_settings_quietly(ui);
        }
        if close_form && self.form_is_open() {
            self.close_form(ui);
        }
    }

    /// Apply the form with its changes, as its Save does, so that the lock that follows saves
    /// them with the rest. A form the vault refuses (or that cannot even be put together) is
    /// dropped.
    pub(super) fn auto_apply_form(&self, ui: &MainWindow) {
        let Some((values, _)) = self.current_values(ui) else {
            return;
        };
        let (target, groups, original_fields) = {
            let e = self.editing.borrow();
            let Some(form) = e.form.as_ref() else { return };
            (
                form.target.clone(),
                form.groups.clone(),
                form.original_fields.clone(),
            )
        };
        let Some(submit) = values.submit(&groups, &original_fields) else {
            self.auto_drop_form(ui);
            return;
        };
        // Nothing of the form stays on view while it is on its way.
        self.mask_form_secrets(ui);
        *self.auto_left_out.borrow_mut() = None;
        let request = self.request_id();
        if let Some(form) = self.editing.borrow_mut().form.as_mut() {
            form.saving = Some(request);
        }
        self.auto_apply.set(Some(request));
        self.clear_form_errors(ui);
        ui.set_form_busy(true);
        self.worker.send(Command::SaveEntry {
            request,
            target,
            submit: Box::new(submit),
        });
        self.observe(Observed::AutoLockApplyingForm);
    }

    /// The vault refused the form that was applied for the lock: send it once more without what
    /// was refused (see `form::leave_out_refused`). `false` when there is nothing to leave out or
    /// the form cannot be put together, and the caller drops it.
    fn auto_retry_form(&self, ui: &MainWindow, rejection: &Rejection) -> bool {
        let Some((values, _)) = self.current_values(ui) else {
            return false;
        };
        let (target, groups, original_fields, original_title, original_group) = {
            let e = self.editing.borrow();
            let Some(form) = e.form.as_ref() else {
                return false;
            };
            (
                form.target.clone(),
                form.groups.clone(),
                form.original_fields.clone(),
                form.original.title.as_str().to_owned(),
                form.groups.get(form.original.group).map(|g| g.id),
            )
        };
        let Some(mut submit) = values.submit(&groups, &original_fields) else {
            return false;
        };
        // What the entry has now: the title it opened with (a new entry has none), the group it
        // was in.
        let title = if original_title.trim().is_empty() {
            "Untitled".to_owned()
        } else {
            original_title
        };
        let group = original_group.unwrap_or(submit.group);
        let left_out =
            crate::form::leave_out_refused(&mut submit, &rejection.errors, &title, group);
        if left_out.is_empty() {
            return false;
        }
        *self.auto_left_out.borrow_mut() = Some((submit.title.clone(), left_out));
        let request = self.request_id();
        if let Some(form) = self.editing.borrow_mut().form.as_mut() {
            form.saving = Some(request);
        }
        self.auto_apply.set(Some(request));
        self.clear_form_errors(ui);
        ui.set_form_busy(true);
        self.worker.send(Command::SaveEntry {
            request,
            target,
            submit: Box::new(submit),
        });
        self.observe(Observed::AutoLockRetriedForm);
        true
    }

    /// Drop the form that could not be applied; its title is for the unlock screen.
    pub(super) fn auto_drop_form(&self, ui: &MainWindow) {
        *self.auto_left_out.borrow_mut() = None;
        let title = ui.get_form().title.to_string();
        let title = if title.trim().is_empty() {
            "the new entry".to_owned()
        } else {
            title
        };
        *self.auto_dropped.borrow_mut() = Some(title);
        self.close_form(ui);
        self.observe(Observed::AutoLockDroppedForm);
    }

    /// Mask every secret the open form shows, and close the generator (its preview is a password).
    /// What was typed stays in the form; it is only not on view.
    pub(super) fn mask_form_secrets(&self, ui: &MainWindow) {
        if !self.form_is_open() {
            return;
        }
        let d = ui.get_form();
        let on_view = d.password_shown
            || d.otp_shown
            || d.gen_open
            || !d.gen_preview.is_empty()
            || d.fields.iter().any(|f| f.shown)
            || !self.editing.borrow().reveals.is_empty();
        if !on_view {
            return;
        }
        self.hide_all_form_reveals(ui);
        let mut d = ui.get_form();
        d.password_shown = false;
        d.otp_shown = false;
        d.gen_open = false;
        d.gen_preview = SharedString::new();
        d.gen_info = SharedString::new();
        ui.set_form(d);
    }

    // ---- for the self-test ---------------------------------------------------------------------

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
