//! What the automatic lock does with a form that has changes: it never loses them.
//!
//! The lock always locks. A form with changes goes to the worker with the lock ([`AutoForm`]):
//! if it can be applied as it is (the vault takes it, and the entry is still what the form
//! started from), it is applied like any Save. If it cannot, for any reason (another program
//! changed, binned or deleted the entry; the vault refuses a text, a code, a group, a field name;
//! a file cannot be read), what was typed is made into a **draft**: a new entry of its own, next
//! to nothing else, in the same save as the lock. The entry the form was for is not touched.
//!
//! The draft is made so that the vault takes it: a character a file cannot store is left out of
//! the texts (see [`vault::strip_unstorable`]), a field name that is taken or reserved gets
//! another, an attachment name the vault refuses gets one it accepts, a one-time code that is not
//! valid is kept as typed in a protected field of its own, a file that cannot be read is skipped
//! (and counted). What the form did not touch (the password, the protected fields, the files that
//! stay) is taken from the entry the form was for, if it is still there, so that the draft is a
//! complete entry; those values are cleaned like what was typed, because another program may have
//! written them.
//!
//! If the vault refuses the draft all the same, the steps go on, each dropping as little as it
//! can: the broken code alone, then the files (those of the entry first, which stay in the entry
//! itself, then those that were added), then the custom fields as they are (their values are
//! kept as text: an unprotected one in the notes, with its name, a protected one in a protected
//! field of a name made here), then everything that did not come from the typing (the entry's
//! password, fields, code and files), and last everything but the title, user name, password,
//! address, notes and tags that were typed: the **last draft**. If even that is refused there is
//! no draft ([`Err`]): the lock happens all the same, and the person is told that what they
//! typed in one entry could not be kept (the lock is never held back by a form).
//!
//! What goes back to the window is an entry id, a reason and a count ([`Draft`]): no text of the
//! vault, nothing secret. The window keeps them while the database is locked and uses them once
//! it is open again.

#[cfg(test)]
use std::cell::Cell;
use std::cell::RefCell;
use std::collections::HashSet;

use vault::{EntryId, Error, FieldRef, GroupId, NewEntry, NewField, Secret, SecretBytes};

use super::Open;
use super::edit::{FormTarget, Rejection, Stale, Submit, TotpEdit, read_file_limited};

/// A form with changes, sent with the automatic lock.
#[derive(Debug)]
pub struct AutoForm {
    pub target: FormTarget,
    pub submit: Submit,
    /// The form's own Save is on its way to the worker (queued before this lock): the request
    /// number of it. If that save worked, the form is not applied again (the entry is not what
    /// the form started from any more, and a second application would make a draft of a form that
    /// was saved); if it was refused, the form is applied here, which keeps it as a draft.
    pub after_save: Option<u64>,
}

/// Which part of the form had to be changed to make a draft of it (no text, only the kind).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DraftSpot {
    Title,
    UserName,
    Password,
    Url,
    Notes,
    Tags,
    /// The one-time code was not valid: it is kept as typed, in a field of its own.
    Code,
    /// A custom field's name or value (a character left out, a name that was taken or reserved).
    Fields,
    /// A file could not be read or attached.
    Attachments,
    Group,
    /// The vault refused the form for a reason that is none of these.
    Other,
}

/// Why the form was not applied as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DraftReason {
    /// Another program changed the entry (and its file was merged in).
    Changed,
    /// Another program moved the entry to the recycle bin.
    Binned,
    /// Another program deleted the entry.
    Deleted,
    /// The form had to be changed to be stored (each kind once, in a fixed order).
    Adjusted(Vec<DraftSpot>),
}

/// A draft that was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    pub entry: EntryId,
    pub reason: DraftReason,
    /// Files that were added in the form and could not be read or attached: they are left out.
    pub skipped_attachments: usize,
    /// Files of the entry the form was for that were not copied to the draft (unreadable, or
    /// dropped to make the draft acceptable). They are still in that entry.
    pub entry_files_left: usize,
    /// Typed custom fields whose values are in the draft as text in the notes ("name: value").
    pub fields_in_notes: usize,
    /// Typed protected custom fields that are in the draft as protected fields under names made
    /// here ("Field 1", …).
    pub fields_renamed: usize,
    /// Typed custom fields that are not in the draft at all (the last rung: title, user name,
    /// password, address, notes and tags).
    pub fields_dropped: usize,
    /// A one-time code that was typed is not in the draft, and why.
    pub code_dropped: Option<CodeDropped>,
}

/// Why a typed one-time code is not in a draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeDropped {
    /// It is not a valid code.
    NotValid,
    /// It is valid, and the vault took no draft that holds it.
    NotKept,
}

/// The name of the field that keeps a one-time code that is not valid, as it was typed.
pub const CODE_FIELD: &str = "One-time code (as typed)";

/// What is added to the title.
const DRAFT_MARK: &str = " (unsaved draft)";

/// The first name of `wanted` (or of `fallback` when nothing made of `wanted` is usable) that is
/// usable and not in `taken`: the name itself, then "Field " and the name (a name that is
/// reserved, or starts as a reserved one does, is no worse for a word in front of it), then
/// `fallback`; and with " 2", " 3", … after it while it is taken.
fn free_name(wanted: &str, fallback: &str, taken: &HashSet<String>) -> String {
    let stripped = vault::strip_unstorable(wanted);
    let trimmed = stripped.trim();
    let usable = |name: &str| vault::is_usable_field_name(name);
    let base = [trimmed.to_owned(), format!("Field {trimmed}")]
        .into_iter()
        .filter(|_| !trimmed.is_empty())
        .find(|name| usable(name))
        .unwrap_or_else(|| fallback.to_owned());
    if !taken.contains(&base) {
        return base;
    }
    (2..)
        .map(|n| format!("{base} {n}"))
        .find(|name| usable(name) && !taken.contains(name))
        .expect("a free name is found")
}

/// A name for an attachment that the vault accepts, made of `name` (the unstorable characters
/// left out, a slash or backslash made an underscore; a name that is blank, `.` or `..` is called
/// "attachment").
fn usable_attachment_name(name: &str) -> String {
    let made: String = vault::strip_unstorable(name)
        .chars()
        .map(|c| if matches!(c, '/' | '\\') { '_' } else { c })
        .collect();
    if vault::is_usable_attachment_name(&made) {
        made
    } else {
        "attachment".to_owned()
    }
}

// How many of the next drafts the vault is made to refuse (a test's seam: nothing else makes a
// cleaned draft refused).
#[cfg(test)]
thread_local! {
    pub(super) static REFUSE_NEXT: Cell<usize> = const { Cell::new(0) };
    /// How many drafts are let through (made as they are) before the refusals begin.
    pub(super) static REFUSE_AFTER: Cell<usize> = const { Cell::new(0) };
    /// The files of the entry cannot be read (nothing else makes that happen).
    pub(super) static UNREADABLE_KEPT: Cell<bool> = const { Cell::new(false) };
}

/// What the custom fields become in the draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fields {
    /// Fields of their own, under the names made for them.
    Own,
    /// Their values are kept as text: an unprotected one in the notes (name and value), a
    /// protected one in a protected field named "Field 1", "Field 2", …
    AsText,
    /// None.
    None,
}

/// The same for the window self-test, which runs the worker on a thread of its own: how many of
/// the next drafts the vault is made to refuse.
#[cfg(feature = "selftest")]
static REFUSE_NEXT_SELFTEST: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "selftest")]
pub fn refuse_next_drafts_for_selftest(count: usize) {
    REFUSE_NEXT_SELFTEST.store(count, std::sync::atomic::Ordering::SeqCst);
}

/// "Save a copy…" is refused by the vault's own copy (the window self-test: the copy that a
/// close by hand waited for does not work, while the lock's own copy might).
#[cfg(feature = "selftest")]
static COPIES_REFUSED_SELFTEST: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "selftest")]
pub fn refuse_save_copy_for_selftest(refuse: bool) {
    COPIES_REFUSED_SELFTEST.store(refuse, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(feature = "selftest")]
pub(super) fn copies_refused_for_selftest() -> bool {
    COPIES_REFUSED_SELFTEST.load(std::sync::atomic::Ordering::SeqCst)
}

/// How many of the drafts that the self-test made the vault refuse are still to come.
#[cfg(feature = "selftest")]
pub fn refusals_left_for_selftest() -> usize {
    REFUSE_NEXT_SELFTEST.load(std::sync::atomic::Ordering::SeqCst)
}

/// What goes into the draft; every step of the ladder turns parts of it off.
#[derive(Debug, Clone, Copy)]
struct Plan {
    /// The one-time code (typed, or the entry's) is a code.
    totp: bool,
    /// The typed code is a protected field instead.
    code_field: bool,
    /// The password and the fields that the form did not touch, from the entry.
    originals: bool,
    /// The files of the entry.
    kept_files: bool,
    /// The files that were added.
    added_files: bool,
    fields: Fields,
}

/// A custom field of the form, ready for the draft.
struct PreparedField {
    name: String,
    typed: Option<Secret>,
    original: Option<Secret>,
    protected: bool,
}

fn is_attachment_error(error: &Error) -> bool {
    matches!(
        error,
        Error::AttachmentExists(_)
            | Error::InvalidAttachmentName(_)
            | Error::AttachmentTooLarge { .. }
            | Error::InvalidText {
                what: vault::TextInput::AttachmentName,
            }
    )
}

impl Open {
    /// The text of `field` of the entry the form was for, if it is still there.
    fn original_text(&self, original: Option<EntryId>, field: FieldRef) -> Option<Secret> {
        self.vault.reveal(original?, &field).ok()
    }

    /// A file of the entry the form was for.
    fn read_kept(&self, id: EntryId, name: &str) -> Result<SecretBytes, Error> {
        #[cfg(test)]
        if UNREADABLE_KEPT.with(Cell::get) {
            return Err(Error::AttachmentNotFound(name.to_owned()));
        }
        self.vault.attachment(id, name)
    }

    /// [`vault::Vault::add_entry`] for a draft.
    fn add_draft(&mut self, group: GroupId, new: NewEntry) -> Result<EntryId, Error> {
        #[cfg(test)]
        if REFUSE_AFTER.with(|n| {
            let left = n.get();
            n.set(left.saturating_sub(1));
            left > 0
        }) {
            return self.vault.add_entry(group, new);
        } else if REFUSE_NEXT.with(|n| {
            let left = n.get();
            n.set(left.saturating_sub(1));
            left > 0
        }) {
            return Err(Error::InvalidText {
                what: vault::TextInput::Title,
            });
        }
        #[cfg(feature = "selftest")]
        {
            use std::sync::atomic::Ordering::SeqCst;
            // The worker is one thread: no other draft is being made between the two calls.
            let left = REFUSE_NEXT_SELFTEST.load(SeqCst);
            if left > 0 {
                REFUSE_NEXT_SELFTEST.store(left - 1, SeqCst);
                return Err(Error::InvalidText {
                    what: vault::TextInput::Title,
                });
            }
        }
        self.vault.add_entry(group, new)
    }

    /// Make a draft of what was typed. `Err` only when not even the last draft (see the module
    /// docs) is taken; nothing was changed then, and the message has no vault text in it.
    pub(super) fn make_draft(
        &mut self,
        form: &AutoForm,
        rejection: &Rejection,
    ) -> Result<Draft, String> {
        let submit = &form.submit;
        let original = match &form.target {
            FormTarget::Edit(id) if self.vault.entry(*id).is_ok() => Some(*id),
            _ => None,
        };
        let spots: RefCell<Vec<DraftSpot>> = RefCell::new(Vec::new());
        let note = |spot: DraftSpot, changed: bool| {
            let mut spots = spots.borrow_mut();
            if changed && !spots.contains(&spot) {
                spots.push(spot);
            }
        };
        // Every text, typed or taken from the entry (another program may have written it).
        let text = |spot: DraftSpot, text: &str| -> String {
            let stripped = vault::strip_unstorable(text);
            note(spot, stripped != text);
            stripped
        };
        // The title: the typed one, or the entry's, or "Untitled".
        let typed_title = text(DraftSpot::Title, &submit.title);
        let base = if !typed_title.trim().is_empty() {
            typed_title.trim().to_owned()
        } else {
            self.original_text(original, FieldRef::Title)
                .map(|t| text(DraftSpot::Title, t.expose()).trim().to_owned())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| "Untitled".to_owned())
        };
        let title = format!("{base}{DRAFT_MARK}");
        let username = text(DraftSpot::UserName, &submit.username);
        let url = text(DraftSpot::Url, &submit.url);
        let notes = text(DraftSpot::Notes, &submit.notes);
        let mut tags: Vec<String> = Vec::new();
        for tag in &submit.tags {
            let tag = text(DraftSpot::Tags, tag).trim().to_owned();
            if !tag.is_empty() && !tags.iter().any(|t| t.eq_ignore_ascii_case(&tag)) {
                tags.push(tag);
            }
        }
        // The group: the form's if it is one an entry can be put in, else the entry's, else the
        // root.
        let choices = self.group_choices();
        let usable = |g: GroupId| choices.iter().any(|c| c.id == g);
        let group = if usable(submit.group) {
            submit.group
        } else {
            note(DraftSpot::Group, true);
            original
                .and_then(|id| self.vault.entry(id).ok())
                .map(|view| view.summary.group)
                .filter(|g| usable(*g))
                .unwrap_or_else(|| self.vault.groups().root.id)
        };
        // The password: the typed one, or the entry's (the form did not touch it).
        let typed_password = submit
            .password
            .as_ref()
            .map(|typed| Secret::new(text(DraftSpot::Password, typed.expose())));
        let original_password = if submit.password.is_none() {
            self.original_text(original, FieldRef::Password)
                .map(|p| Secret::new(text(DraftSpot::Password, p.expose())))
        } else {
            None
        };
        // The one-time code: the typed one if the vault takes it (tried below), the entry's if the
        // form left it, none if it was removed.
        let typed_code = match &submit.totp {
            TotpEdit::Set(code) => Some(Secret::new(text(DraftSpot::Code, code.expose())))
                .filter(|code| !code.is_empty()),
            TotpEdit::Keep | TotpEdit::Clear => None,
        };
        // The entry's own code, whichever way it is kept in the file (the `otp` field, KeePass 2's
        // `TimeOtp-*` fields, the legacy pair): the vault gives it in the form that a new entry
        // takes. A setting that cannot be used is left out and said.
        let kept_code = match (&submit.totp, original) {
            (TotpEdit::Keep, Some(id)) => match self.vault.totp_setting(id) {
                Ok(setting) => setting
                    .map(|c| Secret::new(text(DraftSpot::Code, c.expose())))
                    .filter(|c| !c.is_empty()),
                Err(_) => {
                    note(DraftSpot::Code, true);
                    None
                }
            },
            _ => None,
        };
        // The custom fields.
        let mut taken: HashSet<String> = HashSet::new();
        taken.insert(CODE_FIELD.to_owned());
        let mut fields: Vec<PreparedField> = Vec::new();
        for field in &submit.fields {
            let typed = field
                .value
                .as_ref()
                .map(|t| Secret::new(text(DraftSpot::Fields, t.expose())));
            let original_value = if typed.is_none() {
                field.original.as_ref().and_then(|name| {
                    self.original_text(original, FieldRef::Custom(name.clone()))
                        .map(|v| Secret::new(text(DraftSpot::Fields, v.expose())))
                })
            } else {
                None
            };
            let wanted = &field.name;
            let empty = typed
                .as_ref()
                .or(original_value.as_ref())
                .is_none_or(Secret::is_empty);
            if wanted.trim().is_empty() && empty {
                // A field without a name and without a value holds nothing.
                continue;
            }
            let name = free_name(wanted, "Field", &taken);
            note(DraftSpot::Fields, name != *wanted);
            taken.insert(name.clone());
            fields.push(PreparedField {
                name,
                typed,
                original: original_value,
                protected: field.protected,
            });
        }
        // The files: those the entry keeps, and those that were added and can be read. Every
        // name is one the vault accepts and none is twice.
        let mut skipped = 0usize;
        let mut files_left = 0usize;
        let mut names: HashSet<String> = HashSet::new();
        let mut name_for = |wanted: &str| -> String {
            let usable = usable_attachment_name(wanted);
            note(DraftSpot::Attachments, usable != wanted);
            let name = (1..)
                .map(|n| {
                    if n == 1 {
                        usable.clone()
                    } else {
                        format!("{usable} {n}")
                    }
                })
                .find(|candidate| !names.contains(candidate))
                .expect("a free name is found");
            names.insert(name.clone());
            name
        };
        let mut kept_files: Vec<(String, SecretBytes)> = Vec::new();
        if let Some(id) = original
            && let Ok(view) = self.vault.entry(id)
        {
            for info in &view.attachments {
                if submit.removed_attachments.contains(&info.name) {
                    continue;
                }
                match self.read_kept(id, &info.name) {
                    Ok(data) => kept_files.push((name_for(&info.name), data)),
                    // It cannot be read: it stays in the entry, and is counted.
                    Err(_) => {
                        files_left += 1;
                        note(DraftSpot::Attachments, true);
                    }
                }
            }
        }
        let limit = self.vault.open_options().max_decompressed_bytes;
        let mut added_files: Vec<(String, SecretBytes)> = Vec::new();
        for path in &submit.added_attachments {
            let wanted = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty());
            match wanted.map(|wanted| (wanted, read_file_limited(path, limit))) {
                Some((wanted, Ok(data))) => added_files.push((name_for(&wanted), data)),
                _ => {
                    skipped += 1;
                    note(DraftSpot::Attachments, true);
                }
            }
        }

        let build = |plan: Plan| {
            let password = typed_password
                .clone()
                .or_else(|| original_password.clone().filter(|_| plan.originals));
            let code = typed_code
                .clone()
                .or_else(|| kept_code.clone().filter(|_| plan.originals));
            // The custom fields: of their own, or (as text) in the notes and in protected fields
            // of names made here, or none.
            let mut notes = notes.clone();
            let mut own: Vec<NewField> = Vec::new();
            let mut protected_made = 0usize;
            for field in &fields {
                let Some(value) = field
                    .typed
                    .clone()
                    .or_else(|| field.original.clone().filter(|_| plan.originals))
                else {
                    continue;
                };
                match plan.fields {
                    Fields::None => {}
                    Fields::Own => {
                        own.push(NewField::new(field.name.clone(), value, field.protected))
                    }
                    Fields::AsText if field.protected => {
                        protected_made += 1;
                        own.push(NewField::new(
                            format!("Field {protected_made}"),
                            value,
                            true,
                        ));
                    }
                    Fields::AsText => {
                        if !notes.is_empty() && !notes.ends_with("\n\n") {
                            notes.push_str(if notes.ends_with('\n') { "\n" } else { "\n\n" });
                        }
                        notes.push_str(&format!("{}: {}\n", field.name, value.expose()));
                    }
                }
            }
            let mut new = NewEntry::new(title.clone())
                .with_user_name(username.clone())
                .with_url(url.clone())
                .with_notes(notes)
                .with_tags(tags.clone());
            if let Some(password) = password {
                new = new.with_password(password);
            }
            if plan.totp
                && let Some(code) = code
            {
                new = new.with_totp(code);
            }
            for field in own {
                new = new.with_field(field);
            }
            if plan.code_field
                && let Some(code) = &typed_code
            {
                new = new.with_field(NewField::new(CODE_FIELD, code.clone(), true));
            }
            if plan.kept_files {
                for (name, data) in &kept_files {
                    new = new.with_attachment(name.clone(), data.clone());
                }
            }
            if plan.added_files {
                for (name, data) in &added_files {
                    new = new.with_attachment(name.clone(), data.clone());
                }
            }
            new
        };
        // The vault checks what it is given before it changes anything, so a refusal leaves
        // nothing behind and the next try starts clean. Each step drops as little as it can.
        let mut plan = Plan {
            totp: true,
            code_field: false,
            originals: true,
            kept_files: true,
            added_files: true,
            fields: Fields::Own,
        };
        // The typed code was found not to be a code.
        let mut code_invalid = false;
        let entry = loop {
            let error = match self.add_draft(group, build(plan)) {
                Ok(id) => break id,
                Err(error) => error,
            };
            if matches!(error, Error::Totp(_)) && plan.totp {
                // The code (typed, or the entry's) is not one: it is kept as typed in a field of
                // its own when it was typed, and dropped when it was the entry's. Nothing else.
                plan.totp = false;
                plan.code_field = typed_code.is_some();
                code_invalid = typed_code.is_some();
                note(DraftSpot::Code, true);
            } else if is_attachment_error(&error) && plan.kept_files && !kept_files.is_empty() {
                // The entry's own files stay in the entry.
                plan.kept_files = false;
                files_left += kept_files.len();
                note(DraftSpot::Attachments, true);
            } else if is_attachment_error(&error) && plan.added_files && !added_files.is_empty() {
                plan.added_files = false;
                skipped += added_files.len();
                note(DraftSpot::Attachments, true);
            } else if plan.fields == Fields::Own && !fields.is_empty() {
                // A field the vault refuses (whatever the reason): the values are kept as text.
                plan.fields = Fields::AsText;
                note(DraftSpot::Fields, true);
            } else if plan.originals || plan.kept_files || plan.added_files || plan.totp {
                // What was typed, cleaned, and nothing from anywhere else.
                if plan.kept_files {
                    files_left += kept_files.len();
                }
                if plan.added_files {
                    skipped += added_files.len();
                }
                plan = Plan {
                    totp: false,
                    code_field: typed_code.is_some(),
                    originals: false,
                    kept_files: false,
                    added_files: false,
                    fields: plan.fields,
                };
                note(DraftSpot::Other, true);
            } else if (plan.fields != Fields::None && !fields.is_empty()) || plan.code_field {
                // The last draft: title, user name, password, address, notes and tags.
                plan = Plan {
                    totp: false,
                    code_field: false,
                    originals: false,
                    kept_files: false,
                    added_files: false,
                    fields: Fields::None,
                };
                note(DraftSpot::Other, true);
            } else {
                return Err(super::edit::plain_message(&error));
            }
        };
        self.wants_save = true;
        self.own_edits = true;
        // What the draft that was made does not hold as it was typed (whatever the reason was).
        let carried = |field: &&PreparedField| {
            field.typed.is_some() || (plan.originals && field.original.is_some())
        };
        let (fields_in_notes, fields_renamed) = match plan.fields {
            Fields::AsText => (
                fields
                    .iter()
                    .filter(carried)
                    .filter(|f| !f.protected)
                    .count(),
                fields
                    .iter()
                    .filter(carried)
                    .filter(|f| f.protected)
                    .count(),
            ),
            Fields::Own | Fields::None => (0, 0),
        };
        let fields_dropped = match plan.fields {
            Fields::None => fields.iter().filter(|f| f.typed.is_some()).count(),
            Fields::Own | Fields::AsText => 0,
        };
        let code_dropped = if typed_code.is_some() && !plan.totp && !plan.code_field {
            Some(if code_invalid {
                CodeDropped::NotValid
            } else {
                CodeDropped::NotKept
            })
        } else {
            None
        };
        let reason = match rejection.stale {
            Some(Stale::Changed { .. }) => DraftReason::Changed,
            Some(Stale::Binned) => DraftReason::Binned,
            Some(Stale::Deleted) => DraftReason::Deleted,
            None => {
                let mut spots = spots.into_inner();
                if spots.is_empty() {
                    spots.push(DraftSpot::Other);
                }
                DraftReason::Adjusted(spots)
            }
        };
        Ok(Draft {
            entry,
            reason,
            skipped_attachments: skipped,
            entry_files_left: files_left,
            fields_in_notes,
            fields_renamed,
            fields_dropped,
            code_dropped,
        })
    }
}
