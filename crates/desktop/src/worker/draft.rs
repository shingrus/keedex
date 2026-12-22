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
//! itself, then those that were added), and last everything that did not come from the typing:
//! the **last draft** is the typed, cleaned texts and nothing else. If even that is refused there
//! is no draft ([`Err`]): the lock happens all the same, and the person is told that what they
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
    /// Files that could not be read or attached and were left out.
    pub skipped_attachments: usize,
}

/// The name of the field that keeps a one-time code that is not valid, as it was typed.
pub const CODE_FIELD: &str = "One-time code (as typed)";

/// What is added to the title.
const DRAFT_MARK: &str = " (unsaved draft)";

/// The first name of `wanted` (or of `fallback` when `wanted` is no good) that is usable and not
/// in `taken`: the name itself, then with " 2", " 3", …
fn free_name(wanted: &str, fallback: &str, taken: &HashSet<String>) -> String {
    let stripped = vault::strip_unstorable(wanted);
    let trimmed = stripped.trim();
    let base = if vault::is_usable_field_name(trimmed) {
        trimmed.to_owned()
    } else if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        format!("{trimmed} (field)")
    };
    if !taken.contains(&base) {
        return base;
    }
    (2..)
        .map(|n| format!("{base} {n}"))
        .find(|name| !taken.contains(name))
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

    /// [`vault::Vault::add_entry`] for a draft.
    fn add_draft(&mut self, group: GroupId, new: NewEntry) -> Result<EntryId, Error> {
        #[cfg(test)]
        if REFUSE_NEXT.with(|n| {
            let left = n.get();
            n.set(left.saturating_sub(1));
            left > 0
        }) {
            return Err(Error::InvalidText {
                what: vault::TextInput::Title,
            });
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
        let kept_code = match &submit.totp {
            TotpEdit::Keep => self
                .original_text(original, FieldRef::Custom("otp".into()))
                .map(|c| Secret::new(text(DraftSpot::Code, c.expose())))
                .filter(|c| !c.is_empty()),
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
                if let Ok(data) = self.vault.attachment(id, &info.name) {
                    kept_files.push((name_for(&info.name), data));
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
            let mut new = NewEntry::new(title.clone())
                .with_user_name(username.clone())
                .with_url(url.clone())
                .with_notes(notes.clone())
                .with_tags(tags.clone());
            let password = typed_password
                .clone()
                .or_else(|| original_password.clone().filter(|_| plan.originals));
            if let Some(password) = password {
                new = new.with_password(password);
            }
            let code = typed_code
                .clone()
                .or_else(|| kept_code.clone().filter(|_| plan.originals));
            if plan.totp
                && let Some(code) = code
            {
                new = new.with_totp(code);
            }
            for field in &fields {
                let value = field
                    .typed
                    .clone()
                    .or_else(|| field.original.clone().filter(|_| plan.originals));
                if let Some(value) = value {
                    new = new.with_field(NewField::new(field.name.clone(), value, field.protected));
                }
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
        };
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
                note(DraftSpot::Code, true);
            } else if is_attachment_error(&error) && plan.kept_files && !kept_files.is_empty() {
                // The entry's own files stay in the entry.
                plan.kept_files = false;
                skipped += kept_files.len();
                note(DraftSpot::Attachments, true);
            } else if is_attachment_error(&error) && plan.added_files && !added_files.is_empty() {
                plan.added_files = false;
                skipped += added_files.len();
                note(DraftSpot::Attachments, true);
            } else if plan.originals || plan.kept_files || plan.added_files || plan.totp {
                // The last draft: what was typed, cleaned, and nothing from anywhere else.
                if plan.kept_files {
                    skipped += kept_files.len();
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
                };
                note(DraftSpot::Other, true);
            } else {
                return Err(super::edit::plain_message(&error));
            }
        };
        self.wants_save = true;
        self.own_edits = true;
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
        })
    }
}
