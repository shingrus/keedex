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
//! another, a one-time code that is not valid is kept as typed in a protected field of its own,
//! a file that cannot be read is skipped (and counted). What the form did not touch (the password,
//! the protected fields, the files that stay) is taken from the entry the form was for, if it is
//! still there, so that the draft is a complete entry.
//!
//! What goes back to the window is an entry id, a reason and a count ([`Draft`]): no text of the
//! vault, nothing secret. The window keeps them while the database is locked and uses them once
//! it is open again.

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

impl Open {
    /// The text of `field` of the entry the form was for, if it is still there.
    fn original_text(&self, original: Option<EntryId>, field: FieldRef) -> Option<Secret> {
        self.vault.reveal(original?, &field).ok()
    }

    /// Make a draft of what was typed. `Err` only when not even that can be done (the message
    /// has no vault text in it); nothing was changed then.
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
        let text = |spot: DraftSpot, typed: &str| -> String {
            let stripped = vault::strip_unstorable(typed);
            note(spot, stripped != typed);
            stripped
        };
        // The title: the typed one, or the entry's, or "Untitled".
        let typed_title = text(DraftSpot::Title, &submit.title);
        let base = if !typed_title.trim().is_empty() {
            typed_title.trim().to_owned()
        } else {
            self.original_text(original, FieldRef::Title)
                .map(|t| vault::strip_unstorable(t.expose()).trim().to_owned())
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
        let password = match &submit.password {
            Some(typed) => Some(Secret::new(text(DraftSpot::Password, typed.expose()))),
            None => self.original_text(original, FieldRef::Password),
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
                .filter(|c| !c.is_empty()),
            _ => None,
        };
        // The custom fields.
        let mut taken: HashSet<String> = HashSet::new();
        taken.insert(CODE_FIELD.to_owned());
        let mut fields: Vec<NewField> = Vec::new();
        for field in &submit.fields {
            let value = match &field.value {
                Some(typed) => Some(Secret::new(text(DraftSpot::Fields, typed.expose()))),
                None => field
                    .original
                    .as_ref()
                    .and_then(|name| self.original_text(original, FieldRef::Custom(name.clone()))),
            };
            let wanted = &field.name;
            if wanted.trim().is_empty() && value.as_ref().is_none_or(Secret::is_empty) {
                // A field without a name and without a value holds nothing.
                continue;
            }
            let name = free_name(wanted, "Field", &taken);
            note(DraftSpot::Fields, name != *wanted);
            taken.insert(name.clone());
            fields.push(NewField::new(
                name,
                value.unwrap_or_else(|| Secret::new(String::new())),
                field.protected,
            ));
        }
        // The files: those the entry keeps, and those that were added and can be read.
        let mut skipped = 0usize;
        let mut attachments: Vec<(String, SecretBytes)> = Vec::new();
        let mut attachment_names: HashSet<String> = HashSet::new();
        let mut put = |name: String, data: SecretBytes, list: &mut Vec<(String, SecretBytes)>| {
            let base = vault::strip_unstorable(&name);
            let name = (1..)
                .map(|n| {
                    if n == 1 {
                        base.clone()
                    } else {
                        format!("{base} {n}")
                    }
                })
                .find(|candidate| !attachment_names.contains(candidate))
                .expect("a free name is found");
            attachment_names.insert(name.clone());
            list.push((name, data));
        };
        if let Some(id) = original
            && let Ok(view) = self.vault.entry(id)
        {
            for info in &view.attachments {
                if submit.removed_attachments.contains(&info.name) {
                    continue;
                }
                if let Ok(data) = self.vault.attachment(id, &info.name) {
                    put(info.name.clone(), data, &mut attachments);
                }
            }
        }
        let limit = self.vault.open_options().max_decompressed_bytes;
        for path in &submit.added_attachments {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty());
            match name.map(|name| (name, read_file_limited(path, limit))) {
                Some((name, Ok(data))) => put(name, data, &mut attachments),
                _ => {
                    skipped += 1;
                    note(DraftSpot::Attachments, true);
                }
            }
        }
        let added = submit.added_attachments.len() - skipped;

        let build = |use_code: bool, with_added: bool, code_field: bool| {
            let mut new = NewEntry::new(title.clone())
                .with_user_name(username.clone())
                .with_url(url.clone())
                .with_notes(notes.clone())
                .with_tags(tags.clone());
            if let Some(password) = &password {
                new = new.with_password(password.clone());
            }
            if use_code && let Some(code) = typed_code.clone().or_else(|| kept_code.clone()) {
                new = new.with_totp(code);
            }
            for field in &fields {
                new = new.with_field(field.clone());
            }
            if code_field && let Some(code) = &typed_code {
                new = new.with_field(NewField::new(CODE_FIELD, code.clone(), true));
            }
            // The files that were kept come first, then the added ones that could be read; when
            // the vault refuses them, they are left out (counted).
            let keep = if with_added {
                attachments.len()
            } else {
                attachments.len().saturating_sub(added)
            };
            for (name, data) in attachments.iter().take(keep) {
                new = new.with_attachment(name.clone(), data.clone());
            }
            new
        };
        // The vault checks what it is given before it changes anything, so a refusal leaves
        // nothing behind and the next try starts clean: first as typed, then with the code as a
        // field, then without the added files.
        let mut use_code = true;
        let mut code_field = false;
        let mut with_added = true;
        let mut tries = 0;
        let entry = loop {
            tries += 1;
            match self
                .vault
                .add_entry(group, build(use_code, with_added, code_field))
            {
                Ok(id) => break id,
                Err(Error::Totp(_)) if use_code && typed_code.is_some() => {
                    use_code = false;
                    code_field = true;
                    note(DraftSpot::Code, true);
                }
                Err(
                    Error::AttachmentExists(_)
                    | Error::InvalidAttachmentName(_)
                    | Error::AttachmentTooLarge { .. }
                    | Error::InvalidText {
                        what: vault::TextInput::AttachmentName,
                    },
                ) if with_added && added > 0 => {
                    with_added = false;
                    skipped += added;
                    note(DraftSpot::Attachments, true);
                }
                Err(error) if tries < 4 => {
                    // A last try without the code and the added files; if that is refused too,
                    // there is no draft.
                    if !use_code && !with_added {
                        return Err(super::edit::plain_message(&error));
                    }
                    use_code = false;
                    code_field = typed_code.is_some();
                    with_added = false;
                    skipped += added;
                    note(DraftSpot::Other, true);
                }
                Err(error) => return Err(super::edit::plain_message(&error)),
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
