//! The entry form's own logic, with no window: what the form holds, whether that differs from what
//! it started with, and what it sends when it is saved.
//!
//! The window holds the text while the person types (a Slint field cannot do otherwise); the
//! controller reads it into a [`FormValues`] when it needs to know something. Two rules keep the
//! form from holding more than it shows:
//!
//! - The password of an existing entry, the values of its protected custom fields and its
//!   one-time code are **not** loaded when the form opens. They are `Untouched` until the person
//!   asks to see one (the controller fetches that value alone) or types a new one. A form that
//!   is saved without touching them sends nothing for them, and the vault keeps them as they are.
//! - Everything here that can be a secret is in a [`Wiped`] buffer, which is zeroed when the form
//!   closes. (The window's own copies of what was typed are Slint strings: see the notes in
//!   `app.rs` about what that means.)

use std::fmt;
use std::path::PathBuf;

use vault::{GroupId, PasswordPolicy, Secret};
use zeroize::Zeroizing;

use crate::worker::{
    FormError, FormSpot, FormTarget, GroupChoice, Stale, Submit, SubmitField, TotpEdit,
};

/// Text that is zeroed when dropped, compared by value, and never printed.
#[derive(Clone, Default)]
pub struct Wiped(Zeroizing<String>);

impl Wiped {
    pub fn new(text: &str) -> Self {
        Self(Zeroizing::new(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn secret(&self) -> Secret {
        Secret::new(self.0.to_string())
    }
}

impl PartialEq for Wiped {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for Wiped {}

impl fmt::Debug for Wiped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Wiped(***)")
    }
}

/// What the form knows about the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordEdit {
    /// Not loaded and not typed: the stored password (if any) stays.
    Untouched,
    /// This is the password (empty: none).
    Value(Wiped),
}

/// What the form knows about the one-time code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Otp {
    /// The entry has none and none is being entered.
    Absent,
    /// The entry has one and it stays.
    Kept,
    /// A new one (not empty) replaces it or sets it up.
    Entering(Wiped),
    /// The entry has one and it is to be removed.
    Removed,
}

/// One custom field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldValues {
    /// The name it had when the form opened; `None` for a field added in the form.
    pub original: Option<String>,
    pub name: String,
    /// `None`: not loaded and not typed (a protected value that was left alone).
    pub value: Option<Wiped>,
    pub protected: bool,
    pub was_protected: bool,
}

/// One attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachValues {
    pub name: String,
    /// The size as shown.
    pub size: String,
    /// The file to attach; `None` for an attachment the entry already has.
    pub source: Option<PathBuf>,
    /// An existing attachment that is to be removed.
    pub removed: bool,
}

/// Everything the form holds, in a form that can be compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormValues {
    pub title: Wiped,
    pub username: Wiped,
    pub url: Wiped,
    pub notes: Wiped,
    pub tags: Vec<String>,
    /// Index into the groups the form offers.
    pub group: usize,
    pub password: PasswordEdit,
    pub otp: Otp,
    pub fields: Vec<FieldValues>,
    pub attachments: Vec<AttachValues>,
}

impl FormValues {
    /// Whether the form holds anything that differs from `original`: what Esc asks about.
    pub fn is_changed_from(&self, original: &FormValues) -> bool {
        self != original
    }

    /// What to send to the worker. `original_fields` are the names of the custom fields the form
    /// opened with: the ones that are no longer here are removed.
    pub fn submit(&self, groups: &[GroupChoice], original_fields: &[String]) -> Option<Submit> {
        let group = groups.get(self.group)?.id;
        let fields: Vec<SubmitField> = self
            .fields
            .iter()
            .filter(|f| !f.name.trim().is_empty() || f.original.is_some() || f.value.is_some())
            .map(|f| SubmitField {
                original: f.original.clone(),
                name: f.name.clone(),
                value: f.value.as_ref().map(Wiped::secret),
                protected: f.protected,
                was_protected: f.was_protected,
            })
            .collect();
        let removed_fields = original_fields
            .iter()
            .filter(|name| !fields.iter().any(|f| f.original.as_ref() == Some(*name)))
            .cloned()
            .collect();
        Some(Submit {
            title: self.title.as_str().to_owned(),
            username: self.username.as_str().to_owned(),
            url: self.url.as_str().to_owned(),
            notes: self.notes.as_str().to_owned(),
            tags: self.tags.clone(),
            group,
            password: match &self.password {
                PasswordEdit::Untouched => None,
                PasswordEdit::Value(text) => Some(text.secret()),
            },
            totp: match &self.otp {
                Otp::Absent | Otp::Kept => TotpEdit::Keep,
                Otp::Entering(text) => TotpEdit::Set(text.secret()),
                Otp::Removed => TotpEdit::Clear,
            },
            fields,
            removed_fields,
            removed_attachments: self
                .attachments
                .iter()
                .filter(|a| a.removed && a.source.is_none())
                .map(|a| a.name.clone())
                .collect(),
            added_attachments: self
                .attachments
                .iter()
                .filter_map(|a| a.source.clone())
                .collect(),
            // Set by the controller, which knows what the form started from.
            revision: None,
        })
    }
}

/// The new tag list with `draft` added: trimmed, and not if it is empty or already there (as the
/// vault compares them: without regard to case).
pub fn with_tag(tags: &[String], draft: &str) -> Vec<String> {
    let mut out = tags.to_vec();
    let draft = draft.trim();
    if !draft.is_empty()
        && !out
            .iter()
            .any(|t| t.eq_ignore_ascii_case(draft) || t == draft)
    {
        out.push(draft.to_owned());
    }
    out
}

/// What the form remembers about itself beyond its values: which entry it is for, where it began,
/// and which request (if any) is on its way to the worker.
#[derive(Debug)]
pub struct FormState {
    pub target: FormTarget,
    pub groups: Vec<GroupChoice>,
    pub original: FormValues,
    /// Custom field names the form opened with.
    pub original_fields: Vec<String>,
    /// The entry had a one-time code when the form opened.
    pub had_totp: bool,
    /// The save request that was sent and not answered, if any.
    pub saving: Option<u64>,
    /// What the entry was like when the form was made (see `FormSeed::revision`).
    pub revision: Option<u64>,
    /// The revision of the entry that the person was told about when it changed (see
    /// `Stale::Changed`): "Save mine anyway" carries this one, so that a change made after it is
    /// refused again.
    pub acknowledged: Option<u64>,
    /// What another program did to the entry since, once the form was told (it asks what to do
    /// before it saves anything).
    pub stale: Option<Stale>,
}

impl FormState {
    /// The entry the form is for, if it exists yet.
    pub fn entry(&self) -> Option<vault::EntryId> {
        match self.target {
            FormTarget::Edit(id) => Some(id),
            FormTarget::New { .. } => None,
        }
    }
}

// ---- the generator ----------------------------------------------------------------------------

/// The generator's settings as the form's panel shows them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratorSettings {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_look_alikes: bool,
}

impl Default for GeneratorSettings {
    /// The vault's defaults: 20 characters of all four kinds, without look-alikes.
    fn default() -> Self {
        let policy = PasswordPolicy::default();
        Self {
            length: policy.length,
            lowercase: policy.lowercase,
            uppercase: policy.uppercase,
            digits: policy.digits,
            symbols: policy.symbols,
            avoid_look_alikes: policy.exclude_look_alikes,
        }
    }
}

impl GeneratorSettings {
    pub const MIN_LENGTH: usize = 4;
    pub const MAX_LENGTH: usize = 128;

    pub fn policy(&self) -> PasswordPolicy {
        PasswordPolicy {
            length: self.length.clamp(Self::MIN_LENGTH, Self::MAX_LENGTH),
            lowercase: self.lowercase,
            uppercase: self.uppercase,
            digits: self.digits,
            symbols: self.symbols,
            exclude_look_alikes: self.avoid_look_alikes,
            ..PasswordPolicy::default()
        }
    }

    /// The length one step up or down, kept within the panel's range.
    pub fn stepped(&self, delta: i32) -> usize {
        let next = i64::try_from(self.length).unwrap_or(0) + i64::from(delta);
        usize::try_from(next)
            .unwrap_or(0)
            .clamp(Self::MIN_LENGTH, Self::MAX_LENGTH)
    }
}

// ---- a form that the vault refused, when nobody is there to fix it -------------------------------

/// A part of a form that the automatic lock left out because the vault refused it, so that the
/// rest could be saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftOut {
    /// A file to attach that could not be read.
    UnreadableAttachment,
    /// An attachment (to add or to remove) that the vault refused.
    Attachment,
    /// A one-time code that is not valid: the entry keeps the one it had.
    Totp,
    /// A custom field with no name, a bad name or a name that is already there.
    Field,
    /// A title that is not valid: the entry keeps the one it had.
    Title,
    /// A group that cannot be used: the entry stays where it was.
    Group,
}

impl LeftOut {
    /// What the unlock screen says, by kind (never what was typed).
    pub fn words(self) -> &'static str {
        match self {
            LeftOut::UnreadableAttachment => "an attachment that could not be read",
            LeftOut::Attachment => "an attachment that was refused",
            LeftOut::Totp => "the one-time code",
            LeftOut::Field => "a custom field",
            LeftOut::Title => "the title",
            LeftOut::Group => "the group",
        }
    }
}

/// Take out of `submit` what the vault refused (`errors` say where), so that it can be tried once
/// more: the password, user name, address, notes, tags, and every valid field and attachment stay.
/// `title` and `group` are what the entry has now (or, for a new entry, a title to give it and the
/// group it was made in). Returns what was left out, each kind once, in a fixed order. A refusal
/// at a place that has no part to leave out (the password, the notes, ...) leaves the form as it
/// is, and the retry is refused again.
pub fn leave_out_refused(
    submit: &mut Submit,
    errors: &[FormError],
    title: &str,
    group: GroupId,
) -> Vec<LeftOut> {
    let mut out = Vec::new();
    let mut add = |kind: LeftOut| {
        if !out.contains(&kind) {
            out.push(kind);
        }
    };
    let at = |spot: &FormSpot| errors.iter().any(|e| &e.spot == spot);

    if at(&FormSpot::Attachments) {
        let before = submit.added_attachments.len();
        submit
            .added_attachments
            .retain(|path| std::fs::File::open(path).is_ok());
        if submit.added_attachments.len() < before {
            add(LeftOut::UnreadableAttachment);
        } else if before > 0 || !submit.removed_attachments.is_empty() {
            // Every file can be read: the vault refused them for another reason (a name that is
            // there already, a file too big), and which one is not said.
            submit.added_attachments.clear();
            submit.removed_attachments.clear();
            add(LeftOut::Attachment);
        }
    }
    if at(&FormSpot::Totp) && matches!(submit.totp, TotpEdit::Set(_)) {
        submit.totp = TotpEdit::Keep;
        add(LeftOut::Totp);
    }
    for error in errors {
        if let FormSpot::Field(name) = &error.spot {
            let before = submit.fields.len();
            // A field that is new or renamed in the form goes; the entry's own field stays.
            submit
                .fields
                .retain(|f| !(f.name == *name && f.original.as_deref() != Some(name.as_str())));
            if submit.fields.len() == before {
                // Two fields of the entry's own with one name: the first stays.
                let mut seen = false;
                submit.fields.retain(|f| {
                    let same = f.name == *name;
                    let keep = !same || !seen;
                    seen |= same;
                    keep
                });
            }
            if submit.fields.len() < before {
                add(LeftOut::Field);
            }
        }
    }
    if at(&FormSpot::Fields) {
        // Which field is not said. A name or a value with a character that a file cannot store
        // is found here; if none is, the fields that were added go, or else the ones typed.
        let before = submit.fields.len();
        let unstorable = |f: &SubmitField| {
            has_unstorable(&f.name) || f.value.as_ref().is_some_and(|v| has_unstorable(v.expose()))
        };
        if submit.fields.iter().any(unstorable) {
            submit.fields.retain(|f| !unstorable(f));
        } else if submit.fields.iter().any(|f| f.original.is_none()) {
            submit.fields.retain(|f| f.original.is_some());
        } else {
            submit.fields.retain(|f| f.value.is_none());
        }
        if submit.fields.len() < before {
            add(LeftOut::Field);
        }
    }
    if at(&FormSpot::Title) {
        submit.title = title.to_owned();
        add(LeftOut::Title);
    }
    if at(&FormSpot::Group) {
        submit.group = group;
        add(LeftOut::Group);
    }
    out
}

/// Whether `text` has a character that a database file cannot store (a control character other
/// than tab and line breaks).
fn has_unstorable(text: &str) -> bool {
    text.chars().any(|c| {
        (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) || c == '\u{FFFE}' || c == '\u{FFFF}'
    })
}

/// What the unlock screen says about the parts of a form that were saved without them.
pub fn left_out_note(title: &str, left_out: &[LeftOut]) -> String {
    let parts: Vec<&str> = left_out.iter().map(|l| l.words()).collect();
    format!(
        "Changes to \"{title}\" were saved, except: {}.",
        parts.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault::GroupId;

    fn gid(n: u8) -> GroupId {
        GroupId::from_uuid(uuid::Uuid::from_bytes([n; 16]))
    }

    fn groups() -> Vec<GroupChoice> {
        vec![
            GroupChoice {
                id: gid(1),
                name: "Work".into(),
                depth: 0,
            },
            GroupChoice {
                id: gid(2),
                name: "Deep".into(),
                depth: 1,
            },
        ]
    }

    fn values() -> FormValues {
        FormValues {
            title: Wiped::new("Production database"),
            username: Wiped::new("admin"),
            url: Wiped::new("https://db.example.com"),
            notes: Wiped::new("Rotate every 90 days."),
            tags: vec!["prod".into()],
            group: 0,
            password: PasswordEdit::Untouched,
            otp: Otp::Kept,
            fields: vec![
                FieldValues {
                    original: Some("Pin".into()),
                    name: "Pin".into(),
                    value: Some(Wiped::new("1234")),
                    protected: false,
                    was_protected: false,
                },
                FieldValues {
                    original: Some("Recovery".into()),
                    name: "Recovery".into(),
                    value: None,
                    protected: true,
                    was_protected: true,
                },
            ],
            attachments: vec![AttachValues {
                name: "runbook.txt".into(),
                size: "4.2 KB".into(),
                source: None,
                removed: false,
            }],
        }
    }

    fn originals() -> Vec<String> {
        vec!["Pin".into(), "Recovery".into()]
    }

    #[test]
    fn a_form_that_was_not_touched_is_not_changed() {
        assert!(!values().is_changed_from(&values()));
    }

    #[test]
    fn every_kind_of_edit_makes_the_form_changed_and_undoing_it_makes_it_clean() {
        let original = values();
        type Edit = Box<dyn Fn(&mut FormValues)>;
        let edits: Vec<(&str, Edit)> = vec![
            ("title", Box::new(|v| v.title = Wiped::new("Other"))),
            ("username", Box::new(|v| v.username = Wiped::new(""))),
            ("url", Box::new(|v| v.url = Wiped::new("x"))),
            ("notes", Box::new(|v| v.notes = Wiped::new("a\nb"))),
            ("tag added", Box::new(|v| v.tags.push("new".into()))),
            ("tag removed", Box::new(|v| v.tags.clear())),
            ("group", Box::new(|v| v.group = 1)),
            (
                "password typed",
                Box::new(|v| v.password = PasswordEdit::Value(Wiped::new("pw"))),
            ),
            ("otp removed", Box::new(|v| v.otp = Otp::Removed)),
            (
                "otp replaced",
                Box::new(|v| v.otp = Otp::Entering(Wiped::new("JBSWY3DPEHPK3PXP"))),
            ),
            (
                "field value",
                Box::new(|v| v.fields[0].value = Some(Wiped::new("9"))),
            ),
            (
                "field renamed",
                Box::new(|v| v.fields[0].name = "PIN".into()),
            ),
            (
                "field protected",
                Box::new(|v| v.fields[0].protected = true),
            ),
            (
                "protected value loaded and typed",
                Box::new(|v| v.fields[1].value = Some(Wiped::new("new"))),
            ),
            ("field removed", Box::new(|v| drop(v.fields.pop()))),
            (
                "field added",
                Box::new(|v| {
                    v.fields.push(FieldValues {
                        original: None,
                        name: "New".into(),
                        value: Some(Wiped::new("v")),
                        protected: false,
                        was_protected: false,
                    })
                }),
            ),
            (
                "attachment removed",
                Box::new(|v| v.attachments[0].removed = true),
            ),
            (
                "attachment added",
                Box::new(|v| {
                    v.attachments.push(AttachValues {
                        name: "a.txt".into(),
                        size: "1 B".into(),
                        source: Some("/tmp/a.txt".into()),
                        removed: false,
                    })
                }),
            ),
        ];
        for (what, edit) in &edits {
            let mut edited = original.clone();
            edit(&mut edited);
            assert!(edited.is_changed_from(&original), "{what}");
            assert!(original.is_changed_from(&edited), "{what}, the other way");
        }
        // Typing something and typing it back is not a change.
        let mut v = original.clone();
        v.title = Wiped::new("Changed");
        v.title = Wiped::new("Production database");
        assert!(!v.is_changed_from(&original));
    }

    #[test]
    fn an_untouched_password_and_untouched_secrets_send_nothing() {
        let submit = values().submit(&groups(), &originals()).unwrap();
        assert!(submit.password.is_none(), "the stored password stays");
        assert!(matches!(submit.totp, TotpEdit::Keep));
        let recovery = submit.fields.iter().find(|f| f.name == "Recovery").unwrap();
        assert!(
            recovery.value.is_none(),
            "a protected value that was left alone"
        );
        assert!(recovery.protected && recovery.was_protected);
        assert!(submit.removed_fields.is_empty());
        assert!(submit.removed_attachments.is_empty() && submit.added_attachments.is_empty());
        assert_eq!(submit.group, gid(1));
    }

    #[test]
    fn what_was_typed_is_sent() {
        let mut v = values();
        v.password = PasswordEdit::Value(Wiped::new("new-password"));
        v.otp = Otp::Entering(Wiped::new("JBSWY3DPEHPK3PXP"));
        v.fields[1].value = Some(Wiped::new("new-recovery"));
        v.group = 1;
        let submit = v.submit(&groups(), &originals()).unwrap();
        assert_eq!(submit.password.unwrap().expose(), "new-password");
        assert!(matches!(&submit.totp, TotpEdit::Set(s) if s.expose() == "JBSWY3DPEHPK3PXP"));
        assert_eq!(
            submit.fields[1].value.as_ref().unwrap().expose(),
            "new-recovery"
        );
        assert_eq!(submit.group, gid(2));
        // A cleared password is a password that is empty, not an untouched one.
        let mut v = values();
        v.password = PasswordEdit::Value(Wiped::new(""));
        assert_eq!(
            v.submit(&groups(), &originals())
                .unwrap()
                .password
                .unwrap()
                .expose(),
            ""
        );
    }

    #[test]
    fn removed_fields_and_attachments_are_named_and_renamed_ones_keep_their_original_name() {
        let mut v = values();
        v.fields.remove(0);
        v.fields[0].name = "Recovery key".into();
        v.attachments[0].removed = true;
        v.attachments.push(AttachValues {
            name: "new.txt".into(),
            size: "1 B".into(),
            source: Some("/tmp/new.txt".into()),
            removed: false,
        });
        v.otp = Otp::Removed;
        let submit = v.submit(&groups(), &originals()).unwrap();
        assert_eq!(submit.removed_fields, ["Pin"]);
        assert_eq!(submit.fields.len(), 1);
        assert_eq!(submit.fields[0].original.as_deref(), Some("Recovery"));
        assert_eq!(submit.fields[0].name, "Recovery key");
        assert_eq!(submit.removed_attachments, ["runbook.txt"]);
        assert_eq!(submit.added_attachments, [PathBuf::from("/tmp/new.txt")]);
        assert!(matches!(submit.totp, TotpEdit::Clear));
    }

    #[test]
    fn a_blank_new_field_row_is_not_sent() {
        let mut v = values();
        v.fields.push(FieldValues {
            original: None,
            name: "  ".into(),
            value: None,
            protected: false,
            was_protected: false,
        });
        let submit = v.submit(&groups(), &originals()).unwrap();
        assert_eq!(submit.fields.len(), 2);
        // No group to put it in (the list was empty): nothing to send.
        v.group = 7;
        assert!(v.submit(&groups(), &originals()).is_none());
    }

    #[test]
    fn debug_never_prints_what_was_typed() {
        let mut v = values();
        v.password = PasswordEdit::Value(Wiped::new("hunter2-very-secret"));
        v.otp = Otp::Entering(Wiped::new("JBSWY3DPEHPK3PXP"));
        let shown = format!("{v:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("JBSWY3"),
            "{shown}"
        );
        assert!(!shown.contains("Production"), "{shown}");
    }

    #[test]
    fn a_tag_is_added_once_trimmed_and_not_when_empty() {
        let tags = vec!["prod".to_owned()];
        assert_eq!(with_tag(&tags, "  db "), ["prod", "db"]);
        assert_eq!(with_tag(&tags, "PROD"), ["prod"]);
        assert_eq!(with_tag(&tags, "   "), ["prod"]);
    }

    #[test]
    fn the_generator_starts_with_the_vaults_defaults_and_stays_in_range() {
        let settings = GeneratorSettings::default();
        assert_eq!(settings.policy(), PasswordPolicy::default());
        assert_eq!(settings.stepped(1), 21);
        assert_eq!(settings.stepped(-100), GeneratorSettings::MIN_LENGTH);
        assert_eq!(settings.stepped(1000), GeneratorSettings::MAX_LENGTH);
        let none = GeneratorSettings {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..settings
        };
        assert!(vault::generate_password(&none.policy()).is_err());
    }

    #[test]
    fn a_form_state_finds_its_groups_and_its_entry() {
        let state = FormState {
            target: FormTarget::New {
                group: Some(gid(2)),
            },
            groups: groups(),
            original: values(),
            original_fields: originals(),
            had_totp: false,
            saving: None,
            revision: None,
            acknowledged: None,
            stale: None,
        };
        assert!(state.entry().is_none());
    }
    // ---- leaving out what the vault refused -------------------------------------------------------

    fn refused(spot: FormSpot) -> Vec<FormError> {
        vec![FormError {
            spot,
            message: "refused".into(),
        }]
    }

    fn typed_everything() -> Submit {
        let mut v = values();
        v.password = PasswordEdit::Value(Wiped::new("new password"));
        v.otp = Otp::Entering(Wiped::new("not a code"));
        v.fields.push(FieldValues {
            original: None,
            name: String::new(),
            value: Some(Wiped::new("no name")),
            protected: false,
            was_protected: false,
        });
        v.fields.push(FieldValues {
            original: None,
            name: "Pin".into(),
            value: Some(Wiped::new("again")),
            protected: false,
            was_protected: false,
        });
        v.attachments.push(AttachValues {
            name: "gone.txt".into(),
            size: String::new(),
            source: Some(PathBuf::from("/nonexistent/keedex/gone.txt")),
            removed: false,
        });
        v.submit(&groups(), &originals()).unwrap()
    }

    #[test]
    fn what_the_vault_refused_is_left_out_and_the_rest_stays() {
        let mut submit = typed_everything();
        let mut errors = refused(FormSpot::Totp);
        errors.extend(refused(FormSpot::Field(String::new())));
        errors.extend(refused(FormSpot::Field("Pin".into())));
        errors.extend(refused(FormSpot::Attachments));
        let left = leave_out_refused(&mut submit, &errors, "Production database", gid(1));
        assert_eq!(
            left,
            [LeftOut::UnreadableAttachment, LeftOut::Totp, LeftOut::Field]
        );
        assert!(matches!(submit.totp, TotpEdit::Keep));
        assert!(submit.added_attachments.is_empty());
        // The entry's own fields stay (and are not marked removed); the two new ones are gone.
        let names: Vec<_> = submit.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["Pin", "Recovery"]);
        assert!(submit.removed_fields.is_empty());
        // Everything else is what was typed.
        assert_eq!(submit.title, "Production database");
        assert_eq!(submit.username, "admin");
        assert_eq!(submit.url, "https://db.example.com");
        assert_eq!(submit.notes, "Rotate every 90 days.");
        assert_eq!(submit.tags, ["prod"]);
        assert!(submit.password.is_some());
    }

    #[test]
    fn a_field_with_a_character_that_cannot_be_stored_is_found_among_the_fields() {
        let mut v = values();
        for (name, value) in [
            ("bad\u{1}name", "v"),
            ("Fine", "fine"),
            ("Other", "bad\u{2}"),
        ] {
            v.fields.push(FieldValues {
                original: None,
                name: name.into(),
                value: Some(Wiped::new(value)),
                protected: false,
                was_protected: false,
            });
        }
        let mut submit = v.submit(&groups(), &originals()).unwrap();
        let left = leave_out_refused(
            &mut submit,
            &refused(FormSpot::Fields),
            "Production database",
            gid(1),
        );
        assert_eq!(left, [LeftOut::Field]);
        let names: Vec<_> = submit.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["Pin", "Recovery", "Fine"]);
    }

    #[test]
    fn a_title_or_group_that_is_refused_is_the_one_the_entry_has() {
        let mut submit = typed_everything();
        submit.title = "bad\u{1}title".into();
        submit.group = gid(2);
        let mut errors = refused(FormSpot::Title);
        errors.extend(refused(FormSpot::Group));
        let left = leave_out_refused(&mut submit, &errors, "Untitled", gid(1));
        assert_eq!(left, [LeftOut::Title, LeftOut::Group]);
        assert_eq!(submit.title, "Untitled");
        assert_eq!(submit.group, gid(1));
    }

    #[test]
    fn readable_attachments_that_the_vault_refused_all_the_same_are_left_out_as_refused() {
        let file = std::env::temp_dir().join(format!("keedex-form-{}.txt", std::process::id()));
        std::fs::write(&file, b"x").unwrap();
        let mut v = values();
        v.attachments.push(AttachValues {
            name: "x.txt".into(),
            size: String::new(),
            source: Some(file.clone()),
            removed: false,
        });
        let mut submit = v.submit(&groups(), &originals()).unwrap();
        let left = leave_out_refused(
            &mut submit,
            &refused(FormSpot::Attachments),
            "Production database",
            gid(1),
        );
        let _ = std::fs::remove_file(&file);
        assert_eq!(left, [LeftOut::Attachment]);
        assert!(submit.added_attachments.is_empty());
    }

    #[test]
    fn a_refusal_that_has_nothing_to_leave_out_changes_nothing() {
        for spot in [
            FormSpot::Password,
            FormSpot::UserName,
            FormSpot::Url,
            FormSpot::Notes,
            FormSpot::Tags,
            FormSpot::Form,
        ] {
            let mut submit = typed_everything();
            let before = format!("{submit:?}");
            let left = leave_out_refused(&mut submit, &refused(spot), "Untitled", gid(1));
            assert!(left.is_empty());
            assert_eq!(format!("{submit:?}"), before);
        }
    }

    #[test]
    fn the_note_for_what_was_left_out_names_kinds_and_no_values() {
        assert_eq!(
            left_out_note("Router", &[LeftOut::UnreadableAttachment, LeftOut::Totp]),
            "Changes to \"Router\" were saved, except: an attachment that could not be read, \
             the one-time code."
        );
    }
}
