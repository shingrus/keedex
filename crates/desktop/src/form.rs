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

use crate::worker::{FormTarget, GroupChoice, Stale, Submit, SubmitField, TotpEdit};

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
        Some(self.submit_in(group, original_fields))
    }

    /// As [`FormValues::submit`] for the automatic lock, which must make something of a form
    /// whatever its group is: a group that is not in the list is the first one (the worker
    /// decides where a draft goes).
    pub fn submit_for_lock(
        &self,
        groups: &[GroupChoice],
        original_fields: &[String],
    ) -> Option<Submit> {
        let group = groups.get(self.group).or_else(|| groups.first())?.id;
        Some(self.submit_in(group, original_fields))
    }

    fn submit_in(&self, group: GroupId, original_fields: &[String]) -> Submit {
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
        Submit {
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
        }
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
    /// What the strength line says about the stored password (level, words), which the form
    /// shows without having the password; it comes back when a password that was only fetched
    /// to be seen is hidden again.
    pub stored_strength: (i32, String),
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

/// Whether a click on the dice of `clicked` opens the generator there (a new panel, or one that
/// moves from another field) rather than closing the one that is there already.
pub fn dice_opens(open: bool, target: i32, clicked: i32) -> bool {
    !open || target != clicked
}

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

    /// What a control of the generator's panel does: 1 shorter, 2 longer, 3 lower case, 4 upper
    /// case, 5 digits, 6 symbols, 7 leave out look-alikes. Anything else (0, "another one")
    /// changes no setting.
    pub fn change(&mut self, what: i32) {
        match what {
            1 => self.length = self.stepped(-1),
            2 => self.length = self.stepped(1),
            3 => self.lowercase = !self.lowercase,
            4 => self.uppercase = !self.uppercase,
            5 => self.digits = !self.digits,
            6 => self.symbols = !self.symbols,
            7 => self.avoid_look_alikes = !self.avoid_look_alikes,
            _ => {}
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
    fn the_panel_s_change_codes_change_one_setting_each() {
        let start = GeneratorSettings::default();
        let after = |what| {
            let mut g = start.clone();
            g.change(what);
            g
        };
        assert_eq!(after(0), start);
        assert_eq!(after(8), start);
        assert_eq!(after(1).length, start.length - 1);
        assert_eq!(after(2).length, start.length + 1);
        assert_eq!(after(3).lowercase, !start.lowercase);
        assert_eq!(after(4).uppercase, !start.uppercase);
        assert_eq!(after(5).digits, !start.digits);
        assert_eq!(after(6).symbols, !start.symbols);
        assert_eq!(after(7).avoid_look_alikes, !start.avoid_look_alikes);
        for what in 3..=7 {
            let mut twice = after(what);
            twice.change(what);
            assert_eq!(twice, start);
        }
    }

    #[test]
    fn a_dice_closes_only_the_generator_that_is_at_its_own_field() {
        assert!(dice_opens(false, 0, 0));
        assert!(dice_opens(false, 2, 2));
        assert!(!dice_opens(true, 0, 0));
        assert!(!dice_opens(true, 2, 2));
        assert!(dice_opens(true, 0, 2));
        assert!(dice_opens(true, 2, 0));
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
            stored_strength: (0, String::new()),
        };
        assert!(state.entry().is_none());
    }
}
