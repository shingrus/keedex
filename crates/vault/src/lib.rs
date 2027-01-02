//! The vault: an open database and everything that can be done with it.
//!
//! Shells (CLI, desktop, mobile) call into this crate and hold no logic of their own. No
//! `keepass` or `kdbx::db` type appears in the public API.

mod attachments;
pub use attachments::is_usable_attachment_name;
mod edit;
mod error;
pub mod generator;
mod groups;
mod history;
mod ids;
mod in_place;
mod kept;
mod leftovers;
mod merge;
mod model;
mod options;
mod read;
mod replacement;
mod reveal;
mod save;
mod search;
pub mod secret;
mod settings;
mod text;
pub mod totp;
mod urlmatch;
mod vault;
mod waiting;
mod weburl;

pub use edit::{
    Deletion, EntryChanges, ExpiryChange, NewEntry, NewField, TotpChange, is_reserved_field_name,
    is_usable_field_name,
};
pub use error::{Error, MoveError, NameKind, NameLocation, Result};
pub use generator::{
    GeneratorError, MAX_LENGTH as MAX_PASSWORD_LENGTH, PasswordPolicy, Strength, StrengthEstimate,
    entropy_bits, estimate_strength, generate_password,
};
pub use groups::{GroupChanges, GroupSetting, NewGroup};
pub use history::HistoryLimits;
pub use ids::{EntryId, GroupId};
pub use in_place::{has_interrupted_saves, settle_interrupted_save};
pub use kdbx::Credentials;
pub use kept::{KeptTyping, TypedFields, TypingToKeep};
pub use merge::MergeSummary;
pub use model::{
    AttachmentInfo, BUILT_IN_ICON_COUNT, EntrySummary, EntryView, FieldView, Filter, GroupNode,
    GroupTree, GroupView, HistoryInfo, HistoryRef, Icon, StandardField, TagCount, Times,
};
pub use options::{KdfLimit, KdfRequest, OpenOptions, kdf_request, kdf_request_of_file};
pub use reveal::FieldRef;
pub use save::{CredentialsSummary, OWN_FOLDER_NAME, PreparedSave, SaveOptions, SaveOutcome};
pub use secret::{Secret, SecretBytes};
pub use text::{TextInput, strip_unstorable};
pub use totp::{
    Algorithm as TotpAlgorithm, Encoding as TotpEncoding, TotpCode, TotpConfig, TotpError,
};
pub use urlmatch::{LoginMatch, LoginPassword, MatchKind, PageSite, page_site};
pub use vault::Vault;
pub use waiting::TakenIn;
pub use weburl::is_web_url;
