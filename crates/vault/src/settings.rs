//! Database settings that editing needs: its name and default user name. (The recycle bin and
//! history settings are with the operations they govern, in `groups.rs` and `history.rs`.)

use crate::edit::now;
use crate::error::Result;
use crate::text::{TextInput, check_text};
use crate::vault::Vault;

impl Vault {
    /// The database's name (what the file's metadata calls it; empty when it has none). This is
    /// not the name of the root group.
    pub fn database_name(&self) -> String {
        self.db().meta.database_name.clone().unwrap_or_default()
    }

    /// Rename the database (its metadata name; the root group keeps its own name) and record the
    /// time. Returns `false`, touching nothing, when it already has this name.
    ///
    /// Errors, with nothing changed: [`Error::InvalidText`] when the name holds a character a
    /// file cannot store.
    ///
    /// [`Error::InvalidText`]: crate::Error::InvalidText
    pub fn rename_database(&mut self, name: &str) -> Result<bool> {
        check_text(name, TextInput::DatabaseName)?;
        if self.database_name() == name {
            return Ok(false);
        }
        let when = now();
        let meta = &mut self.db_mut().meta;
        meta.database_name = Some(name.to_owned());
        meta.database_name_changed = Some(when);
        Ok(true)
    }

    /// The user name that new entries are meant to start with (empty when there is none).
    pub fn default_user_name(&self) -> String {
        self.db().meta.default_username.clone().unwrap_or_default()
    }

    /// Set the default user name and record the time. Returns `false`, touching nothing, when it
    /// already is this.
    ///
    /// Errors, with nothing changed: [`Error::InvalidText`] when the name holds a character a
    /// file cannot store.
    ///
    /// [`Error::InvalidText`]: crate::Error::InvalidText
    pub fn set_default_user_name(&mut self, user_name: &str) -> Result<bool> {
        check_text(user_name, TextInput::DefaultUserName)?;
        if self.default_user_name() == user_name {
            return Ok(false);
        }
        let when = now();
        let meta = &mut self.db_mut().meta;
        meta.default_username = Some(user_name.to_owned());
        meta.default_username_changed = Some(when);
        Ok(true)
    }
}
