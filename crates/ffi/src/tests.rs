//! Against the throwaway databases in `samples/`, with a pasteboard in memory.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;

const RICH: &str = "keepassxc/xml-rich";
const RICH_PASSWORD: &str = "keedex-test";
const RICH_ENTRY: &str = "TOTP and custom fields";

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Vec<(String, Duration)>>>);

impl Pasteboard for Fake {
    fn put(&self, text: &str, lifetime: Duration) -> bool {
        self.0.lock().unwrap().push((text.to_owned(), lifetime));
        true
    }
}

impl Fake {
    fn last(&self) -> Option<(String, Duration)> {
        self.0.lock().unwrap().last().cloned()
    }
}

fn sample(name: &str) -> Vec<u8> {
    let samples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples");
    std::fs::read(samples.join(format!("{name}.kdbx"))).unwrap()
}

fn session() -> (VaultSession, Fake) {
    let pasteboard = Fake::default();
    let session = VaultSession::with_pasteboard(Box::new(pasteboard.clone()));
    (session, pasteboard)
}

fn open(name: &str, password: &str) -> (VaultSession, Fake) {
    let (session, pasteboard) = session();
    let ticket = session.prepare_unlock();
    session
        .unlock(ticket, sample(name), password.to_owned(), None)
        .unwrap();
    (session, pasteboard)
}

fn id_of(session: &VaultSession, title: &str) -> String {
    let rows = session.rows(String::new()).unwrap();
    rows.into_iter().find(|row| row.title == title).unwrap().id
}

#[test]
fn the_right_password_opens_and_a_wrong_one_does_not() {
    let (session, _) = session();
    let ticket = session.prepare_unlock();
    assert_eq!(
        session.unlock(ticket, sample(RICH), "not it".into(), None),
        Err(VaultError::WrongPassword)
    );
    assert_eq!(session.rows(String::new()).err(), Some(VaultError::Locked));
    // The same ticket serves a second try: nothing was locked in between.
    session
        .unlock(ticket, sample(RICH), RICH_PASSWORD.into(), None)
        .unwrap();
    assert!(!session.rows(String::new()).unwrap().is_empty());
}

#[test]
fn a_file_that_is_no_database_is_refused() {
    let (session, _) = session();
    let ticket = session.prepare_unlock();
    assert_eq!(
        session.unlock(ticket, b"not a database".to_vec(), "x".into(), None),
        Err(VaultError::NotADatabase)
    );
}

#[test]
fn an_empty_query_lists_everything_but_the_recycle_bin() {
    let (session, _) = open(RICH, RICH_PASSWORD);
    let direct = Vault::from_bytes(&sample(RICH), &Credentials::password(RICH_PASSWORD)).unwrap();
    let binned = direct.entries(Filter::InGroupDeep(direct.recycle_bin().unwrap()));
    assert!(!binned.is_empty(), "the sample has a binned entry");

    let rows = session.rows("  ".into()).unwrap();
    assert_eq!(
        rows.len(),
        usize::try_from(direct.count(&Filter::All)).unwrap()
    );
    for entry in binned {
        assert!(rows.iter().all(|row| row.id != entry.id.to_string()));
    }
}

#[test]
fn search_is_the_vaults() {
    let (session, _) = open(RICH, RICH_PASSWORD);
    let rows = session.rows("totp custom".into()).unwrap();
    assert!(rows.iter().any(|row| row.title == RICH_ENTRY));
    let row = rows.iter().find(|row| row.title == RICH_ENTRY).unwrap();
    assert_eq!(row.username, "tester");
    assert!(
        session
            .rows("no such thing anywhere".into())
            .unwrap()
            .is_empty()
    );
    // A password is never searched.
    assert!(session.rows("current-password".into()).unwrap().is_empty());
}

#[test]
fn the_entry_view_has_the_fields_and_no_password() {
    let (session, _) = open(RICH, RICH_PASSWORD);
    let details = session.entry(id_of(&session, RICH_ENTRY)).unwrap();
    assert_eq!(details.title, RICH_ENTRY);
    assert_eq!(details.username, "tester");
    assert!(!details.username_hidden);
    assert_eq!(details.url, "https://login.example.com");
    assert_eq!(
        details.web_url.as_deref(),
        Some("https://login.example.com")
    );
    // The sample protects its notes.
    assert!(details.notes_hidden && details.notes.is_empty());
    assert!(details.has_password && details.has_code);
    // Every field by name, so that a new one has to be looked at here.
    let EntryDetails {
        id,
        title,
        title_hidden: _,
        username,
        username_hidden: _,
        url,
        url_hidden: _,
        web_url,
        notes,
        notes_hidden: _,
        has_password: _,
        has_code: _,
    } = details;
    for text in [id, title, username, url, web_url.unwrap_or_default(), notes] {
        assert!(!text.contains("current-password"));
        assert!(!text.contains("JBSWY3DPEHPK3PXP"));
    }
}

#[test]
fn the_password_comes_only_when_asked_for() {
    let (session, _) = open(RICH, RICH_PASSWORD);
    let id = id_of(&session, RICH_ENTRY);
    assert_eq!(session.reveal_password(id).unwrap(), "current-password");
}

#[test]
fn a_one_time_code_and_its_seconds() {
    let (session, _) = open("keepassxc/kdbxrs-otp", "kdbxrs");
    let id = session.rows(String::new()).unwrap()[0].id.clone();
    assert!(session.entry(id.clone()).unwrap().has_code);
    let code = session.code(id).unwrap().unwrap();
    assert!(code.code.len() >= 5 && code.code.chars().all(|c| c.is_ascii_alphanumeric()));
    assert!(code.seconds_left >= 1);

    let (session, _) = open(RICH, RICH_PASSWORD);
    let id = id_of(&session, "Deep entry");
    assert!(!session.entry(id.clone()).unwrap().has_code);
    assert!(session.code(id.clone()).unwrap().is_none());
    assert_eq!(session.copy_code(id), Err(VaultError::NothingToCopy));
}

#[test]
fn copying_puts_the_value_on_the_pasteboard_for_30_seconds() {
    let (session, pasteboard) = open(RICH, RICH_PASSWORD);
    let id = id_of(&session, RICH_ENTRY);
    let half_minute = Duration::from_secs(30);

    assert_eq!(session.copy_username(id.clone()), Ok(30));
    assert_eq!(pasteboard.last(), Some(("tester".into(), half_minute)));
    assert_eq!(session.copy_password(id.clone()), Ok(30));
    assert_eq!(
        pasteboard.last(),
        Some(("current-password".into(), half_minute))
    );
    assert_eq!(session.copy_code(id.clone()), Ok(30));
    let (code, _) = pasteboard.last().unwrap();
    assert_eq!(code.len(), 6);
    assert_eq!(session.copy_url(id.clone()), Ok(30));
    assert_eq!(
        pasteboard.last(),
        Some(("https://login.example.com".into(), half_minute))
    );
    // The sample protects its notes: they are not shown, and can be copied.
    let direct = Vault::from_bytes(&sample(RICH), &Credentials::password(RICH_PASSWORD)).unwrap();
    let notes = direct
        .reveal(entry_id(&id).unwrap(), &FieldRef::Notes)
        .unwrap();
    assert_eq!(session.copy_notes(id), Ok(30));
    assert_eq!(
        pasteboard.last(),
        Some((notes.expose().to_owned(), half_minute))
    );
}

#[test]
fn an_empty_or_missing_address_and_notes_are_not_copied() {
    for empty in [false, true] {
        let (session, pasteboard, id) = built(|db| {
            let mut root = db.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected("Title", "Bare");
            if empty {
                entry.set_unprotected("URL", "");
                entry.set_protected("Notes", "");
            }
        });
        assert_eq!(session.copy_url(id.clone()), Err(VaultError::NothingToCopy));
        assert_eq!(session.copy_notes(id), Err(VaultError::NothingToCopy));
        assert_eq!(pasteboard.last(), None);
    }
}

#[test]
fn without_a_pasteboard_a_copy_says_so() {
    let session = VaultSession::new();
    let ticket = session.prepare_unlock();
    session
        .unlock(ticket, sample(RICH), RICH_PASSWORD.into(), None)
        .unwrap();
    let id = id_of(&session, RICH_ENTRY);
    // On the computer the tests run on there is none.
    #[cfg(not(target_os = "ios"))]
    assert_eq!(session.copy_password(id), Err(VaultError::Pasteboard));
}

#[test]
fn locking_drops_the_data() {
    let (session, pasteboard) = open(RICH, RICH_PASSWORD);
    let id = id_of(&session, RICH_ENTRY);
    session.lock();
    let locked = Some(VaultError::Locked);
    assert_eq!(session.rows(String::new()).err(), locked);
    assert_eq!(session.entry(id.clone()).err(), locked);
    assert_eq!(session.reveal_password(id.clone()).err(), locked);
    assert_eq!(session.code(id.clone()).err(), locked);
    assert_eq!(session.copy_username(id.clone()).err(), locked);
    assert_eq!(session.copy_password(id.clone()).err(), locked);
    assert_eq!(session.copy_code(id.clone()).err(), locked);
    assert_eq!(session.copy_url(id.clone()).err(), locked);
    assert_eq!(session.copy_notes(id).err(), locked);
    assert!(session.state().vault.is_none());
    assert_eq!(pasteboard.last(), None);
}

#[test]
fn a_lock_before_the_key_derivation_wins() {
    let (session, _) = session();
    let ticket = session.prepare_unlock();
    session.lock();
    assert_eq!(
        session.unlock(ticket, sample(RICH), RICH_PASSWORD.into(), None),
        Err(VaultError::Locked)
    );
    assert_eq!(session.rows(String::new()).err(), Some(VaultError::Locked));
}

#[test]
fn a_lock_after_the_key_derivation_wins() {
    let (session, _) = session();
    let ticket = session.prepare_unlock();
    let derived = Vault::from_bytes(&sample(RICH), &Credentials::password(RICH_PASSWORD)).unwrap();
    session.lock();
    assert_eq!(session.store(ticket, derived), Err(VaultError::Locked));
    assert!(session.state().vault.is_none());
}

/// A database made here, opened in a session, with the id of its one entry.
fn built(edit: impl FnOnce(&mut kdbx::Database)) -> (VaultSession, Fake, String) {
    let mut db = kdbx::new_database("Built");
    edit(&mut db);
    let bytes = kdbx::save(&db, &kdbx::Credentials::password("built-test")).unwrap();
    let (session, pasteboard) = session();
    let ticket = session.prepare_unlock();
    session
        .unlock(ticket, bytes, "built-test".into(), None)
        .unwrap();
    let id = session.rows(String::new()).unwrap()[0].id.clone();
    (session, pasteboard, id)
}

#[test]
fn a_protected_user_name_and_address_are_not_shown() {
    let (session, pasteboard, id) = built(|db| {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_protected("UserName", "hidden.user");
        entry.set_protected("URL", "https://hidden.example");
        entry.set_unprotected("Notes", "plain notes\nsecond line");
    });
    let details = session.entry(id.clone()).unwrap();
    assert!(details.username_hidden && details.username.is_empty());
    assert!(details.url_hidden && details.url.is_empty());
    assert_eq!(details.web_url, None);
    assert!(!details.notes_hidden);
    assert_eq!(details.notes, "plain notes\nsecond line");
    assert!(!details.has_password && !details.has_code);
    // It can still be copied.
    assert_eq!(session.copy_username(id.clone()), Ok(30));
    assert_eq!(pasteboard.last().unwrap().0, "hidden.user");
    assert_eq!(session.copy_url(id.clone()), Ok(30));
    assert_eq!(pasteboard.last().unwrap().0, "https://hidden.example");
    assert_eq!(session.copy_notes(id), Ok(30));
    assert_eq!(pasteboard.last().unwrap().0, "plain notes\nsecond line");
}

#[test]
fn a_protected_title_is_not_shown() {
    let (session, _, id) = built(|db| {
        db.root_mut()
            .add_entry()
            .set_protected("Title", "hidden title");
    });
    let details = session.entry(id.clone()).unwrap();
    assert!(details.title_hidden && details.title.is_empty());
    // The edit form can still have it.
    assert_eq!(
        session.reveal_field(id, EntryField::Title),
        Ok("hidden title".to_owned())
    );
}

#[test]
fn protected_notes_are_not_shown_and_can_be_copied() {
    let (session, pasteboard, id) = built(|db| {
        db.root_mut()
            .add_entry()
            .set_protected("Notes", "hidden notes");
    });
    let details = session.entry(id.clone()).unwrap();
    assert!(details.notes_hidden && details.notes.is_empty());
    assert_eq!(session.copy_notes(id), Ok(30));
    assert_eq!(pasteboard.last().unwrap().0, "hidden notes");
}

#[test]
fn an_address_that_is_not_a_web_address_is_not_opened() {
    let (session, _, id) = built(|db| {
        db.root_mut()
            .add_entry()
            .set_unprotected("URL", "ssh://host.example");
    });
    let details = session.entry(id).unwrap();
    assert_eq!(details.url, "ssh://host.example");
    assert_eq!(details.web_url, None);
}

#[test]
fn a_one_time_code_that_cannot_be_made_is_an_error() {
    let (session, pasteboard, id) = built(|db| {
        db.root_mut()
            .add_entry()
            .set_protected("otp", "otpauth://totp/x?secret=1");
    });
    assert!(session.entry(id.clone()).unwrap().has_code);
    assert_eq!(session.code(id.clone()).err(), Some(VaultError::NoCode));
    assert_eq!(session.copy_code(id), Err(VaultError::NoCode));
    assert_eq!(pasteboard.last(), None);
}

#[test]
fn a_poisoned_mutex_still_answers_and_locks() {
    let (session, _) = open(RICH, RICH_PASSWORD);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = session.state();
        panic!("while the state is held");
    }));
    assert!(panicked.is_err());
    assert!(session.state.is_poisoned());
    assert!(!session.rows(String::new()).unwrap().is_empty());
    session.lock();
    assert_eq!(session.rows(String::new()).err(), Some(VaultError::Locked));
}

/// Raw bytes, which the core hashes: what any file is as a key file.
const KEY_FILE: &[u8] = b"a throwaway key file";

/// A database made here that needs `credentials`, with one entry.
fn locked_with(credentials: &kdbx::Credentials) -> Vec<u8> {
    let mut db = kdbx::new_database("Keyed");
    db.root_mut().add_entry().set_unprotected("Title", "Inside");
    kdbx::save(&db, credentials).unwrap()
}

/// Unlock in a new session. The titles listed afterwards, or why it did not open.
fn titles(data: &[u8], password: &str, key_file: Option<&[u8]>) -> Result<Vec<String>, VaultError> {
    let (session, _) = session();
    let ticket = session.prepare_unlock();
    let opened = session.unlock(
        ticket,
        data.to_vec(),
        password.to_owned(),
        key_file.map(<[u8]>::to_vec),
    );
    if let Err(error) = opened {
        assert_eq!(session.rows(String::new()).err(), Some(VaultError::Locked));
        return Err(error);
    }
    let rows = session.rows(String::new()).unwrap();
    Ok(rows.into_iter().map(|row| row.title).collect())
}

#[test]
fn a_password_and_a_key_file_open_only_together() {
    let data =
        locked_with(&kdbx::Credentials::password("built-test").with_key_file(KEY_FILE.to_vec()));
    let inside = Ok(vec!["Inside".to_owned()]);
    let wrong = Err(VaultError::WrongPassword);
    assert_eq!(titles(&data, "built-test", Some(KEY_FILE)), inside);
    assert_eq!(titles(&data, "built-test", Some(b"another file")), wrong);
    assert_eq!(titles(&data, "built-test", None), wrong);
    assert_eq!(titles(&data, "not it", Some(KEY_FILE)), wrong);
    assert_eq!(titles(&data, "", Some(KEY_FILE)), wrong);
}

#[test]
fn a_key_file_alone_opens_with_an_empty_password() {
    let data = locked_with(&kdbx::Credentials::key_file(KEY_FILE.to_vec()));
    let wrong = Err(VaultError::WrongPassword);
    assert_eq!(
        titles(&data, "", Some(KEY_FILE)),
        Ok(vec!["Inside".to_owned()])
    );
    assert_eq!(titles(&data, "not it", Some(KEY_FILE)), wrong);
    assert_eq!(titles(&data, "", Some(b"another file")), wrong);
    assert_eq!(titles(&data, "", None), wrong);
}

#[test]
fn a_lock_wins_over_an_unlock_with_a_key_file() {
    let credentials = kdbx::Credentials::key_file(KEY_FILE.to_vec());
    let data = locked_with(&credentials);
    // Before the key derivation.
    let (session, _) = session();
    let ticket = session.prepare_unlock();
    session.lock();
    assert_eq!(
        session.unlock(ticket, data.clone(), String::new(), Some(KEY_FILE.to_vec())),
        Err(VaultError::Locked)
    );
    // After it.
    let ticket = session.prepare_unlock();
    let derived = Vault::from_bytes(&data, &Credentials::key_file(KEY_FILE.to_vec())).unwrap();
    session.lock();
    assert_eq!(session.store(ticket, derived), Err(VaultError::Locked));
    assert!(session.state().vault.is_none());
}

#[test]
fn a_damaged_or_empty_key_file_is_just_a_wrong_one() {
    let data = locked_with(&kdbx::Credentials::key_file(KEY_FILE.to_vec()));
    // The core refuses no bytes on unlock: what it cannot parse as a key file it hashes.
    for bytes in [&b"<KeyFile><Key><Data>"[..], b"<KeyFile></Meta>", b""] {
        assert_eq!(
            titles(&data, "", Some(bytes)),
            Err(VaultError::WrongPassword)
        );
    }
}

#[test]
fn a_key_file_the_vault_refuses_has_its_own_error() {
    let refused = vault::Error::KeyFile(std::io::ErrorKind::InvalidData.into());
    assert_eq!(VaultError::from(refused), VaultError::KeyFile);
}

// ---- editing -----------------------------------------------------------------------------------

/// A database with one entry in a file of its own, opened in a session.
struct Editing {
    folder: PathBuf,
    session: VaultSession,
    id: String,
}

impl Editing {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let folder = std::env::temp_dir().join(format!(
            "keedex-ffi-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&folder).unwrap();
        let mut db = kdbx::new_database("Edited");
        db.config.kdf_config = kdbx::KdfConfig::Aes { rounds: 10 };
        {
            let mut root = db.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected("Title", "Entry");
            entry.set_protected("Password", "secret");
        }
        let bytes = kdbx::save(&db, &kdbx::Credentials::password("edit-test")).unwrap();
        std::fs::write(folder.join("db.kdbx"), bytes).unwrap();
        let (session, _) = session();
        let mut editing = Self {
            folder,
            session,
            id: String::new(),
        };
        editing.unlock();
        editing.id = editing.session.rows(String::new()).unwrap()[0].id.clone();
        editing
    }

    fn path(&self) -> String {
        self.folder.join("db.kdbx").to_str().unwrap().to_owned()
    }

    fn safety(&self) -> String {
        self.folder.join("safety").to_str().unwrap().to_owned()
    }

    fn unlock(&self) {
        let data = settle_interrupted_save(self.path(), self.safety()).unwrap();
        let ticket = self.session.prepare_unlock();
        self.session
            .unlock(ticket, data, "edit-test".into(), None)
            .unwrap();
    }

    fn begin(&self, password: &str) -> Arc<PendingSave> {
        self.session
            .begin_save(self.id.clone(), password_edit(password))
            .unwrap()
    }

    fn run(&self, pending: &PendingSave) -> Result<SaveResult, VaultError> {
        pending.run(self.path(), self.safety())
    }

    fn file(&self) -> Vec<u8> {
        std::fs::read(self.path()).unwrap()
    }

    fn in_file(&self) -> String {
        let vault = Vault::from_bytes(&self.file(), &Credentials::password("edit-test")).unwrap();
        let secret = vault.reveal(entry_id(&self.id).unwrap(), &FieldRef::Password);
        secret.unwrap().expose().to_owned()
    }

    fn in_session(&self) -> Result<String, VaultError> {
        self.session.reveal_password(self.id.clone())
    }
}

impl Drop for Editing {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn password_edit(password: &str) -> EntryEdit {
    EntryEdit {
        title: None,
        username: None,
        password: Some(password.to_owned()),
        url: None,
        notes: None,
    }
}

#[test]
fn a_save_replaces_the_open_database() {
    let e = Editing::new();
    let pending = e.begin("changed");
    assert_eq!(e.in_session().unwrap(), "secret");
    assert_eq!(e.run(&pending), Ok(SaveResult::Saved));
    assert_eq!(e.in_session().unwrap(), "changed");
    assert_eq!(e.in_file(), "changed");
    assert!(!has_interrupted_saves(e.safety()));
    assert!(e.session.begin_finish(e.path(), e.safety()).is_none());
    // Once only.
    let before = e.file();
    assert_eq!(e.run(&pending), Err(VaultError::Other));
    assert_eq!(e.file(), before);
    // The fields of the form.
    for (field, value) in [
        (EntryField::Title, "Entry"),
        (EntryField::Username, ""),
        (EntryField::Password, "changed"),
        (EntryField::Url, ""),
        (EntryField::Notes, ""),
    ] {
        assert_eq!(e.session.reveal_field(e.id.clone(), field).unwrap(), value);
    }
}

#[test]
fn an_edit_that_changes_nothing_does_not_touch_the_file() {
    let e = Editing::new();
    let pending = e.begin("secret");
    // Not even looked at: there is none.
    std::fs::remove_file(e.path()).unwrap();
    assert_eq!(e.run(&pending), Ok(SaveResult::Unchanged));
}

#[test]
fn a_lock_during_a_save_wins() {
    let e = Editing::new();
    let pending = e.begin("changed");
    e.session.lock();
    assert_eq!(e.run(&pending), Ok(SaveResult::Saved));
    assert_eq!(e.in_session(), Err(VaultError::Locked));
    assert!(e.session.state().vault.is_none());
    assert_eq!(e.in_file(), "changed");

    // Also when the app was unlocked again meanwhile.
    e.unlock();
    let pending = e.begin("once more");
    e.session.lock();
    e.unlock();
    assert_eq!(e.run(&pending), Ok(SaveResult::Saved));
    assert_eq!(e.in_session().unwrap(), "changed");
    assert_eq!(e.in_file(), "once more");
}

#[test]
fn a_failed_save_then_a_second_one() {
    let e = Editing::new();
    let good = e.file();
    std::fs::write(e.path(), "damaged").unwrap();
    assert_eq!(e.run(&e.begin("changed")), Err(VaultError::Other));
    assert_eq!(e.file(), b"damaged");
    assert_eq!(e.in_session().unwrap(), "secret");
    std::fs::write(e.path(), good).unwrap();
    assert_eq!(e.run(&e.begin("changed")), Ok(SaveResult::Saved));
    assert_eq!(e.in_file(), "changed");
}

#[test]
fn a_cancelled_save_writes_nothing() {
    let e = Editing::new();
    let before = e.file();
    let pending = e.begin("changed");
    pending.cancel();
    assert_eq!(e.run(&pending), Err(VaultError::Other));
    assert_eq!(e.file(), before);
    assert_eq!(e.in_session().unwrap(), "secret");
    assert!(!has_interrupted_saves(e.safety()));
}

#[test]
fn typing_kept_over_a_lock_comes_back() {
    let e = Editing::new();
    let kept_in = e.folder.join("kept").to_str().unwrap().to_owned();
    let typing = e
        .session
        .keep_typing(e.id.clone(), password_edit("half typed"))
        .unwrap();
    e.session.lock();
    assert_eq!(
        e.session.kept_typing(kept_in.clone()).err(),
        Some(VaultError::Locked)
    );
    typing.write(kept_in.clone()).unwrap();
    e.unlock();
    let kept = e.session.kept_typing(kept_in.clone()).unwrap().unwrap();
    assert_eq!(kept.id, e.id);
    assert_eq!(kept.edit.password.as_deref(), Some("half typed"));
    assert!(kept.edit.title.is_none() && kept.edit.notes.is_none());
    e.session
        .discard_kept_typing(e.id.clone(), kept_in.clone())
        .unwrap();
    assert!(e.session.kept_typing(kept_in.clone()).unwrap().is_none());
    typing.write(kept_in.clone()).unwrap();
    typing.discard(kept_in.clone()).unwrap();
    assert!(e.session.kept_typing(kept_in).unwrap().is_none());
}

/// Delete the entry for good in the file, as another device would.
fn delete_elsewhere(e: &Editing) {
    let mut vault = Vault::from_bytes(&e.file(), &Credentials::password("edit-test")).unwrap();
    vault
        .delete_entry_permanently(entry_id(&e.id).unwrap())
        .unwrap();
    vault
        .save_in_place(None, Path::new(&e.path()), Path::new(&e.safety()), &|| {
            false
        })
        .unwrap();
}

#[test]
fn a_save_of_an_entry_deleted_elsewhere_says_not_found() {
    let e = Editing::new();
    delete_elsewhere(&e);
    let before = e.file();
    assert_eq!(e.run(&e.begin("changed")), Err(VaultError::NotFound));
    assert_eq!(e.file(), before);
    assert_eq!(e.in_session().unwrap(), "secret");
    assert_eq!(
        e.session
            .reveal_field(e.id.clone(), EntryField::Title)
            .unwrap(),
        "Entry"
    );
}

#[test]
fn typing_of_a_deleted_entry_is_found_and_then_removed() {
    let e = Editing::new();
    let kept_in = e.folder.join("kept").to_str().unwrap().to_owned();
    let typing = e
        .session
        .keep_typing(e.id.clone(), password_edit("half typed"))
        .unwrap();
    typing.write(kept_in.clone()).unwrap();
    e.session.lock();
    delete_elsewhere(&e);
    e.unlock();
    assert!(e.session.kept_typing(kept_in.clone()).unwrap().is_none());
    let found = e.session.typing_of_deleted(kept_in.clone()).unwrap();
    assert_eq!(found, std::slice::from_ref(&e.id));
    e.session
        .discard_kept_typing(e.id.clone(), kept_in.clone())
        .unwrap();
    assert!(
        e.session
            .typing_of_deleted(kept_in.clone())
            .unwrap()
            .is_empty()
    );
    e.session.lock();
    assert_eq!(
        e.session.typing_of_deleted(kept_in),
        Err(VaultError::Locked)
    );
}
