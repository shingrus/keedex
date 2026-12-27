//! Against the throwaway databases in `samples/`, with a pasteboard in memory.

use std::path::Path;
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
        .unlock(ticket, sample(name), password.to_owned())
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
        session.unlock(ticket, sample(RICH), "not it".into()),
        Err(VaultError::WrongPassword)
    );
    assert_eq!(session.rows(String::new()), Err(VaultError::Locked));
    // The same ticket serves a second try: nothing was locked in between.
    session
        .unlock(ticket, sample(RICH), RICH_PASSWORD.into())
        .unwrap();
    assert!(!session.rows(String::new()).unwrap().is_empty());
}

#[test]
fn a_file_that_is_no_database_is_refused() {
    let (session, _) = session();
    let ticket = session.prepare_unlock();
    assert_eq!(
        session.unlock(ticket, b"not a database".to_vec(), "x".into()),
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
    let printed = format!("{details:?}");
    assert!(!printed.contains("current-password"));
    assert!(!printed.contains("JBSWY3DPEHPK3PXP"));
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
}

#[test]
fn without_a_pasteboard_a_copy_says_so() {
    let session = VaultSession::new();
    let ticket = session.prepare_unlock();
    session
        .unlock(ticket, sample(RICH), RICH_PASSWORD.into())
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
    assert_eq!(session.copy_code(id).err(), locked);
    assert!(session.state().vault.is_none());
    assert_eq!(pasteboard.last(), None);
}

#[test]
fn a_lock_during_an_unlock_wins() {
    let (session, _) = session();
    let ticket = session.prepare_unlock();
    session.lock();
    assert_eq!(
        session.unlock(ticket, sample(RICH), RICH_PASSWORD.into()),
        Err(VaultError::Locked)
    );
    assert_eq!(session.rows(String::new()), Err(VaultError::Locked));
}
