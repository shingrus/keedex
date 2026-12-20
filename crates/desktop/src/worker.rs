//! The worker: the thread that owns the open [`Vault`] and the commands that drive it.
//!
//! The UI thread never touches the vault. It sends [`Command`]s over a channel and receives
//! [`Event`]s through a sink closure (in the app that closure hops back to the UI thread with
//! `slint::invoke_from_event_loop`; in tests it is a plain channel). Everything slow (opening
//! with its key derivation, and later saving) therefore happens here, and the window stays
//! responsive.
//!
//! The split into [`Session`] (synchronous, owns the vault, no threads) and [`spawn`] (the thread
//! and the queue) keeps the logic testable without a window and without timing.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::{Duration, Instant};

use vault::{
    Credentials, EntryId, EntrySummary, EntryView, Error, Filter, GroupId, GroupNode, OpenOptions,
    Vault,
};
use zeroize::Zeroizing;

// The whole design rests on this: the vault is moved to the worker thread and stays there.
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<Vault>();
};

/// The largest key file that is read, in bytes. A real key file is a few hundred bytes; the limit
/// keeps a mistaken pick (a device, a huge file) from filling the memory.
const MAX_KEY_FILE: u64 = 16 * 1024 * 1024;

/// What the user typed to unlock a database.
pub struct UnlockRequest {
    /// Tells this attempt from the ones before it; echoed in the answer.
    pub id: u64,
    pub path: PathBuf,
    /// Wiped when dropped; moved into the credentials, which wipe it in turn.
    pub password: Zeroizing<String>,
    pub key_file: Option<PathBuf>,
    /// Set by the UI when the user gives up. Key derivation cannot be interrupted, so the worker
    /// finishes it, looks at this flag and drops the vault instead of announcing it.
    pub cancel: Arc<AtomicBool>,
}

pub enum Command {
    Unlock(UnlockRequest),
    /// Drop the vault, whatever it is.
    Lock,
    /// Drop the vault of attempt `id` only (an answer arrived that nobody wants any more).
    Discard(u64),
    /// Show the entries of a group and everything below it; `None` is all entries. Forgets the
    /// search query.
    ShowGroup(Option<GroupId>),
    /// Search the whole vault; an empty query shows the current group again.
    Search(String),
    /// Ask for what the detail pane shows; `None` clears it.
    Select(Option<EntryId>),
}

#[derive(Debug)]
pub enum Event {
    Unlocked(Unlocked),
    UnlockFailed {
        id: u64,
        failure: Failure,
    },
    List(Listing),
    Detail(Option<Detail>),
    /// The vault was dropped.
    Locked,
}

/// Why an unlock did not work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The password or key file was wrong (the UI clears the field and says so).
    pub wrong_credentials: bool,
    /// The vault's own message (or the shell's, for a key file it could not read).
    pub message: String,
}

#[derive(Debug)]
pub struct Unlocked {
    pub id: u64,
    pub file_name: String,
    pub groups: Vec<GroupLine>,
    /// Entries in the vault outside the recycle bin.
    pub total: usize,
    /// How long opening took (read, key derivation, decrypt).
    pub open_time: Duration,
}

/// One row of the group tree, flattened depth-first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupLine {
    pub id: GroupId,
    pub name: String,
    pub depth: u32,
    pub count: u32,
    pub is_recycle_bin: bool,
}

#[derive(Debug)]
pub struct Listing {
    pub entries: Vec<EntrySummary>,
    pub total: usize,
    /// How long the vault call took.
    pub took: Duration,
}

/// What the detail pane shows. No password and no protected value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detail {
    pub id: EntryId,
    pub title: String,
    pub username: String,
    pub url: String,
    pub notes: String,
}

impl From<EntryView> for Detail {
    fn from(view: EntryView) -> Self {
        Self {
            id: view.summary.id,
            title: view.summary.title,
            username: view.summary.username,
            url: view.summary.url,
            notes: view.notes,
        }
    }
}

/// The open vault and what is being shown of it. All logic of the worker is here.
#[derive(Default)]
pub struct Session {
    open: Option<Open>,
}

struct Open {
    id: u64,
    vault: Vault,
    group: Option<GroupId>,
    total: usize,
}

impl Session {
    #[cfg(test)]
    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    pub fn handle(&mut self, command: Command, emit: &mut dyn FnMut(Event)) {
        match command {
            Command::Unlock(request) => self.unlock(request, emit),
            Command::Lock => {
                // Dropping wipes the master password and the protected values.
                self.open = None;
                emit(Event::Locked);
            }
            Command::Discard(id) => {
                if self.open.as_ref().is_some_and(|open| open.id == id) {
                    self.open = None;
                }
            }
            Command::ShowGroup(group) => {
                if let Some(open) = &mut self.open {
                    open.group = group;
                    emit(Event::List(open.list()));
                }
            }
            Command::Search(query) => {
                if let Some(open) = &self.open {
                    emit(Event::List(open.search(&query)));
                }
            }
            Command::Select(id) => {
                let detail = id.and_then(|id| {
                    let open = self.open.as_ref()?;
                    open.vault.entry(id).ok().map(Detail::from)
                });
                emit(Event::Detail(detail));
            }
        }
    }

    fn unlock(&mut self, request: UnlockRequest, emit: &mut dyn FnMut(Event)) {
        // One vault at a time; a new attempt replaces whatever is open.
        self.open = None;
        let id = request.id;
        let started = Instant::now();
        let cancel = request.cancel.clone();
        match open_vault(request) {
            _ if cancel.load(Ordering::SeqCst) => {} // nobody is waiting; the vault drops here
            Ok(vault) => {
                let open_time = started.elapsed();
                let file_name = vault
                    .path()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let groups = group_lines(&vault.groups().root);
                let mut open = Open {
                    id,
                    vault,
                    group: None,
                    total: 0,
                };
                let listing = open.list();
                open.total = listing.entries.len();
                let listing = Listing {
                    total: open.total,
                    ..listing
                };
                emit(Event::Unlocked(Unlocked {
                    id,
                    file_name,
                    groups,
                    total: open.total,
                    open_time,
                }));
                emit(Event::List(listing));
                self.open = Some(open);
            }
            Err(failure) => emit(Event::UnlockFailed { id, failure }),
        }
    }
}

impl Open {
    fn list(&self) -> Listing {
        let started = Instant::now();
        let filter = self.group.map_or(Filter::All, Filter::InGroupDeep);
        let entries = self.vault.entries(filter);
        Listing {
            entries,
            total: self.total,
            took: started.elapsed(),
        }
    }

    fn search(&self, query: &str) -> Listing {
        if query.trim().is_empty() {
            return self.list();
        }
        let started = Instant::now();
        let entries = self.vault.search(query);
        Listing {
            entries,
            total: self.total,
            took: started.elapsed(),
        }
    }
}

fn open_vault(request: UnlockRequest) -> Result<Vault, Failure> {
    let UnlockRequest {
        path,
        mut password,
        key_file,
        ..
    } = request;
    // Moved, not copied: `password` is left empty and wiped on drop, the credentials wipe theirs.
    let mut credentials = Credentials::password(std::mem::take(&mut *password));
    if let Some(key_file) = key_file {
        let mut bytes = read_key_file(&key_file)?;
        credentials = credentials.with_key_file(std::mem::take(&mut *bytes));
    }
    Vault::open_with(&path, &credentials, &OpenOptions::default()).map_err(failure)
}

fn failure(error: Error) -> Failure {
    Failure {
        wrong_credentials: matches!(error, Error::WrongCredentials),
        message: error.to_string(),
    }
}

/// The bytes of a key file in a buffer that is wiped when dropped. Only a regular file of a sane
/// size is read, and the buffer is sized up front so reading does not leave an unwiped, grown-out
/// copy behind.
fn read_key_file(path: &std::path::Path) -> Result<Zeroizing<Vec<u8>>, Failure> {
    use std::io::Read;
    let fail = |message: String| Failure {
        wrong_credentials: false,
        message,
    };
    let cannot =
        |e: std::io::Error| fail(format!("cannot read the key file {}: {e}", path.display()));
    let metadata = std::fs::metadata(path).map_err(cannot)?;
    if !metadata.is_file() {
        return Err(fail(format!(
            "the key file {} is not a regular file",
            path.display()
        )));
    }
    if metadata.len() > MAX_KEY_FILE {
        return Err(fail(format!(
            "the key file {} is larger than {} MiB",
            path.display(),
            MAX_KEY_FILE >> 20
        )));
    }
    let capacity = usize::try_from(metadata.len())
        .unwrap_or(0)
        .saturating_add(1);
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    std::fs::File::open(path)
        .map_err(cannot)?
        .take(MAX_KEY_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(cannot)?;
    if bytes.len() as u64 > MAX_KEY_FILE {
        return Err(fail(format!(
            "the key file {} is larger than {} MiB",
            path.display(),
            MAX_KEY_FILE >> 20
        )));
    }
    Ok(bytes)
}

/// The group tree as rows, parents before children, each with its depth.
fn group_lines(root: &GroupNode) -> Vec<GroupLine> {
    fn walk(node: &GroupNode, depth: u32, out: &mut Vec<GroupLine>) {
        out.push(GroupLine {
            id: node.id,
            name: node.name.clone(),
            depth,
            count: node.total_count,
            is_recycle_bin: node.is_recycle_bin,
        });
        for child in &node.children {
            walk(child, depth + 1, out);
        }
    }
    let mut out = Vec::new();
    walk(root, 0, &mut out);
    out
}

/// The handle the UI keeps: send commands, never wait for them.
#[derive(Clone)]
pub struct Worker {
    tx: Sender<Command>,
}

impl Worker {
    pub fn send(&self, command: Command) {
        // The thread only ends when every sender is gone, so a failed send means the process is
        // shutting down.
        let _ = self.tx.send(command);
    }
}

/// Start the worker thread. `sink` is called on that thread for every event.
///
/// Commands that were queued up while the thread was busy are looked at together: of several
/// that ask for a list (typing "g", "gi", "git" while a slow call runs), only the last is run,
/// and of several detail requests only the last. Everything else runs in order.
pub fn spawn(sink: impl Fn(Event) + Send + 'static) -> Worker {
    let (tx, rx) = mpsc::channel::<Command>();
    thread::Builder::new()
        .name("vault-worker".into())
        .spawn(move || {
            let mut session = Session::default();
            while let Ok(first) = rx.recv() {
                let mut batch = vec![first];
                batch.extend(rx.try_iter());
                for command in coalesce(batch) {
                    session.handle(command, &mut |event| sink(event));
                }
            }
        })
        .expect("the worker thread starts");
    Worker { tx }
}

/// Drop the commands that a later one in the batch makes pointless.
fn coalesce(batch: Vec<Command>) -> Vec<Command> {
    #[derive(PartialEq)]
    enum Kind {
        List,
        Detail,
        Other,
    }
    fn kind(command: &Command) -> Kind {
        match command {
            Command::ShowGroup(_) | Command::Search(_) => Kind::List,
            Command::Select(_) => Kind::Detail,
            _ => Kind::Other,
        }
    }
    // A command that changes who has the vault ends the stretch a later list could replace.
    let mut keep = vec![true; batch.len()];
    let mut seen_list = false;
    let mut seen_detail = false;
    for (index, command) in batch.iter().enumerate().rev() {
        match kind(command) {
            Kind::List => {
                keep[index] = !seen_list;
                seen_list = true;
            }
            Kind::Detail => {
                keep[index] = !seen_detail;
                seen_detail = true;
            }
            Kind::Other => {
                seen_list = false;
                seen_detail = false;
            }
        }
    }
    batch
        .into_iter()
        .zip(keep)
        .filter_map(|(command, keep)| keep.then_some(command))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use vault::{NewEntry, NewGroup};

    const PASSWORD: &str = "correct horse";

    /// A small database on disk: two groups, five entries, one with notes and a password.
    fn database(dir: &std::path::Path) -> (PathBuf, Vec<GroupId>) {
        let creds = Credentials::password(PASSWORD);
        let mut vault = Vault::create(&creds, "Test").unwrap();
        let root = vault.groups().root.id;
        let work = vault.add_group(root, NewGroup::new("Work")).unwrap();
        let deep = vault.add_group(work, NewGroup::new("Deep")).unwrap();
        for (group, title, user, url) in [
            (root, "Bank", "ann", "https://bank.example"),
            (work, "Git server", "ann@work", "https://git.example"),
            (work, "Wiki", "ann", "https://wiki.example"),
            (deep, "Vault of secrets", "root", "https://deep.example"),
            (deep, "Mail", "ann@work", "https://mail.example"),
        ] {
            let mut new = NewEntry::new(title)
                .with_user_name(user)
                .with_url(url)
                .with_password("hunter2-very-secret");
            if title == "Wiki" {
                new = new.with_notes("line one\nline two");
            }
            vault.add_entry(group, new).unwrap();
        }
        let path = dir.join("test.kdbx");
        vault.save_as(&path).unwrap();
        (path, vec![root, work, deep])
    }

    /// A scratch directory that is removed when it goes out of scope.
    struct TempDir(PathBuf);

    impl std::ops::Deref for TempDir {
        type Target = std::path::Path;
        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(name: &str) -> TempDir {
        let dir =
            std::env::temp_dir().join(format!("keedex-desktop-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn request(path: &std::path::Path, password: &str) -> UnlockRequest {
        UnlockRequest {
            id: 1,
            path: path.to_path_buf(),
            password: Zeroizing::new(password.to_string()),
            key_file: None,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    fn run(session: &mut Session, command: Command) -> Vec<Event> {
        let mut events = Vec::new();
        session.handle(command, &mut |event| events.push(event));
        events
    }

    #[test]
    fn unlocking_reports_the_tree_the_count_and_all_entries() {
        let dir = temp_dir("unlock");
        let (path, _) = database(&dir);
        let mut session = Session::default();
        let events = run(&mut session, Command::Unlock(request(&path, PASSWORD)));
        assert!(session.is_open());
        let [Event::Unlocked(unlocked), Event::List(listing)] = &events[..] else {
            panic!("expected Unlocked then List, got {events:?}");
        };
        assert_eq!(unlocked.file_name, "test.kdbx");
        assert_eq!(unlocked.total, 5);
        assert_eq!(listing.entries.len(), 5);
        let names: Vec<_> = unlocked
            .groups
            .iter()
            .map(|g| (g.name.as_str(), g.depth, g.count))
            .collect();
        assert_eq!(names, [("Test", 0, 5), ("Work", 1, 4), ("Deep", 2, 2)]);
    }

    #[test]
    fn a_wrong_password_is_reported_and_leaves_nothing_open() {
        let dir = temp_dir("wrong");
        let (path, _) = database(&dir);
        let mut session = Session::default();
        let events = run(&mut session, Command::Unlock(request(&path, "nope")));
        let [Event::UnlockFailed { id: 1, failure }] = &events[..] else {
            panic!("expected one failure, got {events:?}");
        };
        assert!(failure.wrong_credentials);
        assert_eq!(failure.message, "wrong password or key file");
        assert!(!session.is_open());
    }

    #[test]
    fn other_errors_carry_the_vaults_message() {
        let dir = temp_dir("missing");
        let mut session = Session::default();
        let events = run(
            &mut session,
            Command::Unlock(request(&dir.join("absent.kdbx"), PASSWORD)),
        );
        let [Event::UnlockFailed { failure, .. }] = &events[..] else {
            panic!("expected one failure, got {events:?}");
        };
        assert!(!failure.wrong_credentials);
        assert!(
            failure.message.contains("absent.kdbx"),
            "{}",
            failure.message
        );

        let damaged = dir.join("damaged.kdbx");
        std::fs::write(&damaged, b"this is not a database").unwrap();
        let events = run(&mut session, Command::Unlock(request(&damaged, PASSWORD)));
        let [Event::UnlockFailed { failure, .. }] = &events[..] else {
            panic!("expected one failure, got {events:?}");
        };
        assert!(!failure.wrong_credentials);
        assert!(
            failure.message.starts_with("not a readable KDBX"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn a_missing_key_file_is_reported_before_the_vault_is_touched() {
        let dir = temp_dir("keyfile");
        let (path, _) = database(&dir);
        let mut session = Session::default();
        let mut req = request(&path, PASSWORD);
        req.key_file = Some(dir.join("no.key"));
        let events = run(&mut session, Command::Unlock(req));
        let [Event::UnlockFailed { failure, .. }] = &events[..] else {
            panic!("expected one failure, got {events:?}");
        };
        assert!(!failure.wrong_credentials);
        assert!(failure.message.contains("no.key"), "{}", failure.message);
    }

    #[test]
    fn a_cancelled_unlock_announces_nothing_and_keeps_nothing() {
        let dir = temp_dir("cancel");
        let (path, _) = database(&dir);
        let mut session = Session::default();
        let req = request(&path, PASSWORD);
        req.cancel.store(true, Ordering::SeqCst);
        assert!(run(&mut session, Command::Unlock(req)).is_empty());
        assert!(!session.is_open());
    }

    #[test]
    fn discard_drops_only_the_named_attempt() {
        let dir = temp_dir("discard");
        let (path, _) = database(&dir);
        let mut session = Session::default();
        run(&mut session, Command::Unlock(request(&path, PASSWORD)));
        run(&mut session, Command::Discard(2));
        assert!(session.is_open());
        run(&mut session, Command::Discard(1));
        assert!(!session.is_open());
    }

    #[test]
    fn groups_filter_deeply_and_search_covers_the_whole_vault() {
        let dir = temp_dir("lists");
        let (path, groups) = database(&dir);
        let mut session = Session::default();
        run(&mut session, Command::Unlock(request(&path, PASSWORD)));

        let list = |events: Vec<Event>| match events.into_iter().next() {
            Some(Event::List(listing)) => listing,
            other => panic!("expected a list, got {other:?}"),
        };
        let work = list(run(&mut session, Command::ShowGroup(Some(groups[1]))));
        assert_eq!(work.entries.len(), 4);
        assert_eq!(work.total, 5);
        let deep = list(run(&mut session, Command::ShowGroup(Some(groups[2]))));
        assert_eq!(deep.entries.len(), 2);

        // A query searches everything, whatever group is chosen; titles first.
        let hits = list(run(&mut session, Command::Search("ann@work".into())));
        let titles: Vec<_> = hits.entries.iter().map(|e| e.title.as_str()).collect();
        assert_eq!(titles, ["Git server", "Mail"]);
        // Clearing the query shows the chosen group again.
        let back = list(run(&mut session, Command::Search("  ".into())));
        assert_eq!(back.entries.len(), 2);
        // Showing all entries forgets the group.
        let all = list(run(&mut session, Command::ShowGroup(None)));
        assert_eq!(all.entries.len(), 5);
    }

    #[test]
    fn the_detail_has_notes_but_never_the_password() {
        let dir = temp_dir("detail");
        let (path, _) = database(&dir);
        let mut session = Session::default();
        let events = run(&mut session, Command::Unlock(request(&path, PASSWORD)));
        let Event::List(listing) = &events[1] else {
            panic!("no list");
        };
        let wiki = listing.entries.iter().find(|e| e.title == "Wiki").unwrap();
        let events = run(&mut session, Command::Select(Some(wiki.id)));
        let [Event::Detail(Some(detail))] = &events[..] else {
            panic!("expected a detail, got {events:?}");
        };
        assert_eq!(detail.notes, "line one\nline two");
        assert_eq!(detail.username, "ann");
        assert!(!format!("{detail:?}").contains("hunter2"));
        let events = run(&mut session, Command::Select(None));
        assert!(matches!(&events[..], [Event::Detail(None)]));
    }

    #[test]
    fn locking_drops_the_vault_and_later_commands_do_nothing() {
        let dir = temp_dir("lock");
        let (path, _) = database(&dir);
        let mut session = Session::default();
        run(&mut session, Command::Unlock(request(&path, PASSWORD)));
        assert!(matches!(
            &run(&mut session, Command::Lock)[..],
            [Event::Locked]
        ));
        assert!(!session.is_open());
        assert!(run(&mut session, Command::Search("bank".into())).is_empty());
        assert!(run(&mut session, Command::ShowGroup(None)).is_empty());
    }

    #[test]
    fn queued_lists_collapse_to_the_last_but_a_lock_in_between_is_kept() {
        let batch = vec![
            Command::Search("g".into()),
            Command::Search("gi".into()),
            Command::Select(None),
            Command::Search("git".into()),
            Command::Lock,
            Command::Search("x".into()),
            Command::Search("xy".into()),
        ];
        let kept: Vec<String> = coalesce(batch)
            .into_iter()
            .map(|c| match c {
                Command::Search(q) => format!("search {q}"),
                Command::Select(_) => "select".into(),
                Command::Lock => "lock".into(),
                _ => "other".into(),
            })
            .collect();
        assert_eq!(kept, ["select", "search git", "lock", "search xy"]);
    }

    #[test]
    fn the_thread_answers_through_the_sink_and_stays_free_while_busy() {
        let dir = temp_dir("thread");
        let (path, _) = database(&dir);
        let (tx, rx) = channel();
        let worker = spawn(move |event| {
            let _ = tx.send(event);
        });
        let started = Instant::now();
        worker.send(Command::Unlock(request(&path, PASSWORD)));
        // `send` returned at once; the key derivation runs on the other thread.
        assert!(started.elapsed() < Duration::from_millis(100));
        let first = rx.recv_timeout(Duration::from_secs(60)).unwrap();
        assert!(matches!(first, Event::Unlocked(_)));
        assert!(matches!(rx.recv().unwrap(), Event::List(_)));
        worker.send(Command::Lock);
        assert!(matches!(rx.recv().unwrap(), Event::Locked));
    }
}
