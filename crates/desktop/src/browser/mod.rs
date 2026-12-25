//! Browser integration: the app's end of `keedex_browser_proto`. A browser extension asks,
//! through the helper program `keedex-browser-host`, for the logins of the page it is on.
//!
//! # Who gets what
//!
//! * **What these checks stop.** Other users of the computer (the socket is in the app's own
//!   folder, the folder 0700, the socket 0600, and only processes of the same user id are
//!   served), web pages, other extensions, and a silent first connection by a program that has
//!   not tampered with the settings file.
//! * **What they do not stop: a program that runs as the same user.** It can open the socket and
//!   say what the helper says; it can write a pairing line into `settings.txt` itself (pairings
//!   are plain lines), and so connect without any question; or it can stand between the helper
//!   and the app and learn the browser's key. Such a program can also read the browser's profile
//!   and the screen.
//! * **The hello.** A connection must name this protocol and the one extension. The origin in it
//!   is the helper's word, and so the word of whoever connected: it keeps out mistakes, not a
//!   program that lies. What holds another extension back is the browser, which starts the helper
//!   only for the extension that the manifest names (see `manifest`).
//! * **Pairing.** Everything but the status and the question needs a key that the person allowed
//!   ("Connect … to Keedex?"). The browser's name in that question is only what the asker calls
//!   itself. Only the key's hash is stored, in the settings file and never in the database. One
//!   question at a time.
//! * **The pause after a question.** A question that was shown and did not end in "Connect" (a
//!   no, the asker gone, the question dropped by a lock or another screen) starts a pause in
//!   which `pair` is answered "unavailable" with nothing shown and the window not brought
//!   forward. It grows with each such ending in a row: 10 seconds, 1 minute, then 10 minutes
//!   each time. A "Connect", or switching the integration off and on, starts over. A question
//!   that could not be shown at all (the app was busy with another question or sheet) brought
//!   nothing forward and is often the person's own first try: it gets the first, 10 second step
//!   only and is not counted.
//! * **What is given.** Nothing about entries while no database is open. Titles and user names
//!   only of the entries that match the page; one password at a time, and only of an entry that
//!   matches the page it is asked for (the vault checks again). The page's address is the
//!   asker's word: the app cannot verify which tab is open, so a paired asker can name any
//!   site's address. The match ties an entry to an address, not to what is on a screen.
//! * **The automatic lock.** Nothing a browser asks counts as activity.
//! * **A hidden database.** While the window does not show the open database (it is locked, a
//!   lock or quit is on its way, an automatic lock waits or could not drop the vault) browsers
//!   are answered as if it were locked, though the worker may still hold it: see
//!   [`Visibility::set_hidden`]. A new service starts hidden.
//!
//! # Use
//!
//! The app owns one [`BrowserService`] on the UI thread and gives it a [`Ui`] to ask through.

pub mod manifest;
pub mod pairing;
#[cfg(unix)]
mod server;
#[cfg(unix)]
mod socket;

#[cfg(test)]
mod scratch;
#[cfg(all(test, unix))]
mod tests;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::settings::{self, BrowserSettings};
use crate::worker::BrowserHandle;
use manifest::BrowserDir;
use pairing::{Paired, PairingStore};

/// How often a waiting call looks whether it should give up.
#[cfg(unix)]
const LOOK: Duration = Duration::from_millis(50);
/// How often a waiting `unlock` asks the worker again.
#[cfg(unix)]
const ASK_AGAIN: Duration = Duration::from_secs(1);

/// The listener's limits and times (the protocol's; tests make them short).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_connections: usize,
    pub hello_timeout: Duration,
    pub idle_timeout: Duration,
    pub write_timeout: Duration,
    pub unlock_timeout: Duration,
    /// How long nothing is asked after a question that did not end in "Connect": the first,
    /// the second, and every later such ending in a row.
    pub pair_pauses: [Duration; 3],
    /// The only user id that is served; `None` is this process's own.
    pub uid: Option<u32>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 8,
            hello_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(120),
            write_timeout: Duration::from_secs(10),
            unlock_timeout: Duration::from_secs(5 * 60),
            pair_pauses: [10, 60, 10 * 60].map(Duration::from_secs),
            uid: None,
        }
    }
}

/// Where things are.
#[derive(Debug, Clone)]
pub struct Paths {
    /// The app's settings folder; `None`: there is none, and nothing can be switched on.
    pub config_dir: Option<PathBuf>,
    pub browsers: Vec<BrowserDir>,
    /// The helper program; `None` if it is not there.
    pub helper: Option<PathBuf>,
}

impl Paths {
    /// The real ones. A build for tests knows no browser, so that it never writes into one.
    fn real(config_dir: Option<PathBuf>) -> Self {
        let browsers = if cfg!(any(test, feature = "selftest")) {
            Vec::new()
        } else {
            dirs::config_dir().map_or_else(Vec::new, |dir| manifest::known_browsers(&dir))
        };
        Self {
            config_dir,
            browsers,
            helper: manifest::helper_path(),
        }
    }
}

/// What the integration needs of the window. Called on listener threads: an implementation hops
/// to the UI thread (`slint::invoke_from_event_loop`) and returns without waiting for it.
pub trait Ui: Send + Sync + 'static {
    /// Show "Connect `name` to Keedex?" and bring the window forward. `answer` is used at most
    /// once; dropping it unanswered means "unavailable" (another sheet is up, the database was
    /// locked). `false` if it cannot even be passed on.
    fn ask_pair(&self, name: String, answer: PairAnswer) -> bool;
    /// Take the question down: the asking browser went away, or the integration stopped.
    fn withdraw_pair(&self);
    /// Bring the window forward (a browser asks for the database to be unlocked).
    fn bring_forward(&self);
    /// The list of paired browsers changed.
    fn paired_changed(&self);
}

/// How the window ended a question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answered {
    Connect,
    Refuse,
    /// The question was never put on the screen.
    NotShown,
}

/// The person's answer to one pairing question.
pub struct PairAnswer(mpsc::Sender<Answered>);

impl std::fmt::Debug for PairAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairAnswer")
    }
}

impl PairAnswer {
    /// `true` for "Connect". (An answer to a question that was withdrawn goes nowhere.)
    pub fn answer(self, connect: bool) {
        let _ = self.0.send(if connect {
            Answered::Connect
        } else {
            Answered::Refuse
        });
    }

    /// This is no moment to ask: nothing was shown. (Dropping the answer says that a question
    /// that was shown went away.)
    pub fn not_shown(self) {
        let _ = self.0.send(Answered::NotShown);
    }
}

/// Why the integration could not be switched on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnableError {
    /// `keedex-browser-host` is not beside the app.
    HelperMissing,
    /// There is no folder for the settings.
    NoFolder,
    /// Another Keedex is listening.
    InUse,
    /// The socket could not be made.
    Socket,
    /// The app runs from a disk image or a translocated copy: the path would not last.
    Temporary,
    /// Not on this system yet (never made where there is a listener).
    #[cfg_attr(unix, allow(dead_code))]
    Unsupported,
}

/// What could not be done while switching on or off (the rest was).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Browsers whose manifest could not be written or deleted.
    pub failed_browsers: Vec<&'static str>,
    /// The setting could not be written to the settings file.
    pub not_saved: bool,
}

#[derive(Default)]
struct Question {
    open: bool,
    paused_until: Option<Instant>,
    /// Questions in a row that were shown and did not end in "Connect".
    endings: usize,
    /// Goes up when the integration is switched off: an older question then counts no more.
    switched: u64,
}

impl Question {
    fn paused(&self, now: Instant) -> bool {
        self.paused_until.is_some_and(|until| now < until)
    }

    /// A question that was shown ended without "Connect".
    fn ended(&mut self, pauses: &[Duration; 3], now: Instant) {
        let step = self.endings.min(pauses.len() - 1);
        self.endings = self.endings.saturating_add(1);
        self.paused_until = Some(now + pauses[step]);
    }

    /// A question could not be shown.
    fn not_shown(&mut self, pauses: &[Duration; 3], now: Instant) {
        self.paused_until = self.paused_until.max(Some(now + pauses[0]));
    }

    fn connected(&mut self) {
        (self.paused_until, self.endings) = (None, 0);
    }

    fn switched_off(&mut self) {
        self.connected();
        self.switched += 1;
    }
}

/// Whether the window shows no open database, and how many have been opened: shared by the
/// service, its listener threads and the app, which keeps its own handle so that hiding never
/// depends on the service being free to borrow.
#[derive(Clone)]
pub struct Visibility(Arc<VisibilityState>);

struct VisibilityState {
    hidden: AtomicBool,
    opened: Mutex<u64>,
    opened_changed: Condvar,
}

impl Visibility {
    /// Hidden, as everything starts.
    fn new() -> Self {
        Self(Arc::new(VisibilityState {
            hidden: AtomicBool::new(true),
            opened: Mutex::default(),
            opened_changed: Condvar::new(),
        }))
    }

    /// While hidden, browsers are answered as if the database were locked (and an `unlock`
    /// waits), whatever the worker holds. Returns whether this changed anything. After
    /// un-hiding an open database the app calls [`Visibility::vault_opened`].
    pub fn set_hidden(&self, hidden: bool) -> bool {
        self.0.hidden.swap(hidden, Ordering::SeqCst) != hidden
    }

    /// A database has been opened (and is shown): browsers that wait for that are told.
    pub fn vault_opened(&self) {
        *lock(&self.0.opened) += 1;
        self.0.opened_changed.notify_all();
    }
}

/// What the listener threads share with the service.
struct Inner {
    store: PairingStore,
    worker: BrowserHandle,
    ui: Arc<dyn Ui>,
    config_dir: Option<PathBuf>,
    pair_pauses: [Duration; 3],
    question: Mutex<Question>,
    visibility: Visibility,
    /// Held from a change of the pairings until the list is in the file.
    saving: Mutex<()>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Inner {
    /// Change the pairings and write them. One at a time, so that an older list is never
    /// written over a newer one.
    fn change_paired(&self, change: impl FnOnce(&PairingStore)) -> std::io::Result<()> {
        let _saving = lock(&self.saving);
        change(&self.store);
        match &self.config_dir {
            Some(dir) => settings::save_browser_paired(dir, &self.store.list()),
            None => Err(std::io::ErrorKind::NotFound.into()),
        }
    }
}

/// The integration, as the app holds it. All its methods are for the UI thread and return
/// quickly. Dropping it stops the listener.
pub struct BrowserService {
    inner: Arc<Inner>,
    paths: Paths,
    #[cfg_attr(not(unix), allow(dead_code))]
    limits: Limits,
    enabled: bool,
    #[cfg(unix)]
    server: Option<server::Server>,
}

impl BrowserService {
    /// Read the setting and the pairings. Nothing is started: see [`BrowserService::enable`].
    pub fn new(config_dir: Option<PathBuf>, worker: BrowserHandle, ui: Arc<dyn Ui>) -> Self {
        Self::with_paths(Paths::real(config_dir), worker, ui, Limits::default())
    }

    pub fn with_paths(
        paths: Paths,
        worker: BrowserHandle,
        ui: Arc<dyn Ui>,
        limits: Limits,
    ) -> Self {
        let read = paths
            .config_dir
            .as_deref()
            .map(BrowserSettings::load)
            .unwrap_or_default();
        Self {
            inner: Arc::new(Inner {
                store: PairingStore::new(read.paired),
                worker,
                ui,
                config_dir: paths.config_dir.clone(),
                pair_pauses: limits.pair_pauses,
                question: Mutex::default(),
                visibility: Visibility::new(),
                saving: Mutex::default(),
            }),
            paths,
            limits,
            enabled: read.enabled,
            #[cfg(unix)]
            server: None,
        }
    }

    /// The setting: whether the person has the integration switched on. The app calls
    /// [`BrowserService::enable`] at its start when this is so.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Whether browsers are being listened for right now.
    pub fn listening(&self) -> bool {
        #[cfg(unix)]
        return self.server.is_some();
        #[cfg(not(unix))]
        false
    }

    /// Switch on: listen, write the manifests of the browsers that are there, keep the setting.
    /// On an error nothing was changed. Calling it again writes the manifests again.
    #[cfg(unix)]
    pub fn enable(&mut self) -> Result<Report, EnableError> {
        let Some(dir) = self.paths.config_dir.clone() else {
            return Err(EnableError::NoFolder);
        };
        let Some(helper) = self.paths.helper.clone() else {
            return Err(EnableError::HelperMissing);
        };
        if manifest::is_temporary(&helper) {
            return Err(EnableError::Temporary);
        }
        if self.server.is_none() {
            let failed = |e: std::io::Error| match e.kind() {
                std::io::ErrorKind::AddrInUse => EnableError::InUse,
                _ => EnableError::Socket,
            };
            let listener = socket::bind(&socket::socket_path(&dir)).map_err(failed)?;
            let server =
                server::Server::start(listener, self.inner.clone(), self.limits).map_err(failed)?;
            self.server = Some(server);
        }
        let failed_browsers = manifest::install(&self.paths.browsers, &helper)
            .into_iter()
            .filter_map(|(name, done)| done.is_err().then_some(name))
            .collect();
        self.enabled = true;
        Ok(Report {
            failed_browsers,
            not_saved: settings::save_browser_enabled(&dir, true).is_err(),
        })
    }

    #[cfg(not(unix))]
    pub fn enable(&mut self) -> Result<Report, EnableError> {
        Err(EnableError::Unsupported)
    }

    /// Switch off: close everything, delete the manifests, keep the setting. The pairings stay.
    pub fn disable(&mut self) -> Report {
        self.shutdown();
        lock(&self.inner.question).switched_off();
        self.enabled = false;
        let failed_browsers = manifest::remove(&self.paths.browsers);
        let not_saved = self
            .paths
            .config_dir
            .as_deref()
            .is_some_and(|dir| settings::save_browser_enabled(dir, false).is_err());
        Report {
            failed_browsers,
            not_saved,
        }
    }

    /// The paired browsers, for the settings screen.
    pub fn paired(&self) -> Vec<Paired> {
        self.inner.store.list()
    }

    /// Forget a browser, at once (an open connection of its is refused from its next request),
    /// and write the list. On an error it is forgotten for this run, but the file still has it.
    pub fn disconnect(&mut self, hash: &str) -> std::io::Result<()> {
        self.inner.change_paired(|store| store.remove(hash))
    }

    /// The handle that says whether the database is on the screen. A new service is hidden.
    pub fn visibility(&self) -> Visibility {
        self.inner.visibility.clone()
    }

    /// Quit: stop listening and close the connections. The manifests and the setting stay.
    pub fn shutdown(&mut self) {
        #[cfg(unix)]
        if let Some(server) = self.server.take() {
            server.stop();
        }
    }
}

#[cfg(unix)]
mod backend {
    use std::sync::mpsc::RecvTimeoutError;

    use keedex_browser_proto::{Key, Kind, Match, PairResult, Secret};
    use vault::MatchKind;
    use zeroize::Zeroizing;

    use super::server::{Backend, LoginAnswer, Logins, StopSignal, VaultState};
    use super::*;
    use crate::worker::BrowserLoginAnswer;

    fn kind_of(kind: MatchKind) -> Kind {
        match kind {
            MatchKind::ExactHost => Kind::Exact,
            // And whatever is added later: the careful one of the two, which the
            // extension asks about before it fills.
            _ => Kind::Site,
        }
    }

    /// The one open question, given up however the asking ends.
    struct Asking<'a>(&'a Inner);

    impl Drop for Asking<'_> {
        fn drop(&mut self) {
            lock(&self.0.question).open = false;
        }
    }

    impl Inner {
        fn hidden(&self) -> bool {
            self.visibility.0.hidden.load(Ordering::SeqCst)
        }
    }

    impl Backend for Inner {
        fn is_paired(&self, key: &Key) -> bool {
            self.store.is_paired(key)
        }

        fn state(&self) -> VaultState {
            if !self.hidden() && self.worker.is_open() {
                VaultState::Open
            } else {
                VaultState::Locked
            }
        }

        fn logins(&self, url: &str) -> Option<Logins> {
            if self.hidden() {
                return None;
            }
            let found = self.worker.logins(url)?;
            // Asked again after the worker answered: a lock may have been asked for meanwhile.
            if self.hidden() {
                return None;
            }
            let (host, site) = match found.page {
                Some(page) => (Some(page.host), page.site),
                None => (None, None),
            };
            let matches = found
                .matches
                .into_iter()
                .map(|found| Match {
                    entry: found.id.to_string(),
                    title: found.title,
                    user: found.user_name,
                    kind: kind_of(found.kind),
                })
                .collect();
            Some(Logins {
                host,
                site,
                matches,
            })
        }

        fn login(&self, url: &str, entry: &str) -> LoginAnswer {
            if self.hidden() {
                return LoginAnswer::Locked;
            }
            let answer = self.worker.login(url, entry);
            if self.hidden() {
                return LoginAnswer::Locked;
            }
            match answer {
                BrowserLoginAnswer::Locked => LoginAnswer::Locked,
                BrowserLoginAnswer::NoMatch => LoginAnswer::NoMatch,
                BrowserLoginAnswer::Found {
                    user_name,
                    password,
                    kind,
                } => LoginAnswer::Found {
                    user: user_name,
                    password: Secret::new(Zeroizing::new(password.expose().to_owned())),
                    kind: kind_of(kind),
                },
            }
        }

        fn pair(&self, key: &Key, browser: &str, stop: &StopSignal) -> PairResult {
            let switched = {
                let mut question = lock(&self.question);
                // A browser that was just allowed, on another connection.
                if self.store.is_paired(key) {
                    return PairResult::Paired;
                }
                if question.open || question.paused(Instant::now()) {
                    return PairResult::Unavailable;
                }
                question.open = true;
                question.switched
            };
            let _asking = Asking(self);
            // What the ending means for the next question, unless the integration was switched
            // off meanwhile.
            let note = |ending: fn(&mut Question, &[Duration; 3], Instant)| {
                let mut question = lock(&self.question);
                if question.switched == switched {
                    ending(&mut question, &self.pair_pauses, Instant::now());
                }
            };
            let (answer, answered) = mpsc::channel();
            if !self.ui.ask_pair(browser.to_owned(), PairAnswer(answer)) {
                note(Question::not_shown);
                return PairResult::Unavailable;
            }
            loop {
                let got = answered.recv_timeout(LOOK);
                // Looked at after the wait: a yes that comes when nobody listens any more
                // pairs nothing.
                if stop.is_set() {
                    self.ui.withdraw_pair();
                    if got == Ok(Answered::NotShown) {
                        note(Question::not_shown);
                    } else {
                        note(Question::ended);
                    }
                    return PairResult::Unavailable;
                }
                match got {
                    Ok(Answered::Connect) => {
                        // If it cannot be written the browser is paired until the app quits.
                        let _ = self.change_paired(|store| store.add(key, browser));
                        lock(&self.question).connected();
                        self.ui.paired_changed();
                        return PairResult::Paired;
                    }
                    Ok(Answered::Refuse) => {
                        note(Question::ended);
                        return PairResult::Refused;
                    }
                    Ok(Answered::NotShown) => {
                        note(Question::not_shown);
                        return PairResult::Unavailable;
                    }
                    Err(RecvTimeoutError::Disconnected) => {
                        note(Question::ended);
                        return PairResult::Unavailable;
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                }
            }
        }

        fn unlock(&self, stop: &StopSignal, timeout: Duration) -> bool {
            let visibility = &self.visibility.0;
            // Noted before the worker is asked: an opening in between is not missed.
            let before = *lock(&visibility.opened);
            if !self.hidden() && self.worker.is_open() {
                return true;
            }
            self.ui.bring_forward();
            let deadline = Instant::now() + timeout;
            let mut asked = Instant::now();
            loop {
                {
                    let opened = lock(&visibility.opened);
                    let (opened, _) = visibility
                        .opened_changed
                        .wait_timeout_while(opened, LOOK, |now| *now == before)
                        .unwrap_or_else(|e| e.into_inner());
                    if *opened != before {
                        return true;
                    }
                }
                if stop.is_set() || Instant::now() >= deadline {
                    return false;
                }
                // The database may be open already, with a worker that was too busy to say so
                // when it was asked: no new opening would come.
                if !self.hidden() && asked.elapsed() >= ASK_AGAIN {
                    if self.worker.is_open() && !self.hidden() {
                        return true;
                    }
                    asked = Instant::now();
                }
            }
        }
    }
}
