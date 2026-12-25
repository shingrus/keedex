//! Browser integration: the app's end of `keedex_browser_proto`. A browser extension asks,
//! through the helper program `keedex-browser-host`, for the logins of the page it is on.
//!
//! # Who gets what
//!
//! * **Who can connect.** The app listens on a Unix socket in its own folder (the folder 0700,
//!   the socket 0600) and serves only processes of the same user id. That stops other users of
//!   the computer. It does **not** stop another program of the same user: such a program can
//!   open the socket and say what the helper says.
//! * **The hello.** A connection must name this protocol and the one extension. The origin in it
//!   is the helper's word, and so the word of whoever connected: it keeps out mistakes, not a
//!   program that lies. What holds another extension back is the browser, which starts the helper
//!   only for the extension that the manifest names (see `manifest`).
//! * **Pairing.** Everything but the status and the question needs a key that the person allowed
//!   ("Connect … to Keedex?"). A program of the same user therefore needs a paired key, which is
//!   a secret of the browser's profile (a program that can read the profile can take it), or a
//!   yes to that question (the name in it is only what the asker calls itself). Only the key's
//!   hash is stored, in the settings file and never in the database. One question at a time, and
//!   after a no there is a short pause in which nothing is asked.
//! * **What is given.** Nothing about entries while no database is open. Titles and user names
//!   only of the entries that match the page; one password at a time, and only of an entry that
//!   matches the page it is asked for (the vault checks again). The page's address is the
//!   extension's word: the match ties an entry to an address, not to what is on a screen.
//! * **The automatic lock.** Nothing a browser asks counts as activity.
//! * **A hidden database.** While the window does not show the open database (it is locked, a
//!   lock or quit is on its way, an automatic lock waits or could not drop the vault) browsers
//!   are answered as if it were locked, though the worker may still hold it: see
//!   [`BrowserService::set_hidden`]. A new service starts hidden.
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

/// The listener's limits and times (the protocol's; tests make them short).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_connections: usize,
    pub hello_timeout: Duration,
    pub idle_timeout: Duration,
    pub write_timeout: Duration,
    pub unlock_timeout: Duration,
    /// How long after a no nothing is asked.
    pub refusal_pause: Duration,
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
            refusal_pause: Duration::from_secs(10),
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

/// The person's answer to one pairing question.
pub struct PairAnswer(mpsc::Sender<bool>);

impl std::fmt::Debug for PairAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairAnswer")
    }
}

impl PairAnswer {
    /// `true` for "Connect". (An answer to a question that was withdrawn goes nowhere.)
    pub fn answer(self, connect: bool) {
        let _ = self.0.send(connect);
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
    refused_until: Option<Instant>,
}

/// What the listener threads share with the service.
struct Inner {
    store: PairingStore,
    worker: BrowserHandle,
    ui: Arc<dyn Ui>,
    config_dir: Option<PathBuf>,
    refusal_pause: Duration,
    question: Mutex<Question>,
    /// The window does not show the open database: see [`BrowserService::set_hidden`].
    hidden: AtomicBool,
    /// How many times a database has been opened.
    opened: Mutex<u64>,
    opened_changed: Condvar,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Inner {
    fn save_paired(&self) -> std::io::Result<()> {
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
                refusal_pause: limits.refusal_pause,
                question: Mutex::default(),
                hidden: AtomicBool::new(true),
                opened: Mutex::default(),
                opened_changed: Condvar::new(),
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
        self.inner.store.remove(hash);
        self.inner.save_paired()
    }

    /// Whether the window shows no open database. While hidden, browsers are answered as if the
    /// database were locked (and an `unlock` waits), whatever the worker holds. Returns whether
    /// this changed anything. After un-hiding an open database the app calls
    /// [`BrowserService::vault_opened`].
    pub fn set_hidden(&self, hidden: bool) -> bool {
        self.inner.hidden.swap(hidden, Ordering::SeqCst) != hidden
    }

    /// The app calls this when a database has been opened (and is shown): browsers that wait for
    /// that are told.
    pub fn vault_opened(&self) {
        *lock(&self.inner.opened) += 1;
        self.inner.opened_changed.notify_all();
    }

    /// The app calls this when the database is locked. Nothing is done here: a browser that
    /// waits for an unlock goes on waiting, and an open pairing question is the window's to drop
    /// (dropping its [`PairAnswer`] answers "unavailable").
    pub fn vault_locked(&self) {}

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
            self.hidden.load(Ordering::SeqCst)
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
            {
                let mut question = lock(&self.question);
                // A browser that was just allowed, on another connection.
                if self.store.is_paired(key) {
                    return PairResult::Paired;
                }
                let paused = question
                    .refused_until
                    .is_some_and(|until| Instant::now() < until);
                if question.open || paused {
                    return PairResult::Unavailable;
                }
                question.open = true;
            }
            let _asking = Asking(self);
            let (answer, answered) = mpsc::channel();
            if !self.ui.ask_pair(browser.to_owned(), PairAnswer(answer)) {
                return PairResult::Unavailable;
            }
            loop {
                let got = answered.recv_timeout(LOOK);
                // Looked at after the wait: a yes that comes when nobody listens any more
                // pairs nothing.
                if stop.is_set() {
                    self.ui.withdraw_pair();
                    return PairResult::Unavailable;
                }
                match got {
                    Ok(true) => {
                        self.store.add(key, browser);
                        // If it cannot be written the browser is paired until the app quits.
                        let _ = self.save_paired();
                        self.ui.paired_changed();
                        return PairResult::Paired;
                    }
                    Ok(false) => {
                        lock(&self.question).refused_until =
                            Some(Instant::now() + self.refusal_pause);
                        return PairResult::Refused;
                    }
                    Err(RecvTimeoutError::Disconnected) => return PairResult::Unavailable,
                    Err(RecvTimeoutError::Timeout) => {}
                }
            }
        }

        fn unlock(&self, stop: &StopSignal, timeout: Duration) -> bool {
            // Noted before the worker is asked: an opening in between is not missed.
            let before = *lock(&self.opened);
            if !self.hidden() && self.worker.is_open() {
                return true;
            }
            self.ui.bring_forward();
            let deadline = Instant::now() + timeout;
            loop {
                {
                    let opened = lock(&self.opened);
                    let (opened, _) = self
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
            }
        }
    }
}
