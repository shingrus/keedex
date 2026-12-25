//! What the browser integration asks of the vault (see `crate::browser`).
//!
//! The questions come from the listener's threads through a [`BrowserHandle`], which can send
//! nothing else, and each answer goes back on a channel of its own. They only read: no event is
//! emitted, nothing is selected or copied, nothing is saved, and the automatic lock's idle clock
//! (which is the window's) hears nothing of them. A password is read only for an entry that
//! matches the page it is asked for (`Vault::login_password`), and travels as a [`Secret`].

use std::sync::mpsc::{self, Sender};
use std::time::Duration;

use vault::{EntryId, FieldRef, LoginMatch, MatchKind, PageSite, Secret};

use super::{Command, Session, Worker};

/// How long an answer is waited for. A worker that is busy longer (a key derivation) is taken
/// for a locked database.
const ANSWER_WAIT: Duration = Duration::from_secs(10);

/// The entries of a page.
#[derive(Debug, Clone)]
pub struct BrowserLogins {
    /// `None` for an address that is not a web page's.
    pub page: Option<PageSite>,
    /// Exact hosts first.
    pub matches: Vec<LoginMatch>,
}

/// The answer to a question for one password.
#[derive(Debug)]
pub enum BrowserLoginAnswer {
    Locked,
    /// No such entry, or it does not belong to the page.
    NoMatch,
    Found {
        user_name: String,
        password: Secret,
        kind: MatchKind,
    },
}

/// The worker, as other threads see it for the browser integration.
#[derive(Clone)]
pub struct BrowserHandle {
    tx: Sender<Command>,
}

impl BrowserHandle {
    /// A handle whose questions go to a made-up worker.
    #[cfg(test)]
    pub(crate) fn fake(tx: Sender<Command>) -> Self {
        Self { tx }
    }

    fn ask<T>(&self, command: impl FnOnce(Sender<T>) -> Command) -> Option<T> {
        let (reply, answer) = mpsc::channel();
        self.tx.send(command(reply)).ok()?;
        answer.recv_timeout(ANSWER_WAIT).ok()
    }

    /// Whether a database is open. `false` also when the worker does not answer in time.
    pub fn is_open(&self) -> bool {
        self.ask(|reply| Command::BrowserState { reply })
            .unwrap_or(false)
    }

    /// The entries of a page; `None` while locked (or no answer in time).
    pub fn logins(&self, url: &str) -> Option<BrowserLogins> {
        let url = url.to_owned();
        self.ask(|reply| Command::BrowserLogins { url, reply })?
    }

    pub fn login(&self, url: &str, entry: &str) -> BrowserLoginAnswer {
        let (url, entry) = (url.to_owned(), entry.to_owned());
        self.ask(|reply| Command::BrowserLogin { url, entry, reply })
            .unwrap_or(BrowserLoginAnswer::Locked)
    }
}

impl Worker {
    /// A handle for the threads that answer browsers.
    pub fn browser_handle(&self) -> BrowserHandle {
        BrowserHandle {
            tx: self.tx.clone(),
        }
    }
}

impl Session {
    pub(super) fn browser_logins(&self, url: &str) -> Option<BrowserLogins> {
        let vault = &self.open.as_ref()?.vault;
        Some(BrowserLogins {
            page: vault::page_site(url),
            matches: vault.logins_for(url),
        })
    }

    pub(super) fn browser_login(&self, url: &str, entry: &str) -> BrowserLoginAnswer {
        let Some(open) = &self.open else {
            return BrowserLoginAnswer::Locked;
        };
        let found = entry.parse::<EntryId>().ok().and_then(|id| {
            let login = open.vault.login_password(id, url)?;
            // Only now that the entry is known to belong to the page. Revealed, not taken from
            // the list: a user name that the file protects is empty there, and is to be filled.
            let user_name = open.vault.reveal(id, &FieldRef::UserName).ok()?;
            Some(BrowserLoginAnswer::Found {
                user_name: user_name.expose().to_owned(),
                password: login.password,
                kind: login.kind,
            })
        });
        found.unwrap_or(BrowserLoginAnswer::NoMatch)
    }
}
