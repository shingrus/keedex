//! Leaving the app: whatever the way out, our text comes off the clipboard and the vault is
//! dropped.
//!
//! Returning from `ui.run()` is only one way out. On macOS the app menu's Quit (Cmd+Q) is the
//! window's own (a `MenuBar` with a Quit item in `main.slint`): it goes the way closing the window
//! goes, saving first or asking about what cannot be saved (`App::quit_requested`). The Dock's
//! Quit and a logout go through `-[NSApplication terminate:]`, which sends
//! `applicationWillTerminate:` and then calls `exit()`: `run()` never returns, and nothing after
//! it runs (winit 0.30 `app_state.rs`: `will_terminate` calls `internal_exit`, which delivers
//! `LoopExiting`, which Slint hands to its `CustomApplicationHandler::exiting`). A signal
//! (SIGTERM from `kill` or a shutdown, SIGINT, SIGHUP when a terminal closes) ends the process
//! without any of that. On Windows a sign-out or a shutdown sends `WM_ENDSESSION` to the windows and
//! then ends the process, without closing them. All of these are covered:
//!
//! - [`Exiting`] is given to Slint's winit backend and runs [`now`] when the event loop exits,
//!   by whatever path (it is also what runs when the last window is closed).
//! - [`install_signal_handlers`] starts a thread that waits for TERM, INT and HUP, runs [`now`],
//!   and exits with the conventional status 128 + signal.
//! - On Windows the hidden window of `system_events` runs [`now`] at `WM_ENDSESSION`, and exits.
//!
//! Those cannot be stopped to ask anything, so [`now`] does the most it can without a person:
//! the worker saves what is unsaved (a file that another program changed is merged and written,
//! like at any save; only when the save does not work, for instance because the folder cannot be
//! written, does a copy wait in Keedex's own folder to be taken in when the database is opened
//! again; a master key that was changed elsewhere keeps no copy, which no next unlock could
//! open; the file is never overwritten), clears the clipboard if the text on it is ours and drops
//! the vault. [`now`] is safe to call more than once
//! and from any thread. It waits for the worker for [`WAIT`], or for `SAVE_WAIT` when something is
//! unsaved, so a stuck worker cannot keep the process from leaving for ever.

use std::sync::OnceLock;
use std::time::Duration;

use crate::worker::Worker;

/// The longest the worker is waited for.
pub const WAIT: Duration = Duration::from_secs(3);

static WORKER: OnceLock<Worker> = OnceLock::new();

/// The worker to shut down on the way out. Set once, when the app is installed.
pub fn register(worker: Worker) {
    let _ = WORKER.set(worker);
}

/// Clear the clipboard if it is ours, drop the vault, wait (briefly) until that is done.
/// Returns whether the worker finished in time (also `true` when there is no worker yet).
pub fn now() -> bool {
    WORKER.get().is_none_or(|worker| worker.shutdown(WAIT))
}

/// Given to Slint's winit backend: runs [`now`] when winit's event loop exits.
pub struct Exiting;

impl slint::winit_030::CustomApplicationHandler for Exiting {
    fn exiting(
        &mut self,
        _event_loop: &slint::winit_030::winit::event_loop::ActiveEventLoop,
    ) -> slint::winit_030::EventResult {
        // (On the UI thread: the ways out that pass `App::quit` by.)
        if let Some(app) = crate::app::current() {
            app.stop_browsers();
        }
        if !now() {
            eprintln!("the worker did not finish in time");
        }
        slint::winit_030::EventResult::Propagate
    }
}

/// On SIGTERM, SIGINT and SIGHUP: shut down as the window's close does, then exit with 128 plus
/// the signal number. The work is done on a thread of its own, not in the signal handler, so
/// anything may be used there.
#[cfg(unix)]
pub fn install_signal_handlers() {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    use signal_hook::iterator::Signals;

    let Ok(mut signals) = Signals::new([SIGTERM, SIGINT, SIGHUP]) else {
        eprintln!("cannot watch for quit signals");
        return;
    };
    let _ = std::thread::Builder::new()
        .name("quit-signals".into())
        .spawn(move || {
            if let Some(signal) = signals.forever().next() {
                let _ = now();
                std::process::exit(128 + signal);
            }
        });
}

#[cfg(not(unix))]
pub fn install_signal_handlers() {}
