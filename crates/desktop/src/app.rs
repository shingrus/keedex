//! The controller: connects the window to the worker.
//!
//! Everything here runs on the UI thread and is quick. It turns what the user does into
//! [`Command`]s and what the worker answers into model and property changes. It decides nothing
//! about the vault's content: the counts, the lists, the search and every secret come from the
//! worker, which owns the vault. What this file does decide is presentation: which screen is
//! shown, the words of the empty states, the sidebar rows built from what the worker reports.
//!
//! What this does not (yet) do: Slint's own strings are not wiped. The password a person types is
//! held by the text field as a Slint string until the field is cleared; it is copied into a wiped
//! buffer at once when sent to the worker (see `unlock`), and the field is emptied after, but the
//! freed Slint buffers are not zeroed. A revealed secret likewise sits in a Slint string for the
//! seconds it is shown. Nothing blocking runs here: the file system and the system's "open"
//! are asked on helper threads that post their answer back.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use vault::{EntryId, GroupId, KdfRequest};
use zeroize::Zeroizing;

/// Wires a callback of the window to the app: the closure keeps its own handle of the app.
macro_rules! wire {
    ($ui:ident.$on:ident, $app:ident, || $body:expr) => {
        $ui.$on({
            let $app = $app.clone();
            move || $body
        });
    };
    ($ui:ident.$on:ident, $app:ident, |$($arg:ident),+| $body:expr) => {
        $ui.$on({
            let $app = $app.clone();
            move |$($arg),+| $body
        });
    };
}

mod autolocking;
mod browsers;
mod closes;
mod dropping;
mod editing;
mod generator;
mod grouping;
mod keyboarding;
mod menubar;
mod password_change;
pub use keyboarding::keyboard_notice;
mod preferences;

use crate::autolock::{AutoLock, Reason};
use crate::bookmark;
use crate::browser::{BrowserService, Visibility};
use crate::clipboard;
use crate::panel::{
    AfterList, CopyTarget, ListCopy, ListSync, Panel, REVEAL_FOR, RowClicks, after_list,
    picks_top_match,
};
use crate::panes::Pane;
use crate::present;
use crate::recent::{self, Recent, Recents};
use crate::settings::Settings;
use crate::window_mode::{self, Mode};
use crate::worker::{
    self, BinItem, CodeLine, Command, CreateRequest, Detail, DetailField, Event, Field, FileState,
    GroupItem, Intent, Listing, Scope, Sidebar, UnlockRequest, Unlocked, View, Worker,
};
use crate::{
    AttachItem, DetailData, FieldItem, MainWindow, RecentItem, Screen, SideRow,
    rows::{self, EntryRows},
};

/// How long a notice ("Copied") stays.
const TOAST_FOR: Duration = Duration::from_secs(3);
/// A notice with an Undo button stays this many times as long (6 s).
const UNDO_TOAST_TIMES: u32 = 2;

/// How long a notice stays. A self-test build lets `KEEDEX_DESKTOP_TOAST_SECS` make it longer,
/// because the self-test takes its snapshots slowly.
fn toast_for() -> Duration {
    #[cfg(feature = "selftest")]
    if let Some(secs) = std::env::var("KEEDEX_DESKTOP_TOAST_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        return Duration::from_secs(secs);
    }
    TOAST_FOR
}
/// The longest the window stays cloaked while it changes its size (see `window_mode`).
const CLOAK_WAIT: Duration = Duration::from_millis(600);
/// How long the screens wait for the window to get the size a switch asked for (see
/// `window_mode`) before they are drawn at whatever size it has.
const SWITCH_WAIT: Duration = Duration::from_millis(300);
/// How often, and how many times, a switch that waits for the window to leave full screen looks
/// whether it has.
const FULLSCREEN_POLL: Duration = Duration::from_millis(100);
const FULLSCREEN_POLLS: u32 = 50;
/// How often the file on disk is looked at while a database is open.
const FILE_CHECK_EVERY: Duration = Duration::from_secs(5);

/// Why a lock for a sleep was sent behind commands that were queued already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueuedWhy {
    /// An unlock (or a create) was on its way.
    Opening,
    /// A lock or quit by hand was on its way.
    BehindClose,
    /// The form's own Save was on its way.
    AfterSave,
    /// The plan for the sleep sent no lock and none was on its way (nothing open in the window,
    /// a lock that was blocked and is over, ...): the rule that a sleep is never answered without
    /// a lock having gone to the worker sends one all the same.
    Backstop,
}

/// What a shell test can watch for: one value per event the UI has applied. Only a build with the
/// `selftest` feature has an observer to receive them.
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "selftest"), allow(dead_code))]
pub enum Observed {
    /// The one-time code in the entry form was refreshed.
    FormCode,
    Unlocked {
        /// The worker's time to read, derive the key and decrypt.
        open_time: Duration,
    },
    UnlockFailed,
    Listed {
        /// The vault call (`entries` or `search`) on the worker thread.
        vault_time: Duration,
        /// Replacing the model and setting the properties on the UI thread.
        apply_time: Duration,
    },
    Detailed,
    Revealed,
    Code,
    Copied,
    CopyFailed,
    ClipboardCleared(clipboard::Cleared),
    FileState(FileState),
    Locked,
    // ---- editing and saving
    FormOpened,
    FormClosed,
    EntrySaved,
    EntryRejected,
    /// The form was given back to the person after a refused Save (or kept busy, because a lock
    /// or quit is on its way).
    FormBusy {
        busy: bool,
    },
    Mutated,
    /// The file that another program changed was merged into the vault.
    Merged,
    /// The form was told that the entry it is for was changed, binned or deleted by another
    /// program.
    FormStale(crate::worker::Stale),
    /// The worker found that another program changed the master key.
    DiskKeyChanged,
    Saved,
    SaveFailed {
        key_changed: bool,
    },
    /// The answer to "Save a copy…".
    CopySaved,
    /// A question was put to the person.
    Asked,
    /// A lock or quit could not save first.
    CloseBlocked,
    /// The same, with an automatic lock behind it: no question was put up, the lock behind
    /// answers.
    CloseBlockedHeld,
    // ---- the automatic lock
    /// The worker took the form that went with the automatic lock: applied as it was, or kept as
    /// a draft entry.
    AutoLockFormTaken {
        draft: bool,
    },
    /// The notice that the computer is going to sleep was answered. `waited`: a lock was on its
    /// way and the answer waited for it; `outcome`: how the last lock ended, if none is still
    /// pending (a vault that was dropped is `Dropped`).
    SleepNoticeAnswered {
        waited: bool,
        outcome: Option<crate::worker::LockOutcome>,
    },
    /// A close could not be sent: the worker thread has ended.
    WorkerStopped,
    /// The notice was not handled by the window (its state was in use, or the window's part of
    /// it panicked): the lock went to the worker straight. `panicked`: it was the second.
    NoticeWithoutWindow {
        panicked: bool,
    },
    /// A lock was sent to the worker at once for a sleep, behind what was queued before.
    LockQueued {
        why: QueuedWhy,
    },
    /// The form that went with the automatic lock could not be kept, not even as a draft; the
    /// lock went on.
    AutoLockFormLost,
    /// A quit that was asked for while an automatic lock was on its way was carried out, the
    /// lock being done.
    QuitCarriedOut,
    /// After an unlock: the draft that the automatic lock made was found, chosen, and told.
    DraftAnnounced,
    /// The automatic lock was due and could not drop the vault (not even a copy of what is
    /// unsaved could be kept).
    AutoLockBlocked,
    // ---- the settings
    SettingsOpened,
    SettingsClosed,
    /// A choice was written to the settings file.
    SettingsSaved,
    /// A choice could not be written (it stays for this run).
    SettingsNotSaved,
}

type Observer = Box<dyn FnMut(Observed)>;

pub(crate) enum Phase {
    /// No database is open (first run, unlock screen, create screen).
    Closed,
    /// An unlock or a create is running on the worker.
    Opening {
        id: u64,
        cancel: Arc<AtomicBool>,
    },
    Open,
}

/// Whether an answer of the worker still belongs on the screen shown now. Answers that arrive
/// after the screen changed (locked, cancelled, another database) are dropped; the ones that
/// carry their own check (`Unlocked`, `UnlockFailed` by attempt number) and the ones that matter
/// on any screen (the clipboard, a lock) are let through.
pub(crate) fn applies(phase: &Phase, event: &Event) -> bool {
    match event {
        Event::Unlocked(_) | Event::UnlockFailed { .. } => true,
        Event::ClipboardCleared(_) | Event::Locked => true,
        // A save and the closing of the vault matter on any screen where a vault is open.
        Event::Save(_)
        | Event::AutoLockForm(..)
        | Event::AutoLockFormLost(_)
        | Event::AutoLockKeyChanged { .. }
        | Event::Closed(_)
        | Event::CloseBlocked { .. } => {
            matches!(phase, Phase::Open)
        }
        Event::FormOpened { .. }
        | Event::FormValue { .. }
        | Event::EntrySaved { .. }
        | Event::EntryRejected { .. }
        | Event::Mutated { .. }
        | Event::GroupAdded { .. }
        | Event::Merged { .. }
        | Event::FormChecked { .. }
        | Event::DraftFound { .. }
        | Event::DiskKeyChanged
        | Event::Notice(_)
        | Event::LeftBehind(_)
        | Event::CopySaved { .. }
        | Event::EditFailed(_)
        | Event::ActionDone
        | Event::FormFailed { .. }
        | Event::NoRecycleBin { .. }
        | Event::List(_)
        | Event::Detail(_)
        | Event::Revealed { .. }
        | Event::Code(_)
        | Event::Copied { .. }
        | Event::CopyFailed(_)
        | Event::FileState(_)
        | Event::SavedAs { .. }
        | Event::PasswordChanged
        | Event::PasswordNotChanged(_) => matches!(phase, Phase::Open),
    }
}

/// What the system's notices (sleep, screen lock, ...) call. They arrive on the main thread,
/// where the app is: it acts at once (a sleep is not answered before the vault is gone, see
/// `App::system_notice`). On another thread the notice is handed to the event loop.
///
/// This is called from the system's own callback, so nothing may unwind out of it, and it may
/// come while the app is in the middle of a callback of its own (a nested run of the event
/// loop). If the app's state is in use at that moment, or anything in the way panics, the window
/// is not touched at all: the lock goes to the worker straight (that needs no window state), the
/// sleep waits for it, and the window is told afterwards, from the event loop.
pub fn system_notice(reason: crate::autolock::Reason) {
    let app = current();
    // A sleep, a screen lock, a switch of user: a shown master password goes off the screen at
    // once, before anything else is done (it is a property of the window, and no state of the
    // app is used for it).
    if let Some(app) = &app {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| app.hide_unlock_reveal()));
    }
    let since = app
        .as_ref()
        .map(|app| app.worker.lock_signal().asked_total());
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &app {
        Some(app) if app.state_is_free() => app.system_notice(reason),
        Some(app) => app.notice_without_window(reason, None, false),
        None => {
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = current() {
                    app.system_event(reason);
                }
            });
        }
    }));
    if outcome.is_err()
        && let Some(app) = &app
    {
        // Something in the window's part of it panicked (the lock may have been sent already:
        // the signal says so).
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            app.notice_without_window(reason, since, true)
        }));
    }
}

/// The application stopped being the active one (see `system_events::watch_resign`).
pub fn resigned_active() {
    if let Some(app) = current() {
        app.hide_unlock_reveal();
    }
}

/// A draft that an automatic lock made, and the database it was made in.
#[derive(Debug, Clone)]
struct PendingDraft {
    path: Option<PathBuf>,
    draft: crate::worker::Draft,
}

/// What a sidebar row selects.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    All,
    Codes,
    Group {
        index: usize,
    },
    Tag(String),
    Bin(GroupId),
    /// A group in the recycle bin.
    BinGroup(GroupId),
}

/// One line of the sidebar, before it is turned into a [`SideRow`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct SideLine {
    /// None for a caption.
    target: Option<Target>,
    label: String,
    icon: i32,
    count: Option<u32>,
    depth: i32,
    /// None: no chevron.
    chevron: Option<bool>,
    quiet: bool,
    /// The row's right-click menu (see `SideRow::menu`).
    menu: i32,
    /// The row holds the field a group's name is typed in.
    edit: bool,
    /// A group is being moved and this row is not a place it can go (see `show_moving`).
    disabled: bool,
}

/// The group name that is being typed in the sidebar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupEdit {
    /// A new group in `parent` (`None`: the root group).
    New {
        parent: Option<GroupId>,
    },
    Rename {
        group: GroupId,
    },
}

/// Everything about the open database that the shell remembers.
#[derive(Default)]
struct Browsing {
    sidebar: Sidebar,
    /// Open or closed, per group item (parallel to `sidebar.groups`).
    expanded: Vec<bool>,
    scope_target: Option<Target>,
    group_edit: Option<GroupEdit>,
    /// The group that is being moved: the next click on a group says where to.
    moving: Option<GroupId>,
    /// When the last move was sent (see `click_after_move`).
    moved_at: Option<Instant>,
    /// The group whose right-click menu was opened last.
    menu_group: Option<(GroupId, i32)>,
    /// Counts what the person picked or typed to choose what is listed.
    picks: u64,
    /// `picks` as it was when the last new group was sent to the worker.
    add_sent: Option<u64>,
    query: String,
    lines: Vec<SideLine>,
    detail_fields: Vec<DetailField>,
    file_name: String,
}

pub struct App {
    ui: Weak<MainWindow>,
    worker: Worker,
    rows: Rc<EntryRows>,
    side: Rc<VecModel<SideRow>>,
    recents_model: Rc<VecModel<RecentItem>>,
    phase: RefCell<Phase>,
    /// Which of the two windows is up (see `window_mode`), and the size the main one had last.
    window_mode: Cell<Mode>,
    main_size: Cell<(f64, f64)>,
    /// A switch of window that waits for the window to leave full screen.
    deferred_switch: Cell<Option<Mode>>,
    deferred_polls: Cell<u32>,
    next_attempt: Cell<u64>,
    /// The database the unlock screen is for.
    path: RefCell<Option<PathBuf>>,
    /// The file picked by File, Open… while a database was open: the lock that it asked for ends
    /// on its unlock screen. Gone when that lock is called off.
    open_after_lock: RefCell<Option<PathBuf>>,
    /// The database the app was started with, if any.
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    launch_path: RefCell<Option<PathBuf>>,
    key_file: RefCell<Option<PathBuf>>,
    pending_kdf: Cell<Option<KdfRequest>>,
    recents: RefCell<Recents>,
    /// The access that bookmarks gave (see `bookmark`), kept until the app quits.
    accessed: RefCell<Vec<(PathBuf, bookmark::Access)>>,
    browsing: RefCell<Browsing>,
    /// Which entry is chosen and which one the panel shows, and what is revealed on it.
    panel: RefCell<Panel>,
    /// The number of the last filling of the entry view (see `DetailData.serial`).
    detail_serial: Cell<i32>,
    /// Which list request the list on screen answers, and the copy key that waits for the newest
    /// one (see `panel::ListSync`).
    list_sync: RefCell<ListSync>,
    row_clicks: RefCell<RowClicks>,
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
    observer: RefCell<Option<Observer>>,
    switch_timer: Timer,
    deferred_timer: Timer,
    /// The window is cloaked while it changes its size (Windows, see `window_mode`).
    cloaked: Cell<bool>,
    cloak_timer: Timer,
    reveal_timer: Timer,
    form_reveal_timer: Timer,
    /// The entry form, the save state and the questions (see `editing`).
    editing: RefCell<editing::Editing>,
    /// The password generator's settings, for the whole run (see `generator`).
    generator_settings: RefCell<crate::form::GeneratorSettings>,
    toast_timer: Timer,
    /// Files dropped on the entry's view in this turn of the event loop (see `dropping`).
    pending_drop: RefCell<Vec<(EntryId, PathBuf)>>,
    /// What the Undo button of the notice on screen restores: the last move to the Recycle Bin,
    /// for as long as its notice shows.
    undo: Cell<Option<BinItem>>,
    /// The restore that Undo asked for and that is not answered yet: what it brings back is
    /// selected, unless the person has picked something else meanwhile (`Browsing::picks` as it
    /// was when the restore was sent).
    undoing: Cell<Option<(BinItem, u64)>>,
    /// An entry that Undo brought back, to select in the list that is on its way.
    reselect: Cell<Option<Reselect>>,
    code_timer: Timer,
    /// Asks for the one-time code of the entry the open form edits, as long as the form is open.
    form_code_timer: Timer,
    /// Takes the form's code off the screen when its time is up.
    form_code_expiry: Timer,
    /// The automatic lock masked the form's secrets: the form's code stays off until the person
    /// is back (see `editing::App::form_code_allowed`).
    form_code_held: Cell<bool>,
    /// The person did something in the window since the automatic lock was given up.
    person_back: Cell<bool>,
    /// The database whose unlock screen the create screen was opened from: where Back goes.
    create_from: RefCell<Option<PathBuf>>,
    /// When the entry pane's request for its code was sent, while no answer has come: one at a
    /// time (see `detail_code_due`).
    detail_code_asked: Cell<Option<Instant>>,
    file_timer: Timer,
    /// When the database locks by itself, and the timer that asks (see `autolocking`).
    auto: RefCell<AutoLock>,
    auto_timer: Timer,
    /// The closes that were asked of the worker and are not answered yet, and what their
    /// answers said (see `closes`).
    closes: RefCell<closes::Closes>,
    /// The draft that the last automatic lock made, for the person to be told after an unlock.
    /// An entry id and a reason: nothing of the vault.
    pending_draft: RefCell<Vec<PendingDraft>>,
    /// The secrets were taken off the screen while a save is waited for (once).
    auto_masked: Cell<bool>,
    #[cfg(feature = "selftest")]
    keep_window_on_quit: Cell<bool>,
    /// How often the window said the person did something (the self-test counts the menu's and
    /// the keys' share, to see that a key reaches the menu or the window and not both).
    #[cfg(feature = "selftest")]
    activity_count: Cell<u64>,
    /// The window's part of the next system notice panics (the self-test of `catch_unwind`).
    #[cfg(feature = "selftest")]
    panic_in_notice: Cell<bool>,
    /// A sleep or screen lock that came while an unlock was running: applied once it is open.
    opening_system: Cell<Option<Reason>>,
    /// The settings sheet (see `preferences`): what its list of idle times holds, the thread that
    /// writes the file and the clipboard time in force.
    settings_choices: RefCell<Vec<Option<Duration>>>,
    settings_writer: RefCell<Option<preferences::SettingsWriter>>,
    clipboard_time: Cell<Duration>,
    /// The browser integration (see `browsers`), and the key hashes of the rows the settings
    /// list, in their order.
    browser: RefCell<Option<BrowserService>>,
    /// The service's handle on "is the database on the screen", outside the `RefCell`.
    visibility: OnceCell<Visibility>,
    browser_rows: RefCell<Vec<String>>,
    theme: Cell<crate::settings::Theme>,
    /// The sidebar's width as it was last read from the settings file or sent to it.
    sidebar_saved: Cell<u32>,
    /// The same for the entry list's width.
    list_saved: Cell<u32>,
}

thread_local! {
    /// The events come from the worker thread and hop onto this thread, where the app lives.
    static APP: RefCell<Option<Rc<App>>> = const { RefCell::new(None) };
}

/// The app of this (UI) thread, for code that is not a callback of the window (window-system
/// hooks, the self-test).
pub fn current() -> Option<Rc<App>> {
    APP.with_borrow(|app| app.clone())
}

/// The part of `text` between two byte offsets, in either order. `None` for nothing selected
/// and for offsets that are not places in the text.
fn selected_part(text: &str, anchor: i32, cursor: i32) -> Option<&str> {
    let anchor = usize::try_from(anchor).ok()?;
    let cursor = usize::try_from(cursor).ok()?;
    text.get(anchor.min(cursor)..anchor.max(cursor))
        .filter(|part| !part.is_empty())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl App {
    /// Start the worker, wire the window's callbacks to it, and choose the first screen:
    /// unlock for `path` (the command line), else the home screen ([`App::show_home`]).
    pub fn install(ui: &MainWindow, path: Option<PathBuf>) -> Rc<App> {
        Self::install_with(ui, path, worker::spawn)
    }

    /// [`App::install`] with the worker made by `start`, which is given the sink of its events.
    pub fn install_with(
        ui: &MainWindow,
        path: Option<PathBuf>,
        start: impl FnOnce(Box<dyn Fn(Event) + Send>) -> Worker,
    ) -> Rc<App> {
        let worker = start(Box::new(|event| {
            // The loop may be gone already while the process shuts down.
            let _ = slint::invoke_from_event_loop(move || {
                APP.with_borrow(|app| {
                    if let Some(app) = app {
                        app.apply(event);
                    }
                });
            });
        }));
        crate::shutdown::register(worker.clone());
        let rows = Rc::new(EntryRows::default());
        let side = Rc::new(VecModel::default());
        let recents_model = Rc::new(VecModel::default());
        let app = Rc::new(App {
            ui: ui.as_weak(),
            worker,
            rows: rows.clone(),
            side: side.clone(),
            recents_model: recents_model.clone(),
            phase: RefCell::new(Phase::Closed),
            window_mode: Cell::new(Mode::Compact),
            main_size: Cell::new(window_mode::main_default_size(ui)),
            deferred_switch: Cell::new(None),
            deferred_polls: Cell::new(0),
            next_attempt: Cell::new(1),
            path: RefCell::new(None),
            open_after_lock: RefCell::new(None),
            launch_path: RefCell::new(path.clone()),
            key_file: RefCell::new(None),
            pending_kdf: Cell::new(None),
            // Filled in by a helper thread (see `load_recents`): reading the settings file is not
            // done on the UI thread.
            recents: RefCell::new(Recents::in_memory()),
            accessed: RefCell::default(),
            browsing: RefCell::default(),
            panel: RefCell::default(),
            detail_serial: Cell::new(0),
            list_sync: RefCell::default(),
            row_clicks: RefCell::default(),
            observer: RefCell::default(),
            switch_timer: Timer::default(),
            deferred_timer: Timer::default(),
            cloaked: Cell::new(false),
            cloak_timer: Timer::default(),
            reveal_timer: Timer::default(),
            form_reveal_timer: Timer::default(),
            editing: RefCell::default(),
            generator_settings: RefCell::default(),
            toast_timer: Timer::default(),
            pending_drop: RefCell::default(),
            undo: Cell::new(None),
            undoing: Cell::new(None),
            reselect: Cell::new(None),
            code_timer: Timer::default(),
            form_code_timer: Timer::default(),
            form_code_expiry: Timer::default(),
            form_code_held: Cell::new(false),
            person_back: Cell::new(false),
            create_from: RefCell::new(None),
            detail_code_asked: Cell::new(None),
            file_timer: Timer::default(),
            auto: RefCell::new(AutoLock::new(Settings::default().idle)),
            auto_timer: Timer::default(),
            pending_draft: RefCell::new(Vec::new()),
            closes: RefCell::default(),
            auto_masked: Cell::new(false),
            #[cfg(feature = "selftest")]
            keep_window_on_quit: Cell::new(false),
            #[cfg(feature = "selftest")]
            activity_count: Cell::new(0),
            #[cfg(feature = "selftest")]
            panic_in_notice: Cell::new(false),
            opening_system: Cell::new(None),
            settings_choices: RefCell::new(Vec::new()),
            settings_writer: RefCell::new(None),
            clipboard_time: Cell::new(Settings::default().clipboard),
            browser: RefCell::new(None),
            visibility: OnceCell::new(),
            browser_rows: RefCell::new(Vec::new()),
            theme: Cell::new(Settings::default().theme),
            sidebar_saved: Cell::new(Settings::default().sidebar),
            list_saved: Cell::new(Settings::default().list),
        });

        ui.set_entries(ModelRc::from(rows));
        ui.set_side(ModelRc::from(side));
        ui.set_recents(ModelRc::from(recents_model));

        // The closures hold the app strongly and the app holds the window weakly: no cycle.
        wire!(ui.on_unlock, app, |password, allow_kdf| app
            .unlock(&password, allow_kdf));
        wire!(ui.on_cancel_unlock, app, || app.cancel_opening());
        wire!(ui.on_add_key_file, app, || app.choose_key_file());
        wire!(ui.on_remove_key_file, app, || app.remove_key_file());
        wire!(ui.on_choose_another, app, || app.choose_database());
        wire!(ui.on_pick_recent, app, |index| app.pick_recent(index));
        wire!(ui.on_window_resized, app, || app.window_resized());
        wire!(ui.on_open_database, app, || app.choose_database());
        wire!(ui.on_create_database, app, || app.show_create());
        wire!(ui.on_choose_new_place, app, || app.choose_new_place());
        wire!(ui.on_create, app, |password, again| app
            .create(&password, &again));
        wire!(ui.on_create_password_edited, app, |text| app
            .create_password_edited(&text));
        wire!(ui.on_password_change_submit, app, |current, new, again| app
            .submit_password_change(&current, &new, &again));
        wire!(ui.on_password_change_edited, app, |text| app
            .password_change_edited(&text));
        wire!(ui.on_password_change_cancel, app, || app
            .cancel_password_change());
        wire!(ui.on_back, app, || app.back());
        wire!(ui.on_lock, app, || app.lock());
        wire!(ui.on_open_settings, app, || app.open_settings());
        wire!(ui.on_close_settings, app, || app.close_settings());
        wire!(ui.on_open_shortcuts, app, || app.open_shortcuts());
        wire!(ui.on_close_shortcuts, app, || app.close_shortcuts());
        wire!(ui.on_choose_idle, app, |index| app.choose_idle(index));
        wire!(ui.on_choose_clipboard, app, |index| app
            .choose_clipboard(index));
        wire!(ui.on_choose_theme, app, |index| app.choose_theme(index));
        ui.on_sidebar_fit(|sidebar, list, window| crate::panes::fit(sidebar, list, window).0);
        ui.on_list_fit(|sidebar, list, window| crate::panes::fit(sidebar, list, window).1);
        wire!(ui.on_sidebar_resized, app, || app
            .pane_resized(Pane::Sidebar));
        wire!(ui.on_sidebar_reset, app, || app.reset_pane(Pane::Sidebar));
        wire!(ui.on_list_resized, app, || app.pane_resized(Pane::List));
        wire!(ui.on_list_reset, app, || app.reset_pane(Pane::List));
        wire!(ui.on_activity, app, || app.activity());
        wire!(ui.on_side_clicked, app, |index| app.side_clicked(index));
        wire!(ui.on_side_toggled, app, |index| app.side_toggled(index));
        wire!(ui.on_side_move, app, |delta| app.side_move(delta));
        wire!(ui.on_side_key, app, |right| app.side_key(right));
        wire!(ui.on_group_new, app, || app.new_top_group());
        wire!(ui.on_group_menu, app, |index| app.group_menu(index));
        wire!(ui.on_group_menu_chosen, app, |what| app
            .group_menu_chosen(what));
        wire!(ui.on_group_name_accepted, app, |name| app
            .group_name_accepted(&name));
        wire!(ui.on_group_name_cancelled, app, || app.drop_group_edit());
        wire!(ui.on_group_move_to_top, app, || app.move_to_top());
        wire!(ui.on_group_move_cancelled, app, || app.drop_move());
        wire!(ui.on_query_edited, app, |query| app.query_edited(&query));
        wire!(ui.on_find_key, app, || app
            .list_sync
            .borrow_mut()
            .drop_pending());
        wire!(ui.on_row_selected, app, |index| app.select_row(index));
        wire!(ui.on_copy, app, |what| app.copy(what));
        wire!(ui.on_copy_selection, app, |text, anchor, cursor| app
            .copy_selection(&text, anchor, cursor));
        wire!(ui.on_row_clicked, app, |index| app.row_clicked(index));
        wire!(ui.on_list_copy, app, |what, first_if_none| app
            .list_copy(what, first_if_none));
        wire!(ui.on_toggle_reveal, app, |what| app.toggle_reveal(what));
        wire!(ui.on_open_url, app, || app.open_url());
        Self::wire_editing(ui, &app);
        Self::wire_menubar(ui, &app);
        Self::wire_browsers(ui, &app);

        APP.set(Some(app.clone()));

        // The settings are read here, once, and not on a helper thread: the first frame has to
        // have the theme and the panes' widths, and the idle and clipboard times are in force
        // before anything can use them. The file is small (at most 64 KiB is read of it).
        let read = recent::config_dir().map(|dir| Settings::load(&dir));
        let widths = read.unwrap_or_default();
        app.set_pane_width(Pane::Sidebar, widths.sidebar);
        app.set_pane_width(Pane::List, widths.list);
        if let Some(settings) = read {
            app.set_theme(settings.theme);
            app.theme_new_window();
            app.set_idle(settings.idle);
            app.set_clipboard_time(settings.clipboard);
        }

        // The first screen: the unlock screen of the file on the command line at once; otherwise
        // nothing is drawn until the list of recent databases has been read (a moment).
        ui.set_screen(Screen::Starting);
        if let Some(path) = path {
            app.show_unlock(path);
        }
        app.load_recents();
        // Listening for browsers, if that is on, begins in the first turn of the event loop: it
        // writes files, which the first frame does not wait for.
        Timer::single_shot(Duration::ZERO, || {
            if let Some(app) = current() {
                app.start_browsers();
            }
        });
        app
    }

    /// The window's callbacks for editing (see `editing`).
    fn wire_editing(ui: &MainWindow, app: &Rc<App>) {
        wire!(ui.on_new_entry, app, || app.new_entry());
        wire!(ui.on_edit_entry, app, || app.edit_entry());
        wire!(ui.on_delete_entry, app, || app.delete_entry());
        wire!(ui.on_restore_entry, app, || app.restore_entry());
        wire!(ui.on_undo_delete, app, || app.undo_delete());
        wire!(ui.on_delete_forever, app, || app.delete_forever());
        wire!(ui.on_empty_bin, app, || app.empty_bin());
        wire!(ui.on_banner_action, app, |a| app.banner_action(a));
        wire!(ui.on_confirm_answer, app, |a| app.confirm_answer(a));
        wire!(ui.on_form_save, app, || app.form_save());
        wire!(ui.on_form_copy_password, app, || app.form_copy_password());
        wire!(ui.on_form_cancel, app, || app.form_cancel());
        wire!(ui.on_form_stale_answer, app, |a| app.form_stale_answer(a));
        wire!(ui.on_form_password_edited, app, |text| app
            .form_password_edited(&text));
        wire!(ui.on_form_toggle_reveal, app, |a| app.form_toggle_reveal(a));
        wire!(ui.on_form_otp_action, app, |a| app.form_otp_action(a));
        wire!(ui.on_generator_open, app, |a| app.generator_open(a));
        wire!(ui.on_generator_changed, app, |a| app.generator_changed(a));
        wire!(ui.on_generator_length, app, |a| app.generator_length(a));
        wire!(ui.on_generator_accept, app, || app.generator_accept());
        wire!(ui.on_generator_close, app, || app.generator_close());
        wire!(ui.on_form_otp_edited, app, |text| app
            .form_otp_edited(&text));
        wire!(ui.on_form_field_edited, app, |index, text| app
            .form_field_edited(index, &text));
        wire!(ui.on_form_field_protect, app, |a| app.form_field_protect(a));
        wire!(ui.on_form_add_field, app, || app.form_add_field());
        wire!(ui.on_form_remove_field, app, |a| app.form_remove_field(a));
        wire!(ui.on_form_add_tag, app, |text| app.form_add_tag(&text));
        wire!(ui.on_form_remove_tag, app, |a| app.form_remove_tag(a));
        wire!(ui.on_form_attach, app, || app.form_attach());
        wire!(ui.on_form_attachment_action, app, |a| app
            .form_attachment_action(a));
        wire!(ui.on_form_typed, app, |a| app.form_typed(a));
        wire!(ui.on_quit_requested, app, || app.quit_requested());
        ui.window().on_close_requested({
            let app = app.clone();
            move || app.close_requested()
        });
    }

    /// Read the settings file on a helper thread and hand the list to the UI thread.
    fn load_recents(&self) {
        let Some(dir) = recent::config_dir() else {
            // No config folder: the list lives in memory for this run (see `recent`).
            self.recents_loaded(Recents::in_memory());
            return;
        };
        let started = std::thread::Builder::new()
            .name("recents-load".into())
            .spawn(move || {
                let loaded = Recents::load(dir);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = current() {
                        app.recents_loaded(loaded);
                    }
                });
            });
        if started.is_err() {
            self.recents_loaded(Recents::in_memory());
        }
    }

    fn recents_loaded(&self, loaded: Recents) {
        self.recents.borrow_mut().absorb(loaded);
        let Some(ui) = self.ui.upgrade() else { return };
        match ui.get_screen() {
            // Nothing was chosen yet (or the first-run screen came up before the list did).
            Screen::Starting | Screen::FirstRun => self.show_home(),
            Screen::Unlock => {
                let current = self.path.borrow().clone();
                if let Some(current) = current {
                    // A database named at launch is on screen before the list is read.
                    self.access_remembered(&current);
                    self.fill_recents(&current, dirs::home_dir().as_deref());
                }
            }
            _ => {}
        }
    }

    /// Go back to the unlock screen of the database named on the command line (the self-test).
    #[cfg(feature = "selftest")]
    pub fn reopen_command_line(&self) {
        if let Some(path) = self.launch_path.borrow().clone() {
            self.show_unlock(path);
        }
    }

    /// Note databases as opened before, with the times (Unix seconds) they were opened, oldest
    /// first, in memory only (the self-test: to look at the list of recent databases).
    #[cfg(feature = "selftest")]
    pub fn seed_recents(&self, opened: &[(PathBuf, i64)]) {
        let mut recents = self.recents.borrow_mut();
        for (path, when) in opened {
            recents.touch(path, *when);
        }
    }

    /// Look at the file on disk now, instead of at the next tick (the self-test).
    #[cfg(feature = "selftest")]
    pub fn check_file(&self) {
        self.worker.send(Command::CheckFile);
    }

    /// The file of the open (or about to be opened) database.
    #[cfg(feature = "selftest")]
    pub fn current_path(&self) -> Option<PathBuf> {
        self.path.borrow().clone()
    }

    #[cfg(feature = "selftest")]
    pub fn set_observer(&self, observer: impl FnMut(Observed) + 'static) {
        *self.observer.borrow_mut() = Some(Box::new(observer));
    }

    #[cfg(not(feature = "selftest"))]
    fn observe(&self, _what: Observed) {}

    #[cfg(feature = "selftest")]
    fn observe(&self, what: Observed) {
        // Taken out while it runs, so an observer may call back into the app.
        let taken = self.observer.borrow_mut().take();
        if let Some(mut observer) = taken {
            observer(what);
            let mut slot = self.observer.borrow_mut();
            if slot.is_none() {
                *slot = Some(observer);
            }
        }
    }

    /// The entries on screen, for tests.
    #[cfg(feature = "selftest")]
    pub fn rows(&self) -> &EntryRows {
        &self.rows
    }

    /// Hand the window an answer of the worker, as if it had come (the self-test: drafts that
    /// two locks made before either was told).
    #[cfg(feature = "selftest")]
    pub fn test_apply(&self, event: Event) {
        self.apply(event);
    }

    /// How many drafts that a lock made are waiting to be told.
    #[cfg(feature = "selftest")]
    pub fn test_pending_drafts(&self) -> usize {
        self.pending_draft.borrow().len()
    }

    /// Ask the worker about the drafts that wait to be told (as an unlock does).
    #[cfg(feature = "selftest")]
    pub fn test_announce_drafts(&self) {
        self.announce_pending_draft();
    }

    /// The window got or lost the keyboard: a group name half typed stays through that.
    pub fn set_window_active(&self, active: bool) {
        if let Some(ui) = self.ui.upgrade() {
            ui.set_window_active(active);
        }
    }

    /// Wait for the worker to finish what it does at the end: clear the clipboard if it is still
    /// ours, drop the vault. Called when the window is closed or the app quits.
    pub fn quit(&self) -> bool {
        self.drop_connect_question();
        self.stop_browsers();
        crate::shutdown::now()
    }

    // ---- screens -----------------------------------------------------------------------

    /// Show a screen, in the window that belongs to it: the small one before a database is open,
    /// the main one after. The window is changed first and the screen after, in one step (see
    /// `window_mode` for why). Until the window has the new size (or [`SWITCH_WAIT`] has passed:
    /// the window system may refuse it) the window says it is `switching`, and the screens are
    /// drawn only at a size of their own kind, so the wrong layout is never seen; after that
    /// they are drawn at whatever size the window has.
    fn set_screen(&self, ui: &MainWindow, screen: Screen) {
        let mode = if screen == Screen::Main {
            Mode::Main
        } else {
            Mode::Compact
        };
        let before = self.window_mode.replace(mode);
        if before != mode {
            if before == Mode::Main
                && let Some(size) = window_mode::current_main_size(ui)
            {
                self.main_size.set(size);
            }
            self.begin_switching(ui);
            if window_mode::is_fullscreen(ui) {
                // Leaving full screen is an animation, at whose end the window is put back
                // where it was before it: size and place are given after that.
                window_mode::leave_fullscreen(ui);
                self.deferred_switch.set(Some(mode));
                self.deferred_polls.set(0);
                self.deferred_timer
                    .start(TimerMode::Repeated, FULLSCREEN_POLL, || {
                        if let Some(app) = current() {
                            app.try_deferred_switch();
                        }
                    });
            } else {
                self.deferred_switch.set(None);
                self.deferred_timer.stop();
                self.cloak(ui);
                window_mode::switch(ui, mode, self.main_size.get());
            }
        }
        ui.set_screen(screen);
        // A database that is being left is gone for browsers at once. (One that is being shown
        // is theirs when everything about the unlock is done: see `apply`.)
        if screen != Screen::Main {
            self.hide_from_browsers();
        }
    }

    fn begin_switching(&self, ui: &MainWindow) {
        ui.set_switching(true);
        self.switch_timer
            .start(TimerMode::SingleShot, SWITCH_WAIT, || {
                if let Some(app) = current() {
                    app.end_switching();
                }
            });
    }

    fn end_switching(&self) {
        self.switch_timer.stop();
        if let Some(ui) = self.ui.upgrade() {
            ui.set_switching(false);
        }
    }

    /// The window's size changed: the switch that waited for it is over when it is the kind the
    /// screen asks for, and one that waited for full screen to end goes on.
    fn window_resized(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_switching() && ui.get_size_matches() {
            self.end_switching();
        }
        if self.deferred_switch.get().is_some() {
            // Not from inside the change notification.
            Timer::single_shot(Duration::ZERO, || {
                if let Some(app) = current() {
                    app.try_deferred_switch();
                }
            });
        }
    }

    /// Give the window its size and place if it has left full screen (see [`Self::set_screen`]);
    /// give up after [`FULLSCREEN_POLLS`] looks.
    fn try_deferred_switch(&self) {
        let (Some(mode), Some(ui)) = (self.deferred_switch.get(), self.ui.upgrade()) else {
            self.deferred_timer.stop();
            return;
        };
        if window_mode::is_fullscreen(&ui) {
            let polls = self.deferred_polls.get() + 1;
            self.deferred_polls.set(polls);
            if polls >= FULLSCREEN_POLLS {
                self.deferred_switch.set(None);
                self.deferred_timer.stop();
            }
            return;
        }
        self.deferred_switch.set(None);
        self.deferred_timer.stop();
        self.begin_switching(&ui);
        self.cloak(&ui);
        window_mode::switch(&ui, mode, self.main_size.get());
    }

    /// Take the window off the screen until the screen it changes to is drawn (Windows only, see
    /// `window_mode`). It comes back after [`CLOAK_WAIT`] whatever happens: a window that is
    /// minimised, for one, draws nothing.
    fn cloak(&self, ui: &MainWindow) {
        if !window_mode::set_cloaked(ui, true) {
            return;
        }
        self.cloaked.set(true);
        self.cloak_timer
            .start(TimerMode::SingleShot, CLOAK_WAIT, || {
                if let Some(app) = current() {
                    app.uncloak();
                }
            });
    }

    fn uncloak(&self) {
        self.cloak_timer.stop();
        if self.cloaked.replace(false)
            && let Some(ui) = self.ui.upgrade()
        {
            window_mode::set_cloaked(&ui, false);
        }
    }

    /// The window has drawn a frame. The first one with the screen that it was cloaked for puts it
    /// back, a turn of the event loop later: the frame is handed to the system after this.
    #[cfg_attr(not(any(windows, feature = "selftest")), allow(dead_code))]
    pub fn frame_drawn(&self) {
        let drawn = self
            .ui
            .upgrade()
            .is_some_and(|ui| !ui.get_switching() && ui.get_content_visible());
        if self.cloaked.get() && drawn {
            Timer::single_shot(Duration::ZERO, || {
                if let Some(app) = current() {
                    app.uncloak();
                }
            });
        }
    }

    /// The screen to be on when no database was named: the unlock screen of the most recent
    /// database, or the first-run screen when none is remembered.
    fn show_home(&self) {
        let last = self.recents.borrow().most_recent().map(|r| r.path.clone());
        match last {
            Some(path) => self.show_unlock(path),
            None => self.show_first_run(),
        }
    }

    pub fn show_first_run(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        self.drop_connect_question();
        *self.phase.borrow_mut() = Phase::Closed;
        ui.set_error(SharedString::new());
        ui.set_busy(false);
        ui.set_drag_over(false);
        self.set_screen(&ui, Screen::FirstRun);
    }

    /// The unlock screen for a database file.
    pub fn show_unlock(&self, path: PathBuf) {
        let Some(ui) = self.ui.upgrade() else { return };
        // The password field is about to take the keys: a browser's question does not stay.
        self.drop_connect_question();
        *self.phase.borrow_mut() = Phase::Closed;
        // Another database than the screen was for: what was typed for the first is not carried
        // to the second (nor shown). The same one again (a retry, cancel, or the screen after a
        // lock) keeps the screen as it is.
        if self.path.borrow().as_ref() != Some(&path) {
            ui.set_reset_password_ticket(ui.get_reset_password_ticket().wrapping_add(1));
            // The line about the last lock is about the database that was locked.
            autolocking::show_lock_note(&ui, "");
        }
        // Before anything looks at the file.
        self.access_remembered(&path);
        let home = dirs::home_dir();
        ui.set_file_name(file_name_of(&path).as_str().into());
        // The folder or the cloud service now; "changed N ago" follows when the helper thread has
        // looked at the file (a file on a network mount can take its time to answer).
        ui.set_where_line(
            present::where_line(&path, home.as_deref(), None, now_unix())
                .as_str()
                .into(),
        );
        self.look_at_file_time(path.clone());
        ui.set_key_file_name(SharedString::new());
        ui.set_error(SharedString::new());
        ui.set_kdf_prompt(false);
        ui.set_busy(false);
        *self.key_file.borrow_mut() = None;
        self.pending_kdf.set(None);
        self.fill_recents(&path, home.as_deref());
        *self.path.borrow_mut() = Some(path);
        self.refresh_keyboard();
        self.set_screen(&ui, Screen::Unlock);
        bump_focus(&ui);
    }

    /// In the sandbox a database picked in an earlier run is reached through its bookmark.
    fn access_remembered(&self, path: &Path) {
        if !bookmark::sandboxed()
            || self
                .accessed
                .borrow()
                .iter()
                .any(|(known, _)| known == path)
        {
            return;
        }
        let bookmark = self
            .recents
            .borrow()
            .items()
            .iter()
            .find(|r| r.path == path)
            .and_then(|r| r.bookmark.clone());
        let Some((access, now_at, stale)) = bookmark.and_then(|b| bookmark::resolve(&b)) else {
            return;
        };
        self.accessed
            .borrow_mut()
            .push((path.to_path_buf(), access));
        if stale && let Some(fresh) = bookmark::create(&now_at) {
            self.recents.borrow_mut().set_bookmark(path, Some(fresh));
            self.save_recents();
        }
    }

    /// When was the file last changed? Asked on a helper thread; the answer completes the
    /// unlock screen's line if that screen is still for the same file.
    fn look_at_file_time(&self, path: PathBuf) {
        let _ = std::thread::Builder::new()
            .name("file-time".into())
            .spawn(move || {
                let modified = std::fs::metadata(&path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| i64::try_from(d.as_secs()).unwrap_or(0));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = current() {
                        app.file_time_known(&path, modified);
                    }
                });
            });
    }

    fn file_time_known(&self, path: &Path, modified: Option<i64>) {
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_screen() != Screen::Unlock || self.path.borrow().as_deref() != Some(path) {
            return;
        }
        let home = dirs::home_dir();
        ui.set_where_line(
            present::where_line(path, home.as_deref(), modified, now_unix())
                .as_str()
                .into(),
        );
    }

    fn fill_recents(&self, current: &Path, home: Option<&Path>) {
        let items = recent_items(self.recents.borrow().items(), current, home, now_unix());
        if let Some(ui) = self.ui.upgrade() {
            let place = items
                .iter()
                .position(|r| r.current)
                .map_or(-1, |i| i as i32);
            ui.set_current_recent(place);
        }
        self.recents_model.set_vec(items);
    }

    pub fn show_create(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        // Not while a database is being opened or is open.
        if !matches!(*self.phase.borrow(), Phase::Closed) {
            return;
        }
        // Taken now: `create` puts the new file in `path` before it is known to succeed.
        *self.create_from.borrow_mut() = if ui.get_screen() == Screen::Unlock {
            self.path.borrow().clone()
        } else {
            None
        };
        ui.set_error(SharedString::new());
        ui.set_busy(false);
        ui.set_new_path(SharedString::new());
        ui.set_create_error_field(0);
        ui.set_create_strength_level(0);
        ui.set_create_strength_text(SharedString::new());
        self.drop_connect_question();
        self.refresh_keyboard();
        self.set_screen(&ui, Screen::Create);
    }

    fn back(&self) {
        if matches!(*self.phase.borrow(), Phase::Opening { .. }) {
            return;
        }
        let from = self.create_from.borrow_mut().take();
        match from {
            Some(path) => self.show_unlock(path),
            None => self.show_home(),
        }
    }

    /// A database was chosen (dialog, drop, recent list): go to its unlock screen.
    pub fn open_path(&self, path: PathBuf) {
        if matches!(*self.phase.borrow(), Phase::Opening { .. } | Phase::Open) {
            return;
        }
        self.show_unlock(path);
    }

    /// A row of the list of recent databases was clicked (the rows are `recent_items`, in the
    /// order of the list). The row of the database that is shown already does nothing.
    fn pick_recent(&self, index: i32) {
        let path = usize::try_from(index).ok().and_then(|i| {
            self.recents
                .borrow()
                .items()
                .get(i)
                .map(|r| r.path.clone())
                .filter(|path| self.path.borrow().as_ref() != Some(path))
        });
        if let Some(path) = path {
            self.open_path(path);
        }
    }

    // ---- opening -----------------------------------------------------------------------

    /// The password arrives as a Slint string and leaves as a wiped-on-drop buffer. The unlock
    /// screen keeps its own copy in the text field until the database is open (or the user
    /// edits it): see the report for what that means.
    fn unlock(&self, password: &str, allow_kdf: bool) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !matches!(*self.phase.borrow(), Phase::Closed) {
            return;
        }
        let Some(path) = self.path.borrow().clone() else {
            return;
        };
        let id = self.begin_opening(&ui);
        let allow = if allow_kdf {
            self.pending_kdf.get()
        } else {
            None
        };
        let cancel = self.cancel_flag();
        self.worker.send(Command::Unlock(UnlockRequest {
            id,
            path,
            password: Zeroizing::new(password.to_owned()),
            key_file: self.key_file.borrow().clone(),
            allow_kdf: allow,
            cancel,
        }));
    }

    fn begin_opening(&self, ui: &MainWindow) -> u64 {
        let id = self.next_attempt.get();
        self.next_attempt.set(id + 1);
        *self.phase.borrow_mut() = Phase::Opening {
            id,
            cancel: Arc::new(AtomicBool::new(false)),
        };
        ui.set_error(SharedString::new());
        ui.set_kdf_prompt(false);
        ui.set_busy(true);
        id
    }

    fn cancel_flag(&self) -> Arc<AtomicBool> {
        match &*self.phase.borrow() {
            Phase::Opening { cancel, .. } => cancel.clone(),
            _ => Arc::new(AtomicBool::new(false)),
        }
    }

    fn cancel_opening(&self) {
        let phase = std::mem::replace(&mut *self.phase.borrow_mut(), Phase::Closed);
        self.opening_system.set(None);
        self.closes.borrow_mut().end_session();
        if let Phase::Opening { cancel, .. } = phase {
            cancel.store(true, Ordering::SeqCst);
        }
        if let Some(ui) = self.ui.upgrade() {
            ui.set_busy(false);
            bump_focus(&ui);
        }
    }

    fn create(&self, password: &str, again: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !matches!(*self.phase.borrow(), Phase::Closed) {
            return;
        }
        let path = ui.get_new_path().trim().to_owned();
        if path.is_empty() {
            ui.set_create_error_field(1);
            ui.set_error("Choose where to keep the new database.".into());
            return;
        }
        if password.is_empty() {
            ui.set_create_error_field(2);
            ui.set_error("Type a master password.".into());
            return;
        }
        if password != again {
            ui.set_create_error_field(3);
            ui.set_error("The two passwords are not the same.".into());
            return;
        }
        let path = match new_database_path(&path) {
            Ok(path) => path,
            Err(message) => {
                ui.set_create_error_field(1);
                ui.set_error(message.into());
                return;
            }
        };
        *self.path.borrow_mut() = Some(path.clone());
        let id = self.begin_opening(&ui);
        let cancel = self.cancel_flag();
        self.worker.send(Command::Create(CreateRequest {
            id,
            path,
            password: Zeroizing::new(password.to_owned()),
            cancel,
        }));
    }

    // ---- native dialogs ----------------------------------------------------------------

    /// A native file dialog. It opens on the UI thread's event loop and does not block it.
    fn choose_database(&self) {
        // Not while a database is being opened or is open: the answer would be dropped anyway.
        if matches!(*self.phase.borrow(), Phase::Opening { .. } | Phase::Open) {
            return;
        }
        let Some(ui) = self.ui.upgrade() else { return };
        let dialog = over_window(database_picker(), &ui);
        let weak = Rc::downgrade(&current().expect("the app is installed"));
        let _ = slint::spawn_local(async move {
            if let (Some(file), Some(app)) = (dialog.pick_file().await, weak.upgrade()) {
                app.open_path(file.path().to_path_buf());
            }
        });
    }

    fn choose_key_file(&self) {
        if !matches!(*self.phase.borrow(), Phase::Closed) {
            return;
        }
        // The dialog does not block the window on every system: the answer belongs to the
        // database that was shown when it was opened, and only to it.
        let target = self.path.borrow().clone();
        let Some(ui) = self.ui.upgrade() else { return };
        let dialog = over_window(
            rfd::AsyncFileDialog::new().set_title("Choose a key file"),
            &ui,
        );
        let weak = Rc::downgrade(&current().expect("the app is installed"));
        let _ = slint::spawn_local(async move {
            if let (Some(file), Some(app)) = (dialog.pick_file().await, weak.upgrade()) {
                app.key_file_chosen(target, file.path().to_path_buf());
            }
        });
    }

    /// The key file dialog answered; dropped if the screen has moved on meanwhile.
    fn key_file_chosen(&self, target: Option<PathBuf>, path: PathBuf) {
        let on_unlock = self
            .ui
            .upgrade()
            .is_some_and(|ui| ui.get_screen() == Screen::Unlock);
        if on_unlock
            && matches!(*self.phase.borrow(), Phase::Closed)
            && *self.path.borrow() == target
        {
            self.set_key_file(path);
        }
    }

    pub fn set_key_file(&self, path: PathBuf) {
        if let Some(ui) = self.ui.upgrade() {
            ui.set_key_file_name(file_name_of(&path).as_str().into());
        }
        *self.key_file.borrow_mut() = Some(path);
    }

    fn remove_key_file(&self) {
        *self.key_file.borrow_mut() = None;
        if let Some(ui) = self.ui.upgrade() {
            ui.set_key_file_name(SharedString::new());
        }
    }

    fn choose_new_place(&self) {
        if !matches!(*self.phase.borrow(), Phase::Closed) {
            return;
        }
        let Some(ui) = self.ui.upgrade() else { return };
        let dialog = rfd::AsyncFileDialog::new()
            .set_title("Create a database")
            .set_file_name("Passwords.kdbx")
            .add_filter("KeePass database", &["kdbx"]);
        let dialog = over_window(dialog, &ui);
        let weak = Rc::downgrade(&current().expect("the app is installed"));
        let _ = slint::spawn_local(async move {
            if let (Some(file), Some(app)) = (dialog.save_file().await, weak.upgrade())
                && let Some(ui) = app.ui.upgrade()
                && ui.get_screen() == Screen::Create
                && matches!(*app.phase.borrow(), Phase::Closed)
            {
                ui.set_new_path(file.path().to_string_lossy().as_ref().into());
            }
        });
    }

    // ---- the main screen: what the user does ---------------------------------------------

    fn lock(&self) {
        if !matches!(*self.phase.borrow(), Phase::Open) {
            return;
        }
        // The worker saves what is unsaved first, drops the vault, and says so (`Event::Closed`);
        // the screen follows then. A save that does not work asks the person (see `editing`).
        self.open_after_lock.borrow_mut().take();
        self.leave(Intent::Lock);
    }

    /// Forget everything about the open database on this side.
    fn close_main(&self, ui: &MainWindow) {
        self.set_drag_over(false);
        *self.phase.borrow_mut() = Phase::Closed;
        self.open_after_lock.borrow_mut().take();
        self.rows.clear();
        self.side.set_vec(Vec::new());
        *self.browsing.borrow_mut() = Browsing::default();
        self.panel.borrow_mut().reset();
        self.list_sync.borrow_mut().reset();
        self.reveal_timer.stop();
        self.code_timer.stop();
        self.file_timer.stop();
        self.toast_timer.stop();
        self.auto_closed();
        self.close_settings_quietly(ui);
        self.close_password_change_quietly(ui);
        self.reset_editing(ui);
        self.clear_group_name(ui);
        ui.set_group_editing(false);
        ui.set_reveal_side_row(-1);
        ui.set_group_move_title(SharedString::new());
        ui.set_group_move_top(SharedString::new());
        self.shut_generator(ui);
        ui.set_toast(SharedString::new());
        self.drop_undo();
        self.undoing.set(None);
        self.reselect.set(None);
        ui.set_has_detail(false);
        ui.set_detail(DetailData::default());
        ui.set_current_row(-1);
        ui.set_count_text(SharedString::new());
        ui.set_empty_text(SharedString::new());
        ui.set_status_text(SharedString::new());
        self.hide_from_browsers();
    }

    fn side_clicked(&self, index: i32) {
        let moved_at = self.browsing.borrow().moved_at;
        if click_after_move(moved_at, Instant::now()) {
            return;
        }
        // While a group is moved, a click says where to and selects nothing.
        if self.browsing.borrow().moving.is_some() {
            self.move_to_line(index);
            return;
        }
        let target = usize::try_from(index).ok().and_then(|i| {
            self.browsing
                .borrow()
                .lines
                .get(i)
                .and_then(|l| l.target.clone())
        });
        if let Some(target) = target {
            self.select_target(target);
        }
    }

    fn select_target(&self, target: Target) {
        self.drop_group_edit();
        self.show_target(target);
    }

    /// Select a group of the "Groups" tree, opening the groups that hold it; "All entries" if
    /// it has no row.
    fn show_group(&self, group: GroupId) {
        let mut opened = Vec::new();
        let target = {
            let b = &mut *self.browsing.borrow_mut();
            match b.sidebar.groups.iter().position(|g| g.id == group) {
                Some(index) => {
                    for at in ancestors(&b.sidebar.groups, index) {
                        if let Some(open) = b.expanded.get_mut(at)
                            && !std::mem::replace(open, true)
                        {
                            opened.push(b.sidebar.groups[at].id);
                        }
                    }
                    Target::Group { index }
                }
                None => Target::All,
            }
        };
        for group in opened {
            self.worker.send(Command::SetExpanded {
                group,
                expanded: true,
            });
        }
        self.select_target(target);
    }

    /// As [`App::select_target`], without giving up a move.
    fn show_target(&self, target: Target) {
        {
            let mut b = self.browsing.borrow_mut();
            b.picks += 1;
            b.scope_target = Some(target);
            // A place picked by hand is listed: what was typed goes.
            b.query.clear();
        }
        // A copy key that was waiting for the list of the old scope is not for the new one.
        self.list_sync.borrow_mut().drop_pending();
        // The search box is emptied too (it keeps its own text).
        if let Some(ui) = self.ui.upgrade() {
            ui.set_clear_search_ticket(ui.get_clear_search_ticket().wrapping_add(1));
        }
        self.rebuild_side();
        self.browse_search();
    }

    fn side_toggled(&self, index: i32) {
        let Some(target) = usize::try_from(index)
            .ok()
            .and_then(|i| self.browsing.borrow().lines.get(i)?.target.clone())
        else {
            return;
        };
        // A name half typed is given up (the rows are about to move); a move goes on.
        self.drop_group_name();
        // (The rows as they are before this one opens or closes.)
        let over = {
            let b = self.browsing.borrow();
            let at = usize::try_from(index).unwrap_or_default();
            selection_after_close(&b.lines, at, b.scope_target.as_ref())
        };
        let toggled = toggle_open(&mut self.browsing.borrow_mut(), &target);
        let Some((group, expanded)) = toggled else {
            return;
        };
        // The vault remembers it (quietly: it is not a change to save).
        self.worker.send(Command::SetExpanded { group, expanded });
        match over {
            Some(closed) if !expanded => self.show_target(closed),
            _ => self.rebuild_side(),
        }
    }

    /// Up or down in the sidebar: the next item row becomes the selection.
    fn side_move(&self, delta: i32) {
        let target = {
            let b = self.browsing.borrow();
            next_side_target(&b.lines, b.scope_target.as_ref(), delta)
        };
        if let Some(target) = target {
            self.select_target(target);
        }
    }

    /// Right or left in the sidebar, on the selected row: see [`side_right`] and [`side_left`].
    /// True when the focus is to go to the list; the window moves it, as only it can.
    fn side_key(&self, right: bool) -> bool {
        let key = {
            let b = self.browsing.borrow();
            let decide = if right { side_right } else { side_left };
            decide(&b.lines, b.scope_target.as_ref())
        };
        match key {
            SideKey::Toggle(line) => {
                if let Ok(line) = i32::try_from(line) {
                    self.side_toggled(line);
                }
            }
            SideKey::Select(target) => self.select_target(target),
            SideKey::ToList => return true,
            SideKey::Nothing => {}
        }
        false
    }

    fn query_edited(&self, query: &str) {
        // The person is typing: Cmd+Z is the search box's own undo again.
        if let Some(ui) = self.ui.upgrade() {
            ui.set_undo_key(false);
        }
        self.drop_move();
        {
            let mut b = self.browsing.borrow_mut();
            b.picks += 1;
            b.query = query.to_owned();
        }
        // Any edit of the search text takes back a copy key that was waiting for a list: the person
        // typed on, so they moved on, and a copy they did not press Enter for is worse than none.
        self.list_sync.borrow_mut().drop_pending();
        self.browse_search();
    }

    /// Ask for the list again as it is (after a save, a deletion, a merge): the selection stays if
    /// it is listed and nothing is chosen for the person.
    fn browse(&self) {
        self.request_list(false);
    }

    /// Ask for a list because what is searched changed (a letter typed, another scope): its answer
    /// may highlight the top match (see `panel::after_list`).
    fn browse_search(&self) {
        self.request_list(true);
    }

    fn request_list(&self, search_change: bool) {
        let view = {
            let b = self.browsing.borrow();
            View {
                scope: b.scope(),
                query: b.query.clone(),
                seq: if search_change {
                    self.list_sync.borrow_mut().ask_search()
                } else {
                    self.list_sync.borrow_mut().ask()
                },
            }
        };
        self.worker.send(Command::Browse(view));
    }

    fn select_row(&self, index: i32) {
        // A row chosen by hand (a click, Up, Down, Esc) is the person's answer to what is on the
        // screen: a copy key that was waiting for a list is not carried out after it.
        self.list_sync.borrow_mut().drop_pending();
        self.drop_group_edit();
        self.browsing.borrow_mut().picks += 1;
        let id = usize::try_from(index).ok().and_then(|i| self.rows.id_at(i));
        self.set_selected(id);
    }

    /// A click on a row, after `select_row` has chosen it. The second click of a double click
    /// copies the password as Enter does, but never waits for a list on its way: the row that
    /// was clicked is known, and the next list may put another entry on the selection.
    fn row_clicked(&self, index: i32) {
        let Some(id) = usize::try_from(index).ok().and_then(|i| self.rows.id_at(i)) else {
            return;
        };
        if !self.row_clicks.borrow_mut().click(id, Instant::now()) {
            return;
        }
        if let Some(field) = self.field_for(1) {
            self.run_list_copy(ListCopy {
                field,
                first_if_none: false,
                had_row: true,
            });
        }
    }

    /// The shell chooses a row itself, as if the person had pressed Down onto it: the row is
    /// highlighted, its details are asked for, and the list is scrolled so that it is in view.
    /// As with Down, the entry view keeps showing the old entry until the new one's details
    /// arrive.
    fn highlight_row(&self, ui: &MainWindow, row: usize) {
        let Some(id) = self.rows.id_at(row) else {
            return;
        };
        ui.set_current_row(i32::try_from(row).unwrap_or(0));
        self.set_selected(Some(id));
        self.scroll_to_current_row(ui);
    }

    /// Scroll the list so that the current row is in view (the owner chose it, not a key in the
    /// list, which does it itself).
    fn scroll_to_current_row(&self, ui: &MainWindow) {
        ui.set_reveal_row_ticket(ui.get_reveal_row_ticket().wrapping_add(1));
    }

    fn set_selected(&self, id: Option<EntryId>) {
        // Revealed text goes at once; the panel keeps showing the old entry until the new one's
        // details arrive, and copy and reveal keep acting on that old entry (see `panel`).
        self.forget_revealed();
        self.panel.borrow_mut().select(id);
        self.worker.send(Command::Select(id));
    }

    /// Hide what is shown revealed, and drop it from the window.
    fn forget_revealed(&self) {
        self.reveal_timer.stop();
        let had = self.panel.borrow_mut().hide_all();
        if !had {
            return;
        }
        self.hide_in_window(None);
    }

    /// Take revealed text out of the window: the given field, or all of them.
    fn hide_in_window(&self, only: Option<&Field>) {
        if let Some(ui) = self.ui.upgrade() {
            let positions: Vec<Field> = self
                .browsing
                .borrow()
                .detail_fields
                .iter()
                .map(|f| f.field.clone())
                .collect();
            let mut detail = ui.get_detail();
            if only.is_none() || only == Some(&Field::Password) {
                detail.password_shown = false;
                detail.password_text = SharedString::new();
            }
            for i in 0..detail.fields.row_count() {
                let wanted = only.is_none_or(|field| positions.get(i) == Some(field));
                if wanted
                    && let Some(mut item) = detail.fields.row_data(i)
                    && item.shown
                {
                    item.shown = false;
                    item.value = SharedString::new();
                    detail.fields.set_row_data(i, item);
                }
            }
            ui.set_detail(detail);
        }
    }

    /// Which field a number from the entry view stands for.
    fn field_for(&self, what: i32) -> Option<Field> {
        match what {
            1 => Some(Field::Password),
            2 => Some(Field::Code),
            3 => Some(Field::UserName),
            4 => Some(Field::Url),
            5 => Some(Field::Notes),
            n if n >= 100 => {
                let i = usize::try_from(n - 100).ok()?;
                self.browsing
                    .borrow()
                    .detail_fields
                    .get(i)
                    .map(|f| f.field.clone())
            }
            _ => None,
        }
    }

    /// Copy, reveal and open-address act on the entry the panel shows, not on the row chosen
    /// last: between choosing a row and its details arriving the panel still shows the old entry.
    fn shown_entry(&self) -> Option<EntryId> {
        self.panel.borrow().shown()
    }

    fn copy(&self, what: i32) {
        // A button of the entry view is a different answer to the screen than the key that waits.
        self.list_sync.borrow_mut().drop_pending();
        let (Some(entry), Some(field)) = (self.shown_entry(), self.field_for(what)) else {
            return;
        };
        self.worker.send(Command::Copy { entry, field });
    }

    /// Cmd+C on a selection in the entry view's notes: `text` is what is shown there, and the
    /// two offsets are the selection's ends in it.
    fn copy_selection(&self, text: &str, anchor: i32, cursor: i32) {
        self.list_sync.borrow_mut().drop_pending();
        if self.shown_entry().is_none() {
            return;
        }
        if let Some(part) = selected_part(text, anchor, cursor) {
            self.worker
                .send(Command::CopySelection(vault::Secret::from(part)));
        }
    }

    /// A copy key of the list (Enter, Shift+Enter and the Cmd+ chords). Unlike the buttons of the
    /// entry view, which act on the entry the panel shows, these act on the row that is
    /// highlighted: that is the entry the person is looking at in the list, it is known at once
    /// (the details of it may still be on their way), and the copy needs no details. Returns
    /// whether the key was taken (Enter with an empty list that is not about to change is left
    /// alone).
    ///
    /// When the list on screen is not yet the answer to the latest request (the person typed and
    /// pressed Enter before the vault answered) the copy is not carried out on the old list: it is
    /// kept and carried out when the answer is applied (see `panel::ListSync` for the rules).
    fn list_copy(&self, what: i32, first_if_none: bool) -> bool {
        let Some(field) = self.field_for(what) else {
            return false;
        };
        if !matches!(*self.phase.borrow(), Phase::Open) {
            return false;
        }
        let (waiting, listed) = (
            !self.list_sync.borrow().is_current(),
            self.rows.id_at(0).is_some(),
        );
        let had_row = self.panel.borrow().selected().is_some();
        let ready = self.list_sync.borrow_mut().copy_asked(ListCopy {
            field,
            first_if_none,
            had_row,
        });
        if let Some(copy) = ready {
            self.run_list_copy(copy);
        }
        waiting || listed
    }

    /// Carry out a copy key of the list on the row that is highlighted now.
    fn run_list_copy(&self, copy: ListCopy) {
        let Some(ui) = self.ui.upgrade() else { return };
        // The form, a dialog and a question have the keys while they are up, and the list is
        // not what the person is using.
        if ui.get_editing()
            || ui.get_has_settings()
            || ui.get_has_shortcuts()
            || ui.get_has_confirm()
            || ui.get_generator().open
            || ui.get_has_password_change()
        {
            return;
        }
        // Read the selection first: a borrow held in the `match` head would still be held in the
        // arms, and highlighting a row borrows the panel again.
        let selected = self.panel.borrow().selected();
        let entry = match copy.target(selected) {
            CopyTarget::Selected(entry) => entry,
            CopyTarget::FirstRow => {
                // Enter with nothing highlighted takes the first row, as Down would.
                self.highlight_row(&ui, 0);
                let Some(entry) = self.panel.borrow().selected() else {
                    return;
                };
                entry
            }
            CopyTarget::Nothing => return,
        };
        self.worker.send(Command::Copy {
            entry,
            field: copy.field,
        });
    }

    fn toggle_reveal(&self, what: i32) {
        self.list_sync.borrow_mut().drop_pending();
        let (Some(entry), Some(field)) = (self.shown_entry(), self.field_for(what)) else {
            return;
        };
        let shown = self.panel.borrow().is_revealed(&field);
        if shown {
            self.hide(&field);
        } else {
            self.worker.send(Command::Reveal { entry, field });
        }
    }

    fn hide(&self, field: &Field) {
        self.panel.borrow_mut().hide(field);
        self.hide_in_window(Some(field));
        self.arm_reveal_timer();
    }

    /// One timer, set to the earliest deadline among the revealed fields.
    fn arm_reveal_timer(&self) {
        let next = self.panel.borrow().next_deadline();
        match next {
            None => self.reveal_timer.stop(),
            Some(at) => {
                let weak = self.ui.clone();
                self.reveal_timer.start(
                    TimerMode::SingleShot,
                    at.saturating_duration_since(Instant::now()),
                    move || {
                        if weak.upgrade().is_some()
                            && let Some(app) = current()
                        {
                            app.hide_expired();
                        }
                    },
                );
            }
        }
    }

    fn hide_expired(&self) {
        let due = self.panel.borrow_mut().expire(Instant::now());
        for field in &due {
            self.hide_in_window(Some(field));
        }
        self.arm_reveal_timer();
    }

    fn open_url(&self) {
        self.list_sync.borrow_mut().drop_pending();
        let Some(ui) = self.ui.upgrade() else { return };
        // The address of the panel (the entry it shows), checked again here.
        let url = ui.get_detail().url.to_string();
        if self.shown_entry().is_none() || !ui.get_has_detail() || !present::is_web_url(&url) {
            return;
        }
        // The system may take its time to start the browser: not on the UI thread.
        let url = url.trim().to_owned();
        let _ = std::thread::Builder::new()
            .name("open-url".into())
            .spawn(move || {
                if let Err(message) = open_address(&url) {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = current() {
                            app.toast(&message);
                        }
                    });
                }
            });
    }

    fn toast(&self, text: &str) {
        self.show_toast(text, None);
    }

    /// Show a notice; with `undo` it has the Undo button and stays longer. Any notice replaces
    /// the one before, and its Undo with it.
    fn show_toast(&self, text: &str, undo: Option<BinItem>) {
        let Some(ui) = self.ui.upgrade() else { return };
        ui.set_toast(text.into());
        self.undo.set(undo);
        ui.set_toast_undo(undo.is_some());
        // Cmd+Z is the delete's until the search text is edited (see `query_edited`).
        ui.set_undo_key(undo.is_some());
        let times = if undo.is_some() { UNDO_TOAST_TIMES } else { 1 };
        let weak = self.ui.clone();
        self.toast_timer
            .start(TimerMode::SingleShot, toast_for() * times, move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_toast(SharedString::new());
                    ui.set_toast_undo(false);
                    ui.set_undo_key(false);
                }
                if let Some(app) = current() {
                    app.undo.set(None);
                }
            });
    }

    /// The pending undo is given up; the text of its notice stays until its time is over.
    fn drop_undo(&self) {
        if self.undo.take().is_some()
            && let Some(ui) = self.ui.upgrade()
        {
            ui.set_toast_undo(false);
            ui.set_undo_key(false);
        }
    }

    // ---- what the worker says ----------------------------------------------------------

    fn apply(&self, event: Event) {
        let Some(ui) = self.ui.upgrade() else { return };
        // A late answer (a toast about a copy, a file check, a list) must not show up on a screen
        // it does not belong to.
        if !applies(&self.phase.borrow(), &event) {
            return;
        }
        self.apply_event(&ui, event);
        // Whatever the answer changed (an unlock, a lock that ended, one that did not).
        self.sync_browser_state();
    }

    fn apply_event(&self, ui: &MainWindow, event: Event) {
        match event {
            Event::Unlocked(unlocked) => self.apply_unlocked(ui, unlocked),
            Event::UnlockFailed { id, failure } => {
                if !self.is_opening(id) {
                    return;
                }
                *self.phase.borrow_mut() = Phase::Closed;
                self.opening_system.set(None);
                self.closes.borrow_mut().end_session();
                ui.set_busy(false);
                if failure.wrong_credentials {
                    ui.set_error("Wrong password or key file. Try again.".into());
                } else if let Some(request) = failure.kdf {
                    self.pending_kdf.set(Some(request));
                    ui.set_kdf_prompt(true);
                    ui.set_error(
                        format!(
                            "{}. Opening it can take a long time and use a lot of memory.",
                            failure.message
                        )
                        .as_str()
                        .into(),
                    );
                } else {
                    // On the create screen the place is framed when what failed is the file or its
                    // place; any other failure has its message and no frame.
                    ui.set_create_error_field(i32::from(failure.about_place));
                    ui.set_error(failure.message.as_str().into());
                }
                // The text stays in the field, selected, ready to be typed over.
                bump_focus(ui);
                self.observe(Observed::UnlockFailed);
            }
            Event::List(listing) => {
                if matches!(*self.phase.borrow(), Phase::Open) {
                    self.apply_list(ui, listing);
                }
            }
            Event::Detail(detail) => {
                if matches!(*self.phase.borrow(), Phase::Open) {
                    self.apply_detail(ui, detail);
                }
            }
            Event::Revealed {
                entry,
                field,
                secret,
            } => {
                let new = self
                    .panel
                    .borrow_mut()
                    .reveal(entry, field.clone(), Instant::now());
                if new {
                    self.apply_revealed(ui, field, secret.expose());
                }
            }
            Event::Code(code) => self.apply_code(ui, code),
            Event::Copied { field, clears_in } => {
                let what = match field {
                    Field::Password => "Password copied",
                    Field::Code => "Code copied",
                    Field::UserName => "Username copied",
                    _ => "Copied",
                };
                self.toast(&format!("{what} · clears in {} s", clears_in.as_secs()));
                self.observe(Observed::Copied);
            }
            Event::CopyFailed(message) => {
                self.toast(&message);
                self.observe(Observed::CopyFailed);
            }
            Event::ClipboardCleared(cleared) => {
                if cleared == clipboard::Cleared::GaveUp {
                    // Shown whatever the screen: the user needs to know the secret may be there.
                    self.toast("Could not clear the clipboard. Copy something else to replace it.");
                }
                self.observe(Observed::ClipboardCleared(cleared));
            }
            Event::FileState(state) => {
                if state == FileState::Same {
                    // The file is as this vault knows it: a master key that was changed and put
                    // back, or a file that was merged after all.
                    self.file_is_as_known();
                }
                ui.set_status_text(
                    match state {
                        FileState::Same => "Saved",
                        FileState::Changed => "File changed on disk",
                        FileState::Missing => "File not found",
                    }
                    .into(),
                );
                self.observe(Observed::FileState(state));
            }
            Event::Locked => {}
            Event::SavedAs { path, file_name } => self.apply_saved_as(ui, path, file_name),
            Event::PasswordChanged => self.apply_password_changed(ui),
            Event::PasswordNotChanged(why) => self.apply_password_not_changed(ui, why),
            other => self.apply_editing(ui, other),
        }
    }

    fn is_opening(&self, attempt: u64) -> bool {
        matches!(&*self.phase.borrow(), Phase::Opening { id, .. } if *id == attempt)
    }

    fn apply_unlocked(&self, ui: &MainWindow, unlocked: Unlocked) {
        if !self.is_opening(unlocked.id) {
            // Cancelled in the meantime: let the worker drop what it opened.
            self.worker.send(Command::Discard(unlocked.id));
            return;
        }
        *self.phase.borrow_mut() = Phase::Open;
        self.create_from.borrow_mut().take();
        // The list that opens a database is request number 0 (see `panel::ListSync`).
        self.list_sync.borrow_mut().reset();
        self.remember(&unlocked.path);
        *self.path.borrow_mut() = Some(unlocked.path.clone());
        {
            let mut b = self.browsing.borrow_mut();
            *b = Browsing::default();
            b.expanded = unlocked.sidebar.groups.iter().map(|g| g.expanded).collect();
            b.sidebar = unlocked.sidebar;
            b.scope_target = Some(Target::All);
            b.file_name = unlocked.file_name.clone();
        }
        self.rebuild_side();
        ui.set_file_name(unlocked.file_name.as_str().into());
        ui.set_busy(false);
        ui.set_error(SharedString::new());
        autolocking::show_lock_note(ui, "");
        ui.set_status_text("Saved".into());
        self.set_screen(ui, Screen::Main);
        self.auto_opened();
        // The draft that an automatic lock made, if there is one for this database.
        self.announce_pending_draft();
        self.start_file_timer();
        self.observe(Observed::Unlocked {
            open_time: unlocked.open_time,
        });
        // A sleep or a screen lock that came while this was being unlocked: lock at once.
        if let Some(reason) = self.opening_system.take() {
            if self.closes.borrow().auto_reason().is_some() {
                // The worker was asked to lock when the sleep came, and does it right after the
                // unlock: the window only follows.
                self.auto_lock_sent_already(ui, reason);
            } else {
                self.system_event(reason);
            }
        }
    }

    /// Look at the file on disk every few seconds while the database is open.
    fn start_file_timer(&self) {
        let weak = self.ui.clone();
        self.file_timer
            .start(TimerMode::Repeated, FILE_CHECK_EVERY, move || {
                if weak.upgrade().is_some()
                    && let Some(app) = current()
                {
                    app.worker.send(Command::CheckFile);
                }
            });
    }

    /// Ask for the list again as it is, the way a save or a deletion does (the self-test: what a
    /// list that is only refreshed does to the selection).
    #[cfg(feature = "selftest")]
    pub fn refresh_list(&self) {
        self.browse();
    }

    /// Stop looking at the file by itself, and start again (the self-test: a change that has to
    /// be found by a save, not by the next look).
    #[cfg(feature = "selftest")]
    pub fn pause_file_checks(&self) {
        self.file_timer.stop();
    }

    #[cfg(feature = "selftest")]
    pub fn resume_file_checks(&self) {
        self.start_file_timer();
    }

    /// Note the database as the most recently opened and write the settings file, on a helper
    /// thread. A settings file that cannot be written is not worth stopping the user for.
    fn remember(&self, path: &Path) {
        let bookmark = bookmark::sandboxed()
            .then(|| bookmark::create(path))
            .flatten();
        {
            let mut recents = self.recents.borrow_mut();
            recents.touch(path, now_unix());
            recents.set_bookmark(path, bookmark);
        }
        self.save_recents();
    }

    fn save_recents(&self) {
        let mut snapshot = self.recents.borrow().clone();
        let _ = std::thread::Builder::new()
            .name("recents-save".into())
            .spawn(move || {
                let _ = snapshot.save();
            });
    }

    fn rebuild_side(&self) {
        let (lines, rows, header) = {
            let b = self.browsing.borrow();
            let mut lines = side_lines(&b.sidebar, &b.expanded, b.group_edit.as_ref());
            let header = b.moving.and_then(|moving| {
                show_moving(&mut lines, &b.sidebar, moving);
                move_header(&b.sidebar, moving)
            });
            let rows: Vec<SideRow> = lines
                .iter()
                .map(|line| SideRow {
                    kind: i32::from(line.target.is_some() || line.edit),
                    disabled: line.disabled,
                    add: b.moving.is_none()
                        && line.target.is_none()
                        && line.label == GROUPS_CAPTION,
                    menu: line.menu,
                    editing: line.edit,
                    icon: line.icon,
                    label: line.label.as_str().into(),
                    count: line.count.map_or_else(SharedString::new, |n| {
                        present::format_count(n as usize).into()
                    }),
                    depth: line.depth,
                    chevron: match line.chevron {
                        None => 0,
                        Some(false) => 1,
                        Some(true) => 2,
                    },
                    selected: line.target.is_some() && line.target == b.scope_target,
                    quiet: line.quiet,
                })
                .collect();
            (lines, rows, header)
        };
        let editing = lines.iter().any(|l| l.edit);
        let lost = {
            let mut b = self.browsing.borrow_mut();
            b.lines = lines;
            // No row to type it in (it is under a group that is closed now): it is over.
            !editing && b.group_edit.take().is_some()
        };
        self.side.set_vec(rows);
        if let Some(ui) = self.ui.upgrade() {
            // A row to scroll to was a row of the lines before these.
            ui.set_reveal_side_row(-1);
            if lost {
                self.clear_group_name(&ui);
            }
            ui.set_group_editing(editing);
            let header = header.unwrap_or_default();
            ui.set_group_move_title(header.title.as_str().into());
            ui.set_group_move_top(header.top.unwrap_or_default().as_str().into());
        }
    }

    fn apply_list(&self, ui: &MainWindow, listing: Listing) {
        let started = Instant::now();
        let (count, empty) = {
            let b = self.browsing.borrow();
            let bin_holds_groups = !b.sidebar.bin_groups.is_empty();
            list_texts(&listing, &b.scope_label(), bin_holds_groups)
        };
        // A lock that is on its way (or blocked) must not get a row chosen, nor a password put
        // on the clipboard, by a listing that was in flight: the entry view was emptied for it.
        let closing = self.closing();
        let answers_search = self.list_sync.borrow_mut().picks(listing.view.seq);
        let search_change = picks_top_match(answers_search, closing, &listing.view.query);
        let seq = listing.view.seq;
        let found = listing.entries.len();
        self.rows.replace(listing.entries);
        // Keep the selection if the entry is still in the list; otherwise there is none. When the
        // person changed what is searched, the top match is chosen for them (see `after_list`).
        let selected = self.panel.borrow().selected();
        let kept = selected.and_then(|id| self.rows.position_of(id));
        match after_list(kept, search_change, found) {
            AfterList::Keep(row) => {
                ui.set_current_row(row as i32);
                if answers_search {
                    self.scroll_to_current_row(ui);
                }
            }
            // The entry view is not blanked: the old entry stays until the new one's details
            // arrive, as when Down is pressed.
            AfterList::First => self.highlight_row(ui, 0),
            AfterList::Nothing => {
                ui.set_current_row(-1);
                if selected.is_some() {
                    self.forget_revealed();
                    self.panel.borrow_mut().list_changed(false);
                    ui.set_has_detail(false);
                    self.code_timer.stop();
                }
            }
        }
        // An entry that Undo brought back is selected, where it can be seen.
        if let Some(wanted) = self.reselect.take()
            && !closing
        {
            let picks = self.browsing.borrow().picks;
            let row = self.rows.position_of(wanted.entry);
            match reselect_step(wanted, seq, picks, row) {
                ReselectStep::Wait => self.reselect.set(Some(wanted)),
                ReselectStep::Select(row) => self.highlight_row(ui, row),
                // Not in what is listed here: go to the group it is back in.
                ReselectStep::GoTo(group) => {
                    self.show_group(group);
                    self.reselect.set(Some(Reselect {
                        group: None,
                        seq: self.list_sync.borrow().asked(),
                        picks: self.browsing.borrow().picks,
                        ..wanted
                    }));
                }
                ReselectStep::Drop => {}
            }
        }
        // A copy key that was waiting for this list runs on the row that is highlighted now,
        // unless a lock is on its way.
        let due = {
            let mut sync = self.list_sync.borrow_mut();
            sync.arrived(seq);
            sync.due()
        };
        if let Some(copy) = due
            && !closing
        {
            self.run_list_copy(copy);
        }
        {
            let b = self.browsing.borrow();
            // The bin's whole list: not one group of it (emptying takes the whole bin), and not
            // the matches of a query (spaces alone are none).
            ui.set_in_bin_list(
                matches!(b.scope_target, Some(Target::Bin(_)))
                    && listing.view.query.trim().is_empty(),
            );
            ui.set_bin_has_entries(has_something_to_empty(&b.sidebar));
        }
        ui.set_count_text(count.as_str().into());
        ui.set_empty_text(empty.as_str().into());
        self.observe(Observed::Listed {
            vault_time: listing.took,
            apply_time: started.elapsed(),
        });
    }

    fn apply_detail(&self, ui: &MainWindow, detail: Option<Detail>) {
        match detail {
            Some(detail) if self.panel.borrow_mut().detail_arrived(detail.id) => {
                // The panel is rebuilt hidden: nothing stays revealed, nor is a timer left for it.
                self.reveal_timer.stop();
                let data = self.detail_data(&detail);
                self.browsing.borrow_mut().detail_fields = detail.fields;
                ui.set_detail(data);
                ui.set_has_detail(true);
                if detail.code.is_some() {
                    let weak = self.ui.clone();
                    self.detail_code_asked.set(None);
                    self.code_timer
                        .start(TimerMode::Repeated, Duration::from_secs(1), move || {
                            if weak.upgrade().is_some()
                                && let Some(app) = current()
                                && let Some(id) = app.shown_entry()
                                && app.detail_code_due()
                            {
                                app.worker.send(Command::RefreshCode(id));
                            }
                        });
                } else {
                    self.code_timer.stop();
                }
            }
            // Stale (another row was chosen since).
            Some(_) => return,
            None => {
                self.panel.borrow_mut().nothing_shown();
                self.reveal_timer.stop();
                self.code_timer.stop();
                ui.set_has_detail(false);
            }
        }
        self.observe(Observed::Detailed);
    }

    fn detail_data(&self, detail: &Detail) -> DetailData {
        let title = if detail.title.is_empty() {
            rows::UNTITLED
        } else {
            detail.title.as_str()
        };
        let mut footer = String::new();
        if let Some(modified) = detail.modified {
            footer = format!("Changed {}", present::format_date(modified));
        }
        if detail.versions > 0 {
            if !footer.is_empty() {
                footer.push_str(" · ");
            }
            footer.push_str(&format!(
                "{} earlier version{}",
                detail.versions,
                if detail.versions == 1 { "" } else { "s" }
            ));
        }
        let fields: Vec<FieldItem> = detail
            .fields
            .iter()
            .map(|f| FieldItem {
                name: f.name.as_str().into(),
                value: f.value.as_str().into(),
                protected: f.protected,
                shown: false,
            })
            .collect();
        self.detail_serial
            .set(self.detail_serial.get().wrapping_add(1));
        DetailData {
            serial: self.detail_serial.get(),
            title: title.into(),
            letter: rows::letter_of(title).as_str().into(),
            icon: rows::tile_icon_of(title, &detail.url),
            group_path: detail.group_path.as_str().into(),
            username: detail.username.as_str().into(),
            has_password: detail.has_password,
            password_shown: false,
            password_text: SharedString::new(),
            url: detail.url.as_str().into(),
            can_open_url: present::is_web_url(&detail.url),
            notes: detail.notes.as_str().into(),
            tags: ModelRc::new(VecModel::from(
                detail
                    .tags
                    .iter()
                    .map(|t| SharedString::from(t.as_str()))
                    .collect::<Vec<_>>(),
            )),
            fields: ModelRc::new(VecModel::from(fields)),
            attachments: ModelRc::new(VecModel::from(
                detail
                    .attachments
                    .iter()
                    .map(|(name, size)| AttachItem {
                        name: name.as_str().into(),
                        size: present::format_size(*size).as_str().into(),
                    })
                    .collect::<Vec<_>>(),
            )),
            has_code: detail.code.is_some(),
            code_text: detail
                .code
                .as_ref()
                .map_or_else(SharedString::new, |c| c.text.as_str().into()),
            code_seconds: detail.code.as_ref().map_or(0, |c| c.seconds as i32),
            footer: footer.as_str().into(),
            in_bin: detail.in_bin,
        }
    }

    /// Is a request for the entry pane's code due? Only one is on its way at a time (a worker
    /// that is busy with a save does not get one every second); one that has had no answer for
    /// ten seconds is sent again.
    fn detail_code_due(&self) -> bool {
        if self
            .detail_code_asked
            .get()
            .is_some_and(|at| at.elapsed() < Duration::from_secs(10))
        {
            return false;
        }
        self.detail_code_asked.set(Some(Instant::now()));
        true
    }

    fn apply_code(&self, ui: &MainWindow, code: CodeLine) {
        // The form of this entry (it has its own code, whatever the list and the entry pane show).
        if self.apply_form_code(ui, &code) {
            self.observe(Observed::FormCode);
        }
        if !self.panel.borrow().is_shown(code.entry) {
            return;
        }
        self.detail_code_asked.set(None);
        let mut detail = ui.get_detail();
        detail.code_text = code.text.as_str().into();
        detail.code_seconds = code.seconds as i32;
        ui.set_detail(detail);
        self.observe(Observed::Code);
    }

    fn apply_revealed(&self, ui: &MainWindow, field: Field, text: &str) {
        let mut detail = ui.get_detail();
        match &field {
            Field::Password => {
                detail.password_shown = true;
                detail.password_text = text.into();
            }
            other => {
                let at = self
                    .browsing
                    .borrow()
                    .detail_fields
                    .iter()
                    .position(|f| &f.field == other);
                let Some(i) = at else {
                    self.panel.borrow_mut().hide(&field);
                    return;
                };
                let Some(mut item) = detail.fields.row_data(i) else {
                    self.panel.borrow_mut().hide(&field);
                    return;
                };
                item.shown = true;
                item.value = text.into();
                detail.fields.set_row_data(i, item);
            }
        }
        ui.set_detail(detail);
        // Hide again after a while, whatever else happens: each field on its own deadline.
        self.arm_reveal_timer();
        self.observe(Observed::Revealed);
    }
}

impl Browsing {
    fn scope(&self) -> Scope {
        match &self.scope_target {
            None | Some(Target::All) => Scope::All,
            Some(Target::Codes) => Scope::Codes,
            Some(Target::Group { index }) => {
                let g = &self.sidebar.groups[*index];
                Scope::Group {
                    id: g.id,
                    deep: !g.direct_only,
                }
            }
            Some(Target::Tag(tag)) => Scope::Tag(tag.clone()),
            Some(Target::Bin(id)) => Scope::Bin(*id),
            Some(Target::BinGroup(id)) => Scope::BinGroup(*id),
        }
    }

    /// The name of the scope as the sidebar shows it.
    fn scope_label(&self) -> String {
        match &self.scope_target {
            None | Some(Target::All) => "All entries".into(),
            Some(Target::Codes) => "Codes".into(),
            Some(Target::Group { index }) => self.sidebar.groups[*index].name.clone(),
            Some(Target::Tag(tag)) => format!("tag {tag}"),
            Some(Target::Bin(_)) => "Recycle Bin".into(),
            Some(Target::BinGroup(id)) => self
                .sidebar
                .bin_groups
                .iter()
                .find(|g| g.id == *id)
                .map_or_else(|| "Recycle Bin".into(), |g| g.name.clone()),
        }
    }
}

/// Hand a web address to the system's browser. The error is the notice to show. Not through
/// `/usr/bin/open`, which is not reliable in the sandbox.
#[cfg(target_os = "macos")]
fn open_address(address: &str) -> Result<(), String> {
    use objc2_app_kit::NSWorkspace;
    use objc2_foundation::{NSString, NSURL};
    let opened = objc2::rc::autoreleasepool(|_| {
        // Parsed first: `NSURL` of older systems refuses an address that is not ASCII.
        let address = url::Url::parse(address).ok()?;
        let address = NSURL::URLWithString(&NSString::from_str(address.as_str()))?;
        NSWorkspace::sharedWorkspace()
            .openURL(&address)
            .then_some(())
    });
    opened.ok_or_else(|| "Cannot open the address".to_owned())
}

#[cfg(not(target_os = "macos"))]
fn open_address(address: &str) -> Result<(), String> {
    open::that_detached(address).map_err(|error| format!("Cannot open the address: {error}"))
}

/// Open or close the group of a sidebar row: what the vault is to remember of it, or `None` for a
/// row that does not open. The "Groups" tree keeps what is open beside the sidebar; the recycle
/// bin's rows keep it in the sidebar itself.
fn toggle_open(b: &mut Browsing, target: &Target) -> Option<(GroupId, bool)> {
    match target {
        Target::Group { index } => {
            let open = !b.expanded.get(*index)?;
            b.expanded[*index] = open;
            Some((b.sidebar.groups.get(*index)?.id, open))
        }
        Target::Bin(id) => {
            b.sidebar.bin_expanded = !b.sidebar.bin_expanded;
            Some((*id, b.sidebar.bin_expanded))
        }
        Target::BinGroup(id) => {
            let group = b.sidebar.bin_groups.iter_mut().find(|g| g.id == *id)?;
            group.expanded = !group.expanded;
            Some((*id, group.expanded))
        }
        Target::All | Target::Codes | Target::Tag(_) => None,
    }
}

/// Whether "Empty the bin" would delete anything: entries, or groups that hold none.
fn has_something_to_empty(sidebar: &Sidebar) -> bool {
    sidebar.bin.is_some_and(|(_, count)| count > 0) || !sidebar.bin_groups.is_empty()
}

/// The row at `at` of `lines`, when the row `selected` is somewhere below it: what is selected
/// once that row is closed, as the selected row is then hidden.
fn selection_after_close(
    lines: &[SideLine],
    at: usize,
    selected: Option<&Target>,
) -> Option<Target> {
    let closed = lines.get(at)?;
    let hidden = lines[at + 1..]
        .iter()
        .take_while(|line| line.depth > closed.depth)
        .any(|line| line.target.is_some() && line.target.as_ref() == selected);
    hidden.then(|| closed.target.clone()).flatten()
}

/// The group a new entry is asked for in: the one that is selected in "Groups". `None` (the
/// root group) anywhere else, a group of the recycle bin included.
fn new_entry_group(target: Option<&Target>, sidebar: &Sidebar) -> Option<GroupId> {
    match target {
        Some(Target::Group { index }) => sidebar.groups.get(*index).map(|g| g.id),
        _ => None,
    }
}

/// The row Up or Down in the sidebar goes to: `delta` item rows from the current one, stopping at
/// the first and the last. `None` when there is no item row at all (an empty sidebar).
fn next_side_target(lines: &[SideLine], current: Option<&Target>, delta: i32) -> Option<Target> {
    let items: Vec<&Target> = lines.iter().filter_map(|l| l.target.as_ref()).collect();
    let last = i64::try_from(items.len().checked_sub(1)?).ok()?;
    let at = items
        .iter()
        .position(|t| Some(*t) == current)
        .map_or(0, |i| i as i64);
    let next = (at + i64::from(delta)).clamp(0, last);
    items.get(usize::try_from(next).ok()?).map(|t| (*t).clone())
}

/// What Right or Left in the sidebar does.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SideKey {
    /// Open or close the group on this line, as its chevron does.
    Toggle(usize),
    Select(Target),
    /// Move the keyboard focus to the list, as Return does (only Right asks for it).
    ToList,
    Nothing,
}

/// Right: a closed group with groups in it opens. On anything else, an open group included, and
/// when no row is selected, the focus goes on to the list; Down is the way into the groups below.
fn side_right(lines: &[SideLine], current: Option<&Target>) -> SideKey {
    let Some(at) = lines
        .iter()
        .position(|l| current.is_some() && l.target.as_ref() == current)
    else {
        return SideKey::ToList;
    };
    match lines[at].chevron {
        Some(false) => SideKey::Toggle(at),
        Some(true) | None => SideKey::ToList,
    }
}

/// Left, the way back: an open group closes (and stays selected); on any other row the selection
/// goes to the group that holds it, the nearest group above that is less deep. Rows that are in no
/// group (the library, the top groups, the tags, the recycle bin) stay as they are.
fn side_left(lines: &[SideLine], current: Option<&Target>) -> SideKey {
    let Some(at) = lines
        .iter()
        .position(|l| current.is_some() && l.target.as_ref() == current)
    else {
        return SideKey::Nothing;
    };
    if lines[at].chevron == Some(true) {
        return SideKey::Toggle(at);
    }
    lines[..at]
        .iter()
        .rev()
        .filter(|l| l.depth < lines[at].depth)
        .find_map(|l| match &l.target {
            Some(parent @ (Target::Group { .. } | Target::Bin(_) | Target::BinGroup(_))) => {
                Some(SideKey::Select(parent.clone()))
            }
            _ => None,
        })
        .unwrap_or(SideKey::Nothing)
}

/// The path typed for a new database, made into one: it has to be absolute (a bare name would be
/// made in whatever folder the app happens to run in), and gets `.kdbx` when it has no extension.
fn new_database_path(typed: &str) -> Result<PathBuf, &'static str> {
    let mut path = PathBuf::from(typed.trim());
    if !path.is_absolute() || path.file_name().is_none() {
        return Err("Choose a folder: use “Choose where…” or type the full path.");
    }
    if path.extension().is_none() {
        path.set_extension("kdbx");
    }
    Ok(path)
}

const GROUPS_CAPTION: &str = "Groups";

// The menus of a sidebar row (`SideRow::menu`; the window has the words).
const MENU_NONE: i32 = 0;
const MENU_NEW: i32 = 1;
const MENU_ALL: i32 = 2;
const MENU_NEW_RENAME: i32 = 3;
/// "Restore": a group in the recycle bin.
const MENU_RESTORE: i32 = 4;

/// What a row of one of those menus does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MenuChoice {
    NewSubgroup,
    Rename,
    Move,
    Delete,
    Restore,
}

/// The row `what` (counted from 0) of the menu `menu`, in the order the window lists them.
fn menu_choice(menu: i32, what: i32) -> Option<MenuChoice> {
    let rows: &[MenuChoice] = match menu {
        MENU_NEW => &[MenuChoice::NewSubgroup],
        MENU_ALL => &[
            MenuChoice::NewSubgroup,
            MenuChoice::Rename,
            MenuChoice::Move,
            MenuChoice::Delete,
        ],
        MENU_NEW_RENAME => &[
            MenuChoice::NewSubgroup,
            MenuChoice::Rename,
            MenuChoice::Move,
        ],
        MENU_RESTORE => &[MenuChoice::Restore],
        _ => &[],
    };
    rows.get(usize::try_from(what).ok()?).copied()
}

/// Which groups of `sidebar.groups` the group `moving` can go into (the root group's own row
/// among them): not itself, not a group below it, not the group it is in, and nothing in the
/// recycle bin.
fn move_destinations(sidebar: &Sidebar, moving: GroupId) -> Vec<bool> {
    let groups = &sidebar.groups;
    let Some(at) = groups.iter().position(|g| g.id == moving) else {
        return vec![false; groups.len()];
    };
    // The group it is in: a row above it, or the root group.
    let parent = ancestors(groups, at)
        .first()
        .map(|&i| groups[i].id)
        .or_else(|| sidebar.root.as_ref().map(|(id, _)| *id));
    let end = at + 1 + subgroups_of(groups, at) as usize;
    groups
        .iter()
        .enumerate()
        .map(|(i, g)| !g.in_bin && !(at..end).contains(&i) && Some(g.id) != parent)
        .collect()
}

/// Whether a move that is being picked still has its group, outside the recycle bin.
fn move_survives(moving: GroupId, sidebar: &Sidebar) -> bool {
    sidebar.groups.iter().any(|g| g.id == moving && !g.in_bin)
}

/// The sidebar's lines while `moving` is moved: every row that is not a destination is
/// disabled, and there are no menus.
fn show_moving(lines: &mut [SideLine], sidebar: &Sidebar, moving: GroupId) {
    let destinations = move_destinations(sidebar, moving);
    for line in lines {
        line.menu = MENU_NONE;
        line.disabled = match line.target {
            Some(Target::Group { index }) => !destinations.get(index).copied().unwrap_or(false),
            Some(_) => true,
            None => false,
        };
    }
}

/// What is pinned above the sidebar's rows while a group is moved.
#[derive(Debug, Default, PartialEq, Eq)]
struct MoveHeader {
    /// The strip's first line.
    title: String,
    /// The name on the top group's row, when one is needed: the tree has no row for the top
    /// group (it has no entries of its own), and the moved group is not in it already.
    top: Option<String>,
}

fn move_header(sidebar: &Sidebar, moving: GroupId) -> Option<MoveHeader> {
    let group = sidebar.groups.iter().find(|g| g.id == moving)?;
    let name = editing::named_as(&group.name, "this group");
    let listed = sidebar.groups.iter().any(|g| g.direct_only);
    let top = sidebar
        .root
        .as_ref()
        .filter(|_| !listed && group.depth > 0)
        .map(|(_, root)| {
            if root.is_empty() {
                "Top level".to_owned()
            } else {
                root.clone()
            }
        });
    Some(MoveHeader {
        title: format!("Move {name} into…"),
        top,
    })
}

/// The group a click on the sidebar line `line` picks as the destination, with its place in
/// `Sidebar::groups`: none for a disabled row and for a row that is not a group.
fn picked_on_line(lines: &[SideLine], sidebar: &Sidebar, line: i32) -> Option<(usize, GroupId)> {
    let line = lines.get(usize::try_from(line).ok()?)?;
    match line.target {
        Some(Target::Group { index }) if !line.disabled => {
            Some((index, sidebar.groups.get(index)?.id))
        }
        _ => None,
    }
}

/// The group a click on the pinned top row picks, while that row is up.
fn picked_top(sidebar: &Sidebar, moving: GroupId) -> Option<GroupId> {
    move_header(sidebar, moving)?.top?;
    sidebar.root.as_ref().map(|(id, _)| *id)
}

/// Whether a click on a sidebar row is the rest of the double click that picked a destination:
/// the rows move back as the pick is sent, so it would select whatever is under the pointer now.
fn click_after_move(moved_at: Option<Instant>, now: Instant) -> bool {
    moved_at.is_some_and(|at| now.saturating_duration_since(at) < Duration::from_millis(500))
}

/// What is selected once the sidebar is `sidebar`: the same place, by name and not by position
/// (`old_group`: the id of the group that was selected), else "All entries". A group of the
/// recycle bin that has left it (restored) is followed into the "Groups" tree; one that is gone
/// (the bin was emptied) leaves the bin's row selected.
fn target_after(current: Option<Target>, old_group: Option<GroupId>, sidebar: &Sidebar) -> Target {
    let bin = || sidebar.bin.map_or(Target::All, |(id, _)| Target::Bin(id));
    let in_tree = |id: GroupId| sidebar.groups.iter().position(|g| g.id == id);
    match current {
        Some(Target::Group { .. }) => old_group
            .and_then(in_tree)
            .map_or(Target::All, |index| Target::Group { index }),
        Some(Target::Tag(tag)) => {
            if sidebar.tags.iter().any(|t| t.name == tag) {
                Target::Tag(tag)
            } else {
                Target::All
            }
        }
        Some(Target::Bin(_)) => bin(),
        Some(Target::BinGroup(id)) => match in_tree(id) {
            Some(index) => Target::Group { index },
            None if sidebar.bin_groups.iter().any(|g| g.id == id) => Target::BinGroup(id),
            None => bin(),
        },
        other => other.unwrap_or(Target::All),
    }
}

/// A new sidebar in place of the old one: see [`carry_over`].
struct Carried {
    sidebar: Sidebar,
    expanded: Vec<bool>,
    target: Target,
    /// Groups opened here, for the vault to remember.
    opened: Vec<GroupId>,
}

/// What stays as it was when the sidebar changes: what is open, by group and not by place (in
/// either tree, as a group may have gone from one to the other), and what is selected (see
/// [`target_after`]). A selected group that was restored is brought into view.
fn carry_over(
    old: &Sidebar,
    old_expanded: &[bool],
    selected: Option<Target>,
    mut sidebar: Sidebar,
) -> Carried {
    let mut was_open: HashMap<GroupId, bool> = old
        .groups
        .iter()
        .zip(old_expanded)
        .map(|(g, open)| (g.id, *open))
        .collect();
    was_open.extend(old.bin_groups.iter().map(|g| (g.id, g.expanded)));
    if let Some((bin, _)) = old.bin {
        was_open.insert(bin, old.bin_expanded);
    }
    let open = |id: GroupId, stored: bool| was_open.get(&id).copied().unwrap_or(stored);
    for group in &mut sidebar.bin_groups {
        group.expanded = open(group.id, group.expanded);
    }
    if let Some((bin, _)) = sidebar.bin {
        sidebar.bin_expanded = open(bin, sidebar.bin_expanded);
    }
    let mut expanded: Vec<bool> = sidebar
        .groups
        .iter()
        .map(|g| open(g.id, g.expanded))
        .collect();
    let was_in_bin = matches!(selected, Some(Target::BinGroup(_)));
    let old_group = match selected {
        Some(Target::Group { index }) => old.groups.get(index).map(|g| g.id),
        _ => None,
    };
    let target = target_after(selected, old_group, &sidebar);
    let mut opened = Vec::new();
    if was_in_bin && let Target::Group { index } = target {
        for at in ancestors(&sidebar.groups, index) {
            if !std::mem::replace(&mut expanded[at], true) {
                opened.push(sidebar.groups[at].id);
            }
        }
    }
    Carried {
        sidebar,
        expanded,
        target,
        opened,
    }
}

/// The groups that hold the one at `index`, as places in `groups`.
fn ancestors(groups: &[GroupItem], index: usize) -> Vec<usize> {
    let mut depth = groups[index].depth;
    let mut found = Vec::new();
    for (at, group) in groups[..index].iter().enumerate().rev() {
        if group.depth < depth && !group.direct_only {
            depth = group.depth;
            found.push(at);
        }
    }
    found
}

/// The right-click menu of a row of the "Groups" tree (see `SideRow::menu`). The root group's own
/// row is never renamed or deleted, a group that holds the recycle bin is not deleted, and the
/// bin (where it is not a row of its own) and what is in it take none of these.
fn group_menu_kind(group: &GroupItem) -> i32 {
    if group.in_bin {
        MENU_NONE
    } else if group.direct_only {
        MENU_NEW
    } else if group.holds_bin {
        MENU_NEW_RENAME
    } else {
        MENU_ALL
    }
}

/// How many groups are below the one at `index`, at any depth.
fn subgroups_of(groups: &[GroupItem], index: usize) -> u32 {
    let depth = groups[index].depth;
    let below = groups[index + 1..].iter().take_while(|g| g.depth > depth);
    u32::try_from(below.count()).unwrap_or(u32::MAX)
}

/// Whether a name that is being typed still has its group (or its new group's parent).
fn edit_survives(edit: GroupEdit, sidebar: &Sidebar) -> bool {
    let there = |id: GroupId| sidebar.groups.iter().any(|g| g.id == id);
    match edit {
        GroupEdit::New { parent } => parent.is_none_or(there),
        GroupEdit::Rename { group } => there(group),
    }
}

/// An entry to select once a list that has it can be there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Reselect {
    entry: EntryId,
    /// The group to go to if the list does not have it (`None`: gone there already).
    group: Option<GroupId>,
    /// The number of the list request that was made for it: older lists are not looked at.
    seq: u64,
    /// `Browsing::picks` then: what the person picks later comes first.
    picks: u64,
}

/// What a list does about a [`Reselect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReselectStep {
    Wait,
    Select(usize),
    GoTo(GroupId),
    Drop,
}

/// `row`: where the list numbered `seq` has the entry, if it has.
fn reselect_step(wanted: Reselect, seq: u64, picks: u64, row: Option<usize>) -> ReselectStep {
    if picks != wanted.picks {
        ReselectStep::Drop
    } else if seq < wanted.seq {
        ReselectStep::Wait
    } else if let Some(row) = row {
        ReselectStep::Select(row)
    } else {
        wanted.group.map_or(ReselectStep::Drop, ReselectStep::GoTo)
    }
}

/// Whether a new group that has arrived is gone to: only if the person has picked and typed
/// nothing since it was sent.
fn follows_new_group(sent_at: Option<u64>, picks: u64) -> bool {
    sent_at == Some(picks)
}

/// The sidebar as lines: the library, the groups that are visible (a collapsed group hides what is
/// below it), the tags, and the recycle bin apart and quiet, with the groups in it under it when
/// it is open.
///
/// Left out on purpose: "Favourites" and "Weak or reused" of the mockup, because the vault has no
/// such list yet and the shell must not compute them.
fn side_lines(sidebar: &Sidebar, expanded: &[bool], edit: Option<&GroupEdit>) -> Vec<SideLine> {
    let item = |target, label: &str, icon, count| SideLine {
        target: Some(target),
        label: label.to_owned(),
        icon,
        count,
        depth: 0,
        chevron: None,
        quiet: false,
        menu: 0,
        edit: false,
        disabled: false,
    };
    let caption = |label: &str| SideLine {
        target: None,
        label: label.to_owned(),
        icon: 0,
        count: None,
        depth: 0,
        chevron: None,
        quiet: false,
        menu: 0,
        edit: false,
        disabled: false,
    };
    let mut lines = vec![
        caption("Library"),
        item(Target::All, "All entries", 1, Some(sidebar.all)),
        item(Target::Codes, "Codes", 2, Some(sidebar.codes)),
    ];
    // The caption is always there: it carries the "New group" button.
    lines.push(caption(GROUPS_CAPTION));
    // The field of a new group: the last child of its parent, after everything below it.
    let new_row = |depth: u32| SideLine {
        icon: 3,
        depth: depth as i32,
        edit: true,
        ..caption("")
    };
    // Where the new row goes (before the group at this index), and how deep it is.
    let new_at = match edit {
        Some(GroupEdit::New { parent }) => {
            let groups = &sidebar.groups;
            match parent {
                None => Some((groups.len(), 0)),
                Some(id) => groups.iter().position(|g| g.id == *id).map(|at| {
                    let depth = groups[at].depth;
                    let below = groups[at + 1..]
                        .iter()
                        .take_while(|g| g.depth > depth)
                        .count();
                    (at + 1 + below, depth + 1)
                }),
            }
        }
        _ => None,
    };
    let mut hidden_below: Option<u32> = None;
    // The new row is drawn only where its parent's row is.
    let new_parent = match edit {
        Some(GroupEdit::New { parent }) => *parent,
        _ => None,
    };
    let mut parent_shown = new_parent.is_none();
    for (index, group) in sidebar.groups.iter().enumerate() {
        if let Some((at, depth)) = new_at
            && at == index
            && parent_shown
        {
            lines.push(new_row(depth));
        }
        if let Some(depth) = hidden_below {
            if group.depth > depth && !group.direct_only {
                continue;
            }
            hidden_below = None;
        }
        let open = expanded.get(index).copied().unwrap_or(false);
        parent_shown |= new_parent == Some(group.id);
        if group.has_children && !open {
            hidden_below = Some(group.depth);
        }
        lines.push(SideLine {
            target: Some(Target::Group { index }),
            label: group.name.clone(),
            icon: 3,
            count: Some(group.count),
            depth: group.depth as i32,
            chevron: group.has_children.then_some(open),
            quiet: false,
            menu: group_menu_kind(group),
            edit: matches!(edit, Some(GroupEdit::Rename { group: id }) if *id == group.id),
            disabled: false,
        });
    }
    if let Some((at, depth)) = new_at
        && at == sidebar.groups.len()
        && parent_shown
    {
        lines.push(new_row(depth));
    }
    if !sidebar.tags.is_empty() {
        lines.push(caption("Tags"));
        for tag in &sidebar.tags {
            lines.push(item(
                Target::Tag(tag.name.clone()),
                &tag.name,
                4,
                Some(tag.count),
            ));
        }
    }
    if let Some((id, count)) = sidebar.bin {
        lines.push(caption(""));
        let open = sidebar.bin_expanded;
        lines.push(SideLine {
            quiet: true,
            chevron: (!sidebar.bin_groups.is_empty()).then_some(open),
            ..item(Target::Bin(id), "Recycle Bin", 5, Some(count))
        });
        let mut hidden_below: Option<u32> = (!open).then_some(0);
        for group in &sidebar.bin_groups {
            if let Some(depth) = hidden_below {
                if group.depth > depth {
                    continue;
                }
                hidden_below = None;
            }
            if group.has_children && !group.expanded {
                hidden_below = Some(group.depth);
            }
            lines.push(SideLine {
                depth: group.depth as i32,
                chevron: group.has_children.then_some(group.expanded),
                quiet: true,
                menu: MENU_RESTORE,
                ..item(
                    Target::BinGroup(group.id),
                    &group.name,
                    3,
                    Some(group.count),
                )
            });
        }
    }
    lines
}

/// The count line and the empty-state text for a list.
fn list_texts(listing: &Listing, scope_label: &str, bin_holds_groups: bool) -> (String, String) {
    let shown = listing.entries.len();
    let query = listing.view.query.trim();
    if query.is_empty() {
        let empty = match &listing.view.scope {
            Scope::All => "No entries yet.".to_owned(),
            // Only groups are in it: they are under its row, so it is not empty.
            Scope::Bin(_) if bin_holds_groups => "No entries in the Recycle Bin.".to_owned(),
            Scope::Bin(_) => "The recycle bin is empty.".to_owned(),
            _ => format!("No entries in {scope_label}."),
        };
        // With nothing typed the list is the scope, so the vault's count of the scope is the count.
        return (present::entries_text(listing.scope_count as usize), empty);
    }
    let found = format!("{} found", present::format_count(shown));
    // A query that was limited to where the person stands names the place.
    if listing.in_place {
        (
            format!("{found} in {scope_label}"),
            format!("Nothing matches “{query}” in {scope_label}."),
        )
    } else {
        (found, format!("Nothing matches “{query}”."))
    }
}

/// The dialog that chooses a database to open.
/// The file dialog as one of the window's own (Windows): it stays in front of the window, which
/// takes no keys or clicks until it is closed. On macOS the panel is the application's modal one.
fn over_window(dialog: rfd::AsyncFileDialog, ui: &MainWindow) -> rfd::AsyncFileDialog {
    #[cfg(windows)]
    {
        use slint::winit_030::WinitWindowAccessor;
        let mut dialog = Some(dialog);
        let owned = ui
            .window()
            .with_winit_window(|w| dialog.take().map(|d| d.set_parent(w)))
            .flatten();
        owned.or(dialog).expect("the dialog is in one of the two")
    }
    #[cfg(not(windows))]
    {
        let _ = ui;
        dialog
    }
}

fn database_picker() -> rfd::AsyncFileDialog {
    rfd::AsyncFileDialog::new()
        .set_title("Choose a database")
        .add_filter("KeePass database", &["kdbx"])
}

fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

/// The rows of the list of recent databases on the unlock screen: all of them, the one the screen
/// is for marked. The list is for switching, so it is empty when there is no other database to
/// switch to.
fn recent_items(
    recents: &[Recent],
    current: &Path,
    home: Option<&Path>,
    now: i64,
) -> Vec<RecentItem> {
    if !recents.iter().any(|r| r.path != current) {
        return Vec::new();
    }
    recents
        .iter()
        .map(|r| RecentItem {
            name: file_name_of(&r.path).as_str().into(),
            folder: present::place_label(&r.path, home).as_str().into(),
            when: present::relative_time(now, r.last_opened).as_str().into(),
            current: r.path == current,
        })
        .collect()
}

/// Ask the unlock view to put the cursor in the password field and select what is there.
fn bump_focus(ui: &MainWindow) {
    ui.set_focus_password_ticket(ui.get_focus_password_ticket().wrapping_add(1));
}

#[cfg(test)]
mod tests {
    use super::grouping::menu_on_line;
    use super::*;
    use crate::worker::View;
    use vault::TagCount;

    fn recent(path: &str, last_opened: i64) -> Recent {
        Recent {
            bookmark: None,
            path: PathBuf::from(path),
            last_opened,
        }
    }

    #[test]
    fn a_selection_is_the_part_between_its_two_ends() {
        let text = "one two";
        assert_eq!(selected_part(text, 4, 7), Some("two"));
        assert_eq!(selected_part(text, 7, 4), Some("two"));
        assert_eq!(selected_part(text, 0, 7), Some(text));
        assert_eq!(selected_part(text, 3, 3), None);
        assert_eq!(selected_part(text, 0, 8), None);
        assert_eq!(selected_part(text, -1, 3), None);
        assert_eq!(selected_part(text, 3, -1), None);
        assert_eq!(selected_part("", 0, 0), None);
        // Offsets count bytes: a Cyrillic letter is two, an emoji four.
        let text = "да 🔑!";
        assert_eq!(selected_part(text, 0, 4), Some("да"));
        assert_eq!(selected_part(text, 9, 5), Some("🔑"));
        assert_eq!(selected_part(text, 1, 4), None);
        assert_eq!(selected_part(text, 5, 7), None);
    }

    #[test]
    fn an_undone_entry_is_selected_unless_the_person_moved_on() {
        let group = gid(1);
        let wanted = Reselect {
            entry: EntryId::from_uuid(uuid::Uuid::from_bytes([2; 16])),
            group: Some(group),
            seq: 5,
            picks: 3,
        };
        let step = |seq, picks, row| reselect_step(wanted, seq, picks, row);
        // A list asked before the restore is not looked at.
        assert_eq!(step(4, 3, None), ReselectStep::Wait);
        assert_eq!(step(5, 3, Some(2)), ReselectStep::Select(2));
        assert_eq!(step(6, 3, None), ReselectStep::GoTo(group));
        assert_eq!(step(5, 4, Some(2)), ReselectStep::Drop);
        let gone_there = Reselect {
            group: None,
            ..wanted
        };
        assert_eq!(reselect_step(gone_there, 5, 3, None), ReselectStep::Drop);
    }

    #[test]
    fn the_recent_list_marks_the_current_database_and_needs_another_one() {
        let home = Path::new("/Users/a");
        let now = 1_000_000;
        let known = [
            recent("/Users/a/Dropbox/Work.kdbx", now - 7_200),
            recent("/Users/a/Documents/Family.kdbx", now - 3 * 86_400),
        ];
        let rows = recent_items(
            &known,
            Path::new("/Users/a/Documents/Family.kdbx"),
            Some(home),
            now,
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name.as_str(), "Work.kdbx");
        assert_eq!(rows[0].folder.as_str(), "Dropbox");
        assert_eq!(rows[0].when.as_str(), "2 hours ago");
        assert!(!rows[0].current);
        assert_eq!(rows[1].folder.as_str(), "~/Documents");
        assert_eq!(rows[1].when.as_str(), "3 days ago");
        assert!(rows[1].current);

        // A database that is not in the list yet: the others are offered, none is marked.
        let rows = recent_items(&known, Path::new("/tmp/New.kdbx"), Some(home), now);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| !r.current));

        // Nothing to switch to: no list.
        let only = [recent("/Users/a/Dropbox/Work.kdbx", now)];
        assert!(
            recent_items(
                &only,
                Path::new("/Users/a/Dropbox/Work.kdbx"),
                Some(home),
                now
            )
            .is_empty()
        );
        assert!(recent_items(&[], Path::new("/tmp/New.kdbx"), Some(home), now).is_empty());
    }

    fn group(i: u8, name: &str, depth: u32, has_children: bool) -> GroupItem {
        GroupItem {
            id: gid(i),
            name: name.into(),
            depth,
            count: 3,
            expanded: false,
            has_children,
            direct_only: false,
            holds_bin: false,
            in_bin: false,
        }
    }

    fn gid(i: u8) -> GroupId {
        GroupId::from_uuid(uuid::Uuid::from_bytes([i; 16]))
    }

    #[test]
    fn only_the_selected_group_has_a_sidebar_line_to_scroll_to() {
        let s = sidebar();
        let lines = side_lines(&s, &[true, true, false, false], None);
        let db = Target::Group { index: 1 };
        let line = grouping::selected_group_line(&lines, &s, Some(&db), gid(2));
        assert_eq!(
            line.and_then(|line| lines[line].target.clone()),
            Some(db.clone())
        );
        for (selected, group) in [(Some(&db), 4), (Some(&Target::All), 2), (None, 2)] {
            assert_eq!(
                grouping::selected_group_line(&lines, &s, selected, gid(group)),
                None
            );
        }
    }

    fn sidebar() -> Sidebar {
        Sidebar {
            all: 10,
            codes: 2,
            tags: vec![TagCount {
                name: "prod".into(),
                count: 4,
            }],
            groups: vec![
                group(1, "Servers", 0, true),
                group(2, "Db", 1, true),
                group(3, "Replicas", 2, false),
                group(4, "Clients", 0, false),
            ],
            bin: Some((gid(9), 5)),
            bin_expanded: false,
            bin_groups: Vec::new(),
            bin_enabled: true,
            root: Some((gid(100), "Passwords".into())),
        }
    }

    fn labels(lines: &[SideLine]) -> Vec<&str> {
        lines.iter().map(|l| l.label.as_str()).collect()
    }

    #[test]
    fn collapsed_groups_hide_what_is_below_them() {
        let s = sidebar();
        let closed = side_lines(&s, &[false, false, false, false], None);
        assert_eq!(
            labels(&closed),
            [
                "Library",
                "All entries",
                "Codes",
                "Groups",
                "Servers",
                "Clients",
                "Tags",
                "prod",
                "",
                "Recycle Bin"
            ]
        );
        let one = side_lines(&s, &[true, false, false, false], None);
        assert!(labels(&one).contains(&"Db") && !labels(&one).contains(&"Replicas"));
        let all = side_lines(&s, &[true, true, false, false], None);
        assert!(labels(&all).contains(&"Replicas"));
        // A chevron shows only on groups with children, and says which way they are.
        let servers = all.iter().find(|l| l.label == "Servers").unwrap();
        assert_eq!(servers.chevron, Some(true));
        assert_eq!(
            all.iter().find(|l| l.label == "Clients").unwrap().chevron,
            None
        );
        assert_eq!(
            closed
                .iter()
                .find(|l| l.label == "Servers")
                .unwrap()
                .chevron,
            Some(false)
        );
    }

    #[test]
    fn the_recycle_bin_is_last_and_quiet_and_favourites_are_not_invented() {
        let lines = side_lines(&sidebar(), &[false; 4], None);
        let last = lines.last().unwrap();
        assert_eq!(
            (last.label.as_str(), last.quiet, last.count),
            ("Recycle Bin", true, Some(5))
        );
        assert!(
            !labels(&lines)
                .iter()
                .any(|l| l.contains("Favourites") || l.contains("Weak"))
        );
        // No tags and no bin: no such sections.
        let bare = side_lines(
            &Sidebar {
                all: 1,
                ..Sidebar::default()
            },
            &[],
            None,
        );
        assert_eq!(labels(&bare), ["Library", "All entries", "Codes", "Groups"]);
    }

    fn listing(shown: usize, scope: Scope, query: &str) -> Listing {
        let _ = shown;
        Listing {
            entries: Vec::new(),
            view: View {
                scope,
                query: query.into(),
                seq: 0,
            },
            scope_count: 0,
            in_place: false,
            took: Duration::ZERO,
        }
    }

    #[test]
    fn the_count_line_and_the_empty_states_say_where_they_look() {
        let work = Scope::Group {
            id: gid(1),
            deep: true,
        };
        let (count, empty) = list_texts(&listing(0, Scope::All, ""), "All entries", false);
        assert_eq!(
            (count.as_str(), empty.as_str()),
            ("0 entries", "No entries yet.")
        );
        let (_, empty) = list_texts(&listing(0, work.clone(), ""), "Work", false);
        assert_eq!(empty, "No entries in Work.");
        let (_, empty) = list_texts(&listing(0, Scope::Bin(gid(9)), ""), "Recycle Bin", false);
        assert_eq!(empty, "The recycle bin is empty.");

        // A query searches everything, so a selected group is not named.
        for (scope, label) in [(Scope::All, "All entries"), (work.clone(), "Work")] {
            let (count, empty) = list_texts(&listing(0, scope, "zzz"), label, false);
            assert_eq!(
                (count.as_str(), empty.as_str()),
                ("0 found", "Nothing matches “zzz”.")
            );
        }
        // A search that was limited to the place (the bin, a group with searching off) names it.
        for (scope, label) in [(Scope::Bin(gid(9)), "Recycle Bin"), (work, "Work")] {
            let limited = Listing {
                in_place: true,
                ..listing(0, scope, "zzz")
            };
            let (count, empty) = list_texts(&limited, label, false);
            assert_eq!(count, format!("0 found in {label}"));
            assert_eq!(empty, format!("Nothing matches “zzz” in {label}."));
        }
    }

    // ---- state decisions without a window ------------------------------------------------

    fn opening(id: u64) -> Phase {
        Phase::Opening {
            id,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    fn entry_id(n: u8) -> EntryId {
        EntryId::from_uuid(uuid::Uuid::from_bytes([n; 16]))
    }

    #[test]
    fn answers_about_an_open_database_are_dropped_once_it_is_locked_or_before_it_is_open() {
        let late = || {
            vec![
                Event::List(listing(0, Scope::All, "")),
                Event::Detail(None),
                Event::Revealed {
                    entry: entry_id(1),
                    field: Field::Password,
                    secret: vault::Secret::from("s"),
                },
                Event::Code(CodeLine {
                    entry: entry_id(1),
                    text: "123 456".into(),
                    seconds: 5,
                }),
                Event::Copied {
                    field: Field::Password,
                    clears_in: Duration::from_secs(30),
                },
                Event::CopyFailed("Cannot copy".into()),
                Event::FileState(FileState::Changed),
                Event::Notice("Cannot merge".into()),
                Event::CopySaved {
                    then: None,
                    result: Err("no".into()),
                },
                Event::DiskKeyChanged,
                Event::PasswordChanged,
                Event::PasswordNotChanged(worker::PasswordRefusal::WrongPassword),
                Event::FormChecked {
                    serial: 1,
                    stale: Some(worker::Stale::Deleted),
                },
                Event::Merged {
                    sidebar: Sidebar::default(),
                    notice: crate::worker::MergeNotice::default(),
                },
            ]
        };
        for event in late() {
            assert!(applies(&Phase::Open, &event), "{event:?} while open");
            assert!(!applies(&Phase::Closed, &event), "{event:?} after a lock");
            assert!(!applies(&opening(3), &event), "{event:?} while unlocking");
        }
    }

    #[test]
    fn what_matters_on_every_screen_is_let_through() {
        let always = [
            Event::ClipboardCleared(clipboard::Cleared::GaveUp),
            Event::ClipboardCleared(clipboard::Cleared::Yes),
            Event::Locked,
        ];
        for event in always {
            for phase in [Phase::Closed, opening(1), Phase::Open] {
                assert!(applies(&phase, &event), "{event:?}");
            }
        }
        // The attempt number of an unlock answer is checked where it is applied: a late one for
        // a cancelled attempt must still arrive there, to be discarded.
        let failed = Event::UnlockFailed {
            id: 9,
            failure: worker::Failure {
                wrong_credentials: true,
                message: String::new(),
                kdf: None,
                about_place: false,
            },
        };
        assert!(applies(&Phase::Closed, &failed));
    }

    #[test]
    fn up_and_down_in_the_sidebar_stop_at_the_ends_and_never_panic_on_an_empty_one() {
        let item = |t| SideLine {
            target: Some(t),
            label: String::new(),
            icon: 0,
            count: None,
            depth: 0,
            chevron: None,
            quiet: false,
            menu: 0,
            edit: false,
            disabled: false,
        };
        let caption = SideLine {
            target: None,
            ..item(Target::All)
        };
        // Nothing to move to: no row at all, or only captions.
        assert_eq!(next_side_target(&[], None, 1), None);
        assert_eq!(next_side_target(&[], Some(&Target::All), -1), None);
        assert_eq!(
            next_side_target(std::slice::from_ref(&caption), None, 1),
            None
        );
        let lines = [
            caption,
            item(Target::All),
            item(Target::Codes),
            item(Target::Tag("a".into())),
        ];
        assert_eq!(
            next_side_target(&lines, Some(&Target::All), 1),
            Some(Target::Codes)
        );
        assert_eq!(
            next_side_target(&lines, Some(&Target::All), -1),
            Some(Target::All),
            "stops at the first"
        );
        assert_eq!(
            next_side_target(&lines, Some(&Target::Tag("a".into())), 1),
            Some(Target::Tag("a".into())),
            "stops at the last"
        );
        assert_eq!(
            next_side_target(&lines, None, 1),
            Some(Target::Codes),
            "no current row counts as the first"
        );
    }

    /// The line of the sidebar that selects `target`.
    fn line_of(lines: &[SideLine], target: &Target) -> usize {
        lines
            .iter()
            .position(|l| l.target.as_ref() == Some(target))
            .unwrap()
    }

    #[test]
    fn right_in_the_sidebar_opens_a_group_and_then_goes_to_the_list() {
        let s = sidebar();
        let servers = Target::Group { index: 0 };
        let closed = side_lines(&s, &[false; 4], None);
        assert_eq!(
            side_right(&closed, Some(&servers)),
            SideKey::Toggle(line_of(&closed, &servers))
        );
        let open = side_lines(&s, &[true, false, false, false], None);
        assert_eq!(side_right(&open, Some(&servers)), SideKey::ToList);
        let all = side_lines(&s, &[true, true, false, false], None);
        for still in [
            Target::Group { index: 2 },
            Target::Group { index: 3 },
            Target::All,
            Target::Codes,
            Target::Tag("prod".into()),
            Target::Bin(gid(9)),
        ] {
            assert_eq!(side_right(&all, Some(&still)), SideKey::ToList, "{still:?}");
        }
    }

    #[test]
    fn right_in_the_sidebar_with_nothing_selected_goes_to_the_list() {
        let lines = side_lines(&sidebar(), &[false; 4], None);
        assert_eq!(side_right(&lines, None), SideKey::ToList);
    }

    #[test]
    fn left_in_the_sidebar_closes_a_group_and_then_steps_out_of_it() {
        let s = sidebar();
        let lines = side_lines(&s, &[true, true, false, false], None);
        let db = Target::Group { index: 1 };
        assert_eq!(
            side_left(&lines, Some(&db)),
            SideKey::Toggle(line_of(&lines, &db))
        );
        assert_eq!(
            side_left(&lines, Some(&Target::Group { index: 2 })),
            SideKey::Select(db.clone())
        );
        // A closed group with groups in it goes out too.
        let closed_db = side_lines(&s, &[true, false, false, false], None);
        assert_eq!(
            side_left(&closed_db, Some(&db)),
            SideKey::Select(Target::Group { index: 0 })
        );
        let shut = side_lines(&s, &[false; 4], None);
        for still in [
            Target::Group { index: 0 },
            Target::Group { index: 3 },
            Target::All,
            Target::Codes,
            Target::Tag("prod".into()),
            Target::Bin(gid(9)),
        ] {
            assert_eq!(
                side_left(&shut, Some(&still)),
                SideKey::Nothing,
                "{still:?}"
            );
        }
    }

    #[test]
    fn the_roots_own_row_has_nothing_to_open_and_nowhere_to_go_back_to() {
        let mut s = sidebar();
        s.groups.insert(
            0,
            GroupItem {
                direct_only: true,
                ..group(8, "Root", 0, false)
            },
        );
        let lines = side_lines(&s, &[false, true, false, false, false], None);
        let root = Target::Group { index: 0 };
        assert_eq!(side_right(&lines, Some(&root)), SideKey::ToList);
        assert_eq!(side_left(&lines, Some(&root)), SideKey::Nothing);
        // It is beside the top groups, not above them.
        assert_eq!(
            side_left(&lines, Some(&Target::Group { index: 4 })),
            SideKey::Nothing
        );
    }

    #[test]
    fn right_and_left_in_the_sidebar_never_panic_on_an_empty_one() {
        for current in [None, Some(&Target::All), Some(&Target::Group { index: 0 })] {
            assert_eq!(side_right(&[], current), SideKey::ToList);
            assert_eq!(side_left(&[], current), SideKey::Nothing);
        }
    }

    #[test]
    fn the_field_of_a_new_group_is_the_last_child_of_its_parent() {
        let s = sidebar();
        let open = [true, true, false, false];
        let edit = |parent| Some(GroupEdit::New { parent });

        let lines = side_lines(&s, &open, edit(Some(gid(1))).as_ref());
        assert_eq!(
            labels(&lines)[3..9],
            ["Groups", "Servers", "Db", "Replicas", "", "Clients"]
        );
        assert!(lines[7].edit && lines[7].target.is_none() && lines[7].depth == 1);

        // Under a leaf, and at the top (after everything).
        let lines = side_lines(&s, &open, edit(Some(gid(3))).as_ref());
        assert!(lines[7].edit && lines[7].depth == 3);
        let lines = side_lines(&s, &open, edit(None).as_ref());
        assert!(lines[8].edit && lines[8].depth == 0);
        assert_eq!(lines.iter().filter(|l| l.edit).count(), 1);

        // Up and Down step over it.
        assert_eq!(
            next_side_target(&lines, Some(&Target::Group { index: 3 }), 1),
            Some(Target::Tag("prod".into()))
        );

        // A parent that is gone: no field.
        let lines = side_lines(&s, &open, edit(Some(gid(7))).as_ref());
        assert!(lines.iter().all(|l| !l.edit));
    }

    #[test]
    fn a_rename_is_typed_in_the_groups_own_row() {
        let s = sidebar();
        let edit = GroupEdit::Rename { group: gid(4) };
        let lines = side_lines(&s, &[false; 4], Some(&edit));
        let rows: Vec<&str> = lines
            .iter()
            .filter(|l| l.edit)
            .map(|l| l.label.as_str())
            .collect();
        assert_eq!(rows, ["Clients"]);
    }

    #[test]
    fn no_field_is_drawn_under_a_closed_group() {
        let s = sidebar();
        // "Servers" is closed, "Db" and what is in it are out of view.
        let closed = [false, true, false, false];
        for edit in [
            GroupEdit::New {
                parent: Some(gid(2)),
            },
            GroupEdit::Rename { group: gid(2) },
        ] {
            let lines = side_lines(&s, &closed, Some(&edit));
            assert!(lines.iter().all(|l| !l.edit), "{edit:?}");
        }
    }

    /// The sidebar with "Old" (and "Older" in it) in the recycle bin.
    fn binned(open: bool, old_open: bool) -> Sidebar {
        let inside = |i, name, depth, has_children| GroupItem {
            in_bin: true,
            ..group(i, name, depth, has_children)
        };
        let mut s = sidebar();
        s.bin_expanded = open;
        s.bin_groups = vec![
            GroupItem {
                expanded: old_open,
                ..inside(20, "Old", 1, true)
            },
            inside(21, "Older", 2, false),
        ];
        s
    }

    #[test]
    fn the_groups_in_the_bin_are_under_its_row() {
        let shut = side_lines(&binned(false, true), &[false; 4], None);
        let bin = shut.last().unwrap();
        assert_eq!(
            (bin.label.as_str(), bin.chevron),
            ("Recycle Bin", Some(false))
        );
        assert_eq!(bin.menu, MENU_NONE);

        let s = binned(true, false);
        let lines = side_lines(&s, &[false; 4], None);
        assert_eq!(labels(&lines)[lines.len() - 2..], ["Recycle Bin", "Old"]);
        let lines = side_lines(&binned(true, true), &[false; 4], None);
        assert_eq!(
            labels(&lines)[lines.len() - 3..],
            ["Recycle Bin", "Old", "Older"]
        );
        let older = lines.last().unwrap();
        assert!(older.quiet && older.depth == 2 && older.menu == MENU_RESTORE);
        assert_eq!(older.target, Some(Target::BinGroup(gid(21))));

        // Right opens, Left closes or steps out, Up and Down walk them.
        let at = |i| Target::BinGroup(gid(i));
        let bin = Target::Bin(gid(9));
        assert_eq!(
            side_right(&shut, Some(&bin)),
            SideKey::Toggle(shut.len() - 1)
        );
        assert_eq!(side_left(&lines, Some(&at(21))), SideKey::Select(at(20)));
        assert_eq!(
            side_left(&lines, Some(&at(20))),
            SideKey::Toggle(lines.len() - 2)
        );
        let closed = side_lines(&s, &[false; 4], None);
        assert_eq!(
            side_left(&closed, Some(&at(20))),
            SideKey::Select(bin.clone())
        );
        assert_eq!(next_side_target(&lines, Some(&bin), 1), Some(at(20)));
    }

    #[test]
    fn a_line_answers_with_the_menu_of_its_group() {
        let s = binned(true, true);
        let new = GroupEdit::New { parent: None };
        let lines = side_lines(&s, &[false; 4], Some(&new));
        let line = |label: &str| lines.iter().position(|l| l.label == label).unwrap() as i32;
        let menu = |at| menu_on_line(&lines, &s, at);
        assert_eq!(menu(line("Clients")), Some((gid(4), MENU_ALL)));
        assert_eq!(menu(line("Old")), Some((gid(20), MENU_RESTORE)));
        let field = lines.iter().position(|l| l.edit).unwrap() as i32;
        for none in [
            field,
            -1,
            lines.len() as i32,
            line(GROUPS_CAPTION),
            line("All entries"),
            line("Recycle Bin"),
        ] {
            assert_eq!(menu(none), None, "{none}");
        }
    }

    #[test]
    fn rows_around_a_bin_inside_a_group_cannot_delete_it() {
        let mut s = sidebar();
        s.groups[0].holds_bin = true;
        s.groups[1].in_bin = true;
        assert_eq!(group_menu_kind(&s.groups[0]), MENU_NEW_RENAME);
        assert_eq!(group_menu_kind(&s.groups[1]), MENU_NONE);
        assert_eq!(group_menu_kind(&s.groups[3]), MENU_ALL);
    }

    #[test]
    fn a_group_in_the_bin_lists_deleted_entries() {
        let b = Browsing {
            sidebar: binned(true, true),
            scope_target: Some(Target::BinGroup(gid(20))),
            ..Browsing::default()
        };
        assert_eq!(b.scope(), Scope::BinGroup(gid(20)));
        assert_eq!(b.scope_label(), "Old");
        let (_, empty) = list_texts(&listing(0, b.scope(), ""), "Old", false);
        assert_eq!(empty, "No entries in Old.");
    }

    #[test]
    fn the_selection_follows_a_restored_group_and_stays_in_the_bin_otherwise() {
        let selected = Some(Target::BinGroup(gid(20)));
        let s = binned(true, true);
        assert_eq!(
            target_after(selected.clone(), None, &s),
            Target::BinGroup(gid(20))
        );
        // Restored below "Db".
        let mut restored = sidebar();
        restored.groups.insert(3, group(20, "Old", 2, false));
        assert_eq!(
            target_after(selected.clone(), None, &restored),
            Target::Group { index: 3 }
        );
        assert_eq!(ancestors(&restored.groups, 3), [1, 0]);
        // The bin was emptied, or there is no bin at all.
        assert_eq!(
            target_after(selected.clone(), None, &sidebar()),
            Target::Bin(gid(9))
        );
        let none = Sidebar {
            bin: None,
            ..sidebar()
        };
        assert_eq!(target_after(selected, None, &none), Target::All);
    }

    #[test]
    fn the_bin_is_emptied_when_it_holds_entries_or_only_groups() {
        let with = |entries, groups: bool| {
            let mut s = binned(false, false);
            s.bin = Some((gid(9), entries));
            if !groups {
                s.bin_groups.clear();
            }
            s
        };
        assert!(has_something_to_empty(&with(1, false)));
        assert!(has_something_to_empty(&with(0, true)));
        assert!(!has_something_to_empty(&with(0, false)));

        let empty = |holds| {
            let view = listing(0, Scope::Bin(gid(9)), "");
            list_texts(&view, "Recycle Bin", holds).1
        };
        assert_eq!(empty(true), "No entries in the Recycle Bin.");
        assert_eq!(empty(false), "The recycle bin is empty.");
    }

    #[test]
    fn a_row_closed_over_the_selection_takes_it() {
        let mut s = binned(true, true);
        s.groups[0].expanded = true;
        let lines = side_lines(&s, &[true; 4], None);
        let at = |label: &str| lines.iter().position(|l| l.label == label).unwrap();
        let replicas = Target::Group { index: 2 };
        let db = Target::Group { index: 1 };
        let servers = Target::Group { index: 0 };
        let closed = |label: &str, selected: &Target| {
            selection_after_close(&lines, at(label), Some(selected))
        };
        assert_eq!(closed("Db", &replicas), Some(db.clone()));
        assert_eq!(closed("Servers", &replicas), Some(servers));
        // Itself, above it, or beside it: the selection stays.
        assert_eq!(closed("Db", &db), None);
        assert_eq!(closed("Clients", &replicas), None);
        let older = Target::BinGroup(gid(21));
        assert_eq!(closed("Old", &older), Some(Target::BinGroup(gid(20))));
        assert_eq!(closed("Recycle Bin", &older), Some(Target::Bin(gid(9))));
        assert_eq!(closed("Recycle Bin", &replicas), None);
        assert_eq!(closed("Servers", &older), None);
    }

    #[test]
    fn what_is_open_goes_with_its_group_when_the_sidebar_changes() {
        let old = binned(true, true);
        // Nothing moved: what is stored does not undo what is open here.
        let kept = carry_over(
            &old,
            &[true, false, true, false],
            None,
            binned(false, false),
        );
        assert_eq!(kept.expanded, [true, false, true, false]);
        assert!(kept.sidebar.bin_expanded && kept.sidebar.bin_groups[0].expanded);
        assert!(kept.opened.is_empty());

        // "Old" is restored below "Db", which is closed; it was selected.
        let mut restored = sidebar();
        restored.groups.insert(3, group(20, "Old", 2, false));
        let selected = Some(Target::BinGroup(gid(20)));
        let after = carry_over(&old, &[false; 4], selected, restored);
        assert_eq!(after.target, Target::Group { index: 3 });
        assert_eq!(after.expanded, [true, true, false, true, false]);
        assert_eq!(after.opened, [gid(2), gid(1)]);

        // "Db" (open, selected) is deleted: it is closed in neither place, and its row is gone.
        let mut deleted = binned(false, false);
        deleted.groups.drain(1..3);
        deleted.bin_groups.push(GroupItem {
            in_bin: true,
            ..group(2, "Db", 1, true)
        });
        let selected = Some(Target::Group { index: 1 });
        let after = carry_over(&old, &[true, true, false, false], selected, deleted);
        assert!(after.sidebar.bin_groups.last().unwrap().expanded);
        assert_eq!(after.expanded, [true, false]);
        assert_eq!(after.target, Target::All);
    }

    #[test]
    fn a_new_entry_from_a_group_in_the_bin_is_not_asked_for_in_it() {
        let s = binned(true, true);
        let of = |target| new_entry_group(Some(&target), &s);
        assert_eq!(of(Target::Group { index: 1 }), Some(gid(2)));
        assert_eq!(of(Target::BinGroup(gid(20))), None);
        assert_eq!(of(Target::Bin(gid(9))), None);
    }

    #[test]
    fn a_row_opens_and_closes_whichever_tree_it_is_in() {
        let mut b = Browsing {
            sidebar: binned(false, false),
            expanded: vec![false; 4],
            ..Browsing::default()
        };
        let mut toggle = |target| toggle_open(&mut b, &target);
        assert_eq!(toggle(Target::Group { index: 1 }), Some((gid(2), true)));
        assert_eq!(toggle(Target::Bin(gid(9))), Some((gid(9), true)));
        assert_eq!(toggle(Target::BinGroup(gid(20))), Some((gid(20), true)));
        assert_eq!(toggle(Target::BinGroup(gid(20))), Some((gid(20), false)));
        assert_eq!(toggle(Target::All), None);
    }

    #[test]
    fn a_typed_name_goes_when_its_group_does() {
        let s = sidebar();
        let new = |parent| GroupEdit::New { parent };
        let rename = |group| GroupEdit::Rename { group };
        assert!(edit_survives(new(None), &s));
        assert!(edit_survives(new(Some(gid(2))), &s));
        assert!(edit_survives(rename(gid(4)), &s));
        assert!(!edit_survives(new(Some(gid(7))), &s));
        assert!(!edit_survives(rename(gid(7)), &s));
    }

    /// [`sidebar`] with the root group's own row first: Root, Servers > Db > Replicas, Clients.
    fn rooted() -> Sidebar {
        let mut s = sidebar();
        s.groups.insert(
            0,
            GroupItem {
                id: gid(100),
                direct_only: true,
                ..group(100, "Passwords", 0, false)
            },
        );
        s
    }

    #[test]
    fn a_group_can_go_anywhere_but_where_it_is_and_below_itself() {
        let s = rooted();
        let of = |i| move_destinations(&s, gid(i));
        // Root, Servers, Db, Replicas, Clients. "Db": not itself, not below, not "Servers".
        assert_eq!(of(2), [true, false, false, false, true]);
        assert_eq!(of(3), [true, true, false, false, true]);
        // A top group is in the root group already.
        assert_eq!(of(1), [false, false, false, false, true]);
        assert_eq!(of(4), [false, true, true, true, false]);
        // Nothing in a recycle bin that is inside a group.
        let mut s = rooted();
        s.groups[4].in_bin = true;
        assert_eq!(
            move_destinations(&s, gid(2)),
            [true, false, false, false, false]
        );
        assert_eq!(move_destinations(&s, gid(77)), [false; 5]);
    }

    fn moving_lines(s: &Sidebar, moving: GroupId) -> Vec<SideLine> {
        let mut lines = side_lines(s, &vec![true; s.groups.len()], None);
        show_moving(&mut lines, s, moving);
        lines
    }

    #[test]
    fn while_a_group_is_moved_only_destinations_can_be_clicked() {
        let enabled = |lines: &[SideLine]| {
            lines
                .iter()
                .filter(|l| l.target.is_some() && !l.disabled)
                .map(|l| l.label.clone())
                .collect::<Vec<_>>()
        };
        let top = |s: &Sidebar, moving| move_header(s, moving).unwrap().top;
        let s = binned(true, true);
        let lines = moving_lines(&s, gid(2));
        assert!(lines.iter().all(|l| l.menu == MENU_NONE));
        assert_eq!(enabled(&lines), ["Clients"]);
        assert_eq!(move_header(&s, gid(2)).unwrap().title, "Move “Db” into…");
        // No row of the root group's own entries: a row for it is pinned for the move.
        assert_eq!(top(&s, gid(2)).as_deref(), Some("Passwords"));
        // Not for a top group, which is in it already.
        assert_eq!(top(&s, gid(1)), None);
        // And not twice.
        assert_eq!(top(&rooted(), gid(2)), None);
        assert_eq!(
            enabled(&moving_lines(&rooted(), gid(2))),
            ["Passwords", "Clients"]
        );
        let mut unnamed = sidebar();
        unnamed.root = Some((gid(100), String::new()));
        assert_eq!(top(&unnamed, gid(2)).as_deref(), Some("Top level"));
        assert_eq!(move_header(&unnamed, gid(77)), None);
    }

    #[test]
    fn a_click_picks_the_group_of_its_row_if_it_is_a_destination() {
        let s = binned(true, true);
        let lines = moving_lines(&s, gid(2));
        let on = |label: &str| {
            let at = lines.iter().position(|l| l.label == label).unwrap();
            picked_on_line(&lines, &s, at as i32)
        };
        assert_eq!(on("Clients"), Some((3, gid(4))));
        for label in [
            "Db",
            "Servers",
            "Replicas",
            "All entries",
            "prod",
            "Recycle Bin",
            "Old",
            GROUPS_CAPTION,
        ] {
            assert_eq!(on(label), None, "{label}");
        }
        assert_eq!(picked_on_line(&lines, &s, -1), None);
        assert_eq!(picked_on_line(&lines, &s, 99), None);
        // The top group, by its pinned row or by its own.
        assert_eq!(picked_top(&s, gid(2)), Some(gid(100)));
        assert_eq!(picked_top(&s, gid(1)), None);
        let s = rooted();
        assert_eq!(picked_top(&s, gid(2)), None);
        let lines = moving_lines(&s, gid(2));
        assert_eq!(picked_on_line(&lines, &s, 4), Some((0, gid(100))));
    }

    #[test]
    fn the_second_click_of_a_double_click_on_a_destination_is_not_taken() {
        let sent = Instant::now();
        let after = |ms| click_after_move(Some(sent), sent + Duration::from_millis(ms));
        assert!(after(0) && after(499));
        assert!(!after(500));
        assert!(!click_after_move(None, sent));
    }

    #[test]
    fn the_menus_of_the_rows_have_move_between_rename_and_delete() {
        use MenuChoice::*;
        let rows = |menu| {
            (0..5)
                .map_while(|what| menu_choice(menu, what))
                .collect::<Vec<_>>()
        };
        assert_eq!(rows(MENU_NONE), []);
        assert_eq!(rows(MENU_NEW), [NewSubgroup]);
        assert_eq!(rows(MENU_ALL), [NewSubgroup, Rename, Move, Delete]);
        assert_eq!(rows(MENU_NEW_RENAME), [NewSubgroup, Rename, Move]);
        assert_eq!(rows(MENU_RESTORE), [Restore]);
    }

    #[test]
    fn a_move_ends_with_its_group_and_the_selection_goes_with_a_moved_one() {
        let s = sidebar();
        assert!(move_survives(gid(2), &s));
        assert!(!move_survives(gid(7), &s));
        let mut binned = sidebar();
        binned.groups[1].in_bin = true;
        assert!(!move_survives(gid(2), &binned));

        // "Db" (selected) goes into "Clients", which was opened as the move was sent.
        let mut moved = sidebar();
        moved.groups = vec![
            group(1, "Servers", 0, false),
            group(4, "Clients", 0, true),
            group(2, "Db", 1, true),
            group(3, "Replicas", 2, false),
        ];
        let selected = Some(Target::Group { index: 1 });
        let after = carry_over(&s, &[true, false, false, true], selected, moved);
        assert_eq!(after.target, Target::Group { index: 2 });
        assert_eq!(after.expanded, [true, true, false, false]);
    }

    #[test]
    fn the_groups_below_a_group_are_counted_at_any_depth() {
        let s = sidebar();
        assert_eq!(subgroups_of(&s.groups, 0), 2);
        assert_eq!(subgroups_of(&s.groups, 1), 1);
        assert_eq!(subgroups_of(&s.groups, 2), 0);
        assert_eq!(subgroups_of(&s.groups, 3), 0);
    }

    #[test]
    fn a_selected_group_that_is_gone_leaves_all_entries_selected() {
        let mut s = sidebar();
        // "Servers" and what is below it are deleted: "Clients" moves up.
        s.groups.drain(..3);
        let selected = Some(Target::Group { index: 0 });
        for gone in [gid(1), gid(3)] {
            assert_eq!(target_after(selected.clone(), Some(gone), &s), Target::All);
        }
        // Another group stays selected, wherever it is now.
        assert_eq!(
            target_after(Some(Target::Group { index: 3 }), Some(gid(4)), &s),
            Target::Group { index: 0 }
        );
    }

    #[test]
    fn a_new_group_is_gone_to_only_if_nothing_was_picked_since() {
        assert!(follows_new_group(Some(3), 3));
        assert!(!follows_new_group(Some(3), 4));
        assert!(!follows_new_group(None, 0));
    }

    #[test]
    fn the_groups_caption_is_there_without_groups_and_menus_are_on_group_rows() {
        let mut s = sidebar();
        s.groups.clear();
        let lines = side_lines(&s, &[], None);
        assert_eq!(labels(&lines)[3], GROUPS_CAPTION);
        let new = GroupEdit::New { parent: None };
        let lines = side_lines(&s, &[], Some(&new));
        assert!(lines[4].edit);

        let mut s = sidebar();
        s.groups.insert(
            0,
            GroupItem {
                direct_only: true,
                ..group(8, "Root", 0, false)
            },
        );
        let lines = side_lines(&s, &[false; 5], None);
        for line in &lines {
            let wanted = match line.target {
                Some(Target::Group { index: 0 }) => 1,
                Some(Target::Group { .. }) => 2,
                _ => 0,
            };
            assert_eq!(line.menu, wanted, "{}", line.label);
        }
    }

    #[test]
    fn a_typed_path_for_a_new_database_is_absolute_and_gets_its_extension() {
        let home = Path::new(if cfg!(windows) {
            r"C:\Users\ann"
        } else {
            "/home/ann"
        });
        assert_eq!(
            new_database_path(&format!("  {}  ", home.join("Passwords").display())).unwrap(),
            home.join("Passwords.kdbx")
        );
        assert_eq!(
            new_database_path(home.join("Work.kdbx").to_str().unwrap()).unwrap(),
            home.join("Work.kdbx")
        );
        for refused in [
            "Passwords",
            "Passwords.kdbx",
            "./x.kdbx",
            "../x.kdbx",
            "~/x",
            "",
            "/",
            r"C:\",
            "C:x.kdbx",
        ] {
            assert!(
                new_database_path(refused)
                    .unwrap_err()
                    .starts_with("Choose a folder"),
                "{refused:?}"
            );
        }
    }
}
