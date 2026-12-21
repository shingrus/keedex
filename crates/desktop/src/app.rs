//! The controller: connects the window to the worker.
//!
//! Everything here runs on the UI thread and is quick. It turns what the user does into
//! [`Command`]s and what the worker answers into model and property changes. It decides nothing
//! about the vault's content: the counts, the lists, the search and every secret come from the
//! worker, which owns the vault. What this file does decide is presentation: which screen is
//! shown, the words of the empty states, the sidebar rows built from what the worker reports.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use vault::{EntryId, GroupId, KdfRequest};
use zeroize::Zeroizing;

use crate::clipboard;
use crate::present;
use crate::recent::{self, Recents};
use crate::worker::{
    self, CodeLine, Command, CreateRequest, Detail, DetailField, Event, Field, FileState, Listing,
    Scope, Sidebar, UnlockRequest, Unlocked, View, Worker,
};
use crate::{
    AttachItem, DetailData, FieldItem, MainWindow, RecentItem, Screen, SideRow,
    rows::{self, EntryRows},
};

/// How long a revealed password or field stays on screen without the user doing anything.
pub const REVEAL_FOR: Duration = Duration::from_secs(15);
/// How long a notice ("Copied") stays.
const TOAST_FOR: Duration = Duration::from_secs(3);

/// How long a notice stays: `KEEDEX_DESKTOP_TOAST_SECS` makes it longer for the self-test, which
/// takes its snapshots slowly.
fn toast_for() -> Duration {
    std::env::var("KEEDEX_DESKTOP_TOAST_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .map_or(TOAST_FOR, Duration::from_secs)
}
/// How often the file on disk is looked at while a database is open.
const FILE_CHECK_EVERY: Duration = Duration::from_secs(5);

/// What a shell test can watch for: one value per event the UI has applied.
#[derive(Debug, Clone)]
pub enum Observed {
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
}

type Observer = Box<dyn FnMut(Observed)>;

enum Phase {
    /// No database is open (first run, unlock screen, create screen).
    Closed,
    /// An unlock or a create is running on the worker.
    Opening {
        id: u64,
        cancel: Arc<AtomicBool>,
    },
    Open,
}

/// What a sidebar row selects.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    All,
    Codes,
    Group { index: usize },
    Tag(String),
    Bin(GroupId),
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
}

/// Everything about the open database that the shell remembers.
#[derive(Default)]
struct Browsing {
    sidebar: Sidebar,
    /// Open or closed, per group item (parallel to `sidebar.groups`).
    expanded: Vec<bool>,
    scope_target: Option<Target>,
    query: String,
    everywhere: bool,
    lines: Vec<SideLine>,
    detail_fields: Vec<DetailField>,
    /// What is shown revealed right now.
    revealed: Vec<Field>,
    file_name: String,
}

pub struct App {
    ui: Weak<MainWindow>,
    worker: Worker,
    rows: Rc<EntryRows>,
    side: Rc<VecModel<SideRow>>,
    recents_model: Rc<VecModel<RecentItem>>,
    phase: RefCell<Phase>,
    next_attempt: Cell<u64>,
    /// The database the unlock screen is for.
    path: RefCell<Option<PathBuf>>,
    /// The database the app was started with, if any.
    launch_path: RefCell<Option<PathBuf>>,
    key_file: RefCell<Option<PathBuf>>,
    pending_kdf: Cell<Option<KdfRequest>>,
    recents: RefCell<Recents>,
    browsing: RefCell<Browsing>,
    selected: Cell<Option<EntryId>>,
    observer: RefCell<Option<Observer>>,
    reveal_timer: Timer,
    toast_timer: Timer,
    code_timer: Timer,
    file_timer: Timer,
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

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl App {
    /// Start the worker, wire the window's callbacks to it, and choose the first screen:
    /// unlock for `path` (the command line) or for the most recent database, else first run.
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
        let recents = recent::config_dir().map_or_else(
            || Recents::load(std::env::temp_dir().join("keedex-no-config")),
            Recents::load,
        );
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
            next_attempt: Cell::new(1),
            path: RefCell::new(None),
            launch_path: RefCell::new(path.clone()),
            key_file: RefCell::new(None),
            pending_kdf: Cell::new(None),
            recents: RefCell::new(recents),
            browsing: RefCell::default(),
            selected: Cell::new(None),
            observer: RefCell::default(),
            reveal_timer: Timer::default(),
            toast_timer: Timer::default(),
            code_timer: Timer::default(),
            file_timer: Timer::default(),
        });

        ui.set_entries(ModelRc::from(rows));
        ui.set_side(ModelRc::from(side));
        ui.set_recents(ModelRc::from(recents_model));

        // The closures hold the app strongly and the app holds the window weakly: no cycle.
        ui.on_unlock({
            let app = app.clone();
            move |password, allow_kdf| app.unlock(&password, allow_kdf)
        });
        ui.on_cancel_unlock({
            let app = app.clone();
            move || app.cancel_opening()
        });
        ui.on_add_key_file({
            let app = app.clone();
            move || app.choose_key_file()
        });
        ui.on_remove_key_file({
            let app = app.clone();
            move || app.remove_key_file()
        });
        ui.on_choose_another({
            let app = app.clone();
            move || app.choose_database()
        });
        ui.on_pick_recent({
            let app = app.clone();
            move |index| app.pick_recent(index)
        });
        ui.on_open_database({
            let app = app.clone();
            move || app.choose_database()
        });
        ui.on_create_database({
            let app = app.clone();
            move || app.show_create()
        });
        ui.on_choose_new_place({
            let app = app.clone();
            move || app.choose_new_place()
        });
        ui.on_create({
            let app = app.clone();
            move |password, again| app.create(&password, &again)
        });
        ui.on_back({
            let app = app.clone();
            move || app.back()
        });
        ui.on_lock({
            let app = app.clone();
            move || app.lock()
        });
        ui.on_side_clicked({
            let app = app.clone();
            move |index| app.side_clicked(index)
        });
        ui.on_side_toggled({
            let app = app.clone();
            move |index| app.side_toggled(index)
        });
        ui.on_side_move({
            let app = app.clone();
            move |delta| app.side_move(delta)
        });
        ui.on_query_edited({
            let app = app.clone();
            move |query| app.query_edited(&query)
        });
        ui.on_widen({
            let app = app.clone();
            move || app.toggle_widen()
        });
        ui.on_row_selected({
            let app = app.clone();
            move |index| app.select_row(index)
        });
        ui.on_copy({
            let app = app.clone();
            move |what| app.copy(what)
        });
        ui.on_toggle_reveal({
            let app = app.clone();
            move |what| app.toggle_reveal(what)
        });
        ui.on_open_url({
            let app = app.clone();
            move || app.open_url()
        });

        APP.set(Some(app.clone()));

        // The first screen.
        let first = path.or_else(|| app.recents.borrow().most_recent().map(|r| r.path.clone()));
        match first {
            Some(path) => app.show_unlock(path),
            None => app.show_first_run(),
        }
        app
    }

    /// Go back to the unlock screen of the database named on the command line (the self-test).
    pub fn reopen_command_line(&self) {
        if let Some(path) = self.launch_path.borrow().clone() {
            self.show_unlock(path);
        }
    }

    /// Look at the file on disk now, instead of at the next tick (the self-test).
    pub fn check_file(&self) {
        self.worker.send(Command::CheckFile);
    }

    /// The file of the open (or about to be opened) database.
    pub fn current_path(&self) -> Option<PathBuf> {
        self.path.borrow().clone()
    }

    pub fn set_observer(&self, observer: impl FnMut(Observed) + 'static) {
        *self.observer.borrow_mut() = Some(Box::new(observer));
    }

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
    pub fn rows(&self) -> &EntryRows {
        &self.rows
    }

    /// Wait for the worker to finish what it does at the end: clear the clipboard if it is still
    /// ours, drop the vault. Called when the window is closed or the app quits.
    pub fn quit(&self) -> bool {
        self.worker.shutdown(Duration::from_secs(3))
    }

    // ---- screens -----------------------------------------------------------------------

    pub fn show_first_run(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        *self.phase.borrow_mut() = Phase::Closed;
        ui.set_has_recents(!self.recents.borrow().items().is_empty());
        ui.set_error(SharedString::new());
        ui.set_busy(false);
        ui.set_drag_over(false);
        ui.set_screen(Screen::FirstRun);
    }

    /// The unlock screen for a database file.
    pub fn show_unlock(&self, path: PathBuf) {
        let Some(ui) = self.ui.upgrade() else { return };
        *self.phase.borrow_mut() = Phase::Closed;
        let modified = std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(0));
        let home = dirs::home_dir();
        ui.set_file_name(file_name_of(&path).as_str().into());
        ui.set_where_line(
            present::where_line(&path, home.as_deref(), modified, now_unix())
                .as_str()
                .into(),
        );
        ui.set_key_file_name(SharedString::new());
        ui.set_error(SharedString::new());
        ui.set_kdf_prompt(false);
        ui.set_busy(false);
        *self.key_file.borrow_mut() = None;
        self.pending_kdf.set(None);
        self.fill_recents(&path, home.as_deref());
        *self.path.borrow_mut() = Some(path);
        ui.set_screen(Screen::Unlock);
        bump_focus(&ui);
    }

    fn fill_recents(&self, current: &Path, home: Option<&Path>) {
        let items: Vec<RecentItem> = self
            .recents
            .borrow()
            .items()
            .iter()
            .filter(|r| r.path != current)
            .map(|r| RecentItem {
                name: file_name_of(&r.path).as_str().into(),
                folder: present::folder_label(&r.path, home).as_str().into(),
            })
            .collect();
        self.recents_model.set_vec(items);
    }

    pub fn show_create(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        ui.set_error(SharedString::new());
        ui.set_busy(false);
        ui.set_new_path(SharedString::new());
        ui.set_screen(Screen::Create);
    }

    fn back(&self) {
        if matches!(*self.phase.borrow(), Phase::Opening { .. }) {
            return;
        }
        let last = self.recents.borrow().most_recent().map(|r| r.path.clone());
        let on_create = self
            .ui
            .upgrade()
            .is_some_and(|ui| ui.get_screen() == Screen::Create);
        match last {
            Some(path) if !on_create => self.show_unlock(path),
            _ => self.show_first_run(),
        }
    }

    /// A database was chosen (dialog, drop, recent list): go to its unlock screen.
    pub fn open_path(&self, path: PathBuf) {
        if matches!(*self.phase.borrow(), Phase::Opening { .. } | Phase::Open) {
            return;
        }
        self.show_unlock(path);
    }

    /// A file was dropped on the window.
    pub fn dropped(&self, path: PathBuf) {
        let is_database = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("kdbx"));
        if is_database {
            self.open_path(path);
        } else {
            self.toast("That is not a .kdbx file");
        }
    }

    pub fn set_drag_over(&self, over: bool) {
        if let Some(ui) = self.ui.upgrade() {
            ui.set_drag_over(over);
        }
    }

    fn pick_recent(&self, index: i32) {
        let path = usize::try_from(index).ok().and_then(|i| {
            let current = self.path.borrow().clone();
            self.recents
                .borrow()
                .items()
                .iter()
                .filter(|r| Some(&r.path) != current.as_ref())
                .nth(i)
                .map(|r| r.path.clone())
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
            ui.set_error("Choose where to keep the new database.".into());
            return;
        }
        if password.is_empty() {
            ui.set_error("Type a master password.".into());
            return;
        }
        if password != again {
            ui.set_error("The two passwords are not the same.".into());
            return;
        }
        let mut path = PathBuf::from(path);
        if path.extension().is_none() {
            path.set_extension("kdbx");
        }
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
        let weak = Rc::downgrade(&current().expect("the app is installed"));
        let _ = slint::spawn_local(async move {
            let dialog = rfd::AsyncFileDialog::new()
                .set_title("Choose a database")
                .add_filter("KeePass database", &["kdbx"]);
            if let (Some(file), Some(app)) = (dialog.pick_file().await, weak.upgrade()) {
                app.open_path(file.path().to_path_buf());
            }
        });
    }

    fn choose_key_file(&self) {
        let weak = Rc::downgrade(&current().expect("the app is installed"));
        let _ = slint::spawn_local(async move {
            let dialog = rfd::AsyncFileDialog::new().set_title("Choose a key file");
            if let (Some(file), Some(app)) = (dialog.pick_file().await, weak.upgrade()) {
                app.set_key_file(file.path().to_path_buf());
            }
        });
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
        let weak = Rc::downgrade(&current().expect("the app is installed"));
        let _ = slint::spawn_local(async move {
            let dialog = rfd::AsyncFileDialog::new()
                .set_title("Create a database")
                .set_file_name("Passwords.kdbx")
                .add_filter("KeePass database", &["kdbx"]);
            if let (Some(file), Some(app)) = (dialog.save_file().await, weak.upgrade())
                && let Some(ui) = app.ui.upgrade()
            {
                ui.set_new_path(file.path().to_string_lossy().as_ref().into());
            }
        });
    }

    // ---- the main screen: what the user does ---------------------------------------------

    fn lock(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !matches!(*self.phase.borrow(), Phase::Open) {
            return;
        }
        self.worker.send(Command::Lock);
        self.close_main(&ui);
        let path = self.path.borrow().clone();
        match path {
            Some(path) => self.show_unlock(path),
            None => self.show_first_run(),
        }
        self.observe(Observed::Locked);
    }

    /// Forget everything about the open database on this side.
    fn close_main(&self, ui: &MainWindow) {
        *self.phase.borrow_mut() = Phase::Closed;
        self.rows.clear();
        self.side.set_vec(Vec::new());
        *self.browsing.borrow_mut() = Browsing::default();
        self.selected.set(None);
        self.reveal_timer.stop();
        self.code_timer.stop();
        self.file_timer.stop();
        self.toast_timer.stop();
        ui.set_toast(SharedString::new());
        ui.set_has_detail(false);
        ui.set_detail(DetailData::default());
        ui.set_current_row(-1);
        ui.set_count_text(SharedString::new());
        ui.set_widen_text(SharedString::new());
        ui.set_empty_text(SharedString::new());
        ui.set_status_text(SharedString::new());
    }

    fn side_clicked(&self, index: i32) {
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
        {
            let mut b = self.browsing.borrow_mut();
            b.scope_target = Some(target);
            b.everywhere = false;
        }
        self.rebuild_side();
        self.browse();
    }

    fn side_toggled(&self, index: i32) {
        let Some(group_index) = usize::try_from(index).ok().and_then(|i| {
            match self.browsing.borrow().lines.get(i)?.target {
                Some(Target::Group { index }) => Some(index),
                _ => None,
            }
        }) else {
            return;
        };
        let (id, expanded) = {
            let mut b = self.browsing.borrow_mut();
            let expanded = !b.expanded[group_index];
            b.expanded[group_index] = expanded;
            (b.sidebar.groups[group_index].id, expanded)
        };
        // The vault remembers it (quietly: it is not a change to save).
        self.worker.send(Command::SetExpanded {
            group: id,
            expanded,
        });
        self.rebuild_side();
    }

    /// Up or down in the sidebar: the next item row becomes the selection.
    fn side_move(&self, delta: i32) {
        let target = {
            let b = self.browsing.borrow();
            let items: Vec<&Target> = b.lines.iter().filter_map(|l| l.target.as_ref()).collect();
            let at = items
                .iter()
                .position(|t| Some(*t) == b.scope_target.as_ref())
                .unwrap_or(0);
            let next = (at as i64 + i64::from(delta)).clamp(0, items.len() as i64 - 1);
            items.get(next as usize).map(|t| (*t).clone())
        };
        if let Some(target) = target {
            self.select_target(target);
        }
    }

    fn query_edited(&self, query: &str) {
        {
            let mut b = self.browsing.borrow_mut();
            b.query = query.to_owned();
            if query.trim().is_empty() {
                b.everywhere = false;
            }
        }
        self.browse();
    }

    fn toggle_widen(&self) {
        {
            let mut b = self.browsing.borrow_mut();
            b.everywhere = !b.everywhere;
        }
        self.browse();
    }

    fn browse(&self) {
        let view = {
            let b = self.browsing.borrow();
            View {
                scope: b.scope(),
                query: b.query.clone(),
                everywhere: b.everywhere,
            }
        };
        self.worker.send(Command::Browse(view));
    }

    fn select_row(&self, index: i32) {
        let id = usize::try_from(index).ok().and_then(|i| self.rows.id_at(i));
        self.set_selected(id);
    }

    fn set_selected(&self, id: Option<EntryId>) {
        self.selected.set(id);
        self.forget_revealed();
        self.worker.send(Command::Select(id));
    }

    /// Hide what is shown revealed, and drop it from the window.
    fn forget_revealed(&self) {
        self.reveal_timer.stop();
        let had = !self.browsing.borrow().revealed.is_empty();
        self.browsing.borrow_mut().revealed.clear();
        if !had {
            return;
        }
        if let Some(ui) = self.ui.upgrade() {
            let mut detail = ui.get_detail();
            detail.password_shown = false;
            detail.password_text = SharedString::new();
            for i in 0..detail.fields.row_count() {
                if let Some(mut item) = detail.fields.row_data(i)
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

    fn copy(&self, what: i32) {
        let (Some(entry), Some(field)) = (self.selected.get(), self.field_for(what)) else {
            return;
        };
        self.worker.send(Command::Copy { entry, field });
    }

    fn toggle_reveal(&self, what: i32) {
        let (Some(entry), Some(field)) = (self.selected.get(), self.field_for(what)) else {
            return;
        };
        let shown = self.browsing.borrow().revealed.contains(&field);
        if shown {
            self.hide(&field);
        } else {
            self.worker.send(Command::Reveal { entry, field });
        }
    }

    fn hide(&self, field: &Field) {
        self.browsing.borrow_mut().revealed.retain(|f| f != field);
        let Some(ui) = self.ui.upgrade() else { return };
        let mut detail = ui.get_detail();
        match field {
            Field::Password => {
                detail.password_shown = false;
                detail.password_text = SharedString::new();
            }
            other => {
                let at = self
                    .browsing
                    .borrow()
                    .detail_fields
                    .iter()
                    .position(|f| &f.field == other);
                if let Some(mut item) = at.and_then(|i| detail.fields.row_data(i).map(|r| (i, r))) {
                    item.1.shown = false;
                    item.1.value = SharedString::new();
                    detail.fields.set_row_data(item.0, item.1);
                }
            }
        }
        ui.set_detail(detail);
    }

    fn open_url(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        let url = ui.get_detail().url.to_string();
        if !ui.get_has_detail() || !present::is_web_url(&url) {
            return;
        }
        if let Err(error) = open::that_detached(url.trim()) {
            self.toast(&format!("Cannot open the address: {error}"));
        }
    }

    fn toast(&self, text: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        ui.set_toast(text.into());
        let weak = self.ui.clone();
        self.toast_timer
            .start(TimerMode::SingleShot, toast_for(), move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_toast(SharedString::new());
                }
            });
    }

    // ---- what the worker says ----------------------------------------------------------

    fn apply(&self, event: Event) {
        let Some(ui) = self.ui.upgrade() else { return };
        match event {
            Event::Unlocked(unlocked) => self.apply_unlocked(&ui, unlocked),
            Event::UnlockFailed { id, failure } => {
                if !self.is_opening(id) {
                    return;
                }
                *self.phase.borrow_mut() = Phase::Closed;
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
                    ui.set_error(failure.message.as_str().into());
                }
                // The text stays in the field, selected, ready to be typed over.
                bump_focus(&ui);
                self.observe(Observed::UnlockFailed);
            }
            Event::List(listing) => {
                if matches!(*self.phase.borrow(), Phase::Open) {
                    self.apply_list(&ui, listing);
                }
            }
            Event::Detail(detail) => {
                if matches!(*self.phase.borrow(), Phase::Open) {
                    self.apply_detail(&ui, detail);
                }
            }
            Event::Revealed {
                entry,
                field,
                secret,
            } => {
                if self.selected.get() == Some(entry) && matches!(*self.phase.borrow(), Phase::Open)
                {
                    self.apply_revealed(&ui, field, secret.expose());
                }
            }
            Event::Code(code) => self.apply_code(&ui, code),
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
            Event::ClipboardCleared(cleared) => self.observe(Observed::ClipboardCleared(cleared)),
            Event::FileState(state) => {
                ui.set_status_text(
                    match state {
                        FileState::Same => "File unchanged",
                        FileState::Changed => "File changed on disk",
                        FileState::Missing => "File not found",
                    }
                    .into(),
                );
                self.observe(Observed::FileState(state));
            }
            Event::Locked => {}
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
        {
            let mut recents = self.recents.borrow_mut();
            recents.touch(&unlocked.path, now_unix());
            // A settings file that cannot be written is not worth stopping the user for.
            let _ = recents.save();
        }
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
        ui.set_status_text("File unchanged".into());
        ui.set_screen(Screen::Main);
        let weak = self.ui.clone();
        self.file_timer
            .start(TimerMode::Repeated, FILE_CHECK_EVERY, move || {
                if weak.upgrade().is_some()
                    && let Some(app) = current()
                {
                    app.worker.send(Command::CheckFile);
                }
            });
        self.observe(Observed::Unlocked {
            open_time: unlocked.open_time,
        });
    }

    fn rebuild_side(&self) {
        let (lines, rows) = {
            let b = self.browsing.borrow();
            let lines = side_lines(&b.sidebar, &b.expanded);
            let rows: Vec<SideRow> = lines
                .iter()
                .map(|line| SideRow {
                    kind: i32::from(line.target.is_some()),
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
            (lines, rows)
        };
        self.browsing.borrow_mut().lines = lines;
        self.side.set_vec(rows);
    }

    fn apply_list(&self, ui: &MainWindow, listing: Listing) {
        let started = Instant::now();
        let (count, empty, widen) = {
            let b = self.browsing.borrow();
            list_texts(&listing, &b.scope_label())
        };
        self.rows.replace(listing.entries);
        // Keep the selection if the entry is still in the list; otherwise there is none.
        let kept = self
            .selected
            .get()
            .and_then(|id| self.rows.position_of(id).map(|row| (id, row)));
        match kept {
            Some((_, row)) => ui.set_current_row(row as i32),
            None => {
                ui.set_current_row(-1);
                if self.selected.get().is_some() {
                    self.selected.set(None);
                    self.forget_revealed();
                    ui.set_has_detail(false);
                    self.code_timer.stop();
                }
            }
        }
        ui.set_count_text(count.as_str().into());
        ui.set_empty_text(empty.as_str().into());
        ui.set_widen_text(widen.as_str().into());
        self.observe(Observed::Listed {
            vault_time: listing.took,
            apply_time: started.elapsed(),
        });
    }

    fn apply_detail(&self, ui: &MainWindow, detail: Option<Detail>) {
        match detail {
            Some(detail) if self.selected.get() == Some(detail.id) => {
                let data = self.detail_data(&detail);
                self.browsing.borrow_mut().detail_fields = detail.fields;
                ui.set_detail(data);
                ui.set_has_detail(true);
                if detail.code.is_some() {
                    let weak = self.ui.clone();
                    self.code_timer
                        .start(TimerMode::Repeated, Duration::from_secs(1), move || {
                            if weak.upgrade().is_some()
                                && let Some(app) = current()
                                && let Some(id) = app.selected.get()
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
        DetailData {
            title: title.into(),
            letter: rows::letter_of(title).as_str().into(),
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
        }
    }

    fn apply_code(&self, ui: &MainWindow, code: CodeLine) {
        if self.selected.get() != Some(code.entry) {
            return;
        }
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
                let Some(i) = at else { return };
                let Some(mut item) = detail.fields.row_data(i) else {
                    return;
                };
                item.shown = true;
                item.value = text.into();
                detail.fields.set_row_data(i, item);
            }
        }
        ui.set_detail(detail);
        self.browsing.borrow_mut().revealed.push(field);
        // Hide again after a while, whatever else happens.
        let weak = self.ui.clone();
        self.reveal_timer
            .start(TimerMode::SingleShot, REVEAL_FOR, move || {
                if weak.upgrade().is_some()
                    && let Some(app) = current()
                {
                    app.forget_revealed();
                }
            });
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
        }
    }
}

/// The sidebar as lines: the library, the groups that are visible (a collapsed group hides what is
/// below it), the tags, and the recycle bin apart and quiet.
///
/// Left out on purpose: "Favourites" and "Weak or reused" of the mockup, because the vault has no
/// such list yet and the shell must not compute them.
fn side_lines(sidebar: &Sidebar, expanded: &[bool]) -> Vec<SideLine> {
    let item = |target, label: &str, icon, count| SideLine {
        target: Some(target),
        label: label.to_owned(),
        icon,
        count,
        depth: 0,
        chevron: None,
        quiet: false,
    };
    let caption = |label: &str| SideLine {
        target: None,
        label: label.to_owned(),
        icon: 0,
        count: None,
        depth: 0,
        chevron: None,
        quiet: false,
    };
    let mut lines = vec![
        caption("Library"),
        item(Target::All, "All entries", 1, Some(sidebar.all)),
        item(Target::Codes, "Codes", 2, Some(sidebar.codes)),
    ];
    if !sidebar.groups.is_empty() {
        lines.push(caption("Groups"));
        let mut hidden_below: Option<u32> = None;
        for (index, group) in sidebar.groups.iter().enumerate() {
            if let Some(depth) = hidden_below {
                if group.depth > depth && !group.direct_only {
                    continue;
                }
                hidden_below = None;
            }
            let open = expanded.get(index).copied().unwrap_or(false);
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
            });
        }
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
        lines.push(SideLine {
            quiet: true,
            ..item(Target::Bin(id), "Recycle Bin", 5, Some(count))
        });
    }
    lines
}

/// The count line, the empty-state text and the widen/narrow link for a list.
fn list_texts(listing: &Listing, scope_label: &str) -> (String, String, String) {
    let shown = listing.entries.len();
    let query = listing.view.query.trim();
    let scoped = !matches!(listing.view.scope, Scope::All);
    if query.is_empty() {
        let empty = match &listing.view.scope {
            Scope::All => "No entries yet.".to_owned(),
            Scope::Bin(_) => "The recycle bin is empty.".to_owned(),
            _ => format!("No entries in {scope_label}."),
        };
        // With nothing typed the list is the scope, so the vault's count of the scope is the count.
        return (
            present::entries_text(listing.scope_count as usize),
            empty,
            String::new(),
        );
    }
    let count = if !scoped {
        format!("{} found", present::format_count(shown))
    } else if listing.view.everywhere {
        format!("{} found in all entries", present::format_count(shown))
    } else {
        format!("{} found in {scope_label}", present::format_count(shown))
    };
    let empty = if scoped && !listing.view.everywhere {
        format!("Nothing matches “{query}” in {scope_label}.")
    } else {
        format!("Nothing matches “{query}”.")
    };
    let widen = match (scoped, listing.view.everywhere) {
        (false, _) => String::new(),
        (true, false) => "Search all entries".to_owned(),
        (true, true) => format!("Only in {scope_label}"),
    };
    (count, empty, widen)
}

fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

/// Ask the unlock view to put the cursor in the password field and select what is there.
fn bump_focus(ui: &MainWindow) {
    ui.set_focus_password_ticket(ui.get_focus_password_ticket().wrapping_add(1));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::{GroupItem, View};
    use vault::TagCount;

    fn group(i: u8, name: &str, depth: u32, has_children: bool) -> GroupItem {
        GroupItem {
            id: gid(i),
            name: name.into(),
            depth,
            count: 3,
            expanded: false,
            has_children,
            direct_only: false,
        }
    }

    fn gid(i: u8) -> GroupId {
        GroupId::from_uuid(uuid::Uuid::from_bytes([i; 16]))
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
        }
    }

    fn labels(lines: &[SideLine]) -> Vec<&str> {
        lines.iter().map(|l| l.label.as_str()).collect()
    }

    #[test]
    fn collapsed_groups_hide_what_is_below_them() {
        let s = sidebar();
        let closed = side_lines(&s, &[false, false, false, false]);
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
        let one = side_lines(&s, &[true, false, false, false]);
        assert!(labels(&one).contains(&"Db") && !labels(&one).contains(&"Replicas"));
        let all = side_lines(&s, &[true, true, false, false]);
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
        let lines = side_lines(&sidebar(), &[false; 4]);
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
        );
        assert_eq!(labels(&bare), ["Library", "All entries", "Codes"]);
    }

    fn listing(shown: usize, scope: Scope, query: &str, everywhere: bool) -> Listing {
        let _ = shown;
        Listing {
            entries: Vec::new(),
            view: View {
                scope,
                query: query.into(),
                everywhere,
            },
            scope_count: 0,
            took: Duration::ZERO,
        }
    }

    #[test]
    fn the_count_line_and_the_empty_states_say_where_they_look() {
        let work = Scope::Group {
            id: gid(1),
            deep: true,
        };
        let (count, empty, widen) = list_texts(&listing(0, Scope::All, "", false), "All entries");
        assert_eq!(
            (count.as_str(), empty.as_str(), widen.as_str()),
            ("0 entries", "No entries yet.", "")
        );
        let (_, empty, _) = list_texts(&listing(0, work.clone(), "", false), "Work");
        assert_eq!(empty, "No entries in Work.");
        let (_, empty, _) = list_texts(&listing(0, Scope::Bin(gid(9)), "", false), "Recycle Bin");
        assert_eq!(empty, "The recycle bin is empty.");

        let (count, empty, widen) =
            list_texts(&listing(0, Scope::All, "zzz", false), "All entries");
        assert_eq!(
            (count.as_str(), empty.as_str(), widen.as_str()),
            ("0 found", "Nothing matches “zzz”.", "")
        );
        let (count, empty, widen) = list_texts(&listing(0, work.clone(), "zzz", false), "Work");
        assert_eq!(count, "0 found in Work");
        assert_eq!(empty, "Nothing matches “zzz” in Work.");
        assert_eq!(widen, "Search all entries");
        let (count, empty, widen) = list_texts(&listing(0, work, "zzz", true), "Work");
        assert_eq!(count, "0 found in all entries");
        assert_eq!(empty, "Nothing matches “zzz”.");
        assert_eq!(widen, "Only in Work");
    }
}
