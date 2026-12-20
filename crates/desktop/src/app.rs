//! The controller: connects the window to the worker.
//!
//! Everything here runs on the UI thread and is quick. It turns what the user does into
//! [`Command`]s and what the worker answers into model and property changes. It decides nothing
//! about the vault's content: the group tree, the filtering and the search all come from it.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};
use vault::{EntryId, GroupId};
use zeroize::Zeroizing;

use crate::worker::{
    self, Command, Detail, Event, GroupLine, Listing, UnlockRequest, Unlocked, Worker,
};
use crate::{DetailData, GroupRow, MainWindow, rows::EntryRows};

/// What a shell test can watch for: one value per event the UI has applied.
#[derive(Debug, Clone)]
pub enum Observed {
    Unlocked {
        /// The worker's time to read, derive the key and decrypt.
        open_time: Duration,
    },
    UnlockFailed,
    Listed {
        shown: usize,
        /// The vault call (`entries` or `search`) on the worker thread.
        vault_time: Duration,
        /// Replacing the model and setting the properties on the UI thread.
        apply_time: Duration,
    },
    Detailed,
    Locked,
}

type Observer = Box<dyn FnMut(Observed)>;

enum Phase {
    Locked,
    Unlocking { id: u64, cancel: Arc<AtomicBool> },
    Unlocked,
}

pub struct App {
    ui: Weak<MainWindow>,
    worker: Worker,
    rows: Rc<EntryRows>,
    groups: Rc<VecModel<GroupRow>>,
    /// What each row of `groups` stands for; `None` is "All entries". Parallel to `groups`.
    group_ids: RefCell<Vec<Option<GroupId>>>,
    phase: RefCell<Phase>,
    next_attempt: Cell<u64>,
    selected: Cell<Option<EntryId>>,
    observer: RefCell<Option<Observer>>,
}

thread_local! {
    /// The events come from the worker thread and hop onto this thread, where the app lives.
    static APP: RefCell<Option<Rc<App>>> = const { RefCell::new(None) };
}

impl App {
    /// Start the worker, wire the window's callbacks to it, and take the first unlock path from
    /// `path` (the command line).
    pub fn install(ui: &MainWindow, path: Option<PathBuf>) -> Rc<App> {
        let worker = worker::spawn(|event| {
            // The loop may be gone already while the process shuts down.
            let _ = slint::invoke_from_event_loop(move || {
                APP.with_borrow(|app| {
                    if let Some(app) = app {
                        app.apply(event);
                    }
                });
            });
        });
        let rows = Rc::new(EntryRows::default());
        let groups = Rc::new(VecModel::default());
        let app = Rc::new(App {
            ui: ui.as_weak(),
            worker,
            rows: rows.clone(),
            groups: groups.clone(),
            group_ids: RefCell::default(),
            phase: RefCell::new(Phase::Locked),
            next_attempt: Cell::new(1),
            selected: Cell::new(None),
            observer: RefCell::default(),
        });

        ui.set_entries(ModelRc::from(rows));
        ui.set_groups(ModelRc::from(groups));
        if let Some(path) = path {
            ui.set_path(path.to_string_lossy().as_ref().into());
        }

        // The closures hold the app strongly and the app holds the window weakly: no cycle.
        ui.on_unlock({
            let app = app.clone();
            move |path, password, key_file| app.unlock(&path, &password, &key_file)
        });
        ui.on_cancel_unlock({
            let app = app.clone();
            move || app.cancel_unlock()
        });
        ui.on_lock({
            let app = app.clone();
            move || app.lock()
        });
        ui.on_group_selected({
            let app = app.clone();
            move |index| app.show_group(index)
        });
        ui.on_query_edited({
            let app = app.clone();
            move |query| app.search(&query)
        });
        ui.on_row_selected({
            let app = app.clone();
            move |index| app.select_row(index)
        });
        ui.on_choose_database({
            let app = app.clone();
            move || app.choose_file(false)
        });
        ui.on_choose_key_file({
            let app = app.clone();
            move || app.choose_file(true)
        });

        APP.set(Some(app.clone()));
        app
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

    /// The same model, as the window holds it.
    pub fn rows_model(&self) -> Rc<dyn slint::Model<Data = crate::EntryRow>> {
        self.rows.clone()
    }

    // ---- what the user does ------------------------------------------------------------

    /// The password arrives as a Slint string and leaves as a wiped-on-drop buffer; the field it
    /// came from was emptied by the window before this call. The copy Slint made is not ours to
    /// wipe (see the report).
    fn unlock(&self, path: &str, password: &str, key_file: &str) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !matches!(*self.phase.borrow(), Phase::Locked) {
            return;
        }
        let password = Zeroizing::new(password.to_owned());
        let path = path.trim();
        if path.is_empty() {
            ui.set_error("Choose the database file first.".into());
            return;
        }
        let key_file = key_file.trim();
        let id = self.next_attempt.get();
        self.next_attempt.set(id + 1);
        let cancel = Arc::new(AtomicBool::new(false));
        *self.phase.borrow_mut() = Phase::Unlocking {
            id,
            cancel: cancel.clone(),
        };
        ui.set_error(SharedString::new());
        ui.set_busy(true);
        self.worker.send(Command::Unlock(UnlockRequest {
            id,
            path: PathBuf::from(path),
            password,
            key_file: (!key_file.is_empty()).then(|| PathBuf::from(key_file)),
            cancel,
        }));
    }

    fn cancel_unlock(&self) {
        let phase = std::mem::replace(&mut *self.phase.borrow_mut(), Phase::Locked);
        if let Phase::Unlocking { cancel, .. } = phase {
            cancel.store(true, Ordering::SeqCst);
        }
        if let Some(ui) = self.ui.upgrade() {
            ui.set_busy(false);
            bump_focus(&ui);
        }
    }

    fn lock(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        *self.phase.borrow_mut() = Phase::Locked;
        self.worker.send(Command::Lock);
        self.rows.clear();
        self.groups.set_vec(Vec::new());
        self.group_ids.borrow_mut().clear();
        self.selected.set(None);
        ui.set_has_detail(false);
        ui.set_detail(DetailData::default());
        ui.set_current_group(0);
        ui.set_current_row(-1);
        ui.set_count_text(SharedString::new());
        ui.set_busy(false);
        ui.set_error(SharedString::new());
        ui.set_unlocked(false);
        self.observe(Observed::Locked);
    }

    fn show_group(&self, index: i32) {
        let id = usize::try_from(index)
            .ok()
            .and_then(|i| self.group_ids.borrow().get(i).copied());
        if let Some(group) = id {
            self.worker.send(Command::ShowGroup(group));
        }
    }

    fn search(&self, query: &str) {
        self.worker.send(Command::Search(query.to_owned()));
    }

    fn select_row(&self, index: i32) {
        let id = usize::try_from(index).ok().and_then(|i| self.rows.id_at(i));
        self.selected.set(id);
        self.worker.send(Command::Select(id));
    }

    /// A native file dialog. It opens on the UI thread's event loop and does not block it.
    fn choose_file(&self, key_file: bool) {
        let ui = self.ui.clone();
        let _ = slint::spawn_local(async move {
            let mut dialog = rfd::AsyncFileDialog::new();
            dialog = if key_file {
                dialog.set_title("Choose a key file")
            } else {
                dialog
                    .set_title("Choose a database")
                    .add_filter("KeePass database", &["kdbx"])
            };
            if let Some(file) = dialog.pick_file().await {
                let path: SharedString = file.path().to_string_lossy().as_ref().into();
                if let Some(ui) = ui.upgrade() {
                    if key_file {
                        ui.set_key_file(path);
                    } else {
                        ui.set_path(path);
                    }
                }
            }
        });
    }

    // ---- what the worker says ----------------------------------------------------------

    fn apply(&self, event: Event) {
        let Some(ui) = self.ui.upgrade() else { return };
        match event {
            Event::Unlocked(unlocked) => self.apply_unlocked(&ui, unlocked),
            Event::UnlockFailed { id, failure } => {
                if !self.is_unlocking(id) {
                    return;
                }
                *self.phase.borrow_mut() = Phase::Locked;
                ui.set_busy(false);
                ui.set_error(failure.message.as_str().into());
                // The field was emptied when the button was pressed; put the cursor back in it.
                bump_focus(&ui);
                self.observe(Observed::UnlockFailed);
            }
            Event::List(listing) => {
                if matches!(*self.phase.borrow(), Phase::Unlocked) {
                    self.apply_list(&ui, listing);
                }
            }
            Event::Detail(detail) => {
                if matches!(*self.phase.borrow(), Phase::Unlocked) {
                    self.apply_detail(&ui, detail);
                }
            }
            Event::Locked => {}
        }
    }

    fn is_unlocking(&self, attempt: u64) -> bool {
        matches!(&*self.phase.borrow(), Phase::Unlocking { id, .. } if *id == attempt)
    }

    fn apply_unlocked(&self, ui: &MainWindow, unlocked: Unlocked) {
        if !self.is_unlocking(unlocked.id) {
            // Cancelled in the meantime: let the worker drop what it opened.
            self.worker.send(Command::Discard(unlocked.id));
            return;
        }
        *self.phase.borrow_mut() = Phase::Unlocked;

        let mut ids = vec![None];
        let mut rows = vec![GroupRow {
            name: "All entries".into(),
            depth: 0,
            count: format_count(unlocked.total).into(),
            is_bin: false,
        }];
        for GroupLine {
            id,
            name,
            depth,
            count,
            is_recycle_bin,
        } in unlocked.groups
        {
            ids.push(Some(id));
            rows.push(GroupRow {
                name: name.as_str().into(),
                depth: depth as i32,
                count: format_count(count as usize).into(),
                is_bin: is_recycle_bin,
            });
        }
        *self.group_ids.borrow_mut() = ids;
        self.groups.set_vec(rows);

        ui.set_file_name(unlocked.file_name.as_str().into());
        ui.set_current_group(0);
        ui.set_busy(false);
        ui.set_error(SharedString::new());
        ui.set_unlocked(true);
        self.observe(Observed::Unlocked {
            open_time: unlocked.open_time,
        });
    }

    fn apply_list(&self, ui: &MainWindow, listing: Listing) {
        let started = Instant::now();
        let shown = listing.entries.len();
        self.rows.replace(listing.entries);
        self.selected.set(None);
        ui.set_current_row(-1);
        ui.set_has_detail(false);
        ui.set_count_text(
            format!("{} of {}", format_count(shown), format_count(listing.total)).into(),
        );
        self.observe(Observed::Listed {
            shown,
            vault_time: listing.took,
            apply_time: started.elapsed(),
        });
    }

    fn apply_detail(&self, ui: &MainWindow, detail: Option<Detail>) {
        match detail {
            Some(detail) if self.selected.get() == Some(detail.id) => {
                ui.set_detail(DetailData {
                    title: detail.title.as_str().into(),
                    user: detail.username.as_str().into(),
                    url: detail.url.as_str().into(),
                    notes: detail.notes.as_str().into(),
                });
                ui.set_has_detail(true);
            }
            // Stale (another row was chosen since) or cleared.
            Some(_) => return,
            None => ui.set_has_detail(false),
        }
        self.observe(Observed::Detailed);
    }
}

/// Ask the unlock view to put the focus back on the password field.
fn bump_focus(ui: &MainWindow) {
    ui.set_focus_password_ticket(ui.get_focus_password_ticket().wrapping_add(1));
}

/// 4567 as "4,567".
pub fn format_count(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::format_count;

    #[test]
    fn counts_get_thousands_separators() {
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1000), "1,000");
        assert_eq!(format_count(4567), "4,567");
        assert_eq!(format_count(1234567), "1,234,567");
    }
}
