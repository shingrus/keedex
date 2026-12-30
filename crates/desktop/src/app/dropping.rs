//! Files dragged from the file manager onto the window: a database is opened; with an entry on
//! view (or its form open) any other file is attached to it.

use super::*;

/// What a dropped file does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Drop {
    /// A database: its unlock screen (nothing while one is open, see [`App::open_path`]).
    Open,
    /// Said that it is not a database.
    Refuse,
    /// Nothing at all.
    Ignore,
    /// It joins the files the form is to attach.
    Form,
    /// It is attached to the entry on view.
    Entry(EntryId),
}

/// What the choice depends on.
#[derive(Debug, Clone, Copy)]
struct State {
    /// A database is open and on view.
    unlocked: bool,
    form_open: bool,
    /// See [`App::attach_blocked`].
    blocked: bool,
    /// The entry on view, and whether it is in the recycle bin.
    shown: Option<(EntryId, bool)>,
}

fn decide(path: &Path, state: State) -> Drop {
    let is_database = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("kdbx"));
    if is_database {
        return Drop::Open;
    }
    if !state.unlocked {
        return Drop::Refuse;
    }
    if state.form_open {
        return if state.blocked {
            Drop::Ignore
        } else {
            Drop::Form
        };
    }
    match state.shown {
        Some((entry, false)) if !state.blocked => Drop::Entry(entry),
        _ => Drop::Refuse,
    }
}

/// The files of each entry, in the order they came.
fn batches(dropped: Vec<(EntryId, PathBuf)>) -> Vec<(EntryId, Vec<PathBuf>)> {
    let mut out: Vec<(EntryId, Vec<PathBuf>)> = Vec::new();
    for (entry, path) in dropped {
        match out.iter_mut().find(|(id, _)| *id == entry) {
            Some((_, paths)) => paths.push(path),
            None => out.push((entry, vec![path])),
        }
    }
    out
}

impl App {
    fn drop_state(&self, ui: &MainWindow) -> State {
        let unlocked =
            matches!(*self.phase.borrow(), Phase::Open) && ui.get_screen() == Screen::Main;
        State {
            unlocked,
            form_open: self.form_is_open(),
            blocked: unlocked && self.attach_blocked(),
            shown: self
                .shown_entry()
                .filter(|_| ui.get_has_detail())
                .map(|id| (id, ui.get_detail().in_bin)),
        }
    }

    /// A file was dropped on the window.
    pub fn dropped(&self, path: PathBuf) {
        let Some(ui) = self.ui.upgrade() else { return };
        match decide(&path, self.drop_state(&ui)) {
            Drop::Open => self.open_path(path),
            Drop::Refuse => self.toast("That is not a .kdbx file"),
            Drop::Ignore => {}
            Drop::Form => self.attachment_chosen_for(self.form_serial(), path),
            Drop::Entry(entry) => self.queue_attach(entry, path),
        }
    }

    /// The system sends one event for each file of a drop: they are gathered until this turn of
    /// the event loop is over, and attached together, as one change of the entry.
    fn queue_attach(&self, entry: EntryId, path: PathBuf) {
        let first = self.pending_drop.borrow().is_empty();
        self.pending_drop.borrow_mut().push((entry, path));
        if first {
            Timer::single_shot(Duration::ZERO, || {
                if let Some(app) = current() {
                    app.flush_drops();
                }
            });
        }
    }

    fn flush_drops(&self) {
        let pending = std::mem::take(&mut *self.pending_drop.borrow_mut());
        // Nothing for a database that was locked, or is being, meanwhile.
        if !matches!(*self.phase.borrow(), Phase::Open) || self.closing() {
            return;
        }
        for (entry, paths) in batches(pending) {
            self.send_attach(entry, paths);
        }
    }

    /// A file is being held over the window. One event for each file of the drag.
    pub fn hovered(&self, path: &Path) {
        self.set_drag_over(true);
        let Some(ui) = self.ui.upgrade() else { return };
        if matches!(decide(path, self.drop_state(&ui)), Drop::Entry(_)) {
            ui.set_attach_over(true);
        }
    }

    /// The first-run screen's drop area; false also takes the entry's "Attach" away.
    pub fn set_drag_over(&self, over: bool) {
        if let Some(ui) = self.ui.upgrade() {
            ui.set_drag_over(over);
            if !over {
                ui.set_attach_over(false);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> EntryId {
        EntryId::from_uuid(uuid::Uuid::from_bytes([1; 16]))
    }

    fn on_view() -> State {
        State {
            unlocked: true,
            form_open: false,
            blocked: false,
            shown: Some((id(), false)),
        }
    }

    #[test]
    fn a_file_is_attached_to_the_entry_on_view_only() {
        let file = Path::new("/tmp/scan.pdf");
        assert_eq!(decide(file, on_view()), Drop::Entry(id()));
        for state in [
            // Locked: whatever was shown before is not attached to.
            State {
                unlocked: false,
                ..on_view()
            },
            State {
                blocked: true,
                ..on_view()
            },
            State {
                shown: None,
                ..on_view()
            },
            // In the recycle bin, where the entry cannot be edited.
            State {
                shown: Some((id(), true)),
                ..on_view()
            },
        ] {
            assert_eq!(decide(file, state), Drop::Refuse, "{state:?}");
        }
    }

    #[test]
    fn with_the_form_open_the_file_goes_to_the_form_or_nowhere() {
        let file = Path::new("/tmp/scan.pdf");
        let form = State {
            form_open: true,
            ..on_view()
        };
        assert_eq!(decide(file, form), Drop::Form);
        let blocked = State {
            blocked: true,
            ..form
        };
        assert_eq!(decide(file, blocked), Drop::Ignore);
    }

    #[test]
    fn the_files_of_one_drop_go_together() {
        let other = EntryId::from_uuid(uuid::Uuid::from_bytes([2; 16]));
        let path = |name: &str| PathBuf::from(name);
        assert_eq!(
            batches(vec![
                (id(), path("a")),
                (other, path("b")),
                (id(), path("c"))
            ]),
            [(id(), vec![path("a"), path("c")]), (other, vec![path("b")])]
        );
    }

    #[test]
    fn a_database_is_never_attached() {
        for name in ["/tmp/a.kdbx", "/tmp/A.KDBX"] {
            assert_eq!(decide(Path::new(name), on_view()), Drop::Open);
        }
    }
}
