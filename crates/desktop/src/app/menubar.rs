//! What the menu bar (macOS; see the `MenuBar` in `ui/main.slint`) does that the window has no
//! callback for. Elsewhere the main screen has a menu button with Open, Save As and Change master
//! password, and the keys of the first two (`ui/browser.slint`, `ui/main.slint`). Lock calls the callback that the window's own Lock calls and is not here.
//!
//! * **Open…** shows the unlock screen's file picker. With a database open, a picked file locks
//!   it (the way Lock does, questions and all) and its unlock screen follows.
//! * **Save** is the entry form's Save (every other change is saved as it is made).
//! * **Save As…** writes the database to a new file, and the app goes on in that one.
//! * **Change master password…** opens its dialog (see `app/password_change.rs`).
//! * **Close Window** is the window's own close: the same event the red button makes, so that it
//!   goes through `close_requested` (an open database is saved or asked about, as for Cmd+Q).
//! * **Find** does what Cmd+F does on the main screen: the focus goes to the search field and
//!   what is in it is selected.
//! * **Edit** (Cut, Copy, Paste, Select All): Slint has no way to ask the text field that has the
//!   focus to do these, and the native Edit menu's own items would send `copy:` and the like to
//!   AppKit's first responder, which is the window's view and not a field. So each item sends the
//!   key that the platform has for it (Cmd+C, ...) to the window, as the window system would, and
//!   the key takes the route a typed one takes: the focused field's own handling and `Field`'s
//!   rule that a master password field never copies or cuts (it swallows Cmd+C and Cmd+X, whatever
//!   way they come). The menu bar cannot get round that rule, because it has no other way to the
//!   field. The key goes with the Meta key down as well, so that Slint's own matching of the
//!   menu's shortcuts in the window (exact modifiers) does not take it for the item again.
//! * **Window**: Minimize and Zoom.

use slint::platform::{Key, WindowEvent};

use super::*;
use crate::worker::Recovered;

/// The menu's Edit items, in the order of the `menu-edit` callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditItem {
    Cut,
    Copy,
    Paste,
    SelectAll,
}

impl EditItem {
    fn from_number(which: i32) -> Option<Self> {
        Some(match which {
            0 => Self::Cut,
            1 => Self::Copy,
            2 => Self::Paste,
            3 => Self::SelectAll,
            _ => return None,
        })
    }

    /// The letter of the key that goes with the command key.
    fn letter(self) -> &'static str {
        match self {
            Self::Cut => "x",
            Self::Copy => "c",
            Self::Paste => "v",
            Self::SelectAll => "a",
        }
    }
}

/// Whether the keyboard has the command key down at this moment (only what the window system
/// says; the window does not tell).
///
/// Not in the self-test: its keys are made by the program (they carry Command flags while they
/// are handled, which this would take for a held key) and no key is held; a Control press that
/// is not let go would stay down, as no real key's release comes to put it right.
#[cfg(all(target_os = "macos", not(feature = "selftest")))]
fn command_held() -> bool {
    use objc2_app_kit::{NSEvent, NSEventModifierFlags};
    NSEvent::modifierFlags_class().contains(NSEventModifierFlags::Command)
}

#[cfg(any(not(target_os = "macos"), feature = "selftest"))]
fn command_held() -> bool {
    false
}

/// Send `letter` with the platform's command key to the window, as a person holding it would,
/// with one difference that has to be there: the Meta key goes down with it.
///
/// Slint matches the menu bar's shortcuts in the window as well (`process_menubar_shortcuts`,
/// before any item sees the key), by comparing the modifiers exactly. A plain Cmd+C would match
/// the Copy item again, which is the item that is running: the item cannot be re-entered, so the
/// key would be taken and dropped. With Meta down as well the key matches no item (the menu's
/// shortcuts have Control only), and still means Cmd+C to everything else: the text input's
/// standard shortcuts, the main screen's own keys, and `Field`'s rule that a master password
/// field never copies or cuts (it looks at `control || meta`).
///
/// The Control press is always sent (the window may not have been told of a Cmd that the person
/// holds) and is let go only if the person is not holding the key; Meta is always let go.
fn send_command_key(window: &slint::Window, letter: &str) {
    let held = command_held();
    let key = |key: Key| -> slint::SharedString { char::from(key).to_string().into() };
    window.dispatch_event(WindowEvent::KeyPressed {
        text: key(Key::Control),
    });
    window.dispatch_event(WindowEvent::KeyPressed {
        text: key(Key::Meta),
    });
    window.dispatch_event(WindowEvent::KeyPressed {
        text: letter.into(),
    });
    window.dispatch_event(WindowEvent::KeyReleased {
        text: letter.into(),
    });
    window.dispatch_event(WindowEvent::KeyReleased {
        text: key(Key::Meta),
    });
    if !held {
        window.dispatch_event(WindowEvent::KeyReleased {
            text: key(Key::Control),
        });
    }
}

/// The key window, when it is not this one: a file dialog (`rfd` shows its panel as a window of
/// its own, the application's modal one) takes the keyboard, and the menu bar's keys still come
/// to the menu: they must not act on the window behind it. Not known (so `None`) without the
/// winit accessor.
#[cfg(target_os = "macos")]
fn other_key_window(ui: &MainWindow) -> Option<objc2::rc::Retained<objc2_app_kit::NSWindow>> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::NSApplication;
    let key = NSApplication::sharedApplication(MainThreadMarker::new()?).keyWindow()?;
    #[cfg(feature = "winit-hooks")]
    {
        use objc2_app_kit::NSView;
        use slint::winit_030::WinitWindowAccessor;
        use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let ours = ui
            .window()
            .with_winit_window(|w| match w.window_handle().ok()?.as_raw() {
                // SAFETY: the view is the window's own, alive while `w` is.
                RawWindowHandle::AppKit(h) => {
                    unsafe { h.ns_view.cast::<NSView>().as_ref() }.window()
                }
                _ => None,
            })
            .flatten()?;
        (!std::ptr::eq(&*ours, &*key)).then_some(key)
    }
    #[cfg(not(feature = "winit-hooks"))]
    {
        let _ = (ui, key);
        None
    }
}

/// What the Edit item does for the window that has the keyboard when that is not ours: the
/// standard action, to its first responder, as AppKit's own Edit menu would.
#[cfg(target_os = "macos")]
fn forward_to_key_window(item: EditItem) {
    use objc2::MainThreadMarker;
    use objc2::sel;
    use objc2_app_kit::NSApplication;
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let action = match item {
        EditItem::Cut => sel!(cut:),
        EditItem::Copy => sel!(copy:),
        EditItem::Paste => sel!(paste:),
        EditItem::SelectAll => sel!(selectAll:),
    };
    // SAFETY: a standard action with no target, sent from nothing: AppKit finds the responder.
    unsafe {
        NSApplication::sharedApplication(mtm).sendAction_to_from(action, None, None);
    }
}

/// Whether two paths name the same file: the same path, or the same one once links are followed.
fn names_same_file(a: &Path, b: &Path) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(a), Ok(b)) if a == b
        )
}

impl App {
    /// The menu bar's callbacks.
    pub(super) fn wire_menubar(ui: &MainWindow, app: &Rc<App>) {
        ui.on_menu_open({
            let app = app.clone();
            move || app.menu_open()
        });
        ui.on_menu_save({
            let app = app.clone();
            move || app.menu_save()
        });
        ui.on_menu_save_as({
            let app = app.clone();
            move || app.menu_save_as()
        });
        ui.on_menu_change_password({
            let app = app.clone();
            move || app.menu_change_password()
        });
        ui.on_menu_close_window({
            let app = app.clone();
            move || app.menu_close_window()
        });
        ui.on_menu_find({
            let app = app.clone();
            move || app.menu_find()
        });
        ui.on_menu_edit({
            let app = app.clone();
            move |which| app.menu_edit(which)
        });
        ui.on_menu_window({
            let app = app.clone();
            move |which| app.menu_window(which)
        });
    }

    /// Whether a file dialog has the keyboard: the File menu's items do nothing then.
    fn dialog_has_keys(ui: &MainWindow) -> bool {
        #[cfg(target_os = "macos")]
        return other_key_window(ui).is_some();
        #[cfg(not(target_os = "macos"))]
        {
            let _ = ui;
            false
        }
    }

    fn menu_open(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if Self::dialog_has_keys(&ui) {
            return;
        }
        let weak = Rc::downgrade(&current().expect("the app is installed"));
        let picker = over_window(database_picker(), &ui);
        let _ = slint::spawn_local(async move {
            if let (Some(file), Some(app)) = (picker.pick_file().await, weak.upgrade()) {
                app.open_picked(file.path().to_path_buf());
            }
        });
    }

    /// A file was picked by File, Open…. With a database open it is locked first, the way Lock
    /// does it, and the unlock screen that follows is the picked file's (see `closed`).
    fn open_picked(&self, path: PathBuf) {
        if !matches!(*self.phase.borrow(), Phase::Open) {
            self.open_path(path);
            return;
        }
        // The file that is open already: there is nothing to do.
        if self
            .path
            .borrow()
            .as_deref()
            .is_some_and(|open| names_same_file(open, &path))
        {
            return;
        }
        // A question, or a lock or quit on its way, came while the dialog was up: that goes first.
        if self.leaving_or_asking() {
            return;
        }
        *self.open_after_lock.borrow_mut() = Some(path);
        self.leave(Intent::Lock);
    }

    fn menu_save(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !Self::dialog_has_keys(&ui) && ui.get_editing() && !ui.get_form_busy() {
            self.form_save();
        }
    }

    fn menu_change_password(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if !Self::dialog_has_keys(&ui) {
            self.open_password_change();
        }
    }

    fn menu_save_as(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if Self::dialog_has_keys(&ui) || !self.can_save_as(&ui) {
            return;
        }
        let Some(from) = self.path.borrow().clone() else {
            return;
        };
        let mut dialog = rfd::AsyncFileDialog::new()
            .set_title("Save the database as")
            .set_file_name(file_name_of(&from))
            .add_filter("KeePass database", &["kdbx"]);
        if let Some(folder) = from.parent() {
            dialog = dialog.set_directory(folder);
        }
        let dialog = over_window(dialog, &ui);
        let weak = Rc::downgrade(&current().expect("the app is installed"));
        let _ = slint::spawn_local(async move {
            // The answer is for the database the dialog was opened for, if it is still open.
            if let (Some(file), Some(app)) = (dialog.save_file().await, weak.upgrade())
                && let Some(ui) = app.ui.upgrade()
                && app.can_save_as(&ui)
                && app.path.borrow().as_ref() == Some(&from)
            {
                app.worker.send(Command::SaveAs {
                    path: file.path().to_path_buf(),
                });
            }
        });
    }

    fn can_save_as(&self, ui: &MainWindow) -> bool {
        matches!(*self.phase.borrow(), Phase::Open)
            && !ui.get_editing()
            && !ui.get_has_password_change()
            && !self.leaving_or_asking()
    }

    /// The database was saved as another file: everything on this side follows it.
    pub(super) fn apply_saved_as(
        &self,
        ui: &MainWindow,
        path: PathBuf,
        file_name: String,
        recovered: Vec<Recovered>,
    ) {
        self.remember(&path);
        ui.set_file_name(file_name.as_str().into());
        self.browsing.borrow_mut().file_name = file_name;
        *self.path.borrow_mut() = Some(path);
        self.set_recovered(recovered);
    }

    /// The same event as the red button's: `close_requested` answers it, and hides the window
    /// (which ends the program) unless it keeps it for a question or a save.
    fn menu_close_window(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        // A file dialog has the keyboard: Cmd+W closes that, not this window.
        #[cfg(target_os = "macos")]
        if let Some(key) = other_key_window(&ui) {
            key.performClose(None);
            return;
        }
        ui.window().dispatch_event(WindowEvent::CloseRequested);
    }

    /// Cmd+F on the main screen (the form, a question and the settings have the keys then, and
    /// the menu item is not enabled).
    fn menu_find(&self) {
        let Some(ui) = self.ui.upgrade() else { return };
        if ui.get_screen() != Screen::Main
            || ui.get_editing()
            || ui.get_has_confirm()
            || ui.get_has_settings()
            || ui.get_generator().open
            || ui.get_has_password_change()
        {
            return;
        }
        // Like the `find-key` callback: a list copy key that is still waiting for a listing is
        // dropped, so the copy does not land after the user has moved on to the search.
        self.list_sync.borrow_mut().drop_pending();
        ui.set_focus_search_ticket(ui.get_focus_search_ticket().wrapping_add(1));
    }

    fn menu_edit(&self, which: i32) {
        let (Some(ui), Some(item)) = (self.ui.upgrade(), EditItem::from_number(which)) else {
            return;
        };
        // A file dialog has the keyboard: its field gets the action, not this window.
        #[cfg(target_os = "macos")]
        if other_key_window(&ui).is_some() {
            forward_to_key_window(item);
            return;
        }
        // Not inside the item's own `activated`: the menu's item list is being read while it
        // runs, and a key that changes what the items read (their `enabled`) could not be
        // answered then. One turn later the menu is done with it.
        let ui = ui.as_weak();
        slint::Timer::single_shot(std::time::Duration::ZERO, move || {
            if let Some(ui) = ui.upgrade() {
                send_command_key(ui.window(), item.letter());
            }
        });
    }

    fn menu_window(&self, which: i32) {
        let Some(ui) = self.ui.upgrade() else { return };
        match which {
            0 => ui.window().set_minimized(true),
            1 => {
                let window = ui.window();
                window.set_maximized(!window.is_maximized());
            }
            _ => {}
        }
    }
}

/// For the self-test.
#[cfg(feature = "selftest")]
impl App {
    /// How many times the window has said that the person did something.
    pub fn test_activity_count(&self) -> u64 {
        self.activity_count.get()
    }

    /// What the Save As panel's answer does, without the panel.
    pub fn test_save_as(&self, path: PathBuf) {
        self.worker.send(Command::SaveAs { path });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_file_is_known_by_its_links() {
        let dir = std::env::temp_dir().join(format!("kdx-menubar-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.kdbx");
        std::fs::write(&file, b"x").unwrap();
        std::fs::write(dir.join("b.kdbx"), b"x").unwrap();
        assert!(names_same_file(&file, &file));
        assert!(names_same_file(&file, &dir.join(".").join("a.kdbx")));
        assert!(!names_same_file(&file, &dir.join("b.kdbx")));
        assert!(!names_same_file(&file, &dir.join("missing.kdbx")));
        #[cfg(unix)]
        {
            let link = dir.join("link.kdbx");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(names_same_file(&file, &link));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
