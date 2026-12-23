//! What the menu bar (macOS; see the `MenuBar` in `ui/main.slint`) does that the window has no
//! callback for. Lock calls the callback that the window's own Lock calls and is not here.
//!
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

impl App {
    /// The menu bar's callbacks.
    pub(super) fn wire_menubar(ui: &MainWindow, app: &Rc<App>) {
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
}
