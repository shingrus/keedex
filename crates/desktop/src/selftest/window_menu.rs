//! `KEEDEX_DESKTOP_SELFTEST=window-menu` (Windows): the menu button of the main screen, which has
//! what the menu bar has on macOS, and every file dialog of the app. The rows by the keyboard, where the focus is afterwards, the
//! real file dialogs (they belong to the window, and closing one changes nothing), and the keys
//! of Open and Save As.

use slint::LogicalPosition;
use slint::platform::PointerEventButton;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, GW_OWNER, GetWindow, GetWindowThreadProcessId, IsWindowVisible, PostMessageW,
    WM_CLOSE,
};

use super::*;

const OPEN: &str = "Choose a database";
const SAVE_AS: &str = "Save the database as";

/// This program's dialog with that title, if it is on the screen.
fn dialog(title: &str) -> Option<HWND> {
    let title: Vec<u16> = title.encode_utf16().chain([0]).collect();
    let mut process = 0;
    // SAFETY: the title ends with a zero and outlives the call; the rest take any handle.
    unsafe {
        let found = FindWindowW(std::ptr::null(), title.as_ptr());
        GetWindowThreadProcessId(found, &mut process);
        (!found.is_null() && process == std::process::id() && IsWindowVisible(found) != 0)
            .then_some(found)
    }
}

impl Runner {
    async fn click_menu_button(&self) {
        let ui = self.ui();
        // The middle of the button: 28 points, 4 before the lock's, in the sidebar's first row.
        let position = LogicalPosition::new(ui.get_sidebar_shown() - 57.0, 23.0);
        ui.window()
            .dispatch_event(WindowEvent::PointerMoved { position });
        ui.window().dispatch_event(WindowEvent::PointerPressed {
            position,
            button: PointerEventButton::Left,
        });
        ui.window().dispatch_event(WindowEvent::PointerReleased {
            position,
            button: PointerEventButton::Left,
        });
        self.settle().await;
    }

    /// Open the menu and choose its row (from 1) with the keys.
    async fn choose_in_menu(&self, row: usize) {
        self.click_menu_button().await;
        for _ in 0..row {
            self.press(Key::DownArrow);
        }
        self.press(Key::Return);
        self.settle().await;
    }

    /// The dialog comes, holds the window behind it, and leaves everything as it was when closed.
    async fn dialog_comes_and_goes(&self, how: &str, title: &str) {
        let (path, screen) = (self.app.current_path(), self.ui().get_screen());
        let came = self
            .until(Duration::from_secs(10), || dialog(title).is_some())
            .await;
        self.check(&format!("{how}: the dialog comes"), came);
        let Some(shown) = dialog(title) else { return };
        // SAFETY: plain questions about a window.
        let owner = unsafe { GetWindow(shown, GW_OWNER) };
        self.check(
            &format!("{how}: it holds the window behind it"),
            !owner.is_null() && unsafe { IsWindowEnabled(owner) } == 0,
        );
        // (A dialog that is still being made does not take the message.)
        sleep(Duration::from_millis(700)).await;
        // SAFETY: a message with no pointers.
        unsafe { PostMessageW(shown, WM_CLOSE, 0, 0) };
        let gone = self
            .until(Duration::from_secs(10), || {
                dialog(title).is_none() && unsafe { IsWindowEnabled(owner) } != 0
            })
            .await;
        self.settle().await;
        self.check(
            &format!("{how}: closed, everything is as it was"),
            gone && self.ui().get_screen() == screen && self.app.current_path() == path,
        );
    }

    pub(super) async fn window_menu_scenario(self: &Rc<Self>) {
        let ui = self.ui();

        // The dialogs of the screens before a database is open.
        ui.invoke_choose_another();
        self.dialog_comes_and_goes("Open another file", OPEN).await;
        ui.invoke_add_key_file();
        self.dialog_comes_and_goes("Add key file", "Choose a key file")
            .await;
        ui.invoke_create_database();
        self.settle().await;
        self.check("the create screen comes", ui.get_screen() == Screen::Create);
        ui.invoke_choose_new_place();
        self.dialog_comes_and_goes("the new database's place", "Create a database")
            .await;
        ui.invoke_back();
        self.settle().await;

        self.check("unlocks", self.open_database().await);

        self.click_menu_button().await;
        self.snap("90-window-menu").await;
        self.press(Key::Escape);
        // The screen takes the focus back a moment after the menu closes.
        sleep(Duration::from_millis(200)).await;
        self.settle().await;
        self.press(Key::DownArrow);
        self.settle().await;
        self.check(
            "Esc closes the menu, and the list has the keys again",
            ui.get_current_row() == 0 && !ui.get_has_password_change(),
        );

        self.choose_in_menu(3).await;
        self.check(
            "the third row opens Change master password",
            self.change_dialog_is_new(),
        );
        self.check(
            "the focus is in Current password",
            self.typed_into("a").await == 1,
        );
        self.press(Key::Escape);
        sleep(Duration::from_millis(200)).await;
        self.settle().await;
        self.check("Esc closes it", !ui.get_has_password_change());

        self.choose_in_menu(2).await;
        self.dialog_comes_and_goes("the second row, Save As", SAVE_AS)
            .await;
        self.choose_in_menu(1).await;
        self.dialog_comes_and_goes("the first row, Open", OPEN)
            .await;

        self.chord("o");
        self.dialog_comes_and_goes("Ctrl+O", OPEN).await;
        let shift = || slint::SharedString::from(special(Key::Shift));
        ui.window()
            .dispatch_event(WindowEvent::KeyPressed { text: shift() });
        self.chord("S");
        ui.window()
            .dispatch_event(WindowEvent::KeyReleased { text: shift() });
        self.dialog_comes_and_goes("Ctrl+Shift+S", SAVE_AS).await;

        self.check("a form opens", self.open_new().await);
        ui.invoke_form_attach();
        self.dialog_comes_and_goes("Attach a file", "Attach a file")
            .await;
        self.check("the form is still open", ui.get_editing());
    }
}
