//! The two screens with a master password as pictures (`KEEDEX_DESKTOP_SELFTEST=passwordview`):
//! the unlock screen (mockups 2 and 8) and the create screen (mockup 7), each with the keyboard
//! layout badge and the Caps Lock arrow and line (mockup states 2b to 2e and 7e, 7f) and without
//! them. The window is the compact one, 440 x 620 pt. The keyboard is the one the test says
//! (`App::test_set_keyboard`), never the machine's own, and the checks say only whether the
//! badge is on show, not which layout it is.

use super::*;
use crate::keyboard::{self, Keyboard, Names, Posted};

/// Names of the self-test's own: posting them does not tell the other programs on the machine
/// that the layout changed.
const TEST_NAMES: Names = Names {
    selected_changed: "app.keedex.selftest.keyboard-selected-changed",
    enabled_changed: "app.keedex.selftest.keyboard-enabled-changed",
};

const STRONG: &str = "Vq7#mPz2!Lw9&Kd4xRb";
const FAIR: &str = "kd8vq2mz4ht";
const FAIR_AGAIN: &str = "kd8vq2mz4";

impl Runner {
    /// The create screen as the mockup's 7a: a place, and the same password twice.
    async fn create_with(&self, first: &str, second: &str) {
        let ui = self.ui();
        // Another screen and back, so that the fields are new and empty.
        self.app.show_first_run();
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        // A picture makes the window draw, which is when the screen that is gone is dropped.
        let _ = ui.window().take_snapshot();
        self.check(
            "the first-run screen came up between",
            ui.get_screen() == Screen::FirstRun,
        );
        self.app.show_create();
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        ui.set_new_path("~/Dropbox/Work.kdbx".into());
        self.type_text(first);
        self.press(Key::Return);
        self.type_text(second);
        self.settle().await;
        sleep(Duration::from_millis(200)).await;
    }

    async fn keyboard_is(&self, badge: &str, caps_lock: bool) {
        self.app.test_set_keyboard(badge, caps_lock);
        self.settle().await;
        sleep(Duration::from_millis(150)).await;
        let (shown, caps) = self.app.test_keyboard_shown();
        self.check(
            &format!(
                "the badge is {}shown and Caps Lock is {}",
                if badge.is_empty() { "not " } else { "" },
                if caps_lock { "on" } else { "off" }
            ),
            shown == !badge.is_empty() && caps == caps_lock,
        );
    }

    /// The way from the system to the window: a notice that the layout, or the layouts there are,
    /// changed, and a flags-changed event of the keyboard, each make the window read the keyboard
    /// (which the self-test says what it is).
    async fn keyboard_notices(&self) {
        keyboard::watch_with(TEST_NAMES, crate::app::keyboard_notice);
        let shown = |badge: bool, caps: bool| {
            let app = self.app.clone();
            move || app.test_keyboard_shown() == (badge, caps)
        };
        // The window does not know yet: only the notice tells it.
        keyboard::set_fake(Keyboard {
            badge: "EN".into(),
            caps_lock: false,
        });
        self.check(
            "before a notice the window shows nothing of it",
            self.app.test_keyboard_shown() == (false, false),
        );
        keyboard::post_for_test(Posted::SelectedChanged, TEST_NAMES);
        self.check(
            "a changed layout shows the badge",
            self.until(Duration::from_secs(5), shown(true, false)).await,
        );
        keyboard::set_fake(Keyboard::default());
        keyboard::post_for_test(Posted::EnabledChanged, TEST_NAMES);
        self.check(
            "a changed set of layouts takes the badge away",
            self.until(Duration::from_secs(5), shown(false, false))
                .await,
        );
        keyboard::post_for_test(Posted::CapsLock(true), TEST_NAMES);
        self.check(
            "Caps Lock pressed shows the arrow",
            self.until(Duration::from_secs(5), shown(false, true)).await,
        );
        keyboard::post_for_test(Posted::CapsLock(false), TEST_NAMES);
        self.check(
            "Caps Lock pressed again takes it away",
            self.until(Duration::from_secs(5), shown(false, false))
                .await,
        );
        self.keyboard_is("", false).await;
    }

    pub(super) async fn passwordview_scenario(self: &Rc<Self>) {
        let ui = self.ui();
        let compact = window_mode::compact_size(&ui);
        self.check("the unlock screen is up", ui.get_screen() == Screen::Unlock);
        self.check(
            "the window is the compact one",
            self.window_is(compact).await,
        );
        // The mockup's database.
        ui.set_file_name("Work.kdbx".into());
        ui.set_where_line("Dropbox · changed 2 hours ago".into());
        self.settle().await;

        self.keyboard_notices().await;

        // ---- unlock (mockup 2a to 2e) ----
        self.keyboard_is("", false).await;
        self.snap("70-unlock-2a-neither").await;
        self.keyboard_is("EN", false).await;
        self.snap("70-unlock-2b-badge").await;
        self.keyboard_is("EN", true).await;
        self.snap("70-unlock-2c-badge-caps-lock").await;
        self.keyboard_is("RU", true).await;
        ui.set_error("Wrong password or key file. Try again.".into());
        self.settle().await;
        self.snap("70-unlock-2d-wrong-password-caps-lock").await;
        ui.set_error(slint::SharedString::new());
        self.keyboard_is("", true).await;
        self.app.test_show_lock_note(1);
        self.settle().await;
        sleep(Duration::from_millis(150)).await;
        self.snap("70-unlock-2e-lock-note-caps-lock").await;
        self.app.test_show_lock_note(0);
        self.keyboard_is("", false).await;
        // The typed text still goes to the field with the badge on show.
        self.keyboard_is("EN", true).await;
        self.type_text("abc");
        self.settle().await;
        self.check(
            "typing reaches the password field with the badge and the arrow shown",
            ui.get_unlock_typed() == 3,
        );
        self.keyboard_is("", false).await;

        // ---- create (mockup 7a to 7f) ----
        self.create_with(STRONG, STRONG).await;
        self.check("the create screen is up", ui.get_screen() == Screen::Create);
        self.check(
            "the strength line says Strong for a long password",
            ui.get_create_strength_level() == 4
                && ui.get_create_strength_text() == "Strong · 19 characters",
        );
        self.snap("71-create-7a-filled").await;
        ui.set_busy(true);
        self.settle().await;
        sleep(Duration::from_millis(200)).await;
        self.snap("71-create-7c-busy").await;
        ui.set_busy(false);
        ui.set_create_error_field(1);
        ui.set_error("A file with this name already exists. Choose another name.".into());
        self.settle().await;
        self.snap("71-create-7d-name-taken").await;
        ui.set_error(slint::SharedString::new());

        self.create_with(FAIR, FAIR_AGAIN).await;
        self.check(
            "the strength line says Fair for a short password",
            ui.get_create_strength_level() == 2
                && ui.get_create_strength_text() == "Fair · 11 characters",
        );
        ui.invoke_create(FAIR.into(), FAIR_AGAIN.into());
        self.settle().await;
        self.check(
            "two different passwords are refused at the second field",
            ui.get_error().starts_with("The two passwords") && ui.get_create_error_field() == 3,
        );
        self.snap("71-create-7b-differ").await;

        self.create_with(STRONG, STRONG).await;
        self.keyboard_is("EN", false).await;
        self.snap("71-create-7e-badge").await;
        self.keyboard_is("EN", true).await;
        self.snap("71-create-7f-badge-caps-lock").await;
        self.keyboard_is("", true).await;
        self.snap("71-create-caps-lock-only").await;
        // The error and the Caps Lock line together.
        self.keyboard_is("EN", true).await;
        ui.set_create_error_field(3);
        ui.set_error("The two passwords are not the same.".into());
        self.settle().await;
        self.snap("71-create-error-and-caps-lock").await;
        ui.set_error(slint::SharedString::new());
        self.keyboard_is("", false).await;
        self.app.show_first_run();
    }
}
