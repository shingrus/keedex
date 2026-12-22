//! The minimum-size scenario (`KEEDEX_DESKTOP_SELFTEST=minsize`): the main window as small as it
//! can be made, with an entry and its form, and the group select of the form worked with the keys
//! (the list takes the keys, moves the highlight, keeps the row in view, chooses).
//!
//! Run by `tests/selftest.rs` on a database with many groups (and a long note, to see the notes
//! box grow and scroll), and by hand on the demo database for the pictures.

use super::*;
use crate::{AreaProbe, SelectProbe, Theme};

/// The rows of the open list are this tall, with this much padding above the first.
const ROW: f32 = 30.0;
const PAD: f32 = 4.0;

impl Runner {
    /// Is the highlighted row of the open list inside what the list shows?
    fn highlight_in_view(&self) -> bool {
        let ui = self.ui();
        let probe = ui.global::<SelectProbe>();
        let top = PAD + probe.get_highlight() as f32 * ROW;
        let shown_from = -probe.get_scroll();
        top >= shown_from - 0.5 && top + ROW <= shown_from + probe.get_list_height() + 0.5
    }

    /// The letter spacing of a masked field must not look at what is typed in it: a spacing that
    /// follows the text (Rust is asked about every text, see `Theme.no-tracking`) would tell an
    /// onlooker that the password has a non-Latin character, and where. Types a password with
    /// Cyrillic and accented letters into the master password field of the unlock screen and
    /// looks at every text Rust was asked about.
    async fn masked_field_ignores_its_text(&self) {
        let ui = self.ui();
        let asked: Rc<RefCell<Vec<String>>> = Rc::default();
        let log = asked.clone();
        ui.global::<Theme>().on_no_tracking(move |text| {
            log.borrow_mut().push(text.to_string());
            crate::rows::no_tracking(text.as_str())
        });
        let typed = "sécret-ПАРОЛЬ-9x";
        self.type_text(typed);
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        self.check(
            "the master password was typed into the masked field",
            ui.get_unlock_typed() == typed.chars().count() as i32,
        );
        let (saw_other_texts, saw_the_password) = {
            let asked = asked.borrow();
            (
                asked.iter().any(|t| t.contains("Unlock")),
                asked
                    .iter()
                    .any(|t| t.contains("ПАРОЛЬ") || t.contains("ret-") || t.contains("9x")),
            )
        };
        self.check(
            "the screen asked about other texts (the check can see what is asked)",
            saw_other_texts,
        );
        self.check(
            "the spacing of a masked field never looks at its text",
            !saw_the_password,
        );
        // Back to an empty field.
        for _ in 0..typed.chars().count() {
            self.press(Key::Backspace);
        }
        self.settle().await;
        ui.global::<Theme>()
            .on_no_tracking(|text| crate::rows::no_tracking(text.as_str()));
    }

    pub(super) async fn minsize_scenario(self: &Rc<Self>) {
        let ui = self.ui();
        self.masked_field_ignores_its_text().await;
        // The main window as small as it can be made: the list, an entry and the form.
        let opened = self.unlock_now().await;
        self.check("unlocks", opened);
        self.settle().await;
        // The whole list with the fifth entry open (the demo database's Production database).
        for _ in 0..5 {
            self.press(Key::DownArrow);
            sleep(Duration::from_millis(80)).await;
        }
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        self.snap("24-main-entry-selected").await;
        self.type_text("production");
        // The search answers from the worker: wait for the list before moving in it.
        sleep(Duration::from_millis(600)).await;
        self.press(Key::DownArrow);
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        ui.window().set_size(slint::LogicalSize::new(860.0, 520.0));
        self.check(
            "the main window can be made as small as its minimum",
            self.window_is((860.0, 520.0)).await,
        );
        self.snap("25-main-at-minimum-size").await;
        self.chord("e");
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        self.snap("25-form-at-minimum-size").await;
        self.notes_box().await;
        self.group_select().await;
    }

    /// The notes box: at least its 56 px, it grows with the text up to 160 px, and then the wheel
    /// scrolls the text.
    async fn notes_box(&self) {
        let ui = self.ui();
        let area = ui.global::<AreaProbe>();
        // The box takes its height when the form has been laid out.
        self.until(Duration::from_secs(3), || area.get_height() > 50.0)
            .await;
        sleep(Duration::from_millis(300)).await;
        let height = area.get_height();
        self.check(
            "the notes box is between 54 and 160 px tall",
            (54.0..=160.0).contains(&height),
        );
        let mut scrolled = 0.0;
        if height >= 159.5 {
            self.snap("27-form-long-notes").await;
            ui.window().dispatch_event(WindowEvent::PointerScrolled {
                position: slint::LogicalPosition::new(area.get_x() + 30.0, area.get_y() + 30.0),
                delta_x: 0.0,
                delta_y: -60.0,
            });
            self.settle().await;
            sleep(Duration::from_millis(200)).await;
            scrolled = area.get_scroll();
            self.check("the wheel scrolls the notes", scrolled < -1.0);
            self.snap("27-form-long-notes-scrolled").await;
            // After a large deletion the text must not stay scrolled into blank space.
            let mut form = ui.get_form();
            form.notes = "only line".into();
            ui.set_form(form);
            self.settle().await;
            sleep(Duration::from_millis(300)).await;
            self.check(
                "the notes box shrinks back and shows the text from its start after a deletion",
                area.get_scroll() > -0.5 && area.get_height() < 57.0,
            );
            self.snap("27-form-notes-shortened").await;
        }
        eprintln!("selftest: notes box is {height:.0} px tall, scrolled {scrolled:.0}");
    }

    /// The group select, on the title's row: Tab reaches it (nothing has the focus when an
    /// entry's form opens: the first Tab goes to the title, the second to the select), Space opens
    /// its list, Down moves the highlight, Return chooses. With more rows than the list shows, the
    /// highlighted row is always in view, including at the end of the list and when the list opens
    /// on the last row.
    async fn group_select(&self) {
        let ui = self.ui();
        let probe = ui.global::<SelectProbe>();
        let count = ui.get_form().groups.row_count() as i32;
        let before = ui.get_form().group_index;
        self.press(Key::Tab);
        self.press(Key::Tab);
        self.type_text(" ");
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        self.check(
            "Space opens the list on the current group",
            probe.get_open() && probe.get_highlight() == before,
        );
        self.snap("26-form-group-select-open").await;
        // Holding the key that opened the list sends it again and again: that must not choose.
        for _ in 0..3 {
            ui.window()
                .dispatch_event(WindowEvent::KeyPressRepeated { text: " ".into() });
        }
        self.settle().await;
        self.check(
            "holding Space after it opened the list does not choose from it",
            probe.get_open() && ui.get_form().group_index == before,
        );
        // Two steps in the direction that has room: the list itself must get the keys, the
        // choice in the form does not move until Return.
        let (key, step) = if before + 2 < count {
            (Key::DownArrow, 2)
        } else {
            (Key::UpArrow, -2)
        };
        self.press(key);
        self.press(key);
        self.settle().await;
        self.check(
            "the open list takes the keys: two presses move its highlight by two",
            probe.get_open()
                && probe.get_highlight() == before + step
                && ui.get_form().group_index == before,
        );
        self.press(Key::Return);
        self.settle().await;
        self.check(
            "Return chooses the highlighted group and closes the list",
            !probe.get_open() && ui.get_form().group_index == before + step,
        );
        if count <= 7 {
            eprintln!("selftest: the list has {count} rows: the long list was not looked at");
            return;
        }
        // A long list: End, then the last row is chosen and is in view; opening on the last row
        // shows it; Home goes back to the top; Esc closes without choosing.
        self.type_text(" ");
        self.settle().await;
        self.press(Key::End);
        self.settle().await;
        self.check(
            "End goes to the last of a long list and keeps it in view",
            probe.get_highlight() == count - 1 && self.highlight_in_view(),
        );
        self.snap("26-form-group-select-last").await;
        self.press(Key::Return);
        self.settle().await;
        self.check(
            "the last group, beyond the seventh row, is chosen",
            count - 1 > 6 && ui.get_form().group_index == count - 1 && !probe.get_open(),
        );
        self.type_text(" ");
        self.settle().await;
        self.check(
            "a list opened on the last group shows it",
            probe.get_open() && probe.get_highlight() == count - 1 && self.highlight_in_view(),
        );
        // Up, one row at a time, up to the first, the highlight in view at every step.
        let mut in_view = true;
        for _ in 0..count - 1 {
            self.press(Key::UpArrow);
            sleep(Duration::from_millis(30)).await;
            in_view &= self.highlight_in_view();
        }
        self.until(Duration::from_secs(5), || probe.get_highlight() == 0)
            .await;
        self.settle().await;
        in_view &= self.highlight_in_view();
        eprintln!(
            "selftest: after Up: in_view {in_view}, highlight {}, scroll {}, open {}",
            probe.get_highlight(),
            probe.get_scroll(),
            probe.get_open()
        );
        self.check(
            "going up from the last to the first row keeps the highlight in view",
            in_view && probe.get_highlight() == 0 && probe.get_scroll() > -0.5,
        );
        self.press(Key::Escape);
        self.settle().await;
        eprintln!(
            "selftest: after Esc: open {}, group_index {} of {count}",
            probe.get_open(),
            ui.get_form().group_index
        );
        self.check(
            "Esc closes the list and chooses nothing",
            !probe.get_open() && ui.get_form().group_index == count - 1,
        );
        // Home and End on the closed select choose the first and the last.
        self.press(Key::Home);
        self.settle().await;
        let first = ui.get_form().group_index == 0;
        self.press(Key::End);
        self.settle().await;
        self.check(
            "Home and End on the closed select choose the first and the last group",
            first && ui.get_form().group_index == count - 1,
        );
    }
}
