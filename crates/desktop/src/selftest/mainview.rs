//! The read view of the main window as pictures (`KEEDEX_DESKTOP_SELFTEST=mainview`, with the
//! database of `examples/make_mockup_vault.rs`; the demo database runs too, with other titles):
//! the states of the mockups' screens 3, 9 and 15, at the window's minimum size, which is the one
//! the mockup's screen 15a is drawn at. Fast to run (a minute, not the full script), so
//! that the pictures can be measured against the mockup after every change.

use super::*;

impl Runner {
    async fn at_size(&self, width: f64, height: f64) {
        self.ui()
            .window()
            .set_size(slint::LogicalSize::new(width as f32, height as f32));
        self.check(
            &format!("the main window is {width} x {height}"),
            self.window_is((width, height)).await,
        );
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
    }

    /// The thin bar over the list's right edge takes a drag: the list is scrolled to the end (the
    /// row selected last is in view), a drag of its thumb upwards brings the first rows into
    /// view, which the picture of the window shows (the window has no number for it).
    async fn drag_the_list_bar(&self) {
        let ui = self.ui();
        let window = ui.window();
        let picture = || {
            ui.window()
                .take_snapshot()
                .ok()
                .map(|b| b.as_slice().to_vec())
        };
        let before = picture();
        // The list starts at the sidebar's edge, its shown width less its line; its thumb is 4 pt
        // wide, 3 pt from the list's edge, and at the end of the track.
        let x = ui.get_sidebar_shown() + ui.get_list_shown() - 1.0 - 5.0;
        let button = slint::platform::PointerEventButton::Left;
        let at = |y: f32| slint::LogicalPosition::new(x, y);
        window.dispatch_event(WindowEvent::PointerMoved {
            position: at(300.0),
        });
        window.dispatch_event(WindowEvent::PointerPressed {
            position: at(300.0),
            button,
        });
        for y in [280.0, 240.0, 200.0, 150.0, 100.0] {
            window.dispatch_event(WindowEvent::PointerMoved { position: at(y) });
        }
        window.dispatch_event(WindowEvent::PointerReleased {
            position: at(100.0),
            button,
        });
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        self.snap("31-main-min-list-dragged").await;
        let after = picture();
        self.check(
            "dragging the thin bar scrolls the list",
            before.is_some() && after.is_some() && before != after,
        );
    }

    /// A click in the right 14 points of the list (where the scroll bar's hit area used to lie,
    /// all along the list) reaches the row under it: two clicks at different heights select two
    /// different rows.
    async fn click_the_row_at_the_edge(&self) {
        let ui = self.ui();
        let window = ui.window();
        let button = slint::platform::PointerEventButton::Left;
        let x = ui.get_sidebar_shown() + ui.get_list_shown() - 1.0 - 12.0;
        let mut chosen = Vec::new();
        for y in [110.0f32, 300.0] {
            let position = slint::LogicalPosition::new(x, y);
            window.dispatch_event(WindowEvent::PointerMoved { position });
            window.dispatch_event(WindowEvent::PointerPressed { position, button });
            window.dispatch_event(WindowEvent::PointerReleased { position, button });
            self.settle().await;
            sleep(Duration::from_millis(300)).await;
            chosen.push(ui.get_current_row());
        }
        eprintln!("selftest: clicks at the list's right edge chose rows {chosen:?}");
        self.check(
            "a click at the right edge of a row (list longer than the window) selects that row",
            chosen[0] >= 0 && chosen[1] >= 0 && chosen[0] != chosen[1],
        );
    }

    pub(super) async fn mainview_scenario(self: &Rc<Self>) {
        let ui = self.ui();
        let opened = self.unlock_now().await;
        self.check("unlocks", opened);
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        self.at_size(860.0, 520.0).await;
        self.snap("31-main-min-nothing-selected").await;

        // The Production database, as in the mockup's screens 3 and 15a.
        for _ in 0..20 {
            if ui.get_detail().title == "Production database" {
                break;
            }
            self.down().await;
        }
        sleep(Duration::from_millis(300)).await;
        self.check(
            "the entry is the Production database",
            ui.get_detail().title == "Production database",
        );
        self.snap("31-main-min-entry").await;
        // The same entry in the window's own first size (the mockup's screens 3 and 9c at the app's
        // pane widths).
        self.at_size(1180.0, 720.0).await;
        self.snap("30-main-large-entry").await;
        self.at_size(860.0, 520.0).await;

        // A list longer than the window: the selection walks down it, the list scrolls to keep the
        // row in view (with the thin bar at the edge, which takes no room).
        if self.app.rows().len() >= 10 {
            for _ in 0..6 {
                self.down().await;
            }
            sleep(Duration::from_millis(300)).await;
            self.snap("31-main-min-list-scrolled").await;
            self.drag_the_list_bar().await;
            self.click_the_row_at_the_edge().await;
        }

        // The Recycle Bin's entry (it has no user name), selected.
        self.click_side("Recycle Bin").await;
        self.down().await;
        // The entry is read by the worker: give it time on a busy machine.
        for _ in 0..50 {
            if ui.get_has_detail() && ui.get_detail().in_bin {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
        sleep(Duration::from_millis(300)).await;
        self.check(
            "the bin's entry is shown, with its buttons",
            ui.get_has_detail() && ui.get_detail().in_bin,
        );
        self.snap("31-main-min-bin-entry").await;

        // A search that finds nothing, with a group selected.
        self.click_side("Servers").await;
        self.type_text("redis");
        self.lists().await;
        self.settle().await;
        self.check("nothing matches", self.app.rows().is_empty());
        self.snap("31-main-min-nothing-matches").await;
        self.press(Key::Escape);
        self.lists().await;
        self.click_side("All entries").await;

        // The unlock screen with the note of an automatic lock, at the size of the main window
        // (the compact window of the unlock screen is the full script's).
        self.lock_now().await;
        self.check(
            "locking shows the unlock screen",
            ui.get_screen() == Screen::Unlock,
        );
        for (which, name) in [
            (1, "32-unlock-note-1-line"),
            (2, "32-unlock-note-3-lines-draft"),
        ] {
            self.app.test_show_lock_note(which);
            sleep(Duration::from_millis(200)).await;
            self.snap(name).await;
        }
        self.app.test_show_lock_note(0);
    }
}
