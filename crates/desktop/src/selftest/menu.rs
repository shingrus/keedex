//! The menu bar of the window (`KEEDEX_DESKTOP_SELFTEST=menu`, macOS): the real native menu is
//! read item by item from `NSApp.mainMenu` (title, key equivalent, enabled) on every screen, and
//! driven the way a click is (`performActionForItemAtIndex:`) and a typed shortcut is
//! (`NSApp.sendEvent:` with a Cmd+key event), so that what the items do is what the window's own
//! controls do.
//!
//! `KEEDEX_DESKTOP_MENU_DUMP=<file>` writes the menus of every state, as text, to that file.
//! The harness (see `tests/selftest.rs`) names a database on the command line; its entries are
//! `Mailbox <n>`.

use super::nativemenu::{self, Item};
use super::*;

/// Every item that can be on or off, by path.
const LEAVES: &[&str] = &[
    "File/Open…",
    "File/Save",
    "File/Save As…",
    "File/Change master password…",
    "File/Lock",
    "File/Close Window",
    "Edit/Cut",
    "Edit/Copy",
    "Edit/Paste",
    "Edit/Select All",
    "Edit/Find",
    "Window/Minimize",
    "Window/Zoom",
];

/// The menus as the window declares them: title and shortcut of each item, separators as `-`.
const STRUCTURE: &[(&str, &[&str])] = &[
    (
        "File",
        &[
            "Open… ⌘O",
            "-",
            "Save ⌘S",
            "Save As… ⇧⌘S",
            "-",
            "Change master password…",
            "-",
            "Lock ⌘L",
            "Close Window ⌘W",
        ],
    ),
    (
        "Edit",
        &[
            "Cut ⌘X",
            "Copy ⌘C",
            "Paste ⌘V",
            "Select All ⌘A",
            "-",
            "Find ⌘F",
        ],
    ),
    ("Window", &["Minimize ⌘M", "Zoom"]),
    ("Help", &["Shortcuts"]),
];

/// The items that are on where a field takes keys.
const EDIT_KEYS: &[&str] = &["Edit/Cut", "Edit/Copy", "Edit/Paste", "Edit/Select All"];

/// Open…: on where a database may be picked (unlock, first run) and on the main screen with
/// nothing over it, the form included.
const OPEN: &[&str] = &["File/Open…"];

/// The items every state has on: the window can always be closed and minimized.
const ALWAYS: &[&str] = &["File/Close Window", "Window/Minimize"];

/// The items that are on, from the lists given.
fn on(lists: &[&[&'static str]]) -> Vec<&'static str> {
    lists.iter().flat_map(|l| l.iter().copied()).collect()
}

impl Runner {
    /// The menu bar is rebuilt from a timer one turn after a property changed: give it that.
    async fn menu_settle(&self) {
        self.settle().await;
        sleep(Duration::from_millis(250)).await;
    }

    /// The notes of the entry view are read-only text: a click in them copies nothing, Cmd+A
    /// and Cmd+C copy them through the app's own clipboard, and Esc gives the focus back to the
    /// search box. (The entry `Mailbox 0` has notes, see `tests/selftest.rs`.)
    async fn notes_are_selected_and_copied(&self) {
        let ui = self.ui();
        self.check(
            "the entry with notes is shown",
            self.select_title("Mailbox 0").await && ui.get_detail().title == "Mailbox 0",
        );
        self.settle().await;
        // The first line of the notes. The entry pane's content starts 16 pt past the two panes,
        // and the text is over 90 pt wide, so 50 pt past them is on it; above the notes are the
        // header (59 pt from the top) and two rows of 54 pt.
        let x = ui.get_sidebar_shown() + ui.get_list_shown() + 50.0;
        let position = slint::LogicalPosition::new(x, 202.0);
        let button = slint::platform::PointerEventButton::Left;
        self.clipboard_set("before the click");
        self.forget_seen();
        let window = ui.window();
        window.dispatch_event(WindowEvent::PointerMoved { position });
        window.dispatch_event(WindowEvent::PointerPressed { position, button });
        window.dispatch_event(WindowEvent::PointerReleased { position, button });
        let copied = self
            .observed(Duration::from_secs(1), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "a click in the notes copies nothing",
            copied.is_none() && clipboard_text().as_deref() == Some("before the click"),
        );
        self.chord("a");
        self.settle().await;
        self.forget_seen();
        self.chord("c");
        let copied = self
            .observed(Duration::from_secs(8), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "Cmd+A, Cmd+C in the notes copy them",
            copied.is_some() && clipboard_text().as_deref() == Some("first second third"),
        );
        // Esc drops the selection and leaves the notes: typing searches again.
        self.press(Key::Escape);
        self.settle().await;
        self.check(
            "after Esc in the notes typing goes into the search field",
            self.typing_finds_mailbox_5().await,
        );

        // Another entry, without notes, takes the place of notes with a selection: the keys
        // go to the search box.
        self.check(
            "the entry with notes is shown again",
            self.select_title("Mailbox 0").await && ui.get_detail().title == "Mailbox 0",
        );
        self.settle().await;
        let window = ui.window();
        window.dispatch_event(WindowEvent::PointerMoved { position });
        window.dispatch_event(WindowEvent::PointerPressed { position, button });
        window.dispatch_event(WindowEvent::PointerReleased { position, button });
        self.settle().await;
        self.chord("a");
        self.settle().await;
        self.check(
            "an entry without notes takes its place",
            self.select_title("Mailbox 1").await && ui.get_detail().title == "Mailbox 1",
        );
        self.settle().await;
        sleep(Duration::from_millis(300)).await;
        self.check(
            "after notes with a selection went, typing goes into the search field",
            self.typing_finds_mailbox_5().await,
        );
    }

    /// Type "5": true when the search box took it (the list is then `Mailbox 5` alone). The
    /// whole list is back afterwards.
    async fn typing_finds_mailbox_5(&self) -> bool {
        self.forget_seen();
        self.type_text("5");
        self.lists().await;
        let rows = self.ui().get_entries();
        let found =
            rows.row_count() == 1 && rows.row_data(0).is_some_and(|r| r.title == "Mailbox 5");
        self.press(Key::Escape);
        self.lists().await;
        found
    }

    fn native_on(&self, path: &str) -> bool {
        let parts: Vec<&str> = path.split('/').collect();
        nativemenu::find(&nativemenu::bar(), &parts).is_some_and(|i| i.enabled)
    }

    /// Click an item: false if it is not there or not on.
    fn click(&self, path: &str) -> bool {
        let parts: Vec<&str> = path.split('/').collect();
        nativemenu::perform(&parts)
    }

    /// Click an item and wait (the click reaches the window by the system's event queue) until
    /// `done` holds.
    async fn click_until(&self, path: &str, done: impl Fn() -> bool) -> bool {
        self.click(path) && self.until(Duration::from_secs(8), done).await
    }

    fn clipboard_set(&self, text: &str) {
        if let Ok(mut board) = arboard::Clipboard::new() {
            let _ = board.set_text(text);
        }
    }

    /// Add the menus to the dump file (if asked for) under a heading.
    fn dump_menus(&self, heading: &str) {
        let Some(path) = std::env::var_os("KEEDEX_DESKTOP_MENU_DUMP") else {
            return;
        };
        use std::io::Write;
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(
                file,
                "== {heading}\n{}",
                nativemenu::dump(&nativemenu::bar())
            );
        }
    }

    /// The menu bar says, on this screen, that exactly these items are on.
    async fn menu_state(&self, state: &str, on: Vec<&'static str>) {
        self.menu_settle().await;
        self.dump_menus(state);
        let mut got: Vec<&str> = LEAVES
            .iter()
            .copied()
            .filter(|path| self.native_on(path))
            .collect();
        let mut want = on;
        want.sort_unstable();
        got.sort_unstable();
        if got != want {
            let ui = self.ui();
            eprintln!(
                "selftest: {state}: on: {got:?}, expected {want:?} (screen {:?}, editing {}, \
                 question {}, settings {}, busy {})",
                ui.get_screen(),
                ui.get_editing(),
                ui.get_has_confirm(),
                ui.get_has_settings(),
                ui.get_busy()
            );
        }
        self.check(
            &format!("{state}: the menu bar has exactly the right items on"),
            got == want,
        );
    }

    /// Each menu's items and shortcuts are what the window declares (the system's own extras in the
    /// Edit menu are not counted).
    fn menu_structure(&self) {
        let bar = nativemenu::bar();
        let titles: Vec<&str> = bar.iter().map(|m| m.title.as_str()).collect();
        self.check(
            "the menu bar has the application menu, File, Edit, Window and Help",
            titles.len() == 5 && titles[1..] == ["File", "Edit", "Window", "Help"],
        );
        let line = |i: &Item| {
            if i.separator {
                "-".to_owned()
            } else if i.key.is_empty() {
                i.title.clone()
            } else {
                format!("{} {}", i.title, i.key)
            }
        };
        for (menu, expected) in STRUCTURE {
            let mut found: Vec<String> = bar
                .iter()
                .find(|m| m.title == *menu)
                .and_then(|m| m.children.as_ref())
                .map(|items| {
                    items
                        .iter()
                        .filter(|i| {
                            !matches!(
                                i.title.as_str(),
                                "Start Dictation…"
                                    | "Emoji & Symbols"
                                    | "Writing Tools"
                                    | "AutoFill"
                            )
                        })
                        .map(line)
                        .collect()
                })
                .unwrap_or_default();
            found.dedup_by(|a, b| a == "-" && b == "-");
            while found.last().is_some_and(|l| l == "-") {
                found.pop();
            }
            if found != *expected {
                eprintln!("selftest: the {menu} menu is {found:?}, expected {expected:?}");
            }
            self.check(
                &format!("the {menu} menu has its items and shortcuts, in order"),
                found == *expected,
            );
        }
        let app = &bar[0];
        self.check(
            "the application menu keeps Settings… (⌘,) and Quit Keedex (⌘Q)",
            app.child("Settings…").is_some_and(|i| i.key == "⌘,")
                && app.child("Quit Keedex").is_some_and(|i| i.key == "⌘Q"),
        );
    }

    /// Copy and Cut, by the menu and by the typed key, leave the clipboard as it was and the text
    /// in the field: the master password fields do not copy or cut. (Without a menu bar, only by
    /// the key.)
    pub(super) async fn password_field_keeps_clipboard(&self, what: &str, kept: impl Fn() -> bool) {
        for (name, path, letter) in [("Copy", "Edit/Copy", 'c'), ("Cut", "Edit/Cut", 'x')] {
            if !cfg!(target_os = "macos") {
                self.clipboard_set("before the key");
                self.chord("a");
                self.chord(&letter.to_string());
                self.settle().await;
                self.check(
                    &format!(
                        "{what}: the typed Ctrl+{} leaves the clipboard and the text as they were",
                        letter.to_ascii_uppercase()
                    ),
                    clipboard_text().as_deref() == Some("before the key") && kept(),
                );
                continue;
            }
            self.clipboard_set("before the menu");
            self.click("Edit/Select All");
            self.settle().await;
            let clicked = self.click(path);
            self.menu_settle().await;
            let (board, ok) = (clipboard_text(), kept());
            if !(clicked && board.as_deref() == Some("before the menu") && ok) {
                eprintln!(
                    "selftest: {name}: clicked {clicked}, clipboard {board:?}, text kept {ok}"
                );
            }
            self.check(
                &format!("{what}: Edit > {name} leaves the clipboard and the text as they were"),
                clicked && board.as_deref() == Some("before the menu") && ok,
            );
            self.clipboard_set("before the key");
            self.click("Edit/Select All");
            nativemenu::key_down(letter);
            self.menu_settle().await;
            self.check(
                &format!(
                    "{what}: the typed Cmd+{} does the same",
                    letter.to_ascii_uppercase()
                ),
                clipboard_text().as_deref() == Some("before the key") && kept(),
            );
        }
    }

    /// Return in the second create field: the field the complaint is about (0 none).
    async fn create_submit_stops_at(&self, field: i32) -> bool {
        let ui = self.ui();
        ui.set_error(slint::SharedString::new());
        ui.set_create_error_field(0);
        self.press(Key::Return);
        self.settle().await;
        let at = ui.get_create_error_field();
        ui.set_error(slint::SharedString::new());
        ui.set_create_error_field(0);
        at == field
    }

    pub(super) async fn menu_scenario(self: &Rc<Self>) {
        let ui = self.ui();
        self.app.test_keep_window_on_quit();
        if let Some(path) = std::env::var_os("KEEDEX_DESKTOP_MENU_DUMP") {
            let _ = std::fs::remove_file(path);
        }
        if nativemenu::bar().is_empty() {
            self.fail("the native menu bar exists (macOS)");
            return;
        }
        self.menu_settle().await;
        self.menu_structure();

        // ---- the unlock screen, and Edit in its master password field -------------------------
        self.menu_state("unlock", on(&[ALWAYS, OPEN, EDIT_KEYS]))
            .await;
        self.clipboard_set("before the menu");
        self.type_text("abcdef12");
        self.settle().await;
        self.check("eight characters are typed", ui.get_unlock_typed() == 8);
        let kept = || ui.get_unlock_typed() == 8;
        // The eye is next to the field; Space on it shows the password.
        self.press(Key::Tab);
        key(ui.window(), " ");
        self.check(
            "the eye shows the password",
            self.until(Duration::from_secs(5), || ui.get_unlock_revealed())
                .await,
        );
        self.press(Key::Backtab);
        self.settle().await;
        self.password_field_keeps_clipboard("the shown master password", kept)
            .await;
        self.press(Key::Tab);
        key(ui.window(), " ");
        self.check(
            "the eye hides it again",
            self.until(Duration::from_secs(5), || !ui.get_unlock_revealed())
                .await,
        );
        self.press(Key::Backtab);
        self.settle().await;
        self.password_field_keeps_clipboard("the hidden master password", kept)
            .await;
        // The menu does reach a field that may be pasted into: Paste puts the clipboard's text in.
        self.clipboard_set("PASTED");
        self.click("Edit/Select All");
        self.settle().await;
        let pasted = self
            .click_until("Edit/Paste", || ui.get_unlock_typed() == 6)
            .await;
        self.check(
            "Edit > Paste puts the clipboard's text into the focused field",
            pasted,
        );
        self.click("Edit/Select All");
        // (The key goes out a turn later: wait for it before the next key.)
        self.settle().await;
        self.press(Key::Backspace);
        self.check(
            "the field is emptied",
            self.until(Duration::from_secs(8), || ui.get_unlock_typed() == 0)
                .await,
        );
        // The same by the typed key, which the menu takes first (the positive control of the
        // typed Cmd+C and Cmd+X checks above: this route reaches the field).
        self.clipboard_set("PASTED");
        nativemenu::key_down('v');
        self.check(
            "the typed Cmd+V puts the clipboard's text into the focused field",
            self.until(Duration::from_secs(8), || ui.get_unlock_typed() == 6)
                .await,
        );
        self.click("Edit/Select All");
        // (The key goes out a turn later: wait for it before the next key.)
        self.settle().await;
        self.press(Key::Backspace);
        self.settle().await;

        // ---- the other screens before a database is open -----------------------------------------
        self.app.show_first_run();
        self.menu_state("first run", on(&[ALWAYS, OPEN])).await;
        // The create screen with the same password in both fields; the focus is in the second.
        self.create_with(super::passwordview::STRONG, super::passwordview::STRONG)
            .await;
        self.menu_state("create", on(&[ALWAYS, EDIT_KEYS])).await;
        // The second field has no copy and no cut, either.
        for (name, path) in [("Copy", "Edit/Copy"), ("Cut", "Edit/Cut")] {
            self.clipboard_set("before the menu");
            self.click("Edit/Select All");
            self.settle().await;
            self.click(path);
            self.menu_settle().await;
            self.check(
                &format!("the create screen's second password: Edit > {name} leaves the clipboard as it was"),
                clipboard_text().as_deref() == Some("before the menu"),
            );
        }
        self.check(
            "after Copy and Cut both create fields still hold their text",
            self.create_texts_kept().await,
        );
        // The same route does reach both create fields: Paste into each (the positive control).
        self.clipboard_set("PASTED");
        self.click("Edit/Select All");
        self.settle().await;
        self.click("Edit/Paste");
        self.menu_settle().await;
        self.check(
            "Edit > Paste puts the clipboard's text into the second create field",
            self.create_submit_stops_at(3).await,
        );
        self.clipboard_set(super::passwordview::STRONG);
        self.click("Edit/Select All");
        nativemenu::key_down('v');
        self.menu_settle().await;
        self.check(
            "the typed Cmd+V puts it into the second create field, and the two are equal again",
            self.create_texts_kept().await,
        );
        self.press(Key::Backtab);
        self.press(Key::Backtab);
        self.clipboard_set("PASTED");
        self.click("Edit/Select All");
        self.settle().await;
        self.click("Edit/Paste");
        self.menu_settle().await;
        self.press(Key::Tab);
        self.press(Key::Tab);
        self.check(
            "Edit > Paste puts the clipboard's text into the first create field",
            self.create_submit_stops_at(3).await,
        );
        self.app.reopen_command_line();
        self.settle().await;
        ui.set_busy(true);
        self.menu_state("unlock, busy", on(&[ALWAYS])).await;
        ui.set_busy(false);

        // ---- an open database ------------------------------------------------------------------
        self.check("unlocks", self.open_database().await);
        self.menu_state(
            "main",
            on(&[
                ALWAYS,
                OPEN,
                EDIT_KEYS,
                &[
                    "File/Save As…",
                    "File/Change master password…",
                    "File/Lock",
                    "Edit/Find",
                    "Window/Zoom",
                ],
            ]),
        )
        .await;
        let total = self.app.rows().len();
        self.check("the list has entries", total >= 5);

        // Find puts the focus in the search field (Tab takes it to the sidebar first, where typing
        // does nothing).
        self.press(Key::Tab);
        self.type_text("3");
        self.settle().await;
        sleep(Duration::from_millis(400)).await;
        self.check(
            "with the focus away from the search field typing does not search",
            self.app.rows().len() == total,
        );
        let before = ui.get_focus_search_ticket();
        let activity = self.app.test_activity_count();
        self.check(
            "Edit > Find asks for the search field's focus, once, as one activity",
            self.click_until("Edit/Find", || {
                ui.get_focus_search_ticket() == before.wrapping_add(1)
            })
            .await
                && self.app.test_activity_count() == activity + 1,
        );
        self.type_text("3");
        self.lists().await;
        self.check(
            "after Find, typing goes into the search field and narrows the list",
            !self.app.rows().is_empty() && self.app.rows().len() < total,
        );
        self.press(Key::Escape);
        self.lists().await;
        // The typed Cmd+F: the menu takes it, and the window's own handler does not also run.
        self.press(Key::Tab);
        let before = ui.get_focus_search_ticket();
        let activity = self.app.test_activity_count();
        nativemenu::key_down('f');
        self.check(
            "the typed Cmd+F is taken by the menu: one Find, one activity",
            self.until(Duration::from_secs(8), || {
                ui.get_focus_search_ticket() == before.wrapping_add(1)
            })
            .await
                && self.app.test_activity_count() == activity + 1,
        );
        // The search field copies and cuts through the menu (where it may).
        self.press(Key::Escape);
        self.lists().await;
        self.type_text("abc");
        self.click("Edit/Select All");
        self.clipboard_set("before the menu");
        self.click("Edit/Copy");
        self.menu_settle().await;
        self.check(
            "Edit > Copy copies the search field's selection",
            clipboard_text().as_deref() == Some("abc"),
        );
        self.clipboard_set("before the menu");
        self.click("Edit/Cut");
        self.menu_settle().await;
        self.check(
            "Edit > Cut cuts it",
            clipboard_text().as_deref() == Some("abc"),
        );
        self.press(Key::Escape);
        self.lists().await;

        // The form (opened with its own key): Find is off; a question over it: Lock is off.
        self.check("the form opens with Cmd+N", self.open_new().await);
        self.menu_state(
            "the entry form",
            on(&[
                ALWAYS,
                OPEN,
                EDIT_KEYS,
                &["File/Save", "File/Lock", "Window/Zoom"],
            ]),
        )
        .await;
        self.set_form(|d| d.title = "A change".into());
        self.settle().await;
        self.check(
            "File > Lock with changes in the form asks about them, as Cmd+L does",
            self.click_until("File/Lock", || ui.get_has_confirm()).await
                && self
                    .app
                    .test_pending_confirm()
                    .is_some_and(|c| c.contains("Leave(Lock)")),
        );
        self.menu_state("a question is up", on(&[ALWAYS, &["Window/Zoom"]]))
            .await;
        ui.invoke_confirm_answer(0);
        self.settle().await;
        // Close Window with the form changed: the question that the window's own close asks.
        self.check(
            "File > Close Window with changes asks about them and keeps the window",
            self.click_until("File/Close Window", || ui.get_has_confirm())
                .await
                && ui.window().is_visible()
                && self
                    .app
                    .test_pending_confirm()
                    .is_some_and(|c| c.contains("Leave(Quit)")),
        );
        let by_menu = self.app.test_pending_confirm();
        ui.invoke_confirm_answer(0);
        self.settle().await;
        ui.window().dispatch_event(WindowEvent::CloseRequested);
        self.menu_settle().await;
        self.check(
            "it is the question that the window's own close event asks",
            self.app.test_pending_confirm() == by_menu,
        );
        ui.invoke_confirm_answer(0);
        self.settle().await;
        ui.invoke_form_cancel();
        self.settle().await;
        ui.invoke_confirm_answer(1);
        self.check(
            "the form is closed",
            self.until(Duration::from_secs(5), || {
                !ui.get_editing() && !ui.get_has_confirm()
            })
            .await,
        );
        // The settings sheet is over the screen: the same items as with a question.
        ui.invoke_open_settings();
        self.settle().await;
        self.menu_state("the settings sheet is up", on(&[ALWAYS, &["Window/Zoom"]]))
            .await;
        self.press(Key::Escape);
        self.settle().await;
        // The change of the master password: its fields take keys, and Lock stays on.
        self.check(
            "File > Change master password… opens its dialog",
            self.click_until("File/Change master password…", || {
                ui.get_has_password_change()
            })
            .await,
        );
        self.menu_state(
            "the change of the master password is up",
            on(&[ALWAYS, EDIT_KEYS, &["File/Lock", "Window/Zoom"]]),
        )
        .await;
        self.press(Key::Escape);
        self.settle().await;

        // Window > Zoom.
        let zoomed_before = ui.window().is_maximized();
        self.click("Window/Zoom");
        sleep(Duration::from_millis(900)).await;
        let zoomed = ui.window().is_maximized();
        self.check(
            "Window > Zoom toggles the zoomed state",
            zoomed != zoomed_before,
        );
        self.click("Window/Zoom");
        sleep(Duration::from_millis(900)).await;
        self.check(
            "and again takes it back",
            ui.window().is_maximized() == zoomed_before,
        );

        self.notes_are_selected_and_copied().await;

        // Lock: a password is copied first, to see the clipboard cleared by the lock (the
        // existing rule). The typed Cmd+L is taken by the menu, once.
        self.down().await;
        // The typed Cmd+C on the list copies the entry's password (by the menu's Copy, which
        // sends it on to the list), and the self-test's chord, which takes the same way.
        for typed in [true, false] {
            self.clipboard_set("before the key");
            self.forget_seen();
            if typed {
                nativemenu::key_down('c');
            } else {
                self.chord("c");
            }
            let _ = self
                .observed(Duration::from_secs(8), |o| {
                    matches!(o, Observed::Copied).then_some(())
                })
                .await;
            self.check(
                if typed {
                    "the typed Cmd+C on the list copies the selected entry's password"
                } else {
                    "a password is on the clipboard"
                },
                clipboard_text().is_some_and(|t| t.starts_with("pw-")),
            );
        }
        self.forget_seen();
        let activity = self.app.test_activity_count();
        nativemenu::key_down('l');
        let locked = self
            .observed(Duration::from_secs(10), |o| {
                matches!(o, Observed::Locked).then_some(())
            })
            .await;
        let cleared = self
            .observed(Duration::from_secs(10), |o| match o {
                Observed::ClipboardCleared(c) => Some(*c),
                _ => None,
            })
            .await;
        self.menu_settle().await;
        self.check(
            "the typed Cmd+L locks once and only the menu took it (one activity)",
            locked.is_some()
                && ui.get_screen() == Screen::Unlock
                && self.app.test_activity_count() == activity + 1,
        );
        self.check(
            "the lock clears the clipboard, which still held the copied password",
            cleared == Some(crate::clipboard::Cleared::Yes)
                && clipboard_text().is_none_or(|t| t.is_empty()),
        );
        self.menu_state("locked (the unlock screen)", on(&[ALWAYS, OPEN, EDIT_KEYS]))
            .await;
        self.check("unlocks again", self.open_database().await);
        self.forget_seen();
        let clicked = self.click("File/Lock");
        let locked = self
            .observed(Duration::from_secs(10), |o| {
                matches!(o, Observed::Locked).then_some(())
            })
            .await;
        self.menu_settle().await;
        self.check(
            "File > Lock locks the database",
            clicked && locked.is_some() && ui.get_screen() == Screen::Unlock,
        );

        // ---- Close Window --------------------------------------------------------------------
        // With a database open and nothing unsaved: the way the window's close goes (a quit that
        // the self-test does not let end the program).
        self.check("unlocks for the last check", self.open_database().await);
        self.forget_seen();
        let clicked = self.click("File/Close Window");
        let quit = self
            .saw(Duration::from_secs(10), |o| {
                matches!(o, Observed::QuitCarriedOut)
            })
            .await;
        self.settle().await;
        self.check(
            "File > Close Window with a database open locks it first and then ends the session, as the window's close does",
            clicked && quit && ui.get_screen() == Screen::Unlock,
        );
    }
}
