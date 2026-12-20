//! The hidden self-test: drives the real window with real key events, without a human.
//!
//! `KEEDEX_DESKTOP_SELFTEST=1 KEEDEX_PASSWORD=… keedex-desktop database.kdbx` types a wrong
//! password, then the right one, types a search a letter at a time and erases it, walks the list
//! with the arrow keys, picks a group, locks with Cmd+L, prints what it measured to stderr and
//! exits with 0 (all checks passed) or 1. With `KEEDEX_DESKTOP_SELFTEST=hold` it stops after the
//! navigation step with the vault unlocked and the window open (for looking at it and for
//! measuring memory from outside).
//!
//! The keys go through `Window::dispatch_event`, so they take the same route as keys from the
//! keyboard: focus, the shortcut handling, the text field's own handling and the callbacks into
//! `app`. Nothing here calls the app's methods directly, except to read what is on screen.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::{Duration, Instant};

use slint::platform::{Key, WindowEvent};
use slint::{ComponentHandle, Model, Timer, TimerMode};
use zeroize::Zeroizing;

use crate::MainWindow;
use crate::app::{App, Observed};

pub struct Plan {
    password: Zeroizing<String>,
    hold: bool,
}

impl Plan {
    /// `Some` when `KEEDEX_DESKTOP_SELFTEST` is set (to `hold` to stay open at the end).
    pub fn from_env() -> Option<Plan> {
        let mode = std::env::var("KEEDEX_DESKTOP_SELFTEST").ok()?;
        let password = std::env::var("KEEDEX_PASSWORD").unwrap_or_default();
        Some(Plan {
            password: Zeroizing::new(password),
            hold: mode == "hold",
        })
    }
}

pub struct Outcome(Rc<Runner>);

impl Outcome {
    pub fn passed(&self) -> bool {
        self.0.failures.borrow().is_empty()
    }
}

// ---- frames ------------------------------------------------------------------------------

thread_local! {
    static FRAMES: Frames = const {
        Frames { count: Cell::new(0), last: Cell::new(None), available: Cell::new(false) }
    };
}

struct Frames {
    count: Cell<u64>,
    last: Cell<Option<Instant>>,
    /// False when the renderer cannot report frames (the software renderer cannot).
    available: Cell<bool>,
}

/// Count the frames the window draws and print when the first one is done.
pub fn report_first_frame(ui: &MainWindow, started: Instant) {
    let result = ui.window().set_rendering_notifier(move |state, _| {
        if matches!(state, slint::RenderingState::AfterRendering) {
            FRAMES.with(|frames| {
                if frames.count.get() == 0 {
                    eprintln!(
                        "timing: first frame {:.0} ms after main() started",
                        ms(started.elapsed())
                    );
                }
                frames.count.set(frames.count.get() + 1);
                frames.last.set(Some(Instant::now()));
            });
        }
    });
    match result {
        Ok(()) => FRAMES.with(|frames| frames.available.set(true)),
        Err(error) => eprintln!("timing: no frame notifications from this renderer: {error}"),
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Call `then` with the time from now until the window has drawn another frame (None if none
/// came within two seconds, for example because the window is hidden).
fn after_next_frame(then: impl FnOnce(Option<Duration>) + 'static) {
    if !FRAMES.with(|frames| frames.available.get()) {
        Timer::single_shot(Duration::from_millis(1), move || then(None));
        return;
    }
    let since = Instant::now();
    let seen = FRAMES.with(|frames| frames.count.get());
    let timer = Rc::new(Timer::default());
    let then = Rc::new(RefCell::new(Some(then)));
    let keep = timer.clone();
    timer.start(TimerMode::Repeated, Duration::from_millis(1), move || {
        let drawn = FRAMES.with(|frames| (frames.count.get() > seen).then(|| frames.last.get()));
        let took = match drawn {
            Some(Some(at)) => Some(at.saturating_duration_since(since)),
            _ if since.elapsed() > Duration::from_secs(2) => None,
            _ => return,
        };
        keep.stop();
        if let Some(then) = then.borrow_mut().take() {
            then(took);
        }
    });
}

fn later(delay: Duration, f: impl FnOnce() + 'static) {
    Timer::single_shot(delay, f);
}

// ---- keys --------------------------------------------------------------------------------

fn key(window: &slint::Window, text: &str) {
    window.dispatch_event(WindowEvent::KeyPressed { text: text.into() });
    window.dispatch_event(WindowEvent::KeyReleased { text: text.into() });
}

fn type_text(window: &slint::Window, text: &str) {
    for c in text.chars() {
        key(window, &c.to_string());
    }
}

fn special(key_code: Key) -> String {
    char::from(key_code).to_string()
}

// ---- the script --------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    Boot,
    WrongPassword,
    Unlocking,
    FirstList,
    Searching,
    Navigating,
    Grouping,
    Locking,
    Done,
}

struct Runner {
    ui: slint::Weak<MainWindow>,
    app: Rc<App>,
    plan: Plan,
    started: Instant,
    step: Cell<Step>,
    /// When the last key that should produce a list was sent.
    key_sent: Cell<Instant>,
    keys: RefCell<VecDeque<String>>,
    unlock_sent: Cell<Instant>,
    // measurements
    failures: RefCell<Vec<String>>,
    to_list: RefCell<Vec<Duration>>,
    to_frame: RefCell<Vec<Duration>>,
    vault_time: RefCell<Vec<Duration>>,
    apply_time: RefCell<Vec<Duration>>,
    tick_gaps: Rc<RefCell<Vec<Duration>>>,
    ticker: Timer,
    last_tick: Rc<Cell<Instant>>,
    total_entries: Cell<usize>,
    group_phase: Cell<u8>,
    /// How many rows each search key left on screen.
    shown: RefCell<Vec<usize>>,
    word_len: Cell<usize>,
}

/// Start the script. Returns what `main` needs to decide the exit code.
pub fn start(ui: &MainWindow, app: &Rc<App>, plan: Plan, started: Instant) -> Outcome {
    let runner = Rc::new(Runner {
        ui: ui.as_weak(),
        app: app.clone(),
        plan,
        started,
        step: Cell::new(Step::Boot),
        key_sent: Cell::new(Instant::now()),
        keys: RefCell::default(),
        unlock_sent: Cell::new(Instant::now()),
        failures: RefCell::default(),
        to_list: RefCell::default(),
        to_frame: RefCell::default(),
        vault_time: RefCell::default(),
        apply_time: RefCell::default(),
        tick_gaps: Rc::default(),
        ticker: Timer::default(),
        last_tick: Rc::new(Cell::new(Instant::now())),
        total_entries: Cell::new(0),
        group_phase: Cell::new(0),
        shown: RefCell::default(),
        word_len: Cell::new(0),
    });
    app.set_observer({
        let runner = runner.clone();
        move |observed| runner.observed(observed)
    });
    let boot = runner.clone();
    // Let the window appear and take its first frame.
    later(Duration::from_millis(600), move || boot.boot());
    // A hard stop, in case a step never completes.
    let guard = runner.clone();
    later(Duration::from_secs(120), move || {
        if guard.step.get() != Step::Done {
            guard.fail(format!("timed out in step {:?}", guard.step.get()));
            guard.finish();
        }
    });
    Outcome(runner)
}

impl Runner {
    fn with_ui<R>(&self, f: impl FnOnce(&MainWindow) -> R) -> Option<R> {
        self.ui.upgrade().map(|ui| f(&ui))
    }

    fn keys(&self, f: impl FnOnce(&slint::Window)) {
        if let Some(ui) = self.ui.upgrade() {
            f(ui.window());
        }
    }

    fn check(&self, what: &str, ok: bool) {
        eprintln!("selftest: {} {what}", if ok { "ok  " } else { "FAIL" });
        if !ok {
            self.failures.borrow_mut().push(what.to_string());
        }
    }

    fn fail(&self, what: String) {
        eprintln!("selftest: FAIL {what}");
        self.failures.borrow_mut().push(what);
    }

    fn boot(self: &Rc<Self>) {
        eprintln!(
            "selftest: window up {:.0} ms after main() started; pid {}",
            ms(self.started.elapsed()),
            std::process::id()
        );
        if let Ok(key_file) = std::env::var("KEEDEX_DESKTOP_KEY_FILE") {
            self.with_ui(|ui| ui.set_key_file(key_file.as_str().into()));
        }
        eprintln!("selftest: rss at the unlock screen: {}", rss_kib());
        self.keys(|w| w.dispatch_event(WindowEvent::WindowActiveChanged(true)));
        // The ticker: how long the UI thread goes without running its timers.
        let gaps = self.tick_gaps.clone();
        let last = self.last_tick.clone();
        last.set(Instant::now());
        self.ticker
            .start(TimerMode::Repeated, Duration::from_millis(4), move || {
                let now = Instant::now();
                gaps.borrow_mut().push(now - last.replace(now));
            });
        self.with_ui(|ui| snapshot(ui, "1-unlock"));
        self.step.set(Step::WrongPassword);
        self.send_password("not the password");
    }

    /// Type a password into the focused field and press Return.
    fn send_password(&self, password: &str) {
        self.unlock_sent.set(Instant::now());
        self.tick_gaps.borrow_mut().clear();
        self.keys(|w| {
            type_text(w, password);
            key(w, &special(Key::Return));
        });
    }

    fn observed(self: &Rc<Self>, what: Observed) {
        let me = self.clone();
        let at = Instant::now();
        // Never act inside the observer: the app is still in the middle of applying the event.
        later(Duration::from_millis(1), move || me.on(what, at));
    }

    fn on(self: &Rc<Self>, what: Observed, at: Instant) {
        match (self.step.get(), what) {
            (Step::WrongPassword, Observed::UnlockFailed) => {
                let error = self
                    .with_ui(|ui| ui.get_error().to_string())
                    .unwrap_or_default();
                eprintln!("selftest: wrong password shows: {error:?}");
                eprintln!("selftest: rss after a failed unlock: {}", rss_kib());
                self.with_ui(|ui| snapshot(ui, "2-wrong-password"));
                self.check(
                    "wrong password: an inline message is shown",
                    !error.is_empty(),
                );
                self.check(
                    "wrong password: still on the unlock screen",
                    self.with_ui(|ui| !ui.get_unlocked() && !ui.get_busy()) == Some(true),
                );
                self.step.set(Step::Unlocking);
                let me = self.clone();
                // Give the focus request a moment to land in the password field.
                later(Duration::from_millis(150), move || {
                    let password = me.plan.password.clone();
                    me.send_password(&password);
                    me.check(
                        "unlock: busy state is shown at once",
                        me.with_ui(|ui| ui.get_busy()) == Some(true),
                    );
                });
            }
            (Step::Unlocking, Observed::UnlockFailed) => {
                let error = self
                    .with_ui(|ui| ui.get_error().to_string())
                    .unwrap_or_default();
                self.fail(format!("the right password was refused: {error}"));
                self.finish();
            }
            (Step::Unlocking, Observed::Unlocked { open_time }) => {
                let wall = self.unlock_sent.get().elapsed();
                let gaps = self.tick_gaps.borrow();
                let max_gap = gaps.iter().copied().max().unwrap_or_default();
                let over_50 = gaps
                    .iter()
                    .filter(|g| **g > Duration::from_millis(50))
                    .count();
                eprintln!(
                    "selftest: unlock: worker open {:.0} ms, key press to unlocked event {:.0} ms",
                    ms(open_time),
                    ms(wall)
                );
                eprintln!(
                    "selftest: unlock: UI-thread timer (4 ms) ticked {} times, largest gap {:.1} ms, gaps over 50 ms: {over_50}",
                    gaps.len(),
                    ms(max_gap)
                );
                drop(gaps);
                self.check(
                    "unlock: the UI thread stayed free (largest gap under 100 ms)",
                    max_gap < Duration::from_millis(100),
                );
                self.check(
                    "unlock: main screen is shown",
                    self.with_ui(|ui| ui.get_unlocked()) == Some(true),
                );
                self.step.set(Step::FirstList);
            }
            (
                Step::FirstList,
                Observed::Listed {
                    shown,
                    vault_time,
                    apply_time,
                },
            ) => {
                self.total_entries.set(shown);
                eprintln!(
                    "selftest: first list: {shown} entries; vault call {:.1} ms (worker), model swap {:.2} ms (UI thread)",
                    ms(vault_time),
                    ms(apply_time)
                );
                let me = self.clone();
                after_next_frame(move |frame| {
                    match frame {
                        Some(d) => eprintln!(
                            "selftest: first list: next frame drawn {:.1} ms after the model swap",
                            ms(d)
                        ),
                        None => eprintln!("selftest: first list: no frame was drawn within 2 s"),
                    }
                    me.with_ui(|ui| snapshot(ui, "3-main"));
                    // Settle, then read the memory the process holds.
                    later(Duration::from_secs(2), move || {
                        eprintln!("selftest: rss idle after unlock: {}", rss_kib());
                        me.bench_vec_model(5);
                    });
                });
            }
            (
                Step::Searching,
                Observed::Listed {
                    shown,
                    vault_time,
                    apply_time,
                },
            ) => {
                self.vault_time.borrow_mut().push(vault_time);
                self.apply_time.borrow_mut().push(apply_time);
                self.to_list
                    .borrow_mut()
                    .push(at.saturating_duration_since(self.key_sent.get()));
                let sent = self.key_sent.get();
                let me = self.clone();
                self.shown.borrow_mut().push(shown);
                let typed = self.shown.borrow().len();
                after_next_frame(move |frame| {
                    if typed == me.word_len.get() {
                        me.with_ui(|ui| snapshot(ui, "4-search"));
                    }
                    if frame.is_some() {
                        me.to_frame.borrow_mut().push(sent.elapsed());
                    }
                    me.next_key();
                });
            }
            (Step::Grouping, Observed::Listed { shown, .. }) => {
                self.group_result(shown);
            }
            (Step::Locking, Observed::Locked) => {
                self.check(
                    "lock: unlock screen is shown again",
                    self.with_ui(|ui| !ui.get_unlocked() && !ui.get_busy()) == Some(true),
                );
                self.check(
                    "lock: the entry list was emptied",
                    self.app.rows().len() == 0,
                );
                self.with_ui(|ui| snapshot(ui, "6-locked"));
                let me = self.clone();
                later(Duration::from_secs(1), move || {
                    eprintln!("selftest: rss after lock: {}", rss_kib());
                    me.finish();
                });
            }
            (_, Observed::Listed { .. }) | (_, Observed::Detailed) => {}
            (step, other) => eprintln!("selftest: (ignored {other:?} in {step:?})"),
        }
    }
}

impl Runner {
    /// Type a search a letter at a time, erase it, then type something that matches nothing and
    /// erase that. Every key must produce a new list; the next key goes out once it is drawn.
    fn begin_search(self: &Rc<Self>) {
        let first = self.app.rows().first_title().unwrap_or_default();
        let word: String = first
            .chars()
            .skip_while(|c| !c.is_alphabetic())
            .take_while(|c| c.is_alphabetic())
            .take(6)
            .flat_map(char::to_lowercase)
            .collect();
        let word = if word.chars().count() >= 3 {
            word
        } else {
            "mail".to_string()
        };
        eprintln!("selftest: searching for {word:?} one key at a time");
        self.word_len.set(word.chars().count());
        let mut keys: VecDeque<String> = word.chars().map(|c| c.to_string()).collect();
        keys.extend(word.chars().map(|_| special(Key::Backspace)));
        keys.extend("zzzz".chars().map(|c| c.to_string()));
        keys.extend("zzzz".chars().map(|_| special(Key::Backspace)));
        *self.keys.borrow_mut() = keys;
        self.step.set(Step::Searching);
        self.next_key();
    }

    fn next_key(self: &Rc<Self>) {
        let next = self.keys.borrow_mut().pop_front();
        match next {
            Some(text) => {
                self.key_sent.set(Instant::now());
                self.keys(|w| key(w, &text));
            }
            None => self.navigate(),
        }
    }

    /// Arrow keys from the search field walk the list and fill the detail pane.
    fn navigate(self: &Rc<Self>) {
        let shown = self.shown.borrow().clone();
        eprintln!("selftest: rows after each key: {shown:?}");
        let total = self.total_entries.get();
        let word_len = (shown.len() - 8) / 2;
        // Small databases (the samples) may not have a title that narrows anything.
        let strict = total >= 1000;
        self.check(
            "search: typing narrows the list, erasing restores it",
            shown.len() == 2 * word_len + 8
                && shown[2 * word_len - 1] == total
                && (!strict || (shown[word_len - 1] > 0 && shown[word_len - 1] < total)),
        );
        self.check(
            "search: a query that matches nothing shows no rows",
            shown[2 * word_len + 3] == 0 && shown[shown.len() - 1] == total,
        );
        self.step.set(Step::Navigating);
        let me = self.clone();
        self.keys(|w| {
            for _ in 0..3 {
                key(w, &special(Key::DownArrow));
            }
        });
        later(Duration::from_millis(400), move || {
            let row = me.with_ui(|ui| ui.get_current_row());
            let rows = me.app.rows().len();
            me.check(
                "keys: three Down presses from the search field select row 2",
                row == Some(2.min(rows as i32 - 1)),
            );
            me.check(
                "keys: the detail pane shows the selected entry",
                me.with_ui(|ui| ui.get_has_detail() && !ui.get_detail().title.is_empty())
                    == Some(true),
            );
            let detail = me.with_ui(|ui| {
                let d = ui.get_detail();
                format!("{:?} / {:?} / {:?}", d.title, d.user, d.url)
            });
            eprintln!("selftest: detail pane: {}", detail.unwrap_or_default());
            me.with_ui(|ui| snapshot(ui, "5-selected"));
            me.keys(|w| key(w, &special(Key::UpArrow)));
            let me2 = me.clone();
            later(Duration::from_millis(300), move || {
                me2.check(
                    "keys: Up moves one row up",
                    me2.with_ui(|ui| ui.get_current_row())
                        == Some((2.min(rows as i32 - 1) - 1).max(0)),
                );
                me2.group_step(0);
            });
        });
    }

    /// Pick a group (what a click or the sidebar's arrow keys do), then "All entries" again.
    fn group_step(self: &Rc<Self>, phase: u8) {
        self.step.set(Step::Grouping);
        self.group_phase.set(phase);
        let groups = self.with_ui(|ui| ui.get_groups().row_count()).unwrap_or(0);
        if phase == 0 && groups < 3 {
            eprintln!("selftest: only {groups} group rows; skipping the group step");
            return self.group_step(1);
        }
        let index = if phase == 0 { 2 } else { 0 };
        self.with_ui(|ui| {
            ui.set_current_group(index);
            ui.invoke_group_selected(index);
        });
    }

    fn group_result(self: &Rc<Self>, shown: usize) {
        let total = self.total_entries.get();
        if self.group_phase.get() == 0 {
            eprintln!("selftest: group 2 shows {shown} of {total}");
            self.check(
                "group: a group shows some entries, fewer than the whole on a big database",
                shown <= total && (total < 1000 || shown < total),
            );
            self.group_step(1);
            return;
        }
        self.check(
            "group: \"All entries\" shows everything again",
            shown == total,
        );
        if self.plan.hold {
            self.step.set(Step::Done);
            eprintln!(
                "selftest: holding (unlocked, window open); pid {}",
                std::process::id()
            );
            self.print_summary();
            return;
        }
        self.step.set(Step::Locking);
        self.keys(|w| {
            w.dispatch_event(WindowEvent::KeyPressed {
                text: special(Key::Control).into(),
            });
            key(w, "l");
            w.dispatch_event(WindowEvent::KeyReleased {
                text: special(Key::Control).into(),
            });
        });
    }

    fn print_summary(&self) {
        let line = |name: &str, samples: &[Duration]| {
            if samples.is_empty() {
                eprintln!("selftest: {name}: no samples");
                return;
            }
            let mut sorted: Vec<f64> = samples.iter().map(|d| ms(*d)).collect();
            sorted.sort_by(f64::total_cmp);
            let at = |q: f64| sorted[((sorted.len() - 1) as f64 * q).round() as usize];
            eprintln!(
                "selftest: {name}: n={} median {:.1} ms, p95 {:.1} ms, max {:.1} ms",
                sorted.len(),
                at(0.5),
                at(0.95),
                at(1.0)
            );
        };
        line(
            "keystroke -> list applied (includes worker hop)",
            &self.to_list.borrow(),
        );
        line("keystroke -> next frame drawn", &self.to_frame.borrow());
        line(
            "vault call per keystroke (worker thread)",
            &self.vault_time.borrow(),
        );
        line(
            "model swap per keystroke (UI thread)",
            &self.apply_time.borrow(),
        );
        let failures = self.failures.borrow();
        if failures.is_empty() {
            eprintln!("selftest: PASSED");
        } else {
            eprintln!("selftest: FAILED: {}", failures.join("; "));
        }
    }

    fn finish(&self) {
        self.ticker.stop();
        self.print_summary();
        let _ = slint::quit_event_loop();
    }
}

/// Resident memory of this process, from `ps`.
fn rss_kib() -> String {
    std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| format!("{} KiB", s.trim()))
        .unwrap_or_else(|| "unknown".into())
}

impl Runner {
    /// For comparison only: what a plain `VecModel` costs to build from the same 5,000 rows and
    /// put on screen, against the custom model's swap. Restores the custom model afterwards.
    fn bench_vec_model(self: &Rc<Self>, rounds: u32) {
        if rounds == 0 {
            let rows: Rc<dyn slint::Model<Data = crate::EntryRow>> = self.app.rows_model();
            self.with_ui(|ui| ui.set_entries(slint::ModelRc::from(rows)));
            let me = self.clone();
            after_next_frame(move |_| me.begin_search());
            return;
        }
        let started = Instant::now();
        let rows = self.app.rows();
        let all: Vec<crate::EntryRow> = (0..rows.row_count())
            .filter_map(|i| rows.row_data(i))
            .collect();
        let built = started.elapsed();
        self.with_ui(|ui| ui.set_entries(slint::ModelRc::new(slint::VecModel::from(all))));
        let set = started.elapsed();
        let me = self.clone();
        after_next_frame(move |frame| {
            eprintln!(
                "selftest: VecModel of {} rows: build {:.2} ms, set {:.2} ms, frame drawn {} ms after start",
                me.app.rows().row_count(),
                ms(built),
                ms(set),
                frame.map_or("no".to_string(), |_| format!(
                    "{:.1}",
                    ms(started.elapsed())
                ))
            );
            me.bench_vec_model(rounds - 1);
        });
    }
}

/// With `KEEDEX_DESKTOP_SNAPSHOTS=<dir>`, write what the window shows to `<dir>/<name>.bmp`
/// (a look at the screen for runs where nobody can take a screenshot).
fn snapshot(ui: &MainWindow, name: &str) {
    let Some(dir) = std::env::var_os("KEEDEX_DESKTOP_SNAPSHOTS") else {
        return;
    };
    let buffer = match ui.window().take_snapshot() {
        Ok(buffer) => buffer,
        Err(error) => return eprintln!("selftest: no snapshot of {name}: {error}"),
    };
    let (width, height) = (buffer.width() as usize, buffer.height() as usize);
    // 24-bit BMP: rows bottom-up, each padded to four bytes, blue-green-red.
    let row = (width * 3).div_ceil(4) * 4;
    let mut bmp = Vec::with_capacity(54 + row * height);
    bmp.extend(b"BM");
    bmp.extend(((54 + row * height) as u32).to_le_bytes());
    bmp.extend([0u8; 4]);
    bmp.extend(54u32.to_le_bytes());
    bmp.extend(40u32.to_le_bytes());
    bmp.extend((width as u32).to_le_bytes());
    bmp.extend((height as u32).to_le_bytes());
    bmp.extend(1u16.to_le_bytes());
    bmp.extend(24u16.to_le_bytes());
    bmp.extend([0u8; 24]);
    let pixels = buffer.as_slice();
    for y in (0..height).rev() {
        for pixel in &pixels[y * width..(y + 1) * width] {
            bmp.extend([pixel.b, pixel.g, pixel.r]);
        }
        bmp.resize(bmp.len() + (row - width * 3), 0);
    }
    let path = std::path::Path::new(&dir).join(format!("{name}.bmp"));
    match std::fs::write(&path, bmp) {
        Ok(()) => eprintln!("selftest: snapshot {}", path.display()),
        Err(error) => eprintln!("selftest: cannot write {}: {error}", path.display()),
    }
}
