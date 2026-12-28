//! The hidden self-test: drives the real window with real key events, without a human.
//!
//! `KEEDEX_DESKTOP_SELFTEST=1 KEEDEX_DESKTOP_CONFIG_DIR=<empty dir> KEEDEX_PASSWORD=… keedex-desktop
//! database.kdbx` goes through the screens (first run, create a database, unlock with a wrong and
//! then the right password) and then browses the given database the way a person would: scope
//! and search, the entry view, reveal, copy, the one-time code, lock. It prints what it found to
//! stderr and exits with 0 (all checks passed) or 1.
//!
//! * `KEEDEX_DESKTOP_DEMO=1` says the database is the one `examples/make_demo_vault.rs` makes, so
//!   the checks may rely on its contents (otherwise they adapt to whatever the file holds).
//! * `KEEDEX_DESKTOP_SNAPSHOTS=<dir>` writes what the window shows, in the light and in the dark
//!   look, to `<dir>/<name>-light.bmp` and `-dark.bmp`, at every state.
//! * `SLINT_SCALE_FACTOR=1` (Slint's own variable) runs the window at one pixel to the point, for the
//!   snapshots at that scale; the checks do not depend on the scale (the default is the screen's).
//! * `KEEDEX_DESKTOP_KEY_FILE=<file>` unlocks with that key file as well.
//! * `KEEDEX_DESKTOP_SELFTEST=hold` stops at the end with the vault open (to look at, to measure).
//! * `KEEDEX_DESKTOP_TIMINGS=1` adds frame and memory numbers.
//! * `KEEDEX_DESKTOP_SELFTEST=menu` (macOS) reads and drives the native menu bar (see
//!   `selftest/menu.rs`); `KEEDEX_DESKTOP_MENU_DUMP=<file>` writes its menus, per state, as text.
//!
//! The keys go through `Window::dispatch_event`, so they take the same route as keys from the
//! keyboard: focus, the shortcut handling, the text field's own handling and the callbacks into
//! `app`. What this cannot show (the native file dialog, keys through the window system, a file
//! dragged from the Finder) is looked at by other means; see the report.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use slint::platform::{Key, WindowEvent};
use slint::{ComponentHandle, Model, Timer};
use zeroize::Zeroizing;

mod autolock;
mod edit;
mod formview;
mod generator_lock;
mod mainview;
mod menu;
mod minsize;
mod nativemenu;
mod overlayview;
mod password_change;
mod passwordview;
mod recent;
mod settings;
#[cfg(windows)]
mod window_menu;

use crate::app::{App, Observed};
use crate::system_events;
use crate::window_mode;
use crate::{MainWindow, Screen, SelectProbe};

pub struct Plan {
    password: Zeroizing<String>,
    hold: bool,
    /// One of the robustness scenarios (`quit-unlocking`, `close-unlocking`, `move-unlocking`,
    /// `quit-clipboard`, `disk`) instead of the full script.
    scenario: Option<String>,
    demo: bool,
    timings: bool,
    key_file: Option<std::path::PathBuf>,
}

impl Plan {
    /// `Some` when `KEEDEX_DESKTOP_SELFTEST` is set. The settings folder must be a throwaway one:
    /// the self-test writes the list of recent databases.
    pub fn from_env() -> Option<Plan> {
        let mode = std::env::var("KEEDEX_DESKTOP_SELFTEST").ok()?;
        if std::env::var_os("KEEDEX_DESKTOP_CONFIG_DIR").is_none() {
            eprintln!("selftest: set KEEDEX_DESKTOP_CONFIG_DIR to an empty scratch folder first");
            std::process::exit(2);
        }
        Some(Plan {
            password: Zeroizing::new(std::env::var("KEEDEX_PASSWORD").unwrap_or_default()),
            hold: mode == "hold",
            scenario: matches!(
                mode.as_str(),
                "quit-unlocking"
                    | "close-unlocking"
                    | "move-unlocking"
                    | "quit-clipboard"
                    | "copy-hold"
                    | "disk"
                    | "wrong-then-right"
                    | "kdf"
                    | "edit"
                    | "autolock"
                    | "generator-lock"
                    | "settings"
                    | "minsize"
                    | "mainview"
                    | "menu"
                    | "formview"
                    | "passwordview"
                    | "password-change"
                    | "overlayview"
                    | "recent"
                    | "window-menu"
            )
            .then(|| mode.clone()),
            demo: std::env::var_os("KEEDEX_DESKTOP_DEMO").is_some(),
            timings: std::env::var_os("KEEDEX_DESKTOP_TIMINGS").is_some(),
            key_file: std::env::var_os("KEEDEX_DESKTOP_KEY_FILE").map(Into::into),
        })
    }
}

pub struct Outcome(Rc<Runner>);

impl Outcome {
    pub fn passed(&self) -> bool {
        self.0.failures.borrow().is_empty() && self.0.finished.get()
    }
}

// ---- frames ------------------------------------------------------------------------------

thread_local! {
    static FRAMES: Frames = const {
        Frames { count: Cell::new(0), last: Cell::new(None), available: Cell::new(false) }
    };
    /// The size the window had (in logical points) at each frame, each size noted when it
    /// changes: to see that a switch between the two windows draws nothing in between.
    static SIZES: RefCell<Vec<(i32, i32)>> = const { RefCell::new(Vec::new()) };
}

struct Frames {
    count: Cell<u64>,
    last: Cell<Option<Instant>>,
    /// False when the renderer cannot report frames (the software renderer cannot).
    available: Cell<bool>,
}

/// Count the frames the window draws and print when the first one is done.
pub fn report_first_frame(ui: &MainWindow, started: Instant) {
    let weak = ui.as_weak();
    let result = ui.window().set_rendering_notifier(move |state, _| {
        if matches!(state, slint::RenderingState::AfterRendering) {
            // (The window takes one notifier: this one does the work of the app's too.)
            if let Some(app) = crate::app::current() {
                app.frame_drawn();
            }
            if let Some(ui) = weak.upgrade() {
                let size = ui.window().size().to_logical(ui.window().scale_factor());
                let size = (size.width.round() as i32, size.height.round() as i32);
                SIZES.with_borrow_mut(|sizes| {
                    if sizes.last() != Some(&size) {
                        sizes.push(size);
                    }
                });
            }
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

// ---- waiting -----------------------------------------------------------------------------

/// Resolves after `delay`, on the UI thread's timers.
struct Sleep {
    delay: Duration,
    done: Rc<Cell<bool>>,
    armed: bool,
}

fn sleep(delay: Duration) -> Sleep {
    Sleep {
        delay,
        done: Rc::new(Cell::new(false)),
        armed: false,
    }
}

impl Future for Sleep {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.done.get() {
            return Poll::Ready(());
        }
        if !self.armed {
            self.armed = true;
            let done = self.done.clone();
            let waker = cx.waker().clone();
            Timer::single_shot(self.delay, move || {
                done.set(true);
                waker.wake();
            });
        }
        Poll::Pending
    }
}

// ---- keys --------------------------------------------------------------------------------

fn key(window: &slint::Window, text: &str) {
    window.dispatch_event(WindowEvent::KeyPressed { text: text.into() });
    window.dispatch_event(WindowEvent::KeyReleased { text: text.into() });
}

fn special(key_code: Key) -> String {
    char::from(key_code).to_string()
}

// ---- the script --------------------------------------------------------------------------

struct Runner {
    ui: slint::Weak<MainWindow>,
    app: Rc<App>,
    plan: Plan,
    failures: RefCell<Vec<String>>,
    finished: Cell<bool>,
    checks: Cell<u32>,
    /// Everything the app reported, oldest first, for the script to wait on.
    seen: RefCell<Vec<Observed>>,
    /// (vault call, applying it in the window) of every list that was rebuilt.
    list_times: RefCell<Vec<(Duration, Duration)>>,
    started: Instant,
    last_check: Cell<Instant>,
}

pub fn start(ui: &MainWindow, app: &Rc<App>, plan: Plan, started: Instant) -> Outcome {
    crate::system_events::stay_awake_for_selftest();
    let runner = Rc::new(Runner {
        ui: ui.as_weak(),
        app: app.clone(),
        plan,
        failures: RefCell::default(),
        finished: Cell::new(false),
        checks: Cell::new(0),
        seen: RefCell::default(),
        list_times: RefCell::default(),
        started,
        last_check: Cell::new(Instant::now()),
    });
    let seen = runner.clone();
    app.set_observer(move |what| {
        if let Observed::Listed {
            vault_time,
            apply_time,
        } = &what
        {
            seen.list_times
                .borrow_mut()
                .push((*vault_time, *apply_time));
        }
        seen.seen.borrow_mut().push(what);
    });
    let script = runner.clone();
    let _ = slint::spawn_local(async move {
        script.run().await;
    });
    Outcome(runner)
}

impl Runner {
    fn ui(&self) -> MainWindow {
        self.ui
            .upgrade()
            .expect("the window is alive during the self-test")
    }

    fn check(&self, what: &str, ok: bool) {
        self.checks.set(self.checks.get() + 1);
        let gap = self.last_check.replace(Instant::now()).elapsed();
        if gap > Duration::from_millis(1500) {
            eprintln!(
                "selftest: (slow: {:.1} s before the next check)",
                gap.as_secs_f64()
            );
        }
        if ok {
            eprintln!("selftest: ok    {what}");
        } else {
            eprintln!("selftest: FAIL  {what}");
            self.failures.borrow_mut().push(what.to_owned());
        }
    }

    fn fail(&self, what: &str) {
        self.check(what, false);
    }

    fn type_text(&self, text: &str) {
        let ui = self.ui();
        for c in text.chars() {
            key(ui.window(), &c.to_string());
        }
    }

    fn press(&self, k: Key) {
        key(self.ui().window(), &special(k));
    }

    /// A key with Shift held down.
    fn press_shifted(&self, k: Key) {
        let ui = self.ui();
        let window = ui.window();
        window.dispatch_event(WindowEvent::KeyPressed {
            text: special(Key::Shift).into(),
        });
        key(window, &special(k));
        window.dispatch_event(WindowEvent::KeyReleased {
            text: special(Key::Shift).into(),
        });
    }

    /// A shortcut with the platform's command key (Slint reports it as Control on every system).
    /// On macOS a letter the menu bar has an enabled item for (Cmd+L, F, X, C, V, A, W, M) goes
    /// to that item first, as a typed one does (the window system hands it to the menu; Slint
    /// matches the menu's shortcuts in the window as well): this is what a person's key does.
    fn chord(&self, letter: &str) {
        let ui = self.ui();
        let window = ui.window();
        window.dispatch_event(WindowEvent::KeyPressed {
            text: special(Key::Control).into(),
        });
        key(window, letter);
        window.dispatch_event(WindowEvent::KeyReleased {
            text: special(Key::Control).into(),
        });
    }

    /// Wait until the app reports something that `pick` accepts (looking at what came after the
    /// last call), or give up after `limit`.
    async fn observed<T>(
        &self,
        limit: Duration,
        pick: impl Fn(&Observed) -> Option<T>,
    ) -> Option<T> {
        let started = Instant::now();
        loop {
            let found = {
                let mut seen = self.seen.borrow_mut();
                let at = seen.iter().position(|o| pick(o).is_some());
                at.map(|i| {
                    let value = pick(&seen[i]);
                    seen.drain(..=i);
                    value
                })
            };
            if let Some(Some(value)) = found {
                return Some(value);
            }
            if started.elapsed() > limit {
                return None;
            }
            sleep(Duration::from_millis(5)).await;
        }
    }

    /// [`Self::observed`] for something that must happen: `limit` and, on a busy machine, more.
    async fn observed_must<T>(
        &self,
        limit: Duration,
        pick: impl Fn(&Observed) -> Option<T>,
    ) -> Option<T> {
        self.observed(limit + slack(), pick).await
    }

    /// Wait for the list to be rebuilt, and for every further rebuild that typing queued up.
    async fn lists(&self) {
        let first = self
            .observed_must(Duration::from_secs(10), |o| {
                matches!(o, Observed::Listed { .. }).then_some(())
            })
            .await;
        if first.is_none() {
            return;
        }
        while self
            .observed(Duration::from_millis(150), |o| {
                matches!(o, Observed::Listed { .. }).then_some(())
            })
            .await
            .is_some()
        {}
    }

    /// The window's inner size in logical points, as Slint knows it (it is told by the window
    /// system's resize event, so this is what the layout is drawn at).
    fn window_size(&self) -> (f64, f64) {
        let ui = self.ui();
        let size = ui.window().size().to_logical(ui.window().scale_factor());
        (f64::from(size.width), f64::from(size.height))
    }

    /// How many sizes the frames have shown so far; see [`Self::only_sizes_since`].
    fn size_mark(&self) -> usize {
        SIZES.with_borrow(|sizes| sizes.len())
    }

    /// Whether every frame drawn since `mark` had one of the two window sizes: the switch from
    /// one window to the other is one step, with no size in between laid out.
    fn only_sizes_since(&self, mark: usize, allowed: [(f64, f64); 2]) -> bool {
        let near = |a: i32, b: f64| (f64::from(a) - b).abs() <= 1.0;
        let seen = SIZES.with_borrow(|sizes| sizes[mark.min(sizes.len())..].to_vec());
        if seen.len() > 2 {
            eprintln!("selftest: frame sizes seen: {seen:?}");
        }
        seen.iter()
            .all(|&(w, h)| allowed.iter().any(|&(aw, ah)| near(w, aw) && near(h, ah)))
    }

    /// Wait for the window to have the given inner size (within a point), for up to two seconds.
    async fn window_is(&self, want: (f64, f64)) -> bool {
        let started = Instant::now();
        loop {
            let (w, h) = self.window_size();
            if (w - want.0).abs() <= 1.0 && (h - want.1).abs() <= 1.0 {
                return true;
            }
            if started.elapsed() > Duration::from_secs(4) {
                return false;
            }
            sleep(Duration::from_millis(20)).await;
        }
    }

    /// Does the window draw at all? A window the system does not draw (the display is asleep, the
    /// screen is locked, something covers the window) builds the parts of its screens that are
    /// behind a condition only when it lays them out, and a test of what is on those screens
    /// then fails in ways that look like faults of the app. Say so once, clearly, as the one
    /// failure, and stop.
    async fn window_draws(&self) -> bool {
        if !FRAMES.with(|f| f.available.get()) {
            return true;
        }
        let seen = FRAMES.with(|f| f.count.get());
        let since = Instant::now();
        while since.elapsed() < Duration::from_secs(3) {
            self.ui().window().request_redraw();
            sleep(Duration::from_millis(50)).await;
            if FRAMES.with(|f| f.count.get()) != seen {
                return true;
            }
        }
        eprintln!(
            "selftest: the window draws no frames: the display is asleep, the screen is locked or \
             the window is covered. The checks that need the screens laid out cannot run."
        );
        self.fail("the window draws frames (the display must be awake)");
        false
    }

    async fn settle(&self) {
        // Let the frame be drawn and the queued events be handled.
        sleep(Duration::from_millis(60)).await;
        let seen = FRAMES.with(|f| f.count.get());
        let since = Instant::now();
        while FRAMES.with(|f| f.available.get() && f.count.get() == seen)
            && since.elapsed() < Duration::from_millis(300)
        {
            sleep(Duration::from_millis(5)).await;
        }
    }

    /// Write what the window shows, in both looks, if snapshots were asked for.
    async fn snap(&self, name: &str) {
        self.settle().await;
        let Some(dir) = std::env::var_os("KEEDEX_DESKTOP_SNAPSHOTS") else {
            return;
        };
        let light_only =
            std::env::var_os("KEEDEX_DESKTOP_SNAPSHOT_LIGHT_ONLY").is_some_and(|v| !v.is_empty());
        // A turning spinner would make every picture of it different.
        self.ui().set_still(true);
        // What the Theme setting has in force: put back afterwards.
        let chosen = self.ui().get_force_scheme();
        for (look, scheme) in [("light", 1), ("dark", 2)] {
            if light_only && scheme == 2 {
                continue;
            }
            self.ui().set_force_scheme(scheme);
            self.settle().await;
            snapshot(
                &self.ui(),
                std::path::Path::new(&dir),
                &format!("{name}-{look}"),
            );
        }
        self.ui().set_force_scheme(chosen);
        self.ui().set_still(false);
        self.settle().await;
    }

    async fn run(self: &Rc<Self>) {
        if let Some(note) = crowd() {
            eprintln!("selftest: note: {note}");
        }
        if !self.window_draws().await {
            self.print_summary();
            let _ = slint::quit_event_loop();
            return;
        }
        if let Some(scenario) = self.plan.scenario.clone() {
            self.settle().await;
            self.scenario(&scenario).await;
            self.print_summary();
            let _ = slint::quit_event_loop();
            return;
        }
        self.screens().await;
        eprintln!(
            "timing: screens done after {:.1} s",
            self.started.elapsed().as_secs_f64()
        );
        self.browse().await;
        if self.plan.hold && self.failures.borrow().is_empty() {
            eprintln!("selftest: holding with the vault open");
            return;
        }
        self.print_summary();
        let _ = slint::quit_event_loop();
    }

    fn print_summary(&self) {
        let failures = self.failures.borrow();
        if failures.is_empty() {
            self.finished.set(true);
            eprintln!(
                "selftest: PASSED ({} checks, {:.1} s)",
                self.checks.get(),
                self.started.elapsed().as_secs_f64()
            );
        } else {
            eprintln!(
                "selftest: FAILED ({} of {})",
                failures.len(),
                self.checks.get()
            );
            for f in failures.iter() {
                eprintln!("selftest:   - {f}");
            }
            if let Some(note) = crowd() {
                eprintln!(
                    "selftest: note: {note}; a failed check above may be this and not the app \
                     (the clipboard, the display and the clock are shared)"
                );
            }
        }
    }

    // ---- robustness scenarios -----------------------------------------------------------

    /// What happens when the window or the file is pulled away from under the app. The outcome
    /// that matters (no crash, a clean exit, the clipboard) is checked from outside by the
    /// script that runs these; this prints what the app itself could see.
    async fn scenario(self: &Rc<Self>, scenario: &str) {
        let ui = self.ui();
        self.check(
            "starts on the unlock screen",
            ui.get_screen() == Screen::Unlock,
        );
        if scenario == "edit" {
            self.edit_scenario().await;
            return;
        }
        if scenario == "settings" {
            self.settings_scenario().await;
            return;
        }
        if scenario == "autolock" {
            self.autolock_scenario().await;
            return;
        }
        if scenario == "generator-lock" {
            self.generator_lock_scenario().await;
            return;
        }
        if scenario == "minsize" {
            self.minsize_scenario().await;
            return;
        }
        if scenario == "overlayview" {
            self.overlayview_scenario().await;
            return;
        }
        if scenario == "passwordview" {
            self.passwordview_scenario().await;
            return;
        }
        if scenario == "password-change" {
            self.password_change_scenario().await;
            return;
        }
        if scenario == "formview" {
            self.formview_scenario().await;
            return;
        }
        if scenario == "menu" {
            self.menu_scenario().await;
            return;
        }
        #[cfg(windows)]
        if scenario == "window-menu" {
            self.window_menu_scenario().await;
            return;
        }
        if scenario == "recent" {
            self.recent_scenario().await;
            return;
        }
        if scenario == "mainview" {
            self.mainview_scenario().await;
            return;
        }
        if scenario == "kdf" {
            // A file that asks for more key derivation than the limit allows (made by
            // tools: the header of a sample with a bigger Argon2 workload).
            self.type_text(&self.plan.password.clone());
            self.press(Key::Return);
            let failed = self
                .observed(Duration::from_secs(30), |o| {
                    matches!(o, Observed::UnlockFailed).then_some(())
                })
                .await;
            self.settle().await;
            self.check(
                "an over-limit key derivation is refused first",
                failed.is_some() && ui.get_kdf_prompt(),
            );
            eprintln!("selftest: the message is {:?}", ui.get_error());
            self.snap("22-unlock-kdf-prompt").await;
            // "Open anyway" hands the same request back; the work starts, and can be given up.
            ui.invoke_unlock(self.plan.password.as_str().into(), true);
            sleep(Duration::from_millis(1500)).await;
            self.check(
                "Open anyway starts the work (busy, no second refusal yet)",
                ui.get_busy() && !ui.get_kdf_prompt(),
            );
            self.snap("22-unlock-kdf-working").await;
            ui.invoke_cancel_unlock();
            self.settle().await;
            self.check(
                "cancelling returns to the unlock screen at once",
                !ui.get_busy() && ui.get_screen() == Screen::Unlock,
            );
            // The script ends here; leaving now with the worker still deriving is part of the test.
            return;
        }
        if scenario == "wrong-then-right" {
            // The shortest path through the sequence that once hung: a wrong password, then the
            // right one, then lock. No waits beyond what the events say.
            if let Some(key_file) = &self.plan.key_file {
                self.app.set_key_file(key_file.clone());
            }
            self.type_text("not-the-password");
            self.press(Key::Return);
            let failed = self
                .observed(Duration::from_secs(30), |o| {
                    matches!(o, Observed::UnlockFailed).then_some(())
                })
                .await;
            self.check("wrong password refused", failed.is_some());
            self.type_text(&self.plan.password.clone());
            self.press(Key::Return);
            let opened = self
                .observed(Duration::from_secs(30), |o| {
                    matches!(o, Observed::Unlocked { .. }).then_some(())
                })
                .await;
            self.check("right password opens", opened.is_some());
            self.chord("l");
            let locked = self
                .observed(Duration::from_secs(5), |o| {
                    matches!(o, Observed::Locked).then_some(())
                })
                .await;
            self.check("locks", locked.is_some());
            return;
        }
        self.type_text(&self.plan.password.clone());
        if let Some(key_file) = &self.plan.key_file {
            self.app.set_key_file(key_file.clone());
        }
        self.press(Key::Return);
        match scenario {
            "quit-unlocking" => {
                // The key derivation is running on the worker; leave now.
                eprintln!("selftest: quitting while the database is being unlocked");
                self.print_summary();
                let _ = slint::quit_event_loop();
                // Give the (still running) script nothing more to do: the process ends in main().
                sleep(Duration::from_secs(3600)).await;
            }
            "close-unlocking" => {
                eprintln!("selftest: closing the window while the database is being unlocked");
                self.print_summary();
                let _ = ui.hide();
                sleep(Duration::from_secs(3600)).await;
            }
            "move-unlocking" => {
                for i in 0..20 {
                    ui.window().set_position(slint::LogicalPosition::new(
                        40.0 + i as f32 * 7.0,
                        60.0 + i as f32 * 5.0,
                    ));
                    sleep(Duration::from_millis(10)).await;
                }
                let opened = self
                    .observed(Duration::from_secs(120), |o| {
                        matches!(o, Observed::Unlocked { .. }).then_some(())
                    })
                    .await;
                self.settle().await;
                self.check(
                    "moving the window while unlocking does not disturb it",
                    opened.is_some() && ui.get_screen() == Screen::Main,
                );
            }
            "quit-clipboard" => {
                let opened = self
                    .observed(Duration::from_secs(120), |o| {
                        matches!(o, Observed::Unlocked { .. }).then_some(())
                    })
                    .await;
                self.check("unlocks", opened.is_some());
                // The list comes after the unlock: a key pressed before it is in selects nothing.
                self.lists().await;
                self.settle().await;
                self.down().await;
                self.press(Key::Return);
                let copied = self
                    .observed(Duration::from_secs(5), |o| {
                        matches!(o, Observed::Copied).then_some(())
                    })
                    .await;
                self.check(
                    "a password is on the clipboard",
                    copied.is_some() && clipboard_text().is_some(),
                );
                eprintln!("selftest: quitting with the clipboard holding a secret");
                self.print_summary();
                let _ = slint::quit_event_loop();
                sleep(Duration::from_secs(3600)).await;
            }
            "copy-hold" => {
                // Copies a password and stays alive for 45 s, so that the pasteboard can be read
                // from outside (its types, and that it is emptied after 30 s).
                let opened = self
                    .observed(Duration::from_secs(120), |o| {
                        matches!(o, Observed::Unlocked { .. }).then_some(())
                    })
                    .await;
                self.check("unlocks", opened.is_some());
                self.settle().await;
                self.down().await;
                self.press(Key::Return);
                let copied = self
                    .observed(Duration::from_secs(5), |o| {
                        matches!(o, Observed::Copied).then_some(())
                    })
                    .await;
                self.check("a password is on the clipboard", copied.is_some());
                if copied.is_some() {
                    eprintln!("selftest: COPIED");
                }
                sleep(Duration::from_secs(45)).await;
                self.print_summary();
                let _ = slint::quit_event_loop();
                sleep(Duration::from_secs(3600)).await;
            }
            "disk" => {
                let opened = self
                    .observed(Duration::from_secs(120), |o| {
                        matches!(o, Observed::Unlocked { .. }).then_some(())
                    })
                    .await;
                self.check("unlocks", opened.is_some());
                self.settle().await;
                let path = self.app.current_path().expect("a database is open");
                let rows = self.app.rows().len();
                // Deleted from under us.
                let aside = path.with_extension("aside");
                std::fs::rename(&path, &aside).expect("the copy can be moved");
                self.app.check_file();
                let state = self
                    .observed(Duration::from_secs(5), |o| match o {
                        Observed::FileState(s) => Some(*s),
                        _ => None,
                    })
                    .await;
                self.settle().await;
                self.check(
                    "a deleted file is noticed quietly",
                    state == Some(crate::worker::FileState::Missing)
                        && ui.get_status_text() == "File not found",
                );
                self.snap("19-main-file-missing").await;
                self.check(
                    "the open database still works",
                    self.app.rows().len() == rows && ui.get_screen() == Screen::Main,
                );
                self.chord("f");
                self.down().await;
                self.press(Key::Return);
                let copied = self
                    .observed(Duration::from_secs(5), |o| {
                        matches!(o, Observed::Copied).then_some(())
                    })
                    .await;
                self.check("browsing and copying still work", copied.is_some());
                // Replaced by another file.
                std::fs::write(&path, b"somebody else wrote this")
                    .expect("the file can be written");
                self.app.check_file();
                let state = self
                    .observed(Duration::from_secs(5), |o| match o {
                        Observed::FileState(s) => Some(*s),
                        _ => None,
                    })
                    .await;
                self.settle().await;
                self.check(
                    "a replaced file is noticed quietly",
                    state == Some(crate::worker::FileState::Changed)
                        && ui.get_status_text() == "File changed on disk",
                );
                self.snap("20-main-file-changed").await;
                let _ = std::fs::remove_file(&aside);
                self.chord("l");
                self.settle().await;
                self.check("locking still works", ui.get_screen() == Screen::Unlock);
            }
            other => self.fail(&format!("unknown scenario {other}")),
        }
    }

    // ---- first run, create, unlock ------------------------------------------------------

    /// The screens before a database is open. Creates a database of its own in a scratch folder.
    /// The window grew to the main size and lies inside its screen. (On a screen too small for
    /// the main size the window is cut to the screen, which this does not allow for: the
    /// self-test is run on a normal desktop.)
    async fn check_main_window(&self, ui: &MainWindow) {
        let main = window_mode::main_default_size(ui);
        self.check(
            &format!(
                "the window grows to the main size when a database is open ({}×{} points, is {:?})",
                main.0,
                main.1,
                self.window_size()
            ),
            self.window_is(main).await,
        );
        if let Some(inside) = window_mode::inside_screen(ui) {
            self.check("the main window is inside its screen", inside);
        }
    }

    async fn screens(self: &Rc<Self>) {
        let ui = self.ui();
        self.settle().await;
        // The app started on the unlock screen for the file on the command line.
        self.check(
            "starts on the unlock screen for the given file",
            ui.get_screen() == Screen::Unlock,
        );
        let compact = window_mode::compact_size(&ui);
        self.check(
            &format!(
                "the window is the compact one before a database is open ({}×{} points, is {:?})",
                compact.0,
                compact.1,
                self.window_size()
            ),
            self.window_is(compact).await,
        );

        // Nothing known but the actions: the list is its two rows alone, with no line.
        {
            let probe = ui.global::<SelectProbe>();
            self.check(
                &format!(
                    "with no database to switch to the list is the two actions alone, with no line (height {})",
                    probe.get_box_height()
                ),
                ui.get_recents().row_count() == 0
                    && (probe.get_box_height() - (2.0 * 30.0 + 8.0)).abs() < 0.5
                    && probe.get_list_height() == 0.0,
            );
        }
        // The list of databases above the password field is in view with no click; Create a database
        // is its last row, reached with Tab and End and chosen with Return.
        let reached = self.focus_databases().await;
        self.check(
            "Tab reaches the list of databases, which was in view already",
            reached,
        );
        self.press(Key::End);
        self.press(Key::Return);
        self.settle().await;
        self.check(
            "Create a database, the list's last row, opens the create screen",
            ui.get_screen() == Screen::Create,
        );
        self.check(
            "the create screen keeps the compact window",
            self.window_is(compact).await,
        );

        self.app.show_first_run();
        self.snap("01-first-run").await;
        self.check(
            "first run shows its screen",
            ui.get_screen() == Screen::FirstRun,
        );
        self.check(
            "first run keeps the compact window",
            self.window_is(compact).await,
        );
        self.app.set_drag_over(true);
        self.snap("01-first-run-drag").await;
        self.app.set_drag_over(false);
        self.app.dropped("/tmp/not-a-database.txt".into());
        self.settle().await;
        self.check(
            "a dropped file that is not .kdbx is refused with a notice",
            !ui.get_toast().is_empty(),
        );
        self.snap("01-first-run-refused").await;

        ui.invoke_create_database();
        self.settle().await;
        ui.invoke_back();
        self.settle().await;
        self.check(
            "with no database remembered, Back from a create screen opened on first run returns there",
            ui.get_screen() == Screen::FirstRun,
        );

        // With the database made below, the unlock screen has a list of three to show.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let home = dirs::home_dir().unwrap_or_default();
        let current = self.app.current_path().unwrap_or_default();
        self.app.seed_recents(&[
            (home.join("Dropbox").join("Work.kdbx"), now - 6 * 86_400),
            (current, now - 2 * 3_600),
        ]);

        // Back returns to the database the person came from, not the most recent one: one
        // opened before, and one never opened.
        for from in [
            home.join("Dropbox").join("Work.kdbx"),
            home.join("Never opened.kdbx"),
        ] {
            self.app.open_path(from.clone());
            self.settle().await;
            ui.invoke_create_database();
            self.settle().await;
            ui.invoke_back();
            self.settle().await;
            self.check(
                &format!("Back from the create screen returns to {}", from.display()),
                ui.get_screen() == Screen::Unlock && self.app.current_path() == Some(from),
            );
        }

        // Create a database through the create screen, with the keys.
        ui.invoke_create_database();
        self.snap("02-create").await;
        let dir = std::env::temp_dir().join(format!("keedex-selftest-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let new_path = dir.join("Created.kdbx");
        ui.set_new_path(new_path.to_string_lossy().as_ref().into());
        self.type_text("a master password");
        self.press(Key::Return);
        self.type_text("a different one");
        self.press(Key::Return);
        self.settle().await;
        self.check(
            "create refuses two different passwords",
            ui.get_screen() == Screen::Create && !ui.get_error().is_empty() && !new_path.exists(),
        );
        self.snap("02-create-mismatch").await;
        self.check(
            "create keeps the compact window",
            self.window_is(compact).await,
        );
        // A name without a folder is refused, and so is a name that is taken: nothing is
        // written, no key is derived.
        ui.set_new_path("Created.kdbx".into());
        ui.invoke_create("a master password".into(), "a master password".into());
        self.settle().await;
        self.check(
            "create refuses a path without a folder",
            ui.get_screen() == Screen::Create
                && ui.get_error().starts_with("Choose a folder")
                && !std::path::Path::new("Created.kdbx").exists(),
        );
        let taken = dir.join("Taken.kdbx");
        std::fs::write(&taken, b"not a database").expect("a scratch file can be written");
        ui.set_new_path(taken.to_string_lossy().as_ref().into());
        ui.invoke_create("a master password".into(), "a master password".into());
        let refused = self
            .observed(Duration::from_secs(10), |o| {
                matches!(o, Observed::UnlockFailed).then_some(())
            })
            .await;
        self.settle().await;
        self.check(
            "create refuses a name that is taken, before deriving a key",
            refused.is_some()
                && ui.get_screen() == Screen::Create
                && ui
                    .get_error()
                    .starts_with("A file with this name already exists")
                && std::fs::read(&taken).is_ok_and(|b| b == b"not a database"),
        );
        self.snap("02-create-taken").await;
        // Given up while it works: the file is not left behind.
        let abandoned = dir.join("Abandoned.kdbx");
        ui.set_new_path(abandoned.to_string_lossy().as_ref().into());
        ui.invoke_create("a master password".into(), "a master password".into());
        ui.invoke_cancel_unlock();
        sleep(Duration::from_millis(3000)).await;
        self.check(
            "a create that was given up leaves no file",
            !abandoned.exists() && ui.get_screen() == Screen::Create,
        );
        ui.set_new_path(new_path.to_string_lossy().as_ref().into());
        // Same password twice: the fields still hold what was typed; retype in the second one.
        let open_mark = self.size_mark();
        ui.invoke_create("a master password".into(), "a master password".into());
        let opened = self
            .observed(Duration::from_secs(60), |o| {
                matches!(o, Observed::Unlocked { .. }).then_some(())
            })
            .await;
        self.check(
            "create writes the file and opens it",
            opened.is_some() && new_path.exists(),
        );
        self.settle().await;
        self.check(
            "an empty database opens on the main screen",
            ui.get_screen() == Screen::Main,
        );
        self.check_main_window(&ui).await;
        self.check(
            "opening drew no window size between the compact and the main one",
            self.only_sizes_since(open_mark, [compact, window_mode::main_default_size(&ui)]),
        );
        self.check(
            "an empty database says so",
            ui.get_empty_text().contains("No entries"),
        );
        self.snap("03-main-empty-database").await;

        // Lock with Cmd+L; the unlock screen is for the same file, and keeps no text.
        let size_mark = self.size_mark();
        self.chord("l");
        let locked = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Locked).then_some(())
            })
            .await;
        self.settle().await;
        self.check(
            "Cmd+L locks",
            locked.is_some() && ui.get_screen() == Screen::Unlock,
        );
        self.check(
            "locking brings the compact window back",
            self.window_is(compact).await,
        );
        self.check(
            "locking drew no window size between the main and the compact one",
            self.only_sizes_since(size_mark, [compact, window_mode::main_default_size(&ui)]),
        );
        if let Some(inside) = window_mode::inside_screen(&ui) {
            self.check("the compact window is inside its screen", inside);
        }
        self.check(
            "the unlock field is empty after a lock",
            ui.get_unlock_typed() == 0,
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Back to the database given on the command line.
        self.app.reopen_command_line();
        self.settle().await;
    }

    // ---- the given database ---------------------------------------------------------------

    async fn browse(self: &Rc<Self>) {
        let ui = self.ui();
        let password = self.plan.password.clone();
        self.check(
            "unlock screen for the given database",
            ui.get_screen() == Screen::Unlock,
        );
        self.check(
            "the where-line says where the file is",
            !ui.get_where_line().is_empty(),
        );
        self.snap("04-unlock").await;
        self.databases_list().await;
        // The states of the unlock screen that need no worker: a long name, a key file, the
        // longest message with everything else shown, and the busy state held still.
        let (name, place) = (ui.get_file_name(), ui.get_where_line());
        ui.set_file_name(
            "A database with a very long file name, longer than the window.kdbx".into(),
        );
        ui.set_where_line(
            "~/Library/Mobile Documents/com~apple~CloudDocs/Work and family · changed 3 days ago"
                .into(),
        );
        self.snap("04-unlock-long-names").await;
        ui.set_file_name(name);
        ui.set_where_line(place);
        // The note of an automatic lock (the mockup's screen 8): one line; that line and the
        // draft line.
        self.app.test_show_lock_note(1);
        self.snap("04-unlock-note-1-line").await;
        self.app.test_show_lock_note(2);
        self.snap("04-unlock-note-3-lines-draft").await;
        self.check(
            "the list of databases fits in the window under the longest lock note",
            self.databases_list_fits().await,
        );
        self.app.test_show_lock_note(0);
        self.settle().await;
        // A short name shows in full, with " · remove" after it.
        ui.set_key_file_name("work.key".into());
        self.snap("04-unlock-short-key-file").await;
        ui.set_key_file_name("work-passwords.key".into());
        ui.set_error("Wrong password or key file. Try again.".into());
        self.snap("04-unlock-key-file-wrong").await;
        ui.set_key_file_name(
            "a-very-long-name-for-the-key-file-of-the-work-and-family-passwords-2026.keyx".into(),
        );
        self.snap("04-unlock-long-key-file").await;
        ui.set_key_file_name("work-passwords.key".into());
        ui.set_kdf_prompt(true);
        ui.set_error(
            "This file asks for a lot of memory to open (4 GiB). Opening it can take a long time and use a lot of memory."
                .into(),
        );
        self.snap("04-unlock-largest").await;
        // The most the screen can hold at once besides the list: the longest lock note above it;
        // the error, the second button and the Caps Lock line below it.
        self.app.test_show_lock_note(2);
        ui.set_caps_lock(true);
        self.settle().await;
        self.check(
            "the list of databases fits in the window under the longest note, the error and Caps Lock",
            self.databases_list_fits().await,
        );
        self.snap("04-unlock-largest-caps").await;
        ui.set_caps_lock(false);
        self.app.test_show_lock_note(0);
        ui.set_kdf_prompt(false);
        ui.set_error(slint::SharedString::new());
        ui.set_key_file_name(slint::SharedString::new());
        self.settle().await;

        // The focus is in the password field: type a wrong password and press Return.
        self.type_text("not-the-password");
        self.settle().await;
        self.check(
            "typing reaches the password field",
            ui.get_unlock_typed() == "not-the-password".len() as i32,
        );
        if let Some(key_file) = &self.plan.key_file {
            self.app.set_key_file(key_file.clone());
        }
        ui.set_busy(true);
        self.snap("04-unlock-busy").await;
        ui.set_busy(false);
        self.press(Key::Return);
        let failed = self
            .observed(Duration::from_secs(60), |o| {
                matches!(o, Observed::UnlockFailed).then_some(())
            })
            .await;
        self.settle().await;
        self.check("a wrong password is refused", failed.is_some());
        // Careful with what the key-file case says: with a key file a wrong password is also wrong.
        self.check("the error is shown", !ui.get_error().is_empty());
        self.check(
            "the typed text stays after a wrong password (and is selected)",
            ui.get_unlock_typed() == "not-the-password".len() as i32,
        );
        self.snap("04-unlock-wrong-password").await;

        // Typing replaces the selected text; then the right password, with Return.
        self.type_text(&password);
        self.settle().await;
        self.check(
            "typing over the selected text replaces it",
            ui.get_unlock_typed() == password.chars().count() as i32,
        );
        self.press(Key::Return);
        let opened = self
            .observed(Duration::from_secs(120), |o| match o {
                Observed::Unlocked { open_time } => Some(*open_time),
                _ => None,
            })
            .await;
        let Some(open_time) = opened else {
            self.fail("the right password opens the database");
            return;
        };
        eprintln!("timing: open took {:.0} ms", ms(open_time));
        self.settle().await;
        self.check("the main screen is shown", ui.get_screen() == Screen::Main);
        self.check_main_window(&ui).await;
        let rows = self.app.rows().len();
        if rows == 0 {
            // A database with nothing in it (outside the recycle bin).
            self.check(
                "an empty list says so",
                ui.get_empty_text().contains("No entries"),
            );
            self.check(
                "the sidebar's All count says 0",
                self.side_count("All entries") == Some(0),
            );
            self.snap("05-main-no-entries").await;
            self.finish_main().await;
            return;
        }
        self.check("the list shows the entries", rows > 0);
        self.check(
            "the sidebar's All count and the list agree",
            self.side_count("All entries") == Some(rows),
        );
        eprintln!("selftest: {rows} entries");
        self.snap("05-main").await;

        if self.plan.demo {
            self.demo_checks().await;
        } else {
            self.generic_checks().await;
        }
        if self.plan.timings && self.app.rows().len() >= 1000 {
            self.perf().await;
        }
        self.finish_main().await;
    }

    /// The count shown next to a sidebar row.
    fn side_count(&self, label: &str) -> Option<usize> {
        let ui = self.ui();
        ui.get_side()
            .iter()
            .find(|r| r.label == label)
            .and_then(|r| r.count.replace(',', "").parse().ok())
    }

    fn side_index(&self, label: &str) -> Option<i32> {
        self.ui()
            .get_side()
            .iter()
            .position(|r| r.label == label && r.kind == 1)
            .map(|i| i as i32)
    }

    async fn click_side(&self, label: &str) -> bool {
        let Some(i) = self.side_index(label) else {
            return false;
        };
        self.ui().invoke_side_clicked(i);
        self.lists().await;
        self.settle().await;
        true
    }

    /// Select the first row with the keyboard (Down from the search box).
    async fn down(&self) {
        self.press(Key::DownArrow);
        let _ = self
            .observed(Duration::from_secs(10), |o| {
                matches!(o, Observed::Detailed).then_some(())
            })
            .await;
        self.settle().await;
    }

    async fn demo_checks(self: &Rc<Self>) {
        let ui = self.ui();
        // Counts from one rule: the bin is outside "All entries".
        self.check(
            "All entries counts 11 (the bin's entry is not in it)",
            self.side_count("All entries") == Some(11),
        );
        self.check(
            "Codes counts the entries with a code",
            self.side_count("Codes") == Some(4),
        );
        self.check(
            "the recycle bin has its own row and count",
            self.side_count("Recycle Bin") == Some(1),
        );
        self.check(
            "tags are listed with counts",
            self.side_count("prod") == Some(4),
        );
        self.check(
            "there is no Favourites or Weak row",
            self.side_index("Favourites").is_none() && self.side_index("Weak or reused").is_none(),
        );

        // Scoping: a group lists its own entries, and a query searches the whole database.
        self.check(
            "the group tree starts as the file left it (open)",
            self.side_index("Databases").is_some(),
        );
        let servers = self.side_index("Servers");
        if let Some(i) = servers {
            ui.invoke_side_toggled(i);
            self.settle().await;
        }
        self.check(
            "collapsing a group hides its children",
            self.side_index("Databases").is_none(),
        );
        self.snap("06-main-groups-collapsed").await;
        if let Some(i) = self.side_index("Servers") {
            ui.invoke_side_toggled(i);
            self.settle().await;
        }
        self.check(
            "expanding shows them again",
            self.side_index("Databases").is_some(),
        );
        self.snap("06-main-groups-expanded").await;
        self.click_side("Servers").await;
        self.check(
            "a group scopes the list (with its subgroups)",
            self.app.rows().len() == 5,
        );
        self.snap("07-main-group").await;
        self.type_text("cloud");
        self.lists().await;
        self.settle().await;
        self.check(
            "typing in a group finds the entry",
            self.app.rows().len() == 1,
        );
        self.snap("08-main-search-in-group").await;
        self.press(Key::Escape);
        self.lists().await;
        self.settle().await;
        self.check("Esc clears the search first", self.app.rows().len() == 5);

        self.type_text("billing");
        self.lists().await;
        self.settle().await;
        self.check(
            &format!(
                "a query in a group finds entries outside it, tags included ({} found)",
                self.app.rows().len()
            ),
            self.app.rows().len() == 3,
        );
        self.snap("09-main-search-beyond-group").await;
        // The control for the copy checks of the master password field (see `unlock_scenario`): in
        // an ordinary field Cmd+A, Cmd+C do put the text on the clipboard.
        if let Ok(mut board) = arboard::Clipboard::new() {
            let _ = board.set_text("before the copy");
        }
        self.chord("f");
        self.chord("a");
        self.chord("c");
        self.settle().await;
        self.check(
            "Select All and Copy in the search box copy its text (so that the same keys in the master password field mean something)",
            clipboard_text().as_deref() == Some("billing"),
        );
        self.press(Key::Escape);
        self.lists().await;

        // Smart lists, tags, the bin.
        self.click_side("Codes").await;
        self.check(
            "Codes lists the entries with a code",
            self.app.rows().len() == 4,
        );
        self.click_side("billing").await;
        self.check("a tag scopes the list", self.app.rows().len() == 3);
        self.click_side("Recycle Bin").await;
        self.check(
            "the recycle bin lists what was deleted",
            self.app.rows().len() == 1,
        );
        self.snap("11-main-bin").await;
        self.click_side("All entries").await;

        // The entry view.
        self.forget_seen();
        self.type_text("production");
        self.lists().await;
        // The top match is highlighted by itself: no Down is needed (see the keyboard-only copy
        // checks below); the entry view fills when its details arrive.
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Detailed).then_some(())
            })
            .await;
        self.settle().await;
        let detail = ui.get_detail();
        self.check(
            &format!(
                "typing highlights the first row and the entry view fills (shows {:?}, row {}, {} rows)",
                detail.title,
                ui.get_current_row(),
                self.app.rows().len()
            ),
            ui.get_has_detail() && detail.title == "Production database",
        );
        self.check(
            "the group path is shown",
            detail.group_path == "Servers / Databases",
        );
        self.check(
            "username, address, notes and tags are there",
            detail.username == "admin"
                && detail.url.starts_with("https://db.example.com")
                && detail.notes == "Rotate every 90 days."
                && detail.tags.row_count() == 2,
        );
        self.check("the address can be opened (https)", detail.can_open_url);
        self.check(
            "custom fields are listed, the protected one without its value",
            detail.fields.row_count() == 2
                && detail
                    .fields
                    .row_data(1)
                    .is_some_and(|f| f.protected && f.value.is_empty()),
        );
        self.check(
            "the attachment is listed with its size",
            detail.attachments.row_count() == 1
                && detail
                    .attachments
                    .row_data(0)
                    .is_some_and(|a| a.size == "4.2 KB"),
        );
        self.check(
            "the footer says when and how many versions",
            detail.footer.contains("earlier versions"),
        );
        self.check(
            "the password is not in the window",
            !detail.password_shown && detail.password_text.is_empty(),
        );
        self.check(
            "the code is shown in two groups with seconds",
            detail.has_code && detail.code_text.len() == 7 && detail.code_seconds > 0,
        );
        self.snap("12-main-entry").await;

        // Reveal the password, then hide it again.
        ui.invoke_toggle_reveal(1);
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Revealed).then_some(())
            })
            .await;
        self.settle().await;
        let detail = ui.get_detail();
        self.check(
            "reveal fetches the password from the vault",
            detail.password_shown && detail.password_text == "v7#Kq2-mTz9!rLw4@Yc",
        );
        self.snap("13-main-password-revealed").await;
        ui.invoke_toggle_reveal(101);
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Revealed).then_some(())
            })
            .await;
        self.settle().await;
        self.check(
            "a protected custom field reveals too",
            ui.get_detail()
                .fields
                .row_data(1)
                .is_some_and(|f| f.shown && f.value == "AB12-CD34-EF56"),
        );
        ui.invoke_toggle_reveal(1);
        self.settle().await;
        let detail = ui.get_detail();
        self.check(
            "hiding drops the password from the window",
            !detail.password_shown && detail.password_text.is_empty(),
        );
        // Revealed text is dropped when another entry is selected.
        ui.invoke_toggle_reveal(1);
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Revealed).then_some(())
            })
            .await;
        self.press(Key::Escape); // clears the search (the selection stays)
        self.lists().await;
        self.settle().await;
        ui.invoke_row_selected(1);
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Detailed).then_some(())
            })
            .await;
        self.settle().await;
        self.check(
            "selecting another entry leaves nothing revealed",
            !ui.get_detail().password_shown
                && ui.get_detail().password_text.is_empty()
                && ui.get_detail().fields.iter().all(|f| !f.shown),
        );

        // Copy.
        self.check(
            "another entry than the one searched for is selected before the copy checks (so that a pass cannot come from the old selection)",
            ui.get_has_detail() && ui.get_detail().title != "Production database",
        );
        self.type_text("production");
        self.lists().await;
        self.settle().await;
        self.press(Key::Return);
        let copied = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.settle().await;
        self.check(
            "Enter in the list copies the password",
            copied.is_some() && clipboard_text().as_deref() == Some("v7#Kq2-mTz9!rLw4@Yc"),
        );
        self.check(
            "the notice says it clears",
            ui.get_toast().contains("clears in 30 s"),
        );
        self.snap("14-main-copied").await;
        self.chord("b");
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "Cmd+B copies the user name",
            clipboard_text().as_deref() == Some("admin"),
        );
        self.chord("t");
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "Cmd+T copies the current code",
            clipboard_text().is_some_and(|t| t.len() == 6 && t.bytes().all(|b| b.is_ascii_digit())),
        );
        self.chord("c");
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "Cmd+C with nothing selected copies the password",
            clipboard_text().as_deref() == Some("v7#Kq2-mTz9!rLw4@Yc"),
        );

        // The code ticks.
        let before = ui.get_detail().code_seconds;
        let ticked = self
            .observed(Duration::from_secs(4), |o| {
                matches!(o, Observed::Code).then_some(())
            })
            .await;
        self.settle().await;
        self.check(
            "the code is refreshed by a timer while it is visible",
            ticked.is_some(),
        );
        let after = ui.get_detail().code_seconds;
        eprintln!("selftest: code seconds {before} -> {after}");
        self.snap("15-main-code-ticking").await;

        // Esc: search first, then the selection.
        self.press(Key::Escape);
        self.lists().await;
        self.press(Key::Escape);
        self.settle().await;
        self.check(
            "a second Esc clears the selection",
            !ui.get_has_detail() && ui.get_current_row() == -1,
        );
        self.snap("16-main-nothing-selected").await;

        self.copy_with_the_keyboard_only().await;

        // Cmd+F focuses the search box; Cmd+L locks and takes our text off the clipboard.
        self.chord("f");
        self.type_text("zzzz-nothing");
        self.lists().await;
        self.settle().await;
        self.check(
            "Cmd+F reaches the search box; no match shows the empty state",
            ui.get_empty_text().starts_with("Nothing matches"),
        );
        self.snap("17-main-nothing-matches-everywhere").await;
        self.press(Key::Escape);
        self.lists().await;
    }

    /// Search and copy with the keyboard alone: the person types in the search box and presses
    /// Enter (the password) or Shift+Enter (the user name). The entry copied is the top match they
    /// can see, with no arrow key pressed first and without waiting for the list.
    async fn copy_with_the_keyboard_only(&self) {
        let ui = self.ui();
        let put = |text: &str| {
            if let Ok(mut board) = arboard::Clipboard::new() {
                let _ = board.set_text(text.to_owned());
            }
        };

        // Enter at once after the last letter, before the list has answered.
        self.chord("f");
        self.forget_seen();
        put("before the copy");
        self.type_text("globex");
        self.press(Key::Return);
        let copied = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "Enter right after typing copies the top match's password (no Down, no waiting)",
            copied.is_some() && clipboard_text().as_deref() == Some("pw-Globex VPN"),
        );
        self.lists().await;
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Detailed).then_some(())
            })
            .await;
        self.settle().await;
        self.check(
            "after typing the top match is the highlighted row and its details are shown",
            ui.get_current_row() == 0
                && ui.get_has_detail()
                && ui.get_detail().title == "Globex VPN",
        );

        // The same with Shift+Enter: the user name.
        self.chord("f");
        self.forget_seen();
        put("before the copy");
        self.type_text("github");
        self.press_shifted(Key::Return);
        let copied = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "Shift+Enter right after typing copies the top match's user name",
            copied.is_some() && clipboard_text().as_deref() == Some("deploy-bot"),
        );
        self.lists().await;
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Detailed).then_some(())
            })
            .await;
        self.settle().await;

        // An entry is selected, then a query that does not list it: Enter before the new list
        // has arrived copies the new top match, never the entry that was selected.
        self.check(
            "an entry is selected before the next search",
            ui.get_current_row() == 0 && ui.get_detail().title == "GitHub",
        );
        self.chord("f");
        self.forget_seen();
        put("before the copy");
        self.type_text("globex");
        self.press(Key::Return);
        let copied = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "Enter before the new list arrives copies the new top match, not the selected entry",
            copied.is_some() && clipboard_text().as_deref() == Some("pw-Globex VPN"),
        );
        self.lists().await;
        self.settle().await;

        // Many letters, one by one, then Enter: the last list is the one that counts.
        self.chord("f");
        self.forget_seen();
        put("before the copy");
        self.type_text("payments dashboard");
        self.press(Key::Return);
        let copied = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "Enter after a long fast query copies the top match of the whole query",
            copied.is_some() && clipboard_text().as_deref() == Some("pw-Payments dashboard"),
        );
        self.lists().await;
        self.settle().await;

        // The pick of an earlier letter does not stay: "prod" puts "Production database" on top,
        // and the list of "prod c" has "Cloud console" on top (a title match ranks first) with
        // "Production database" still listed below it. Each letter's list is applied before the
        // next letter, as with a person who types at a normal speed.
        self.chord("f");
        self.forget_seen();
        self.type_text("prod");
        self.lists().await;
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Detailed).then_some(())
            })
            .await;
        self.settle().await;
        self.check(
            "the top match of the first letters is highlighted",
            ui.get_current_row() == 0 && ui.get_detail().title == "Production database",
        );
        self.forget_seen();
        put("before the copy");
        self.type_text(" c");
        self.lists().await;
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Detailed).then_some(())
            })
            .await;
        self.settle().await;
        self.check(
            "after more letters the new top match is highlighted, not the old pick that is still listed lower down",
            ui.get_current_row() == 0
                && ui.get_detail().title == "Cloud console"
                && self.app.rows().len() > 1,
        );
        self.press(Key::Return);
        let copied = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "Enter copies the entry that is highlighted, not an earlier pick",
            copied.is_some() && clipboard_text().as_deref() == Some("pw-Cloud console"),
        );

        // A row chosen by hand before the search is not what the person is after once they type:
        // "Cloud console" matches "prod" (a tag) but ranks below "Production database".
        ui.invoke_query_edited("".into());
        self.lists().await;
        self.settle().await;
        let row = ui
            .get_entries()
            .iter()
            .position(|r| r.title == "Cloud console");
        if let Some(row) = row {
            self.forget_seen();
            ui.set_current_row(row as i32);
            ui.invoke_row_selected(row as i32);
            let _ = self
                .observed(Duration::from_secs(5), |o| {
                    matches!(o, Observed::Detailed).then_some(())
                })
                .await;
            self.settle().await;
        }
        self.check(
            "a row is chosen by hand that is not the top match of the coming search",
            row.is_some_and(|r| r > 0) && ui.get_detail().title == "Cloud console",
        );
        self.chord("f");
        self.forget_seen();
        put("before the copy");
        self.type_text("prod");
        self.press(Key::Return);
        let copied = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "after Cmd+F and a new search Enter copies the top match, not the row chosen by hand",
            copied.is_some() && clipboard_text().as_deref() == Some("v7#Kq2-mTz9!rLw4@Yc"),
        );
        self.lists().await;
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Detailed).then_some(())
            })
            .await;
        self.settle().await;
        self.check(
            "the top match is highlighted, not the row chosen by hand",
            ui.get_current_row() == 0 && ui.get_detail().title == "Production database",
        );

        // Typing on after Enter is moving on: nothing from the first text is copied.
        self.chord("f");
        self.forget_seen();
        put("marker text");
        self.type_text("glo");
        self.press(Key::Return);
        self.type_text("b");
        self.lists().await;
        self.settle().await;
        let copied = self
            .observed(Duration::from_millis(500), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "Enter, then another letter before the list arrives: nothing is copied",
            copied.is_none() && clipboard_text().as_deref() == Some("marker text"),
        );

        // A copy that is waiting for its list is dropped when the person empties the search.
        self.chord("f");
        self.forget_seen();
        put("before the copy");
        self.type_text("zzz-nothing");
        self.press(Key::Return);
        self.press(Key::Escape);
        self.lists().await;
        self.settle().await;
        let copied = self
            .observed(Duration::from_millis(500), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "Enter, then Esc before the list arrives: nothing is copied (not the first entry of the whole list)",
            copied.is_none() && clipboard_text().as_deref() == Some("before the copy"),
        );

        // A list that is only refreshed (as after a save or a deletion) does not choose a row for
        // the person: with a search active and no row selected, none is selected afterwards.
        self.chord("f");
        self.forget_seen();
        self.type_text("prod");
        self.lists().await;
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Detailed).then_some(())
            })
            .await;
        ui.set_current_row(-1);
        ui.invoke_row_selected(-1);
        self.settle().await;
        self.app.refresh_list();
        self.lists().await;
        self.settle().await;
        self.check(
            "a list that only refreshes does not highlight the top match",
            ui.get_current_row() == -1 && self.app.rows().len() > 1,
        );

        // Enter with no row highlighted takes the first one, as Down would. (It also leaves our
        // own text on the clipboard, which the check of the lock further on needs.)
        self.forget_seen();
        self.press(Key::Return);
        let copied = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Copied).then_some(())
            })
            .await;
        self.check(
            "Enter with no row highlighted copies the first row's password",
            copied.is_some() && clipboard_text().as_deref() == Some("v7#Kq2-mTz9!rLw4@Yc"),
        );

        // Esc, Esc: back to nothing selected and nothing typed.
        self.press(Key::Escape);
        self.lists().await;
        self.press(Key::Escape);
        self.settle().await;
        self.check(
            "Esc clears the search, a second Esc clears the selection (the highlighted top match too)",
            !ui.get_has_detail() && ui.get_current_row() == -1,
        );
    }

    /// Numbers for the renderer comparison, with a long list: keystroke to frame, and how smoothly
    /// the list scrolls (frames drawn and the longest stall of the UI thread while scrolling).
    async fn perf(self: &Rc<Self>) {
        let ui = self.ui();
        let rows = self.app.rows().len();
        eprintln!("timing: list of {rows} entries");
        // Keystroke to the next frame (or, without frame notifications, to the rebuilt list).
        let mut samples = Vec::new();
        self.chord("f");
        for c in "abcdefgh".chars() {
            let since = Instant::now();
            let seen = FRAMES.with(|f| f.count.get());
            key(ui.window(), &c.to_string());
            if FRAMES.with(|f| f.available.get()) {
                while FRAMES.with(|f| f.count.get()) == seen
                    && since.elapsed() < Duration::from_secs(2)
                {
                    sleep(Duration::from_millis(1)).await;
                }
                samples.push(
                    FRAMES
                        .with(|f| f.last.get())
                        .map_or(0.0, |at| ms(at.saturating_duration_since(since))),
                );
            } else {
                self.lists().await;
                samples.push(ms(since.elapsed()));
            }
            sleep(Duration::from_millis(120)).await;
        }
        samples.sort_by(|a, b| a.total_cmp(b));
        eprintln!(
            "timing: keystroke to frame median {:.1} ms, max {:.1} ms",
            samples[samples.len() / 2],
            samples[samples.len() - 1]
        );
        for _ in 0..8 {
            self.press(Key::Backspace);
        }
        self.lists().await;

        // Scrolling: wheel events over the list for three seconds, with a ticker watching the loop.
        let gaps = Rc::new(RefCell::new(Vec::<f64>::new()));
        let last = Rc::new(Cell::new(Instant::now()));
        let ticker = Rc::new(Timer::default());
        {
            let gaps = gaps.clone();
            let last = last.clone();
            ticker.start(
                slint::TimerMode::Repeated,
                Duration::from_millis(2),
                move || {
                    let now = Instant::now();
                    gaps.borrow_mut()
                        .push(ms(now.duration_since(last.replace(now))));
                },
            );
        }
        let frames_before = FRAMES.with(|f| f.count.get());
        let started = Instant::now();
        let mut sent = 0u32;
        while started.elapsed() < Duration::from_secs(3) {
            let direction = if (started.elapsed().as_millis() / 750).is_multiple_of(2) {
                -90.0
            } else {
                90.0
            };
            ui.window().dispatch_event(WindowEvent::PointerScrolled {
                position: slint::LogicalPosition::new(ui.get_sidebar_shown() + 40.0, 300.0),
                delta_x: 0.0,
                delta_y: direction,
            });
            sent += 1;
            sleep(Duration::from_millis(8)).await;
        }
        ticker.stop();
        let frames = FRAMES.with(|f| f.count.get()) - frames_before;
        let mut gaps = gaps.borrow().clone();
        gaps.sort_by(|a, b| a.total_cmp(b));
        let p = |q: f64| {
            gaps.get(((gaps.len() as f64 - 1.0) * q) as usize)
                .copied()
                .unwrap_or(0.0)
        };
        let frames_text = if FRAMES.with(|f| f.available.get()) {
            format!(
                "{frames} frames in 3 s ({:.0} fps)",
                f64::from(frames as u32) / 3.0
            )
        } else {
            "frames not reported by this renderer".to_owned()
        };
        eprintln!(
            "timing: scrolling, {sent} wheel events: {frames_text}; UI thread gap p50 {:.1} ms, p95 {:.1} ms, p99 {:.1} ms, max {:.1} ms",
            p(0.5),
            p(0.95),
            p(0.99),
            p(1.0)
        );
        // The cost of drawing one frame of the scrolled list, whatever the display does (a sleeping
        // display stops the window from redrawing, so the frame counts above can read zero):
        // scroll a little, then render the window into a buffer and time it, readback included.
        let mut renders = Vec::new();
        for i in 0..30 {
            let direction = if i % 10 < 5 { -60.0 } else { 60.0 };
            ui.window().dispatch_event(WindowEvent::PointerScrolled {
                position: slint::LogicalPosition::new(ui.get_sidebar_shown() + 40.0, 300.0),
                delta_x: 0.0,
                delta_y: direction,
            });
            let since = Instant::now();
            let ok = ui.window().take_snapshot().is_ok();
            if ok {
                renders.push(ms(since.elapsed()));
            }
        }
        renders.sort_by(|a, b| a.total_cmp(b));
        if !renders.is_empty() {
            eprintln!(
                "timing: render of the scrolled list into a buffer ({} frames): median {:.1} ms, p95 {:.1} ms, max {:.1} ms",
                renders.len(),
                renders[renders.len() / 2],
                renders[(renders.len() - 1) * 95 / 100],
                renders[renders.len() - 1]
            );
        }
        self.settle().await;
        self.snap("21-main-long-list-scrolled").await;
    }

    /// What can be checked about any database.
    async fn generic_checks(self: &Rc<Self>) {
        let ui = self.ui();
        let rows = self.app.rows().len();
        // Every sidebar group row opens a list that is not larger than All.
        let mut groups_checked = 0;
        for (i, row) in ui.get_side().iter().enumerate() {
            if row.kind != 1 || row.label == "All entries" {
                continue;
            }
            ui.invoke_side_clicked(i as i32);
            self.lists().await;
            let shown = self.app.rows().len();
            let said: usize = row.count.replace(',', "").parse().unwrap_or(usize::MAX);
            if shown != said && row.label != "Recycle Bin" {
                self.fail(&format!(
                    "row {:?} says {said} and lists {shown}",
                    row.label
                ));
            }
            groups_checked += 1;
            if groups_checked >= 40 {
                break;
            }
        }
        self.check(
            &format!("{groups_checked} sidebar rows list as many entries as they say"),
            true,
        );
        self.click_side("All entries").await;
        self.snap("06-main-scope").await;
        // Select the first entry with the keyboard, copy, reveal.
        self.chord("f");
        self.down().await;
        if ui.get_has_detail() {
            let detail = ui.get_detail();
            self.check("the entry view has a title", !detail.title.is_empty());
            if detail.has_password {
                ui.invoke_toggle_reveal(1);
                let shown = self
                    .observed(Duration::from_secs(5), |o| {
                        matches!(o, Observed::Revealed).then_some(())
                    })
                    .await;
                self.settle().await;
                self.check(
                    "reveal works",
                    shown.is_some() && ui.get_detail().password_shown,
                );
                self.press(Key::Return);
                let copied = self
                    .observed(Duration::from_secs(5), |o| {
                        matches!(o, Observed::Copied).then_some(())
                    })
                    .await;
                self.check(
                    "Enter copies the password",
                    copied.is_some()
                        && clipboard_text()
                            .is_some_and(|t| t == ui.get_detail().password_text.as_str()),
                );
            }
            self.snap("07-main-entry").await;
        }
        // Search for the first letters of the first entry, then clear.
        let title = ui.get_detail().title.to_string();
        // The first three letters of the first word: a search for them finds the entry by its title.
        let word: String = title
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .chars()
            .take(3)
            .collect();
        if word.chars().count() == 3
            && word.chars().all(char::is_alphanumeric)
            && title != crate::rows::UNTITLED
        {
            self.press(Key::Escape);
            self.press(Key::Escape);
            self.chord("f");
            self.type_text(&word);
            self.lists().await;
            self.check(
                &format!("searching {word:?} (from {title:?}) finds something"),
                !self.app.rows().is_empty() && self.app.rows().len() <= rows,
            );
            self.press(Key::Escape);
            self.lists().await;
            self.check(
                "clearing the search shows everything again",
                self.app.rows().len() == rows,
            );
        }
    }

    async fn finish_main(self: &Rc<Self>) {
        let ui = self.ui();
        // Lock: our text leaves the clipboard.
        let had = clipboard_text().is_some();
        self.chord("l");
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Locked).then_some(())
            })
            .await;
        let cleared = self
            .observed(Duration::from_secs(10), |o| match o {
                Observed::ClipboardCleared(c) => Some(*c),
                _ => None,
            })
            .await;
        self.settle().await;
        self.check(
            "locking returns to the unlock screen",
            ui.get_screen() == Screen::Unlock,
        );
        self.check(
            "locking brings the compact window back",
            self.window_is(window_mode::compact_size(&ui)).await,
        );
        if had {
            self.check(
                "locking clears the clipboard because it still held our text",
                cleared == Some(crate::clipboard::Cleared::Yes)
                    && clipboard_text().is_none_or(|t| t.is_empty()),
            );
        }
        self.check(
            "nothing of the entries is left in the window",
            self.app.rows().is_empty() && !ui.get_has_detail() && ui.get_side().row_count() == 0,
        );
        self.check(
            "the password field is empty again",
            ui.get_unlock_typed() == 0,
        );
        self.snap("18-unlock-after-lock").await;
        if self.plan.timings {
            let mut vault: Vec<f64> = self.list_times.borrow().iter().map(|t| ms(t.0)).collect();
            let mut apply: Vec<f64> = self.list_times.borrow().iter().map(|t| ms(t.1)).collect();
            vault.sort_by(|a, b| a.total_cmp(b));
            apply.sort_by(|a, b| a.total_cmp(b));
            if let (Some(v), Some(a)) = (vault.get(vault.len() / 2), apply.get(apply.len() / 2)) {
                eprintln!(
                    "timing: {} lists, median: vault {:.2} ms, applying in the window {:.2} ms (max {:.2} / {:.2})",
                    vault.len(),
                    v,
                    a,
                    vault[vault.len() - 1],
                    apply[apply.len() - 1]
                );
            }
            eprintln!("timing: rss {} KiB", rss_kib());
        }
        self.compact_window_checks().await;
    }

    /// The list of databases of the unlock screen: it is in view when the screen comes up, with the
    /// database the screen is for checked and highlighted; Tab brings the keys to it (the password
    /// field keeps the focus until then), Down, Up, End and Home move the highlight, and when the
    /// focus leaves it the highlight goes back to the current database; switching it off (the
    /// screen is busy) leaves it unusable.
    async fn databases_list(&self) {
        let ui = self.ui();
        let probe = ui.global::<SelectProbe>();
        let recents: Vec<_> = ui.get_recents().iter().collect();
        let rows = recents.len() as i32 + 2;
        let current = recents
            .iter()
            .position(|r| r.current)
            .map_or(-1, |i| i as i32);
        let separator = if recents.is_empty() { 0.0 } else { 9.0 };
        self.check(
            &format!(
                "the list of databases is in view when the screen comes up, with all its {rows} rows and no click (height {})",
                probe.get_list_height()
            ),
            (probe.get_box_height() - (rows as f32 * 30.0 + separator + 8.0)).abs() < 0.5
                && (probe.get_list_height() - (rows - 2) as f32 * 30.0).abs() < 0.5,
        );
        self.check(
            "the list's highlight is on the current database, which is checked",
            probe.get_highlight() == current && (recents.is_empty() || current >= 0),
        );
        self.check(
            "the password field has the focus, not the list",
            !probe.get_focused(),
        );
        self.check(
            "the list of databases fits in the window",
            self.databases_list_fits().await,
        );
        let reached = self.focus_databases().await;
        self.check("Tab reaches the list of databases", reached);
        self.press(Key::DownArrow);
        self.settle().await;
        self.check(
            "Down moves the highlight in the list",
            probe.get_highlight() == (current + 1).min(rows - 1),
        );
        self.press(Key::End);
        self.settle().await;
        self.check(
            "End goes to the last row of the list (Create a database)",
            probe.get_highlight() == rows - 1,
        );
        self.press(Key::UpArrow);
        self.settle().await;
        self.check(
            "Up goes to the row before it (Open another file…)",
            probe.get_highlight() == rows - 2,
        );
        self.snap("04-unlock-databases-keys").await;
        self.press(Key::Home);
        self.settle().await;
        self.check("Home goes to the first row", probe.get_highlight() == 0);
        self.focus_password().await;
        self.check(
            "when the focus leaves the list, its highlight goes back to the current database",
            !probe.get_focused() && probe.get_highlight() == current,
        );
        // Busy: neither the keys nor a click do anything.
        ui.set_busy(true);
        self.settle().await;
        let name = ui.get_file_name();
        if let Some(other) = recents.iter().position(|r| !r.current) {
            self.click_database_row(other as i32).await;
            self.check(
                "a busy screen takes no click on the list of databases",
                ui.get_file_name() == name,
            );
        }
        ui.set_busy(false);
        self.focus_password().await;
        // A click on the row of the database that is open changes nothing.
        if current >= 0 {
            self.click_database_row(current).await;
            self.check(
                "a click on the open database's row changes nothing",
                ui.get_file_name() == name && ui.get_screen() == Screen::Unlock,
            );
        }
    }

    /// Whether the unlock screen ends inside the window with the list of databases on it: the
    /// bottom of what comes after the list (the field, the buttons and the key file).
    async fn databases_list_fits(&self) -> bool {
        self.settle().await;
        let ui = self.ui();
        let probe = ui.global::<SelectProbe>();
        probe.get_below_bottom() <= self.window_size().1 as f32
    }

    /// The number of the first database other than the current one whose row is whole in view in
    /// the list of databases (a long list is scrolled).
    fn visible_other_database(&self) -> Option<i32> {
        let ui = self.ui();
        let probe = ui.global::<SelectProbe>();
        let shown_from = -probe.get_scroll();
        (0..ui.get_recents().row_count() as i32).find(|&i| {
            let top = i as f32 * 30.0;
            !ui.get_recents()
                .row_data(i as usize)
                .is_some_and(|r| r.current)
                && top >= shown_from - 0.5
                && top + 30.0 <= shown_from + probe.get_list_height() + 0.5
        })
    }

    /// A click, with the pointer, on a row of the list of databases (the rows' numbers are those of
    /// `recents`, then "Open another file…" and "Create a database").
    async fn click_database_row(&self, index: i32) {
        let ui = self.ui();
        let probe = ui.global::<SelectProbe>();
        // The scrolling rows move with the scroll; the actions stay under the scrolling part and
        // the line (9 points, with recents) after it.
        let recents = ui.get_recents().row_count() as i32;
        let y = if index < recents {
            probe.get_list_y() + 4.0 + probe.get_scroll() + index as f32 * 30.0
        } else {
            let separator = if recents > 0 { 9.0 } else { 0.0 };
            probe.get_list_y()
                + 4.0
                + probe.get_list_height()
                + separator
                + (index - recents) as f32 * 30.0
        };
        let position = slint::LogicalPosition::new(self.window_size().0 as f32 / 2.0, y + 15.0);
        let window = ui.window();
        window.dispatch_event(WindowEvent::PointerMoved { position });
        window.dispatch_event(WindowEvent::PointerPressed {
            position,
            button: slint::platform::PointerEventButton::Left,
        });
        window.dispatch_event(WindowEvent::PointerReleased {
            position,
            button: slint::platform::PointerEventButton::Left,
        });
        self.pointer_away().await;
    }

    /// A wheel or trackpad scroll over the list of databases (positive: up).
    async fn wheel(&self, delta_y: f32) {
        let ui = self.ui();
        let probe = ui.global::<SelectProbe>();
        let position = slint::LogicalPosition::new(
            self.window_size().0 as f32 / 2.0,
            probe.get_list_y() + 4.0 + 30.0,
        );
        let window = ui.window();
        window.dispatch_event(WindowEvent::PointerMoved { position });
        window.dispatch_event(WindowEvent::PointerScrolled {
            position,
            delta_x: 0.0,
            delta_y,
        });
        self.pointer_away().await;
    }

    /// The pointer leaves the window, so that no row shows as under it in the next snapshot.
    async fn pointer_away(&self) {
        self.ui()
            .window()
            .dispatch_event(WindowEvent::PointerExited);
        self.settle().await;
    }

    async fn unlock_now(&self) -> bool {
        if let Some(key_file) = &self.plan.key_file {
            self.app.set_key_file(key_file.clone());
        }
        self.ui()
            .invoke_unlock(self.plan.password.as_str().into(), false);
        self.observed(Duration::from_secs(60), |o| {
            matches!(o, Observed::Unlocked { .. }).then_some(())
        })
        .await
        .is_some()
    }

    /// Tab four times from the password field to the list of databases (the eye, the Unlock
    /// button, "Add key file", then round to the list, which is first on the screen). Whether the
    /// list has the keys.
    async fn focus_databases(&self) -> bool {
        for _ in 0..4 {
            self.press(Key::Tab);
        }
        self.settle().await;
        self.ui().global::<SelectProbe>().get_focused()
    }

    /// Put the cursor back in the password field (after the keys went to the list of databases).
    async fn focus_password(&self) {
        let ui = self.ui();
        ui.set_focus_password_ticket(ui.get_focus_password_ticket().wrapping_add(1));
        self.settle().await;
    }

    async fn lock_now(&self) {
        self.chord("l");
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Locked).then_some(())
            })
            .await;
        self.settle().await;
    }

    /// What the screens do when the window system does not give the size asked for (the
    /// switch is skipped, as a tiling window manager might), what the keyboard and the list of
    /// databases do on the unlock screen, and what typed text does when the database changes.
    /// Runs at the end, with the database locked.
    async fn compact_window_checks(self: &Rc<Self>) {
        let ui = self.ui();
        let compact = window_mode::compact_size(&ui);
        let main = window_mode::main_default_size(&ui);
        let wait = || sleep(Duration::from_millis(450));

        // The main screen, in a window that stays small.
        window_mode::skip_switch(&ui, true);
        let opened = self.unlock_now().await;
        self.check("unlocking works while the window refuses to grow", opened);
        self.check(
            "the main screen is held back while the window has the wrong size",
            ui.get_switching() && !ui.get_content_visible(),
        );
        wait().await;
        self.settle().await;
        self.check(
            "after the wait the main screen is drawn, at the size the window has",
            !ui.get_switching() && ui.get_content_visible() && self.window_is(compact).await,
        );
        self.snap("23-main-in-the-compact-window").await;
        window_mode::skip_switch(&ui, false);
        self.lock_now().await;
        self.check(
            "locking after that brings the compact window back",
            ui.get_screen() == Screen::Unlock && self.window_is(compact).await,
        );

        // A compact screen, in a window that stays big.
        let opened = self.unlock_now().await;
        self.settle().await;
        let grown = self.window_is(main).await;
        if !grown {
            eprintln!(
                "selftest: opened: {opened}, the window is {:?}, wanted {main:?}",
                self.window_size()
            );
        }
        self.check("unlocking again gives the main size", opened && grown);
        window_mode::skip_switch(&ui, true);
        self.chord("l");
        let _ = self
            .observed(Duration::from_secs(5), |o| {
                matches!(o, Observed::Locked).then_some(())
            })
            .await;
        self.check(
            "the unlock screen is held back while the window has the wrong size",
            ui.get_switching() && !ui.get_content_visible(),
        );
        wait().await;
        self.settle().await;
        self.check(
            "after the wait the unlock screen is drawn, at the size the window has",
            ui.get_screen() == Screen::Unlock
                && !ui.get_switching()
                && ui.get_content_visible()
                && self.window_is(main).await,
        );
        self.snap("23-unlock-in-the-main-window").await;
        window_mode::skip_switch(&ui, false);
        // Put things right again: open and lock with the real switches.
        let reopened = self.unlock_now().await;
        self.settle().await;
        eprintln!(
            "selftest: after the refused switches: unlocked {reopened}, screen main {}, size {:?}",
            ui.get_screen() == Screen::Main,
            self.window_size()
        );
        self.lock_now().await;
        eprintln!(
            "selftest: after locking again: screen unlock {}, size {:?}",
            ui.get_screen() == Screen::Unlock,
            self.window_size()
        );
        self.check(
            "the real switches work again after a refused one",
            ui.get_screen() == Screen::Unlock && self.window_is(compact).await,
        );

        // The unlock screen with more databases than fit.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let home = dirs::home_dir().unwrap_or_default();
        let others: Vec<_> = (1..=9)
            .map(|i| {
                (
                    home.join("Documents").join(format!("Archive {i}.kdbx")),
                    now - i * 86_400 * 3,
                )
            })
            .collect();
        self.app.seed_recents(&others);
        self.app.reopen_command_line();
        self.settle().await;
        let probe = ui.global::<SelectProbe>();
        let recents = ui.get_recents().row_count() as i32;
        let rows = recents + 2;
        let row = 30.0;
        // It is in view with no click, on the database the screen is for: the list is scrolled
        // just far enough to show that row, by whole rows (no row cut at the top or the bottom).
        let current = ui
            .get_recents()
            .iter()
            .position(|r| r.current)
            .map_or(0.0, |i| i as f32);
        let top = current * row;
        let shown_from = -probe.get_scroll();
        self.check(
            &format!(
                "the current database is among the ten recents kept ({recents} rows, current {current})"
            ),
            recents > 0 && ui.get_recents().iter().any(|r| r.current),
        );
        self.check(
            "the list of databases is in view with the current database's row in view (many databases)",
            probe.get_highlight() == current as i32
                && top >= shown_from - 0.5
                && top + row <= shown_from + probe.get_list_height() + 0.5,
        );
        self.check(
            &format!(
                "the first scroll lands on whole rows: none cut at the top or the bottom (scroll {}, window {})",
                probe.get_scroll(),
                probe.get_list_height()
            ),
            (probe.get_scroll() / row).fract().abs() < 0.01
                && (probe.get_list_height() / row).fract().abs() < 0.01,
        );
        self.snap("24-unlock-many-databases").await;
        // The list takes the rows the window has room for and scrolls inside its frame beyond
        // that; the screen still fits the window, with "Open another file…" and "Create a
        // database" under the scrolling rows.
        self.check(
            &format!(
                "the list of databases is shorter than all its rows: it scrolls (window {} of {} rows)",
                probe.get_list_height(),
                recents
            ),
            probe.get_list_height() < recents as f32 * row && probe.get_scroll() < 0.0,
        );
        self.check(
            "the list shows more than five whole rows in the compact window",
            probe.get_list_height() > 5.0 * row,
        );
        self.check(
            "the list of databases fits in the window (many databases)",
            self.databases_list_fits().await,
        );
        self.check(
            "the actions stay in view under the scrolling rows (many databases)",
            probe.get_list_y() + probe.get_box_height() <= self.window_size().1 as f32
                && probe.get_box_height() >= probe.get_list_height() + 2.0 * row + 9.0,
        );
        let reached = self.focus_databases().await;
        self.check(
            "Tab reaches the list of databases (many databases)",
            reached,
        );
        self.press(Key::End);
        self.settle().await;
        self.check(
            "End goes to Create a database, which is in view with the other action",
            probe.get_highlight() == rows - 1,
        );
        self.press(Key::UpArrow);
        self.press(Key::UpArrow);
        self.settle().await;
        sleep(Duration::from_millis(200)).await;
        let shown_from = -probe.get_scroll();
        self.check(
            &format!(
                "Up from Open another file… goes into the last database row, which scrolls into view (highlight {} of {rows}, scroll {}, focused {})",
                probe.get_highlight(),
                probe.get_scroll(),
                probe.get_focused()
            ),
            probe.get_highlight() == recents - 1
                && (recents as f32 * row - (shown_from + probe.get_list_height())).abs() < 0.5
                && (probe.get_scroll() / row).fract().abs() < 0.01,
        );
        self.snap("24-unlock-many-databases-end").await;
        self.press(Key::Home);
        self.settle().await;
        self.check(
            "Home scrolls back to the first row",
            probe.get_highlight() == 0 && probe.get_scroll() == 0.0,
        );
        // The wheel moves the list by whole rows, as far as its ends.
        self.wheel(-60.0).await;
        self.check(
            &format!(
                "a wheel scroll moves the list by whole rows (scroll {})",
                probe.get_scroll()
            ),
            probe.get_scroll() < 0.0 && (probe.get_scroll() / row).fract().abs() < 0.01,
        );
        self.wheel(60.0).await;
        self.check(
            "scrolling back stops at the first row",
            probe.get_scroll() == 0.0,
        );
        // A busy screen: the keys do nothing.
        ui.set_busy(true);
        self.settle().await;
        let before = probe.get_highlight();
        self.press(Key::DownArrow);
        self.press(Key::End);
        self.settle().await;
        self.check(
            "a busy screen takes no key in the list of databases",
            probe.get_highlight() == before,
        );
        ui.set_busy(false);
        self.settle().await;
        self.focus_password().await;

        // Typed text does not follow the screen to another database: choose one with the keys.
        self.app.reopen_command_line();
        self.settle().await;
        self.type_text("typed for the first");
        self.settle().await;
        self.check(
            "text is typed in the password field",
            ui.get_unlock_typed() == 19 && !ui.get_unlock_revealed(),
        );
        // The eye in the field is the next stop after the field.
        self.press(Key::Tab);
        key(ui.window(), " ");
        self.settle().await;
        self.check(
            "the eye is reached with Tab and pressed with Space",
            ui.get_unlock_revealed() && ui.get_unlock_typed() == 19,
        );
        self.snap("24-unlock-revealed").await;
        key(ui.window(), " ");
        self.settle().await;
        self.check(
            "pressed again, the eye hides the password again",
            !ui.get_unlock_revealed() && ui.get_unlock_typed() == 19,
        );
        key(ui.window(), " ");
        self.settle().await;
        self.check(
            "and shows it once more (the text is still there)",
            ui.get_unlock_revealed() && ui.get_unlock_typed() == 19,
        );
        // The shown password cannot be copied or cut (it is plain text then, and the clipboard
        // is not cleared by anything): Select All works, Copy and Cut do nothing, shown or not.
        if let Ok(mut board) = arboard::Clipboard::new() {
            let _ = board.set_text("before the copy");
        }
        self.focus_password().await;
        self.chord("a");
        self.chord("c");
        self.chord("x");
        self.settle().await;
        self.check(
            "shown, the master password is not copied or cut with the keys: the clipboard is as it was, the text is still all there",
            clipboard_text().as_deref() == Some("before the copy")
                && ui.get_unlock_typed() == 19
                && ui.get_unlock_revealed(),
        );
        // Hidden: the same (the input refuses itself).
        self.press(Key::Tab);
        key(ui.window(), " ");
        self.settle().await;
        self.focus_password().await;
        self.chord("a");
        self.chord("c");
        self.chord("x");
        self.settle().await;
        self.check(
            "hidden, the master password is not copied or cut either",
            clipboard_text().as_deref() == Some("before the copy")
                && ui.get_unlock_typed() == 19
                && !ui.get_unlock_revealed(),
        );
        // The person leaves while it is shown: the application stops being the active one, the
        // display sleeps, the user is switched, the screen is locked; each takes it off the screen.
        // (The system's own notices are posted, to this process only, on names of the self-test's
        // own where they are distributed ones; the text stays in the field.)
        system_events::watch_with(UNLOCK_NAMES, crate::app::system_notice);
        system_events::watch_resign(crate::app::resigned_active);
        for what in [
            "the application stops being the active one",
            "the display sleeps",
            "the user is switched",
            "the screen is locked",
        ] {
            self.press(Key::Tab);
            key(ui.window(), " ");
            self.settle().await;
            let shown = ui.get_unlock_revealed();
            match what {
                "the application stops being the active one" => {
                    system_events::post_for_test(system_events::Posted::AppResigned, UNLOCK_NAMES);
                }
                "the display sleeps" => {
                    system_events::post_for_test(system_events::Posted::ScreensSlept, UNLOCK_NAMES);
                }
                "the user is switched" => {
                    system_events::post_for_test(
                        system_events::Posted::SessionResigned,
                        UNLOCK_NAMES,
                    );
                }
                _ => {
                    system_events::post_for_test(system_events::Posted::ScreenLocked, UNLOCK_NAMES)
                }
            }
            let hidden = self
                .until(Duration::from_secs(5), || !ui.get_unlock_revealed())
                .await;
            self.check(
                &format!("shown, and then {what}: hidden again, the text is still there"),
                shown && hidden && ui.get_unlock_typed() == 19,
            );
            self.focus_password().await;
        }
        self.press(Key::Tab);
        key(ui.window(), " ");
        self.settle().await;
        self.check(
            "shown once more for the switch of database below",
            ui.get_unlock_revealed() && ui.get_unlock_typed() == 19,
        );
        // One click on another database's row switches to it: the field is emptied and hidden
        // again, and the cursor is in it (typing goes there).
        let name = ui.get_file_name();
        let other = self.visible_other_database();
        self.check("the list shows another database to click", other.is_some());
        self.click_database_row(other.unwrap_or(0)).await;
        self.check(
            "one click on another database in the list switches to it, empties the field and hides it again",
            ui.get_file_name() != name && ui.get_unlock_typed() == 0 && !ui.get_unlock_revealed(),
        );
        self.type_text("ab");
        self.settle().await;
        self.check(
            "the cursor is in the password field after the switch",
            ui.get_unlock_typed() == 2 && !probe.get_focused(),
        );
        // The same with the keys: Tab to the list, Down to a row, Return.
        let name = ui.get_file_name();
        let other = ui
            .get_recents()
            .iter()
            .position(|r| !r.current)
            .map_or(0, |i| i as i32);
        let reached = self.focus_databases().await;
        self.check("Tab reaches the list of databases for the switch", reached);
        self.press(Key::Home);
        for _ in 0..other {
            self.press(Key::DownArrow);
        }
        self.press(Key::Return);
        self.settle().await;
        self.check(
            "choosing another database in the list with the keys switches to it and empties the field",
            ui.get_file_name() != name && ui.get_unlock_typed() == 0 && !probe.get_focused(),
        );
        self.type_text("c");
        self.settle().await;
        self.check(
            "the cursor is in the password field after the switch with the keys",
            ui.get_unlock_typed() == 1,
        );
        self.app.reopen_command_line();
        self.settle().await;
    }
}

/// The names the unlock part of the self-test posts the distributed notices on (not the system's:
/// posting those would tell every other program that the screen was locked).
const UNLOCK_NAMES: system_events::Names = system_events::Names {
    screen_locked: "keedex.selftest.unlock.screenIsLocked",
    screensaver_started: "keedex.selftest.unlock.screensaver.didstart",
};

/// More time to wait for something that must happen, when the machine is busy (see [`crowd`]).
/// The waits for an event are upper bounds that end when it comes, so this slows nothing down on a
/// quiet machine and changes no check: a check on how long something took is made on the time
/// it took.
fn slack() -> Duration {
    static SLACK: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *SLACK.get_or_init(|| {
        if crowd().is_some() {
            Duration::from_secs(30)
        } else {
            Duration::ZERO
        }
    })
}

/// What else on this machine can disturb a window self-test, which shares the one clipboard, the
/// display and the processors with everything else: a busy machine (the waits are timed) and
/// other windows of this program (they copy passwords too). `None` when nothing is seen.
fn crowd() -> Option<String> {
    #[cfg(unix)]
    {
        let mut parts = Vec::new();
        let mut load = [0f64; 3];
        // SAFETY: fills the three numbers it is given.
        let got = unsafe { libc::getloadavg(load.as_mut_ptr(), 3) };
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        if got >= 1 && load[0] > cores as f64 {
            parts.push(format!(
                "the machine is busy: load average {:.1} on {cores} cores",
                load[0]
            ));
        }
        let own = std::process::id().to_string();
        let others: Vec<String> = std::process::Command::new("pgrep")
            .args(["-x", "keedex-desktop"])
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .split_whitespace()
                    .filter(|pid| *pid != own)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if !others.is_empty() {
            parts.push(format!(
                "another keedex-desktop is running (pid {})",
                others.join(", ")
            ));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn clipboard_text() -> Option<String> {
    arboard::Clipboard::new().ok()?.get_text().ok()
}

fn rss_kib() -> String {
    std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

/// Write what the window shows to `<dir>/<name>.bmp`.
fn snapshot(ui: &MainWindow, dir: &std::path::Path, name: &str) {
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
    let _ = std::fs::create_dir_all(dir);
    let path = dir.join(format!("{name}.bmp"));
    if let Err(error) = std::fs::write(&path, bmp) {
        eprintln!("selftest: cannot write {}: {error}", path.display());
    }
}

/// Let a folder be written, or not (a read-only folder is how a copy is made impossible).
#[cfg(unix)]
fn set_writable(dir: &std::path::Path, writable: bool) {
    use std::os::unix::fs::PermissionsExt;
    let mode = if writable { 0o700 } else { 0o500 };
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode));
}

/// The same with an entry in the folder's ACL (see `read_only` in the tests of `worker.rs`).
#[cfg(windows)]
fn set_writable(dir: &std::path::Path, writable: bool) {
    let change = if writable {
        ["/remove:d", "*S-1-1-0"]
    } else {
        ["/deny", "*S-1-1-0:(WD,AD)"]
    };
    let _ = std::process::Command::new("icacls")
        .arg(dir)
        .args(change)
        .output();
}
