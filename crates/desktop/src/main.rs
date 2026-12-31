//! Keedex desktop: a Slint shell over the vault.
//!
//! `keedex-desktop [database.kdbx]` opens the window: the unlock screen (for the file on the
//! command line, or the one opened last), and the first-run screen only when there is neither.
//! See the module docs of `worker` for how the vault is owned, `shutdown` for the ways out, and
//! `selftest` (a build with the `selftest` feature only) for the scripted test mode.

// No console window behind the app on Windows. A debug build keeps it, for its messages.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod autolock;
mod bookmark;
#[cfg(unix)]
mod browser;
mod clipboard;
#[cfg(unix)]
mod foreground;
mod form;
mod keyboard;
#[cfg(target_os = "macos")]
mod no_blur;
mod panel;
mod panes;
mod present;
mod recent;
mod rows;
#[cfg(feature = "selftest")]
mod selftest;
mod settings;
mod shutdown;
mod system_events;
mod window_mode;
mod worker;

use std::process::ExitCode;
use std::time::Instant;

use slint::ComponentHandle;

slint::include_modules!();

fn main() -> ExitCode {
    // Whatever the way out (window closed, Cmd+Q, a quit signal), our text comes off the
    // clipboard: see `shutdown`.
    shutdown::install_signal_handlers();
    if let Err(error) = select_backend() {
        eprintln!("cannot start the window system: {error}");
        return ExitCode::FAILURE;
    }
    let started = Instant::now();
    let ui = match MainWindow::new() {
        Ok(ui) => ui,
        Err(error) => {
            eprintln!("cannot open the window: {error}");
            return ExitCode::FAILURE;
        }
    };
    // The letter spacing of the texts is left off for the scripts it would break.
    ui.global::<Theme>()
        .on_no_tracking(|text| rows::no_tracking(text.as_str()));
    let path = std::env::args_os().nth(1).map(Into::into);
    // Read first: a self-test insists on a scratch settings folder before anything is written.
    #[cfg(feature = "selftest")]
    let selftest = selftest::Plan::from_env();
    let app = app::App::install(&ui, path);
    window_events::install(&ui);
    // A self-test watches by itself, on names of its own (see `selftest`).
    #[cfg(feature = "selftest")]
    let watch_the_system = selftest.is_none();
    #[cfg(not(feature = "selftest"))]
    let watch_the_system = true;
    if watch_the_system {
        watch_system();
    }

    #[cfg(feature = "selftest")]
    let counts_frames = selftest.is_some() || std::env::var_os("KEEDEX_DESKTOP_TIMINGS").is_some();
    #[cfg(all(windows, not(feature = "selftest")))]
    let counts_frames = false;
    // The frames that end a cloak of the window (Windows only, see `window_mode`). A window takes
    // one notifier: the self-test's, where there is one, tells the app too. A renderer without
    // notifiers leaves it to the time limit of the cloak.
    #[cfg(windows)]
    if !counts_frames {
        let _ = ui.window().set_rendering_notifier(|state, _| {
            if matches!(state, slint::RenderingState::AfterRendering)
                && let Some(app) = app::current()
            {
                app.frame_drawn();
            }
        });
    }

    #[cfg(feature = "selftest")]
    let outcome = {
        if counts_frames {
            selftest::report_first_frame(&ui, started);
        }
        selftest.map(|plan| selftest::start(&ui, &app, plan, started))
    };
    #[cfg(not(feature = "selftest"))]
    let _ = started;

    let result = ui.run();
    // The window is closed: take our text off the clipboard and drop the vault before leaving.
    if !app.quit() {
        eprintln!("the worker did not finish in time");
    }
    if let Err(error) = result {
        eprintln!("the window failed: {error}");
        return ExitCode::FAILURE;
    }
    #[cfg(feature = "selftest")]
    if let Some(outcome) = outcome
        && !outcome.passed()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// A backend selector with what every selection of ours carries: the shutdown hook.
fn selector() -> slint::BackendSelector {
    slint::BackendSelector::new().with_winit_custom_application_handler(shutdown::Exiting)
}

/// Chooses the renderer (and the winit hooks) before the first window exists.
///
/// On macOS that is Skia on OpenGL: Skia draws the system font through CoreText, as the mockups
/// (a browser) do, while femtovg's own rasteriser draws the same font thinner and paler. If Skia
/// cannot start, the default selection (femtovg) is made instead. An explicit `SLINT_BACKEND` in
/// the environment does not win here: a renderer named in code is not overridden by it.
fn select_backend() -> Result<(), slint::PlatformError> {
    #[cfg(target_os = "macos")]
    match selector().renderer_name("skia-opengl".into()).select() {
        Ok(()) => return Ok(()),
        Err(error) => eprintln!("Skia is not available ({error}); using the default renderer"),
    }
    selector().select()?;
    Ok(())
}

/// Lock when the computer goes to sleep or the screen is locked (see `system_events`).
fn watch_system() {
    // The notices come on the main thread, where the app is used: a sleep is answered once the
    // vault is gone (see `App::system_notice`).
    system_events::watch(app::system_notice);
    // Another program coming forward takes a shown master password off the screen.
    system_events::watch_resign(app::resigned_active);
    // The keyboard layout and Caps Lock, for the master password fields (see `keyboard`).
    keyboard::watch(app::keyboard_notice);
}

/// What the window system tells the window, taken from the winit window through Slint's
/// (unstable) accessor: files dragged from the file manager onto the window (Slint's own drag and
/// drop only moves data between Slint elements), and the person's activity for the automatic
/// lock's idle clock.
mod window_events {
    use slint::ComponentHandle;
    use slint::winit_030::{
        EventResult, WinitWindowAccessor,
        winit::event::{Ime, MouseScrollDelta, WindowEvent},
    };

    /// Whether the person did this: pressed a key (a modifier alone is no news: winit sends it when
    /// the window loses the focus too), pressed a mouse button or touched the window, scrolled, or
    /// typed with an input method. The pointer moving or hovering over the window does not count,
    /// focused or not, on any platform: a mouse that rests or passes over the window must not keep
    /// the database open. Nor does the pressure on a trackpad, which changes under a resting hand
    /// (a click arrives as a mouse button). A scroll by nothing does not count either: macOS sends
    /// a wheel event with a zero delta when two fingers are only laid on the trackpad and lifted
    /// (winit forwards the `MayBegin` and `Cancelled` phases). Nor does an empty composition text,
    /// which winit sends when a composition is cleared, with no key pressed.
    pub(crate) fn is_activity(event: &WindowEvent) -> bool {
        match event {
            // A key that the window system made up (a key held down when the window got the
            // focus) is not a person at work.
            WindowEvent::KeyboardInput { is_synthetic, .. } => counts_as_key(*is_synthetic),
            // Typing with an input method is (what is being composed, or what it commits); the
            // input method being switched on or off is not (it happens when the focus moves).
            WindowEvent::Ime(ime) => match ime {
                Ime::Preedit(text, _) => !text.is_empty(),
                Ime::Commit(_) => true,
                Ime::Enabled | Ime::Disabled => false,
            },
            WindowEvent::MouseWheel { delta, .. } => match delta {
                MouseScrollDelta::LineDelta(x, y) => *x != 0.0 || *y != 0.0,
                MouseScrollDelta::PixelDelta(by) => by.x != 0.0 || by.y != 0.0,
            },
            _ => matches!(
                event,
                WindowEvent::MouseInput { .. } | WindowEvent::Touch(_)
            ),
        }
    }

    /// Whether a key event is a key that a person pressed.
    pub(crate) fn counts_as_key(is_synthetic: bool) -> bool {
        !is_synthetic
    }

    pub fn install(ui: &crate::MainWindow) {
        ui.window().on_winit_window_event(|_, event| {
            if let Some(app) = crate::app::current() {
                if is_activity(event) {
                    app.activity();
                }
                match event {
                    WindowEvent::Focused(focused) => {
                        // (Before Slint sees the event and takes the focus off its field.)
                        app.set_window_active(*focused);
                        // The system's settings are changed in another window: coming back.
                        if *focused {
                            app.restore_native_theme();
                        }
                    }
                    WindowEvent::ThemeChanged(theme) => app.system_theme_changed(*theme),
                    // The window is hidden (minimised, or covered by the system): what is shown
                    // of the master password goes.
                    WindowEvent::Occluded(true) => app.hide_unlock_reveal(),
                    WindowEvent::HoveredFile(path) => app.hovered(path),
                    WindowEvent::HoveredFileCancelled => app.set_drag_over(false),
                    WindowEvent::DroppedFile(path) => {
                        app.set_drag_over(false);
                        app.dropped(path.clone());
                    }
                    _ => {}
                }
            }
            EventResult::Propagate
        });
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use slint::winit_030::winit::dpi::PhysicalPosition;
        use slint::winit_030::winit::event::{
            DeviceId, ElementState, MouseButton, Touch, TouchPhase,
        };
        use slint::winit_030::winit::keyboard::ModifiersState;

        #[test]
        fn what_the_person_does_counts_and_what_the_system_does_does_not() {
            let device = DeviceId::dummy();
            // The pointer moving, or the hand resting on the trackpad, is not the person doing
            // something.
            assert!(!is_activity(&WindowEvent::CursorMoved {
                device_id: device,
                position: PhysicalPosition::new(1.0, 2.0),
            }));
            assert!(!is_activity(&WindowEvent::TouchpadPressure {
                device_id: device,
                pressure: 0.5,
                stage: 1,
            }));
            assert!(is_activity(&WindowEvent::MouseInput {
                device_id: device,
                state: ElementState::Pressed,
                button: MouseButton::Left
            }));
            assert!(is_activity(&WindowEvent::MouseInput {
                device_id: device,
                state: ElementState::Released,
                button: MouseButton::Left
            }));
            let wheel = |delta| WindowEvent::MouseWheel {
                device_id: device,
                delta,
                phase: TouchPhase::Moved,
            };
            assert!(is_activity(&wheel(MouseScrollDelta::LineDelta(0.0, 1.0))));
            assert!(is_activity(&wheel(MouseScrollDelta::LineDelta(-1.0, 0.0))));
            assert!(is_activity(&wheel(MouseScrollDelta::PixelDelta(
                PhysicalPosition::new(0.0, -3.0)
            ))));
            assert!(is_activity(&wheel(MouseScrollDelta::PixelDelta(
                PhysicalPosition::new(2.0, 0.0)
            ))));
            // Two fingers laid on the trackpad and lifted scroll by nothing.
            assert!(!is_activity(&wheel(MouseScrollDelta::LineDelta(0.0, 0.0))));
            assert!(!is_activity(&wheel(MouseScrollDelta::PixelDelta(
                PhysicalPosition::new(0.0, 0.0)
            ))));
            assert!(is_activity(&WindowEvent::Touch(Touch {
                device_id: device,
                phase: TouchPhase::Started,
                location: PhysicalPosition::new(1.0, 2.0),
                force: None,
                id: 0,
            })));
            // A key that changes the modifiers arrives as a key too; the modifiers alone are
            // also sent when the window loses the focus, which nobody did.
            assert!(!is_activity(&WindowEvent::ModifiersChanged(
                ModifiersState::SHIFT.into()
            )));
            assert!(!is_activity(&WindowEvent::ModifiersChanged(
                ModifiersState::empty().into()
            )));
            // The input method being switched on or off is the focus moving; text composed or
            // committed is typing. A synthetic key is the window system's, not a person's.
            assert!(!is_activity(&WindowEvent::Ime(Ime::Enabled)));
            assert!(!is_activity(&WindowEvent::Ime(Ime::Disabled)));
            assert!(is_activity(&WindowEvent::Ime(Ime::Commit("a".into()))));
            assert!(is_activity(&WindowEvent::Ime(Ime::Preedit(
                "a".into(),
                None
            ))));
            assert!(!is_activity(&WindowEvent::Ime(Ime::Preedit(
                String::new(),
                None
            ))));
            assert!(counts_as_key(false));
            assert!(!counts_as_key(true));
            for not in [
                WindowEvent::Focused(true),
                WindowEvent::Focused(false),
                WindowEvent::CursorEntered { device_id: device },
                WindowEvent::CursorLeft { device_id: device },
                WindowEvent::Occluded(true),
                WindowEvent::RedrawRequested,
                WindowEvent::Moved(PhysicalPosition::new(3, 4)),
                WindowEvent::HoveredFileCancelled,
            ] {
                assert!(!is_activity(&not), "{not:?}");
            }
        }
    }
}
