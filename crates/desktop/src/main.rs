//! Keedex desktop: a Slint shell over the vault.
//!
//! `keedex-desktop [database.kdbx]` opens the window: the first-run screen when no database is
//! known, the unlock screen otherwise (for the file on the command line, or the one opened last).
//! See the module docs of `worker` for how the vault is owned, `shutdown` for the ways out, and
//! `selftest` (a build with the `selftest` feature only) for the scripted test mode.

mod app;
mod clipboard;
mod form;
mod panel;
mod present;
mod recent;
mod rows;
#[cfg(feature = "selftest")]
mod selftest;
mod shutdown;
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
    #[cfg(feature = "winit-hooks")]
    drop_files::install(&ui);

    #[cfg(feature = "selftest")]
    let outcome = {
        if selftest.is_some() || std::env::var_os("KEEDEX_DESKTOP_TIMINGS").is_some() {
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

/// A backend selector with what every selection of ours carries: the shutdown hook, where the
/// build has the winit hooks.
#[cfg(any(feature = "winit-hooks", target_os = "macos"))]
fn selector() -> slint::BackendSelector {
    let selector = slint::BackendSelector::new();
    #[cfg(feature = "winit-hooks")]
    let selector = selector.with_winit_custom_application_handler(shutdown::Exiting);
    selector
}

/// Chooses the renderer (and the winit hooks) before the first window exists.
///
/// On macOS that is Skia on OpenGL: Skia draws the system font through CoreText, as the mockups
/// (a browser) do, while femtovg's own rasteriser draws the same font thinner and paler. If Skia
/// cannot start, the default selection (femtovg) is made instead. An explicit `SLINT_BACKEND` in
/// the environment does not win here: a renderer named in code is not overridden by it.
#[cfg(any(feature = "winit-hooks", target_os = "macos"))]
fn select_backend() -> Result<(), slint::PlatformError> {
    #[cfg(target_os = "macos")]
    match selector().renderer_name("skia-opengl".into()).select() {
        Ok(()) => return Ok(()),
        Err(error) => eprintln!("Skia is not available ({error}); using the default renderer"),
    }
    // Without the hooks the platform is chosen when the first window is made.
    #[cfg(feature = "winit-hooks")]
    selector().select()?;
    Ok(())
}

#[cfg(not(any(feature = "winit-hooks", target_os = "macos")))]
fn select_backend() -> Result<(), slint::PlatformError> {
    Ok(())
}

/// Files dragged from the file manager onto the window. Slint's own drag and drop only moves data
/// between Slint elements, so the window system's events are taken from the winit window through
/// Slint's (unstable) accessor.
#[cfg(feature = "winit-hooks")]
mod drop_files {
    use slint::ComponentHandle;
    use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};

    pub fn install(ui: &crate::MainWindow) {
        ui.window().on_winit_window_event(|_, event| {
            if let Some(app) = crate::app::current() {
                match event {
                    WindowEvent::HoveredFile(_) => app.set_drag_over(true),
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
}
