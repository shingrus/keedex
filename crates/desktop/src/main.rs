//! Keedex desktop: a Slint shell over the vault.
//!
//! `keedex-desktop [database.kdbx]` opens the window, with the path filled in. See the module
//! docs of `worker` for how the vault is owned, and `selftest` for the hidden test mode.

mod app;
mod rows;
mod selftest;
mod worker;

use std::process::ExitCode;
use std::time::Instant;

use slint::ComponentHandle;

slint::include_modules!();

fn main() -> ExitCode {
    let started = Instant::now();
    let ui = match MainWindow::new() {
        Ok(ui) => ui,
        Err(error) => {
            eprintln!("cannot open the window: {error}");
            return ExitCode::FAILURE;
        }
    };
    let path = std::env::args_os().nth(1).map(Into::into);
    let app = app::App::install(&ui, path);

    let selftest = selftest::Plan::from_env();
    if selftest.is_some() || std::env::var_os("KEEDEX_DESKTOP_TIMINGS").is_some() {
        selftest::report_first_frame(&ui, started);
    }
    let outcome = selftest.map(|plan| selftest::start(&ui, &app, plan, started));

    if let Err(error) = ui.run() {
        eprintln!("the window failed: {error}");
        return ExitCode::FAILURE;
    }
    match outcome {
        Some(outcome) if !outcome.passed() => ExitCode::FAILURE,
        _ => ExitCode::SUCCESS,
    }
}
