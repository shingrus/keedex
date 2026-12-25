use std::io::{Read, Write};
use std::process::ExitCode;

use keedex_browser_host::{ExitKind, is_extension_origin, launch, run, transport};

/// Standard input and output without the standard library's buffers, which would keep copies of
/// keys and passwords that nothing zeroes.
#[cfg(unix)]
fn streams() -> Option<(impl Read + Send + 'static, impl Write)> {
    use std::fs::File;
    use std::os::fd::AsFd;

    let input = std::io::stdin().as_fd().try_clone_to_owned().ok()?;
    let output = std::io::stdout().as_fd().try_clone_to_owned().ok()?;
    Some((File::from(input), File::from(output)))
}

#[cfg(not(unix))]
fn streams() -> Option<(impl Read + Send + 'static, impl Write)> {
    Some((std::io::stdin(), std::io::stdout()))
}

fn main() -> ExitCode {
    // Not even an unexpected panic may write anything.
    std::panic::set_hook(Box::new(|_| {}));

    // Chrome passes the extension's origin first; anything after it is ignored.
    let origin = std::env::args_os()
        .nth(1)
        .and_then(|argument| argument.into_string().ok())
        .filter(|argument| is_extension_origin(argument));
    let (Some(origin), Some((input, output))) = (origin, streams()) else {
        return ExitCode::FAILURE;
    };
    match run(
        input,
        output,
        transport::connect_app,
        launch::launch_app,
        &origin,
    ) {
        ExitKind::Clean => ExitCode::SUCCESS,
        ExitKind::BadInput | ExitKind::BadResponse | ExitKind::OutputFailed => ExitCode::FAILURE,
    }
}
