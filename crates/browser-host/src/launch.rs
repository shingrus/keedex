//! Starting the app. The command is made of constants only: nothing from the arguments, the
//! environment or a message is part of it, there is no shell, and the child gets no standard
//! streams, so nothing of it can reach the native-messaging output. macOS only for now.

use keedex_browser_proto::APP_BUNDLE_ID;

/// The one command this helper ever runs.
pub fn open_command() -> (&'static str, [&'static str; 2]) {
    ("/usr/bin/open", ["-b", APP_BUNDLE_ID])
}

/// Asks the system to start the app (or bring it forward). Waits for `open`, not for the app.
/// `false` if it could not be started.
#[cfg(target_os = "macos")]
pub fn launch_app() -> bool {
    use std::process::{Command, Stdio};

    let (program, arguments) = open_command();
    Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Not supported on this system yet.
#[cfg(not(target_os = "macos"))]
pub fn launch_app() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_app_is_opened_by_its_bundle_id_and_nothing_else() {
        assert_eq!(
            open_command(),
            ("/usr/bin/open", ["-b", "app.keedex.desktop"])
        );
    }
}
