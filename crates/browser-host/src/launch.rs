//! Starting the app: the one this helper is part of. The command is made of the helper's own
//! path or a constant: nothing from the arguments, the environment or a message is part of it,
//! there is no shell, and the child gets no standard streams, so nothing of it can reach the
//! native-messaging output. macOS only for now.

use std::ffi::OsString;
use std::path::Path;

use keedex_browser_proto::APP_BUNDLE_ID;

#[cfg(any(target_os = "macos", test))]
const PROGRAM: &str = "/usr/bin/open";

/// The arguments of `open` for the helper at `helper` (its canonical path): the bundle it lies
/// in (`<X>.app/Contents/MacOS/keedex-browser-host`, an absolute path, so never read as an
/// option), else the app's bundle id (a debug build).
pub fn open_arguments(helper: Option<&Path>) -> Vec<OsString> {
    let bundle = helper.and_then(|helper| {
        let macos = helper.parent()?;
        let contents = macos.parent()?;
        let bundle = contents.parent()?;
        let ours = helper.file_name()? == "keedex-browser-host"
            && macos.file_name()? == "MacOS"
            && contents.file_name()? == "Contents"
            && bundle.extension()? == "app"
            && bundle.is_absolute();
        ours.then_some(bundle)
    });
    match bundle {
        Some(bundle) => vec![bundle.into()],
        None => vec!["-b".into(), APP_BUNDLE_ID.into()],
    }
}

/// Asks the system to start the app (or bring it forward). Waits for `open`, not for the app.
/// `false` if it could not be started.
#[cfg(target_os = "macos")]
pub fn launch_app() -> bool {
    use std::process::{Command, Stdio};

    let helper = std::env::current_exe()
        .and_then(|path| path.canonicalize())
        .ok();
    Command::new(PROGRAM)
        .args(open_arguments(helper.as_deref()))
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

    fn arguments(helper: &str) -> Vec<OsString> {
        open_arguments(Some(Path::new(helper)))
    }

    #[test]
    fn a_helper_in_a_bundle_opens_that_bundle_as_one_argument() {
        assert_eq!(PROGRAM, "/usr/bin/open");
        for bundle in [
            "/Applications/Keedex.app",
            "/Users/a b/My Apps/Keedex 2.app",
            "/tmp/-n \"$(x)\";'.app",
        ] {
            assert_eq!(
                arguments(&format!("{bundle}/Contents/MacOS/keedex-browser-host")),
                [OsString::from(bundle)]
            );
        }
    }

    #[test]
    fn anything_else_opens_the_app_by_its_bundle_id() {
        let by_id = ["-b", "app.keedex.desktop"].map(OsString::from);
        assert_eq!(open_arguments(None), by_id);
        for helper in [
            "/work/target/debug/keedex-browser-host",
            "/a/Keedex.app/Contents/Resources/keedex-browser-host",
            "/a/Keedex/Contents/MacOS/keedex-browser-host",
            "/a/Keedex.app/Contents/MacOS/another",
            "Keedex.app/Contents/MacOS/keedex-browser-host",
        ] {
            assert_eq!(arguments(helper), by_id, "{helper}");
        }
    }
}
