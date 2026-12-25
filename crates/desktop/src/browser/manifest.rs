//! The native messaging host manifests: the file that tells a browser which program it may
//! start for which extension. One is written for every known browser whose profile folder is
//! there, at `<profile folder>/NativeMessagingHosts/app.keedex.browser.json`; nothing else of a
//! browser's folders is created or touched, and switching the integration off deletes that file
//! only. Windows keeps this in the registry and is not supported yet.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use keedex_browser_proto::{EXTENSION_ORIGIN, HOST_NAME};

const HOSTS_DIR: &str = "NativeMessagingHosts";
const HELPER_NAME: &str = "keedex-browser-host";

/// A browser that may be installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserDir {
    pub name: &'static str,
    /// Its profile folder.
    pub root: PathBuf,
}

/// The browsers that are known on this system, with their folders under `app_support`
/// (`~/Library/Application Support` on macOS; none elsewhere, yet).
pub fn known_browsers(app_support: &Path) -> Vec<BrowserDir> {
    known(app_support)
}

#[cfg(target_os = "macos")]
fn known(app_support: &Path) -> Vec<BrowserDir> {
    [
        ("Google Chrome", "Google/Chrome"),
        ("Chromium", "Chromium"),
        ("Brave", "BraveSoftware/Brave-Browser"),
        ("Microsoft Edge", "Microsoft Edge"),
        ("Vivaldi", "Vivaldi"),
    ]
    .into_iter()
    .map(|(name, folder)| BrowserDir {
        name,
        root: app_support.join(folder),
    })
    .collect()
}

#[cfg(not(target_os = "macos"))]
fn known(_app_support: &Path) -> Vec<BrowserDir> {
    Vec::new()
}

/// The manifest that lets the one extension start the helper.
pub fn manifest_json(helper_path: &Path) -> String {
    serde_json::json!({
        "name": HOST_NAME,
        "description": "Keedex browser integration",
        "path": helper_path.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": [EXTENSION_ORIGIN],
    })
    .to_string()
}

/// The helper program beside this one, if it is there.
pub fn helper_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?.canonicalize().ok()?;
    let helper = exe
        .parent()?
        .join(format!("{HELPER_NAME}{}", std::env::consts::EXE_SUFFIX));
    helper.is_file().then_some(helper)
}

/// Whether a program at `path` is somewhere that does not last: a mounted disk image, or the
/// read-only copy that macOS makes of an app started from where it was downloaded to. A manifest
/// that named it would soon name nothing.
pub fn is_temporary(path: &Path) -> bool {
    path.starts_with("/Volumes/")
        || path
            .components()
            .any(|part| part.as_os_str() == "AppTranslocation")
}

fn manifest_path(browser: &BrowserDir) -> PathBuf {
    browser
        .root
        .join(HOSTS_DIR)
        .join(format!("{HOST_NAME}.json"))
}

/// Write the manifest for every browser that is there, with what became of each.
pub fn install(browsers: &[BrowserDir], helper: &Path) -> Vec<(&'static str, io::Result<()>)> {
    browsers
        .iter()
        .filter(|browser| browser.root.is_dir())
        .map(|browser| (browser.name, write(browser, helper)))
        .collect()
}

fn write(browser: &BrowserDir, helper: &Path) -> io::Result<()> {
    // A path that is not text would be written wrong.
    if helper.to_str().is_none() || !helper.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let folder = browser.root.join(HOSTS_DIR);
    match std::fs::create_dir(&folder) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let target = manifest_path(browser);
    let (temp, mut file) = crate::recent::create_temp(&folder, &format!("{HOST_NAME}.json"))?;
    let written = file
        .write_all(manifest_json(helper).as_bytes())
        .and_then(|()| readable_by_all(&file))
        .and_then(|()| file.sync_all());
    drop(file);
    written
        .and_then(|()| std::fs::rename(&temp, &target))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&temp);
        })
}

#[cfg(unix)]
fn readable_by_all(file: &std::fs::File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(0o644))
}

#[cfg(not(unix))]
fn readable_by_all(_file: &std::fs::File) -> io::Result<()> {
    Ok(())
}

/// Delete the manifest of every browser that has one; the folders stay. What could not be
/// deleted is returned.
pub fn remove(browsers: &[BrowserDir]) -> Vec<&'static str> {
    browsers
        .iter()
        .filter(|browser| {
            std::fs::remove_file(manifest_path(browser)).is_err_and(|e| {
                !matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                )
            })
        })
        .map(|browser| browser.name)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::scratch::Scratch;

    fn browser(dir: &Path, name: &'static str) -> BrowserDir {
        BrowserDir {
            name,
            root: dir.join(name),
        }
    }

    #[test]
    fn the_manifest_names_the_helper_and_the_one_extension() {
        let path = "/Apps/My \"Keedex\" \\ 2/keedex-browser-host";
        let value: serde_json::Value =
            serde_json::from_str(&manifest_json(Path::new(path))).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "name": "app.keedex.browser",
                "description": "Keedex browser integration",
                "path": path,
                "type": "stdio",
                "allowed_origins": ["chrome-extension://oiokonpeaacicididojjmcliiicbjegn/"],
            })
        );
    }

    #[test]
    fn manifests_are_written_only_for_browsers_that_are_there_and_only_ours_is_removed() {
        let dir = Scratch::new("m");
        let there = browser(&dir, "there");
        let absent = browser(&dir, "absent");
        let file = browser(&dir, "file");
        std::fs::create_dir_all(&there.root).unwrap();
        std::fs::write(&file.root, "x").unwrap();
        let browsers = [there.clone(), absent.clone(), file];

        let done = install(&browsers, Path::new("/old/helper"));
        assert_eq!(done.len(), 1);
        assert!(done[0].0 == "there" && done[0].1.is_ok());
        assert!(!absent.root.exists(), "no browser folder is made");

        install(&browsers, Path::new("/new/helper"));
        let written = std::fs::read_to_string(manifest_path(&there)).unwrap();
        assert_eq!(written, manifest_json(Path::new("/new/helper")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(manifest_path(&there)).unwrap();
            assert_eq!(mode.permissions().mode() & 0o777, 0o644);
        }
        let folder = there.root.join(HOSTS_DIR);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);

        let other = folder.join("other.json");
        std::fs::write(&other, "{}").unwrap();
        assert!(remove(&browsers).is_empty());
        assert!(!manifest_path(&there).exists());
        assert!(other.exists() && folder.is_dir());
        assert!(remove(&browsers).is_empty(), "nothing left to remove");
    }

    #[test]
    fn a_disk_image_and_a_translocated_copy_are_temporary_places() {
        for path in [
            "/Volumes/Keedex/Keedex.app/Contents/MacOS/keedex-browser-host",
            "/private/var/folders/a/T/AppTranslocation/1F/d/Keedex.app/Contents/MacOS/h",
        ] {
            assert!(is_temporary(Path::new(path)), "{path}");
        }
        for path in [
            "/Applications/Keedex.app/Contents/MacOS/keedex-browser-host",
            "/Users/a/Volumes/keedex-browser-host",
            "/Users/a/MyAppTranslocation/keedex-browser-host",
        ] {
            assert!(!is_temporary(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn a_manifest_that_cannot_be_written_is_reported() {
        let dir = Scratch::new("mf");
        let blocked = browser(&dir, "b");
        std::fs::create_dir_all(&blocked.root).unwrap();
        std::fs::write(blocked.root.join(HOSTS_DIR), "a file").unwrap();
        let done = install(std::slice::from_ref(&blocked), Path::new("/h"));
        assert!(done[0].1.is_err());
        let relative = install(std::slice::from_ref(&blocked), Path::new("h"));
        assert!(relative[0].1.is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_known_browsers_are_under_application_support() {
        let roots: Vec<_> = known_browsers(Path::new("/s"))
            .into_iter()
            .map(|b| b.root)
            .collect();
        let expected = [
            "/s/Google/Chrome",
            "/s/Chromium",
            "/s/BraveSoftware/Brave-Browser",
            "/s/Microsoft Edge",
            "/s/Vivaldi",
        ];
        assert_eq!(roots, expected.map(PathBuf::from));
    }
}
