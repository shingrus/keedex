//! The system's folder for the new copy of a file that is about to replace it: on the same volume
//! as the file, so that a rename onto it stays atomic, and writable in the macOS app sandbox,
//! where the file's own folder is not.

use std::path::{Path, PathBuf};

#[cfg(all(test, target_os = "macos"))]
thread_local! {
    /// The folder last given out on this thread, for the tests to see that it is gone.
    pub(crate) static LAST: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// A new, empty replacement directory for `target`. The caller removes it.
#[cfg(target_os = "macos")]
pub(crate) fn directory(target: &Path) -> Option<PathBuf> {
    use objc2_foundation::{
        NSFileManager, NSSearchPathDirectory, NSSearchPathDomainMask, NSString, NSURL,
    };
    let target = target.to_str()?;
    let folder = objc2::rc::autoreleasepool(|_| {
        let url = NSURL::fileURLWithPath(&NSString::from_str(target));
        NSFileManager::defaultManager()
            .URLForDirectory_inDomain_appropriateForURL_create_error(
                NSSearchPathDirectory::ItemReplacementDirectory,
                NSSearchPathDomainMask::UserDomainMask,
                Some(&url),
                true,
            )
            .ok()?
            .path()
            .map(|path| PathBuf::from(path.to_string()))
    });
    #[cfg(test)]
    LAST.with_borrow_mut(|last| last.clone_from(&folder));
    folder
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn directory(_target: &Path) -> Option<PathBuf> {
    None
}
