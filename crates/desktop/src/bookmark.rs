//! Security-scoped bookmarks: how the sandboxed Mac app may open, after a restart, a database
//! that was picked before. The other systems have none.

/// Only the sandboxed app needs bookmarks: any other build neither makes nor resolves one.
pub fn sandboxed() -> bool {
    std::env::var_os("APP_SANDBOX_CONTAINER_ID").is_some()
}

#[cfg(target_os = "macos")]
pub use mac::{Access, create, resolve};
#[cfg(not(target_os = "macos"))]
pub use other::{Access, create, resolve};

#[cfg(target_os = "macos")]
mod mac {
    use std::path::{Path, PathBuf};

    use objc2::rc::{Retained, autoreleasepool};
    use objc2::runtime::Bool;
    use objc2_foundation::{
        NSData, NSString, NSURL, NSURLBookmarkCreationOptions, NSURLBookmarkResolutionOptions,
    };

    /// Access to a file that a bookmark gave. It is never stopped: it lasts until the app quits.
    pub struct Access(#[allow(dead_code)] Retained<NSURL>);

    pub fn create(path: &Path) -> Option<Vec<u8>> {
        let path = path.to_str()?;
        autoreleasepool(|_| {
            NSURL::fileURLWithPath(&NSString::from_str(path))
                .bookmarkDataWithOptions_includingResourceValuesForKeys_relativeToURL_error(
                    NSURLBookmarkCreationOptions::WithSecurityScope,
                    None,
                    None,
                )
                .ok()
                .map(|data| data.to_vec())
        })
    }

    /// Start access to what `bookmark` points to: the access, where the file is now, and whether
    /// the bookmark is stale. Never mounts a volume or asks anything: this runs on the UI thread.
    pub fn resolve(bookmark: &[u8]) -> Option<(Access, PathBuf, bool)> {
        autoreleasepool(|_| {
            let mut stale = Bool::NO;
            let options = NSURLBookmarkResolutionOptions::WithSecurityScope
                | NSURLBookmarkResolutionOptions::WithoutMounting
                | NSURLBookmarkResolutionOptions::WithoutUI;
            // SAFETY: `stale` is a valid place for the answer.
            let url = unsafe {
                NSURL::URLByResolvingBookmarkData_options_relativeToURL_bookmarkDataIsStale_error(
                    &NSData::with_bytes(bookmark),
                    options,
                    None,
                    &mut stale,
                )
            }
            .ok()?;
            let path = PathBuf::from(url.path()?.to_string());
            // SAFETY: the URL comes from a security-scoped bookmark. `false` (no scope to start,
            // as outside the sandbox) is no error: the open then says what is wrong.
            unsafe { url.startAccessingSecurityScopedResource() };
            Some((Access(url), path, stale.as_bool()))
        })
    }
}

#[cfg(not(target_os = "macos"))]
mod other {
    use std::path::{Path, PathBuf};

    pub struct Access;

    pub fn create(_path: &Path) -> Option<Vec<u8>> {
        None
    }

    pub fn resolve(_bookmark: &[u8]) -> Option<(Access, PathBuf, bool)> {
        None
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn a_bookmark_of_a_file_resolves_to_it() {
        let dir = std::env::temp_dir().join(format!("keedex-bookmark-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.kdbx");
        std::fs::write(&file, b"x").unwrap();
        let data = create(&file).expect("a bookmark");
        let (_access, path, _stale) = resolve(&data).expect("it resolves");
        assert_eq!(
            std::fs::canonicalize(path).unwrap(),
            std::fs::canonicalize(&file).unwrap()
        );
        assert!(resolve(b"not a bookmark").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}
