//! The computer going to sleep and the screen being locked, as the system says it. These lock the
//! open database at once (see `autolock`).
//!
//! On macOS three things are watched, through the system's notification centres:
//!
//! - `NSWorkspaceWillSleepNotification` (the workspace's centre): the computer is about to sleep,
//!   which includes a closed lid.
//! - `NSWorkspaceSessionDidResignActiveNotification` (the workspace's centre): this user's session
//!   went to the background, i.e. fast user switching to another account.
//! - `com.apple.screenIsLocked` and `com.apple.screensaver.didstart` (the distributed centre,
//!   which is how other programs on the machine tell each other): the screen was locked, or the
//!   screen saver started.
//!
//! The observers stay for as long as the process runs. The callback is called on the main queue,
//! and is to do no more than hand the event over (the shell posts it to the event loop). Other
//! systems have no such watch yet: [`watch`] does nothing there.

use crate::autolock::Reason;

/// The names of the distributed notifications. The system's, except in the self-test, which uses
/// names of its own so that posting them does not tell every other program on the machine that
/// the screen was locked.
#[derive(Debug, Clone, Copy)]
pub struct Names {
    pub screen_locked: &'static str,
    pub screensaver_started: &'static str,
}

impl Names {
    pub const SYSTEM: Names = Names {
        screen_locked: "com.apple.screenIsLocked",
        screensaver_started: "com.apple.screensaver.didstart",
    };
}

/// Tell `on_event` when the computer goes to sleep or the screen is locked.
pub fn watch(on_event: impl Fn(Reason) + Send + Sync + 'static) {
    watch_with(Names::SYSTEM, on_event);
}

#[cfg(target_os = "macos")]
pub fn watch_with(names: Names, on_event: impl Fn(Reason) + Send + Sync + 'static) {
    mac::watch(names, std::sync::Arc::new(on_event));
}

#[cfg(not(target_os = "macos"))]
pub fn watch_with(_names: Names, _on_event: impl Fn(Reason) + Send + Sync + 'static) {}

#[cfg(target_os = "macos")]
mod mac {
    use std::ptr::NonNull;
    use std::sync::Arc;

    use block2::RcBlock;
    use objc2_app_kit::{
        NSWorkspace, NSWorkspaceSessionDidResignActiveNotification,
        NSWorkspaceWillSleepNotification,
    };
    use objc2_foundation::{
        NSDistributedNotificationCenter, NSNotification, NSNotificationCenter, NSNotificationName,
        NSOperationQueue, NSString,
    };

    use super::Names;
    use crate::autolock::Reason;

    type Callback = Arc<dyn Fn(Reason) + Send + Sync>;

    pub(super) fn watch(names: Names, on_event: Callback) {
        let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
        // SAFETY: the statics are the system's notification names.
        let (sleep, resign) = unsafe {
            (
                NSWorkspaceWillSleepNotification,
                NSWorkspaceSessionDidResignActiveNotification,
            )
        };
        observe(&workspace, sleep, Reason::Sleep, &on_event);
        observe(&workspace, resign, Reason::ScreenLocked, &on_event);

        let distributed = NSDistributedNotificationCenter::defaultCenter();
        for name in [names.screen_locked, names.screensaver_started] {
            observe(
                &distributed,
                &NSString::from_str(name),
                Reason::ScreenLocked,
                &on_event,
            );
        }
    }

    fn observe(
        center: &NSNotificationCenter,
        name: &NSNotificationName,
        reason: Reason,
        on_event: &Callback,
    ) {
        let on_event = on_event.clone();
        let block = RcBlock::new(move |_note: NonNull<NSNotification>| on_event(reason));
        // SAFETY: the block is `Fn`, owns what it uses, and only calls a `Send + Sync` callback.
        // The queue is the main one, so the block runs on the main thread.
        let token = unsafe {
            center.addObserverForName_object_queue_usingBlock(
                Some(name),
                None,
                Some(&NSOperationQueue::mainQueue()),
                &block,
            )
        };
        // The centre keeps the observer for as long as the process lives; it is never removed.
        std::mem::forget(token);
    }

    /// Post what the system posts, to this process only (the self-test).
    #[cfg(feature = "selftest")]
    pub(super) fn post_for_test(what: super::Posted, names: Names) {
        let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
        // SAFETY: names, and no object.
        unsafe {
            match what {
                super::Posted::WillSleep => {
                    workspace.postNotificationName_object(NSWorkspaceWillSleepNotification, None);
                }
                super::Posted::SessionResigned => workspace.postNotificationName_object(
                    NSWorkspaceSessionDidResignActiveNotification,
                    None,
                ),
                super::Posted::ScreenLocked => NSDistributedNotificationCenter::defaultCenter()
                    .postNotificationName_object(&NSString::from_str(names.screen_locked), None),
                super::Posted::ScreensaverStarted => {
                    NSDistributedNotificationCenter::defaultCenter().postNotificationName_object(
                        &NSString::from_str(names.screensaver_started),
                        None,
                    );
                }
            }
        }
    }
}

/// What the self-test can have posted (see [`post_for_test`]).
#[cfg(feature = "selftest")]
#[derive(Debug, Clone, Copy)]
pub enum Posted {
    WillSleep,
    SessionResigned,
    ScreenLocked,
    ScreensaverStarted,
}

/// Post a notification as the system would, so that the whole path from the system's notification
/// to the lock can be seen working. Workspace notifications are posted to this process's own
/// workspace centre; the distributed ones go out on the names in `names` (use names of the
/// self-test's own).
#[cfg(all(feature = "selftest", target_os = "macos"))]
pub fn post_for_test(what: Posted, names: Names) {
    mac::post_for_test(what, names);
}

#[cfg(all(feature = "selftest", not(target_os = "macos")))]
pub fn post_for_test(_what: Posted, _names: Names) {}
