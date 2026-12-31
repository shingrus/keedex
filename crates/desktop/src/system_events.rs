//! The computer going to sleep and the screen being locked, as the system says it. These lock the
//! open database at once (see `autolock`).
//!
//! On macOS these are watched:
//!
//! - `NSWorkspaceWillSleepNotification` (the workspace's centre): the computer is about to sleep,
//!   which includes a closed lid.
//! - `NSWorkspaceScreensDidSleepNotification` (the workspace's centre): the display went to sleep.
//! - `NSWorkspaceSessionDidResignActiveNotification` (the workspace's centre): this user's
//!   session went to the background, i.e. fast user switching to another account.
//! - `com.apple.screenIsLocked` and `com.apple.screensaver.didstart` (the distributed centre,
//!   which is how other programs on the machine tell each other): the screen was locked, or the
//!   screen saver started. The distributed centre holds back what it has for a program that is
//!   not the active one until that program comes forward, which is exactly when a screen lock
//!   happens to a program in the background; so these are asked for with
//!   `NSNotificationSuspensionBehaviorDeliverImmediately`.
//!
//! Notifications can still be missed (a program that was busy, a name the system changes). So the
//! shell also asks [`session_state`] on every tick of the idle clock: the session's own
//! description (`CGSessionCopyCurrentDictionary`) says whether the screen is locked now. (Only
//! that: whether the session is on the console is not asked, since the same words for it say
//! "not on the console" for an ssh login too. A user switch is the workspace's resign-active
//! notice above.)
//!
//! The observers stay for as long as the process runs. The callback is called on the main thread.
//! It may take a while: for a sleep, the shell does not answer the notice before the vault is
//! gone (see `App::system_notice`), and the notice is answered when the callback returns.
//!
//! On Windows (see `win`) the same things are watched, with messages to a hidden window:
//!
//! - `WM_POWERBROADCAST`: the computer is about to sleep, or the display of the session went off.
//!   The system waits about two seconds for the answer to a sleep, and then sleeps anyway. A
//!   computer with Modern Standby turns its display off first, which locks already.
//! - `WM_WTSSESSION_CHANGE`: the session was locked, or went to the background (another user, a
//!   remote desktop that was disconnected).
//! - `WM_ACTIVATEAPP`: another program came forward (for [`watch_resign`]).
//! - `WM_ENDSESSION`: the person signs out or the computer shuts down. That locks nothing: the app
//!   leaves (see `shutdown`).
//!
//! There, [`session_state`] says whether the session is locked or the screen saver runs; the start
//! of the screen saver has no message of its own, so it is found only this way, on the next tick.
//!
//! Other systems have no such watch yet: [`watch`] does nothing there, and [`session_state`] says
//! nothing.

use crate::autolock::Reason;

#[cfg(windows)]
mod win;

/// The names of the distributed notifications. The system's, except in the self-test, which uses
/// names of its own so that posting them does not tell every other program on the machine that
/// the screen was locked. Only macOS has them.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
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

#[cfg(windows)]
pub fn watch_with(_names: Names, on_event: impl Fn(Reason) + Send + Sync + 'static) {
    win::watch(on_event);
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn watch_with(_names: Names, _on_event: impl Fn(Reason) + Send + Sync + 'static) {}

/// Tell `on_resign` when the application stops being the active one (another program came
/// forward, the application was hidden), on the main thread. The window does not have to be
/// closed or hidden for this: what is revealed on it goes (see `App::hide_unlock_reveal`).
#[cfg(target_os = "macos")]
pub fn watch_resign(on_resign: impl Fn() + 'static) {
    mac::watch_resign(on_resign);
}

#[cfg(windows)]
pub fn watch_resign(on_resign: impl Fn() + 'static) {
    win::watch_resign(on_resign);
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn watch_resign(_on_resign: impl Fn() + 'static) {}

/// Whether the screen of the session is locked right now: the reason to lock, if there is one.
pub fn session_state() -> Option<Reason> {
    // A self-test is deaf to the real session (it may well be locked while a test runs): it has
    // the state that it says.
    #[cfg(feature = "selftest")]
    if std::env::var_os("KEEDEX_DESKTOP_SELFTEST").is_some() {
        return FAKE_SESSION.lock().ok().and_then(|f| *f);
    }
    real_session_state()
}

#[cfg(target_os = "macos")]
fn real_session_state() -> Option<Reason> {
    mac::session_state()
}

#[cfg(windows)]
fn real_session_state() -> Option<Reason> {
    win::session_state()
}

#[cfg(not(any(target_os = "macos", windows)))]
fn real_session_state() -> Option<Reason> {
    None
}

/// What the self-test says the session is (the real one is never locked while it runs).
#[cfg(feature = "selftest")]
static FAKE_SESSION: std::sync::Mutex<Option<Reason>> = std::sync::Mutex::new(None);

#[cfg(feature = "selftest")]
pub fn fake_session_state(state: Option<Reason>) {
    if let Ok(mut fake) = FAKE_SESSION.lock() {
        *fake = state;
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use std::ptr::NonNull;
    use std::sync::Arc;

    use block2::RcBlock;
    use objc2::rc::Retained;
    use objc2::runtime::NSObject;
    use objc2::{AnyThread, DefinedClass, define_class, msg_send, sel};
    use objc2_app_kit::{
        NSApplicationDidResignActiveNotification, NSWorkspace,
        NSWorkspaceScreensDidSleepNotification, NSWorkspaceSessionDidResignActiveNotification,
        NSWorkspaceWillSleepNotification,
    };
    use objc2_core_foundation::{CFBoolean, CFString, CFType};
    use objc2_core_graphics::CGSessionCopyCurrentDictionary;
    use objc2_foundation::{
        NSDistributedNotificationCenter, NSNotification, NSNotificationCenter, NSNotificationName,
        NSNotificationSuspensionBehavior, NSObjectProtocol, NSOperationQueue, NSString,
    };

    use super::Names;
    use crate::autolock::Reason;

    type Callback = Arc<dyn Fn(Reason) + Send + Sync>;

    pub(super) fn watch(names: Names, on_event: Callback) {
        let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
        // SAFETY: the statics are the system's notification names.
        let (sleep, screens_sleep, resign) = unsafe {
            (
                NSWorkspaceWillSleepNotification,
                NSWorkspaceScreensDidSleepNotification,
                NSWorkspaceSessionDidResignActiveNotification,
            )
        };
        observe(&workspace, sleep, Reason::Sleep, &on_event);
        observe(&workspace, screens_sleep, Reason::ScreenSlept, &on_event);
        observe(&workspace, resign, Reason::UserSwitched, &on_event);

        // The distributed centre: an observer object, asked to be called at once even while this
        // program is in the background (`observe` above would be held back, see the module docs).
        let observer = Observer::new(on_event);
        let distributed = NSDistributedNotificationCenter::defaultCenter();
        for name in [names.screen_locked, names.screensaver_started] {
            // SAFETY: the observer answers `screenWasLocked:`, which takes a notification.
            unsafe {
                distributed.addObserver_selector_name_object_suspensionBehavior(
                    &observer,
                    sel!(screenWasLocked:),
                    Some(&NSString::from_str(name)),
                    None,
                    NSNotificationSuspensionBehavior::DeliverImmediately,
                );
            }
        }
        // The centre does not keep its observers alive: this one lives as long as the process.
        std::mem::forget(observer);
    }

    struct Ivars {
        on_event: Callback,
    }

    define_class!(
        // SAFETY: `NSObject` has no requirements for subclassing, and the class does not
        // implement `Drop`.
        #[unsafe(super(NSObject))]
        #[name = "KeedexScreenLockObserver"]
        #[ivars = Ivars]
        struct Observer;

        impl Observer {
            #[unsafe(method(screenWasLocked:))]
            fn screen_was_locked(&self, _notification: &NSNotification) {
                (self.ivars().on_event)(Reason::ScreenLocked);
            }
        }

        // SAFETY: `NSObjectProtocol` has no extra requirements.
        unsafe impl NSObjectProtocol for Observer {}
    );

    impl Observer {
        fn new(on_event: Callback) -> Retained<Self> {
            let this = Self::alloc().set_ivars(Ivars { on_event });
            // SAFETY: the superclass's `init`.
            unsafe { msg_send![super(this), init] }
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

    pub(super) fn watch_resign(on_resign: impl Fn() + 'static) {
        let center = NSNotificationCenter::defaultCenter();
        let block = RcBlock::new(move |_note: NonNull<NSNotification>| on_resign());
        // SAFETY: the static is the system's notification name; the block is `Fn` and owns what
        // it uses, and runs on the main thread (the queue is the main one).
        let token = unsafe {
            center.addObserverForName_object_queue_usingBlock(
                Some(NSApplicationDidResignActiveNotification),
                None,
                Some(&NSOperationQueue::mainQueue()),
                &block,
            )
        };
        // The centre keeps the observer for as long as the process lives; it is never removed.
        std::mem::forget(token);
    }

    /// What the session's dictionary says (see the module docs). A dictionary that cannot be had
    /// or a key that is not there says nothing.
    pub(super) fn session_state() -> Option<Reason> {
        let dictionary = CGSessionCopyCurrentDictionary()?;
        // SAFETY: the session dictionary has strings for keys and CF values.
        let dictionary = unsafe { dictionary.cast_unchecked::<CFString, CFType>() };
        let flag = |key: &str| -> Option<bool> {
            let value = dictionary.get(&CFString::from_str(key))?;
            value.downcast_ref::<CFBoolean>().map(CFBoolean::value)
        };
        if flag("CGSSessionScreenIsLocked") == Some(true) {
            return Some(Reason::ScreenLocked);
        }
        None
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
                super::Posted::ScreensSlept => {
                    workspace
                        .postNotificationName_object(NSWorkspaceScreensDidSleepNotification, None);
                }
                super::Posted::SessionResigned => workspace.postNotificationName_object(
                    NSWorkspaceSessionDidResignActiveNotification,
                    None,
                ),
                super::Posted::AppResigned => NSNotificationCenter::defaultCenter()
                    .postNotificationName_object(NSApplicationDidResignActiveNotification, None),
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
#[cfg(any(feature = "selftest", all(test, windows)))]
#[derive(Debug, Clone, Copy)]
pub enum Posted {
    WillSleep,
    ScreensSlept,
    SessionResigned,
    /// The application stopped being the active one.
    AppResigned,
    ScreenLocked,
    #[cfg_attr(not(feature = "selftest"), allow(dead_code))]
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

#[cfg(all(feature = "selftest", windows))]
pub fn post_for_test(what: Posted, _names: Names) {
    win::post_for_test(what);
}

#[cfg(all(feature = "selftest", not(any(target_os = "macos", windows))))]
pub fn post_for_test(_what: Posted, _names: Names) {}

/// While a database is open, the idle lock must come when it is due. macOS slows the timers of a
/// program that is in the background and not in use (App Nap): the idle clock would then run tens
/// of seconds late. This holds an activity for as long as a database is open (see
/// [`end_open_activity`]).
///
/// The options are `NSActivityUserInitiatedAllowingIdleSystemSleep`: the user-initiated set
/// (which is what keeps App Nap and timer coalescing off) without `NSActivityIdleSystemSleepDisabled`
/// and without `NSActivityIdleDisplaySleepDisabled`. Those two are the bits that make a power
/// assertion against idle system sleep and display sleep; without them the Mac sleeps, and the
/// display sleeps, exactly when it would without Keedex.
#[cfg(target_os = "macos")]
pub fn begin_open_activity() {
    use objc2_foundation::{NSActivityOptions, NSProcessInfo, NSString};
    OPEN_ACTIVITY.with(|held| {
        if held.borrow().is_some() {
            return;
        }
        let reason = NSString::from_str("a database is open and its idle lock is timed");
        let token = NSProcessInfo::processInfo().beginActivityWithOptions_reason(
            NSActivityOptions::UserInitiatedAllowingIdleSystemSleep,
            &reason,
        );
        *held.borrow_mut() = Some(token);
    });
}

/// The database is locked: App Nap may take the program again.
#[cfg(target_os = "macos")]
pub fn end_open_activity() {
    use objc2_foundation::NSProcessInfo;
    OPEN_ACTIVITY.with(|held| {
        if let Some(token) = held.borrow_mut().take() {
            // SAFETY: the token is what `beginActivityWithOptions:reason:` gave.
            unsafe { NSProcessInfo::processInfo().endActivity(&token) };
        }
    });
}

#[cfg(target_os = "macos")]
thread_local! {
    /// The activity, on the main thread (where the app opens and locks).
    static OPEN_ACTIVITY: std::cell::RefCell<
        Option<objc2::rc::Retained<objc2::runtime::ProtocolObject<dyn objc2_foundation::NSObjectProtocol>>>,
    > = const { std::cell::RefCell::new(None) };
}

#[cfg(not(target_os = "macos"))]
pub fn begin_open_activity() {}

#[cfg(not(target_os = "macos"))]
pub fn end_open_activity() {}

/// A window self-test is timed (the idle lock, the waits): macOS slows the timers of a program
/// whose window is covered by others (App Nap), and a step then takes tens of seconds. This asks
/// it not to, for as long as the process lives.
#[cfg(all(feature = "selftest", target_os = "macos"))]
pub fn stay_awake_for_selftest() {
    use objc2_foundation::{NSActivityOptions, NSProcessInfo};
    let reason = objc2_foundation::NSString::from_str("a window self-test is timed");
    let token = NSProcessInfo::processInfo().beginActivityWithOptions_reason(
        NSActivityOptions::UserInitiatedAllowingIdleSystemSleep,
        &reason,
    );
    // The activity ends with the process.
    std::mem::forget(token);
}

#[cfg(all(feature = "selftest", not(target_os = "macos")))]
pub fn stay_awake_for_selftest() {}

#[cfg(all(test, any(target_os = "macos", windows)))]
mod tests {
    #[test]
    fn the_session_can_be_asked_without_harm() {
        // Whatever the answer is (a test may well run on a locked screen), asking works and the
        // answer is the one reason that a session can give.
        use crate::autolock::Reason;
        assert!(matches!(
            super::session_state(),
            None | Some(Reason::ScreenLocked)
        ));
    }
}
