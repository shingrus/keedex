//! The Windows side of `system_events`: a window of our own that is never shown, which the system
//! sends its notices to. See the module docs of `system_events` for which ones.
//!
//! The window is made on the main thread and its messages are taken out by the event loop that
//! runs there (winit's loop takes the messages of every window of the thread), so the callbacks
//! run on the main thread. It is an ordinary top-level window without `WS_VISIBLE`, and not a
//! message-only one: those do not get `WM_ACTIVATEAPP`.

use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{null, null_mut};
use std::rc::Rc;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Power::{
    POWERBROADCAST_SETTING, RegisterPowerSettingNotification, RegisterSuspendResumeNotification,
};
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTS_CURRENT_SESSION, WTS_SESSIONSTATE_LOCK, WTSFreeMemory, WTSINFOEXW,
    WTSQuerySessionInformationW, WTSRegisterSessionNotification, WTSSessionInfoEx,
};
use windows_sys::Win32::System::Shutdown::ShutdownBlockReasonCreate;
use windows_sys::Win32::System::SystemServices::GUID_SESSION_DISPLAY_STATUS;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DEVICE_NOTIFY_WINDOW_HANDLE, DefWindowProcW, ENDSESSION_CLOSEAPP,
    PBT_APMSUSPEND, PBT_POWERSETTINGCHANGE, RegisterClassW, SPI_GETSCREENSAVERRUNNING,
    SystemParametersInfoW, WM_ACTIVATEAPP, WM_ENDSESSION, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE,
    WNDCLASSW, WS_OVERLAPPED, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
};
use windows_sys::core::{GUID, w};

use crate::autolock::Reason;

/// The value of `GUID_SESSION_DISPLAY_STATUS` for a display that is off (1 is on, 2 is dimmed).
const DISPLAY_OFF: u32 = 0;

type OnEvent = Rc<dyn Fn(Reason)>;
type OnResign = Rc<dyn Fn()>;

thread_local! {
    /// The window, once it is made. It lives as long as its thread.
    static WINDOW: Cell<HWND> = const { Cell::new(null_mut()) };
    static ON_EVENT: RefCell<Vec<OnEvent>> = const { RefCell::new(Vec::new()) };
    static ON_RESIGN: RefCell<Vec<OnResign>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn watch(on_event: impl Fn(Reason) + 'static) {
    ON_EVENT.with(|all| all.borrow_mut().push(Rc::new(on_event)));
    ensure_window();
}

pub(super) fn watch_resign(on_resign: impl Fn() + 'static) {
    ON_RESIGN.with(|all| all.borrow_mut().push(Rc::new(on_resign)));
    ensure_window();
}

/// Make the window and ask for the notices, once per thread. What cannot be asked for is said
/// on stderr and does without: a missed screen lock is still found by [`session_state`].
fn ensure_window() {
    if !WINDOW.get().is_null() {
        return;
    }
    let class_name = w!("KeedexSystemEvents");
    // SAFETY: plain calls with valid pointers: the strings are static, `class` lives through the
    // call, and `window_proc` has the signature of a window procedure. A class that is registered
    // already (by another thread) is used as it is.
    let window = unsafe {
        let instance = GetModuleHandleW(null());
        let class = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            lpszClassName: class_name,
            ..Default::default()
        };
        RegisterClassW(&class);
        CreateWindowExW(
            0,
            class_name,
            w!("Keedex system events"),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            instance,
            null(),
        )
    };
    if window.is_null() {
        eprintln!(
            "no notice of sleep or a screen lock: {}",
            std::io::Error::last_os_error()
        );
        return;
    }
    WINDOW.set(window);
    let asked = |what: &str, worked: bool| {
        if !worked {
            let error = std::io::Error::last_os_error();
            eprintln!("no notice of {what}: {error}");
        }
    };
    // SAFETY: the window is ours and valid, and the GUID is a static. Nothing is unregistered:
    // the window is there for as long as the process.
    unsafe {
        asked(
            "a screen lock",
            WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) != 0,
        );
        asked(
            "sleep",
            RegisterSuspendResumeNotification(window, DEVICE_NOTIFY_WINDOW_HANDLE) != 0,
        );
        asked(
            "a sleeping display",
            RegisterPowerSettingNotification(
                window,
                &GUID_SESSION_DISPLAY_STATUS,
                DEVICE_NOTIFY_WINDOW_HANDLE,
            ) != 0,
        );
    }
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // Nothing may unwind into the system.
    let _ = catch_unwind(AssertUnwindSafe(|| match message {
        // SAFETY: the parameters are those of this message, as the system sent it.
        WM_POWERBROADCAST => {
            if let Some(reason) = unsafe { power_reason(wparam, lparam) } {
                tell(reason);
            }
        }
        WM_WTSSESSION_CHANGE => {
            if let Some(reason) = session_reason(wparam) {
                tell(reason);
            }
        }
        // `wparam` is false when the window of another program was made the active one.
        WM_ACTIVATEAPP if wparam == 0 => tell_resigned(),
        WM_ENDSESSION if session_ends(wparam, lparam) => leave(window),
        _ => {}
    }));
    // SAFETY: the message as it came. (For `WM_POWERBROADCAST` this answers TRUE.)
    unsafe { DefWindowProcW(window, message, wparam, lparam) }
}

/// Whether a `WM_ENDSESSION` says that the person is signed out (or the computer shut down) now.
/// It is false when that was called off. An installer that needs the program closed sends the
/// message too, with `ENDSESSION_CLOSEAPP`, and closes the window after it: that is left to the
/// window, which can still ask about a form.
fn session_ends(wparam: WPARAM, lparam: LPARAM) -> bool {
    wparam != 0 && lparam as u32 & ENDSESSION_CLOSEAPP == 0
}

/// The session ends: do what the quit signals do on other systems (see `shutdown`), and exit. The
/// system ends the process as soon as every window has answered, and an answer that takes longer
/// than about five seconds is not waited for, unless the person is told why: hence the reason. It
/// goes with the window. Nothing can be asked now, so a form that is open is not kept.
fn leave(window: HWND) -> ! {
    // SAFETY: our own window, on its thread, and a static string.
    unsafe { ShutdownBlockReasonCreate(window, w!("Saving your passwords")) };
    let finished = catch_unwind(crate::shutdown::now).unwrap_or(false);
    if !finished {
        eprintln!("the worker did not finish in time");
    }
    std::process::exit(if finished { 0 } else { 1 });
}

/// Call the callbacks. The list is not borrowed meanwhile: a callback may run for long, and
/// messages may come in the middle of it.
fn tell(reason: Reason) {
    let all = ON_EVENT.try_with(|all| all.borrow().clone());
    for on_event in all.unwrap_or_default() {
        on_event(reason);
    }
}

fn tell_resigned() {
    let all = ON_RESIGN.try_with(|all| all.borrow().clone());
    for on_resign in all.unwrap_or_default() {
        on_resign();
    }
}

/// What a `WM_POWERBROADCAST` is a reason for.
///
/// # Safety
///
/// `lparam` is what came with the message: for `PBT_POWERSETTINGCHANGE`, a pointer to a
/// `POWERBROADCAST_SETTING` with `DataLength` bytes of data.
unsafe fn power_reason(wparam: WPARAM, lparam: LPARAM) -> Option<Reason> {
    match wparam as u32 {
        PBT_APMSUSPEND => Some(Reason::Sleep),
        PBT_POWERSETTINGCHANGE => {
            let setting = lparam as *const POWERBROADCAST_SETTING;
            if setting.is_null() {
                return None;
            }
            // SAFETY: see above. The data is read as bytes, and only if there are enough.
            let state = unsafe {
                if !same_guid(&(*setting).PowerSetting, &GUID_SESSION_DISPLAY_STATUS)
                    || ((*setting).DataLength as usize) < size_of::<u32>()
                {
                    return None;
                }
                (&raw const (*setting).Data).cast::<u32>().read_unaligned()
            };
            (state == DISPLAY_OFF).then_some(Reason::ScreenSlept)
        }
        _ => None,
    }
}

/// `GUID` of `windows-sys` has no `PartialEq`.
fn same_guid(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

/// What a `WM_WTSSESSION_CHANGE` is a reason for. A session that is disconnected went to the
/// background: another user came forward, or the remote desktop it was shown on is gone.
fn session_reason(wparam: WPARAM) -> Option<Reason> {
    match wparam as u32 {
        WTS_SESSION_LOCK => Some(Reason::ScreenLocked),
        WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT => Some(Reason::UserSwitched),
        _ => None,
    }
}

/// Whether the session is locked, or its screen saver runs. What cannot be asked says nothing.
pub(super) fn session_state() -> Option<Reason> {
    (is_locked() || screen_saver_runs()).then_some(Reason::ScreenLocked)
}

fn is_locked() -> bool {
    let mut buffer = null_mut();
    let mut bytes = 0;
    // SAFETY: the system fills in a buffer of its own and its length; it is read only if it has
    // the size and the level of the structure asked for, and freed once.
    unsafe {
        if WTSQuerySessionInformationW(
            null_mut(),
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut buffer,
            &mut bytes,
        ) == 0
            || buffer.is_null()
        {
            return false;
        }
        let info = buffer.cast::<WTSINFOEXW>();
        let locked = bytes as usize >= size_of::<WTSINFOEXW>()
            && (*info).Level == 1
            && (*info).Data.WTSInfoExLevel1.SessionFlags as u32 == WTS_SESSIONSTATE_LOCK;
        WTSFreeMemory(buffer.cast::<c_void>());
        locked
    }
}

fn screen_saver_runs() -> bool {
    let mut runs: windows_sys::core::BOOL = 0;
    // SAFETY: this action writes one BOOL.
    let asked = unsafe {
        SystemParametersInfoW(
            SPI_GETSCREENSAVERRUNNING,
            0,
            (&raw mut runs).cast::<c_void>(),
            0,
        )
    };
    asked != 0 && runs != 0
}

/// Send our window what the system sends it.
#[cfg(any(test, feature = "selftest"))]
pub(super) fn post_for_test(what: super::Posted) {
    use windows_sys::Win32::UI::WindowsAndMessaging::SendMessageW;

    // The structure of the system with the four bytes of data that this setting has (it is declared
    // with one, and what follows it would be padding, whose bytes can be anything).
    #[repr(C)]
    struct Setting(GUID, u32, [u8; 4]);
    let display_off = Setting(
        GUID_SESSION_DISPLAY_STATUS,
        size_of::<u32>() as u32,
        DISPLAY_OFF.to_ne_bytes(),
    );

    let (message, wparam, lparam) = match what {
        super::Posted::WillSleep => (WM_POWERBROADCAST, PBT_APMSUSPEND, 0),
        super::Posted::ScreensSlept => (
            WM_POWERBROADCAST,
            PBT_POWERSETTINGCHANGE,
            &raw const display_off as LPARAM,
        ),
        super::Posted::SessionResigned => (WM_WTSSESSION_CHANGE, WTS_CONSOLE_DISCONNECT, 0),
        super::Posted::AppResigned => (WM_ACTIVATEAPP, 0, 0),
        // The start of the screen saver has no message: it is found by asking.
        super::Posted::ScreenLocked | super::Posted::ScreensaverStarted => {
            (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK, 0)
        }
    };
    // SAFETY: our own window of this thread; `display_off` lives through the call.
    unsafe { SendMessageW(WINDOW.get(), message, wparam as WPARAM, lparam) };
}

#[cfg(test)]
mod tests {
    use super::super::Posted;
    use super::*;

    #[test]
    fn each_notice_of_the_system_is_told_with_its_reason() {
        let told = Rc::new(RefCell::new(Vec::new()));
        let resigned = Rc::new(Cell::new(0));
        watch({
            let told = told.clone();
            move |reason| told.borrow_mut().push(reason)
        });
        watch_resign({
            let resigned = resigned.clone();
            move || resigned.set(resigned.get() + 1)
        });
        assert!(!WINDOW.get().is_null(), "the window was made");
        // (The system may tell the real state of the display at once.)
        told.borrow_mut().clear();
        resigned.set(0);

        for (posted, reason) in [
            (Posted::WillSleep, Reason::Sleep),
            (Posted::ScreensSlept, Reason::ScreenSlept),
            (Posted::ScreenLocked, Reason::ScreenLocked),
            (Posted::SessionResigned, Reason::UserSwitched),
        ] {
            post_for_test(posted);
            assert_eq!(told.take(), [reason], "{posted:?}");
        }
        assert_eq!(resigned.get(), 0);
        post_for_test(Posted::AppResigned);
        assert_eq!(resigned.get(), 1);
        assert!(told.borrow().is_empty());
    }

    #[test]
    fn only_a_session_that_really_ends_is_the_end() {
        const LOGOFF: LPARAM = 0x8000_0000;
        const CRITICAL: LPARAM = 0x4000_0000;
        const CLOSE_APP: LPARAM = ENDSESSION_CLOSEAPP as LPARAM;
        // A shutdown, a sign-out, and one that cannot be refused. The system may extend the sign.
        for lparam in [0, LOGOFF, LOGOFF | CRITICAL, i32::MIN as LPARAM] {
            assert!(session_ends(1, lparam), "{lparam:x}");
            assert!(!session_ends(0, lparam), "called off: {lparam:x}");
        }
        assert!(
            !session_ends(1, CLOSE_APP),
            "an installer closes the window"
        );
    }

    #[test]
    fn a_display_that_is_on_and_a_session_that_comes_back_are_no_reason_to_lock() {
        #[repr(C)]
        struct Setting(GUID, u32, [u8; 4]);
        let reason = |guid, state: u32, length| {
            let setting = Setting(guid, length, state.to_ne_bytes());
            // SAFETY: laid out as the system's structure, with four bytes of data.
            unsafe {
                power_reason(
                    PBT_POWERSETTINGCHANGE as WPARAM,
                    &raw const setting as LPARAM,
                )
            }
        };
        let display = GUID_SESSION_DISPLAY_STATUS;
        assert_eq!(reason(display, 0, 4), Some(Reason::ScreenSlept));
        assert_eq!(reason(display, 1, 4), None, "on");
        assert_eq!(reason(display, 2, 4), None, "dimmed");
        assert_eq!(reason(display, 0, 1), None, "too short");
        assert_eq!(reason(GUID::from_u128(1), 0, 4), None, "another setting");
        // Resumed (7 and 18), unlocked (8), connected (1).
        for resumed in [7, 18] {
            assert_eq!(unsafe { power_reason(resumed, 0) }, None);
        }
        for back in [1, 8] {
            assert_eq!(session_reason(back), None);
        }
    }
}
