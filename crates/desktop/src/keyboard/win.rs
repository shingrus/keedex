//! The Windows side of `keyboard`: the layout of the main thread, the layouts that are loaded, and
//! Caps Lock.
//!
//! The changes are told by messages that the system gives to the window with the keyboard focus,
//! which is winit's. They are seen by two hooks on this thread alone (nothing of another
//! program or another thread passes through them). The hooks only look for the messages below,
//! and note neither the keys nor what is typed:
//!
//! - `WM_INPUTLANGCHANGE`: the layout in use changed.
//! - `WM_SETFOCUS`: the window came forward, and anything may have changed meanwhile.
//! - A key message of Caps Lock, or of Shift (which can be set to turn Caps Lock off).
//!
//! The state is read afterwards, from the event loop: the system has taken the change in by then.

use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::null_mut;
use std::rc::Rc;

use windows_sys::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Globalization::{GetLocaleInfoW, LOCALE_SISO639LANGNAME};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, GetKeyboardLayout, GetKeyboardLayoutList, HKL, VK_CAPITAL, VK_SHIFT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CWPRETSTRUCT, CallNextHookEx, HC_ACTION, HOOKPROC, MSG, PM_REMOVE, SetWindowsHookExW,
    WH_CALLWNDPROCRET, WH_GETMESSAGE, WINDOWS_HOOK_ID, WM_INPUTLANGCHANGE, WM_KEYDOWN, WM_KEYUP,
    WM_SETFOCUS, WM_SYSKEYDOWN, WM_SYSKEYUP,
};

use super::{InputSource, Keyboard, badge_to_show, layout_count, read_now};

type Callback = Rc<dyn Fn(Keyboard)>;

thread_local! {
    static HOOKED: Cell<bool> = const { Cell::new(false) };
    static ON_CHANGE: RefCell<Vec<Callback>> = const { RefCell::new(Vec::new()) };
}

/// The state now. Main thread only: the layout is the one of the calling thread.
pub(super) fn read(caps_lock: Option<bool>) -> Keyboard {
    // SAFETY: plain questions; 0 is the calling thread.
    let (layout, caps_lock_on) =
        unsafe { (GetKeyboardLayout(0), GetKeyState(i32::from(VK_CAPITAL)) & 1) };
    let languages: Vec<String> = language_of(layout).into_iter().collect();
    Keyboard {
        badge: badge_to_show(&languages, layout_count(&enabled_layouts())),
        caps_lock: caps_lock.unwrap_or(caps_lock_on != 0),
    }
}

/// The two-letter code of a layout's language ("en"), which is in the low word of its handle.
fn language_of(layout: HKL) -> Option<String> {
    let language = (layout as usize & 0xffff) as u32;
    let mut code = [0u16; 16];
    // SAFETY: the buffer and its length.
    let written = unsafe {
        GetLocaleInfoW(
            language,
            LOCALE_SISO639LANGNAME,
            code.as_mut_ptr(),
            code.len() as i32,
        )
    };
    // (The number written has the closing zero in it; 0 is a failure.)
    let length = usize::try_from(written).ok()?.checked_sub(1)?;
    String::from_utf16(code.get(..length)?).ok()
}

/// The layouts that the person can switch between. Each is a plain one here: Windows has one
/// handle for an input method, whatever its modes.
fn enabled_layouts() -> Vec<InputSource> {
    // SAFETY: with no room the answer is the number of layouts; then a buffer of that many, of
    // which the system says how many it filled.
    let layouts = unsafe {
        let count = GetKeyboardLayoutList(0, null_mut()).max(0);
        let mut layouts: Vec<HKL> = vec![null_mut(); count as usize];
        let filled = GetKeyboardLayoutList(count, layouts.as_mut_ptr()).max(0);
        layouts.truncate(filled as usize);
        layouts
    };
    layouts
        .into_iter()
        .map(|layout| InputSource {
            id: format!("{:x}", layout as usize),
            method: None,
            languages: Vec::new(),
        })
        .collect()
}

pub(super) fn watch(on_change: Callback) {
    ON_CHANGE.with(|all| all.borrow_mut().push(on_change));
    if HOOKED.replace(true) {
        return;
    }
    let hook = |kind: WINDOWS_HOOK_ID, procedure: HOOKPROC| {
        // SAFETY: a hook on the calling thread only, whose procedure is in this program (so no
        // module is named). It stays for as long as the thread.
        let hook = unsafe { SetWindowsHookExW(kind, procedure, null_mut(), GetCurrentThreadId()) };
        if hook.is_null() {
            let error = std::io::Error::last_os_error();
            eprintln!("no notice of the keyboard layout or Caps Lock: {error}");
        }
    };
    hook(WH_CALLWNDPROCRET, Some(after_sent_message));
    hook(WH_GETMESSAGE, Some(on_posted_message));
}

/// A message that was sent to a window of this thread, after the window has handled it.
unsafe extern "system" fn after_sent_message(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        // SAFETY: with this code `lparam` points to this structure.
        let message = unsafe { (*(lparam as *const CWPRETSTRUCT)).message };
        if matches!(message, WM_INPUTLANGCHANGE | WM_SETFOCUS) {
            changed();
        }
    }
    // SAFETY: as it came. (The first parameter is not used by the system.)
    unsafe { CallNextHookEx(null_mut(), code, wparam, lparam) }
}

/// A message that the event loop takes from the queue of this thread.
unsafe extern "system" fn on_posted_message(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // (Not one that is only looked at, and will come again.)
    if code == HC_ACTION as i32 && wparam as u32 == PM_REMOVE {
        // SAFETY: with this code `lparam` points to this structure.
        let (message, key) = unsafe {
            let message = &*(lparam as *const MSG);
            (message.message, message.wParam)
        };
        if matches!(message, WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP)
            && (key == usize::from(VK_CAPITAL) || key == usize::from(VK_SHIFT))
        {
            changed();
        }
    }
    // SAFETY: as it came.
    unsafe { CallNextHookEx(null_mut(), code, wparam, lparam) }
}

/// Something may have changed: read and tell it from the event loop (at once if there is none).
fn changed() {
    // Nothing may unwind into the system.
    let _ = catch_unwind(|| {
        if slint::invoke_from_event_loop(tell).is_err() {
            tell();
        }
    });
}

fn tell() {
    let all = ON_CHANGE.try_with(|all| all.borrow().clone());
    for on_change in all.unwrap_or_default() {
        let _ = catch_unwind(AssertUnwindSafe(|| on_change(read_now(None))));
    }
}

/// Give this thread what the system gives it: the message of a new layout to a window of its own,
/// or a key message of Caps Lock.
#[cfg(any(test, feature = "selftest"))]
pub(super) fn post_for_test(what: &super::Posted) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, HWND_MESSAGE, PostThreadMessageW, SendMessageW,
    };
    use windows_sys::core::w;

    // SAFETY: a window of the system's own class, made and destroyed here; a message to this
    // thread.
    unsafe {
        match what {
            super::Posted::SelectedChanged | super::Posted::EnabledChanged => {
                let window = CreateWindowExW(
                    0,
                    w!("STATIC"),
                    w!(""),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    null_mut(),
                    null_mut(),
                    std::ptr::null(),
                );
                SendMessageW(window, WM_INPUTLANGCHANGE, 0, 0);
                DestroyWindow(window);
            }
            super::Posted::CapsLock(_) => {
                PostThreadMessageW(GetCurrentThreadId(), WM_KEYDOWN, usize::from(VK_CAPITAL), 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Posted;
    use super::*;

    #[test]
    fn the_language_of_a_layout_is_the_one_in_its_handle() {
        // US on English (US), Russian, German (Switzerland), Ukrainian on an extended layout.
        for (layout, language) in [
            (0x0409_0409usize, "en"),
            (0x0419_0419, "ru"),
            (0x0807_0807, "de"),
            (0xf0a8_0422, "uk"),
        ] {
            assert_eq!(language_of(layout as HKL).as_deref(), Some(language));
        }
    }

    #[test]
    fn a_new_layout_and_caps_lock_are_told_and_other_keys_are_not() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{PeekMessageW, PostThreadMessageW};

        let told = Rc::new(Cell::new(0));
        watch({
            let told = told.clone();
            Rc::new(move |_| told.set(told.get() + 1))
        });
        let take_all = || {
            let mut message = MSG::default();
            // SAFETY: takes the messages of this thread.
            while unsafe { PeekMessageW(&mut message, null_mut(), 0, 0, PM_REMOVE) } != 0 {}
        };
        post_for_test(&Posted::SelectedChanged);
        assert_eq!(told.take(), 1, "a new layout");
        post_for_test(&Posted::CapsLock(true));
        take_all();
        assert_eq!(told.take(), 1, "Caps Lock");
        // SAFETY: a message to this thread: the key A.
        unsafe { PostThreadMessageW(GetCurrentThreadId(), WM_KEYDOWN, 0x41, 0) };
        take_all();
        assert_eq!(told.take(), 0, "another key");
    }

    #[test]
    fn the_badge_is_there_exactly_when_there_is_a_choice_of_layouts() {
        let badge = read(None).badge;
        if layout_count(&enabled_layouts()) < 2 {
            assert_eq!(badge, "");
        } else {
            assert_eq!(badge.len(), 2, "{badge:?}");
        }
    }
}
