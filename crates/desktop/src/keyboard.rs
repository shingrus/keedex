//! What the master password fields say about the keyboard: which layout is typed on (a badge of
//! two letters, "EN", "RU", ...) and whether Caps Lock is on.
//!
//! The badge is shown only when the computer has more than one keyboard layout enabled (with one,
//! there is nothing to tell apart), and it is the first language of the layout in use, cut to two
//! letters. Neither the layout's name nor its language is logged or written anywhere.
//!
//! On macOS this is read from the Text Input Sources API (the layout in use, and the layouts that
//! are enabled and can be chosen) and from the modifier flags of the keyboard, and kept up to date:
//!
//! - `com.apple.Carbon.TISNotifySelectedKeyboardInputSourceChanged` (the distributed centre): the
//!   layout in use changed.
//! - `com.apple.Carbon.TISNotifyEnabledKeyboardInputSourcesChanged` (the distributed centre): a
//!   layout was added or removed, so the badge may appear or go.
//! - A local monitor of the events that change the modifier keys, which the window gets while it is
//!   the active one: Caps Lock was pressed.
//! - `NSApplicationDidBecomeActiveNotification`: the window came forward, and Caps Lock or the
//!   layout may have changed meanwhile, in another program.
//!
//! The Text Input Sources calls are made on the main thread only (the system insists on it): the
//! observers run there, and so does whoever calls [`current`]. Other systems have nothing to show:
//! [`current`] is empty there and [`watch`] does nothing.

/// What the password fields show.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Keyboard {
    /// Two upper-case letters, or empty (one layout, or none could be read).
    pub badge: String,
    pub caps_lock: bool,
}

/// The two letters for a layout: the first language that it lists, cut to its first two letters
/// and put in upper case ("en" is "EN", "zh-Hans" is "ZH"). Nothing if the list is empty or the
/// language does not begin with two letters.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn badge_from_languages<S: AsRef<str>>(languages: &[S]) -> Option<String> {
    let first = languages.iter().map(S::as_ref).find(|l| !l.is_empty())?;
    let letters: String = first
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .take(2)
        .collect();
    (letters.chars().count() == 2).then(|| letters.to_ascii_uppercase())
}

/// The badge to show: the layout's two letters, but only when more than one layout is enabled.
/// Empty otherwise.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn badge_to_show<S: AsRef<str>>(languages: &[S], enabled_layouts: usize) -> String {
    if enabled_layouts < 2 {
        return String::new();
    }
    badge_from_languages(languages).unwrap_or_default()
}

/// The names of the distributed notifications. The system's, except in the self-test, which uses
/// names of its own so that posting them does not tell every other program on the machine that the
/// layout changed.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub struct Names {
    pub selected_changed: &'static str,
    pub enabled_changed: &'static str,
}

impl Names {
    pub const SYSTEM: Names = Names {
        selected_changed: "com.apple.Carbon.TISNotifySelectedKeyboardInputSourceChanged",
        enabled_changed: "com.apple.Carbon.TISNotifyEnabledKeyboardInputSourcesChanged",
    };
}

/// Tell `on_change` the new state when the layout, the enabled layouts, Caps Lock or the active
/// program change. Called on the main thread, and answered there. Held for as long as the process
/// runs.
pub fn watch(on_change: impl Fn(Keyboard) + 'static) {
    watch_with(Names::SYSTEM, on_change);
}

pub fn watch_with(names: Names, on_change: impl Fn(Keyboard) + 'static) {
    #[cfg(target_os = "macos")]
    mac::watch(names, std::rc::Rc::new(on_change));
    #[cfg(not(target_os = "macos"))]
    let _ = (names, on_change);
}

/// The state now. Main thread only.
pub fn current() -> Keyboard {
    read_now(None)
}

/// The state now, with Caps Lock as an event of the keyboard says it, if there is one.
fn read_now(caps_lock: Option<bool>) -> Keyboard {
    // A self-test has the state that it says, not the one of the machine it runs on.
    #[cfg(feature = "selftest")]
    if std::env::var_os("KEEDEX_DESKTOP_SELFTEST").is_some() {
        let mut state = FAKE.lock().map(|k| k.clone()).unwrap_or_default();
        if let Some(caps_lock) = caps_lock {
            state.caps_lock = caps_lock;
        }
        return state;
    }
    real(caps_lock)
}

#[cfg(target_os = "macos")]
fn real(caps_lock: Option<bool>) -> Keyboard {
    mac::read(caps_lock)
}

#[cfg(not(target_os = "macos"))]
fn real(_caps_lock: Option<bool>) -> Keyboard {
    Keyboard::default()
}

/// What the self-test says the keyboard is.
#[cfg(feature = "selftest")]
static FAKE: std::sync::Mutex<Keyboard> = std::sync::Mutex::new(Keyboard {
    badge: String::new(),
    caps_lock: false,
});

#[cfg(feature = "selftest")]
pub fn set_fake(state: Keyboard) {
    if let Ok(mut fake) = FAKE.lock() {
        *fake = state;
    }
}

/// What the self-test can have happen (see [`post_for_test`]).
#[cfg(feature = "selftest")]
#[derive(Debug, Clone, Copy)]
pub enum Posted {
    SelectedChanged,
    EnabledChanged,
    /// A flags-changed event of the keyboard, with Caps Lock on or off, handed to the application
    /// as the system would.
    CapsLock(bool),
}

/// Make the notice or the event happen, so that the whole path from the system to the window can
/// be seen working. The distributed notices go out on the names in `names` (use names of the
/// self-test's own); the key event is handed to this process's application only.
#[cfg(all(feature = "selftest", target_os = "macos"))]
pub fn post_for_test(what: Posted, names: Names) {
    mac::post_for_test(what, names);
}

#[cfg(all(feature = "selftest", not(target_os = "macos")))]
pub fn post_for_test(_what: Posted, _names: Names) {}

#[cfg(target_os = "macos")]
mod mac {
    use std::ptr::{self, NonNull};
    use std::rc::Rc;

    use block2::RcBlock;
    use objc2_app_kit::{
        NSApplicationDidBecomeActiveNotification, NSEvent, NSEventMask, NSEventModifierFlags,
    };
    use objc2_core_foundation::{CFArray, CFBoolean, CFDictionary, CFRetained, CFString, CFType};
    use objc2_foundation::{
        NSDistributedNotificationCenter, NSNotification, NSNotificationCenter, NSOperationQueue,
        NSString,
    };

    use super::{Keyboard, Names, badge_to_show, read_now};

    type Callback = Rc<dyn Fn(Keyboard)>;

    // The Text Input Sources of the HIToolbox, which lives in the Carbon framework.
    #[link(name = "Carbon", kind = "framework")]
    unsafe extern "C" {
        /// The keyboard layout (or input mode) in use; owned by the caller. NULL if none.
        fn TISCopyCurrentKeyboardInputSource() -> *const CFType;
        /// The input sources that match `properties` (NULL: all), the enabled ones only when
        /// `include_all_installed` is false; owned by the caller. NULL on failure.
        fn TISCreateInputSourceList(
            properties: *const CFDictionary,
            include_all_installed: u8,
        ) -> *const CFArray;
        /// A property of an input source; not owned (it lives as long as the source). NULL if the
        /// source has none.
        fn TISGetInputSourceProperty(source: &CFType, key: &CFString) -> *const CFType;

        static kTISPropertyInputSourceLanguages: &'static CFString;
        static kTISPropertyInputSourceCategory: &'static CFString;
        static kTISCategoryKeyboardInputSource: &'static CFString;
        static kTISPropertyInputSourceIsSelectCapable: &'static CFString;
    }

    /// The state now: the layout, how many layouts are enabled, and Caps Lock (the keyboard's own
    /// flags are read when no event says). Main thread only.
    pub(super) fn read(caps_lock: Option<bool>) -> Keyboard {
        let badge = match (current_languages(), enabled_layouts()) {
            (Some(languages), Some(count)) => badge_to_show(&languages, count),
            _ => String::new(),
        };
        Keyboard {
            badge,
            caps_lock: caps_lock.unwrap_or_else(|| {
                NSEvent::modifierFlags_class().contains(NSEventModifierFlags::CapsLock)
            }),
        }
    }

    /// The languages of the layout in use, as the system lists them.
    fn current_languages() -> Option<Vec<String>> {
        // SAFETY: no arguments; a call from the main thread, as the system requires.
        let source = unsafe { TISCopyCurrentKeyboardInputSource() };
        // SAFETY: the pointer is NULL or a CF object that this call owns, released when `source`
        // is dropped.
        let source = unsafe { CFRetained::from_raw(NonNull::new(source.cast_mut())?) };
        let languages = property(&source, unsafe { kTISPropertyInputSourceLanguages })?;
        let languages = languages.downcast_ref::<CFArray>()?;
        // SAFETY: the languages of an input source are an array of strings.
        let languages = unsafe { languages.cast_unchecked::<CFString>() };
        Some(
            (0..languages.len())
                .filter_map(|i| languages.get(i))
                .map(|language| language.to_string())
                .collect(),
        )
    }

    /// How many keyboard layouts (and input modes) are enabled and can be chosen.
    fn enabled_layouts() -> Option<usize> {
        // SAFETY: NULL for no filter, and false for the enabled sources only; a call from the main
        // thread.
        let list = unsafe { TISCreateInputSourceList(ptr::null(), 0) };
        // SAFETY: the pointer is NULL or an array that this call owns, released when `list` is
        // dropped.
        let list = unsafe { CFRetained::from_raw(NonNull::new(list.cast_mut())?) };
        // SAFETY: the list holds input sources, which are CF objects.
        let sources = unsafe { list.cast_unchecked::<CFType>() };
        let keyboards = (0..sources.len())
            .filter_map(|i| sources.get(i))
            .filter(|source| {
                // SAFETY: the keys are the system's constants.
                let (category, selectable) = unsafe {
                    (
                        property(source, kTISPropertyInputSourceCategory),
                        property(source, kTISPropertyInputSourceIsSelectCapable),
                    )
                };
                category
                    .and_then(|c| c.downcast_ref::<CFString>())
                    .is_some_and(|c| *c == **unsafe { &kTISCategoryKeyboardInputSource })
                    && selectable
                        .and_then(|s| s.downcast_ref::<CFBoolean>())
                        .is_some_and(CFBoolean::value)
            })
            .count();
        Some(keyboards)
    }

    /// A property of an input source, if it has it.
    fn property<'a>(source: &'a CFType, key: &CFString) -> Option<&'a CFType> {
        // SAFETY: `source` is an input source and `key` a CFString; the value is not owned: it
        // lives as long as the source does.
        unsafe { TISGetInputSourceProperty(source, key).as_ref() }
    }

    pub(super) fn watch(names: Names, on_change: Callback) {
        // Every event reads the whole state again (a key that only moves Shift costs a read, which
        // is cheap): what is told is never older than the event.
        let tell = move |caps_lock: Option<bool>| {
            // Nothing may unwind into the system's code.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                on_change(read_now(caps_lock));
            }));
        };
        let tell = Rc::new(tell);

        // The layout in use, and the layouts there are: the distributed centre, on the main queue.
        let distributed = NSDistributedNotificationCenter::defaultCenter();
        for name in [names.selected_changed, names.enabled_changed] {
            let tell = tell.clone();
            observe(&distributed, &NSString::from_str(name), move || tell(None));
        }

        // The window came forward: everything may have changed while it was behind.
        let center = NSNotificationCenter::defaultCenter();
        // SAFETY: the static is the system's notification name.
        let active = unsafe { NSApplicationDidBecomeActiveNotification };
        {
            let tell = tell.clone();
            observe(&center, active, move || tell(None));
        }

        // Caps Lock, while the window is the active one.
        let flags = RcBlock::new({
            let tell = tell.clone();
            move |event: NonNull<NSEvent>| -> *mut NSEvent {
                // SAFETY: the event is alive while the handler runs.
                let flags = unsafe { event.as_ref() }.modifierFlags();
                tell(Some(flags.contains(NSEventModifierFlags::CapsLock)));
                event.as_ptr()
            }
        });
        // SAFETY: the block returns the event it was given, which is a valid pointer. It runs on
        // the main thread.
        let monitor = unsafe {
            NSEvent::addLocalMonitorForEventsMatchingMask_handler(NSEventMask::FlagsChanged, &flags)
        };
        // The monitor and its block stay for as long as the process lives; neither is removed.
        std::mem::forget(monitor);
        std::mem::forget(flags);
    }

    /// Make the notice or the event happen (the self-test).
    #[cfg(feature = "selftest")]
    pub(super) fn post_for_test(what: super::Posted, names: Names) {
        use objc2::MainThreadMarker;
        use objc2_app_kit::{NSApplication, NSEventType};
        use objc2_foundation::NSPoint;
        match what {
            super::Posted::SelectedChanged => {
                // SAFETY: a name, and no object.
                unsafe {
                    NSDistributedNotificationCenter::defaultCenter().postNotificationName_object(
                        &NSString::from_str(names.selected_changed),
                        None,
                    );
                }
            }
            super::Posted::EnabledChanged => {
                // SAFETY: a name, and no object.
                unsafe {
                    NSDistributedNotificationCenter::defaultCenter().postNotificationName_object(
                        &NSString::from_str(names.enabled_changed),
                        None,
                    );
                }
            }
            super::Posted::CapsLock(on) => {
                let Some(mtm) = MainThreadMarker::new() else {
                    return;
                };
                let flags = if on {
                    NSEventModifierFlags::CapsLock
                } else {
                    NSEventModifierFlags::empty()
                };
                // The key code of Caps Lock.
                let event = NSEvent::keyEventWithType_location_modifierFlags_timestamp_windowNumber_context_characters_charactersIgnoringModifiers_isARepeat_keyCode(
                    NSEventType::FlagsChanged,
                    NSPoint::new(0.0, 0.0),
                    flags,
                    0.0,
                    0,
                    None,
                    &NSString::from_str(""),
                    &NSString::from_str(""),
                    false,
                    57,
                );
                if let Some(event) = event {
                    NSApplication::sharedApplication(mtm).sendEvent(&event);
                }
            }
        }
    }

    fn observe(
        center: &NSNotificationCenter,
        name: &objc2_foundation::NSNotificationName,
        tell: impl Fn() + 'static,
    ) {
        let block = RcBlock::new(move |_note: NonNull<NSNotification>| tell());
        // SAFETY: the block is `Fn` and owns what it uses. The queue is the main one, so the block
        // runs on the main thread.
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_badge_is_the_first_two_letters_of_the_first_language_in_capitals() {
        assert_eq!(badge_from_languages(&["en"]).as_deref(), Some("EN"));
        assert_eq!(badge_from_languages(&["ru", "uk"]).as_deref(), Some("RU"));
        assert_eq!(badge_from_languages(&["de-CH"]).as_deref(), Some("DE"));
        assert_eq!(badge_from_languages(&["zh-Hans"]).as_deref(), Some("ZH"));
        assert_eq!(badge_from_languages(&["EN"]).as_deref(), Some("EN"));
        // A three-letter code is cut to two, as asked.
        assert_eq!(badge_from_languages(&["ckb"]).as_deref(), Some("CK"));
    }

    #[test]
    fn a_language_that_is_not_two_letters_gives_no_badge() {
        assert_eq!(badge_from_languages::<&str>(&[]), None);
        assert_eq!(badge_from_languages(&[""]), None);
        assert_eq!(badge_from_languages(&["e"]), None);
        assert_eq!(badge_from_languages(&["1x"]), None);
        assert_eq!(badge_from_languages(&["-en"]), None);
        // Empty entries are passed over; the first real one counts.
        assert_eq!(badge_from_languages(&["", "fr"]).as_deref(), Some("FR"));
    }

    #[test]
    fn the_badge_is_hidden_unless_there_are_two_layouts_or_more() {
        assert_eq!(badge_to_show(&["en"], 0), "");
        assert_eq!(badge_to_show(&["en"], 1), "");
        assert_eq!(badge_to_show(&["en"], 2), "EN");
        assert_eq!(badge_to_show(&["ru"], 5), "RU");
        // Many layouts, but the one in use cannot be read: nothing is shown.
        assert_eq!(badge_to_show::<&str>(&[], 3), "");
    }
}
