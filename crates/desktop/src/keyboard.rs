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
//! How many layouts are enabled is asked of the system only at the start, when the enabled sources
//! change and when the window comes forward; every other event (a key that moves Shift is one) uses
//! the number kept. A plain layout counts by itself. The input modes of an input method count by
//! the method and the language they are for: two modes for different languages (the Japanese and
//! the Chinese ones of one method, say) are two layouts, and the badge is shown, since the person
//! types in two languages; two modes of the same language (Hiragana and Katakana of one method)
//! are one, since they do not tell one keyboard from another. See [`layout_count`].
//!
//! The Text Input Sources calls are made on the main thread only (the system insists on it): the
//! observers run there, and so does whoever calls [`current`].
//!
//! On Windows (see `win`) it is the layout of the main thread, the list of the loaded layouts and the
//! state of the Caps Lock key, read again when the layout changes, when Caps Lock is pressed and
//! when the window comes forward.
//!
//! Other systems have nothing to show: [`current`] is empty there and [`watch`] does nothing.

#[cfg(windows)]
mod win;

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
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
pub fn badge_from_languages<S: AsRef<str>>(languages: &[S]) -> Option<String> {
    let first = languages.iter().map(S::as_ref).find(|l| !l.is_empty())?;
    let letters: String = first
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .take(2)
        .collect();
    (letters.chars().count() == 2).then(|| letters.to_ascii_uppercase())
}

/// An enabled input source, as far as counting the layouts goes.
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
#[derive(Debug, Clone)]
pub struct InputSource {
    /// The source's own id ("com.apple.keylayout.US").
    pub id: String,
    /// The bundle id of the input method, for an input mode (one of the modes of a method).
    pub method: Option<String>,
    /// The languages it lists, the first one being its primary language.
    pub languages: Vec<String>,
}

/// How many keyboard layouts the person can tell apart: a plain layout counts by its id, an input
/// mode by its input method and its primary language (the first it lists).
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
pub fn layout_count(sources: &[InputSource]) -> usize {
    let mut seen = std::collections::HashSet::new();
    for source in sources {
        let key = match &source.method {
            Some(method) => format!(
                "mode:{method}:{}",
                source.languages.first().map_or("", String::as_str)
            ),
            None => format!("layout:{}", source.id),
        };
        seen.insert(key);
    }
    seen.len()
}

/// The badge to show: the layout's two letters, but only when more than one layout is enabled.
/// Empty otherwise.
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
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
    #[cfg(windows)]
    {
        let _ = names;
        win::watch(std::rc::Rc::new(on_change));
    }
    #[cfg(not(any(target_os = "macos", windows)))]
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

#[cfg(windows)]
fn real(caps_lock: Option<bool>) -> Keyboard {
    win::read(caps_lock)
}

#[cfg(not(any(target_os = "macos", windows)))]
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
#[cfg(any(feature = "selftest", all(test, windows)))]
#[derive(Debug, Clone, Copy)]
#[cfg_attr(not(feature = "selftest"), allow(dead_code))]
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

/// (The key message of Windows does not say whether Caps Lock is on, the keyboard does: here the
/// self-test's own.)
#[cfg(all(feature = "selftest", windows))]
pub fn post_for_test(what: Posted, _names: Names) {
    if let Posted::CapsLock(on) = what
        && let Ok(mut fake) = FAKE.lock()
    {
        fake.caps_lock = on;
    }
    win::post_for_test(&what);
}

#[cfg(all(feature = "selftest", not(any(target_os = "macos", windows))))]
pub fn post_for_test(_what: Posted, _names: Names) {}

#[cfg(target_os = "macos")]
mod mac {
    use std::cell::Cell;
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

    use super::{InputSource, Keyboard, Names, badge_to_show, layout_count, read_now};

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
        static kTISPropertyInputSourceID: &'static CFString;
        static kTISPropertyInputSourceType: &'static CFString;
        static kTISPropertyBundleID: &'static CFString;
        static kTISTypeKeyboardInputMode: &'static CFString;
    }

    thread_local! {
        /// How many layouts are enabled, as last asked of the system (main thread only, as every
        /// call here is); `None` until asked, and after the enabled sources changed.
        static ENABLED: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// The number kept, or the system's answer if there is none yet.
    fn enabled_layouts_kept() -> Option<usize> {
        if let Some(count) = ENABLED.with(Cell::get) {
            return Some(count);
        }
        let count = enabled_layouts()?;
        ENABLED.with(|kept| kept.set(Some(count)));
        Some(count)
    }

    /// The enabled sources changed, or the window came forward: ask the system again next time.
    fn forget_enabled_layouts() {
        ENABLED.with(|kept| kept.set(None));
    }

    /// The state now: the layout, how many layouts are enabled, and Caps Lock (the keyboard's own
    /// flags are read when no event says). Main thread only.
    pub(super) fn read(caps_lock: Option<bool>) -> Keyboard {
        let badge = match (current_languages(), enabled_layouts_kept()) {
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
        languages_of(&source)
    }

    /// The languages of an input source, as the system lists them.
    fn languages_of(source: &CFType) -> Option<Vec<String>> {
        let languages = property(source, unsafe { kTISPropertyInputSourceLanguages })?;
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

    /// How many keyboard layouts are enabled and can be chosen (see [`layout_count`]).
    fn enabled_layouts() -> Option<usize> {
        // SAFETY: NULL for no filter, and false for the enabled sources only; a call from the main
        // thread.
        let list = unsafe { TISCreateInputSourceList(ptr::null(), 0) };
        // SAFETY: the pointer is NULL or an array that this call owns, released when `list` is
        // dropped.
        let list = unsafe { CFRetained::from_raw(NonNull::new(list.cast_mut())?) };
        // SAFETY: the list holds input sources, which are CF objects.
        let sources = unsafe { list.cast_unchecked::<CFType>() };
        let keyboards: Vec<InputSource> = (0..sources.len())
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
            .filter_map(|source| {
                // SAFETY: the keys are the system's constants.
                let (id, kind, bundle) = unsafe {
                    (
                        property(&source, kTISPropertyInputSourceID),
                        property(&source, kTISPropertyInputSourceType),
                        property(&source, kTISPropertyBundleID),
                    )
                };
                let text = |value: Option<&CFType>| {
                    value
                        .and_then(|v| v.downcast_ref::<CFString>())
                        .map(|s| s.to_string())
                };
                let is_mode = text(kind)
                    .is_some_and(|k| k == unsafe { kTISTypeKeyboardInputMode }.to_string());
                // A mode is told by its input method's bundle; without one, it is a plain source.
                Some(InputSource {
                    id: text(id)?,
                    method: if is_mode { text(bundle) } else { None },
                    languages: languages_of(&source).unwrap_or_default(),
                })
            })
            .collect();
        Some(layout_count(&keyboards))
    }

    /// A property of an input source, if it has it.
    fn property<'a>(source: &'a CFType, key: &CFString) -> Option<&'a CFType> {
        // SAFETY: `source` is an input source and `key` a CFString; the value is not owned: it
        // lives as long as the source does.
        unsafe { TISGetInputSourceProperty(source, key).as_ref() }
    }

    pub(super) fn watch(names: Names, on_change: Callback) {
        // Every event reads the state again, but the number of enabled layouts only where it can
        // have changed (a key that only moves Shift costs no call to the system for it).
        // `forget`: the number of enabled layouts is asked of the system again.
        let tell = move |caps_lock: Option<bool>, forget: bool| {
            if forget {
                forget_enabled_layouts();
            }
            // Nothing may unwind into the system's code.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                on_change(read_now(caps_lock));
            }));
        };
        let tell = Rc::new(tell);

        // The layout in use, and the layouts there are: the distributed centre, on the main queue.
        let distributed = NSDistributedNotificationCenter::defaultCenter();
        for (name, forget) in [
            (names.selected_changed, false),
            (names.enabled_changed, true),
        ] {
            let tell = tell.clone();
            observe(&distributed, &NSString::from_str(name), move || {
                tell(None, forget);
            });
        }

        // The window came forward: everything may have changed while it was behind.
        let center = NSNotificationCenter::defaultCenter();
        // SAFETY: the static is the system's notification name.
        let active = unsafe { NSApplicationDidBecomeActiveNotification };
        {
            let tell = tell.clone();
            observe(&center, active, move || tell(None, true));
        }

        // Caps Lock, while the window is the active one.
        let flags = RcBlock::new({
            let tell = tell.clone();
            move |event: NonNull<NSEvent>| -> *mut NSEvent {
                // SAFETY: the event is alive while the handler runs.
                let flags = unsafe { event.as_ref() }.modifierFlags();
                tell(Some(flags.contains(NSEventModifierFlags::CapsLock)), false);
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

    fn source(id: &str, method: Option<&str>, languages: &[&str]) -> InputSource {
        InputSource {
            id: id.into(),
            method: method.map(Into::into),
            languages: languages.iter().map(|l| (*l).into()).collect(),
        }
    }

    #[test]
    fn plain_layouts_count_by_id_and_modes_by_method_and_primary_language() {
        // Two plain layouts: two.
        let plain = [
            source("com.apple.keylayout.US", None, &["en"]),
            source("com.apple.keylayout.Russian", None, &["ru"]),
        ];
        assert_eq!(layout_count(&plain), 2);
        // The same layout twice (as the system may list it) is one.
        assert_eq!(layout_count(&[plain[0].clone(), plain[0].clone()]), 1);
        // Two modes of one method for the same language (Hiragana and Katakana): one.
        let same = [
            source("im.Kana", Some("im"), &["ja"]),
            source("im.Katakana", Some("im"), &["ja"]),
        ];
        assert_eq!(layout_count(&same), 1);
        // Two modes of one method for two languages: two.
        let two = [
            source("im.Pinyin", Some("im"), &["zh-Hans"]),
            source("im.Kana", Some("im"), &["ja"]),
        ];
        assert_eq!(layout_count(&two), 2);
        // The same language from two methods: two.
        let methods = [
            source("a.Pinyin", Some("a"), &["zh-Hans"]),
            source("b.Pinyin", Some("b"), &["zh-Hans"]),
        ];
        assert_eq!(layout_count(&methods), 2);
        // A mode and a plain layout of the same language: two (the person switches between them).
        assert_eq!(
            layout_count(&[plain[0].clone(), source("im.En", Some("im"), &["en"])]),
            2
        );
        // The first language is the primary one; a mode without languages still counts once.
        let many = [
            source("im.A", Some("im"), &["ja", "en"]),
            source("im.B", Some("im"), &["ja"]),
            source("im.C", Some("im"), &[]),
        ];
        assert_eq!(layout_count(&many), 2);
        assert_eq!(layout_count(&[]), 0);
    }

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
