//! The native menu bar, read and driven the way AppKit does it (macOS): `NSApp.mainMenu`, item by
//! item (title, key equivalent, enabled), a menu item performed as a click does
//! (`performActionForItemAtIndex:`), and a key event handed to `NSApp.sendEvent:` as the window
//! system would, which is the route a typed Cmd+key takes (the menu's key equivalents first, the
//! window after). Not a mock: the items are the ones muda made for the `MenuBar` of the window.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub title: String,
    /// The key equivalent as the menu shows it ("⌘L", "⇧⌘Z"), empty for none.
    pub key: String,
    pub enabled: bool,
    pub separator: bool,
    /// `Some` for an item with a submenu (its items).
    pub children: Option<Vec<Item>>,
}

impl Item {
    pub fn child(&self, title: &str) -> Option<&Item> {
        self.children.as_ref()?.iter().find(|c| c.title == title)
    }
}

/// The menus of the menu bar, the application menu first.
pub fn bar() -> Vec<Item> {
    imp::bar()
}

/// The item at `path` (the top menu's title first).
pub fn find<'a>(bar: &'a [Item], path: &[&str]) -> Option<&'a Item> {
    let (first, rest) = path.split_first()?;
    let mut item = bar.iter().find(|i| i.title == *first)?;
    for title in rest {
        item = item.child(title)?;
    }
    Some(item)
}

/// Click the item at `path`: false if there is none or it is disabled.
pub fn perform(path: &[&str]) -> bool {
    imp::perform(path)
}

/// Hand a key-down of `letter` with Command to the application, as the window system
/// does. Whether anything took it is not said: the caller looks at what happened.
pub fn key_down(letter: char) -> bool {
    imp::key_down(letter)
}

/// The menu bar as text, one item a line, indented by depth: `title  key  on/off`.
pub fn dump(bar: &[Item]) -> String {
    fn walk(items: &[Item], depth: usize, out: &mut String) {
        for item in items {
            let pad = "    ".repeat(depth);
            if item.separator {
                out.push_str(&format!("{pad}----\n"));
                continue;
            }
            out.push_str(&format!(
                "{pad}{}{}{}\n",
                item.title,
                if item.key.is_empty() {
                    String::new()
                } else {
                    format!("    {}", item.key)
                },
                if item.enabled { "" } else { "    (disabled)" }
            ));
            if let Some(children) = &item.children {
                walk(children, depth + 1, out);
            }
        }
    }
    let mut out = String::new();
    walk(bar, 0, &mut out);
    out
}

#[cfg(target_os = "macos")]
mod imp {
    use objc2::MainThreadMarker;
    use objc2::rc::Retained;
    use objc2_app_kit::{
        NSApplication, NSEvent, NSEventModifierFlags, NSEventType, NSMenu, NSMenuItem,
    };
    use objc2_foundation::{NSPoint, NSString};

    use super::Item;

    fn main_menu() -> Option<Retained<NSMenu>> {
        let mtm = MainThreadMarker::new()?;
        NSApplication::sharedApplication(mtm).mainMenu()
    }

    fn key_text(item: &NSMenuItem) -> String {
        let key = item.keyEquivalent().to_string();
        if key.is_empty() {
            return key;
        }
        let mask = item.keyEquivalentModifierMask();
        let mut text = String::new();
        if mask.contains(NSEventModifierFlags::Control) {
            text.push('⌃');
        }
        if mask.contains(NSEventModifierFlags::Option) {
            text.push('⌥');
        }
        if mask.contains(NSEventModifierFlags::Shift) {
            text.push('⇧');
        }
        if mask.contains(NSEventModifierFlags::Command) {
            text.push('⌘');
        }
        text.push_str(&key.to_uppercase());
        text
    }

    fn read(menu: &NSMenu) -> Vec<Item> {
        menu.itemArray()
            .iter()
            .map(|item| Item {
                title: item.title().to_string(),
                key: key_text(&item),
                enabled: item.isEnabled(),
                separator: item.isSeparatorItem(),
                children: item.submenu().map(|sub| read(&sub)),
            })
            .collect()
    }

    pub fn bar() -> Vec<Item> {
        main_menu().map(|menu| read(&menu)).unwrap_or_default()
    }

    pub fn perform(path: &[&str]) -> bool {
        let Some(mut menu) = main_menu() else {
            return false;
        };
        for (depth, title) in path.iter().enumerate() {
            let items = menu.itemArray();
            let Some(index) = items.iter().position(|i| i.title().to_string() == *title) else {
                return false;
            };
            let item = items.objectAtIndex(index);
            if depth + 1 == path.len() {
                if !item.isEnabled() {
                    return false;
                }
                menu.performActionForItemAtIndex(index as isize);
                return true;
            }
            let Some(sub) = item.submenu() else {
                return false;
            };
            menu = sub;
        }
        false
    }

    /// The key code of a letter on the ANSI layout (the event carries the characters as well).
    fn key_code(letter: char) -> u16 {
        match letter {
            'a' => 0,
            's' => 1,
            'd' => 2,
            'f' => 3,
            'h' => 4,
            'g' => 5,
            'z' => 6,
            'x' => 7,
            'c' => 8,
            'v' => 9,
            'b' => 11,
            'q' => 12,
            'w' => 13,
            'e' => 14,
            'r' => 15,
            'y' => 16,
            't' => 17,
            'o' => 31,
            'u' => 32,
            'i' => 34,
            'p' => 35,
            'l' => 37,
            'j' => 38,
            'k' => 40,
            'n' => 45,
            'm' => 46,
            _ => 0,
        }
    }

    pub fn key_down(letter: char) -> bool {
        let Some(mtm) = MainThreadMarker::new() else {
            return false;
        };
        let app = NSApplication::sharedApplication(mtm);
        let window_number = app
            .windows()
            .iter()
            .find(|w| w.isVisible())
            .map_or(0, |w| w.windowNumber());
        let flags = NSEventModifierFlags::Command;
        let text = letter.to_string();
        let event = NSEvent::keyEventWithType_location_modifierFlags_timestamp_windowNumber_context_characters_charactersIgnoringModifiers_isARepeat_keyCode(
            NSEventType::KeyDown,
            NSPoint::new(0.0, 0.0),
            flags,
            0.0,
            window_number,
            None,
            &NSString::from_str(&text),
            &NSString::from_str(&text),
            false,
            key_code(letter),
        );
        match event {
            Some(event) => {
                app.sendEvent(&event);
                true
            }
            None => false,
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::Item;

    pub fn bar() -> Vec<Item> {
        Vec::new()
    }

    pub fn perform(_path: &[&str]) -> bool {
        false
    }

    pub fn key_down(_letter: char) -> bool {
        false
    }
}
