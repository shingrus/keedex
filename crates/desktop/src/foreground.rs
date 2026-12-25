//! Bring the window in front of the person: a browser asks to be connected, or for the database
//! to be unlocked. Only the window moves: no screen, form or sheet changes, and it is no
//! activity for the automatic lock. A window that is closed (the app is leaving) stays closed.

use slint::ComponentHandle;

use crate::MainWindow;

pub fn bring_forward(ui: &MainWindow) {
    ui.window().set_minimized(false);
    #[cfg(target_os = "macos")]
    macos::activate(ui);
}

#[cfg(target_os = "macos")]
mod macos {
    use objc2::runtime::NSObjectProtocol;
    use objc2::{MainThreadMarker, sel};
    use objc2_app_kit::NSApplication;

    use crate::MainWindow;

    /// Another application is in front when a browser asks: ask to be the active one, and put
    /// the window in front. (From macOS 14 the system may refuse the first; the second still
    /// shows the window.)
    pub(super) fn activate(ui: &MainWindow) {
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        let app = NSApplication::sharedApplication(mtm);
        if app.respondsToSelector(sel!(activate)) {
            app.activate();
        } else {
            // macOS 13 and earlier.
            #[allow(deprecated)]
            app.activateIgnoringOtherApps(true);
        }
        order_front(ui);
    }

    #[cfg(feature = "winit-hooks")]
    fn order_front(ui: &MainWindow) {
        use objc2_app_kit::NSView;
        use slint::ComponentHandle;
        use slint::winit_030::WinitWindowAccessor;
        use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let window = ui
            .window()
            .with_winit_window(|w| match w.window_handle().ok()?.as_raw() {
                // SAFETY: the view is the window's own, alive while `w` is.
                RawWindowHandle::AppKit(h) => {
                    unsafe { h.ns_view.cast::<NSView>().as_ref() }.window()
                }
                _ => None,
            })
            .flatten();
        if let Some(window) = window
            && window.isVisible()
        {
            window.makeKeyAndOrderFront(None);
            window.orderFrontRegardless();
        }
    }

    #[cfg(not(feature = "winit-hooks"))]
    fn order_front(_ui: &MainWindow) {}
}
