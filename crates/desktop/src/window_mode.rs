//! The two sizes of the window: a small fixed one for the screens before a database is open
//! (first run, create, unlock), and the main one once it is.
//!
//! Opening a database grows the window to the size the main window had last in this run (1180×720
//! the first time), around the same centre and inside the screen it is on; locking brings the
//! small one back, around the centre the big one had.
//!
//! # What was found out about Slint 1.19 and winit 0.30, and why it is done this way
//!
//! * The `Window` element's `min-width`, `max-width`, … reach the window system through
//!   `WinitWindowAdapter::update_window_properties`, and that is not run when a property changes
//!   but one event-loop turn later (a zero-delay single-shot timer). A `set_size` made in the same
//!   turn as the property change meets the old limits: growing from the fixed small window (whose
//!   maximum is its own size) is clamped to the small size, and shrinking from the main window is
//!   held at its minimum of 860 points. The adapter then "adjusts" the size to the new limits one
//!   turn later, which would be a second, visible jump (and anchored at the old top-left corner).
//! * `Window::set_size` takes an *inner* size, `Window::set_position` the *outer* corner, and
//!   Slint knows neither the decorations nor the screen. The screen (`current_monitor`), the outer
//!   size and the decorations come from the winit window, reached through the unstable
//!   `with_winit_window` accessor, which is why this needs the `winit-hooks` feature (without it
//!   the size changes in place, with no placement).
//! * winit 0.30 has no "work area": the monitor's rectangle includes the menu bar and the Dock
//!   (macOS) or the taskbar (Windows). The usable area is approximated by fixed margins
//!   ([`insets`]).
//! * The size takes effect natively at once on macOS, but the `Resized` event that tells Slint
//!   comes later in the same loop turn, so for a moment the window item still has the old size.
//!
//! The order is therefore, all in one turn, on the UI thread (see `App::set_screen`):
//!
//! 1. lift the native limits (resizable, no minimum, no maximum), so that nothing clamps the next
//!    step;
//! 2. ask for the new size and position;
//! 3. set the limits of the new kind of window natively (the same values the `.slint` file
//!    declares, which the adapter would apply one turn later; they agree, so that later step
//!    changes nothing);
//! 4. only then change the screen that is shown.
//!
//! The window item keeps its old size until the `Resized` event arrives, and a frame could be
//! drawn in between. `main.slint` therefore shows a screen only while the window's own width says
//! it is the right kind (`compact-size`): in that moment nothing but the background is drawn,
//! never the main layout squeezed into the small window or the small card in the big one.

// Without the winit accessor there is no screen to place the window on: the geometry below is
// then unused (the window is only resized in place).
#![cfg_attr(not(feature = "winit-hooks"), allow(dead_code))]

use slint::ComponentHandle;

use crate::MainWindow;

/// Which of the two windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// First run, create, unlock: small and not resizable.
    Compact,
    /// A database is open.
    Main,
}

/// A rectangle in physical pixels, in the system's global screen coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

/// Margins to keep clear at the edges of a screen, in physical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Insets {
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub left: i32,
}

/// The part of a screen a window may use.
pub fn usable_area(screen: Rect, insets: Insets) -> Rect {
    Rect {
        x: screen.x + insets.left,
        y: screen.y + insets.top,
        w: (screen.w - insets.left - insets.right).max(0),
        h: (screen.h - insets.top - insets.bottom).max(0),
    }
}

/// Where a window of outer size `want` goes when it replaces `current` around the same centre,
/// inside `area`. A size larger than the area is cut down to it, but never below `min`; a window
/// that cannot fit even so is put at the area's top-left corner.
pub fn resize_around_centre(current: Rect, want: (i32, i32), min: (i32, i32), area: Rect) -> Rect {
    let w = want.0.min(area.w).max(min.0);
    let h = want.1.min(area.h).max(min.1);
    let centre_x = current.x + current.w / 2;
    let centre_y = current.y + current.h / 2;
    Rect {
        x: fit(centre_x - w / 2, w, area.x, area.w),
        y: fit(centre_y - h / 2, h, area.y, area.h),
        w,
        h,
    }
}

/// `start` moved to lie within `[area_start, area_start + area_len)` for a length of `len`.
fn fit(start: i32, len: i32, area_start: i32, area_len: i32) -> i32 {
    if len >= area_len {
        area_start
    } else {
        start.clamp(area_start, area_start + area_len - len)
    }
}

/// What to keep clear at the edges of a screen, for lack of a work-area query: the menu bar
/// (and the notch) at the top and the Dock at the bottom on macOS, the taskbar at the bottom on
/// Windows. In logical points, scaled to physical pixels by the caller's scale factor.
fn insets(scale: f64) -> Insets {
    let (top, bottom) = if cfg!(target_os = "macos") {
        (38.0, 80.0)
    } else if cfg!(windows) {
        (0.0, 48.0)
    } else {
        (32.0, 0.0)
    };
    Insets {
        top: (top * scale).round() as i32,
        bottom: (bottom * scale).round() as i32,
        ..Insets::default()
    }
}

/// The sizes of the two windows in logical points, from the theme (the single place they are
/// written down): `(width, height)` of the small window, of the main window by default, and the
/// smallest main window.
pub fn compact_size(ui: &MainWindow) -> (f64, f64) {
    let theme = ui.global::<crate::Theme>();
    (
        f64::from(theme.get_compact_width()),
        f64::from(theme.get_compact_height()),
    )
}

pub fn main_default_size(ui: &MainWindow) -> (f64, f64) {
    let theme = ui.global::<crate::Theme>();
    (
        f64::from(theme.get_main_width()),
        f64::from(theme.get_main_height()),
    )
}

fn main_min_size(ui: &MainWindow) -> (f64, f64) {
    let theme = ui.global::<crate::Theme>();
    (
        f64::from(theme.get_main_min_width()),
        f64::from(theme.get_main_min_height()),
    )
}

/// The size of the main window, to bring it back later: its inner size in logical points. `None`
/// while it is maximised or full screen, when its size is the screen's and not the user's.
pub fn current_main_size(ui: &MainWindow) -> Option<(f64, f64)> {
    let window = ui.window();
    if window.is_maximized() || window.is_fullscreen() {
        return None;
    }
    let size = window.size().to_logical(window.scale_factor());
    Some((f64::from(size.width), f64::from(size.height)))
}

/// Make the window the kind `to`: its size, its place and its limits (see the module notes).
/// `main` is the inner size, in logical points, the main window gets.
pub fn switch(ui: &MainWindow, to: Mode, main: (f64, f64)) {
    let window = ui.window();
    // A maximised or full-screen window has no size of its own to change.
    if window.is_fullscreen() {
        window.set_fullscreen(false);
    }
    if window.is_maximized() {
        window.set_maximized(false);
    }
    let (min, want) = match to {
        Mode::Compact => (compact_size(ui), compact_size(ui)),
        Mode::Main => {
            let min = main_min_size(ui);
            (min, (main.0.max(min.0), main.1.max(min.1)))
        }
    };
    let placed = place(ui, to, min, want);
    let (size, position) = match placed {
        Some((size, position)) => (size, Some(position)),
        None => (want, None),
    };
    window.set_size(slint::LogicalSize::new(size.0 as f32, size.1 as f32));
    if let Some(position) = position {
        window.set_position(position);
    }
    #[cfg(feature = "winit-hooks")]
    set_limits(ui, to, min);
}

/// The inner size and the outer position the window gets, from the screen it is on. `None` when
/// the window system does not say (not shown yet, no screen) or without the winit accessor.
#[cfg(not(feature = "winit-hooks"))]
fn place(
    _ui: &MainWindow,
    _to: Mode,
    _min: (f64, f64),
    _want: (f64, f64),
) -> Option<((f64, f64), slint::PhysicalPosition)> {
    None
}

#[cfg(feature = "winit-hooks")]
fn place(
    ui: &MainWindow,
    _to: Mode,
    min: (f64, f64),
    want: (f64, f64),
) -> Option<((f64, f64), slint::PhysicalPosition)> {
    use slint::winit_030::WinitWindowAccessor;

    let scale = f64::from(ui.window().scale_factor());
    ui.window()
        .with_winit_window(|w| {
            // The limits are lifted first, so that nothing clamps what follows.
            w.set_resizable(true);
            w.set_min_inner_size(None::<slint::winit_030::winit::dpi::Size>);
            w.set_max_inner_size(None::<slint::winit_030::winit::dpi::Size>);

            let position = w.outer_position().ok()?;
            let outer = w.outer_size();
            let inner = w.inner_size();
            let monitor = w.current_monitor()?;
            let (monitor_position, monitor_size) = (monitor.position(), monitor.size());
            // What the decorations add to the inner size, in physical pixels.
            let extra_w = outer.width as i32 - inner.width as i32;
            let extra_h = outer.height as i32 - inner.height as i32;
            let physical = |logical: f64| (logical * scale).round() as i32;
            let area = usable_area(
                Rect {
                    x: monitor_position.x,
                    y: monitor_position.y,
                    w: monitor_size.width as i32,
                    h: monitor_size.height as i32,
                },
                insets(monitor.scale_factor()),
            );
            let placed = resize_around_centre(
                Rect {
                    x: position.x,
                    y: position.y,
                    w: outer.width as i32,
                    h: outer.height as i32,
                },
                (physical(want.0) + extra_w, physical(want.1) + extra_h),
                (physical(min.0) + extra_w, physical(min.1) + extra_h),
                area,
            );
            Some((
                (
                    f64::from(placed.w - extra_w) / scale,
                    f64::from(placed.h - extra_h) / scale,
                ),
                slint::PhysicalPosition::new(placed.x, placed.y),
            ))
        })
        .flatten()
}

/// The limits of the new window, natively (see the module notes): the small one cannot be
/// resized, the main one can, down to its minimum.
#[cfg(feature = "winit-hooks")]
fn set_limits(ui: &MainWindow, to: Mode, min: (f64, f64)) {
    use slint::winit_030::WinitWindowAccessor;
    use slint::winit_030::winit::dpi::{LogicalSize, Size};

    ui.window().with_winit_window(|w| {
        let min = Size::from(LogicalSize::new(min.0, min.1));
        match to {
            Mode::Compact => {
                w.set_resizable(false);
                w.set_min_inner_size(Some(min));
                w.set_max_inner_size(Some(min));
            }
            Mode::Main => {
                w.set_resizable(true);
                w.set_min_inner_size(Some(min));
            }
        }
    });
}

/// Whether the whole window (decorations included) lies inside the screen it is on. `None` when
/// the window system does not say.
#[cfg(all(feature = "selftest", feature = "winit-hooks"))]
pub fn inside_screen(ui: &MainWindow) -> Option<bool> {
    use slint::winit_030::WinitWindowAccessor;

    ui.window()
        .with_winit_window(|w| {
            let position = w.outer_position().ok()?;
            let size = w.outer_size();
            let monitor = w.current_monitor()?;
            let (origin, extent) = (monitor.position(), monitor.size());
            Some(
                position.x >= origin.x
                    && position.y >= origin.y
                    && position.x + size.width as i32 <= origin.x + extent.width as i32
                    && position.y + size.height as i32 <= origin.y + extent.height as i32,
            )
        })
        .flatten()
}

#[cfg(all(feature = "selftest", not(feature = "winit-hooks")))]
pub fn inside_screen(_ui: &MainWindow) -> Option<bool> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCREEN: Rect = Rect {
        x: 0,
        y: 0,
        w: 2880,
        h: 1800,
    };

    #[test]
    fn a_bigger_window_keeps_its_centre() {
        // 440×620 points at 2×, in the middle of the screen.
        let small = Rect {
            x: 1000,
            y: 400,
            w: 880,
            h: 1240,
        };
        let big = resize_around_centre(small, (2360, 1440), (1720, 1040), SCREEN);
        assert_eq!((big.w, big.h), (2360, 1440));
        assert_eq!((big.x + big.w / 2, big.y + big.h / 2), (1440, 1020));
        assert_eq!((big.x, big.y), (260, 300));
    }

    #[test]
    fn a_window_is_pushed_back_inside_the_screen() {
        let small = Rect {
            x: 2400,
            y: 0,
            w: 440,
            h: 620,
        };
        let big = resize_around_centre(small, (1180, 720), (860, 520), SCREEN);
        // Its right edge is the screen's edge; its top is the screen's top.
        assert_eq!(big.x + big.w, 2880);
        assert_eq!(big.y, 0);
        assert_eq!((big.w, big.h), (1180, 720));
    }

    #[test]
    fn the_area_is_respected_on_a_screen_with_an_origin() {
        // A second screen to the left of and above the first.
        let area = Rect {
            x: -1920,
            y: -200,
            w: 1920,
            h: 1000,
        };
        let small = Rect {
            x: -1900,
            y: 700,
            w: 440,
            h: 620,
        };
        let big = resize_around_centre(small, (1180, 720), (860, 520), area);
        assert_eq!(big.x, -1920);
        assert_eq!(big.y + big.h, 800);
    }

    #[test]
    fn a_window_too_big_for_the_screen_is_cut_down_but_not_below_its_minimum() {
        let area = Rect {
            x: 0,
            y: 38,
            w: 1280,
            h: 682,
        };
        let current = Rect {
            x: 400,
            y: 100,
            w: 440,
            h: 620,
        };
        let big = resize_around_centre(current, (1180, 720), (860, 520), area);
        assert_eq!((big.w, big.h), (1180, 682));
        assert_eq!(big.y, 38);

        // An area smaller than the minimum: the minimum wins, from the area's corner.
        let tiny = Rect {
            x: 10,
            y: 20,
            w: 700,
            h: 400,
        };
        let big = resize_around_centre(current, (1180, 720), (860, 520), tiny);
        assert_eq!((big.x, big.y, big.w, big.h), (10, 20, 860, 520));
    }

    #[test]
    fn going_back_to_the_small_window_centres_it_on_the_big_one() {
        let big = Rect {
            x: 100,
            y: 80,
            w: 1180,
            h: 720,
        };
        let small = resize_around_centre(big, (440, 620), (440, 620), SCREEN);
        assert_eq!((small.w, small.h), (440, 620));
        assert_eq!(
            (small.x + small.w / 2, small.y + small.h / 2),
            (big.x + big.w / 2, big.y + big.h / 2)
        );
    }

    #[test]
    fn the_usable_area_leaves_the_margins_out() {
        let area = usable_area(
            SCREEN,
            Insets {
                top: 76,
                bottom: 160,
                ..Insets::default()
            },
        );
        assert_eq!(
            area,
            Rect {
                x: 0,
                y: 76,
                w: 2880,
                h: 1564
            }
        );
        // Margins bigger than the screen leave nothing, not a negative size.
        let none = usable_area(
            SCREEN,
            Insets {
                top: 2000,
                ..Insets::default()
            },
        );
        assert_eq!(none.h, 0);
    }
}
