//! The widths of the main window's two left panes, the sidebar and the entry list, each dragged
//! by its right edge: their limits and the one calculation of what is shown.
//!
//! All widths are whole logical pixels and include the pane's 1 px line. The entry view takes the
//! rest and is left at least `ENTRY_MIN`: when both wishes do not fit beside that, the list gives
//! way first (down to its least), then the sidebar. Each starts at a third of the default window
//! width (393 of 1180), so at the smallest main window (860) with both start widths the list is at
//! its least, 240, and the sidebar is 320.
//!
//! What is shown depends on the two wishes and the window's width alone: a wish is kept while the
//! window is too small for it and comes back when the window grows.

/// The width of the main window at its default size; must equal `Theme.main-width`.
const DEFAULT_WINDOW: u32 = 1180;

/// Where both panes start: a third of the default window each, the entry view takes the rest.
const START: u32 = DEFAULT_WINDOW / 3;

/// The least the two panes leave to the entry view.
const ENTRY_MIN: u32 = 300;

/// One of the two panes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    Sidebar,
    List,
}

/// The widths a pane can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The width at the start, and after a double click on the edge.
    pub start: u32,
    pub min: u32,
    pub max: u32,
}

impl Pane {
    pub const fn limits(self) -> Limits {
        match self {
            Pane::Sidebar => Limits {
                start: START,
                min: 180,
                max: 420,
            },
            Pane::List => Limits {
                start: START,
                min: 240,
                max: 520,
            },
        }
    }

    /// A wished width brought into the limits.
    pub fn within(self, wished: u32) -> u32 {
        let limits = self.limits();
        wished.clamp(limits.min, limits.max)
    }

    /// The same for a width of the window's: whole pixels, and the start width for a NaN.
    fn wish(self, wished: f32) -> f32 {
        let limits = self.limits();
        if wished.is_nan() {
            limits.start as f32
        } else {
            wished.round().clamp(limits.min as f32, limits.max as f32)
        }
    }
}

/// The widths shown, `(sidebar, list)`, for the two wished ones in a window `window` wide. A
/// window too small even for both at their least gets both at their least.
pub fn fit(sidebar_wished: f32, list_wished: f32, window: f32) -> (f32, f32) {
    let sidebar = Pane::Sidebar.wish(sidebar_wished);
    let list = Pane::List.wish(list_wished);
    let room = (window - ENTRY_MIN as f32).floor();
    // (`min` and `max` pass over a NaN.)
    let list = list.min(room - sidebar).max(Pane::List.limits().min as f32);
    let sidebar = sidebar
        .min(room - list)
        .max(Pane::Sidebar.limits().min as f32);
    (sidebar, list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_start_widths_are_thirds_of_the_windows_default_width() {
        let theme = include_str!("../ui/theme.slint");
        assert!(theme.contains(&format!("> main-width: {DEFAULT_WINDOW}px;")));
        assert_eq!(Pane::Sidebar.limits().start, 393);
        assert_eq!(Pane::List.limits().start, 393);
    }

    #[test]
    fn the_defaults_fit_the_default_window_and_the_list_gives_way_at_the_minimum_one() {
        assert_eq!(fit(393.0, 393.0, 1180.0), (393.0, 393.0));
        assert_eq!(fit(393.0, 393.0, 1086.0), (393.0, 393.0));
        assert_eq!(fit(393.0, 393.0, 1085.0), (393.0, 392.0));
        assert_eq!(fit(393.0, 393.0, 860.0), (320.0, 240.0));
    }

    #[test]
    fn the_list_gives_way_first_and_then_the_sidebar() {
        // Both as wide as they go need 1240.
        assert_eq!(fit(420.0, 520.0, 1240.0), (420.0, 520.0));
        assert_eq!(fit(420.0, 520.0, 1239.0), (420.0, 519.0));
        // The list is at its least at 960; below it the sidebar gives way.
        assert_eq!(fit(420.0, 520.0, 960.0), (420.0, 240.0));
        assert_eq!(fit(420.0, 520.0, 959.0), (419.0, 240.0));
        assert_eq!(fit(420.0, 520.0, 860.0), (320.0, 240.0));
        assert_eq!(fit(420.0, 520.0, 720.0), (180.0, 240.0));
    }

    #[test]
    fn a_window_too_small_for_both_gets_both_at_their_least() {
        for window in [719.0, 600.0, 300.0, 0.0, -10.0, f32::NEG_INFINITY] {
            assert_eq!(fit(393.0, 393.0, window), (180.0, 240.0), "{window}");
        }
    }

    #[test]
    fn each_wish_is_brought_into_its_own_limits() {
        assert_eq!(fit(0.0, 0.0, 1400.0), (180.0, 240.0));
        assert_eq!(fit(-50.0, -50.0, 1400.0), (180.0, 240.0));
        assert_eq!(fit(9000.0, 9000.0, 1400.0), (420.0, 520.0));
        assert_eq!(fit(f32::INFINITY, f32::INFINITY, 1400.0), (420.0, 520.0));
        assert_eq!(
            fit(f32::NEG_INFINITY, f32::NEG_INFINITY, 1400.0),
            (180.0, 240.0)
        );
        assert_eq!(Pane::Sidebar.within(0), 180);
        assert_eq!(Pane::Sidebar.within(300), 300);
        assert_eq!(Pane::Sidebar.within(u32::MAX), 420);
        assert_eq!(Pane::List.within(0), 240);
        assert_eq!(Pane::List.within(400), 400);
        assert_eq!(Pane::List.within(u32::MAX), 520);
    }

    #[test]
    fn what_is_not_a_number_never_comes_out() {
        assert_eq!(fit(f32::NAN, f32::NAN, 1180.0), (393.0, 393.0));
        for window in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            for wished in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 300.0] {
                let (sidebar, list) = fit(wished, wished, window);
                assert!(!sidebar.is_nan() && !list.is_nan(), "{wished} {window}");
            }
        }
    }

    #[test]
    fn wide_wishes_come_back_after_a_narrow_window() {
        let (sidebar, list) = (400.0, 500.0);
        assert_eq!(fit(sidebar, list, 860.0), (320.0, 240.0));
        assert_eq!(fit(sidebar, list, 1400.0), (400.0, 500.0));
    }

    #[test]
    fn what_is_shown_is_whole_pixels() {
        assert_eq!(fit(260.4, 310.5, 1180.0), (260.0, 311.0));
        assert_eq!(fit(393.0, 393.0, 860.75), (320.0, 240.0));
    }
}
