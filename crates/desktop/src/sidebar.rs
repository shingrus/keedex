//! The width of the sidebar, which is dragged by its right edge: its limits and the one
//! calculation of what is shown.
//!
//! All widths are whole logical pixels and include the sidebar's 1 px line.

/// The width at the start, and after a double click on the edge.
pub const DEFAULT: u32 = 260;
pub const MIN: u32 = 180;
pub const MAX: u32 = 420;
/// The least the sidebar leaves to the entry view.
const ENTRY_MIN: u32 = 300;

/// A wished width brought into the limits.
pub fn within(wished: u32) -> u32 {
    wished.clamp(MIN, MAX)
}

/// The width shown for the `wished` one in a window `window` wide whose list (with its line) is
/// `list` wide: as wished, but never so wide that the entry view gets less than `ENTRY_MIN`. A
/// window too small for that even at `MIN` gets `MIN`.
pub fn fit(wished: f32, window: f32, list: f32) -> f32 {
    let room = (window - list - ENTRY_MIN as f32).floor();
    // (`min` and `max` pass over a NaN.)
    let most = room.min(MAX as f32).max(MIN as f32);
    let wished = if wished.is_nan() {
        DEFAULT as f32
    } else {
        wished.round()
    };
    wished.clamp(MIN as f32, most)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The list and its line.
    const LIST: f32 = 310.0;

    fn shown(wished: f32, window: f32) -> f32 {
        fit(wished, window, LIST)
    }

    #[test]
    fn the_default_fits_the_default_window_and_gives_way_at_the_minimum_one() {
        assert_eq!(shown(260.0, 1180.0), 260.0);
        assert_eq!(shown(260.0, 860.0), 250.0);
    }

    #[test]
    fn the_widest_needs_a_window_of_1030() {
        assert_eq!(shown(420.0, 1030.0), 420.0);
        assert_eq!(shown(420.0, 1029.0), 419.0);
        assert_eq!(shown(420.0, 4000.0), 420.0);
    }

    #[test]
    fn a_wish_outside_the_limits_is_brought_in() {
        assert_eq!(shown(0.0, 1180.0), 180.0);
        assert_eq!(shown(-50.0, 1180.0), 180.0);
        assert_eq!(shown(9000.0, 1180.0), 420.0);
        assert_eq!(shown(f32::INFINITY, 1180.0), 420.0);
        assert_eq!(shown(f32::NAN, 1180.0), 260.0);
        assert_eq!(within(0), 180);
        assert_eq!(within(300), 300);
        assert_eq!(within(u32::MAX), 420);
    }

    #[test]
    fn a_wide_wish_comes_back_after_a_narrow_window() {
        let wished = 400.0;
        assert_eq!(shown(wished, 860.0), 250.0);
        assert_eq!(shown(wished, 1180.0), 400.0);
    }

    #[test]
    fn a_window_below_the_minimum_one_gets_the_narrowest() {
        for window in [790.0, 600.0, 440.0, 0.0, f32::NAN] {
            let width = shown(260.0, window);
            assert!(!width.is_nan());
            if !window.is_nan() {
                assert_eq!(width, 180.0, "{window}");
            }
        }
    }

    #[test]
    fn what_is_shown_is_whole_pixels() {
        assert_eq!(shown(260.4, 1180.0), 260.0);
        assert_eq!(shown(260.5, 1180.0), 261.0);
        assert_eq!(shown(420.0, 900.75), 290.0);
    }
}
