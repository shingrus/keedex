//! Stand-ins for two private functions of CoreGraphics. winit 0.30 calls them on every window it
//! creates (to set the blur behind it, with no way to turn that off), and App Review rejects an
//! app that imports private API. These are linked in their place and do nothing, so a window is
//! never blurred. Keedex never blurs one.
//! The names are gone from the binary only with the LTO and strip of the dist profile.

use std::ffi::c_void;

#[unsafe(no_mangle)]
pub extern "C" fn CGSMainConnectionID() -> *mut c_void {
    std::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "C" fn CGSSetWindowBackgroundBlurRadius(
    _connection_id: *mut c_void,
    _window_id: isize,
    _radius: i64,
) -> i32 {
    0
}
