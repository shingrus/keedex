//! Where a copied secret goes: the system pasteboard on iOS, a stand-in in tests.

use std::time::Duration;

/// How long a copied text stays on the pasteboard.
pub(crate) const CLEAR_AFTER: Duration = Duration::from_secs(30);

pub(crate) trait Pasteboard: Send + Sync {
    /// Replace the pasteboard with `text`, kept on this device and gone after `lifetime`.
    /// False when there is no pasteboard to put it on.
    fn put(&self, text: &str, lifetime: Duration) -> bool;
}

/// The system pasteboard.
///
/// Nothing here clears it when the app locks, on purpose: the app locks whenever it goes to the
/// background, which is exactly when the user pastes. The expiry date given with the item is
/// what clears it, and the system does that also when the app is no longer running.
pub(crate) struct SystemPasteboard;

#[cfg(target_os = "ios")]
impl Pasteboard for SystemPasteboard {
    fn put(&self, text: &str, lifetime: Duration) -> bool {
        use objc2::rc::autoreleasepool;
        use objc2::runtime::AnyObject;
        use objc2_foundation::{NSArray, NSDate, NSDictionary, NSNumber, NSString};
        use objc2_ui_kit::{
            UIPasteboard, UIPasteboardOptionExpirationDate, UIPasteboardOptionLocalOnly,
        };

        // The NSString is a copy of the secret that cannot be wiped; the pool at least frees what
        // is autoreleased here at once.
        autoreleasepool(|_| {
            let kind = NSString::from_str("public.utf8-plain-text");
            let value = NSString::from_str(text);
            let value: &AnyObject = &value;
            let item = NSDictionary::from_slices(&[&*kind], &[value]);
            let items = NSArray::from_retained_slice(&[item]);

            let local_only = NSNumber::new_bool(true);
            let expires = NSDate::dateWithTimeIntervalSinceNow(lifetime.as_secs_f64());
            let local_only: &AnyObject = &local_only;
            let expires: &AnyObject = &expires;
            // SAFETY: the option keys are constants of UIKit, which is linked.
            let keys = unsafe {
                [
                    UIPasteboardOptionLocalOnly,
                    UIPasteboardOptionExpirationDate,
                ]
            };
            let options = NSDictionary::from_slices(&keys, &[local_only, expires]);
            // SAFETY: the items map a type identifier to an NSString, and the options hold the
            // types UIKit documents for them: a boolean NSNumber and an NSDate.
            unsafe { UIPasteboard::generalPasteboard().setItems_options(&items, &options) };
        });
        true
    }
}

/// The crate also builds on the computers the rest of the workspace is built on, where there is
/// no app and so no pasteboard.
#[cfg(not(target_os = "ios"))]
impl Pasteboard for SystemPasteboard {
    fn put(&self, _text: &str, _lifetime: Duration) -> bool {
        false
    }
}
