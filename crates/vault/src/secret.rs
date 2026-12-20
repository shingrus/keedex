//! A string that is wiped from memory when dropped and never printed by accident.

use std::fmt;

use zeroize::Zeroizing;

/// An owned secret string: a password or a TOTP seed.
///
/// - The buffer is zeroed on drop.
/// - There is no `Display`, no `Serialize` and no `PartialEq`; `Debug` prints a fixed marker.
/// - The only way to read the text is [`Secret::expose`], so every use is greppable.
///
/// `Clone` is allowed; each clone is wiped on its own drop. Note that growing a `String` can
/// leave old copies behind, so build a secret from an already-sized value where possible.
#[derive(Clone, Default)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// The secret text. Do not store it in a long-lived plain `String`.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// What `Debug` of the input types prints in place of a text they hold: whether it is there, not
/// what it is. (The database can protect titles, user names, URLs and notes, so the types that
/// carry them must not print them.)
pub(crate) fn presence(set: bool) -> Presence {
    Presence(set)
}

pub(crate) struct Presence(bool);

impl fmt::Debug for Presence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0 { "<set>" } else { "<none>" })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let s = Secret::from("hunter2");
        assert_eq!(format!("{s:?}"), "Secret(***)");
        assert_eq!(format!("{s:#?}"), "Secret(***)");
        let wrapped = Some(s);
        assert!(!format!("{wrapped:?}").contains("hunter2"));
    }

    #[test]
    fn expose_and_clone() {
        let s = Secret::new("abc".to_string());
        let c = s.clone();
        assert_eq!(s.expose(), "abc");
        assert_eq!(c.expose(), "abc");
        assert_eq!(c.len(), 3);
        assert!(!c.is_empty());
        assert!(Secret::default().is_empty());
    }

    /// Compile-time: the inner `Zeroizing` wipes on drop, and `Secret` has a `Drop`-glue path
    /// only through it. If the field type changed to a plain `String`, this would stop compiling.
    #[test]
    fn inner_buffer_is_wiped_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Zeroizing<String>>();
        // Secret's only field is that type.
        fn field_type(s: Secret) -> Zeroizing<String> {
            s.0
        }
        let _ = field_type;
    }

    #[test]
    fn clone_is_independent() {
        let original = Secret::from("abc");
        let copy = original.clone();
        // Different allocations: wiping or dropping one cannot touch the other.
        assert_ne!(original.expose().as_ptr(), copy.expose().as_ptr());
        drop(original);
        assert_eq!(copy.expose(), "abc");
    }
}
