//! `Secret<T>`: a value that is wiped when it is dropped and never printed.
//!
//! Pattern: Value Object – the one wrapper of the vault for material: `Debug` names no content, reading needs the explicit
//! [`Secret::expose_secret`], and the content is zeroed on drop. It is the vault's own type (no shared value crate holds one).

use std::fmt;

use zeroize::Zeroize;

/// Material that is wiped on drop; `Debug` shows no content.
pub struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Secret<T> {
    /// Wraps `value`.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// The content, for the one place that needs it.
    #[must_use]
    pub const fn expose_secret(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize + Clone> Clone for Secret<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}
