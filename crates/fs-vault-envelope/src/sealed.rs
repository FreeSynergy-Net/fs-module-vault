//! `Sealed`: the age ciphertext of one value. Public bytes: they are what the row stores.
//!
//! Pattern: Value Object – opaque bytes of one envelope.

use std::fmt;

/// An age v1 file holding one `SealedValue`. Not secret (it is the ciphertext), but opaque.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed(Vec<u8>);

impl Sealed {
    /// Wrap bytes read from a row (the edge of the store); nothing is checked until `open`.
    #[must_use]
    pub const fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes to store.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sealed({} bytes)", self.0.len())
    }
}
