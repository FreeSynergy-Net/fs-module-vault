//! `Binding`: which entry and which write a sealed value must belong to.
//!
//! Pattern: Value Object – two meaningful parts, never a bare id and number.

use fs_kernel_types::SecretId;

/// The write counter of an entry; grows by one on every write (rotate, confirm).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryVersion(u64);

impl EntryVersion {
    /// Wrap a version read from a row (the edge of the store).
    #[must_use]
    pub const fn new(version: u64) -> Self {
        Self(version)
    }

    /// The next write of the same entry; `None` at the end of the range (a refusal for the caller, never a wrap).
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// The number, for the row column and the header.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// What a sealed value must say about itself when it is opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Binding {
    /// The entry the value belongs to.
    pub id: SecretId,
    /// The write of the entry the row holds.
    pub version: EntryVersion,
}

impl Binding {
    /// A binding for entry `id` at `version`.
    #[must_use]
    pub const fn new(id: SecretId, version: EntryVersion) -> Self {
        Self { id, version }
    }
}
