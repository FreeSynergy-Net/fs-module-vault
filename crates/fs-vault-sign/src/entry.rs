//! Pattern: Value Object – which sealed entry signs ([`EntryRef`]: the entry and its write), the name the owner gives a key
//! ([`KeyLabel`]) and what a stored key is known by ([`StoredKey`]).
//!
//! # Guarantees
//! 1. An [`EntryRef`] is always the pair of entry id and write version: a sealed value opens only under the binding it was sealed to.
//! 2. A [`KeyLabel`] is never empty and holds no control character.

use fs_core_value::ObjectId;
use fs_vault_envelope::{Binding, EntryVersion};

/// One signing-key entry of the vault at one write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntryRef {
    id: ObjectId,
    version: EntryVersion,
}

impl EntryRef {
    /// The entry `id` at the write `version`.
    #[must_use]
    pub const fn new(id: ObjectId, version: EntryVersion) -> Self {
        Self { id, version }
    }

    /// The id of the entry.
    #[must_use]
    pub const fn id(&self) -> ObjectId {
        self.id
    }

    /// The write of the entry.
    #[must_use]
    pub const fn version(&self) -> EntryVersion {
        self.version
    }

    /// The binding the sealed value and the wrapped entry key must say about themselves.
    #[must_use]
    pub const fn binding(&self) -> Binding {
        Binding::new(self.id, self.version)
    }
}

/// The name the owner gives a signing key (clear text in the vault file: never a secret in it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLabel(String);

impl KeyLabel {
    /// The label, or `None` when it is empty or holds a control character.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Option<Self> {
        let text = text.into();
        (!text.trim().is_empty() && !text.chars().any(char::is_control)).then_some(Self(text))
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A key the vault stored: its entry and the fingerprint of its primary key (upper-case hex, public).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredKey {
    /// The entry that holds the sealed key.
    pub entry: EntryRef,
    /// The fingerprint of the primary key, the same value a signature of this key answers with.
    pub fingerprint: String,
}
