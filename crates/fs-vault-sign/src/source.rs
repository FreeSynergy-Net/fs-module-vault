//! Pattern: Port – the two narrow ports of the signer on the vault's entries: [`SigningKeySource`] opens the key of one entry for one
//! call, [`SigningKeyStore`] seals a new key into a new entry. [`crate::SealedKeySource`] is the one implementation over the age
//! envelope; a test double or the later store of the vault service implements the same ports.
//!
//! # Guarantees
//! 1. The opened key is the operator's opaque key type: no implementation can hand out its text through this port.
//! 2. A refusal is one fixed word per kind; it never carries a byte of the entry.

use std::fmt;

use fs_operator_signature_sign::SigningKey;

use crate::{EntryRef, KeyLabel, KeyMaterial};

/// Why an entry did not give its key, or a key was not stored. Fixed words, no detail (no oracle).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceRefused {
    /// The vault is locked: its identity is not open.
    Locked,
    /// No signing-key entry at this id and write.
    Missing,
    /// The entry does not open: a damaged or swapped row, a value of another entry or write, or not a signing key. One answer.
    Unsealable,
    /// The store refused the new entry.
    StoreRefused,
}

impl SourceRefused {
    /// The stable word of the refusal.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Locked => "vault-locked",
            Self::Missing => "entry-missing",
            Self::Unsealable => "entry-unsealable",
            Self::StoreRefused => "store-refused",
        }
    }
}

impl fmt::Display for SourceRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for SourceRefused {}

/// Opens the signing key of one entry, for one call.
pub trait SigningKeySource: Send + Sync {
    /// The key of `entry`.
    ///
    /// # Errors
    /// [`SourceRefused::Locked`], [`SourceRefused::Missing`] or [`SourceRefused::Unsealable`].
    fn open_key(&self, entry: &EntryRef) -> Result<SigningKey, SourceRefused>;
}

/// Seals a new signing key into a new entry of the vault.
pub trait SigningKeyStore: Send + Sync {
    /// Seals `material` into a new entry named `label`, with the public `fingerprint` of its primary key beside it.
    ///
    /// # Errors
    /// [`SourceRefused::Locked`] or [`SourceRefused::StoreRefused`].
    fn seal_key(
        &self,
        material: &KeyMaterial,
        label: &KeyLabel,
        fingerprint: &str,
    ) -> Result<EntryRef, SourceRefused>;
}
