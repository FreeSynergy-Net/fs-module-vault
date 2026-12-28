//! `Unsealer`: one way to open the vault's own identity.
//!
//! Pattern: Strategy – one object per way; a new way is a new object in the registry (RISK-vault §7).

use std::fmt;


use crate::{Ask, VaultIdentity};

/// What a way proves about the one who opens. Data of the object, read by the profile logic; no `match` elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Proof {
    /// The OS keyring: anyone running as this OS user opens it. No lock can be built on it.
    Nothing,
    /// A passphrase: the person knows something.
    Knowledge,
    /// A security key: the person holds something.
    Possession,
}

/// Why the identity was not sealed or not opened. Fixed texts, never a detail of the cause (no oracle).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsealRefusal {
    /// This way needs the person and none stands there.
    NoPerson,
    /// Wrong passphrase or damaged bytes: ONE answer for both.
    Refused,
    /// The key source cannot be reached (locked or missing keyring).
    Unavailable,
    /// The input is not usable (nothing to seal).
    BadInput,
    /// The profile names a way no object of the registry has.
    UnknownWay,
}

impl fmt::Display for UnsealRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoPerson => "no-person",
            Self::Refused => "refused",
            Self::Unavailable => "unavailable",
            Self::BadInput => "bad-input",
            Self::UnknownWay => "unknown-way",
        })
    }
}

impl std::error::Error for UnsealRefusal {}

/// The vault identity in its sealed form (what may be stored). Debug shows the length only.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedIdentity(Vec<u8>);

impl SealedIdentity {
    /// Wraps bytes (from the store, or from a test).
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes, for the store.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SealedIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealedIdentity({} bytes)", self.0.len())
    }
}

/// Pattern: Strategy – one way to open the vault's own identity; a new way is a new object in the registry.
/// Run `fs_vault_keyring::kit::run_unsealer_conformance` on every implementation.
pub trait Unsealer: Send + Sync {
    /// The word that names this way in the registry of ways.
    fn key(&self) -> &str;

    /// What this way proves. A way that proves nothing never gets the capability "lock".
    fn proves(&self) -> Proof;

    /// Seals `identity`; asks the person when this way needs one.
    ///
    /// # Errors
    /// [`UnsealRefusal`], without detail.
    fn seal(
        &self,
        identity: &VaultIdentity,
        ask: &dyn Ask,
    ) -> Result<SealedIdentity, UnsealRefusal>;

    /// Opens `sealed`; asks the person when this way needs one.
    ///
    /// # Errors
    /// [`UnsealRefusal::NoPerson`] when the person is needed and not there; [`UnsealRefusal::Refused`], one answer
    /// for a wrong passphrase and damaged bytes.
    fn unseal(
        &self,
        sealed: &SealedIdentity,
        ask: &dyn Ask,
    ) -> Result<VaultIdentity, UnsealRefusal>;
}
