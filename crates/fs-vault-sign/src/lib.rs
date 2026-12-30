//! The vault word `sign`: a signing key that is sealed in the vault signs data for a purpose, and the key never leaves the vault.
//!
//! Pattern: Facade – [`VaultSigner`] puts the ports of the vault together (where the sealed key comes from, the vault's clock, the
//! audit) with the purposes as data and an hourly bound, and calls the OpenPGP signing operator `openpgp-detached-sign` of the crate
//! `fs-operator-signature-sign`. The vault service calls this crate as its word `sign`; no workflow holds a raw secret.
//!
//! # Guarantees
//! 1. The key never leaves this crate: it is opened from its sealed entry for ONE call, handed to the operator and dropped (wiped)
//!    right after; no answer, refusal, audit record or `Debug` carries key material.
//! 2. The time of a signature is the vault's clock, never the caller's: `sign` has no time parameter.
//! 3. Only a purpose of the data (`data/signing-purposes.toml`) signs; a missing or unknown purpose is refused before any key is
//!    opened; there is no default purpose.
//! 4. At most `per_hour` signatures per purpose in any hour of the vault's clock (`rate-limited` above it).
//! 5. Exactly one audit record per signature (entry, purpose, fingerprint, time, length and SHA-256 of the data); when the record
//!    cannot be written the signature is not handed out.
//! 6. A locked vault, a missing entry and an entry that does not open fail closed, with one fixed answer each.
//! 7. An imported key is stored only after a test signature through the same operator said yes (v4, Ed25519 or RSA of at least
//!    3072 bits, able to sign, unlocked by its passphrase).
//!
//! The vault service and its core are not on the core line yet: the service word, the door that may call it and the stored hourly
//! bound are cards (CHECKLIST).

#![deny(missing_docs)]

mod audit;
#[cfg(feature = "testkeys")]
mod dir_shelf;
mod entry;
#[cfg(feature = "testkeys")]
mod generate;
mod import;
mod material;
mod purposes;
mod refusal;
mod sealed_source;
mod signer;
mod source;
#[cfg(feature = "testkeys")]
mod test_vault;

pub use audit::{AuditRefused, SignAudit, SignRecord};
#[cfg(feature = "testkeys")]
pub use dir_shelf::{DirShelf, ENTRY_FILE};
pub use entry::{EntryRef, KeyLabel, StoredKey};
pub use fs_operator_signature_sign::DetachedSignature;
pub use material::KeyMaterial;
pub use purposes::{PurposeRule, PurposesProblem, SigningPurposes};
pub use refusal::{ImportRefused, SignRefused};
pub use sealed_source::{SealedKeySource, SealedRow, ShelfRefused, ShelfRow, SigningKeyShelf};
pub use signer::VaultSigner;
pub use source::{SigningKeySource, SigningKeyStore, SourceRefused};
#[cfg(feature = "testkeys")]
pub use test_vault::{AUDIT_FILE, IDENTITY_FILE, PUBLIC_KEY_FILE, TestVault, TestVaultProblem};
