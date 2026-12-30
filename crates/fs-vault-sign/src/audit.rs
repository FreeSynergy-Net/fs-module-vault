//! Pattern: Port – [`SignAudit`], where the vault writes ONE record per signature ([`SignRecord`]). The vault's own audit chain is
//! not on the core line yet; the service puts it behind this port when it moves (a card).
//!
//! # Guarantees
//! 1. A record holds the entry and its write, the purpose, the fingerprint of the signer, the time, the length and the SHA-256 of
//!    the data: never key material, never a passphrase, never the data itself.
//! 2. A record that cannot be written stops the signature: the signer does not hand it out.

use std::fmt;

use fs_core_value::ObjectId;
use fs_vault_envelope::EntryVersion;

/// What the vault records about one signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignRecord {
    /// The entry whose key signed.
    pub entry: ObjectId,
    /// The write of the entry.
    pub version: EntryVersion,
    /// What the signature was made for.
    pub purpose: String,
    /// The fingerprint of the primary key of the signer, upper-case hex.
    pub fingerprint: String,
    /// The vault's time of the signature, unix seconds (the creation time inside the signature).
    pub at: u64,
    /// The length of the signed data, in bytes.
    pub data_len: u64,
    /// The SHA-256 of the signed data, lower-case hex.
    pub data_sha256: String,
}

/// The audit could not write the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditRefused;

impl fmt::Display for AuditRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("audit-refused")
    }
}

impl std::error::Error for AuditRefused {}

/// Where the records of the signatures go.
pub trait SignAudit: Send + Sync {
    /// Writes `record`.
    ///
    /// # Errors
    /// [`AuditRefused`] when the record is not written; the signature is then not handed out.
    fn record(&self, record: &SignRecord) -> Result<(), AuditRefused>;
}
