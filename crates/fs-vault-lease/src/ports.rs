//! Pattern: Port – the two ports of the tickets: [`TokenSource`] reads the token of a repository from its sealed entry, and
//! [`LeaseAudit`] writes one [`LeaseRecord`] per answer.
//!
//! # Guarantees
//! 1. The token moves only as a wiping [`Secret`]; a [`LeaseRecord`] has no field that could hold it.

use std::fmt;

use fs_vault_envelope::Secret;

use crate::{RepoRef, TicketId};

/// Where the token of a repository comes from (a sealed entry of the vault: the vault service puts its store behind this port).
pub trait TokenSource: Send + Sync {
    /// The token for `repo`; `None` when the vault has none for it, or is locked.
    fn token(&self, repo: &RepoRef) -> Option<Secret<String>>;
}

/// What the vault records about one credential answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseRecord {
    /// The ticket, by its number (never the ticket text).
    pub ticket: TicketId,
    /// The repository, `<owner>/<name>`.
    pub repo: String,
    /// The host.
    pub host: String,
    /// The vault's time of the answer, unix seconds.
    pub at: u64,
    /// Which use of the ticket this was, counted from 1.
    pub use_count: u32,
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

/// Where the records of the answers go.
pub trait LeaseAudit: Send + Sync {
    /// Writes `record`.
    ///
    /// # Errors
    /// [`AuditRefused`] when the record is not written; the answer is then refused.
    fn record(&self, record: &LeaseRecord) -> Result<(), AuditRefused>;
}
