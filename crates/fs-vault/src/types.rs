//! What the core hands around: errors, the shape of a new entry, the lease.
//!
//! Pattern: Value object – plain data; none of it holds a value of an entry.

use crate::audit::AuditError;
use crate::door::AccessKind;
use crate::meta::{Kind, Label, Purpose};
use crate::refusal::Refusal;
use crate::repository::RepoError;
use fs_kernel_types::SecretId;

/// What an action can end in. Never holds a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultError {
    /// The vault said no (audited).
    Refused(Refusal),
    /// The audit line could not be written: the action did not run.
    Audit(AuditError),
    /// The file said no.
    Repo(RepoError),
}

impl From<RepoError> for VaultError {
    fn from(e: RepoError) -> Self {
        Self::Repo(e)
    }
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "refused: {r}"),
            Self::Audit(e) => e.fmt(f),
            Self::Repo(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for VaultError {}

/// What a new entry says about itself. No consent: the person agrees to a door afterwards (`VaultCore::allow`).
#[derive(Clone, Debug)]
pub struct NewEntry {
    /// The open kind.
    pub kind: Kind,
    /// The label.
    pub label: Label,
}

/// A granted lease: says who may read which entry and why; it holds no value.
#[derive(Clone, Debug)]
pub struct Lease {
    /// The entry.
    pub id: SecretId,
    /// The door it was granted to.
    pub door: AccessKind,
    /// Why.
    pub purpose: Purpose,
}
