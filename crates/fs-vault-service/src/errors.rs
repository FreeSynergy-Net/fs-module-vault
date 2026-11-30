//! The codes an RPC call of the vault is refused with: fixed words, never a value, never free text from a caller.
//!
//! Pattern: Value object – a closed list of wire codes; `Refused` carries the refusal of the core, the other words are the ones
//! only the wire knows (a lease that is used or expired, an owner that cannot be asked, a vault that is busy).

use fs_vault::{Refusal, VaultError};

/// Why a call is refused on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RpcCode {
    /// The core said no (`disabled`, `not-owner`, `unsupported`, `locked` and the others of [`Refusal`]).
    Refused(Refusal),
    /// The vault file is held by another start and did not come free in time.
    Busy,
    /// The person "me" cannot be asked (the module person is not reachable); nothing is made up.
    OwnerUnreachable,
    /// `material` on a lease that was already used (one lease, one use).
    LeaseUsed,
    /// `material` on a lease after its time ran out.
    LeaseExpired,
    /// The audit line or the file failed: the action did not run.
    Unavailable,
}

impl RpcCode {
    /// The stable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Refused(r) => r.code(),
            Self::Busy => "busy",
            Self::OwnerUnreachable => "owner-unreachable",
            Self::LeaseUsed => "lease-used",
            Self::LeaseExpired => "lease-expired",
            Self::Unavailable => "unavailable",
        }
    }

    /// The code of `showOnce` in stage 1 and of anything the stage does not do.
    pub const UNSUPPORTED: Self = Self::Refused(Refusal::Unsupported);
    /// The code of `list` with an owner that is not "me" (and of an entry that belongs to someone else).
    pub const NOT_OWNER: Self = Self::Refused(Refusal::NotOwner);
}

impl From<&VaultError> for RpcCode {
    fn from(e: &VaultError) -> Self {
        match e {
            VaultError::Refused(r) => Self::Refused(*r),
            // The text of these errors may name a path or an engine message: only the fixed word goes out.
            _ => Self::Unavailable,
        }
    }
}

impl std::fmt::Display for RpcCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for RpcCode {}
