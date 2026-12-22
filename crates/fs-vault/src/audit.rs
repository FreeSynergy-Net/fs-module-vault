//! The audit log: every action is told before it runs, never with a value.
//!
//! Pattern: Observer – every action is told before it runs. Deviation: synchronous and fail-closed; when the entry
//! cannot be written, the action does not run.

use async_trait::async_trait;
use fs_kernel_types::{SecretId, Utc};

use crate::door::AccessName;
use crate::meta::Purpose;
use crate::refusal::Refusal;

/// What was done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// A new entry with a generated value.
    Generate,
    /// A new entry with a given value.
    Input,
    /// A lease.
    Lease,
    /// The value was read.
    Material,
    /// A rotation began.
    Rotate,
    /// The new value was given.
    Submit,
    /// The new value was taken.
    Confirm,
    /// The rotation was dropped.
    CancelRotate,
    /// Switched off.
    Disable,
    /// Switched on.
    Enable,
    /// Ended.
    Forget,
    /// Metadata read.
    Meta,
    /// List read.
    List,
    /// The person agreed to a door for an entry.
    Allow,
    /// The quick lock.
    Lock,
    /// A connection introduced itself as an access (once per connection).
    Introduce,
    /// A value was shown once to the person.
    ShowOnce,
    /// The person was asked to prove presence with the vault password and the answer is told (`outcome_hint` is empty when it counted).
    ProofPassphrase,
    /// The same for the operating system's login check.
    ProofOsPresence,
    /// How the vault itself is opened was changed (a new password).
    ChangeWay,
    /// The receiving module's door took a typed secret (pending -> usable).
    ClaimInput,
    /// The dialog gave a typed secret up before it was claimed (wiped).
    CancelInput,
    /// A typed secret nobody claimed in time was wiped.
    ExpireInput,
}

impl Action {
    /// The stored word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Generate => "generate",
            Self::Input => "input",
            Self::Lease => "lease",
            Self::Material => "material",
            Self::Rotate => "rotate",
            Self::Submit => "submit",
            Self::Confirm => "confirm",
            Self::CancelRotate => "cancel-rotate",
            Self::Disable => "disable",
            Self::Enable => "enable",
            Self::Forget => "forget",
            Self::Meta => "meta",
            Self::List => "list",
            Self::Allow => "allow",
            Self::Lock => "lock",
            Self::Introduce => "introduce",
            Self::ShowOnce => "show-once",
            Self::ProofPassphrase => "proof-passphrase",
            Self::ProofOsPresence => "proof-os-presence",
            Self::ChangeWay => "change-way",
            Self::ClaimInput => "claim-input",
            Self::CancelInput => "cancel-input",
            Self::ExpireInput => "expire-input",
        }
    }
}

/// One line of the log. Holds no value and no label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    /// When.
    pub at: Utc,
    /// What.
    pub action: Action,
    /// Which entry.
    pub entry: Option<SecretId>,
    /// Which door (its name); `None` for a door without a name.
    pub door: Option<AccessName>,
    /// Why (a lease).
    pub purpose: Option<Purpose>,
    /// The refusal that follows, if the action will be refused.
    pub outcome_hint: Option<Refusal>,
}

/// The log could not be written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditError(pub String);

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "audit unavailable: {}", self.0)
    }
}

impl std::error::Error for AuditError {}

/// Pattern: Observer – the sink told before every action; deviation: synchronous and fail-closed (an error stops the action).
#[async_trait(?Send)]
pub trait AuditLog {
    /// Write the line; an error means the action must not run.
    ///
    /// # Errors
    /// [`AuditError`] when the line is not safely written.
    async fn before(&self, e: &AuditEvent) -> Result<(), AuditError>;
}
