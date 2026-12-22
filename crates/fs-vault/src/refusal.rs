//! The refusal codes of the vault: short, fixed words; never a value, never free text from a caller.
//!
//! Pattern: Value object – a closed list of causes, each with its stable code (the code goes to the audit log and the wire).

/// Why the vault says no.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The entry is disabled.
    Disabled,
    /// The entry is being rotated (nothing is handed out meanwhile).
    Rotating,
    /// The entry is forgotten (tombstone).
    Forgotten,
    /// A confirm or cancel without a rotation in progress.
    NotRotating,
    /// A confirm before the new value was submitted.
    NothingSubmitted,
    /// The door may not do this (its kind has no power for it, the catalog does not let it run with this entry, or the
    /// entry is not live). Hidden and absent are one answer.
    NotAllowed,
    /// The person has to agree to this door first; nothing else is said (no label, no entry name).
    NotYet,
    /// The entry belongs to someone else.
    NotOwner,
    /// There is no such entry.
    NotFound,
    /// The vault is locked.
    Locked,
    /// A field is malformed (kind, label, purpose, door name).
    BadInput,
    /// Not in this stage.
    Unsupported,
    /// The value was shown once already; it is never shown again.
    AlreadyShown,
    /// The typing door has too many typed secrets waiting for their modules.
    TooManyInputs,
}

impl Refusal {
    /// The stable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Rotating => "rotating",
            Self::Forgotten => "forgotten",
            Self::NotRotating => "not-rotating",
            Self::NothingSubmitted => "nothing-submitted",
            Self::NotAllowed => "not-allowed",
            Self::NotYet => "not-yet",
            Self::NotOwner => "not-owner",
            Self::NotFound => "not-found",
            Self::Locked => "locked",
            Self::BadInput => "bad-input",
            Self::Unsupported => "unsupported",
            Self::AlreadyShown => "already-shown",
            Self::TooManyInputs => "too-many-inputs",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Refusal {}
