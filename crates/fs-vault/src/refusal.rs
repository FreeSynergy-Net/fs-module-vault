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
    /// The caller is not a program of the trusted path.
    UnknownProgram,
    /// The program is not on the allowed list of the entry.
    NotAllowed,
    /// The entry belongs to someone else.
    NotOwner,
    /// Only the person's door (forms host) may manage entries.
    NotPersonDoor,
    /// There is no such entry.
    NotFound,
    /// The vault is locked.
    Locked,
    /// A field is malformed (kind, label, purpose, program id).
    BadInput,
    /// Not in this stage.
    Unsupported,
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
            Self::UnknownProgram => "unknown-program",
            Self::NotAllowed => "not-allowed",
            Self::NotOwner => "not-owner",
            Self::NotPersonDoor => "not-person-door",
            Self::NotFound => "not-found",
            Self::Locked => "locked",
            Self::BadInput => "bad-input",
            Self::Unsupported => "unsupported",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Refusal {}
