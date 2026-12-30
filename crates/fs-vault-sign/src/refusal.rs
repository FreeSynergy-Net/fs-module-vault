//! Pattern: Value Object – why the word `sign` ([`SignRefused`]) or a key import ([`ImportRefused`]) said no: a closed set of
//! stable words.
//!
//! # Guarantees
//! 1. No refusal carries key material, a passphrase or the data: the operator's part is its stable code word only.

use std::fmt;

use crate::SourceRefused;

/// Why `sign` gave no signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignRefused {
    /// The purpose is not in the vault's purposes data.
    PurposeUnknown,
    /// The purpose is listed but its data does not allow a text signature (`sign_text`).
    PurposeNotText,
    /// The purpose has used its signatures of the last hour.
    RateLimited,
    /// The data is larger than the vault signs.
    DataTooLarge,
    /// The entry did not give its key.
    Source(SourceRefused),
    /// The signing operator said no, with its stable code (for example `key-unusable`, `key-locked`).
    Operator(String),
    /// The operator gave no answer it may give (neither yes nor no).
    SignFailed,
    /// The audit record could not be written, so the signature is not handed out.
    AuditRefused,
}

impl SignRefused {
    /// The stable word of the refusal.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::PurposeUnknown => "purpose-unknown",
            Self::PurposeNotText => "purpose-not-text",
            Self::RateLimited => "rate-limited",
            Self::DataTooLarge => "data-too-large",
            Self::Source(refused) => refused.code(),
            Self::Operator(code) => code,
            Self::SignFailed => "sign-failed",
            Self::AuditRefused => "audit-refused",
        }
    }
}

impl fmt::Display for SignRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for SignRefused {}

/// Why a key was not imported or generated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportRefused {
    /// The key text is empty or longer than the operator reads, or the passphrase is too long.
    BadMaterial,
    /// The test signature said no, with the operator's stable code (for example `key-version-unsupported`, `weak-algorithm`,
    /// `key-unusable`, `key-locked`).
    KeyRefused(String),
    /// The operator gave no answer it may give.
    SignFailed,
    /// The store did not take the key.
    Source(SourceRefused),
}

impl ImportRefused {
    /// The stable word of the refusal.
    #[must_use]
    pub fn code(&self) -> &str {
        match self {
            Self::BadMaterial => "bad-material",
            Self::KeyRefused(code) => code,
            Self::SignFailed => "sign-failed",
            Self::Source(refused) => refused.code(),
        }
    }
}

impl fmt::Display for ImportRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ImportRefused {}
