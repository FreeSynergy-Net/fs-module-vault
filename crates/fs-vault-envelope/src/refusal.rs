//! `Refusal`: why an envelope was not made or not opened. Fixed texts, never a detail of the cause.
//!
//! Pattern: Value Object – a refusal is a value, not an error message of the library below.

use std::fmt;

/// A refusal of the envelope. The texts are fixed by kind; no key, id or byte is in any text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The opened header is not the binding: a value of another entry, or an old version under a newer row.
    Mismatch,
    /// Wrong identity or damaged bytes: one answer for both, no detail (no oracle).
    Refused,
    /// `seal` got no recipient.
    NoRecipient,
    /// The value is over the floor of the envelope.
    TooLarge,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Mismatch => "mismatch",
            Self::Refused => "refused",
            Self::NoRecipient => "no-recipient",
            Self::TooLarge => "too-large",
        })
    }
}

impl std::error::Error for Refusal {}
