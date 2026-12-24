//! The state of an entry and the ONE table of transitions.
//!
//! Pattern: State – an entry moves only along fixed steps; `Forgotten` is the end (tombstone, value gone).

use crate::refusal::Refusal;

/// Where an entry stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryState {
    /// In use: lease and `material` work.
    Active,
    /// Switched off by the person.
    Disabled,
    /// A new value is expected or waits for `confirm`.
    Rotating,
    /// The end: value gone, only the meta stays.
    Forgotten,
}

/// A step the person (or the core) asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Switch off.
    Disable,
    /// Switch on again.
    Enable,
    /// Begin a rotation.
    Rotate,
    /// Hand in the new value of a rotation (the entry stays `Rotating`).
    Submit,
    /// Take the submitted new value.
    Confirm,
    /// Drop the rotation (the new value is wiped).
    CancelRotate,
    /// End the entry.
    Forget,
}

impl EntryState {
    /// The state after `step`, or the refusal: the one table of transitions. `Confirm` on `Rotating` answers `Active`
    /// here; whether a value was submitted is [`EntryState::confirm_with`].
    ///
    /// # Errors
    /// The [`Refusal`] of the cell.
    pub const fn after(self, step: Step) -> Result<Self, Refusal> {
        use EntryState::{Active, Disabled, Forgotten, Rotating};
        use Step::{CancelRotate, Confirm, Disable, Enable, Forget, Rotate, Submit};
        match (self, step) {
            (Forgotten, Forget) => Ok(Forgotten),
            (Forgotten, _) => Err(Refusal::Forgotten),
            (_, Forget) => Ok(Forgotten),
            (Active | Disabled, Disable) => Ok(Disabled),
            (Active | Disabled, Enable) | (Rotating, Confirm | CancelRotate) => Ok(Active),
            (Rotating, Submit) => Ok(Rotating),
            (Active, Rotate) => Ok(Rotating),
            (Disabled, Rotate) => Err(Refusal::Disabled),
            (Active | Disabled, Confirm | CancelRotate | Submit) => Err(Refusal::NotRotating),
            (Rotating, Disable | Enable | Rotate) => Err(Refusal::Rotating),
        }
    }

    /// `Confirm` with the knowledge whether the new value came: without it `nothing-submitted`.
    ///
    /// # Errors
    /// The refusal of the cell, or `NothingSubmitted`.
    pub const fn confirm_with(self, submitted: bool) -> Result<Self, Refusal> {
        match self.after(Step::Confirm) {
            Ok(_) if !submitted => Err(Refusal::NothingSubmitted),
            other => other,
        }
    }

    /// A lease and `material` need exactly this (fail-closed: `Rotating` gives nothing).
    #[must_use]
    pub const fn may_lease(self) -> bool {
        matches!(self, Self::Active)
    }

    /// The refusal for a state that does not hand out (`None` for `Active`).
    #[must_use]
    pub const fn not_active(self) -> Option<Refusal> {
        match self {
            Self::Active => None,
            Self::Disabled => Some(Refusal::Disabled),
            Self::Rotating => Some(Refusal::Rotating),
            Self::Forgotten => Some(Refusal::Forgotten),
        }
    }

    /// The stored word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Rotating => "rotating",
            Self::Forgotten => "forgotten",
        }
    }

    /// The state of a stored word.
    #[must_use]
    pub fn from_word(w: &str) -> Option<Self> {
        [
            Self::Active,
            Self::Disabled,
            Self::Rotating,
            Self::Forgotten,
        ]
        .into_iter()
        .find(|s| s.word() == w)
    }
}
