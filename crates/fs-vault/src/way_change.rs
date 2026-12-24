//! Changing how the vault itself is opened: today a NEW password under the passphrase way.
//!
//! Pattern: Strategy (`WayChanger`: the one act, behind a trait so the core holds none of its parts) + Decorator over the person's
//! `Ask` (`CheckedNew`: the new password is held to a rule BEFORE it is sealed). The new password is asked at the service's own prompt
//! (twice, by the prompt's own confirmation) and never comes from a caller. The old password was proved before by the caller of this
//! object (a fresh proof, `Verb::ChangeWay`), so nothing here asks for it again.
//!
//! The act itself is the ROTATION of a record vault (`rotation_way.rs`): a new identity and a new file key in a new file pair, swapped in under a
//! lock-out of the running core; the old password opens nothing of the new pair. This file holds the rule for the new password and the trait.

use std::sync::Arc;

use async_trait::async_trait;
use fs_vault_envelope::{Ask, Unsealer};

/// Security floor in code: a new password is never shorter than this many characters, whatever the data says (stricter yes, weaker never).
pub const MIN_CHARS_FLOOR: usize = 8;

/// Pattern: Value Object - the rule a new password must meet: at least `min` characters (data, held to the floor).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewPasswordRule {
    min: usize,
}

impl NewPasswordRule {
    /// The rule for the minimum `asked`, held to [`MIN_CHARS_FLOOR`].
    #[must_use]
    pub fn at_least(asked: usize) -> Self {
        Self {
            min: asked.max(MIN_CHARS_FLOOR),
        }
    }

    /// The minimum number of characters.
    #[must_use]
    pub const fn min(self) -> usize {
        self.min
    }
}

/// Why the way was not changed; a stable word, never a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeRefusal {
    /// The person gave no new password (cancelled, nobody there, or the two typed ones differed).
    NoNewPassword,
    /// The new password is shorter than the rule allows.
    TooShort,
    /// The new password opens the vault already: it is the old one.
    SameAsOld,
    /// The file could not be read or written.
    Store,
    /// This way proves nothing (no password to change) or the file holds no identity yet or another way's.
    NotChangeable,
    /// The vault was locked while the new password was asked: nothing is replaced.
    Locked,
    /// A rotation stopped BEFORE its first rename: the vault is locked, the old password still opens it.
    NotChanged,
    /// A rotation stopped at or after its first rename: open the vault again, the next open settles it.
    Interrupted,
    /// The proof was not given for exactly this act (the verb `change_way` on the vault itself for this door).
    NoProof,
    /// The prompt did not answer within its time (and the grace after it): nothing is replaced.
    TimedOut,
    /// The way cannot be reached right now (its own refusal, not the deadline): nothing is replaced.
    Unreachable,
}

impl ChangeRefusal {
    /// The stable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoNewPassword => "no-new-password",
            Self::TooShort => "password-too-short",
            Self::SameAsOld => "password-same-as-old",
            Self::Store => "store",
            Self::NotChangeable => "not-changeable",
            Self::NoProof => "no-proof",
            Self::NotChanged => "not-changed-locked",
            Self::Interrupted => "change-interrupted",
            Self::Locked => "locked",
            Self::TimedOut => "prompt-timed-out",
            Self::Unreachable => "way-unreachable",
        }
    }
}

/// Pattern: Strategy - the one act "change how the vault is opened", done after the proof of the old way has counted.
#[async_trait(?Send)]
pub trait WayChanger {
    /// Seal the identity again under the new way. `open` says whether the vault is still open: it is asked AFTER the person answered
    /// and before anything is written, so a lock during the prompt stops the change.
    ///
    /// # Errors
    /// [`ChangeRefusal`]; the old seal is then still in place.
    async fn change(&self, open: &dyn Fn() -> bool) -> Result<(), ChangeRefusal>;

    /// The same act for a changer that must LOCK THE CORE OUT (a rotation of a record vault): the core calls this one. The default is `change`.
    ///
    /// # Errors
    /// [`ChangeRefusal`].
    async fn change_locking(
        &self,
        core: &dyn crate::rotation_way::CoreSwitch,
    ) -> Result<(), ChangeRefusal> {
        self.change(&|| core.is_open()).await
    }

    /// The part of the act that waits for the PERSON (the new password at the prompt), done OUTSIDE the core's turn: the core serves every other
    /// verb while the prompt is open. `None` (the default) means the changer has no such part and the core runs `change_locking` alone.
    ///
    /// # Errors
    /// [`ChangeRefusal`]; every refusal leaves every file as it was.
    async fn ask_new(&self) -> Result<Option<Box<dyn AskedWay + '_>>, ChangeRefusal> {
        Ok(None)
    }
}

/// The act after the person answered: what is left runs INSIDE the core's turn (the copy, the lock-out, the swap).
#[async_trait(?Send)]
pub trait AskedWay {
    /// Make the new pair from the vault as it is NOW, lock the core out and swap.
    ///
    /// # Errors
    /// [`ChangeRefusal`].
    async fn change_locking(
        self: Box<Self>,
        core: &dyn crate::rotation_way::CoreSwitch,
    ) -> Result<(), ChangeRefusal>;
}

impl crate::Opened {
    /// The proof of presence by the vault password for THIS file (the typed password must open the sealed identity of `vault.key`). The text this
    /// reads is valid only while the start lock of this `Opened` is held: nobody else can rotate the file under it. The store never leaves `Opened`.
    ///
    /// # Errors
    /// [`crate::NoPasswordProof`].
    pub fn password_proof(
        &self,
        unsealer: Arc<dyn Unsealer>,
        ask: Arc<dyn Ask>,
        words: Arc<dyn crate::ChallengeWords>,
    ) -> Result<crate::PassphraseProof, crate::NoPasswordProof> {
        crate::PassphraseProof::of_record(&self.record, unsealer, ask, words)
    }
}
