//! Changing how the vault itself is opened: today a NEW password under the passphrase way.
//!
//! Pattern: Strategy (`WayChanger`: the one act, behind a trait so the core holds none of its parts) + Decorator over the person's
//! `Ask` (`CheckedNew`: the new password is held to a rule BEFORE it is sealed). The new password is asked at the service's own prompt
//! (twice, by the prompt's own confirmation) and never comes from a caller. The old password was proved before by the caller of this
//! object (a fresh proof, `Verb::ChangeWay`), so nothing here asks for it again.
//!
//! Atomic: the new seal is made first, then ONE transaction replaces the stored row (`ValueSeal::rewrap`), so a stop between the two
//! steps leaves the OLD seal, and a finished replace leaves the NEW one; there is no state with neither. Honest limit: the old sealed
//! row can stay in free pages or the log of the file until they are reused (card S3); a leaked old password is not made harmless.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fs_objects::v5::Store;
use fs_vault_envelope::{Ask, Passphrase, Proof, Purpose, SealedIdentity, UnsealRefusal, Unsealer};

use crate::open::OpenError;
use crate::seal::{SealStop, ValueSeal};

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
}

/// Pattern: Decorator - the person's `Ask` held to the new-password rule: what is asked is only the NEW password (`Purpose::Seal`).
/// It OWNS what it needs (`Arc`s, a copy of the stored seal) because the sealing runs on a thread of its own, off the runtime (M2).
pub(crate) struct CheckedNew {
    inner: Arc<dyn Ask>,
    rule: NewPasswordRule,
    unsealer: Arc<dyn Unsealer>,
    stored: SealedIdentity,
    refused: Arc<Mutex<Option<ChangeRefusal>>>,
}

/// Answers the one question of an unseal with a fixed password: "does this password already open the vault?". The password is held as a
/// [`Passphrase`] (wiped on drop), never as a plain `String` field (M3); each answer is a fresh wiped-on-drop copy.
struct Fixed(Passphrase);

impl Ask for Fixed {
    fn passphrase(&self, _: Purpose) -> Option<Passphrase> {
        Passphrase::new(self.0.expose().to_owned())
    }
}

impl CheckedNew {
    pub(crate) fn new(
        inner: Arc<dyn Ask>,
        rule: NewPasswordRule,
        unsealer: Arc<dyn Unsealer>,
        stored: SealedIdentity,
        refused: Arc<Mutex<Option<ChangeRefusal>>>,
    ) -> Self {
        Self {
            inner,
            rule,
            unsealer,
            stored,
            refused,
        }
    }

    fn refuse(&self, why: ChangeRefusal) -> Option<Passphrase> {
        if let Ok(mut slot) = self.refused.lock() {
            slot.get_or_insert(why);
        }
        None
    }
}

impl Ask for CheckedNew {
    fn passphrase(&self, purpose: Purpose) -> Option<Passphrase> {
        if purpose != Purpose::Seal {
            return None; // the old password was proved already; it is never asked here
        }
        let Some(new) = self.inner.passphrase(Purpose::Seal) else {
            return self.refuse(ChangeRefusal::NoNewPassword);
        };
        if new.expose().chars().count() < self.rule.min() {
            return self.refuse(ChangeRefusal::TooShort);
        }
        let probe = Fixed(Passphrase::new(new.expose().to_owned())?);
        if self.unsealer.unseal(&self.stored, &probe).is_ok() {
            return self.refuse(ChangeRefusal::SameAsOld);
        }
        Some(new)
    }
}

/// Pattern: Adapter over the `Unsealer` and the file - changes the password of the passphrase way.
pub struct PasswordChange {
    store: Arc<Store>,
    seal: Arc<ValueSeal>,
    unsealer: Arc<dyn Unsealer>,
    ask: Arc<dyn Ask>,
    rule: NewPasswordRule,
    /// How long the whole prompt may take (wait plus grace of the consent): then the change is refused and the thread is left behind.
    limit: Duration,
}

impl PasswordChange {
    /// For the file `store` with identity `seal`, opened by `unsealer` (only a way that proves knowledge has a password to change),
    /// asking the person through `ask`.
    ///
    /// # Errors
    /// [`ChangeRefusal::NotChangeable`] when the way proves nothing.
    pub fn new(
        store: Arc<Store>,
        seal: Arc<ValueSeal>,
        unsealer: Arc<dyn Unsealer>,
        ask: Arc<dyn Ask>,
        rule: NewPasswordRule,
        limit: Duration,
    ) -> Result<Self, ChangeRefusal> {
        if unsealer.proves() < Proof::Knowledge {
            return Err(ChangeRefusal::NotChangeable);
        }
        Ok(Self {
            store,
            seal,
            unsealer,
            ask,
            rule,
            limit,
        })
    }
}

#[async_trait(?Send)]
impl WayChanger for PasswordChange {
    async fn change(&self, open: &dyn Fn() -> bool) -> Result<(), ChangeRefusal> {
        let (way, stored) = ValueSeal::stored(&self.store)
            .await
            .map_err(|_: OpenError| ChangeRefusal::Store)?
            .ok_or(ChangeRefusal::NotChangeable)?;
        if way != self.unsealer.key() {
            return Err(ChangeRefusal::NotChangeable);
        }
        let refused = Arc::new(Mutex::new(None));
        let checked: Arc<dyn Ask> = Arc::new(CheckedNew {
            inner: Arc::clone(&self.ask),
            rule: self.rule,
            unsealer: Arc::clone(&self.unsealer),
            stored,
            refused: Arc::clone(&refused),
        });
        // The prompt runs on a thread of its own and is AWAITED: the service's runtime keeps serving (lock, other connections) while the
        // person types (M2).
        let sealed = Arc::clone(&self.seal)
            .seal_off_thread(Arc::clone(&self.unsealer), checked, self.limit)
            .await;
        let done = match sealed {
            Err(SealStop::Timeout) => return Err(ChangeRefusal::TimedOut),
            // A way that cannot be reached is not a timeout: its own word.
            Err(SealStop::Failed(OpenError::Unseal(UnsealRefusal::Unavailable))) => {
                return Err(ChangeRefusal::Unreachable);
            }
            Err(SealStop::Locked) => return Err(ChangeRefusal::Locked),
            Err(SealStop::Failed(e)) => Err(e),
            // The lock check runs inside the transaction of the replace, right before the write: the thread held its own copy of the
            // identity, so a lock during the prompt is stopped there.
            Ok(sealed) => match self
                .seal
                .replace_sealed(&self.store, self.unsealer.key(), &sealed, open)
                .await
            {
                Err(SealStop::Locked) => return Err(ChangeRefusal::Locked),
                other => other.map_err(SealStop::into_open),
            },
        };
        match done {
            Ok(()) => Ok(()),
            Err(_) => Err(refused
                .lock()
                .ok()
                .and_then(|slot| *slot)
                .unwrap_or(ChangeRefusal::Store)),
        }
    }
}

impl crate::Opened {
    /// The proof of presence by the vault password for THIS file (the typed password must open the sealed identity stored in it). The `vault.key`
    /// text this reads is valid only while the start lock of this `Opened` is held: nobody else can rotate the file under it. The
    /// store itself never leaves `Opened`.
    ///
    /// # Errors
    /// [`crate::NoPasswordProof`].
    pub async fn password_proof(
        &self,
        unsealer: Arc<dyn Unsealer>,
        ask: Arc<dyn Ask>,
        words: Arc<dyn crate::ChallengeWords>,
    ) -> Result<crate::PassphraseProof, crate::NoPasswordProof> {
        // A file opened by `open_record` keeps its sealed identity in `vault.key`; the old path keeps it in the db.
        match &self.record {
            Some(record) => crate::PassphraseProof::of_record(record, unsealer, ask, words),
            None => crate::PassphraseProof::of_store(&self.store, unsealer, ask, words).await,
        }
    }

    /// The password change for the opened file (the store never leaves `Opened`): it asks the NEW password through `ask`, held to
    /// `rule`, and replaces the sealed identity in one transaction. Made before the core takes the file over, like the proof.
    ///
    /// # Errors
    /// [`crate::ChangeRefusal::NotChangeable`] when the way proves nothing (no password to change).
    pub fn password_change(
        &self,
        unsealer: Arc<dyn Unsealer>,
        ask: Arc<dyn Ask>,
        rule: crate::NewPasswordRule,
        limit: std::time::Duration,
    ) -> Result<crate::PasswordChange, crate::ChangeRefusal> {
        // W7: a record vault keeps its identity in `vault.key`; its password change is the rotation (`rotation`), never this.
        if self.record.is_some() {
            return Err(crate::ChangeRefusal::NotChangeable);
        }
        crate::PasswordChange::new(
            Arc::clone(&self.store),
            Arc::clone(&self.seal),
            unsealer,
            ask,
            rule,
            limit,
        )
    }
}
