//! The vault password as a proof of presence.
//!
//! Pattern: Strategy (the `Passphrase` kind of [`PresenceProof`]) + Adapter over the `Unsealer`. The person types the password into the
//! prompt the SERVICE starts (the `Ask` handed in); the proof is that the typed password opens the SEALED identity stored in the vault
//! file. Nothing a caller sends is ever a password here: only this object's own `Ask` is asked.
//!
//! Only a way that proves knowledge counts: under the OS keyring way the identity opens without anybody, so it would be a fake proof
//! and the object is not made (management is absent there, with its reason, until the OS presence check exists).
//!
//! Honest limit: the sealed identity is read once when the object is made; after a change of way, make a new one.

use std::sync::Arc;

use fs_objects::v5::Store;
use fs_vault_envelope::{Ask, ConfirmLine, Passphrase, Proof, Purpose, SealedIdentity, Unsealer};

use super::challenge::Challenge;
use super::kind::{PresenceProof, ProofKind};
use super::words::ChallengeWords;
use crate::open::OpenError;
use crate::seal::ValueSeal;

/// Why no password proof can be offered; a stable word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoPasswordProof {
    /// The file has no identity yet.
    NoIdentity,
    /// The file was sealed by another way than the one handed in.
    WayDiffers,
    /// The way proves nothing (the OS keyring): a password cannot be asked for.
    ProvesNothing,
    /// The file could not be read.
    Unreadable,
}

impl NoPasswordProof {
    /// The stable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoIdentity => "no-identity",
            Self::WayDiffers => "way-differs",
            Self::ProvesNothing => "way-proves-nothing",
            Self::Unreadable => "store",
        }
    }
}

/// The vault password, checked against the sealed identity of the file.
pub struct PassphraseProof {
    sealed: SealedIdentity,
    unsealer: Arc<dyn Unsealer>,
    ask: Arc<dyn Ask>,
    words: Arc<dyn ChallengeWords>,
}

/// The prompt of ONE proof: whatever the unsealer asks, the person is shown the sentence of the challenge.
struct Confirming<'a> {
    ask: &'a dyn Ask,
    line: ConfirmLine,
    within: std::time::Duration,
}

impl Ask for Confirming<'_> {
    fn passphrase(&self, _purpose: Purpose) -> Option<Passphrase> {
        self.ask.confirm(&self.line, self.within)
    }
}

impl PassphraseProof {
    /// The proof for the vault in `store`, opened by `unsealer`, asking the person through `ask` (the service's own prompt).
    ///
    /// # Errors
    /// [`NoPasswordProof`].
    pub async fn of_store(
        store: &Store,
        unsealer: Arc<dyn Unsealer>,
        ask: Arc<dyn Ask>,
        words: Arc<dyn ChallengeWords>,
    ) -> Result<Self, NoPasswordProof> {
        if unsealer.proves() < Proof::Knowledge {
            return Err(NoPasswordProof::ProvesNothing);
        }
        let (way, sealed) = ValueSeal::stored(store)
            .await
            .map_err(|_: OpenError| NoPasswordProof::Unreadable)?
            .ok_or(NoPasswordProof::NoIdentity)?;
        if way != unsealer.key() {
            return Err(NoPasswordProof::WayDiffers);
        }
        Ok(Self {
            sealed,
            unsealer,
            ask,
            words,
        })
    }
}

impl PassphraseProof {
    /// The proof for a vault whose identity lives in `vault.key` (the record the open used): the sealed identity and the way word are the file's.
    ///
    /// # Errors
    /// [`NoPasswordProof::ProvesNothing`] for a way that proves nothing; [`NoPasswordProof::WayDiffers`] for a record of another way.
    pub(crate) fn of_record(
        record: &fs_vault_envelope::KeyFileText,
        unsealer: Arc<dyn Unsealer>,
        ask: Arc<dyn Ask>,
        words: Arc<dyn ChallengeWords>,
    ) -> Result<Self, NoPasswordProof> {
        if unsealer.proves() < Proof::Knowledge {
            return Err(NoPasswordProof::ProvesNothing);
        }
        if record.way != unsealer.key() {
            return Err(NoPasswordProof::WayDiffers);
        }
        Ok(Self {
            sealed: record.identity.clone(),
            unsealer,
            ask,
            words,
        })
    }
}

impl PresenceProof for PassphraseProof {
    fn kind(&self) -> ProofKind {
        ProofKind::Passphrase
    }

    /// Asks the person (the prompt blocks and the work factor is high, so it runs on its own thread, never on the caller's runtime);
    /// true only when the typed password opens the sealed identity.
    ///
    /// The prompt names the challenge (verb, entry, door). A challenge that cannot be put into words is not asked (false).
    fn prove(&self, challenge: &Challenge) -> bool {
        let Some(line) = self.words.say(challenge) else {
            return false;
        };
        let confirming = Confirming {
            ask: self.ask.as_ref(),
            line,
            within: challenge.within,
        };
        std::thread::scope(|s| {
            s.spawn(|| self.unsealer.unseal(&self.sealed, &confirming).is_ok())
                .join()
                .unwrap_or(false)
        })
    }
}
