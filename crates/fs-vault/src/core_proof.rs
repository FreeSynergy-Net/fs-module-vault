//! The proof-related acts of the core: the audit line of a proof, and changing how the vault itself is opened.
//!
//! Pattern: Command (each method is one audited step; the line is written BEFORE the act may run).

use crate::audit::{Action, AuditEvent};
use crate::core::VaultCore;
use crate::door::AccessKind;
use crate::proof::{Spent, Verb};
use crate::refusal::Refusal;
use crate::types::VaultError;
use crate::way_change::ChangeRefusal;

impl VaultCore {
    /// Tell the audit log that a person was asked to prove presence for `challenge`, and how it went (`proved` false = the person did not
    /// prove it, or the proof did not count). The line holds the entry and the door of the challenge and no value; the verb follows in
    /// the line of the action itself. Written BEFORE the action may run.
    ///
    /// # Errors
    /// `Audit` when the line is not safely written (the action must not run then).
    pub async fn tell_proof(
        &self,
        kind: crate::proof::ProofKind,
        challenge: &crate::proof::Challenge,
        proved: bool,
    ) -> Result<(), VaultError> {
        if self.locked_out.get() {
            return Err(VaultError::Refused(Refusal::Locked));
        }
        let action = match kind {
            crate::proof::ProofKind::Passphrase => Action::ProofPassphrase,
            crate::proof::ProofKind::OsPresence => Action::ProofOsPresence,
        };
        let e = AuditEvent {
            at: self.now(),
            action,
            entry: challenge.entry,
            door: Some(challenge.door.clone()),
            purpose: None,
            outcome_hint: (!proved).then_some(Refusal::NotYet),
        };
        self.audit.before(&e).await.map_err(VaultError::Audit)
    }
}

impl VaultCore {
    /// Change how the vault itself is opened (today a new password under the passphrase way). Only a management field of the person has
    /// this power; the proof of the OLD way must be fresh and given for exactly this act; the line of the audit log is written FIRST, and the
    /// whole act is one turn (nothing else runs meanwhile). The new password is asked by the changer at the service's own prompt, never here.
    ///
    /// # Errors
    /// [`VaultError`]: `not-allowed` (the door has no such power), `unsupported` (no changer, or this way has no password), `not-yet` (no
    /// fresh proof for this act), `bad-input` (the new password was refused: too short, the old one, or not given), `locked`.
    pub async fn change_way(&self, door: &AccessKind, proof: Spent) -> Result<(), VaultError> {
        // First turn: the door, the proof and the audit line. It is let go before the prompt (K1): a person who is slow to type holds no verb.
        let way = {
            let _turn = self.turn().await?;
            let decision = if !door.may(fs_kernel_interfaces::vault::VaultAction::ChangeWay) {
                Err(Refusal::NotAllowed)
            } else if self.way.is_none() {
                Err(Refusal::Unsupported)
            } else {
                proof.check(Verb::ChangeWay, None, door.name())
            };
            self.gate(Action::ChangeWay, door, None, None, decision)
                .await?;
            self.way
                .as_ref()
                .cloned()
                .ok_or(VaultError::Refused(Refusal::Unsupported))?
        };
        let asked = way.ask_new().await.map_err(refusal_of)?;
        // Second turn: whatever changed meanwhile is in the vault now, and the copy, the lock-out and the swap run without a gap.
        let _turn = self.turn().await?;
        let door_core = crate::core_held::InTurn(self);
        match asked {
            Some(asked) => asked.change_locking(&door_core).await,
            None => way.change_locking(&door_core).await,
        }
        .map_err(refusal_of)
    }
}

fn refusal_of(why: ChangeRefusal) -> VaultError {
    match why {
        ChangeRefusal::NoNewPassword | ChangeRefusal::TooShort | ChangeRefusal::SameAsOld => {
            VaultError::Refused(Refusal::BadInput)
        }
        ChangeRefusal::NotChangeable | ChangeRefusal::Unreachable => {
            VaultError::Refused(Refusal::Unsupported)
        }
        ChangeRefusal::Locked | ChangeRefusal::NotChanged => VaultError::Refused(Refusal::Locked),
        ChangeRefusal::TimedOut | ChangeRefusal::NoProof => VaultError::Refused(Refusal::NotYet),
        ChangeRefusal::Store | ChangeRefusal::Interrupted => {
            VaultError::Repo(crate::repository::RepoError::Store(why.code().to_owned()))
        }
    }
}
