//! The steps of an entry's life that only a management field of the person may ask for, and the person's consent.
//!
//! Pattern: Command (each method is one audited step along the table of `EntryState`).

use fs_types::SecretId;

use crate::audit::Action;
use crate::core::VaultCore;
use crate::door::{AccessKind, AccessName};
use crate::meta::EntryMeta;
use crate::proof::{Spent, Verb};
use crate::refusal::Refusal;
use crate::repository::Value;
use crate::state::{EntryState, Step};
use crate::types::VaultError;
use crate::way_change::ChangeRefusal;

fn then(m: &EntryMeta, step: Step) -> Result<(), Refusal> {
    m.state.after(step).map(|_| ())
}

/// The state rule of one verb (a plain function: no closure state to drift).
type Rule = fn(&EntryMeta) -> Result<(), Refusal>;

/// The ONE table of the verbs that need a fresh proof: the audited action and the rule of the entry's state. `preview` and every verb read
/// it, so the dry run and the real thing cannot drift apart. `None` for a verb the core does not run (yet).
fn proven(verb: Verb) -> Option<(Action, Rule)> {
    Some(match verb {
        Verb::Allow => (Action::Allow, |m| match m.state {
            EntryState::Forgotten => Err(Refusal::Forgotten),
            _ => Ok(()),
        }),
        Verb::Forget => (Action::Forget, |m| then(m, Step::Forget)),
        Verb::Rotate => (Action::Rotate, |m| then(m, Step::Rotate)),
        Verb::Disable => (Action::Disable, |m| then(m, Step::Disable)),
        Verb::Enable => (Action::Enable, |m| then(m, Step::Enable)),
        Verb::ShowOnce => (Action::ShowOnce, |m| match m.state {
            _ if m.shown => Err(Refusal::AlreadyShown),
            EntryState::Active => Ok(()),
            EntryState::Disabled => Err(Refusal::Disabled),
            EntryState::Rotating => Err(Refusal::Rotating),
            EntryState::Forgotten => Err(Refusal::Forgotten),
        }),
        Verb::ChangeWay => return None, // not an entry verb: `VaultCore::change_way`
    })
}

impl VaultCore {
    async fn simple(
        &self,
        a: Action,
        door: &AccessKind,
        id: SecretId,
        step: Step,
    ) -> Result<(), VaultError> {
        self.guarded(a, door, id, None, |m| then(m, step))
            .await
            .map(|_| ())
    }

    /// One verb that needs a fresh proof: the proof is checked inside the audited decision, so a wrong or missing proof is told in the
    /// line like any refusal. `target` is the door that is given consent (`allow`), else the asking door.
    async fn proven_step(
        &self,
        verb: Verb,
        door: &AccessKind,
        id: SecretId,
        proof: &Spent,
        target: Option<&AccessName>,
    ) -> Result<EntryMeta, VaultError> {
        let (action, rule) = proven(verb).ok_or(VaultError::Refused(Refusal::Unsupported))?;
        let named = target.or_else(|| door.name());
        let check = |m: &EntryMeta| {
            proof.check(verb, Some(id), named)?;
            rule(m)
        };
        self.guarded(action, door, id, None, check).await
    }

    /// The door's and the entry's answer for `verb` WITHOUT any line and any change: what a prompt is worth asking about. The meta
    /// comes back (the label the person is shown) only when the verb would be accepted by the rules of the door.
    ///
    /// # Errors
    /// [`VaultError`] with the same refusal the verb itself would give for the door and the entry (before a proof is looked at).
    pub async fn preview(
        &self,
        verb: Verb,
        door: &AccessKind,
        id: SecretId,
    ) -> Result<EntryMeta, VaultError> {
        let (action, rule) = proven(verb).ok_or(VaultError::Refused(Refusal::Unsupported))?;
        let meta = self.repo.meta(id).await?;
        let decision = if self.locked.get() {
            Err(Refusal::Locked)
        } else {
            self.decide(action, door, meta.as_ref(), rule)
        };
        decision.map_err(VaultError::Refused)?;
        meta.ok_or(VaultError::Refused(Refusal::NotFound))
    }

    /// Show the value of an entry ONCE to the person: the entry is marked shown first (a crash after that loses a display, never shows
    /// twice), then the value is read. Never again for this entry.
    ///
    /// # Errors
    /// [`VaultError`]; `AlreadyShown` when it was shown before.
    pub async fn show_once(
        &self,
        door: &AccessKind,
        id: SecretId,
        proof: Spent,
    ) -> Result<Value, VaultError> {
        let _turn = self.turn().await;
        self.proven_step(Verb::ShowOnce, door, id, &proof, None)
            .await?;
        self.repo.mark_shown(id).await?;
        self.repo
            .value(id)
            .await?
            .ok_or(VaultError::Refused(Refusal::NotFound))
    }

    /// Switch off.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn disable(
        &self,
        door: &AccessKind,
        id: SecretId,
        proof: Spent,
    ) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        self.proven_step(Verb::Disable, door, id, &proof, None)
            .await?;
        Ok(self.repo.set_state(id, EntryState::Disabled).await?)
    }

    /// Switch on.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn enable(
        &self,
        door: &AccessKind,
        id: SecretId,
        proof: Spent,
    ) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        self.proven_step(Verb::Enable, door, id, &proof, None)
            .await?;
        Ok(self.repo.set_state(id, EntryState::Active).await?)
    }

    /// Begin a rotation: from now on nothing is handed out until `confirm` or `cancel_rotate`.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn rotate(
        &self,
        door: &AccessKind,
        id: SecretId,
        proof: Spent,
    ) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        self.proven_step(Verb::Rotate, door, id, &proof, None)
            .await?;
        Ok(self.repo.set_state(id, EntryState::Rotating).await?)
    }

    /// The new value of a rotation (the service calls this from `SecretInput.submit`).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn submit(
        &self,
        door: &AccessKind,
        id: SecretId,
        value: Value,
    ) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        let rule = |m: &EntryMeta| match m.state {
            EntryState::Rotating => Ok(()),
            EntryState::Forgotten => Err(Refusal::Forgotten),
            _ => Err(Refusal::NotRotating),
        };
        self.guarded(Action::Submit, door, id, None, rule).await?;
        Ok(self.repo.put_pending(id, value).await?)
    }

    /// Take the submitted value: ONE transaction, the old value is replaced.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn confirm(&self, door: &AccessKind, id: SecretId) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        let submitted = self.repo.has_pending(id).await?;
        let rule = |m: &EntryMeta| m.state.confirm_with(submitted).map(|_| ());
        self.guarded(Action::Confirm, door, id, None, rule).await?;
        Ok(self.repo.promote_pending(id, self.now()).await?)
    }

    /// Drop the rotation: the new value is wiped, the entry is `Active` again.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn cancel_rotate(&self, door: &AccessKind, id: SecretId) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        self.simple(Action::CancelRotate, door, id, Step::CancelRotate)
            .await?;
        Ok(self.repo.drop_pending(id).await?)
    }

    /// End the entry: value and pending are deleted, the meta stays as a tombstone. Forgetting twice is a no-op.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn forget(
        &self,
        door: &AccessKind,
        id: SecretId,
        proof: Spent,
    ) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        let meta = self
            .proven_step(Verb::Forget, door, id, &proof, None)
            .await?;
        if meta.state == EntryState::Forgotten {
            return Ok(());
        }
        Ok(self.repo.wipe(id).await?)
    }
}

impl VaultCore {
    /// The person agrees that `name` may use the entry. Only a management field of the person has this power (a runner cannot
    /// write its own name); the name is stored as a door name, once (agreeing twice changes nothing).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn allow(
        &self,
        door: &AccessKind,
        id: SecretId,
        name: &AccessName,
        proof: Spent,
    ) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        // The proof names the door that is GIVEN consent: a yes for door X is no yes for door Y.
        let meta = self
            .proven_step(Verb::Allow, door, id, &proof, Some(name))
            .await?;
        if meta.allowed.contains(name) {
            return Ok(());
        }
        Ok(self.repo.allow(id, name).await?)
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
        let _turn = self.turn().await;
        let decision = if !door.may(fs_kernel_interfaces::vault::VaultAction::ChangeWay) {
            Err(Refusal::NotAllowed)
        } else if self.way.is_none() {
            Err(Refusal::Unsupported)
        } else {
            proof.check(Verb::ChangeWay, None, door.name())
        };
        self.gate(Action::ChangeWay, door, None, None, decision)
            .await?;
        let way = self
            .way
            .as_ref()
            .ok_or(VaultError::Refused(Refusal::Unsupported))?;
        way.change().await.map_err(|why| match why {
            ChangeRefusal::NoNewPassword | ChangeRefusal::TooShort | ChangeRefusal::SameAsOld => {
                VaultError::Refused(Refusal::BadInput)
            }
            ChangeRefusal::NotChangeable => VaultError::Refused(Refusal::Unsupported),
            ChangeRefusal::Store => {
                VaultError::Repo(crate::repository::RepoError::Store(why.code().to_owned()))
            }
        })
    }
}
