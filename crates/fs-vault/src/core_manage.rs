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

fn then(m: &EntryMeta, step: Step) -> Result<(), Refusal> {
    m.state.after(step).map(|_| ())
}

impl VaultCore {
    async fn simple(
        &self,
        a: Action,
        door: &AccessKind,
        id: SecretId,
        step: Step,
        proof: Option<(&Spent, Verb)>,
    ) -> Result<(), VaultError> {
        // The proof is checked inside the decision, so a wrong or missing proof is told in the audit line like any refusal.
        let rule = |m: &EntryMeta| {
            if let Some((spent, verb)) = proof {
                spent.check(verb, id, door.name())?;
            }
            then(m, step)
        };
        self.guarded(a, door, id, None, rule).await.map(|_| ())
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
        let action = match verb {
            Verb::Allow => Action::Allow,
            Verb::Forget => Action::Forget,
            Verb::Rotate => Action::Rotate,
            Verb::Disable => Action::Disable,
            Verb::Enable => Action::Enable,
            Verb::ChangeWay | Verb::ShowOnce => {
                return Err(VaultError::Refused(Refusal::Unsupported));
            }
        };
        let meta = self.repo.meta(id).await?;
        let step = |m: &EntryMeta| match verb {
            Verb::Allow => match m.state {
                EntryState::Forgotten => Err(Refusal::Forgotten),
                _ => Ok(()),
            },
            Verb::Forget => then(m, Step::Forget),
            Verb::Rotate => then(m, Step::Rotate),
            Verb::Disable => then(m, Step::Disable),
            _ => then(m, Step::Enable),
        };
        let decision = if self.locked.get() {
            Err(Refusal::Locked)
        } else {
            self.decide(action, door, meta.as_ref(), step)
        };
        decision.map_err(VaultError::Refused)?;
        meta.ok_or(VaultError::Refused(Refusal::NotFound))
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
        self.simple(
            Action::Disable,
            door,
            id,
            Step::Disable,
            Some((&proof, Verb::Disable)),
        )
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
        self.simple(
            Action::Enable,
            door,
            id,
            Step::Enable,
            Some((&proof, Verb::Enable)),
        )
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
        self.simple(
            Action::Rotate,
            door,
            id,
            Step::Rotate,
            Some((&proof, Verb::Rotate)),
        )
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
        self.simple(Action::CancelRotate, door, id, Step::CancelRotate, None)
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
        let rule = |m: &EntryMeta| {
            proof.check(Verb::Forget, id, door.name())?;
            then(m, Step::Forget)
        };
        let meta = self.guarded(Action::Forget, door, id, None, rule).await?;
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
        let rule = |m: &EntryMeta| {
            proof.check(Verb::Allow, id, Some(name))?;
            match m.state {
                EntryState::Forgotten => Err(Refusal::Forgotten),
                _ => Ok(()),
            }
        };
        let meta = self.guarded(Action::Allow, door, id, None, rule).await?;
        if meta.allowed.contains(name) {
            return Ok(());
        }
        Ok(self.repo.allow(id, name).await?)
    }
}
