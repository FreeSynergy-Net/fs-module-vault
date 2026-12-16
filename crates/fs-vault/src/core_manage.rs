//! The steps of an entry's life that only a management field of the person may ask for, and the person's consent.
//!
//! Pattern: Command (each method is one audited step along the table of `EntryState`).

use fs_types::SecretId;

use crate::audit::Action;
use crate::core::VaultCore;
use crate::door::{AccessKind, AccessName};
use crate::meta::EntryMeta;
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
    ) -> Result<(), VaultError> {
        self.guarded(a, door, id, None, |m| then(m, step))
            .await
            .map(|_| ())
    }

    /// Switch off.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn disable(&self, door: &AccessKind, id: SecretId) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        self.simple(Action::Disable, door, id, Step::Disable)
            .await?;
        Ok(self.repo.set_state(id, EntryState::Disabled).await?)
    }

    /// Switch on.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn enable(&self, door: &AccessKind, id: SecretId) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        self.simple(Action::Enable, door, id, Step::Enable).await?;
        Ok(self.repo.set_state(id, EntryState::Active).await?)
    }

    /// Begin a rotation: from now on nothing is handed out until `confirm` or `cancel_rotate`.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn rotate(&self, door: &AccessKind, id: SecretId) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        self.simple(Action::Rotate, door, id, Step::Rotate).await?;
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
    pub async fn forget(&self, door: &AccessKind, id: SecretId) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        let meta = self
            .guarded(Action::Forget, door, id, None, |m| then(m, Step::Forget))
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
    ) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        let meta = self
            .guarded(Action::Allow, door, id, None, |m| match m.state {
                EntryState::Forgotten => Err(Refusal::Forgotten),
                _ => Ok(()),
            })
            .await?;
        if meta.allowed.contains(name) {
            return Ok(());
        }
        Ok(self.repo.allow(id, name).await?)
    }
}
