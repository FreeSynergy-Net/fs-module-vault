//! The steps of an entry's life that only a person's door may ask for.
//!
//! Pattern: Command (each method is one audited step along the table of `EntryState`).

use fs_types::SecretId;

use crate::audit::Action;
use crate::core::VaultCore;
use crate::policy::{LeaseCase, Peer, may_manage};
use crate::refusal::Refusal;
use crate::repository::Value;
use crate::state::{EntryState, Step};
use crate::types::VaultError;

fn door_then(c: &LeaseCase<'_>, step: Step) -> Result<(), Refusal> {
    may_manage(c)?;
    c.meta.state.after(step).map(|_| ())
}

impl VaultCore {
    async fn simple(
        &self,
        a: Action,
        peer: &Peer,
        id: SecretId,
        step: Step,
    ) -> Result<(), VaultError> {
        self.guarded(a, peer, id, None, |c| door_then(c, step))
            .await
            .map(|_| ())
    }

    /// Switch off.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn disable(&self, peer: &Peer, id: SecretId) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        self.simple(Action::Disable, peer, id, Step::Disable)
            .await?;
        Ok(self.repo.set_state(id, EntryState::Disabled).await?)
    }

    /// Switch on.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn enable(&self, peer: &Peer, id: SecretId) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        self.simple(Action::Enable, peer, id, Step::Enable).await?;
        Ok(self.repo.set_state(id, EntryState::Active).await?)
    }

    /// Begin a rotation: from now on nothing is handed out until `confirm` or `cancel_rotate`.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn rotate(&self, peer: &Peer, id: SecretId) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        self.simple(Action::Rotate, peer, id, Step::Rotate).await?;
        Ok(self.repo.set_state(id, EntryState::Rotating).await?)
    }

    /// The new value of a rotation (the service calls this from `SecretInput.submit`).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn submit(&self, peer: &Peer, id: SecretId, value: Value) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        let rule = |c: &LeaseCase<'_>| {
            may_manage(c)?;
            match c.meta.state {
                EntryState::Rotating => Ok(()),
                EntryState::Forgotten => Err(Refusal::Forgotten),
                _ => Err(Refusal::NotRotating),
            }
        };
        self.guarded(Action::Submit, peer, id, None, rule).await?;
        Ok(self.repo.put_pending(id, value).await?)
    }

    /// Take the submitted value: ONE transaction, the old value is replaced.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn confirm(&self, peer: &Peer, id: SecretId) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        let submitted = self.repo.has_pending(id).await?;
        let rule = |c: &LeaseCase<'_>| {
            may_manage(c)?;
            c.meta.state.confirm_with(submitted).map(|_| ())
        };
        self.guarded(Action::Confirm, peer, id, None, rule).await?;
        Ok(self.repo.promote_pending(id, self.now()).await?)
    }

    /// Drop the rotation: the new value is wiped, the entry is `Active` again.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn cancel_rotate(&self, peer: &Peer, id: SecretId) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        self.simple(Action::CancelRotate, peer, id, Step::CancelRotate)
            .await?;
        Ok(self.repo.drop_pending(id).await?)
    }

    /// End the entry: value and pending are deleted, the meta stays as a tombstone. Forgetting twice is a no-op.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn forget(&self, peer: &Peer, id: SecretId) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        let meta = self
            .guarded(Action::Forget, peer, id, None, |c| {
                door_then(c, Step::Forget)
            })
            .await?;
        if meta.state == EntryState::Forgotten {
            return Ok(());
        }
        Ok(self.repo.wipe(id).await?)
    }
}
