//! The reading side of the core: lease, material, meta, list, lock.
//!
//! Pattern: Command (each method is one audited action; `lease` and `material` both run the whole policy).

use fs_types::{BasicValue, PersonRef, SecretId};

use crate::audit::Action;
use crate::core::VaultCore;
use crate::meta::{EntryMeta, Purpose};
use crate::policy::{Peer, may_lease, may_read};
use crate::refusal::Refusal;
use crate::repository::Value;
use crate::types::{Lease, VaultError};

impl VaultCore {
    /// Ask for a lease: known program, allowed, `Active`, mine. The value comes only with [`VaultCore::material`].
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn lease(
        &self,
        peer: &Peer,
        id: SecretId,
        purpose: Purpose,
    ) -> Result<Lease, VaultError> {
        let _turn = self.turn().await;
        self.guarded(Action::Lease, peer, id, Some(&purpose), may_lease)
            .await?;
        Ok(Lease {
            id,
            peer: peer.clone(),
            purpose,
        })
    }

    /// The value, checked AGAIN (a `disable` or `forget` in between gives nothing).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn material(&self, lease: &Lease) -> Result<Value, VaultError> {
        // check and value in ONE turn: a `disable` cannot slip in between
        let _turn = self.turn().await;
        self.guarded(
            Action::Material,
            &lease.peer,
            lease.id,
            Some(&lease.purpose),
            may_lease,
        )
        .await?;
        self.repo
            .value(lease.id)
            .await?
            .ok_or(VaultError::Refused(Refusal::NotFound))
    }

    /// The metadata of one entry.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn meta(&self, peer: &Peer, id: SecretId) -> Result<EntryMeta, VaultError> {
        let _turn = self.turn().await;
        self.guarded(Action::Meta, peer, id, None, may_read).await
    }

    /// All entries of `owner`, who must be "me" (the owner never comes from the caller's say-so).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn list(&self, peer: &Peer, owner: &PersonRef) -> Result<Vec<EntryMeta>, VaultError> {
        let _turn = self.turn().await;
        let d = if peer.program.is_none() {
            Err(Refusal::UnknownProgram)
        } else if owner.id.canonical() != self.me.id.canonical() {
            Err(Refusal::NotOwner)
        } else {
            Ok(())
        };
        self.gate(Action::List, peer, None, None, d).await?;
        Ok(self.repo.list().await?)
    }

    /// The quick lock: audit, then every later call is refused (the service then ends the process).
    ///
    /// # Errors
    /// `Audit` when the line cannot be written (the lock still does not run).
    pub async fn lock(&self, peer: &Peer) -> Result<(), VaultError> {
        let _turn = self.turn().await;
        self.gate(Action::Lock, peer, None, None, Ok(())).await?;
        self.locked.set(true);
        Ok(())
    }
}
