//! The reading side of the core: lease, material, meta, list, lock.
//!
//! Pattern: Command (each method is one audited action; `lease` and `material` both run the whole rules of the door).

use fs_kernel_interfaces::vault::VaultAction;
use fs_kernel_types::{BasicValue, PersonRef, SecretId};

use crate::audit::Action;
use crate::core::VaultCore;
use crate::door::AccessKind;
use crate::meta::{EntryMeta, Purpose};
use crate::policy::{LeaseCase, PurposeCoupling, Spec as _};
use crate::refusal::Refusal;
use crate::repository::Value;
use crate::types::{Lease, VaultError};

impl VaultCore {
    /// Ask for a lease: a door whose kind may lease, whose catalog runs with the entry kind, that the person agreed to, `Active`, mine.
    /// A door the person has not agreed to yet gets `not-yet` and nothing else (no label, no entry name). The value comes only with [`VaultCore::material`].
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn lease(
        &self,
        door: &AccessKind,
        id: SecretId,
        purpose: Purpose,
    ) -> Result<Lease, VaultError> {
        let _turn = self.turn().await?;
        let coupled = |m: &EntryMeta| {
            // An entry bound to one door is leased only through `lease_bound` (the service's catalog check): fail closed here.
            if m.props.bound_door() {
                return Err(Refusal::NotAllowed);
            }
            PurposeCoupling.check(&LeaseCase {
                meta: m,
                purpose: &purpose,
            })
        };
        self.guarded(Action::Lease, door, id, Some(&purpose), coupled)
            .await?;
        Ok(Lease {
            id,
            door: door.clone(),
            purpose,
        })
    }

    /// The value, checked AGAIN (a `disable` or `forget` in between gives nothing).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn material(&self, lease: &Lease) -> Result<Value, VaultError> {
        // check and value in ONE turn: a `disable` cannot slip in between
        let _turn = self.turn().await?;
        self.guarded(
            Action::Material,
            &lease.door,
            lease.id,
            Some(&lease.purpose),
            |m| {
                PurposeCoupling.check(&LeaseCase {
                    meta: m,
                    purpose: &lease.purpose,
                })
            },
        )
        .await?;
        self.repo
            .value(lease.id)
            .await?
            .ok_or(VaultError::Refused(Refusal::NotFound))
    }

    /// The metadata of one entry (only a door of a management field: labels are data too).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn meta(&self, door: &AccessKind, id: SecretId) -> Result<EntryMeta, VaultError> {
        let _turn = self.turn().await?;
        self.guarded(Action::Meta, door, id, None, |_| Ok(())).await
    }

    /// All entries of `owner`, who must be "me" (the owner never comes from the caller's say-so).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn list(
        &self,
        door: &AccessKind,
        owner: &PersonRef,
    ) -> Result<Vec<EntryMeta>, VaultError> {
        let _turn = self.turn().await?;
        let d = if !door.may(VaultAction::List) {
            Err(Refusal::NotAllowed)
        } else if owner.id.canonical() != self.me.id.canonical() {
            Err(Refusal::NotOwner)
        } else {
            Ok(())
        };
        self.gate(Action::List, door, None, None, d).await?;
        Ok(self.repo.list().await?)
    }

    /// All entries of the vault's own person (the owner is `me`, never the caller's say-so).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn list_mine(&self, door: &AccessKind) -> Result<Vec<EntryMeta>, VaultError> {
        self.list(door, &self.me.clone()).await
    }

    /// One connection introduced itself as `door`: the audit line is written (the door-name column), then the decision stands.
    /// `decision` is the vault's own answer to the introduction (its catalog knows the package or part, the connection had not
    /// introduced before); a refusal is audited too.
    ///
    /// # Errors
    /// [`VaultError`]: the refusal, or the audit that is down.
    pub async fn note_introduce(
        &self,
        door: &AccessKind,
        decision: Result<(), Refusal>,
    ) -> Result<(), VaultError> {
        let _turn = self.turn().await?;
        self.gate(Action::Introduce, door, None, None, decision)
            .await
    }

    /// The quick lock at once and without a wait (locking only closes, so it never fails and needs no turn): every later call is
    /// refused `locked`. The audited form is [`VaultCore::lock`].
    pub fn lock_now(&self) {
        self.locked.set(true);
    }

    /// The quick lock: audit, then every later call is refused `locked` until the service is started again. This core does not end the
    /// process; the service that serves the wire does (`ServedRoot::lock_audited`), as the contract says: the exit is the only wipe of the
    /// opened identity, the waiting typed secrets and the engine's key text.
    ///
    /// # Errors
    /// `Audit` when the line cannot be written (the lock still does not run).
    pub async fn lock(&self, door: &AccessKind) -> Result<(), VaultError> {
        let _turn = self.turn().await?;
        self.gate(Action::Lock, door, None, None, Ok(())).await?;
        self.locked.set(true);
        Ok(())
    }
}
