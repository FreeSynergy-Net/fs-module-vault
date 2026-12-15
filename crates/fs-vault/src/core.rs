//! The vault core: audit first, then policy, then the repository. No capnp, no OS.
//!
//! Pattern: Facade – one entry point for every action; each action runs `gate` (decide, audit, then act) so that a
//! missing audit line means the action did not happen (fail-closed).

use std::cell::Cell;

use fs_objects::v5::{Clock, new_id};
use fs_types::{PersonRef, SecretId, Utc};

use crate::audit::{Action, AuditEvent, AuditLog};
use crate::audit_store::StoreAudit;
use crate::meta::{EntryMeta, Purpose};
use crate::open::Opened;
use crate::policy::{LeaseCase, Peer, may_manage};
use crate::refusal::Refusal;
use crate::repository::{EntryRepository, RepoError, Value};
use crate::start_lock::StartLock;
use crate::state::EntryState;
use crate::store_v5::V5Entries;
pub use crate::types::{Lease, NewEntry, VaultError};

/// The core.
pub struct VaultCore {
    pub(crate) repo: Box<dyn EntryRepository>,
    audit: Box<dyn AuditLog>,
    pub(crate) me: PersonRef,
    clock: Clock,
    pub(crate) locked: Cell<bool>,
    /// One action at a time: check, audit and act of an action are one unit across every `await`.
    serial: tokio::sync::Mutex<()>,
    /// The start lock of the vault file: held as long as this core lives (one core per file).
    _start_lock: Option<StartLock>,
}

impl VaultCore {
    /// The one public way to a core: it consumes the [`Opened`] of `open_or_init`, so the start lock and every clone of the
    /// store live and die with this core (the repository and the audit log hold the only clones). The audit log is the
    /// one in the vault file ([`StoreAudit`]); `me` is the owner of every entry.
    #[must_use]
    pub fn open(opened: Opened, me: PersonRef, clock: Clock) -> Self {
        let (store, seal, lock) = opened.into_parts();
        Self::assemble(
            Box::new(V5Entries::new(store.clone(), seal)),
            Box::new(StoreAudit::new(store)),
            me,
            clock,
            Some(lock),
        )
    }

    /// Put the parts together without a start lock. Only for tests (feature `testing`, never in the service binary):
    /// the one public way is [`VaultCore::open`].
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn new(
        repo: Box<dyn EntryRepository>,
        audit: Box<dyn AuditLog>,
        me: PersonRef,
        clock: Clock,
    ) -> Self {
        Self::assemble(repo, audit, me, clock, None)
    }

    /// [`VaultCore::new`] that also takes the start lock (a test of the lock with own parts). Only for tests.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn new_holding(
        repo: Box<dyn EntryRepository>,
        audit: Box<dyn AuditLog>,
        me: PersonRef,
        clock: Clock,
        lock: StartLock,
    ) -> Self {
        Self::assemble(repo, audit, me, clock, Some(lock))
    }

    /// The start lock hangs on the core, not on the store: it lives as long as this core, and the store clones inside
    /// the repository and the audit log fall with it (a clone made elsewhere is not covered: `Opened` hides the store).
    fn assemble(
        repo: Box<dyn EntryRepository>,
        audit: Box<dyn AuditLog>,
        me: PersonRef,
        clock: Clock,
        start_lock: Option<StartLock>,
    ) -> Self {
        Self {
            repo,
            audit,
            me,
            clock,
            locked: Cell::new(false),
            serial: tokio::sync::Mutex::new(()),
            _start_lock: start_lock,
        }
    }

    /// Take the turn. Every public action holds it from the first read to the last write: a `forget` or `disable` that
    /// overlaps at an `await` waits, so `Forgotten` is never left and `material` never hands out after a `disable`.
    pub(crate) async fn turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.serial.lock().await
    }

    pub(crate) fn now(&self) -> Utc {
        Utc::from_millis(self.clock.now())
    }

    /// Decide, tell the audit log, and only then let the action go on.
    pub(crate) async fn gate(
        &self,
        action: Action,
        peer: &Peer,
        entry: Option<SecretId>,
        purpose: Option<&Purpose>,
        decision: Result<(), Refusal>,
    ) -> Result<(), VaultError> {
        let decision = if self.locked.get() && action != Action::Lock {
            Err(Refusal::Locked)
        } else {
            decision
        };
        let e = AuditEvent {
            at: self.now(),
            action,
            entry,
            peer: peer.program.clone(),
            purpose: purpose.cloned(),
            outcome_hint: decision.err(),
        };
        self.audit.before(&e).await.map_err(VaultError::Audit)?;
        decision.map_err(VaultError::Refused)
    }

    /// Load the entry, check `rule`, audit, and give back the meta.
    pub(crate) async fn guarded(
        &self,
        action: Action,
        peer: &Peer,
        id: SecretId,
        purpose: Option<&Purpose>,
        rule: impl FnOnce(&LeaseCase<'_>) -> Result<(), Refusal>,
    ) -> Result<EntryMeta, VaultError> {
        let meta = self.repo.meta(id).await?;
        let decision = meta.as_ref().map_or(Err(Refusal::NotFound), |m| {
            rule(&LeaseCase {
                peer,
                meta: m,
                owner: &self.me,
            })
        });
        self.gate(action, peer, Some(id), purpose, decision).await?;
        meta.ok_or(VaultError::Refused(Refusal::NotFound))
    }

    async fn create(
        &self,
        action: Action,
        peer: &Peer,
        new: NewEntry,
        value: Value,
    ) -> Result<SecretId, VaultError> {
        let id = SecretId::new(
            new_id(self.clock.now())
                .map_err(|e| VaultError::Repo(RepoError::Store(e.to_string())))?,
        );
        let meta = EntryMeta {
            id,
            kind: new.kind,
            label: new.label,
            owner: self.me.clone(),
            allowed: new.allowed,
            state: EntryState::Active,
            created: self.now(),
            rotated: None,
            shown: false,
        };
        let door = may_manage(&LeaseCase {
            peer,
            meta: &meta,
            owner: &self.me,
        });
        self.gate(action, peer, Some(id), None, door).await?;
        self.repo.insert(&meta, value).await?;
        Ok(id)
    }

    /// A new entry with a value the vault makes (32 random bytes); the value never leaves.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn generate(&self, peer: &Peer, new: NewEntry) -> Result<SecretId, VaultError> {
        let _turn = self.turn().await;
        let mut b = vec![0_u8; 32];
        getrandom::fill(&mut b)
            .map_err(|_| VaultError::Repo(RepoError::Store("no OS randomness".into())))?;
        self.create(Action::Generate, peer, new, Value::new(b))
            .await
    }

    /// A new entry with the value a person typed (the service calls this from `SecretInput.submit`).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn input(
        &self,
        peer: &Peer,
        new: NewEntry,
        value: Value,
    ) -> Result<SecretId, VaultError> {
        let _turn = self.turn().await;
        self.create(Action::Input, peer, new, value).await
    }
}
