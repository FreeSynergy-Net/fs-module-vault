//! The vault core: audit first, then policy, then the repository. No capnp, no OS.
//!
//! Pattern: Facade – one entry point for every action; each action runs `gate` (decide, audit, then act) so that a
//! missing audit line means the action did not happen (fail-closed).

use std::cell::Cell;

use fs_objects::v5::{Clock, new_id};
use fs_types::{BasicValue, PersonRef, SecretId, Utc};

use crate::audit::{Action, AuditError, AuditEvent, AuditLog};
use crate::meta::{EntryMeta, Kind, Label, ProgramId, Purpose};
use crate::policy::{LeaseCase, Peer, may_lease, may_manage, may_read};
use crate::refusal::Refusal;
use crate::repository::{EntryRepository, RepoError, Value};
use crate::state::EntryState;

/// What an action can end in. Never holds a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultError {
    /// The vault said no (audited).
    Refused(Refusal),
    /// The audit line could not be written: the action did not run.
    Audit(AuditError),
    /// The file said no.
    Repo(RepoError),
}

impl From<RepoError> for VaultError {
    fn from(e: RepoError) -> Self {
        Self::Repo(e)
    }
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "refused: {r}"),
            Self::Audit(e) => e.fmt(f),
            Self::Repo(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for VaultError {}

/// What a new entry says about itself.
#[derive(Clone, Debug)]
pub struct NewEntry {
    /// The open kind.
    pub kind: Kind,
    /// The label.
    pub label: Label,
    /// Programs that may lease it.
    pub allowed: Vec<ProgramId>,
}

/// A granted lease: says who may read which entry and why; it holds no value.
#[derive(Clone, Debug)]
pub struct Lease {
    /// The entry.
    pub id: SecretId,
    /// The caller it was granted to.
    pub peer: Peer,
    /// Why.
    pub purpose: Purpose,
}

/// The core.
pub struct VaultCore {
    pub(crate) repo: Box<dyn EntryRepository>,
    audit: Box<dyn AuditLog>,
    pub(crate) me: PersonRef,
    clock: Clock,
    locked: Cell<bool>,
}

impl VaultCore {
    /// Put the parts together; `me` is the owner of every entry.
    #[must_use]
    pub fn new(
        repo: Box<dyn EntryRepository>,
        audit: Box<dyn AuditLog>,
        me: PersonRef,
        clock: Clock,
    ) -> Self {
        Self {
            repo,
            audit,
            me,
            clock,
            locked: Cell::new(false),
        }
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
        self.create(Action::Input, peer, new, value).await
    }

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
        self.guarded(Action::Meta, peer, id, None, may_read).await
    }

    /// All entries of `owner`, who must be "me" (the owner never comes from the caller's say-so).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn list(&self, peer: &Peer, owner: &PersonRef) -> Result<Vec<EntryMeta>, VaultError> {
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
        self.gate(Action::Lock, peer, None, None, Ok(())).await?;
        self.locked.set(true);
        Ok(())
    }
}
