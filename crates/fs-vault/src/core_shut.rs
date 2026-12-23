//! The ONE place where a locked-out core is shut from its old file: every access to the repository and to the audit sink passes here.
//!
//! Pattern: Decorator (Proxy) – `ShutRepo` and `ShutAudit` wrap the real parts and refuse, with a fixed word, once a password change locked the core
//! out. The old connection stands beside the NEW `vault.db` in the grace after the swap: it must neither read nor write there, whatever method a
//! later change adds to the core (M2 of the row on ae6907ab: no method can forget the check, because none reaches the parts without passing here).

use std::cell::Cell;
use std::rc::Rc;

use async_trait::async_trait;
use fs_kernel_types::{SecretId, Utc};

use crate::audit::{AuditError, AuditEvent, AuditLog};
use crate::door::AccessName;
use crate::meta::EntryMeta;
use crate::repository::{EntryRepository, RepoError, Value};
use crate::state::EntryState;

/// The shared flag: set once, never cleared.
pub(crate) type Out = Rc<Cell<bool>>;

const WORD: &str = "locked-out";

/// The repository, shut after the lock-out.
pub(crate) struct ShutRepo {
    pub(crate) inner: Box<dyn EntryRepository>,
    pub(crate) out: Out,
}

impl ShutRepo {
    pub(crate) fn new(inner: Box<dyn EntryRepository>, out: Out) -> Self {
        Self { inner, out }
    }

    fn open(&self) -> Result<(), RepoError> {
        if self.out.get() {
            Err(RepoError::Store(WORD.into()))
        } else {
            Ok(())
        }
    }
}

#[async_trait(?Send)]
impl EntryRepository for ShutRepo {
    async fn insert(&self, meta: &EntryMeta, value: Value) -> Result<(), RepoError> {
        self.open()?;
        self.inner.insert(meta, value).await
    }
    async fn meta(&self, id: SecretId) -> Result<Option<EntryMeta>, RepoError> {
        self.open()?;
        self.inner.meta(id).await
    }
    async fn list(&self) -> Result<Vec<EntryMeta>, RepoError> {
        self.open()?;
        self.inner.list().await
    }
    async fn value(&self, id: SecretId) -> Result<Option<Value>, RepoError> {
        self.open()?;
        self.inner.value(id).await
    }
    async fn allow(&self, id: SecretId, name: &AccessName) -> Result<(), RepoError> {
        self.open()?;
        self.inner.allow(id, name).await
    }
    async fn set_state(&self, id: SecretId, state: EntryState) -> Result<(), RepoError> {
        self.open()?;
        self.inner.set_state(id, state).await
    }
    async fn mark_shown(&self, id: SecretId) -> Result<(), RepoError> {
        self.open()?;
        self.inner.mark_shown(id).await
    }
    async fn put_pending(&self, id: SecretId, value: Value) -> Result<(), RepoError> {
        self.open()?;
        self.inner.put_pending(id, value).await
    }
    async fn has_pending(&self, id: SecretId) -> Result<bool, RepoError> {
        self.open()?;
        self.inner.has_pending(id).await
    }
    async fn promote_pending(&self, id: SecretId, at: Utc) -> Result<(), RepoError> {
        self.open()?;
        self.inner.promote_pending(id, at).await
    }
    async fn drop_pending(&self, id: SecretId) -> Result<(), RepoError> {
        self.open()?;
        self.inner.drop_pending(id).await
    }
    async fn wipe(&self, id: SecretId) -> Result<(), RepoError> {
        self.open()?;
        self.inner.wipe(id).await
    }
}

/// The audit sink, shut after the lock-out.
pub(crate) struct ShutAudit {
    pub(crate) inner: Box<dyn AuditLog>,
    pub(crate) out: Out,
}

impl ShutAudit {
    pub(crate) fn new(inner: Box<dyn AuditLog>, out: Out) -> Self {
        Self { inner, out }
    }
}

#[async_trait(?Send)]
impl AuditLog for ShutAudit {
    async fn before(&self, e: &AuditEvent) -> Result<(), AuditError> {
        if self.out.get() {
            return Err(AuditError(WORD.into()));
        }
        self.inner.before(e).await
    }
}
