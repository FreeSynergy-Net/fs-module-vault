//! Test sources (feature `testing`): never compiled into the service binary.
//!
//! Pattern: Test double (Fake) - a catalog that knows what a world says, a life that is fixed, a clock that is moved by hand, and
//! a repository in memory (no engine, no runtime: the conformance kit runs it on a plain executor).

use std::cell::RefCell;
use std::collections::HashMap;

use async_trait::async_trait;
use fs_kernel_interfaces::vault::{AccessKind, EntryKind, FieldName};
use fs_kernel_types::Clock;
use fs_kernel_types::{CheckedName, ProviderName as CheckedProvider};
use fs_kernel_types::{SecretId, Utc};
use fs_vault::repository::{RepoError, Value};
use fs_vault::{EntryMeta, EntryRepository, EntryState};
use serde_json::Value as Json;

use crate::catalog::{CatalogLook, CatalogSource, Declared};
use crate::life::{LeaseLife, PermitLife};

/// Pattern: Fake - a catalog that declares the modules and fields it was given and nothing else.
#[derive(Clone, Debug, Default)]
pub struct FakeCatalog {
    runners: Vec<(String, Vec<EntryKind>)>,
    fields: Vec<(String, FieldName)>,
}

impl FakeCatalog {
    /// A catalog with these modules and person fields.
    #[must_use]
    pub fn new(runners: Vec<(String, Vec<EntryKind>)>, fields: Vec<(String, FieldName)>) -> Self {
        Self { runners, fields }
    }
}

impl CatalogLook for FakeCatalog {
    fn declared(&self, access: &AccessKind) -> Option<Declared> {
        let package = access.package()?.as_str().to_owned();
        match access.part() {
            Some(part) => self
                .fields
                .iter()
                .any(|(p, f)| *p == package && f == part)
                .then(|| Declared::runs_with(Vec::new())),
            None => self
                .runners
                .iter()
                .find(|(p, _)| *p == package)
                .map(|(_, kinds)| Declared::runs_with(kinds.clone())),
        }
    }
}

/// Pattern: Fake - installed catalogs held in memory: JSON per package, and the secret fields a package declares.
#[derive(Clone, Debug, Default)]
pub struct FakeSource {
    catalogs: HashMap<String, Json>,
    fields: Vec<(String, String)>,
}

impl FakeSource {
    /// With the installed catalog of `package`.
    #[must_use]
    pub fn with_catalog(mut self, package: &str, catalog: Json) -> Self {
        self.catalogs.insert(package.to_owned(), catalog);
        self
    }

    /// With the secret field `field` declared by `package`.
    #[must_use]
    pub fn with_field(mut self, package: &str, field: &str) -> Self {
        self.fields.push((package.to_owned(), field.to_owned()));
        self
    }
}

impl CatalogSource for FakeSource {
    fn catalog_of(&self, package: &CheckedProvider) -> Option<Json> {
        self.catalogs.get(package.as_str()).cloned()
    }

    fn declares_field(&self, package: &CheckedProvider, field: &FieldName) -> bool {
        self.fields
            .iter()
            .any(|(p, f)| p == package.as_str() && f == field.as_str())
    }
}

/// Pattern: Fake - a life of a fixed number of seconds.
#[derive(Clone, Copy, Debug)]
pub struct FixedLife(pub u64);

impl PermitLife for FixedLife {
    fn life(&self) -> LeaseLife {
        LeaseLife::seconds(self.0)
    }
}

/// Pattern: Fake - a clock moved by hand (milliseconds), shared by every holder of the `Arc` (`Clock` is `Send + Sync`).
#[derive(Clone, Debug, Default)]
pub struct HandClock(pub std::sync::Arc<std::sync::atomic::AtomicI64>);

impl HandClock {
    /// Move the clock forward.
    pub fn advance(&self, millis: i64) {
        self.0
            .fetch_add(millis, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Clock for HandClock {
    fn now(&self) -> fs_kernel_types::Utc {
        fs_kernel_types::Utc::from_millis(self.0.load(std::sync::atomic::Ordering::SeqCst))
    }
}

/// One row of the memory repository: the meta, the value, a pending value.
type Row = (EntryMeta, Vec<u8>, Option<Vec<u8>>);

/// Pattern: Fake - the repository in memory.
#[derive(Default)]
pub struct MemoryEntries {
    rows: RefCell<HashMap<SecretId, Row>>,
}

impl MemoryEntries {
    /// The id of the contract as a key of this store.
    #[must_use]
    pub fn key(id: &SecretId) -> SecretId {
        *id
    }
}

#[async_trait(?Send)]
impl EntryRepository for MemoryEntries {
    async fn insert(&self, meta: &EntryMeta, value: Value) -> Result<(), RepoError> {
        let row = (meta.clone(), value.expose_secret().clone(), None);
        self.rows.borrow_mut().insert(meta.id, row);
        Ok(())
    }
    async fn meta(&self, id: SecretId) -> Result<Option<EntryMeta>, RepoError> {
        Ok(self.rows.borrow().get(&id).map(|r| r.0.clone()))
    }
    async fn list(&self) -> Result<Vec<EntryMeta>, RepoError> {
        Ok(self.rows.borrow().values().map(|r| r.0.clone()).collect())
    }
    async fn value(&self, id: SecretId) -> Result<Option<Value>, RepoError> {
        let rows = self.rows.borrow();
        let row = rows.get(&id).filter(|r| r.0.state != EntryState::Forgotten);
        Ok(row.map(|r| fs_kernel_types::Secret::new(r.1.clone())))
    }
    async fn allow(&self, id: SecretId, name: &fs_vault::AccessName) -> Result<(), RepoError> {
        let mut rows = self.rows.borrow_mut();
        let row = rows.get_mut(&id).ok_or(RepoError::NotFound)?;
        if !row.0.allowed.contains(name) {
            row.0.allowed.push(name.clone());
        }
        Ok(())
    }
    async fn set_state(&self, id: SecretId, state: EntryState) -> Result<(), RepoError> {
        let mut rows = self.rows.borrow_mut();
        rows.get_mut(&id).ok_or(RepoError::NotFound)?.0.state = state;
        Ok(())
    }
    async fn mark_shown(&self, id: SecretId) -> Result<(), RepoError> {
        let mut rows = self.rows.borrow_mut();
        rows.get_mut(&id).ok_or(RepoError::NotFound)?.0.shown = true;
        Ok(())
    }
    async fn put_pending(&self, id: SecretId, value: Value) -> Result<(), RepoError> {
        let mut rows = self.rows.borrow_mut();
        rows.get_mut(&id).ok_or(RepoError::NotFound)?.2 = Some(value.expose_secret().clone());
        Ok(())
    }
    async fn has_pending(&self, id: SecretId) -> Result<bool, RepoError> {
        Ok(self.rows.borrow().get(&id).is_some_and(|r| r.2.is_some()))
    }
    async fn promote_pending(&self, id: SecretId, at: Utc) -> Result<(), RepoError> {
        let mut rows = self.rows.borrow_mut();
        let row = rows.get_mut(&id).ok_or(RepoError::NotFound)?;
        if let Some(next) = row.2.take() {
            row.1 = next;
        }
        row.0.state = EntryState::Active;
        row.0.rotated = Some(at);
        Ok(())
    }
    async fn drop_pending(&self, id: SecretId) -> Result<(), RepoError> {
        let mut rows = self.rows.borrow_mut();
        let row = rows.get_mut(&id).ok_or(RepoError::NotFound)?;
        row.2 = None;
        row.0.state = EntryState::Active;
        Ok(())
    }
    async fn wipe(&self, id: SecretId) -> Result<(), RepoError> {
        let mut rows = self.rows.borrow_mut();
        let row = rows.get_mut(&id).ok_or(RepoError::NotFound)?;
        row.1.clear();
        row.2 = None;
        row.0.state = EntryState::Forgotten;
        Ok(())
    }
}

/// Pattern: Fake - a proof of presence that answers the same every time (the person "typed" the right password, or declined).
#[derive(Clone, Copy, Debug)]
pub struct ScriptedProof(pub bool);

impl fs_vault::PresenceProof for ScriptedProof {
    fn kind(&self) -> fs_vault::ProofKind {
        fs_vault::ProofKind::Passphrase
    }

    fn prove(&self, _challenge: &fs_vault::Challenge) -> bool {
        self.0
    }
}

/// Pattern: Fake - a proof of presence that takes `delay` to answer and counts how often the person was asked.
#[derive(Debug)]
pub struct SlowProof {
    /// What the person answers.
    pub answer: bool,
    /// How long the person takes.
    pub delay: std::time::Duration,
    /// How many times the person was asked.
    pub asked: std::sync::atomic::AtomicUsize,
}

impl SlowProof {
    /// A person who answers `answer` after `delay`.
    #[must_use]
    pub fn new(answer: bool, delay: std::time::Duration) -> Self {
        Self {
            answer,
            delay,
            asked: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// How many times the person was asked so far.
    #[must_use]
    pub fn times_asked(&self) -> usize {
        self.asked.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl fs_vault::PresenceProof for SlowProof {
    fn kind(&self) -> fs_vault::ProofKind {
        fs_vault::ProofKind::Passphrase
    }

    fn prove(&self, _challenge: &fs_vault::Challenge) -> bool {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(self.delay);
        self.answer
    }
}
