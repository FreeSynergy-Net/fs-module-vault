//! The vault core: audit first, then policy, then the repository. No capnp, no OS.
//!
//! Pattern: Facade – one entry point for every action; each action runs `gate` (decide, audit, then act) so that a
//! missing audit line means the action did not happen (fail-closed).

use std::cell::Cell;

use fs_kernel_types::{PersonRef, SecretId, Utc};
use fs_objects::v5::Clock;

use crate::audit::{Action, AuditEvent, AuditLog};
use crate::audit_store::StoreAudit;
use crate::core_held::Held;
use crate::core_shut::{ShutAudit, ShutRepo};
use crate::door::AccessKind;
use crate::meta::{EntryMeta, Purpose};
use crate::open::Opened;
use crate::policy::{EntryCase, NotByInput, creator_consent, rule_on};
use crate::refusal::Refusal;
use crate::repository::{EntryRepository, Value};
use crate::start_lock::StartLock;
use crate::store_v5::V5Entries;
pub use crate::types::{Lease, NewEntry, VaultError};

/// The length of a generated value when the caller does not say (bytes).
pub const GENERATED_DEFAULT: usize = 32;
/// The shortest generated value: a security floor (stricter yes, weaker never).
pub const GENERATED_FLOOR: usize = 16;
/// The longest generated value: a resource ceiling.
pub const GENERATED_CEILING: usize = 1024;

/// The core.
pub struct VaultCore {
    pub(crate) repo: Held<Box<dyn EntryRepository>>,
    pub(crate) audit: Held<Box<dyn AuditLog>>,
    pub(crate) me: PersonRef,
    pub(crate) clock: Clock,
    pub(crate) locked: Cell<bool>,
    /// Set once a password change locked this core out for good (shared with the shut proxies).
    pub(crate) locked_out: crate::core_shut::Out,
    /// One action at a time: check, audit and act are one unit across every `await`.
    serial: tokio::sync::Mutex<()>,
    /// The start lock of the vault file: held as long as this core lives (one core per file).
    _start_lock: Option<StartLock>,
    /// The one act "change how the vault is opened"; `None` = that verb is not offered (refused as unsupported).
    pub(crate) way: Held<Option<std::sync::Arc<dyn crate::WayChanger>>>,
    /// The typed secrets that wait for the door of their module: IN MEMORY ONLY (never in the file), so a restart loses them.
    pub(crate) waiting: crate::core_input::WaitingTable,
    /// How long such a secret waits before it is wiped, in ms (never more than the ceiling in code).
    pub(crate) pending_life: Cell<i64>,
    /// How many typed secrets one typing door may have waiting.
    pub(crate) pending_cap: Cell<usize>,
    /// What a new entry of a kind is stamped with (floors in code, data from the service).
    pub(crate) kinds: crate::kind_rules::EntryKindRules,
}

impl VaultCore {
    /// The one public way to a core: it consumes the [`Opened`] of `open_record`, so the start lock and every clone of the
    /// store live and die with this core (the repository and the audit log hold the only clones). The audit log is the
    /// one in the vault file ([`StoreAudit`]); `me` is the owner of every entry.
    #[must_use]
    pub fn open(opened: Opened, me: PersonRef, clock: Clock) -> Self {
        let (store, seal, lock, mirror) = opened.into_parts();
        Self::assemble(
            Box::new(V5Entries::new(store.clone(), seal.clone()).with_mirror(mirror.clone())),
            Box::new(StoreAudit::new(store, seal).with_mirror(mirror)),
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
        let out = crate::core_shut::Out::default();
        Self {
            repo: Held::new(Box::new(ShutRepo::new(repo, out.clone()))),
            audit: Held::new(Box::new(ShutAudit::new(audit, out.clone()))),
            me,
            clock,
            locked: Cell::new(false),
            locked_out: out,
            serial: tokio::sync::Mutex::new(()),
            _start_lock: start_lock,
            way: Held::new(None),
            waiting: crate::core_input::WaitingTable::default(),
            pending_life: Cell::new(crate::core_input::PENDING_LIFE_CEILING_MILLIS),
            pending_cap: Cell::new(8),
            kinds: crate::kind_rules::EntryKindRules::default(),
        }
    }

    /// This core offers the verb `change_way`, done by `way`.
    #[must_use]
    pub fn with_way_changer(mut self, way: std::sync::Arc<dyn crate::WayChanger>) -> Self {
        self.way = Held::new(Some(way));
        self
    }

    /// Whether a password change locked this core out for good: the process must end after the answer.
    #[must_use]
    pub fn is_locked_out(&self) -> bool {
        self.locked_out.get()
    }

    /// Take the turn. Every public action holds it from the first read to the last write: a `forget` or `disable` that
    /// overlaps at an `await` waits, so `Forgotten` is never left and `material` never hands out after a `disable`.
    ///
    /// # Errors
    /// `Locked` at once when a password change locked this core out for good: a locked-out core makes NO write (no audit line, no sweep) and no
    /// read of the old file, because the old connection stands beside the NEW `vault.db` (M2 of the row on 6b771b91).
    pub(crate) async fn turn(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, VaultError> {
        let guard = self.serial.lock().await;
        if self.locked_out.get() {
            return Err(VaultError::Refused(Refusal::Locked));
        }
        Ok(guard)
    }

    pub(crate) fn now(&self) -> Utc {
        Utc::from_millis(self.clock.now())
    }

    /// Decide, tell the audit log, and only then let the action go on.
    pub(crate) async fn gate(
        &self,
        action: Action,
        door: &AccessKind,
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
            door: door.name().cloned(),
            purpose: purpose.cloned(),
            outcome_hint: decision.err(),
        };
        self.audit.before(&e).await.map_err(VaultError::Audit)?;
        decision.map_err(VaultError::Refused)
    }

    /// Load the entry, ask the door's rules, then `step` (the state table of a person's act), audit, and give back the meta.
    /// A door without the power for the action is refused before the entry is looked at: it learns nothing about it.
    pub(crate) async fn guarded(
        &self,
        action: Action,
        door: &AccessKind,
        id: SecretId,
        purpose: Option<&Purpose>,
        step: impl FnOnce(&EntryMeta) -> Result<(), Refusal>,
    ) -> Result<EntryMeta, VaultError> {
        let meta = self.repo.meta(id).await?;
        let decision = self.decide(action, door, meta.as_ref(), step);
        self.gate(action, door, Some(id), purpose, decision).await?;
        meta.ok_or(VaultError::Refused(Refusal::NotFound))
    }

    /// The decision of `guarded` without any side effect: power of the door first (it learns nothing of the entry otherwise), then the
    /// entry and the door's rules, then `step`.
    pub(crate) fn decide(
        &self,
        action: Action,
        door: &AccessKind,
        meta: Option<&EntryMeta>,
        step: impl FnOnce(&EntryMeta) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        let power = action.power();
        match (meta, power) {
            (_, Some(p)) if !door.may(p) => Err(Refusal::NotAllowed),
            (None, _) => Err(Refusal::NotFound),
            (Some(m), p) => p
                .map_or(Ok(()), |p| {
                    rule_on(
                        p,
                        &EntryCase {
                            door,
                            meta: m,
                            owner: &self.me,
                        },
                    )
                })
                .and_then(|()| step(m)),
        }
    }

    pub(crate) async fn create(
        &self,
        action: Action,
        door: &AccessKind,
        new: NewEntry,
        value: Value,
    ) -> Result<SecretId, VaultError> {
        let mut meta = self.fresh_meta(new)?;
        let id = meta.id;
        creator_consent(door, &mut meta);
        let decision = action.power().map_or(Err(Refusal::NotAllowed), |p| {
            rule_on(
                p,
                &EntryCase {
                    door,
                    meta: &meta,
                    owner: &self.me,
                },
            )
        });
        let decision = decision.and_then(|()| NotByInput.check(&meta, action));
        self.gate(action, door, Some(id), None, decision).await?;
        self.repo.insert(&meta, value).await?;
        Ok(id)
    }

    /// A new entry with a value the vault makes (32 random bytes); the value never leaves.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn generate(&self, door: &AccessKind, new: NewEntry) -> Result<SecretId, VaultError> {
        self.generate_of(door, new, GENERATED_DEFAULT).await
    }

    /// A new entry with `bytes` random bytes the vault makes; fewer than [`GENERATED_FLOOR`] or more than
    /// [`GENERATED_CEILING`] is `bad-input` (a security floor and a resource ceiling, not a setting).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn generate_of(
        &self,
        door: &AccessKind,
        new: NewEntry,
        bytes: usize,
    ) -> Result<SecretId, VaultError> {
        let _turn = self.turn().await?;
        if self.kinds.props_of(&new.kind).bound_door() {
            // A key bound to one door is made only with a fresh proof: `generate_with`.
            let denied = Err(Refusal::NotYet);
            self.gate(Action::Generate, door, None, None, denied)
                .await?;
            return Err(VaultError::Refused(Refusal::NotYet));
        }
        self.make(door, new, bytes).await
    }

    /// A new entry with the value a person typed (the service calls this from `SecretInput.submit`).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn input(
        &self,
        door: &AccessKind,
        new: NewEntry,
        value: Value,
    ) -> Result<SecretId, VaultError> {
        let _turn = self.turn().await?;
        self.create(Action::Input, door, new, value).await
    }
}
