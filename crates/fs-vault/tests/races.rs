//! S1: actions that overlap at an `await` (a repository that yields) must not break the state table.
mod common;
use std::cell::RefCell;
use std::rc::Rc;

use async_trait::async_trait;
use common::*;
use fs_kernel_types::{SecretId, Utc};
use fs_vault::Verb;
use fs_vault::repository::{RepoError, Value};
use fs_vault::store_v5::V5Entries;
use fs_vault::testing::RecordingAudit;
use fs_vault::testing::spent;
use fs_vault::{
    AccessName, EntryMeta, EntryRepository, EntryState, Purpose, Refusal, VaultCore, VaultError,
};

async fn lag(n: usize) {
    for _ in 0..n {
        tokio::task::yield_now().await;
    }
}

/// The real repository with yield points; `set_state` and `value` lag behind the others.
struct Yielding {
    inner: V5Entries,
    /// The state of the entry at the moment `value` hands the bytes over.
    state_at_value: Rc<RefCell<Option<EntryState>>>,
}

#[async_trait(?Send)]
impl EntryRepository for Yielding {
    async fn insert(&self, m: &EntryMeta, v: Value) -> Result<(), RepoError> {
        self.inner.insert(m, v).await
    }
    async fn meta(&self, id: SecretId) -> Result<Option<EntryMeta>, RepoError> {
        lag(1).await;
        self.inner.meta(id).await
    }
    async fn list(&self) -> Result<Vec<EntryMeta>, RepoError> {
        self.inner.list().await
    }
    async fn value(&self, id: SecretId) -> Result<Option<Value>, RepoError> {
        lag(8).await;
        let s = self.inner.meta(id).await?.map(|m| m.state);
        *self.state_at_value.borrow_mut() = s;
        self.inner.value(id).await
    }
    async fn allow(&self, id: SecretId, name: &AccessName) -> Result<(), RepoError> {
        self.inner.allow(id, name).await
    }
    async fn set_state(&self, id: SecretId, state: EntryState) -> Result<(), RepoError> {
        lag(8).await;
        self.inner.set_state(id, state).await
    }
    async fn mark_shown(&self, id: SecretId) -> Result<(), RepoError> {
        self.inner.mark_shown(id).await
    }
    async fn put_pending(&self, id: SecretId, v: Value) -> Result<(), RepoError> {
        self.inner.put_pending(id, v).await
    }
    async fn has_pending(&self, id: SecretId) -> Result<bool, RepoError> {
        self.inner.has_pending(id).await
    }
    async fn promote_pending(&self, id: SecretId, at: Utc) -> Result<(), RepoError> {
        self.inner.promote_pending(id, at).await
    }
    async fn drop_pending(&self, id: SecretId) -> Result<(), RepoError> {
        self.inner.drop_pending(id).await
    }
    async fn wipe(&self, id: SecretId) -> Result<(), RepoError> {
        self.inner.wipe(id).await
    }
}

struct Rig {
    env: Env,
    core: VaultCore,
    state_at_value: Rc<RefCell<Option<EntryState>>>,
}

async fn rig() -> Rig {
    let env = env().await;
    let seen = Rc::new(RefCell::new(None));
    let core = VaultCore::new(
        Box::new(Yielding {
            inner: V5Entries::new(env.store.clone(), env.seal.clone()),
            state_at_value: seen.clone(),
        }),
        Box::new(RecordingAudit::default()),
        me(),
        clock(),
    );
    Rig {
        env,
        core,
        state_at_value: seen,
    }
}

async fn state(r: &Rig, id: SecretId) -> EntryState {
    V5Entries::new(r.env.store.clone(), r.env.seal.clone())
        .meta(id)
        .await
        .unwrap()
        .unwrap()
        .state
}

#[tokio::test]
async fn forget_and_disable_overlapping_always_end_forgotten() {
    for forget_first in [true, false] {
        let r = rig().await;
        let id = r.core.generate(&door(), new_entry()).await.unwrap();
        agree(&r.core, id).await;
        let peer = door();
        let (a, b) = if forget_first {
            tokio::join!(
                r.core
                    .forget(&peer, id, spent(Verb::Forget, id, &peer, None)),
                r.core
                    .disable(&peer, id, spent(Verb::Disable, id, &peer, None))
            )
        } else {
            let (b, a) = tokio::join!(
                r.core
                    .disable(&peer, id, spent(Verb::Disable, id, &peer, None)),
                r.core
                    .forget(&peer, id, spent(Verb::Forget, id, &peer, None))
            );
            (a, b)
        };
        assert!(a.is_ok(), "forget: {a:?}");
        // the disable either ran first (ok) or found the entry forgotten (refused), never both effects mixed
        assert!(
            matches!(b, Ok(()) | Err(VaultError::Refused(Refusal::Forgotten))),
            "{b:?}"
        );
        assert_eq!(state(&r, id).await, EntryState::Forgotten, "{forget_first}");
        let left = r
            .env
            .store
            .read()
            .await
            .query("SELECT 1 FROM vault_value", Vec::new())
            .await
            .unwrap();
        assert_eq!(left.len(), 0, "the value is gone");
    }
}

#[tokio::test]
async fn disable_between_check_and_value_cannot_slip_in() {
    let r = rig().await;
    let id = r.core.generate(&door(), new_entry()).await.unwrap();
    agree(&r.core, id).await;
    let lease = r
        .core
        .lease(&runner(), id, Purpose::new("deploy.x").unwrap())
        .await
        .unwrap();
    let peer = door();
    let (m, d) = tokio::join!(
        r.core.material(&lease),
        r.core
            .disable(&peer, id, spent(Verb::Disable, id, &peer, None))
    );
    d.unwrap();
    // the value is handed out only while the entry is still Active ...
    assert!(m.is_ok());
    assert_eq!(*r.state_at_value.borrow(), Some(EntryState::Active));
    // ... and after the disable nothing is handed out
    assert!(r.core.material(&lease).await.is_err());
    assert_eq!(state(&r, id).await, EntryState::Disabled);
}
