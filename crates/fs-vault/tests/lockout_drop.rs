//! H2 (M1 of Advisor 3 on 3e6b7fc5): once a password change locked the core out, the core's parts are NEVER dropped (a late close of the old store could
//! write a stale `-wal` beside the new file), whatever the change answered; a core that was not locked out drops them as always.
mod common;

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;

use async_trait::async_trait;
use common::*;
use fs_vault::testing::RecordingAudit;
use fs_vault::{
    AuditEvent, AuditLog, ChangeRefusal, CoreSwitch, Spent, VaultCore, Verb, WayChanger,
    audit::AuditError,
};

/// An audit sink that counts its own drop.
struct Counted(RecordingAudit, Rc<Cell<u32>>);

#[async_trait(?Send)]
impl AuditLog for Counted {
    async fn before(&self, e: &AuditEvent) -> Result<(), AuditError> {
        self.0.before(e).await
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.1.set(self.1.get() + 1);
    }
}

/// Locks the core out and then says what it was told to.
struct LockThen(Result<(), ChangeRefusal>);

#[async_trait(?Send)]
impl WayChanger for LockThen {
    async fn change(&self, _: &dyn Fn() -> bool) -> Result<(), ChangeRefusal> {
        Err(ChangeRefusal::NotChangeable)
    }

    async fn change_locking(&self, core: &dyn CoreSwitch) -> Result<(), ChangeRefusal> {
        let _proof = core.lock_out();
        self.0
    }
}

async fn core_with(changer: Option<LockThen>, drops: &Rc<Cell<u32>>) -> VaultCore {
    let e = env().await;
    let core = VaultCore::new(
        Box::new(fs_vault::store_v5::V5Entries::new(
            e.store.clone(),
            e.seal.clone(),
        )),
        Box::new(Counted(RecordingAudit::default(), Rc::clone(drops))),
        me(),
        clock(),
    );
    match changer {
        Some(c) => core.with_way_changer(Arc::new(c)),
        None => core,
    }
}

fn proof() -> Spent {
    Spent::for_tests(Verb::ChangeWay, None, door().name().unwrap().clone())
}

#[tokio::test]
async fn a_locked_out_core_is_never_dropped_whatever_the_change_answered() {
    for answer in [
        Ok(()),
        Err(ChangeRefusal::Interrupted),
        Err(ChangeRefusal::NotChanged),
    ] {
        let drops = Rc::new(Cell::new(0));
        let core = core_with(Some(LockThen(answer)), &drops).await;
        let _ = core.change_way(&door(), proof()).await;
        assert!(core.is_locked_out(), "{answer:?}");
        drop(core);
        assert_eq!(
            drops.get(),
            0,
            "{answer:?}: a part of the old core was dropped"
        );
    }
}

#[tokio::test]
async fn a_core_that_was_not_locked_out_drops_its_parts_as_always() {
    let drops = Rc::new(Cell::new(0));
    drop(core_with(None, &drops).await);
    assert_eq!(drops.get(), 1);
}
