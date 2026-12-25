//! K-26 over the files: a vault with a broken chain is not opened, the person's repair moves the lines after the last good one aside and the chain
//! goes on, and the copy of a rotation verifies the old chain and makes it again under the new identity.
//!
//! Pattern: Integration test over a real vault file on disk and over the two files of a rotation.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use fs_objects::v5::Store;
use fs_vault::audit_chain::check_log;
use fs_vault::audit_repair::repair_audit;
use fs_vault::audit_store::StoreAudit;
use fs_vault::compaction::copy_into;
use fs_vault::open_record::open_record;
use fs_vault::testing::{TestUnsealer, new_seal};
use fs_vault::{Create, OpenError, ValueSeal};
use fs_vault_envelope::{DbBinding, NoPerson};

/// The vault file on disk, with a core over its real audit store; the core is dropped and the file closed before the caller changes or reopens it.
async fn on_disk(dir: &std::path::Path, n: usize) {
    let opened = open_record(
        &dir.join("vault.db"),
        &TestUnsealer,
        &NoPerson,
        1,
        Create::May,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let core = fs_vault::VaultCore::new(
        Box::new(
            fs_vault::store_v5::V5Entries::new(opened.store().clone(), opened.seal().clone())
                .with_mirror(opened.mirror().clone()),
        ),
        Box::new(
            StoreAudit::new(opened.store().clone(), opened.seal().clone())
                .with_mirror(opened.mirror().clone()),
        ),
        me(),
        clock(),
    );
    let id = core.generate(&door(), new_entry()).await.unwrap();
    for _ in 1..n {
        let _ = core.meta(&door(), id).await.unwrap();
    }
    drop(core);
    let c = opened.store().begin().await.unwrap();
    let done = c
        .exec(
            "UPDATE vault_audit SET action = 'lease' WHERE seq = 3",
            Vec::new(),
        )
        .await
        .map(|_| ());
    c.finish(done).await.unwrap();
}

async fn reopen(dir: &std::path::Path) -> Result<fs_vault::Opened, OpenError> {
    open_record(
        &dir.join("vault.db"),
        &TestUnsealer,
        &NoPerson,
        2,
        Create::Never,
        Duration::from_secs(5),
    )
    .await
}

#[tokio::test]
async fn a_vault_with_a_broken_chain_is_not_opened() {
    let dir = tempfile::tempdir().unwrap();
    on_disk(dir.path(), 5).await;
    match reopen(dir.path()).await {
        Err(OpenError::Store(m)) => assert_eq!(m, "damaged row"),
        other => panic!(
            "expected the one damaged answer, got {:?}",
            other.map(|_| ())
        ),
    }
}

#[tokio::test]
async fn the_persons_repair_keeps_the_good_lines_moves_the_rest_aside_and_the_chain_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    on_disk(dir.path(), 5).await;
    let done = repair_audit(
        &dir.path().join("vault.db"),
        &TestUnsealer,
        &NoPerson,
        3,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!((done.kept, done.moved), (2, 3));
    let opened = reopen(dir.path()).await.unwrap();
    assert_eq!(check_log(opened.store(), opened.seal()).await.unwrap(), 3);
    let c = opened.store().read().await;
    let last = c
        .query(
            "SELECT action, outcome FROM vault_audit WHERE seq = 3",
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        format!("{:?}", last[0].first()),
        format!("{:?}", Some(&turso::Value::Text("audit-broken".into())))
    );
    let evidence = c
        .query("SELECT COUNT(*) FROM vault_audit_evidence", Vec::new())
        .await
        .unwrap();
    assert_eq!(
        format!("{:?}", evidence[0].first()),
        format!("{:?}", Some(&turso::Value::Integer(3)))
    );
}

#[tokio::test]
async fn the_repair_of_a_whole_chain_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    // the tamper of `on_disk` touches seq 3, which a 2-line log does not have: the chain stays whole
    on_disk(dir.path(), 2).await;
    let done = repair_audit(
        &dir.path().join("vault.db"),
        &TestUnsealer,
        &NoPerson,
        3,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!((done.kept, done.moved), (2, 0));
}

/// A world with a real audit log in the OLD file for the copy of a rotation.
async fn rotation_world(
    lines: usize,
) -> (
    Arc<Store>,
    Arc<ValueSeal>,
    Store,
    DbBinding,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    let open = |name: &str| {
        let p = dir.path().join(name);
        async move { Store::open(p.to_str().unwrap(), 1).await.unwrap() }
    };
    let (old, new) = (open("old.db").await, open("new.db").await);
    for s in [&old, &new] {
        s.register_domain(&fs_vault::tables::DOMAIN, 1)
            .await
            .unwrap();
    }
    let seal = Arc::new(new_seal(&TestUnsealer, &NoPerson).unwrap().0);
    let first = DbBinding::fresh().unwrap();
    fs_vault::db_binding::write(&old, first).await.unwrap();
    fs_vault::testing::counter_row(&old, &seal).await;
    let old = Arc::new(old);
    let core = fs_vault::VaultCore::new(
        Box::new(fs_vault::store_v5::V5Entries::new(
            old.clone(),
            seal.clone(),
        )),
        Box::new(StoreAudit::new(old.clone(), seal.clone())),
        me(),
        clock(),
    );
    let id = core.generate(&door(), new_entry()).await.unwrap();
    for _ in 1..lines {
        let _ = core.meta(&door(), id).await.unwrap();
    }
    (old, seal, new, first.rotated().unwrap(), dir)
}

#[tokio::test]
async fn the_copy_of_a_rotation_makes_the_chain_again_under_the_new_identity() {
    let (old, old_seal, new, next, _dir) = rotation_world(4).await;
    let (new_seal, _sealed) = new_seal(&TestUnsealer, &NoPerson).unwrap();
    copy_into(&old, &old_seal, &new, &new_seal, next)
        .await
        .unwrap();
    assert_eq!(check_log(&new, &new_seal).await.unwrap(), 4);
    // the old identity does not open the chain of the new file
    assert!(check_log(&new, &old_seal).await.is_err());
}

#[tokio::test]
async fn a_broken_chain_stops_the_copy_of_a_rotation() {
    let (old, old_seal, new, next, _dir) = rotation_world(4).await;
    let c = old.begin().await.unwrap();
    let done = c
        .exec(
            "UPDATE vault_audit SET action = 'lease' WHERE seq = 2",
            Vec::new(),
        )
        .await
        .map(|_| ());
    c.finish(done).await.unwrap();
    let (new_seal, _sealed) = new_seal(&TestUnsealer, &NoPerson).unwrap();
    assert!(
        copy_into(&old, &old_seal, &new, &new_seal, next)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn the_copy_of_a_rotation_carries_the_count_and_adds_one() {
    let (old, old_seal, new, next, _dir) = rotation_world(3).await;
    let count = |store: Arc<Store>| async move {
        let c = store.read().await;
        let rows = c
            .query("SELECT writes FROM vault_counter", Vec::new())
            .await
            .unwrap();
        match rows[0].first() {
            Some(turso::Value::Integer(n)) => *n,
            other => panic!("{other:?}"),
        }
    };
    let before = count(old.clone()).await;
    let (new_seal, _sealed) = new_seal(&TestUnsealer, &NoPerson).unwrap();
    copy_into(&old, &old_seal, &new, &new_seal, next)
        .await
        .unwrap();
    assert_eq!(count(Arc::new(new)).await, before + 1);
}
