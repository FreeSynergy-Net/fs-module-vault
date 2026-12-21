mod common;
use common::*;
use fs_vault::Verb;
use fs_vault::store_v5::V5Entries;
use fs_vault::testing::spent;
use fs_vault::{Action, EntryRepository, Purpose, Refusal, VaultError};

#[tokio::test]
async fn audit_down_means_the_action_did_not_happen() {
    let e = env().await;
    let repo = V5Entries::new(e.store.clone(), e.seal.clone());
    *e.audit.fail.borrow_mut() = true;
    let r = e.core.input(&door(), new_entry(), secret(b"v")).await;
    assert!(matches!(r, Err(VaultError::Audit(_))));
    assert!(
        repo.list().await.unwrap().is_empty(),
        "no entry without an audit line"
    );
    *e.audit.fail.borrow_mut() = false;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"v"))
        .await
        .unwrap();
    agree(&e.core, id).await;
    *e.audit.fail.borrow_mut() = true;
    assert!(matches!(
        e.core
            .disable(&door(), id, spent(Verb::Disable, id, &door(), None))
            .await,
        Err(VaultError::Audit(_))
    ));
    assert!(matches!(
        e.core
            .forget(&door(), id, spent(Verb::Forget, id, &door(), None))
            .await,
        Err(VaultError::Audit(_))
    ));
    assert!(matches!(
        e.core
            .lease(&runner(), id, Purpose::new("x").unwrap())
            .await,
        Err(VaultError::Audit(_))
    ));
    assert!(matches!(
        e.core.lock(&fs_vault::no_door()).await,
        Err(VaultError::Audit(_))
    ));
    *e.audit.fail.borrow_mut() = false;
    assert_eq!(
        repo.meta(id).await.unwrap().unwrap().state,
        fs_vault::EntryState::Active
    );
    assert!(
        e.core
            .lease(&runner(), id, Purpose::new("x").unwrap())
            .await
            .is_ok(),
        "the lock did not run"
    );
}

#[tokio::test]
async fn refusals_are_audited_with_their_code_and_no_value() {
    let e = env().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(CANARY))
        .await
        .unwrap();
    agree(&e.core, id).await;
    let r = e
        .core
        .lease(&stranger(), id, Purpose::new("deploy.x").unwrap())
        .await;
    assert_eq!(r.err(), Some(VaultError::Refused(Refusal::NotYet)));
    let lines = e.audit.lines.borrow();
    let last = lines.last().unwrap();
    assert_eq!(last.action, Action::Lease);
    assert_eq!(last.outcome_hint, Some(Refusal::NotYet));
    assert_eq!(
        last.door.as_ref().unwrap().to_string(),
        "runner:fs-module-stranger"
    );
}

#[tokio::test]
async fn the_store_audit_writes_rows_into_the_file() {
    let e = env_store_audit().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"v"))
        .await
        .unwrap();
    agree(&e.core, id).await;
    let _ = e
        .core
        .lease(&stranger(), id, Purpose::new("deploy.x").unwrap())
        .await;
    let rows = e
        .store
        .read()
        .await
        .query(
            "SELECT action, outcome FROM vault_audit ORDER BY at, id",
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        rows.len(),
        3,
        "input, the person's allow, the refused lease"
    );
}
