//! A secret a dialog types FOR a module: pending until the target door claims it with the target command; cancel while pending; expiry;
//! a restart wipes what nobody remembers. A pending entry is no entry for anyone else.
//!
//! Pattern: Integration test over the real core and a real vault file.

mod common;
use common::*;
use fs_vault::store_v5::V5Entries;
use fs_vault::{Action, PendingTarget, Purpose, Refusal, VaultCore, VaultError};

fn target() -> PendingTarget {
    PendingTarget {
        door: runner().name().unwrap().clone(),
        command: "broadcast.start".to_owned(),
    }
}

fn why<T>(r: &Result<T, VaultError>) -> Option<Refusal> {
    match r {
        Err(VaultError::Refused(w)) => Some(*w),
        _ => None,
    }
}

fn p() -> Purpose {
    Purpose::new("test.read").unwrap()
}

async fn typed(e: &Env) -> fs_kernel_types::SecretId {
    e.core
        .input_for(&plain_field(), new_entry(), secret(b"typed"), target())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_pending_entry_is_not_listed_has_no_meta_and_cannot_be_leased() {
    let e = env().await;
    let id = typed(&e).await;
    assert_eq!(e.core.list_mine(&door()).await.unwrap().len(), 0);
    assert_eq!(
        why(&e.core.meta(&door(), id).await),
        Some(Refusal::NotFound)
    );
    // Not even the target door can use it before the claim (the person has not agreed to anything yet).
    assert!(e.core.lease(&runner(), id, p()).await.is_err());
}

#[tokio::test]
async fn the_target_door_claims_once_and_then_leases_and_nobody_else_can() {
    let e = env().await;
    let id = typed(&e).await;
    // another door, the typing field, the right door for another command: all answer like an unknown entry
    assert_eq!(
        why(&e.core.claim_input(&stranger(), id, "broadcast.start").await),
        Some(Refusal::NotFound)
    );
    assert_eq!(
        why(&e.core.claim_input(&runner(), id, "broadcast.stop").await),
        Some(Refusal::NotFound)
    );
    assert!(
        e.core
            .claim_input(&plain_field(), id, "broadcast.start")
            .await
            .is_err()
    );
    e.core
        .claim_input(&runner(), id, "broadcast.start")
        .await
        .unwrap();
    assert!(e.core.lease(&runner(), id, p()).await.is_ok());
    // once: the second claim is refused, and so is a claim by anyone after it
    assert_eq!(
        why(&e.core.claim_input(&runner(), id, "broadcast.start").await),
        Some(Refusal::NotFound)
    );
    // only the claiming door has the consent
    assert!(e.core.lease(&stranger(), id, p()).await.is_err());
    let lines = e.audit.lines.borrow();
    assert!(
        lines
            .iter()
            .any(|l| l.action == Action::ClaimInput && l.outcome_hint.is_none())
    );
    assert!(
        lines
            .iter()
            .any(|l| l.action == Action::ClaimInput && l.outcome_hint.is_some())
    );
}

#[tokio::test]
async fn cancel_wipes_a_pending_entry_and_works_only_while_it_is_pending() {
    let e = env().await;
    let id = typed(&e).await;
    e.core.cancel_input(id).await.unwrap();
    assert_eq!(
        why(&e.core.claim_input(&runner(), id, "broadcast.start").await),
        Some(Refusal::NotFound)
    );
    assert_eq!(why(&e.core.cancel_input(id).await), Some(Refusal::NotFound));
    // after a claim a cancel is refused: it would take away what the module holds
    let id2 = typed(&e).await;
    e.core
        .claim_input(&runner(), id2, "broadcast.start")
        .await
        .unwrap();
    assert_eq!(
        why(&e.core.cancel_input(id2).await),
        Some(Refusal::NotFound)
    );
    assert!(e.core.lease(&runner(), id2, p()).await.is_ok());
    let lines = e.audit.lines.borrow();
    assert!(
        lines
            .iter()
            .any(|l| l.action == Action::CancelInput && l.outcome_hint.is_none())
    );
}

#[tokio::test]
async fn an_unclaimed_entry_expires_and_is_wiped() {
    let mut e = env().await;
    let core = std::mem::replace(&mut e.core, env().await.core);
    e.core = core.with_pending_life(1);
    let id = typed(&e).await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(
        why(&e.core.claim_input(&runner(), id, "broadcast.start").await),
        Some(Refusal::NotFound)
    );
    let expired = e
        .audit
        .lines
        .borrow()
        .iter()
        .any(|l| l.action == Action::ExpireInput);
    assert!(expired);
    // it never was in the file
    assert_eq!(e.store_meta(id).await, None);
}

#[tokio::test]
async fn a_waiting_secret_is_never_in_the_file_so_a_restart_loses_it() {
    let e = env().await;
    let id = typed(&e).await;
    // it is in memory only: a second core over the same file knows nothing of it, and the file holds nothing
    let repo = V5Entries::new(e.store.clone(), e.seal.clone());
    let again = VaultCore::new(Box::new(repo), Box::new(e.audit.clone()), me(), clock());
    assert_eq!(e.store_meta(id).await, None);
    assert_eq!(
        why(&again.claim_input(&runner(), id, "broadcast.start").await),
        Some(Refusal::NotFound)
    );
}

#[tokio::test]
async fn one_typing_door_may_not_pile_up_waiting_secrets() {
    let mut e = env().await;
    let core = std::mem::replace(&mut e.core, env().await.core);
    e.core = core.with_pending_cap(2);
    typed(&e).await;
    typed(&e).await;
    let third = e
        .core
        .input_for(&plain_field(), new_entry(), secret(b"x"), target())
        .await;
    assert_eq!(why(&third), Some(Refusal::TooManyInputs));
    // another typing door has its own room, and a claim frees a place
    assert!(
        e.core
            .input_for(&door(), new_entry(), secret(b"y"), target())
            .await
            .is_ok()
    );
}
