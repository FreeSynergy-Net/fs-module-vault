//! K-26: the audit log is a chain. An edited, deleted, inserted or forged line breaks it, the open of a broken vault is refused, the person's repair
//! moves the lines after the last good one aside and the chain goes on, two writers never chain from the same line, and the copy of a rotation
//! makes the chain again.
//!
//! Pattern: Integration test over the real audit store of a real vault file; the file is changed with plain statements, as a writer of the file would.

mod common;

use common::*;
use fs_objects::v5::codec::text;
use fs_vault::audit::{Action, AuditEvent, AuditLog};
use fs_vault::audit_chain::check_log;
use fs_vault::audit_store::StoreAudit;

/// A vault file with a real audit log of `n` lines (a person's own act each).
async fn logged(n: usize) -> Env {
    let e = env_store_audit().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    for _ in 1..n {
        let _ = e.core.meta(&door(), id).await.unwrap();
    }
    e
}

async fn sql(e: &Env, statement: &str) {
    let c = e.store.begin().await.unwrap();
    let r = c.exec(statement, Vec::new()).await.map(|_| ());
    c.finish(r).await.unwrap();
}

async fn broken(e: &Env) -> bool {
    check_log(&e.store, &e.seal).await.is_err()
}

#[tokio::test]
async fn a_log_written_by_the_vault_verifies_and_counts_its_lines() {
    let e = logged(4).await;
    assert_eq!(check_log(&e.store, &e.seal).await.unwrap(), 4);
}

#[tokio::test]
async fn an_edited_line_breaks_the_chain() {
    let e = logged(4).await;
    sql(&e, "UPDATE vault_audit SET action = 'lease' WHERE seq = 2").await;
    assert!(broken(&e).await);
}

#[tokio::test]
async fn a_line_deleted_in_the_middle_breaks_the_chain() {
    let e = logged(4).await;
    sql(&e, "DELETE FROM vault_audit WHERE seq = 2").await;
    assert!(broken(&e).await);
}

#[tokio::test]
async fn the_first_line_deleted_breaks_the_chain() {
    let e = logged(4).await;
    sql(&e, "DELETE FROM vault_audit WHERE seq = 1").await;
    assert!(broken(&e).await);
}

#[tokio::test]
async fn a_forged_genesis_in_the_middle_breaks_the_chain() {
    let e = logged(4).await;
    sql(&e, "UPDATE vault_audit SET prev = 'genesis' WHERE seq = 3").await;
    assert!(broken(&e).await);
}

#[tokio::test]
async fn an_inserted_line_with_no_valid_mac_breaks_the_chain() {
    let e = logged(3).await;
    sql(
        &e,
        "INSERT INTO vault_audit (id, at, action, seq, prev, mac) VALUES ('0190aaaa-0000-7000-8000-0000000000bb', 1, 'lease', 4, 'x', 'y')",
    )
    .await;
    assert!(broken(&e).await);
}

#[tokio::test]
async fn a_line_of_another_vault_does_not_verify_here() {
    let here = logged(3).await;
    let there = logged(3).await;
    let read = there.store.read().await;
    let rows = read
        .query(
            "SELECT id, at, action, seq, prev, mac FROM vault_audit WHERE seq = 3",
            Vec::new(),
        )
        .await
        .unwrap();
    drop(read);
    let line = &rows[0];
    let get = |i: usize| match line.get(i).unwrap() {
        turso::Value::Text(t) => t.clone(),
        other => format!("{other:?}"),
    };
    sql(&here, "DELETE FROM vault_audit WHERE seq = 3").await;
    let write = here.store.begin().await.unwrap();
    let done = write
        .exec(
            "INSERT INTO vault_audit (id, at, action, seq, prev, mac) VALUES (?, 1, ?, 3, ?, ?)",
            vec![text(&get(0)), text(&get(2)), text(&get(4)), text(&get(5))],
        )
        .await
        .map(|_| ());
    write.finish(done).await.unwrap();
    assert!(broken(&here).await);
}

#[tokio::test]
async fn two_writers_at_once_never_chain_from_the_same_line() {
    let e = logged(2).await;
    let one = StoreAudit::new(e.store.clone(), e.seal.clone());
    let two = StoreAudit::new(e.store.clone(), e.seal.clone());
    let event = || AuditEvent {
        at: fs_kernel_types::Utc::from_millis(fs_objects::v5::Clock::system().now()),
        action: Action::List,
        entry: None,
        door: None,
        purpose: None,
        outcome_hint: None,
    };
    let (e1, e2) = (event(), event());
    let (a, b) = tokio::join!(one.before(&e1), two.before(&e2));
    a.unwrap();
    b.unwrap();
    assert_eq!(check_log(&e.store, &e.seal).await.unwrap(), 4);
}

/// NAMED LIMIT (THREATS K-26): cutting the LAST lines is not seen by the chain; the counter of K-25 in the sealed record closes it. This row pins the
/// limit so that it is never claimed away by mistake.
#[tokio::test]
async fn cutting_the_last_line_is_a_named_limit_the_chain_does_not_see() {
    let e = logged(4).await;
    sql(&e, "DELETE FROM vault_audit WHERE seq = 4").await;
    assert_eq!(check_log(&e.store, &e.seal).await.unwrap(), 3);
}

#[test]
fn no_word_of_a_door_repairs_the_log() {
    for action in fs_kernel_interfaces::vault::VaultAction::ALL {
        let word = action.word().to_string();
        assert!(
            !word.contains("repair") && !word.contains("audit"),
            "the door word `{word}` reaches the log"
        );
    }
}
