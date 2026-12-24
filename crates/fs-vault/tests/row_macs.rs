//! H3b: the row MACs. A row that was changed, swapped, deleted, put back or added makes the answer "damaged row" (one answer, no detail), on every
//! read and before every change, and a rotation never copies a row that does not verify.
mod common;

use common::*;
use fs_kernel_types::SecretId;
use fs_objects::v5::codec::{get_text, id_text, id_value, text};
use fs_vault::repository::RepoError;
use fs_vault::store_v5::V5Entries;
use fs_vault::testing::{reseal_for_tests, spent};
use fs_vault::{EntryRepository, Verb};
use turso::Value as Cell;

fn repo(e: &Env) -> V5Entries {
    V5Entries::new(e.store.clone(), e.seal.clone())
}

fn damaged<T: std::fmt::Debug>(r: &Result<T, RepoError>) {
    assert!(
        matches!(&r, Err(RepoError::Store(m)) if m == "damaged row"),
        "wanted `damaged row`, got {r:?}"
    );
}

/// A change of the file with NO new MAC: what a program with write access to the file does.
async fn raw(e: &Env, sql: &str, params: Vec<Cell>) {
    let c = e.store.begin().await.unwrap();
    let r = c.exec(sql, params).await.map(|_| ());
    c.finish(r).await.unwrap();
}

async fn rows(e: &Env, sql: &str, id: SecretId) -> Vec<Vec<Cell>> {
    e.store
        .read()
        .await
        .query(sql, vec![id_value(id.object_id())])
        .await
        .unwrap()
}

async fn made(e: &Env, value: &[u8]) -> SecretId {
    let id = e
        .core
        .input(&door(), new_entry(), secret(value))
        .await
        .unwrap();
    agree(&e.core, id).await;
    id
}

#[tokio::test]
async fn untouched_rows_verify_on_every_read() {
    let e = env().await;
    let id = made(&e, b"v").await;
    assert!(repo(&e).meta(id).await.unwrap().is_some());
    assert_eq!(repo(&e).list().await.unwrap().len(), 1);
    assert!(repo(&e).value(id).await.unwrap().is_some());
    assert!(!repo(&e).has_pending(id).await.unwrap());
}

#[tokio::test]
async fn a_changed_field_of_the_entry_row_is_damaged_on_every_read_and_change() {
    let e = env().await;
    let id = made(&e, b"v").await;
    raw(
        &e,
        "UPDATE vault_entry SET state = 'disabled' WHERE id = ?",
        vec![id_value(id.object_id())],
    )
    .await;
    damaged(&repo(&e).meta(id).await);
    damaged(&repo(&e).list().await);
    damaged(&repo(&e).value(id).await);
    damaged(&repo(&e).has_pending(id).await);
    damaged(&repo(&e).mark_shown(id).await);
    damaged(&repo(&e).allow(id, runner().name().unwrap()).await);
}

#[tokio::test]
async fn one_damaged_row_fails_the_whole_list() {
    let e = env().await;
    let _a = made(&e, b"a").await;
    let b = made(&e, b"b").await;
    assert_eq!(repo(&e).list().await.unwrap().len(), 2);
    raw(
        &e,
        "UPDATE vault_entry SET label = 'other' WHERE id = ?",
        vec![id_value(b.object_id())],
    )
    .await;
    damaged(&repo(&e).list().await);
}

#[tokio::test]
async fn a_changed_door_text_is_damaged() {
    let e = env().await;
    let id = made(&e, b"v").await;
    raw(
        &e,
        "UPDATE vault_allowed SET door = 'runner:evil' WHERE entry = ?",
        vec![id_value(id.object_id())],
    )
    .await;
    damaged(&repo(&e).meta(id).await);
}

#[tokio::test]
async fn a_deleted_allowed_row_is_damaged_not_a_quiet_revoke() {
    let e = env().await;
    let id = made(&e, b"v").await;
    raw(
        &e,
        "DELETE FROM vault_allowed WHERE entry = ?",
        vec![id_value(id.object_id())],
    )
    .await;
    damaged(&repo(&e).meta(id).await);
}

#[tokio::test]
async fn a_revoked_allowed_row_put_back_is_damaged() {
    let e = env().await;
    let id = made(&e, b"v").await;
    let old = rows(
        &e,
        "SELECT entry, door, mac FROM vault_allowed WHERE entry = ?",
        id,
    )
    .await;
    // a lawful revoke: the row goes and the entry's MACs are written again
    raw(
        &e,
        "DELETE FROM vault_allowed WHERE entry = ?",
        vec![id_value(id.object_id())],
    )
    .await;
    reseal_for_tests(&e.store, &e.seal, &id_text(id.object_id())).await;
    assert_eq!(repo(&e).meta(id).await.unwrap().unwrap().allowed.len(), 0);
    // the older row, with its own valid MAC, comes back
    raw(
        &e,
        "INSERT INTO vault_allowed (entry, door, mac) VALUES (?,?,?)",
        old[0].clone(),
    )
    .await;
    damaged(&repo(&e).meta(id).await);
    damaged(&repo(&e).list().await);
}

#[tokio::test]
async fn an_added_foreign_allowed_row_is_damaged() {
    let e = env().await;
    let id = made(&e, b"v").await;
    raw(
        &e,
        "INSERT INTO vault_allowed (entry, door, mac) VALUES (?, 'runner:evil', '00')",
        vec![id_value(id.object_id())],
    )
    .await;
    damaged(&repo(&e).meta(id).await);
}

#[tokio::test]
async fn a_deleted_props_row_is_damaged() {
    let e = env().await;
    let id = made(&e, b"v").await;
    raw(&e, "INSERT INTO vault_entry_props (entry, generated_only, bound_door, purpose, mac) VALUES (?, 1, 1, NULL, '')", vec![id_value(id.object_id())]).await;
    reseal_for_tests(&e.store, &e.seal, &id_text(id.object_id())).await;
    assert!(repo(&e).meta(id).await.unwrap().is_some());
    raw(
        &e,
        "DELETE FROM vault_entry_props WHERE entry = ?",
        vec![id_value(id.object_id())],
    )
    .await;
    damaged(&repo(&e).meta(id).await);
}

#[tokio::test]
async fn an_older_value_row_put_back_is_damaged() {
    let e = env().await;
    let id = made(&e, b"first").await;
    let old = rows(
        &e,
        "SELECT sealed, version, wrapped, mac FROM vault_value WHERE entry = ?",
        id,
    )
    .await;
    e.core
        .rotate(&door(), id, spent(Verb::Rotate, id, &door(), None))
        .await
        .unwrap();
    e.core.submit(&door(), id, secret(b"second")).await.unwrap();
    e.core.confirm(&door(), id).await.unwrap();
    assert!(repo(&e).value(id).await.unwrap().is_some());
    let mut p = old[0].clone();
    p.push(id_value(id.object_id()));
    raw(
        &e,
        "UPDATE vault_value SET sealed = ?, version = ?, wrapped = ?, mac = ? WHERE entry = ?",
        p,
    )
    .await;
    damaged(&repo(&e).value(id).await);
    damaged(&repo(&e).list().await);
}

#[tokio::test]
async fn the_mac_of_another_entry_does_not_verify_here() {
    let e = env().await;
    let a = made(&e, b"a").await;
    let b = made(&e, b"b").await;
    let mac_a = get_text(
        &rows(&e, "SELECT mac FROM vault_value WHERE entry = ?", a).await[0],
        0,
    )
    .unwrap();
    raw(
        &e,
        "UPDATE vault_value SET mac = ? WHERE entry = ?",
        vec![text(&mac_a), id_value(b.object_id())],
    )
    .await;
    damaged(&repo(&e).value(b).await);
    assert!(repo(&e).value(a).await.unwrap().is_some());
}

#[tokio::test]
async fn a_changed_version_is_damaged() {
    let e = env().await;
    let id = made(&e, b"v").await;
    raw(
        &e,
        "UPDATE vault_value SET version = 7 WHERE entry = ?",
        vec![id_value(id.object_id())],
    )
    .await;
    damaged(&repo(&e).value(id).await);
}

#[tokio::test]
async fn a_lawful_change_seals_again_so_the_next_read_verifies() {
    let e = env().await;
    let id = made(&e, b"v").await;
    repo(&e).mark_shown(id).await.unwrap();
    assert!(repo(&e).meta(id).await.unwrap().unwrap().shown);
    e.core
        .rotate(&door(), id, spent(Verb::Rotate, id, &door(), None))
        .await
        .unwrap();
    e.core.submit(&door(), id, secret(b"next")).await.unwrap();
    assert!(repo(&e).has_pending(id).await.unwrap());
    e.core.confirm(&door(), id).await.unwrap();
    assert_eq!(
        repo(&e).value(id).await.unwrap().unwrap().expose_secret(),
        b"next"
    );
}
