//! V3: the repository keeps SEALED text and a version; a value of another entry or an old version under a newer
//! row is `mismatch`; the canary is not in the file bytes with the outer encryption switched OFF; a file of the old
//! shape with plain values is refused, an empty one is migrated (the migration tests are in `sealed_migration.rs`).
//! (A whole row put back is NOT detected: CUT-vault-door VA-M7, D9b. No test claims it.)
mod common;
use fs_vault::Verb;
use fs_vault::testing::TestUnsealer;
use fs_vault::testing::spent;
use fs_vault_envelope::NoPerson;
use std::sync::Arc;

use common::*;
use fs_kernel_types::SecretId;
use fs_objects::v5::Store;
use fs_objects::v5::codec::{get_int, get_text, id_text, id_value, text};
use fs_vault::open_record::open_record;
use fs_vault::repository::RepoError;
use fs_vault::store_v5::V5Entries;
use fs_vault::testing::RecordingAudit;
use fs_vault::{Create, Purpose, VaultCore, VaultError};
/// Change a row on purpose; the row MACs of `entry` are written again, so the layer under test (the binding inside the sealed bytes) answers.
async fn exec(e: &Env, entry: SecretId, sql: &str, params: Vec<turso::Value>) {
    let c = e.store.begin().await.unwrap();
    let r = c.exec(sql, params).await.map(|_| ());
    c.finish(r).await.unwrap();
    fs_vault::testing::reseal_for_tests(&e.store, &e.seal, &id_text(entry.object_id())).await;
}

async fn sealed_of(e: &Env, id: SecretId) -> String {
    let c = e.store.read().await;
    let rows = c
        .query(
            "SELECT sealed FROM vault_value WHERE entry = ?",
            vec![id_value(id.object_id())],
        )
        .await
        .unwrap();
    get_text(&rows[0], 0).unwrap()
}

/// The wrapped key of the value (K-09), as the row holds it.
async fn wrapped_of(e: &Env, id: SecretId) -> String {
    let c = e.store.read().await;
    let rows = c
        .query(
            "SELECT wrapped FROM vault_value WHERE entry = ?",
            vec![id_value(id.object_id())],
        )
        .await
        .unwrap();
    get_text(&rows[0], 0).unwrap()
}

async fn version_of(e: &Env, id: SecretId) -> i64 {
    let c = e.store.read().await;
    let rows = c
        .query(
            "SELECT version FROM vault_value WHERE entry = ?",
            vec![id_value(id.object_id())],
        )
        .await
        .unwrap();
    get_int(&rows[0], 0).unwrap()
}

async fn material(e: &Env, id: SecretId) -> Result<Vec<u8>, VaultError> {
    let l = e
        .core
        .lease(&runner(), id, Purpose::new("test.read").unwrap())
        .await
        .unwrap();
    e.core.material(&l).await.map(|v| v.expose_secret().clone())
}

#[tokio::test]
async fn the_value_of_entry_a_in_the_row_of_entry_b_is_a_mismatch() {
    let e = env().await;
    let a = e
        .core
        .input(&door(), new_entry(), secret(b"value-of-a"))
        .await
        .unwrap();
    agree(&e.core, a).await;
    let b = e
        .core
        .input(&door(), new_entry(), secret(b"value-of-b"))
        .await
        .unwrap();
    agree(&e.core, b).await;
    assert_eq!(material(&e, b).await.unwrap(), b"value-of-b");
    let a_sealed = sealed_of(&e, a).await;
    let a_wrapped = wrapped_of(&e, a).await;
    let b_wrapped = wrapped_of(&e, b).await;
    assert_ne!(a_wrapped, b_wrapped, "every entry has its own wrapped key");
    // The value ALONE in the row of B: B's own key does not open it (one refusal, no detail).
    exec(
        &e,
        b,
        "UPDATE vault_value SET sealed = ? WHERE entry = ?",
        vec![text(&a_sealed), id_value(b.object_id())],
    )
    .await;
    assert!(matches!(
        material(&e, b).await.unwrap_err(),
        VaultError::Repo(RepoError::Store(_))
    ));
    // The value AND its wrapped key of A in the row of B (the whole transplant): only the id inside the bytes tells.
    exec(
        &e,
        b,
        "UPDATE vault_value SET wrapped = ? WHERE entry = ?",
        vec![text(&a_wrapped), id_value(b.object_id())],
    )
    .await;
    // the same version number (1) on both rows
    assert_eq!(version_of(&e, a).await, version_of(&e, b).await);
    assert_eq!(
        material(&e, b).await.unwrap_err(),
        VaultError::Repo(RepoError::Mismatch)
    );
    assert_eq!(material(&e, a).await.unwrap(), b"value-of-a");
}

#[tokio::test]
async fn an_old_version_under_a_newer_row_is_a_mismatch() {
    let e = env().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"first"))
        .await
        .unwrap();
    agree(&e.core, id).await;
    assert_eq!(version_of(&e, id).await, 1);
    let old = sealed_of(&e, id).await;
    let old_wrapped = wrapped_of(&e, id).await;
    e.core
        .rotate(&door(), id, spent(Verb::Rotate, id, &door(), None))
        .await
        .unwrap();
    e.core.submit(&door(), id, secret(b"second")).await.unwrap();
    assert_eq!(
        version_of(&e, id).await,
        1,
        "a pending value is not yet a new version"
    );
    e.core.confirm(&door(), id).await.unwrap();
    assert_eq!(
        version_of(&e, id).await,
        2,
        "confirm raises the version by one"
    );
    assert_eq!(material(&e, id).await.unwrap(), b"second");
    // The old value ALONE: the current key does not open it (one refusal).
    exec(
        &e,
        id,
        "UPDATE vault_value SET sealed = ? WHERE entry = ?",
        vec![text(&old), id_value(id.object_id())],
    )
    .await;
    assert!(matches!(
        material(&e, id).await.unwrap_err(),
        VaultError::Repo(RepoError::Store(_))
    ));
    // The old value WITH its own old wrapped key (a rolled-back write): the version inside tells.
    exec(
        &e,
        id,
        "UPDATE vault_value SET wrapped = ? WHERE entry = ?",
        vec![text(&old_wrapped), id_value(id.object_id())],
    )
    .await;
    assert_eq!(
        material(&e, id).await.unwrap_err(),
        VaultError::Repo(RepoError::Mismatch)
    );
}

#[tokio::test]
async fn the_sealed_text_is_not_the_value_and_not_its_hex() {
    let e = env().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(CANARY))
        .await
        .unwrap();
    agree(&e.core, id).await;
    let s = sealed_of(&e, id).await;
    assert!(!s.contains(std::str::from_utf8(CANARY).unwrap()));
    assert!(!s.contains(&fs_vault_hex(CANARY)));
}

fn fs_vault_hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut a, x| {
        let _ = write!(a, "{x:02x}");
        a
    })
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// All files of `dir` as bytes.
fn files_of(dir: &std::path::Path) -> Vec<Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|p| p.is_file())
        .map(|p| std::fs::read(p).unwrap())
        .collect()
}

#[tokio::test]
async fn the_canary_is_not_in_the_file_bytes_with_the_outer_encryption_off() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("plain.db");
    let store = Store::open(path.to_str().unwrap(), 1).await.unwrap();
    store
        .register_domain(&fs_vault::tables::DOMAIN, 1)
        .await
        .unwrap();
    fs_vault::testing::bind_for_tests(&store).await;
    let seal = Arc::new(
        fs_vault::testing::new_seal(&TestUnsealer, &NoPerson)
            .unwrap()
            .0,
    );
    fs_vault::testing::counter_row(&store, &seal).await;
    let store = Arc::new(store);
    let core = VaultCore::new(
        Box::new(V5Entries::new(store.clone(), seal)),
        Box::new(RecordingAudit::default()),
        me(),
        clock(),
    );
    let id = core
        .input(&door(), new_entry(), secret(CANARY))
        .await
        .unwrap();
    agree(&core, id).await;
    core.rotate(&door(), id, spent(Verb::Rotate, id, &door(), None))
        .await
        .unwrap();
    core.submit(&door(), id, secret(CANARY)).await.unwrap();
    core.confirm(&door(), id).await.unwrap();
    drop(core);
    // the scan must be able to fail: plant the canary plain in the same file and it IS found
    let before = files_of(dir.path());
    for f in &before {
        assert!(!has(f, CANARY), "canary plain in the file");
        assert!(
            !has(f, fs_vault_hex(CANARY).as_bytes()),
            "canary hex in the file"
        );
    }
    let c = store.begin().await.unwrap();
    let r = c
        .exec(
            "INSERT INTO vault_audit (id, at, action, seq, prev, mac) VALUES (?, 1, ?, 1, 'genesis', 'x')",
            vec![
                text("0190aaaa-0000-7000-8000-0000000000aa"),
                text(std::str::from_utf8(CANARY).unwrap()),
            ],
        )
        .await
        .map(|_| ());
    c.finish(r).await.unwrap();
    drop(store);
    assert!(
        files_of(dir.path()).iter().any(|f| has(f, CANARY)),
        "positive control: the scan sees a planted plain canary"
    );
}

#[tokio::test]
async fn the_seal_survives_a_reopen() {
    let e = env().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"kept"))
        .await
        .unwrap();
    agree(&e.core, id).await;
    let (core, path, _dir) = (e.core, e.path, e.dir);
    drop(core);
    let wait = std::time::Duration::from_secs(5);
    let opened = open_record(&path, &TestUnsealer, &NoPerson, 5, Create::Never, wait)
        .await
        .unwrap();
    let core = VaultCore::open(opened, me(), clock());
    let l = core
        .lease(&runner(), id, Purpose::new("test.read").unwrap())
        .await
        .unwrap();
    assert_eq!(core.material(&l).await.unwrap().expose_secret(), b"kept");
}
