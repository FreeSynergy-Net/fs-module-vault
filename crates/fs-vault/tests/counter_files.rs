//! K-25: the counter of security-relevant writes. Every counted write raises the count of the db and of `vault.key` together; an older db, an older
//! `vault.key` (two or more writes behind), a cut audit tail and a spliced older entry are refused at the open; a record that is ONE behind (a stop between
//! the db commit and the record write) is settled; the end of the range is refused, never wrapped; the rotation never starts the count again.
//!
//! Pattern: Integration test over a real vault file on disk; the files are changed the way a writer of the folder could change them.

mod common;

use std::path::Path;
use std::time::Duration;

use common::*;
use fs_vault::audit_store::StoreAudit;
use fs_vault::open_record::open_record;
use fs_vault::store_v5::V5Entries;
use fs_vault::testing::TestUnsealer;
use fs_vault::{Create, OpenError, Opened, VaultCore};
use fs_vault_envelope::{KeyFileText, NoPerson};

const WAIT: Duration = Duration::from_secs(5);

async fn open(dir: &Path, create: Create) -> Result<Opened, OpenError> {
    open_record(
        &dir.join("vault.db"),
        &TestUnsealer,
        &NoPerson,
        1,
        create,
        WAIT,
    )
    .await
}

fn core_over(o: &Opened) -> VaultCore {
    VaultCore::new(
        Box::new(
            V5Entries::new(o.store().clone(), o.seal().clone()).with_mirror(o.mirror().clone()),
        ),
        Box::new(
            StoreAudit::new(o.store().clone(), o.seal().clone()).with_mirror(o.mirror().clone()),
        ),
        me(),
        clock(),
    )
}

/// The count of the db (the counter row as it stands) and of `vault.key`.
async fn counts(o: &Opened, dir: &Path) -> (u64, u64) {
    let c = o.store().read().await;
    let rows = c
        .query("SELECT writes FROM vault_counter", Vec::new())
        .await
        .unwrap();
    let db = match rows[0].first() {
        Some(turso::Value::Integer(n)) => *n,
        other => panic!("{other:?}"),
    };
    (u64::try_from(db).unwrap(), key_count(dir))
}

fn key_count(dir: &Path) -> u64 {
    let text = std::fs::read_to_string(dir.join("vault.key")).unwrap();
    KeyFileText::parse(&text).unwrap().counter.value_unchecked()
}

async fn sql(o: &Opened, statement: &str) {
    let c = o.store().begin().await.unwrap();
    let r = c.exec(statement, Vec::new()).await.map(|_| ());
    c.finish(r).await.unwrap();
}

async fn cell(o: &Opened, query: &str) -> String {
    let c = o.store().read().await;
    let rows = c.query(query, Vec::new()).await.unwrap();
    match rows[0].first() {
        Some(turso::Value::Text(t)) => t.clone(),
        Some(turso::Value::Integer(n)) => n.to_string(),
        other => panic!("{other:?}"),
    }
}

fn refused<T>(r: Result<T, OpenError>) {
    match r {
        Err(OpenError::Store(m)) => assert_eq!(m, "damaged row"),
        Err(other) => panic!("expected the one damaged answer, got {other}"),
        Ok(_) => panic!("the file was opened"),
    }
}

/// A closed vault with one entry the runner may lease; returns its id.
async fn made(dir: &Path) -> fs_kernel_types::SecretId {
    let o = open(dir, Create::May).await.unwrap();
    let core = core_over(&o);
    let id = core.generate(&door(), new_entry()).await.unwrap();
    agree(&core, id).await;
    id
}

fn forget_the_log_files(dir: &Path) {
    for name in ["vault.db-wal", "vault.db-shm"] {
        let _ = std::fs::remove_file(dir.join(name));
    }
}

#[tokio::test]
async fn every_counted_write_raises_the_db_and_the_record_together_and_no_sealed_byte_is_made_again()
 {
    let dir = tempfile::tempdir().unwrap();
    let o = open(dir.path(), Create::May).await.unwrap();
    let core = core_over(&o);
    let (db0, rec0) = counts(&o, dir.path()).await;
    assert_eq!((db0, rec0), (0, 0));
    let before = std::fs::read_to_string(dir.path().join("vault.key")).unwrap();
    let _ = core.list_mine(&door()).await.unwrap();
    let after = std::fs::read_to_string(dir.path().join("vault.key")).unwrap();
    let (db1, rec1) = counts(&o, dir.path()).await;
    assert_eq!((db1, rec1), (1, 1), "an audit line is a counted write");
    let (a, b): (Vec<_>, Vec<_>) = (before.lines().collect(), after.lines().collect());
    assert_eq!(a[..4], b[..4], "the sealed lines stay byte equal");
    assert_ne!(a[4], b[4], "only the counter line changes");
}

#[tokio::test]
async fn an_older_db_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let _ = made(dir.path()).await;
    drop(open(dir.path(), Create::Never).await.unwrap()); // the log is truncated at an open: a clean copy
    let old = std::fs::read(dir.path().join("vault.db")).unwrap();
    {
        let o = open(dir.path(), Create::Never).await.unwrap();
        let core = core_over(&o);
        for _ in 0..3 {
            let _ = core.list_mine(&door()).await.unwrap();
        }
    }
    forget_the_log_files(dir.path());
    std::fs::write(dir.path().join("vault.db"), old).unwrap();
    refused(open(dir.path(), Create::Never).await);
}

#[tokio::test]
async fn a_record_one_write_behind_is_settled_and_two_behind_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let _ = made(dir.path()).await;
    let key = |d: &Path| std::fs::read(d.join("vault.key")).unwrap();
    // One behind: the db committed, the stop came before the record was written.
    let old = key(dir.path());
    {
        let o = open(dir.path(), Create::Never).await.unwrap();
        let _ = core_over(&o).list_mine(&door()).await.unwrap();
    }
    std::fs::write(dir.path().join("vault.key"), &old).unwrap();
    {
        let o = open(dir.path(), Create::Never).await.unwrap();
        let (db, rec) = counts(&o, dir.path()).await;
        assert_eq!(db, rec, "the open wrote the record up");
    }
    // Two behind: an older `vault.key` that was put back.
    let older = key(dir.path());
    {
        let o = open(dir.path(), Create::Never).await.unwrap();
        let core = core_over(&o);
        let _ = core.list_mine(&door()).await.unwrap();
        let _ = core.list_mine(&door()).await.unwrap();
    }
    std::fs::write(dir.path().join("vault.key"), older).unwrap();
    refused(open(dir.path(), Create::Never).await);
}

#[tokio::test]
async fn a_cut_audit_tail_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let _ = made(dir.path()).await;
    {
        let o = open(dir.path(), Create::Never).await.unwrap();
        let top = cell(&o, "SELECT MAX(seq) FROM vault_audit").await;
        sql(&o, &format!("DELETE FROM vault_audit WHERE seq = {top}")).await;
    }
    // The chain of what is left verifies; the counter row remembers the line that was cut.
    refused(open(dir.path(), Create::Never).await);
}
