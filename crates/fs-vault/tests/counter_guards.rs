//! K-25, the guards: an older consistent entry put back into the current file is refused, the end of the range is refused, a failed record write refuses every later counted write, and no write path of the vault skips the count.
//!
//! Pattern: Integration test over a real vault file on disk; the files are changed the way a writer of the folder could change them.

mod common;

use std::path::Path;
use std::time::Duration;

use common::*;
use fs_vault::audit_store::StoreAudit;
use fs_vault::open_record::open_record;
use fs_vault::store_v5::V5Entries;
use fs_vault::testing::{TestUnsealer, spent};
use fs_vault::{Create, OpenError, Opened, VaultCore, Verb};
use fs_vault_envelope::NoPerson;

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

/// The rows of one entry that a writer of the file could put back (the entry row and the value row, as they were).
struct Old {
    entry: (String, String),
    value: (String, String, String, String),
}

async fn snapshot(o: &Opened) -> Old {
    Old {
        entry: (
            cell(o, "SELECT state FROM vault_entry").await,
            cell(o, "SELECT mac FROM vault_entry").await,
        ),
        value: (
            cell(o, "SELECT sealed FROM vault_value").await,
            cell(o, "SELECT version FROM vault_value").await,
            cell(o, "SELECT wrapped FROM vault_value").await,
            cell(o, "SELECT mac FROM vault_value").await,
        ),
    }
}

#[tokio::test]
async fn an_older_consistent_entry_put_back_into_the_current_file_is_refused() {
    // State row: a disabled entry is made active again with its older entry MAC.
    let dir = tempfile::tempdir().unwrap();
    let id = made(dir.path()).await;
    let old = {
        let o = open(dir.path(), Create::Never).await.unwrap();
        let old = snapshot(&o).await;
        let core = core_over(&o);
        core.disable(&door(), id, spent(Verb::Disable, id, &door(), None))
            .await
            .unwrap();
        sql(
            &o,
            &format!(
                "UPDATE vault_entry SET state = '{}', mac = '{}'",
                old.entry.0, old.entry.1
            ),
        )
        .await;
        old
    };
    refused(open(dir.path(), Create::Never).await);
    let _ = old;

    // Allowed row: a door that was given consent after the snapshot is taken away again.
    let dir = tempfile::tempdir().unwrap();
    let o = open(dir.path(), Create::May).await.unwrap();
    let core = core_over(&o);
    let id = core.generate(&door(), new_entry()).await.unwrap();
    let old = snapshot(&o).await;
    agree(&core, id).await;
    sql(&o, "DELETE FROM vault_allowed").await;
    sql(
        &o,
        &format!("UPDATE vault_entry SET mac = '{}'", old.entry.1),
    )
    .await;
    drop(core);
    drop(o);
    refused(open(dir.path(), Create::Never).await);

    // Value row: the old value and its old wrapped key come back after a rotation.
    let dir = tempfile::tempdir().unwrap();
    let id = made(dir.path()).await;
    {
        let o = open(dir.path(), Create::Never).await.unwrap();
        let old = snapshot(&o).await;
        let core = core_over(&o);
        core.rotate(&door(), id, spent(Verb::Rotate, id, &door(), None))
            .await
            .unwrap();
        core.submit(&door(), id, secret(b"second")).await.unwrap();
        core.confirm(&door(), id).await.unwrap();
        sql(
            &o,
            &format!(
                "UPDATE vault_value SET sealed = '{}', version = {}, wrapped = '{}', pending = NULL, pending_wrapped = NULL, mac = '{}'",
                old.value.0, old.value.1, old.value.2, old.value.3
            ),
        )
        .await;
        sql(
            &o,
            &format!(
                "UPDATE vault_entry SET state = '{}', mac = '{}'",
                old.entry.0, old.entry.1
            ),
        )
        .await;
    }
    refused(open(dir.path(), Create::Never).await);
}

#[tokio::test]
async fn the_end_of_the_range_is_refused_never_wrapped() {
    let dir = tempfile::tempdir().unwrap();
    let o = open(dir.path(), Create::May).await.unwrap();
    fs_vault::testing::counter_set(o.store(), o.seal(), i64::MAX as u64).await;
    let core = core_over(&o);
    assert!(core.list_mine(&door()).await.is_err());
}

#[tokio::test]
async fn a_failed_record_write_refuses_every_later_counted_write() {
    let dir = tempfile::tempdir().unwrap();
    let o = open(dir.path(), Create::May).await.unwrap();
    let core = core_over(&o);
    let _ = core.list_mine(&door()).await.unwrap();
    // The folder cannot be written any more: the db commits, the record cannot follow.
    let key = dir.path().join("vault.key");
    std::fs::remove_file(&key).unwrap();
    std::fs::create_dir(&key).unwrap();
    assert!(
        core.list_mine(&door()).await.is_err(),
        "the record write fails"
    );
    assert!(
        core.list_mine(&door()).await.is_err(),
        "and the next counted write is refused before it starts"
    );
}

/// The choke point: only these files of the vault call `begin()` on a store; every one of them counts (or is the creation of the counter itself).
#[test]
fn no_write_path_of_the_vault_skips_the_counter() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            if text.contains(".begin()") {
                found.push((
                    path.file_name().unwrap().to_string_lossy().to_string(),
                    text,
                ));
            }
        }
    }
    found.sort();
    let names: Vec<&str> = found.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "audit_chain.rs",
            "audit_store.rs",
            "compaction.rs",
            "db_binding.rs",
            "open_record.rs",
            "store_insert.rs",
            "store_tx.rs",
            "testing.rs",
        ],
        "a new file that opens a transaction must be added here on purpose, with its counter"
    );
    // The files that change MAC'd rows count in the same transaction.
    for (name, text) in &found {
        let counts = text.contains("counter_bump")
            || text.contains("counter_init")
            || text.contains("counter_set")
            || text.contains("self.end(")
            || name == "db_binding.rs";
        assert!(counts, "{name} opens a transaction and never counts");
    }
}

#[tokio::test]
async fn two_entries_that_swap_their_macs_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    {
        let o = open(dir.path(), Create::May).await.unwrap();
        let core = core_over(&o);
        let _ = core.generate(&door(), new_entry()).await.unwrap();
        let _ = core.generate(&door(), new_entry()).await.unwrap();
        // Each entry takes the MAC of the other (the sum of the two stays the same; the id-ordered hash does not).
        let c = o.store().begin().await.unwrap();
        let r = c
            .exec(
                "UPDATE vault_entry SET mac = CASE id WHEN (SELECT MIN(id) FROM vault_entry) THEN (SELECT mac FROM vault_entry WHERE id = (SELECT MAX(id) FROM vault_entry)) ELSE (SELECT mac FROM vault_entry WHERE id = (SELECT MIN(id) FROM vault_entry)) END",
                Vec::new(),
            )
            .await
            .map(|_| ());
        c.finish(r).await.unwrap();
    }
    refused(open(dir.path(), Create::Never).await);
}

#[tokio::test]
async fn a_change_that_finds_no_row_does_not_count() {
    use fs_vault::EntryRepository as _;
    let dir = tempfile::tempdir().unwrap();
    let o = open(dir.path(), Create::May).await.unwrap();
    let repo = V5Entries::new(o.store().clone(), o.seal().clone()).with_mirror(o.mirror().clone());
    let before = cell(&o, "SELECT writes FROM vault_counter").await;
    let nobody = fs_kernel_types::SecretId::new(fs_kernel_types::ObjectId([0xEE; 16]));
    let r = repo.set_state(nobody, fs_vault::EntryState::Disabled).await;
    assert!(matches!(r, Err(fs_vault::repository::RepoError::NotFound)));
    assert_eq!(before, cell(&o, "SELECT writes FROM vault_counter").await);
}
