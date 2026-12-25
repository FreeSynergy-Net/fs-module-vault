//! K-25 / review V-M5: the counter is checked at the START of every counted write, so a row changed on disk while the vault is open is refused
//! by the next write instead of being blessed by it.
//!
//! Pattern: Integration test over a real vault file on disk; the file is changed the way a writer of the folder could change it while it is open.

mod common;

use std::time::Duration;

use common::*;
use fs_vault::audit_store::StoreAudit;
use fs_vault::open_record::open_record;
use fs_vault::store_v5::V5Entries;
use fs_vault::testing::{TestUnsealer, spent};
use fs_vault::{Create, Opened, VaultCore, Verb};
use fs_vault_envelope::NoPerson;

async fn open(dir: &std::path::Path) -> Opened {
    open_record(
        &dir.join("vault.db"),
        &TestUnsealer,
        &NoPerson,
        1,
        Create::May,
        Duration::from_secs(5),
    )
    .await
    .unwrap()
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

#[tokio::test]
async fn an_entry_row_changed_while_the_vault_is_open_makes_the_next_write_refuse() {
    let dir = tempfile::tempdir().unwrap();
    let o = open(dir.path()).await;
    let core = core_over(&o);
    core.generate(&door(), new_entry()).await.unwrap();
    let b = core.generate(&door(), new_entry()).await.unwrap();
    // A row of one entry is changed on disk (its MAC: what an older page put back or a writer of the file would do), the vault stays open.
    sql(
        &o,
        "UPDATE vault_entry SET mac = 'ab' || substr(mac, 3) WHERE id = (SELECT MIN(id) FROM vault_entry)",
    )
    .await;
    // A write to ANOTHER entry (its own rows verify) must still refuse: the counter no longer says what the file looks like.
    // (The one that changed is the lower id; if `b` is it, the write is refused by its own row check, so the row below is made on both).
    let done = core
        .disable(&door(), b, spent(Verb::Disable, b, &door(), None))
        .await;
    assert!(done.is_err(), "the next write blessed a changed file");
    let again = core.generate(&door(), new_entry()).await;
    assert!(again.is_err(), "and so does every later one");
}
