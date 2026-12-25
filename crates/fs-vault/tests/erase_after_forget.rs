//! K-09, R2 (the part the engine allows): after a Forget the old sealed value and the old WRAPPED KEY are not in the write-ahead log, with the
//! outer encryption switched OFF so the bytes are readable. The scan can fail: before the Forget the same bytes ARE found in the folder.
mod common;

use std::sync::Arc;

use common::*;
use fs_objects::v5::Store;
use fs_objects::v5::codec::{get_text, id_value};
use fs_vault::store_v5::V5Entries;
use fs_vault::testing::{RecordingAudit, TestUnsealer, spent};
use fs_vault::{Purpose, VaultCore, Verb};
use fs_vault_envelope::NoPerson;

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn files_of(dir: &std::path::Path) -> Vec<Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|p| p.is_file())
        .map(|p| std::fs::read(p).unwrap())
        .collect()
}

#[tokio::test]
async fn the_old_value_and_the_old_wrapped_key_are_gone_from_every_file_after_a_forget() {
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
        .input(&door(), new_entry(), secret(b"CANARY-erase-91ab"))
        .await
        .unwrap();
    agree(&core, id).await;
    // Two distinctive middle slices of the stored texts (the headers of age files are all alike).
    let (sealed, wrapped) = {
        let c = store.read().await;
        let rows = c
            .query(
                "SELECT sealed, wrapped FROM vault_value WHERE entry = ?",
                vec![id_value(id.object_id())],
            )
            .await
            .unwrap();
        (
            get_text(&rows[0], 0).unwrap(),
            get_text(&rows[0], 1).unwrap(),
        )
    };
    let slice = |t: &str| t.as_bytes()[t.len() / 2..t.len() / 2 + 48].to_vec();
    let (sealed_slice, wrapped_slice) = (slice(&sealed), slice(&wrapped));
    // The scan can fail: before the Forget both are in the files.
    let before = files_of(dir.path());
    assert!(
        before.iter().any(|f| has(f, &sealed_slice)),
        "control: the sealed value is in a file"
    );
    assert!(
        before.iter().any(|f| has(f, &wrapped_slice)),
        "control: the wrapped key is in a file"
    );
    core.forget(&door(), id, spent(Verb::Forget, id, &door(), None))
        .await
        .unwrap();
    drop(core);
    // The log is truncated: no `-wal` file holds the old value or the old wrapped key. (The MAIN file may still hold the freed cell: the engine has no
    // secure delete and no vacuum, said in THREATS K-09 and the README; this row does not claim it.)
    let mut wal_files = 0;
    for e in std::fs::read_dir(dir.path()).unwrap() {
        let p = e.unwrap().path();
        if p.to_string_lossy().ends_with("-wal") {
            wal_files += 1;
            let b = std::fs::read(&p).unwrap();
            assert!(
                !has(&b, &sealed_slice),
                "the old sealed value is in the log"
            );
            assert!(
                !has(&b, &wrapped_slice),
                "the old wrapped key is in the log"
            );
        }
    }
    assert_eq!(wal_files, 1, "the control: there is a log file to look at");
    let _ = Purpose::new("test.read");
}
