mod common;
use common::*;
use fs_vault::Verb;
use fs_vault::testing::spent;
use fs_vault::{Purpose, VaultError};

fn hex_of(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut acc, x| {
        let _ = write!(acc, "{x:02x}");
        acc
    })
}
fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}
fn seen(text: &str) -> bool {
    text.contains(std::str::from_utf8(CANARY).unwrap()) || text.contains(&hex_of(CANARY))
}

/// Every file next to the vault (db, wal, shm …) as bytes, except the start-lock file. On Windows `LockFileEx` is
/// mandatory: the lock file held by the core cannot be read by anyone else (os error 33). It holds no data anyway.
fn raw_files(e: &Env) -> Vec<(String, Vec<u8>)> {
    std::fs::read_dir(e.dir.path())
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|p| p.is_file() && *p != fs_vault::start_lock::lock_path(&e.path))
        .map(|p| (p.display().to_string(), std::fs::read(&p).unwrap()))
        .collect()
}

#[tokio::test]
async fn the_canary_is_nowhere_but_in_the_value_row() {
    let e = env_store_audit().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(CANARY))
        .await
        .unwrap();
    agree(&e.core, id).await;
    e.core
        .rotate(&door(), id, spent(Verb::Rotate, id, &door(), None))
        .await
        .unwrap();
    e.core.submit(&door(), id, secret(CANARY)).await.unwrap();
    e.core.confirm(&door(), id).await.unwrap();
    let l = e
        .core
        .lease(&runner(), id, Purpose::new("deploy.x").unwrap())
        .await
        .unwrap();
    let v = e.core.material(&l).await.unwrap();
    assert_eq!(
        v.expose_secret().as_slice(),
        CANARY,
        "the value was really stored"
    );
    let _ = e
        .core
        .lease(&stranger(), id, Purpose::new("deploy.x").unwrap())
        .await;

    // Debug of everything that is handed around
    let meta = e.core.meta(&door(), id).await.unwrap();
    let err = e
        .core
        .lease(&stranger(), id, Purpose::new("deploy.x").unwrap())
        .await
        .unwrap_err();
    let shown = format!(
        "{v:?} {meta:?} {l:?} {err:?} {err} {:?}",
        e.core.list(&door(), &me()).await.unwrap()
    );
    assert!(!seen(&shown), "{shown}");
    let lines = format!("{:?}", e.audit.lines.borrow());
    assert!(!seen(&lines));

    // the typed tables except the value table
    let c = e.store.read().await;
    for t in ["vault_entry", "vault_allowed", "vault_audit"] {
        let rows = c
            .query(&format!("SELECT * FROM {t}"), Vec::new())
            .await
            .unwrap();
        assert!(!seen(&format!("{rows:?}")), "{t}");
    }
    let log = c
        .query("SELECT count(*) FROM activity", Vec::new())
        .await
        .unwrap();
    assert_eq!(
        format!("{log:?}"),
        "[[Integer(0)]]",
        "the vault writes no change log at all"
    );
    drop(c);

    // the raw bytes of the file and everything next to it
    for (name, bytes) in raw_files(&e) {
        assert!(
            !has(&bytes, CANARY) && !has(&bytes, hex_of(CANARY).as_bytes()),
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_value_given_as_purpose_or_kind_is_refused_and_not_echoed() {
    let e = env().await;
    let text = std::str::from_utf8(CANARY).unwrap();
    let p = Purpose::new(text);
    assert_eq!(p.as_ref().err(), Some(&fs_vault::Refusal::BadInput));
    assert!(!seen(&format!("{p:?}")));
    let k = fs_vault::Kind::new(text);
    assert!(!seen(&format!("{k:?}")));
    let id = e
        .core
        .input(&door(), new_entry(), secret(CANARY))
        .await
        .unwrap();
    agree(&e.core, id).await;
    let r: Result<_, VaultError> = e.core.confirm(&door(), id).await;
    assert!(!seen(&format!("{r:?}")));
}

#[tokio::test]
async fn the_scan_can_see_a_canary_in_a_plain_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("plain.db");
    let store = fs_objects::v5::Store::open(path.to_str().unwrap(), 1)
        .await
        .unwrap();
    store
        .register_domain(&fs_vault::tables::DOMAIN, 1)
        .await
        .unwrap();
    let conn = store.begin().await.unwrap();
    let r = conn
        .exec(
            "INSERT INTO vault_audit (id, at, action, seq, prev, mac) VALUES (?, 1, ?, 1, 'genesis', 'x')",
            vec![
                fs_objects::v5::codec::text("0190aaaa-0000-7000-8000-0000000000aa"),
                fs_objects::v5::codec::text(std::str::from_utf8(CANARY).unwrap()),
            ],
        )
        .await
        .map(|_| ());
    conn.finish(r).await.unwrap();
    drop(store);
    let any = std::fs::read_dir(dir.path())
        .unwrap()
        .any(|f| has(&std::fs::read(f.unwrap().path()).unwrap(), CANARY));
    assert!(any, "positive control: a plain file shows the marker");
}
