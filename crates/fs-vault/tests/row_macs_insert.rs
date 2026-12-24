//! K4 of the H3b rows: a new entry binds the rows of its id into its MACs, so a row already standing under that id stops the insert.
mod common;

use common::*;
use fs_kernel_types::SecretId;
use fs_objects::v5::codec::id_value;
use fs_vault::EntryRepository;
use fs_vault::repository::RepoError;
use fs_vault::store_v5::V5Entries;

fn repo(e: &Env) -> V5Entries {
    V5Entries::new(e.store.clone(), e.seal.clone())
}

async fn raw(e: &Env, sql: &str, params: Vec<turso::Value>) {
    let c = e.store.begin().await.unwrap();
    let r = c.exec(sql, params).await.map(|_| ());
    c.finish(r).await.unwrap();
}

async fn count_entries(e: &Env, id: SecretId) -> usize {
    e.store
        .read()
        .await
        .query(
            "SELECT id FROM vault_entry WHERE id = ?",
            vec![id_value(id.object_id())],
        )
        .await
        .unwrap()
        .len()
}

fn meta_of_id(id: SecretId) -> fs_vault::EntryMeta {
    fs_vault::EntryMeta {
        id,
        kind: fs_vault::Kind::new("api-key").unwrap(),
        label: fs_vault::Label::new("planted").unwrap(),
        owner: me(),
        allowed: Vec::new(),
        state: fs_vault::EntryState::Active,
        created: fs_kernel_types::Utc::from_millis(1_800_000_000_000),
        rotated: None,
        shown: false,
        props: fs_vault::kind_rules::KindProps::default(),
    }
}

#[tokio::test]
async fn a_new_entry_is_refused_when_a_row_already_stands_under_its_id() {
    let e = env().await;
    let id = SecretId::new(fs_kernel_types::ObjectId([0x42; 16]));
    // a child row planted under the id before the entry exists (it needs an entry row for the foreign key, so plant it with keys off)
    raw(&e, "PRAGMA foreign_keys = OFF", Vec::new()).await;
    raw(
        &e,
        "INSERT INTO vault_allowed (entry, door, mac) VALUES (?, 'runner:evil', '00')",
        vec![id_value(id.object_id())],
    )
    .await;
    let r = repo(&e).insert(&meta_of_id(id), secret(b"v")).await;
    assert!(
        matches!(&r, Err(RepoError::Store(m)) if m == "damaged row"),
        "{r:?}"
    );
    // nothing was written: no entry row, the planted row is still the only row
    assert_eq!(count_entries(&e, id).await, 0);
}

#[tokio::test]
async fn an_entry_with_a_free_id_is_inserted_as_before() {
    let e = env().await;
    let id = SecretId::new(fs_kernel_types::ObjectId([0x43; 16]));
    repo(&e)
        .insert(&meta_of_id(id), secret(b"v"))
        .await
        .unwrap();
    assert!(repo(&e).value(id).await.unwrap().is_some());
}

/// A consent row under an upper-case door name that stands in the file anyway (made before the vault refused such names; planted by raw
/// SQL here, since no write path stores one any more) reads back as a damaged row, and the whole answer fails (H3b). The planted row has
/// no valid MAC either, so this row pins the damaged-row answer; that the NAME is refused is pinned at the write by the two rows below.
#[tokio::test]
async fn a_consent_row_planted_under_an_upper_case_door_reads_as_a_damaged_row() {
    let e = env().await;
    let id = SecretId::new(fs_kernel_types::ObjectId([0x44; 16]));
    repo(&e)
        .insert(&meta_of_id(id), secret(b"v"))
        .await
        .unwrap();
    raw(
        &e,
        "INSERT INTO vault_allowed (entry, door, mac) VALUES (?, 'runner:FS-UPPER', '00')",
        vec![id_value(id.object_id())],
    )
    .await;
    let r = repo(&e).meta(id).await;
    assert!(
        matches!(&r, Err(RepoError::Store(m)) if m == "damaged row"),
        "{r:?}"
    );
}

/// The write path refuses what the read path refuses: an insert naming an upper-case door writes nothing.
#[tokio::test]
async fn an_insert_with_an_upper_case_door_is_refused_and_writes_nothing() {
    use fs_kernel_interfaces::vault::AccessName;
    use fs_kernel_types::CheckedName;
    let e = env().await;
    let id = SecretId::new(fs_kernel_types::ObjectId([0x45; 16]));
    let mut meta = meta_of_id(id);
    meta.allowed = vec![AccessName::parse("runner:FS-UPPER").unwrap()];
    let r = repo(&e).insert(&meta, secret(b"v")).await;
    assert!(matches!(r, Err(RepoError::BadDoor)), "{r:?}");
    assert_eq!(count_entries(&e, id).await, 0);
}

/// The same for `allow` on an entry that exists: the consent is not stored and the entry keeps reading.
#[tokio::test]
async fn an_allow_of_an_upper_case_door_is_refused_and_the_entry_keeps_reading() {
    use fs_kernel_interfaces::vault::AccessName;
    use fs_kernel_types::CheckedName;
    let e = env().await;
    let id = SecretId::new(fs_kernel_types::ObjectId([0x46; 16]));
    repo(&e)
        .insert(&meta_of_id(id), secret(b"v"))
        .await
        .unwrap();
    let r = repo(&e)
        .allow(id, &AccessName::parse("runner:FS-UPPER").unwrap())
        .await;
    assert!(matches!(r, Err(RepoError::BadDoor)), "{r:?}");
    let kept = repo(&e).meta(id).await.unwrap().expect("entry");
    assert_eq!(kept.allowed, Vec::new());
}
