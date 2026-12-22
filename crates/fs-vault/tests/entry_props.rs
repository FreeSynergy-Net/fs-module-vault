//! The properties of a kind are stamped on the entry and read back from the file; an entry without a row is plain.

mod common;
use common::*;
use fs_vault::kind_rules::{KindProps, STORE_KEY_PURPOSE};
use fs_vault::store_v5::V5Entries;
use fs_vault::{EntryMeta, EntryRepository, EntryState, Kind, Label, Purpose};

fn meta(n: u8, kind: &str, props: KindProps) -> EntryMeta {
    EntryMeta {
        id: fs_kernel_types::SecretId::new(fs_kernel_types::ObjectId([n; 16])),
        kind: Kind::new(kind).unwrap(),
        label: Label::new("a key").unwrap(),
        owner: me(),
        allowed: Vec::new(),
        state: EntryState::Active,
        created: fs_kernel_types::Utc::from_millis(1_000),
        rotated: None,
        shown: false,
        props,
    }
}

#[tokio::test]
async fn the_stamped_properties_come_back_from_the_file() {
    let e = env().await;
    let repo = V5Entries::new(e.store.clone(), e.seal.clone());
    let stamp = KindProps::new(true, true, Some(Purpose::new(STORE_KEY_PURPOSE).unwrap()));
    let m = meta(1, "store-key", stamp.clone());
    repo.insert(&m, secret(b"k")).await.unwrap();
    let back = repo.meta(m.id).await.unwrap().unwrap();
    assert_eq!(back.props, stamp);
    assert!(back.props.generated_only() && back.props.bound_door());
}

#[tokio::test]
async fn an_entry_with_no_row_is_plain() {
    let e = env().await;
    let repo = V5Entries::new(e.store.clone(), e.seal.clone());
    let m = meta(2, "password", KindProps::default());
    repo.insert(&m, secret(b"k")).await.unwrap();
    assert!(repo.meta(m.id).await.unwrap().unwrap().props.is_plain());
}

#[tokio::test]
async fn a_stamped_entry_has_exactly_one_props_row() {
    let e = env().await;
    let repo = V5Entries::new(e.store.clone(), e.seal.clone());
    let stamp = KindProps::new(true, false, None);
    let m = meta(3, "token", stamp);
    repo.insert(&m, secret(b"k")).await.unwrap();
    let rows = e
        .store
        .read()
        .await
        .query("SELECT entry FROM vault_entry_props", vec![])
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
}
