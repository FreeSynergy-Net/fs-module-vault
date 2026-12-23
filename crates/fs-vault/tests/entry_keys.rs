//! K-09, step (b): every value has its own key, wrapped to the vault identity (R1, R3, R4, R7 of NOTE-vault-entry-keys).
//! R1 (two entries, two wrapped keys; a transplant is refused) is in `sealed_values.rs`; here: a rotate makes a new key (R3).
mod common;

use common::*;
use fs_kernel_types::SecretId;
use fs_objects::v5::codec::{get_text, id_value};
use fs_vault::Purpose;

async fn column(e: &Env, id: SecretId, name: &str) -> Option<String> {
    let c = e.store.read().await;
    let rows = c
        .query(
            &format!("SELECT {name} FROM vault_value WHERE entry = ?"),
            vec![id_value(id.object_id())],
        )
        .await
        .unwrap();
    get_text(&rows[0], 0).ok()
}

async fn material(e: &Env, id: SecretId) -> Vec<u8> {
    let l = e
        .core
        .lease(&runner(), id, Purpose::new("test.read").unwrap())
        .await
        .unwrap();
    e.core.material(&l).await.unwrap().expose_secret().clone()
}

#[tokio::test]
async fn a_rotate_makes_a_new_key_and_the_old_wrapped_bytes_are_gone() {
    let e = env().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"first"))
        .await
        .unwrap();
    agree(&e.core, id).await;
    let first = column(&e, id, "wrapped").await.expect("a wrapped key");
    e.core
        .rotate(
            &door(),
            id,
            fs_vault::testing::spent(fs_vault::Verb::Rotate, id, &door(), None),
        )
        .await
        .unwrap();
    e.core.submit(&door(), id, secret(b"second")).await.unwrap();
    assert!(
        column(&e, id, "pending_wrapped").await.is_some(),
        "the pending value has its own wrapped key"
    );
    e.core.confirm(&door(), id).await.unwrap();
    let second = column(&e, id, "wrapped").await.expect("a wrapped key");
    assert_ne!(first, second, "a new write, a new key");
    assert!(
        column(&e, id, "pending_wrapped").await.is_none(),
        "nothing pending is left"
    );
    assert_eq!(material(&e, id).await, b"second");
}
