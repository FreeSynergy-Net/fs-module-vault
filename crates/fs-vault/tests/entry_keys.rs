//! K-09, step (b): every value has its own key, wrapped to the vault identity (R1, R3, R4, R7 of NOTE-vault-entry-keys).
//! R1 (two entries, two wrapped keys; a transplant is refused) is in `sealed_values.rs`; here: a rotate makes a new key (R3), and a value made
//! before the entry keys is sealed again under its own key by the pass after the unseal (R4, R7).
mod common;

use common::*;
use fs_kernel_types::SecretId;
use fs_objects::v5::codec::{get_text, id_value, text};
use fs_vault::Purpose;
use fs_vault::store_v5::V5Entries;
use fs_vault::testing::TestUnsealer;
use fs_vault_envelope::{
    AgeEnvelope, Binding, EntryVersion, NoPerson, SealedIdentity, Unsealer, ValueEnvelope,
};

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

async fn exec(e: &Env, sql: &str, params: Vec<turso::Value>) {
    let c = e.store.begin().await.unwrap();
    let r = c.exec(sql, params).await.map(|_| ());
    c.finish(r).await.unwrap();
}

fn hex_of(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn unhex(t: &str) -> Vec<u8> {
    (0..t.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&t[i..i + 2], 16).unwrap())
        .collect()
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

#[tokio::test]
async fn a_value_made_before_the_entry_keys_is_sealed_again_under_its_own_key() {
    let e = env().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"legacy-value"))
        .await
        .unwrap();
    agree(&e.core, id).await;
    // Make the row what an old file holds: sealed to the vault identity itself, no wrapped key.
    let rows = {
        let c = e.store.read().await;
        c.query("SELECT sealed FROM vault_identity", Vec::new())
            .await
            .unwrap()
    };
    let stored = unhex(&get_text(&rows[0], 0).unwrap());
    let identity = TestUnsealer
        .unseal(&SealedIdentity::from_bytes(stored), &NoPerson)
        .unwrap();
    let legacy = AgeEnvelope
        .seal(
            Binding::new(id, EntryVersion::new(1)),
            &secret(b"legacy-value"),
            &[identity.to_recipient()],
        )
        .unwrap();
    let hex = hex_of(legacy.as_bytes());
    exec(
        &e,
        "UPDATE vault_value SET sealed = ?, wrapped = NULL WHERE entry = ?",
        vec![text(&hex), id_value(id.object_id())],
    )
    .await;
    assert!(column(&e, id, "wrapped").await.is_none());
    // The reader keeps no second format: a row without its wrapped key is refused until the pass has run (it runs at every open).
    let l = e
        .core
        .lease(&runner(), id, Purpose::new("test.read").unwrap())
        .await
        .unwrap();
    assert!(
        e.core.material(&l).await.is_err(),
        "a legacy row is not read"
    );
    // R7: the pass seals it again; no legacy row is left; the value is the same; a second pass has nothing to do.
    let entries = V5Entries::new(e.store.clone(), e.seal.clone());
    assert_eq!(entries.reseal_legacy().await.unwrap(), 1);
    assert!(
        column(&e, id, "wrapped").await.is_some(),
        "the row has its own key now"
    );
    assert_ne!(
        column(&e, id, "sealed").await.unwrap(),
        hex,
        "the sealed value is new"
    );
    // The point of K-09: the vault identity ALONE no longer opens the value; only the wrapped key does.
    let sealed_now =
        fs_vault_envelope::Sealed::from_bytes(unhex(&column(&e, id, "sealed").await.unwrap()));
    assert!(
        AgeEnvelope
            .open(
                Binding::new(id, EntryVersion::new(1)),
                &sealed_now,
                &identity
            )
            .is_err(),
        "the root identity alone opens nothing of an entry with its own key"
    );
    assert_eq!(entries.reseal_legacy().await.unwrap(), 0);
    assert_eq!(material(&e, id).await, b"legacy-value");
}
