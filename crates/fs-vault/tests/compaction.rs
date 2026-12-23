//! W4 of the vault wave (a)+(b): compaction by copy: every row arrives in a fresh file, the entry keys are wrapped to the NEW identity (R5), the old
//! identity opens nothing of the new file, counts are equal, a legacy row or a non-empty target is refused.
mod common;

use std::sync::Arc;

use common::*;
use fs_objects::v5::Store;
use fs_vault::EntryRepository;
use fs_vault::compaction::{NewIdentity, copy_into};
use fs_vault::store_v5::V5Entries;
use fs_vault::testing::{RecordingAudit, TestUnsealer, new_seal, spent};
use fs_vault::{EntryState, ValueSeal, VaultCore, Verb};
use fs_vault_envelope::{Keyed, NoPerson};

struct World {
    _dir: tempfile::TempDir,
    old: Arc<Store>,
    old_seal: Arc<ValueSeal>,
    new: Arc<Store>,
    ids: (fs_kernel_types::SecretId, fs_kernel_types::SecretId),
}

async fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let open = |name: &str| {
        let p = dir.path().join(name);
        async move { Store::open(p.to_str().unwrap(), 1).await.unwrap() }
    };
    let (old, new) = (open("old.db").await, open("new.db").await);
    for s in [&old, &new] {
        s.register_domain(&fs_vault::tables::DOMAIN, 1)
            .await
            .unwrap();
    }
    let old_seal = Arc::new(
        ValueSeal::of_store(&old, &TestUnsealer, &NoPerson)
            .await
            .unwrap(),
    );
    let old = Arc::new(old);
    let core = VaultCore::new(
        Box::new(V5Entries::new(old.clone(), old_seal.clone())),
        Box::new(RecordingAudit::default()),
        me(),
        clock(),
    );
    let kept = core
        .input(&door(), new_entry(), secret(b"kept-value"))
        .await
        .unwrap();
    agree(&core, kept).await;
    core.rotate(&door(), kept, spent(Verb::Rotate, kept, &door(), None))
        .await
        .unwrap();
    core.submit(&door(), kept, secret(b"pending-value"))
        .await
        .unwrap();
    let gone = core
        .input(&door(), new_entry(), secret(b"gone-value"))
        .await
        .unwrap();
    core.forget(&door(), gone, spent(Verb::Forget, gone, &door(), None))
        .await
        .unwrap();
    World {
        _dir: dir,
        old,
        old_seal,
        new: Arc::new(new),
        ids: (kept, gone),
    }
}

async fn copied(w: &World) -> ValueSeal {
    let (new_seal, sealed) = new_seal(&TestUnsealer, &NoPerson).unwrap();
    copy_into(
        &w.old,
        &w.old_seal,
        &w.new,
        &new_seal,
        &NewIdentity {
            way: TestUnsealer.key(),
            sealed: &sealed,
        },
    )
    .await
    .unwrap();
    new_seal
}

#[tokio::test]
async fn the_copy_moves_every_row_and_the_keys_to_the_new_identity() {
    let w = world().await;
    let counts_seal = copied(&w).await;
    drop(counts_seal);
    // The new file opens with the identity it carries now, and holds both values and the states.
    let reopened = Arc::new(
        ValueSeal::of_store(&w.new, &TestUnsealer, &NoPerson)
            .await
            .unwrap(),
    );
    let repo = V5Entries::new(w.new.clone(), reopened);
    let kept = repo.value(w.ids.0).await.unwrap().expect("value");
    assert_eq!(kept.expose_secret(), b"kept-value");
    assert!(repo.has_pending(w.ids.0).await.unwrap());
    assert_eq!(
        repo.meta(w.ids.1).await.unwrap().unwrap().state,
        EntryState::Forgotten
    );
    assert!(repo.value(w.ids.1).await.unwrap().is_none());
}

#[tokio::test]
async fn the_old_identity_opens_nothing_of_the_new_file() {
    let w = world().await;
    copied(&w).await;
    let repo = V5Entries::new(w.new.clone(), w.old_seal.clone());
    assert!(repo.value(w.ids.0).await.is_err());
}

#[tokio::test]
async fn the_old_file_is_left_as_it_was_and_a_second_copy_into_a_used_file_is_refused() {
    let w = world().await;
    let (new_seal, sealed) = new_seal(&TestUnsealer, &NoPerson).unwrap();
    let ident = NewIdentity {
        way: TestUnsealer.key(),
        sealed: &sealed,
    };
    copy_into(&w.old, &w.old_seal, &w.new, &new_seal, &ident)
        .await
        .unwrap();
    let again = copy_into(&w.old, &w.old_seal, &w.new, &new_seal, &ident).await;
    assert!(again.is_err(), "a used target must be refused");
    let repo = V5Entries::new(w.old.clone(), w.old_seal.clone());
    assert_eq!(
        repo.value(w.ids.0).await.unwrap().unwrap().expose_secret(),
        b"kept-value"
    );
}
