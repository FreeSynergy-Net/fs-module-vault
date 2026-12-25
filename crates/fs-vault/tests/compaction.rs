//! W4 of the vault wave (a)+(b): compaction by copy: every row arrives in a fresh file, the entry keys are wrapped to the NEW identity (R5), the old
//! identity opens nothing of the new file, counts are equal, a legacy row or a non-empty target is refused.
mod common;

use std::sync::Arc;

use common::*;
use fs_objects::v5::Store;
use fs_vault::EntryRepository;
use fs_vault::compaction::copy_into;
use fs_vault::db_binding;
use fs_vault::store_v5::V5Entries;
use fs_vault::testing::{RecordingAudit, TestUnsealer, new_seal, spent};
use fs_vault::{EntryState, ValueSeal, VaultCore, Verb};
use fs_vault_envelope::{DbBinding, NoPerson};

struct World {
    _dir: tempfile::TempDir,
    old: Arc<Store>,
    old_seal: Arc<ValueSeal>,
    new: Arc<Store>,
    ids: (fs_kernel_types::SecretId, fs_kernel_types::SecretId),
    /// The binding the old file carries (generation 0); the copy names generation 1.
    next: DbBinding,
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
    let old_seal = Arc::new(new_seal(&TestUnsealer, &NoPerson).unwrap().0);
    let first = DbBinding::fresh().unwrap();
    db_binding::write(&old, first).await.unwrap();
    fs_vault::testing::counter_row(&old, &old_seal).await;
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
        next: first.rotated().unwrap(),
    }
}

async fn copied(w: &World) -> Arc<ValueSeal> {
    let (new_seal, _sealed) = new_seal(&TestUnsealer, &NoPerson).unwrap();
    copy_into(&w.old, &w.old_seal, &w.new, &new_seal, w.next)
        .await
        .unwrap();
    Arc::new(new_seal)
}

#[tokio::test]
async fn the_copy_moves_every_row_and_the_keys_to_the_new_identity() {
    let w = world().await;
    // The new file opens with the NEW seal only: it carries no identity row at all (the record keeps it).
    let reopened = copied(&w).await;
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
    let (new_seal, _) = new_seal(&TestUnsealer, &NoPerson).unwrap();
    copy_into(&w.old, &w.old_seal, &w.new, &new_seal, w.next)
        .await
        .unwrap();
    let again = copy_into(&w.old, &w.old_seal, &w.new, &new_seal, w.next).await;
    assert!(again.is_err(), "a used target must be refused");
    let repo = V5Entries::new(w.old.clone(), w.old_seal.clone());
    assert_eq!(
        repo.value(w.ids.0).await.unwrap().unwrap().expose_secret(),
        b"kept-value"
    );
}

#[tokio::test]
async fn the_new_file_carries_the_binding_of_the_next_generation_and_no_identity() {
    let w = world().await;
    copied(&w).await;
    let stored = db_binding::read(&w.new).await.unwrap().expect("binding");
    assert_eq!(stored, db_binding::StoredBinding::of(w.next));
    assert_eq!(stored.generation, 1);
}

#[tokio::test]
async fn only_the_next_generation_of_the_same_db_is_accepted() {
    let w = world().await;
    let (seal, _) = new_seal(&TestUnsealer, &NoPerson).unwrap();
    let same = w.next.rotated().unwrap(); // two ahead
    let other = DbBinding::fresh().unwrap().rotated().unwrap(); // another db
    for bad in [same, other] {
        let r = copy_into(&w.old, &w.old_seal, &w.new, &seal, bad).await;
        assert!(r.is_err());
        assert!(db_binding::read(&w.new).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn a_row_that_does_not_verify_is_never_copied_and_the_old_file_stays() {
    use fs_objects::v5::codec::id_value;
    let w = world().await;
    let c = w.old.begin().await.unwrap();
    let r = c
        .exec(
            "UPDATE vault_entry SET label = 'tampered' WHERE id = ?",
            vec![id_value(w.ids.0.object_id())],
        )
        .await
        .map(|_| ());
    c.finish(r).await.unwrap();
    let (new_seal, _) = new_seal(&TestUnsealer, &NoPerson).unwrap();
    let r = copy_into(&w.old, &w.old_seal, &w.new, &new_seal, w.next).await;
    assert!(r.is_err(), "a tampered row must stop the rotation");
    assert!(
        db_binding::read(&w.new).await.unwrap().is_none(),
        "nothing was written to the new file"
    );
    let old = db_binding::read(&w.old).await.unwrap().unwrap();
    assert_eq!(old.generation, 0, "the old pair stays as it was");
}

#[tokio::test]
async fn a_child_row_without_its_entry_stops_the_rotation() {
    let w = world().await;
    let c = w.old.begin().await.unwrap();
    let r = c
        .exec("PRAGMA foreign_keys = OFF", Vec::new())
        .await
        .and(
            c.exec(
                "INSERT INTO vault_allowed (entry, door, mac) VALUES ('0190aaaa-0000-7000-8000-0000000000bb', 'runner:x', '00')",
                Vec::new(),
            )
            .await,
        )
        .map(|_| ());
    c.finish(r).await.unwrap();
    let (new_seal, _) = new_seal(&TestUnsealer, &NoPerson).unwrap();
    let r = copy_into(&w.old, &w.old_seal, &w.new, &new_seal, w.next).await;
    assert!(r.is_err(), "an orphan child must stop the rotation");
    assert!(db_binding::read(&w.new).await.unwrap().is_none());
}
