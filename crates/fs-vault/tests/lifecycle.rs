mod common;
use common::*;
use fs_vault::Verb;
use fs_vault::store_v5::V5Entries;
use fs_vault::testing::spent;
use fs_vault::{EntryRepository, EntryState, Purpose, Refusal, VaultError};

fn p(s: &str) -> Purpose {
    Purpose::new(s).unwrap()
}
fn refused(r: Result<impl std::fmt::Debug, VaultError>) -> Refusal {
    match r {
        Err(VaultError::Refused(x)) => x,
        other => panic!("expected a refusal, got {other:?}"),
    }
}
async fn read(e: &Env, id: fs_kernel_types::SecretId) -> Vec<u8> {
    let l = e.core.lease(&runner(), id, p("test.read")).await.unwrap();
    e.core.material(&l).await.unwrap().expose_secret().clone()
}

#[tokio::test]
async fn generate_value_rotate_submit_confirm_forget() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    agree(&e.core, id).await;
    let first = read(&e, id).await;
    assert_eq!(first.len(), 32);
    e.core
        .rotate(&door(), id, spent(Verb::Rotate, id, &door(), None))
        .await
        .unwrap();
    assert_eq!(
        refused(e.core.lease(&runner(), id, p("test.read")).await),
        Refusal::NotAllowed
    );
    assert_eq!(
        refused(e.core.confirm(&door(), id).await),
        Refusal::NothingSubmitted
    );
    e.core
        .submit(&door(), id, secret(b"second-value"))
        .await
        .unwrap();
    e.core.confirm(&door(), id).await.unwrap();
    assert_eq!(read(&e, id).await, b"second-value");
    assert_ne!(first, b"second-value");
    let m = e.core.meta(&door(), id).await.unwrap();
    assert_eq!(m.state, EntryState::Active);
    assert!(m.rotated.is_some());
    e.core
        .forget(&door(), id, spent(Verb::Forget, id, &door(), None))
        .await
        .unwrap();
    assert_eq!(
        refused(e.core.lease(&runner(), id, p("test.read")).await),
        Refusal::NotAllowed,
        "a forgotten entry is hidden from the door"
    );
    assert_eq!(
        e.core.meta(&door(), id).await.unwrap().state,
        EntryState::Forgotten
    );
    e.core
        .forget(&door(), id, spent(Verb::Forget, id, &door(), None))
        .await
        .unwrap();
}

#[tokio::test]
async fn cancel_rotate_wipes_the_new_value_and_keeps_the_old() {
    let e = env().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"old-value"))
        .await
        .unwrap();
    agree(&e.core, id).await;
    e.core
        .rotate(&door(), id, spent(Verb::Rotate, id, &door(), None))
        .await
        .unwrap();
    e.core
        .submit(&door(), id, secret(b"new-value"))
        .await
        .unwrap();
    let repo = V5Entries::new(e.store.clone(), e.seal.clone());
    assert!(repo.has_pending(id).await.unwrap());
    e.core.cancel_rotate(&door(), id).await.unwrap();
    assert!(!repo.has_pending(id).await.unwrap());
    assert_eq!(read(&e, id).await, b"old-value");
    assert_eq!(
        refused(e.core.confirm(&door(), id).await),
        Refusal::NotRotating
    );
}

#[tokio::test]
async fn wipe_leaves_neither_value_nor_pending() {
    let e = env().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"v1"))
        .await
        .unwrap();
    agree(&e.core, id).await;
    e.core
        .rotate(&door(), id, spent(Verb::Rotate, id, &door(), None))
        .await
        .unwrap();
    e.core.submit(&door(), id, secret(b"v2")).await.unwrap();
    e.core
        .forget(&door(), id, spent(Verb::Forget, id, &door(), None))
        .await
        .unwrap();
    let repo = V5Entries::new(e.store.clone(), e.seal.clone());
    assert!(repo.value(id).await.unwrap().is_none());
    assert!(!repo.has_pending(id).await.unwrap());
    let tomb = repo.meta(id).await.unwrap().unwrap();
    assert_eq!(tomb.state, EntryState::Forgotten);
    // K-19: the tombstone is the id and the state only; the label, the kind word, the doors and the rotation mark are gone.
    assert_ne!(tomb.label.as_str(), "test key");
    assert_ne!(tomb.kind.as_str(), "api-key");
    assert_eq!(tomb.label.as_str(), fs_vault::store_erase::TOMBSTONE_WORD);
    assert_eq!(tomb.kind.as_str(), fs_vault::store_erase::TOMBSTONE_WORD);
    assert_eq!(tomb.allowed, Vec::new());
    assert!(tomb.rotated.is_none());
    assert!(!tomb.shown);
}

#[tokio::test]
async fn disable_between_lease_and_material_gives_nothing() {
    let e = env().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"v"))
        .await
        .unwrap();
    agree(&e.core, id).await;
    let l = e.core.lease(&runner(), id, p("test.read")).await.unwrap();
    e.core
        .disable(&door(), id, spent(Verb::Disable, id, &door(), None))
        .await
        .unwrap();
    assert_eq!(
        refused(e.core.material(&l).await),
        Refusal::NotAllowed,
        "a disabled entry is hidden from the door"
    );
    e.core
        .enable(&door(), id, spent(Verb::Enable, id, &door(), None))
        .await
        .unwrap();
    assert!(e.core.material(&l).await.is_ok());
}

#[tokio::test]
async fn who_may_what() {
    let e = env().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"v"))
        .await
        .unwrap();
    agree(&e.core, id).await;
    assert_eq!(
        refused(e.core.lease(&stranger(), id, p("x")).await),
        Refusal::NotYet
    );
    assert_eq!(
        refused(
            e.core
                .disable(&runner(), id, spent(Verb::Disable, id, &runner(), None))
                .await
        ),
        Refusal::NotAllowed
    );
    assert_eq!(
        refused(e.core.generate(&runner(), new_entry()).await),
        Refusal::NotAllowed
    );
    assert_eq!(
        refused(e.core.list(&door(), &other()).await),
        Refusal::NotOwner
    );
    assert_eq!(e.core.list(&door(), &me()).await.unwrap().len(), 1);
    let unknown = fs_kernel_types::SecretId::new(fs_kernel_types::ObjectId([9; 16]));
    assert_eq!(
        refused(e.core.meta(&door(), unknown).await),
        Refusal::NotFound
    );
}

#[tokio::test]
async fn lock_refuses_everything_after() {
    let e = env().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"v"))
        .await
        .unwrap();
    agree(&e.core, id).await;
    e.core.lock(&fs_vault::no_door()).await.unwrap();
    assert_eq!(
        refused(e.core.lease(&runner(), id, p("x")).await),
        Refusal::Locked
    );
    assert_eq!(refused(e.core.list(&door(), &me()).await), Refusal::Locked);
}
