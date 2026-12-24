//! K1 of the vault: the new-password prompt of `change_way` is open OUTSIDE the core's turn, with the real `RotationWay` over a real file. What the
//! other verbs write while the person types is copied into the new pair; a lock during the prompt stops the change and leaves the old pair.
mod common;
#[path = "common/rotation_ways.rs"]
mod ways;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use fs_vault::open_record::open_record;
use fs_vault::rotation_way::RotationWay;
use fs_vault::store_v5::V5Entries;
use fs_vault::{
    Create, EntryRepository, NewPasswordRule, OpenError, Opened, Refusal, Spent, VaultCore,
    VaultError, Verb,
};
use fs_vault_envelope::Proof;
use ways::{Types, WAIT, Way, files, vault};

fn way() -> Arc<dyn fs_vault_envelope::Unsealer> {
    Arc::new(Way(Proof::Knowledge))
}

/// A core with the real changer whose new-password prompt takes `typing` (the person is slow).
fn core_of(opened: Opened, dir: &std::path::Path, typing: Duration) -> VaultCore {
    let ask = Types("brand-new-pw", typing, AtomicUsize::new(0));
    let changer = RotationWay::new(
        opened.rotation_source(),
        dir.join("vault.db"),
        (way(), way()),
        Arc::new(ask),
        NewPasswordRule::at_least(8),
        Duration::from_secs(10),
    );
    VaultCore::open(opened, common::me(), common::clock()).with_way_changer(Arc::new(changer))
}

async fn reopen(dir: &std::path::Path, word: &'static str) -> Result<Opened, OpenError> {
    open_record(
        &dir.join("vault.db"),
        &Way(Proof::Knowledge),
        &Types::new(word),
        1,
        Create::Never,
        WAIT,
    )
    .await
}

fn proof() -> Spent {
    Spent::for_tests(
        Verb::ChangeWay,
        None,
        common::door().name().unwrap().clone(),
    )
}

#[tokio::test]
async fn an_entry_made_while_the_prompt_is_open_is_in_the_new_pair() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_of(
        vault(dir.path()).await,
        dir.path(),
        Duration::from_millis(600),
    );
    let at = common::door();
    let (changed, made) = tokio::join!(core.change_way(&at, proof()), async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        // the prompt is open now: this write happens while the person types
        core.input(&at, common::new_entry(), common::secret(b"typed-meanwhile"))
            .await
            .unwrap()
    });
    changed.unwrap();
    drop(core);
    let again = reopen(dir.path(), "brand-new-pw").await.unwrap();
    let repo = V5Entries::new(again.store().clone(), again.seal().clone());
    assert_eq!(
        repo.value(made).await.unwrap().unwrap().expose_secret(),
        b"typed-meanwhile",
        "a write during the prompt is lost"
    );
}

#[tokio::test]
async fn a_lock_while_the_prompt_is_open_stops_the_change_and_the_old_pair_stays() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_of(
        vault(dir.path()).await,
        dir.path(),
        Duration::from_millis(600),
    );
    let at = common::door();
    let (changed, ()) = tokio::join!(core.change_way(&at, proof()), async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        core.lock(&at).await.unwrap();
    });
    assert!(
        matches!(changed, Err(VaultError::Refused(Refusal::Locked))),
        "{changed:?}"
    );
    assert!(!core.is_locked_out(), "a lock is not a lock-out");
    assert!(!dir.path().join("vault.db.new").exists());
    drop(core);
    assert!(matches!(
        reopen(dir.path(), "brand-new-pw").await,
        Err(OpenError::Unseal(_))
    ));
    drop(reopen(dir.path(), "old-password").await.unwrap());
    assert_eq!(
        files(dir.path())
            .iter()
            .filter(|(n, _)| n.contains(".new"))
            .count(),
        0
    );
}
