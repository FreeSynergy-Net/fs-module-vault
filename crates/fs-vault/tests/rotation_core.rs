//! H2 of the vault wave (a)+(b): the password change of a RUNNING core on a record vault (option A of Advisor 3 + 4): the verb locks the core out for
//! good, swaps the pair, and answers only after the last step; the swap aborts when the old file changed or a sidecar stands in the way.
mod common;
#[path = "common/rotation_ways.rs"]
mod ways;

use std::sync::Arc;
use std::time::Duration;

use fs_vault::open_record::open_record;
use fs_vault::rotation::prepare_change;
use fs_vault::rotation_way::{LockOutProof, RotationWay, SwapStop, commit_locked};
use fs_vault::store_v5::V5Entries;
use fs_vault::{
    Create, EntryRepository, NewPasswordRule, OpenError, Opened, Refusal, Spent, VaultCore,
    VaultError, Verb,
};
use fs_vault_envelope::Proof;
use ways::{Types, WAIT, Way, files, vault};

fn proof() -> Spent {
    Spent::for_tests(
        Verb::ChangeWay,
        None,
        common::door().name().unwrap().clone(),
    )
}

fn way() -> Arc<dyn fs_vault_envelope::Unsealer> {
    Arc::new(Way(Proof::Knowledge))
}

fn core_of(opened: Opened, dir: &std::path::Path) -> VaultCore {
    let changer = RotationWay::new(
        opened.rotation_source(),
        dir.join("vault.db"),
        (way(), way()),
        Arc::new(Types::new("brand-new-pw")),
        NewPasswordRule::at_least(8),
        Duration::from_secs(5),
    );
    VaultCore::open(opened, common::me(), common::clock())
        .with_pending_life(1)
        .with_way_changer(Arc::new(changer))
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

/// Every way into the old file passes the shut proxies (`core_shut.rs`): reads, writes, the audit sink, the proof line, the preview.
async fn shut_everywhere(core: &VaultCore, id: fs_kernel_types::SecretId) {
    let (d, r) = (common::door(), common::runner());
    let purpose = || fs_vault::Purpose::new("test.read").unwrap();
    let challenge = fs_vault::Challenge {
        id: fs_vault::ChallengeId::new(1),
        verb: Verb::Forget,
        entry: Some(id),
        kind: None,
        label: fs_vault::Label::new("Mail login").unwrap(),
        door: r.name().unwrap().clone(),
        asker: r.name().unwrap().clone(),
        connection: fs_vault::ConnectionId::new(7),
        asked_at: fs_vault::At::from_millis(1_000),
        within: Duration::from_secs(60),
    };
    assert!(core.list_mine(&d).await.is_err());
    assert!(core.list(&d, &common::me()).await.is_err());
    assert!(core.meta(&d, id).await.is_err());
    assert!(core.lease(&r, id, purpose()).await.is_err());
    assert!(core.preview(Verb::Forget, &d, id).await.is_err());
    assert!(
        core.show_once(
            &d,
            id,
            fs_vault::testing::spent(Verb::ShowOnce, id, &d, None)
        )
        .await
        .is_err()
    );
    assert!(
        core.disable(
            &d,
            id,
            fs_vault::testing::spent(Verb::Disable, id, &d, None)
        )
        .await
        .is_err()
    );
    assert!(core.confirm(&d, id).await.is_err());
    assert!(
        core.tell_proof(fs_vault::ProofKind::Passphrase, &challenge, true)
            .await
            .is_err()
    );
    assert!(core.lock(&d).await.is_err());
    assert!(core.expire_inputs().await.is_err());
}

#[tokio::test]
async fn the_verb_locks_the_core_out_swaps_the_pair_and_only_the_new_password_opens() {
    let dir = tempfile::tempdir().unwrap();
    let core = core_of(vault(dir.path()).await, dir.path());
    let id = core
        .input(
            &common::door(),
            common::new_entry(),
            common::secret(b"kept"),
        )
        .await
        .unwrap();
    // A typed secret that waits for its module and whose time is over: the sweep WOULD write (drop it, with its audit line) if it were let in.
    core.input_for(
        &common::plain_field(),
        common::new_entry(),
        common::secret(b"typed"),
        fs_vault::PendingTarget {
            door: common::runner().name().unwrap().clone(),
            command: "broadcast.start".to_owned(),
        },
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    core.change_way(&common::door(), proof()).await.unwrap();
    // The lock-out is for good: every verb, and the expiry sweep, answers locked and writes nothing.
    let late = core
        .input(
            &common::door(),
            common::new_entry(),
            common::secret(b"late"),
        )
        .await;
    assert!(matches!(late, Err(VaultError::Refused(Refusal::Locked))));
    assert!(core.expire_inputs().await.is_err());
    // M2: in the grace after the swap the old connection stands beside the NEW file: a verb, a lock and the sweep write NOTHING there.
    let db = dir.path().join("vault.db");
    let (bytes, names) = (std::fs::read(&db).unwrap(), files(dir.path()).len());
    shut_everywhere(&core, id).await;
    assert_eq!(
        std::fs::read(&db).unwrap(),
        bytes,
        "vault.db is byte-identical"
    );
    assert_eq!(files(dir.path()).len(), names, "no sidecar appeared");
    drop(core);
    for sidecar in ["vault.db-wal", "vault.db-shm"] {
        let p = dir.path().join(sidecar);
        assert!(
            !p.exists() || std::fs::metadata(&p).unwrap().len() == 0,
            "{sidecar}"
        );
    }
    assert!(matches!(
        reopen(dir.path(), "old-password").await,
        Err(OpenError::Unseal(_))
    ));
    let again = reopen(dir.path(), "brand-new-pw").await.unwrap();
    let repo = V5Entries::new(again.store().clone(), again.seal().clone());
    assert_eq!(
        repo.value(id).await.unwrap().unwrap().expose_secret(),
        b"kept"
    );
}

/// A prepared pair for the vault in `dir` (the `Opened` stays open, so the rows can write into it).
async fn prepared(opened: &Opened, dir: &std::path::Path) -> fs_vault::rotation::Prepared {
    prepare_change(
        opened,
        &dir.join("vault.db"),
        proof(),
        common::door().name().unwrap(),
        (way(), way()),
        Arc::new(Types::new("brand-new-pw")),
        NewPasswordRule::at_least(8),
        Duration::from_secs(5),
        1,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_write_before_the_lock_out_aborts_the_swap_and_the_old_pair_stays() {
    let dir = tempfile::tempdir().unwrap();
    let opened = vault(dir.path()).await;
    let made = prepared(&opened, dir.path()).await;
    let src = opened.rotation_source();
    let writer = VaultCore::new(
        Box::new(
            V5Entries::new(src.store().clone(), src.seal().clone())
                .with_mirror(opened.mirror().clone()),
        ),
        Box::new(
            fs_vault::audit_store::StoreAudit::new(src.store().clone(), src.seal().clone())
                .with_mirror(opened.mirror().clone()),
        ),
        common::me(),
        common::clock(),
    );
    writer
        .input(
            &common::door(),
            common::new_entry(),
            common::secret(b"racing"),
        )
        .await
        .unwrap();
    drop(writer);
    let r = commit_locked(
        &src,
        &dir.path().join("vault.db"),
        made,
        LockOutProof::for_tests(),
    )
    .await;
    assert_eq!(r, Err(SwapStop::NotChanged));
    assert!(!dir.path().join("vault.db.new").exists());
    drop((src, opened));
    drop(reopen(dir.path(), "old-password").await.unwrap());
}

#[tokio::test]
async fn a_sidecar_with_frames_stops_before_the_rename_and_the_old_password_still_opens() {
    let dir = tempfile::tempdir().unwrap();
    let opened = vault(dir.path()).await;
    let made = prepared(&opened, dir.path()).await;
    let src = opened.rotation_source();
    std::fs::write(dir.path().join("vault.db.new-wal"), "frames").unwrap();
    let before = files(dir.path()).len();
    let r = commit_locked(
        &src,
        &dir.path().join("vault.db"),
        made,
        LockOutProof::for_tests(),
    )
    .await;
    assert_eq!(r, Err(SwapStop::NotChanged));
    assert!(!dir.path().join("vault.db.new").exists());
    assert!(
        files(dir.path()).len() <= before + 1,
        "only a stale next may stay"
    );
    drop((src, opened));
    // The open with the old password cleans the stale next.
    drop(reopen(dir.path(), "old-password").await.unwrap());
    assert!(!dir.path().join("vault.key.next").exists());
}
