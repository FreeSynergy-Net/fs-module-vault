//! H3a package 2 (M2, K5, K6 of the row on c236064a): a write between `prepare` and `commit` is refused (nothing lost), a pair of another vault is
//! refused, and an old way that is not the record's way is refused.
mod common;
#[path = "common/rotation_ways.rs"]
mod ways;

use std::sync::Arc;
use std::time::Duration;

use fs_vault::EntryRepository;
use fs_vault::open_record::open_record;
use fs_vault::rotation::prepare_change;
use fs_vault::store_v5::V5Entries;
use fs_vault::{ChangeRefusal, Create, NewPasswordRule, OpenError, Opened, Verb};
use fs_vault_envelope::Proof;
use ways::{Types, WAIT, Way, vault};

fn door() -> fs_vault::AccessName {
    fs_vault::consent_name("runner:rows").unwrap()
}

async fn change(opened: &Opened, dir: &std::path::Path) -> fs_vault::rotation::Prepared {
    prepare_change(
        opened,
        &dir.join("vault.db"),
        fs_vault::Spent::for_tests(Verb::ChangeWay, None, door()),
        &door(),
        (
            Arc::new(Way(Proof::Knowledge)),
            Arc::new(Way(Proof::Knowledge)),
        ),
        Arc::new(Types::new("brand-new-pw")),
        NewPasswordRule::at_least(8),
        Duration::from_secs(5),
        1,
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_write_between_prepare_and_commit_is_refused_and_nothing_is_lost() {
    let dir = tempfile::tempdir().unwrap();
    let opened = vault(dir.path()).await;
    let db = dir.path().join("vault.db");
    let k = Proof::Knowledge;
    let made = change(&opened, dir.path()).await;
    // R1/M2: an entry is written through the SAME open after the copy was made; the core is gone before the swap (no live clone).
    let core = fs_vault::VaultCore::new(
        Box::new(V5Entries::new(
            opened.store().clone(),
            opened.seal().clone(),
        )),
        Box::new(fs_vault::testing::RecordingAudit::default()),
        common::me(),
        common::clock(),
    );
    let id = core
        .input(
            &common::door(),
            common::new_entry(),
            common::secret(b"late"),
        )
        .await
        .unwrap();
    drop(core);
    let r = fs_vault::rotation::commit(opened, &db, made).await;
    assert!(
        matches!(r, Err(OpenError::Store(_))),
        "{:?}",
        r.err().map(|e| e.code())
    );
    assert!(!dir.path().join("vault.db.new").exists());
    let again = open_record(
        &db,
        &Way(k),
        &Types::new("old-password"),
        1,
        Create::Never,
        WAIT,
    )
    .await
    .unwrap();
    let repo = V5Entries::new(again.store().clone(), again.seal().clone());
    assert_eq!(
        repo.value(id).await.unwrap().unwrap().expose_secret(),
        b"late"
    );
}

#[tokio::test]
async fn a_prepared_pair_of_another_vault_and_a_foreign_old_way_are_refused() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (va, vb) = (vault(a.path()).await, vault(b.path()).await);
    let ok = Duration::from_secs(5);
    let made = change(&va, a.path()).await;
    // K6: the pair made from vault A does not swap into vault B.
    let r = fs_vault::rotation::commit(vb, &b.path().join("vault.db"), made).await;
    assert!(matches!(r, Err(OpenError::Store(_))));
    // K5: an old way whose word is not the record's.
    let r = prepare_change(
        &va,
        &a.path().join("vault.db"),
        fs_vault::Spent::for_tests(Verb::ChangeWay, None, door()),
        &door(),
        (Arc::new(ways::OtherWay), Arc::new(Way(Proof::Knowledge))),
        Arc::new(Types::new("brand-new-pw")),
        NewPasswordRule::at_least(8),
        ok,
        1,
    )
    .await;
    assert_eq!(r.err(), Some(ChangeRefusal::NotChangeable));
}

/// K7 (TAG condition of Advisor3 + Advisor4): an UPDATE-only verb (`rotate` starts a rotation: no new row in any copied table but its audit line, an update of the entry state) between prepare and commit, on a core over the REAL audit store, is refused.
#[tokio::test]
async fn an_update_only_verb_between_prepare_and_commit_is_refused_on_the_real_audit_store() {
    use fs_vault::{VaultCore, testing::spent};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.db");
    let opened = vault(dir.path()).await;
    let core_over = |o: &Opened| {
        VaultCore::new(
            Box::new(
                V5Entries::new(o.store().clone(), o.seal().clone()).with_mirror(o.mirror().clone()),
            ),
            Box::new(
                fs_vault::audit_store::StoreAudit::new(o.store().clone(), o.seal().clone())
                    .with_mirror(o.mirror().clone()),
            ),
            common::me(),
            common::clock(),
        )
    };
    let core = core_over(&opened);
    let id = core
        .input(&common::door(), common::new_entry(), common::secret(b"one"))
        .await
        .unwrap();
    common::agree(&core, id).await;
    drop(core);
    let made = change(&opened, dir.path()).await;
    let core = core_over(&opened);
    core.rotate(
        &common::door(),
        id,
        spent(Verb::Rotate, id, &common::door(), None),
    )
    .await
    .unwrap();
    drop(core);
    let r = fs_vault::rotation::commit(opened, &db, made).await;
    assert!(matches!(r, Err(OpenError::Store(_))));
    assert!(!dir.path().join("vault.db.new").exists());
    let again = open_record(
        &db,
        &Way(Proof::Knowledge),
        &Types::new("old-password"),
        1,
        Create::Never,
        WAIT,
    )
    .await
    .unwrap();
    let repo = V5Entries::new(again.store().clone(), again.seal().clone());
    assert_eq!(
        repo.value(id).await.unwrap().unwrap().expose_secret(),
        b"one"
    );
}
