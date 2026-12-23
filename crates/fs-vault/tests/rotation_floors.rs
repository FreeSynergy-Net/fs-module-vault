//! H3a package 2 (M1 of the row on 6184e243): every floor of the old password change, K1 (a missing db is no cut rotation), K3 (one question).
mod common;
#[path = "common/rotation_ways.rs"]
mod ways;

use std::path::Path;
use std::sync::{Arc, atomic::Ordering};
use std::time::Duration;

use fs_vault::key_file::KeyFolder;
use fs_vault::key_swap::{install_db, write_next};
use fs_vault::open_record::open_record;
use fs_vault::rotation::{prepare_change, prepare_unchecked};
use fs_vault::{ChangeRefusal, Create, NewPasswordRule, OpenError, Opened, Verb};
use fs_vault_envelope::{NoPerson, Proof};
use ways::{Types, WAIT, Way, files, vault};

fn door() -> fs_vault::AccessName {
    fs_vault::consent_name("runner:rows").unwrap()
}

async fn change(
    dir: &Path,
    opened: &Opened,
    verb: Verb,
    new_way: Proof,
    typed: Types,
    limit: Duration,
) -> Result<fs_vault::rotation::Prepared, ChangeRefusal> {
    let entry = (verb != Verb::ChangeWay)
        .then(|| fs_kernel_types::SecretId::new(fs_kernel_types::ObjectId([0; 16])));
    let proof = fs_vault::Spent::for_tests(verb, entry, door());
    prepare_change(
        opened,
        &dir.join("vault.db"),
        proof,
        &door(),
        (Arc::new(Way(Proof::Knowledge)), Arc::new(Way(new_way))),
        Arc::new(typed),
        NewPasswordRule::at_least(8),
        limit,
        1,
    )
    .await
}

#[tokio::test]
async fn every_floor_refuses_without_a_file_and_the_checked_change_makes_the_pair() {
    let dir = tempfile::tempdir().unwrap();
    let opened = vault(dir.path()).await;
    let before = files(dir.path());
    let ok = Duration::from_secs(5);
    let k = Proof::Knowledge;
    let cases: Vec<(&str, Result<_, ChangeRefusal>)> = vec![
        (
            "wrong verb",
            change(
                dir.path(),
                &opened,
                Verb::Forget,
                k,
                Types::new("brand-new-pw"),
                ok,
            )
            .await,
        ),
        (
            "new way proves nothing",
            change(
                dir.path(),
                &opened,
                Verb::ChangeWay,
                Proof::Nothing,
                Types::new("brand-new-pw"),
                ok,
            )
            .await,
        ),
        (
            "too short",
            change(
                dir.path(),
                &opened,
                Verb::ChangeWay,
                k,
                Types::new("short"),
                ok,
            )
            .await,
        ),
        (
            "same as old",
            change(
                dir.path(),
                &opened,
                Verb::ChangeWay,
                k,
                Types::new("old-password"),
                ok,
            )
            .await,
        ),
        (
            "nobody",
            change(dir.path(), &opened, Verb::ChangeWay, k, Types::new(""), ok).await,
        ),
        ("too slow", {
            let mut t = Types::new("brand-new-pw");
            t.1 = Duration::from_millis(400);
            change(
                dir.path(),
                &opened,
                Verb::ChangeWay,
                k,
                t,
                Duration::from_millis(50),
            )
            .await
        }),
    ];
    let want = [
        ChangeRefusal::NoProof,
        ChangeRefusal::NotChangeable,
        ChangeRefusal::TooShort,
        ChangeRefusal::SameAsOld,
        ChangeRefusal::NoNewPassword,
        ChangeRefusal::TimedOut,
    ];
    for ((name, got), want) in cases.into_iter().zip(want) {
        assert_eq!(got.err(), Some(want), "{name}");
    }
    assert_eq!(files(dir.path()), before, "a refusal writes nothing");
    let made = change(
        dir.path(),
        &opened,
        Verb::ChangeWay,
        k,
        Types::new("brand-new-pw"),
        ok,
    )
    .await
    .unwrap();
    assert!(made.new_db().exists());
}

/// A rotation cut after step `steps` (1 = next written, 2 = + db installed), made with the typed words.
async fn cut(dir: &Path, steps: u8) {
    let opened = vault(dir).await;
    let prepared = prepare_unchecked(
        &opened,
        &dir.join("vault.db"),
        &Way(Proof::Knowledge),
        &Types::new("new-password"),
        1,
    )
    .await
    .unwrap();
    drop(opened);
    let folder = KeyFolder::new(dir);
    write_next(&folder, prepared.next()).unwrap();
    if steps >= 2 {
        install_db(dir, prepared.new_db()).unwrap();
    }
}

#[tokio::test]
async fn the_person_is_asked_once_per_open_even_with_two_records() {
    let dir = tempfile::tempdir().unwrap();
    cut(dir.path(), 1).await;
    let typed = Types::new("new-password");
    let r = open_record(
        &dir.path().join("vault.db"),
        &Way(Proof::Knowledge),
        &typed,
        1,
        Create::Never,
        WAIT,
    )
    .await;
    assert!(matches!(r, Err(OpenError::ChangeNotDone)));
    assert_eq!(
        typed.2.load(Ordering::SeqCst),
        1,
        "asked once for two records"
    );
    let r = open_record(
        &dir.path().join("vault.db"),
        &Way(Proof::Knowledge),
        &NoPerson,
        1,
        Create::Never,
        WAIT,
    )
    .await;
    assert!(matches!(r, Err(OpenError::Unseal(_))));
}

#[tokio::test]
async fn a_missing_db_is_not_told_as_a_cut_rotation() {
    let dir = tempfile::tempdir().unwrap();
    cut(dir.path(), 2).await;
    std::fs::remove_file(dir.path().join("vault.db")).unwrap();
    let r = open_record(
        &dir.path().join("vault.db"),
        &Way(Proof::Knowledge),
        &Types::new("old-password"),
        1,
        Create::Never,
        WAIT,
    )
    .await;
    assert!(
        !matches!(
            r,
            Err(OpenError::PasswordChanged | OpenError::ChangeNotDone)
        ),
        "{:?}",
        r.as_ref().err().map(OpenError::code)
    );
}
