//! The create policy of the open: a file that is missing is made only where the caller allows it, decided under the start lock
//! (advisors 1 and 2, 21.12.2026: a check outside the open can be beaten by a program that removes the file in between). And the one list of codes.
//!
//! Pattern: Mutation test - rows against `open_record`; the file system says whether anything was made.

mod common;
use fs_vault::open_record::open_record;
use fs_vault::testing::TestUnsealer;
use fs_vault::{Create, OpenError, StartLock};
use fs_vault_envelope::NoPerson;
use std::time::Duration;

#[tokio::test]
async fn never_with_no_file_makes_no_file_and_no_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let got = open_record(
        &path,
        &TestUnsealer,
        &NoPerson,
        1,
        Create::Never,
        Duration::from_secs(1),
    )
    .await;
    assert_eq!(got.err(), Some(OpenError::Missing));
    assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
}

#[tokio::test]
async fn may_makes_a_new_vault_and_never_opens_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    for create in [Create::May, Create::Never] {
        let got = open_record(
            &path,
            &TestUnsealer,
            &NoPerson,
            1,
            create,
            Duration::from_secs(5),
        )
        .await;
        assert!(got.is_ok(), "{create:?}: {:?}", got.err());
    }
}

#[tokio::test]
async fn a_file_removed_while_the_open_waits_for_the_lock_is_refused_under_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    std::fs::write(&path, b"x").unwrap(); // the first look sees a file
    let lock = StartLock::acquire(&path, Duration::from_secs(5))
        .await
        .unwrap();
    let opening = open_record(
        &path,
        &TestUnsealer,
        &NoPerson,
        1,
        Create::Never,
        Duration::from_secs(10),
    );
    let remover = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        std::fs::remove_file(&path).unwrap(); // a program of the same user removes the file after the first look
        drop(lock);
    };
    let (got, ()) = tokio::join!(opening, remover);
    assert_eq!(got.err(), Some(OpenError::Missing));
    assert!(!path.exists(), "nothing was made at the place");
}

/// A `match` WITHOUT a wildcard: a new `OpenError` variant does not compile until it has a row here (and so a code in the list).
fn row_of(e: &OpenError) -> usize {
    match e {
        OpenError::KeyWrong => 0,
        OpenError::WayDiffers => 1,
        OpenError::Unseal(_) => 2,
        OpenError::Busy => 3,
        OpenError::Source(_) => 4,
        OpenError::Missing => 5,
        OpenError::Io(_) => 6,
        OpenError::Store(_) => 7,
        OpenError::KeyFileMissing => 8,
        OpenError::KeyFileOrphan => 9,
        OpenError::KeyFile(_) => 10,
        OpenError::PasswordChanged => 11,
        OpenError::ChangeNotDone => 12,
        OpenError::RotateInstead => 13,
    }
}

#[test]
fn every_open_code_is_in_the_one_list() {
    use fs_vault_envelope::UnsealRefusal;
    let all = [
        OpenError::KeyWrong,
        OpenError::WayDiffers,
        OpenError::Unseal(UnsealRefusal::NoPerson),
        OpenError::Busy,
        OpenError::Source(fs_vault::SourceError::Unavailable("x".into())),
        OpenError::Missing,
        OpenError::Io("x".into()),
        OpenError::Store("x".into()),
        OpenError::KeyFileMissing,
        OpenError::KeyFileOrphan,
        OpenError::KeyFile(fs_vault::key_file::KeyFileError::Shape),
        OpenError::PasswordChanged,
        OpenError::ChangeNotDone,
        OpenError::RotateInstead,
    ];
    for e in &all {
        assert!(OpenError::CODES.contains(&e.code()), "{}", e.code());
    }
    assert_eq!(OpenError::CODES.len(), all.len());
    // one row each: the hand-made list above has every variant exactly once
    let mut rows: Vec<usize> = all.iter().map(row_of).collect();
    rows.sort_unstable();
    assert_eq!(rows, (0..all.len()).collect::<Vec<_>>());
}
