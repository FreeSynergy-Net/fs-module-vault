//! The create policy of the open: a file that is missing is made only where the caller allows it, decided under the start lock
//! (advisors 1 and 2, 21.12.2026: a check outside the open can be beaten by a program that removes the file in between).
//!
//! Pattern: Mutation test - rows against `open_within`; the file system and the key source say whether anything was made.

mod common;
use common::*;
use fs_vault::testing::{MemoryKeySource, TestUnsealer};
use fs_vault::{Create, OpenError, RootKeySource, StartLock, open_within};
use fs_vault_envelope::NoPerson;
use std::time::Duration;

#[tokio::test]
async fn never_with_no_file_makes_no_file_no_lock_and_no_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    let got = open_within(
        &path,
        &account(),
        &keys,
        &TestUnsealer,
        &NoPerson,
        1,
        Create::Never,
        Duration::from_secs(1),
    )
    .await;
    assert_eq!(got.err(), Some(OpenError::Missing));
    assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    assert!(keys.fetch(&account()).unwrap().is_none(), "no key was made");
}

#[tokio::test]
async fn may_makes_a_new_vault_and_never_opens_it_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let keys = MemoryKeySource::new();
    for create in [Create::May, Create::Never] {
        let got = open_within(
            &path,
            &account(),
            &keys,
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
    let keys = MemoryKeySource::new();
    let who = account();
    let lock = StartLock::acquire(&path, Duration::from_secs(5))
        .await
        .unwrap();
    let opening = open_within(
        &path,
        &who,
        &keys,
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
    assert!(keys.fetch(&account()).unwrap().is_none(), "no key was made");
}

/// A `match` WITHOUT a wildcard: a new `OpenError` variant does not compile until it has a row here (and so a code in the list).
fn row_of(e: &OpenError) -> usize {
    match e {
        OpenError::KeyMissing => 0,
        OpenError::KeyWrong => 1,
        OpenError::Plaintext => 2,
        OpenError::PlainValues => 3,
        OpenError::PlainIdentity => 4,
        OpenError::WayDiffers => 5,
        OpenError::Unseal(_) => 6,
        OpenError::Busy => 7,
        OpenError::Source(_) => 8,
        OpenError::Missing => 9,
        OpenError::Io(_) => 10,
        OpenError::Store(_) => 11,
        OpenError::KeyFileMissing => 12,
        OpenError::KeyFileOrphan => 13,
        OpenError::NeedsMigration => 14,
        OpenError::KeyFile(_) => 15,
        OpenError::PasswordChanged => 16,
        OpenError::ChangeNotDone => 17,
        OpenError::RotateInstead => 18,
    }
}

#[test]
fn every_open_code_is_in_the_one_list() {
    use fs_vault_envelope::UnsealRefusal;
    let all = [
        OpenError::KeyMissing,
        OpenError::KeyWrong,
        OpenError::Plaintext,
        OpenError::PlainValues,
        OpenError::PlainIdentity,
        OpenError::WayDiffers,
        OpenError::Unseal(UnsealRefusal::NoPerson),
        OpenError::Busy,
        OpenError::Source(fs_vault::SourceError::Unavailable("x".into())),
        OpenError::Missing,
        OpenError::Io("x".into()),
        OpenError::Store("x".into()),
        OpenError::KeyFileMissing,
        OpenError::KeyFileOrphan,
        OpenError::NeedsMigration,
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
