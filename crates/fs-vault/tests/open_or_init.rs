mod common;
use common::*;
use fs_vault::testing::MemoryKeySource;
use fs_vault::testing::TestUnsealer;
use fs_vault::{EntryRepository as _, OpenError, RootKey, RootKeySource, open_or_init};
use fs_vault_envelope::NoPerson;

fn key_bytes(src: &MemoryKeySource) -> Vec<u8> {
    src.fetch(&account()).unwrap().unwrap().expose().to_vec()
}

#[tokio::test]
async fn no_file_no_key_creates_both() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("vault.db");
    let src = MemoryKeySource::new();
    open_or_init(&p, &account(), &src, &TestUnsealer, &NoPerson, 1)
        .await
        .unwrap();
    assert!(p.exists());
    assert!(src.fetch(&account()).unwrap().is_some());
}

#[tokio::test]
async fn no_file_with_key_uses_that_key() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("vault.db");
    let src = MemoryKeySource::new();
    src.put(&account(), vec![7; 32]);
    open_or_init(&p, &account(), &src, &TestUnsealer, &NoPerson, 1)
        .await
        .unwrap();
    assert_eq!(key_bytes(&src), vec![7; 32]);
}

#[tokio::test]
async fn file_without_key_is_refused_and_no_new_key_appears() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("vault.db");
    let src = MemoryKeySource::new();
    drop(
        open_or_init(&p, &account(), &src, &TestUnsealer, &NoPerson, 1)
            .await
            .unwrap(),
    );
    let empty = MemoryKeySource::new();
    let r = open_or_init(&p, &account(), &empty, &TestUnsealer, &NoPerson, 2).await;
    assert_eq!(r.err(), Some(OpenError::KeyMissing));
    assert!(
        empty.fetch(&account()).unwrap().is_none(),
        "no key may be made over an existing file"
    );
}

#[tokio::test]
async fn file_with_wrong_key_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("vault.db");
    let src = MemoryKeySource::new();
    drop(
        open_or_init(&p, &account(), &src, &TestUnsealer, &NoPerson, 1)
            .await
            .unwrap(),
    );
    let wrong = MemoryKeySource::new();
    wrong.put(&account(), vec![9; 32]);
    let r = open_or_init(&p, &account(), &wrong, &TestUnsealer, &NoPerson, 2).await;
    assert_eq!(r.err(), Some(OpenError::KeyWrong));
}

#[tokio::test]
async fn file_with_right_key_opens_and_keeps_data() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    agree(&e.core, id).await;
    let (path, keys) = (e.path.clone(), e.keys);
    drop(e.core);
    drop(e.store);
    let opened = open_or_init(&path, &account(), &keys, &TestUnsealer, &NoPerson, 5)
        .await
        .unwrap();
    let repo = fs_vault::store_v5::V5Entries::new(opened.store().clone(), opened.seal().clone());
    assert!(repo.meta(id).await.unwrap().is_some());
}

#[tokio::test]
async fn plaintext_file_with_key_is_refused_never_opened_silently() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("vault.db");
    // a plain database made by fs-objects without any key
    let plain = fs_objects::v5::Store::open(p.to_str().unwrap(), 1)
        .await
        .unwrap();
    drop(plain);
    assert!(
        std::fs::read(&p).unwrap().starts_with(b"SQLite format 3\0"),
        "the probe file is plain"
    );
    let src = MemoryKeySource::new();
    src.put(&account(), vec![5; 32]);
    let r = open_or_init(&p, &account(), &src, &TestUnsealer, &NoPerson, 2).await;
    assert_eq!(r.err(), Some(OpenError::Plaintext));
}

#[tokio::test]
async fn locked_source_is_an_error_never_a_new_key() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("vault.db");
    let src = MemoryKeySource::new();
    src.set_locked(true);
    let r = open_or_init(&p, &account(), &src, &TestUnsealer, &NoPerson, 1).await;
    assert!(matches!(r, Err(OpenError::Source(_))));
    assert!(!p.exists());
    let _ = RootKey::random();
}

#[tokio::test]
async fn a_damaged_file_is_store_not_key_wrong_and_keeps_the_key() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("vault.db");
    let src = MemoryKeySource::new();
    drop(
        open_or_init(&p, &account(), &src, &TestUnsealer, &NoPerson, 1)
            .await
            .unwrap(),
    );
    let before = key_bytes(&src);
    for junk in [vec![0x41_u8; 8192], vec![0x41_u8; 100]] {
        std::fs::write(&p, junk).unwrap();
        let e = open_or_init(&p, &account(), &src, &TestUnsealer, &NoPerson, 2)
            .await
            .err();
        assert!(matches!(e, Some(OpenError::Store(_))), "{e:?}");
        assert_eq!(e.unwrap().code(), "store");
        assert_eq!(key_bytes(&src), before, "no new key over an existing file");
    }
}

#[tokio::test]
async fn a_lock_file_that_cannot_be_made_is_io_and_makes_no_key() {
    let d = tempfile::tempdir().unwrap();
    let plain_file = d.path().join("not-a-dir");
    std::fs::write(&plain_file, b"x").unwrap();
    let p = plain_file.join("vault.db"); // the lock file cannot be made here (ENOTDIR)
    let src = MemoryKeySource::new();
    let e = open_or_init(&p, &account(), &src, &TestUnsealer, &NoPerson, 1)
        .await
        .err();
    assert_eq!(e.as_ref().map(OpenError::code), Some("io"), "{e:?}");
    assert!(src.fetch(&account()).unwrap().is_none(), "no key made");
}

/// The lock file opens fine, but "does the vault file exist?" answers an error (ELOOP: `vault.db` is a symlink to
/// itself). This reaches `try_exists`; with `exists()` the error would read as "no file" and a new key would be made.
#[cfg(unix)]
#[tokio::test]
async fn an_error_on_the_file_check_is_io_never_file_missing_and_makes_no_key() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("vault.db");
    std::os::unix::fs::symlink("vault.db", &p).unwrap();
    assert!(p.try_exists().is_err(), "the probe: the check itself fails");
    let src = MemoryKeySource::new();
    let e = open_or_init(&p, &account(), &src, &TestUnsealer, &NoPerson, 1)
        .await
        .err();
    assert_eq!(e.as_ref().map(OpenError::code), Some("io"), "{e:?}");
    assert!(src.fetch(&account()).unwrap().is_none(), "no key made");
    assert!(
        d.path().join("vault.db.lock").exists(),
        "the lock was taken, so try_exists was reached"
    );
}
