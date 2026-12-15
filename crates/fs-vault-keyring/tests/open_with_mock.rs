//! `open_or_init` of fs-vault with `OsKeyring` over the mock store: first start creates the key, second start
//! reads it, a locked store fails the open without a new key.
//!
//! Pattern: Adapter test – the adapter together with its one caller.

use std::sync::Arc;

use fs_vault::root_key::SourceError;
use fs_vault::testing::TestUnsealer;
use fs_vault::{KeyAccount, OpenError, RootKeySource, open_or_init};
use fs_vault_envelope::NoPerson;
use fs_vault_keyring::OsKeyring;
use keyring_core::mock::{Cred, Store};
use keyring_core::{CredentialStore, Entry, Error};

fn account() -> KeyAccount {
    KeyAccount::of("urn:uuid:0190aaaa-0000-7000-8000-000000000001")
}

#[tokio::test]
async fn first_start_creates_the_key_second_reads_it_locked_fails() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let store: Arc<CredentialStore> = Store::new().unwrap();
    let ring = OsKeyring::with_store(store.clone()).unwrap();
    let a = account();

    drop(
        open_or_init(&path, &a, &ring, &TestUnsealer, &NoPerson, 1)
            .await
            .unwrap(),
    );
    let key1 = ring.fetch(&a).unwrap().expect("created at the first start");

    drop(
        open_or_init(&path, &a, &ring, &TestUnsealer, &NoPerson, 2)
            .await
            .unwrap(),
    );
    let key2 = ring.fetch(&a).unwrap().unwrap();
    assert_eq!(
        key1.expose(),
        key2.expose(),
        "second start reads, never replaces"
    );

    // locked: the open fails, and no new key appears over the existing file
    let en = Entry::new_in_store(&store, &a.service, &a.user).unwrap();
    en.as_any()
        .downcast_ref::<Cred>()
        .unwrap()
        .set_error(Error::NoStorageAccess("locked".into()));
    let r = open_or_init(&path, &a, &ring, &TestUnsealer, &NoPerson, 3).await;
    assert!(
        matches!(r, Err(OpenError::Source(SourceError::Unavailable(_)))),
        "{:?}",
        r.err()
    );
    let still = ring.fetch(&a).unwrap().unwrap();
    assert_eq!(still.expose(), key1.expose(), "the key is unchanged");
}

#[tokio::test]
async fn locked_store_on_a_first_start_makes_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let store: Arc<CredentialStore> = Store::new().unwrap();
    let ring = OsKeyring::with_store(store.clone()).unwrap();
    let a = account();
    let en = Entry::new_in_store(&store, &a.service, &a.user).unwrap();
    en.as_any()
        .downcast_ref::<Cred>()
        .unwrap()
        .set_error(Error::NoStorageAccess("locked".into()));
    let r = open_or_init(&path, &a, &ring, &TestUnsealer, &NoPerson, 1).await;
    assert!(matches!(r, Err(OpenError::Source(_))), "{:?}", r.err());
    assert!(!path.exists());
}
