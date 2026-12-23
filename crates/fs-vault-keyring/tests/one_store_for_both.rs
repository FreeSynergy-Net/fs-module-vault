//! Review M3.2: the keyring WAY and the keyring KEY SOURCE share ONE store (one mock here) and no longer one entry: a vault can be made and
//! opened again with both, and the two secrets live under two entries.
//!
//! Pattern: Adapter test over one mock store for both roles.

use std::sync::Arc;

use fs_vault::{KeyAccount, RootKeySource, open_or_init};
use fs_vault_keyring::{NoPerson, OsKeyring, OsKeyringUnsealer};
use keyring_core::CredentialStore;
use keyring_core::mock::Store;

fn account() -> KeyAccount {
    KeyAccount::of("urn:uuid:0190aaaa-0000-7000-8000-000000000001")
}

#[tokio::test]
async fn a_vault_is_made_and_opened_again_with_the_keyring_as_key_source_and_as_way() {
    let store: Arc<CredentialStore> = Store::new().unwrap();
    let source = OsKeyring::with_store(store.clone()).unwrap();
    let way = OsKeyringUnsealer::new(OsKeyring::with_store(store.clone()).unwrap(), &account())
        .expect("the file-key account has an identity account");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    drop(
        open_or_init(&path, &account(), &source, &way, &NoPerson, 1)
            .await
            .expect("the first open makes the vault"),
    );
    open_or_init(&path, &account(), &source, &way, &NoPerson, 2)
        .await
        .expect("the second open opens it again");
    // Two secrets, two entries: the file key under the plain service name, the identity under its own.
    let plain = source.fetch(&account()).unwrap();
    assert!(plain.is_some(), "the file key is stored");
    let own = OsKeyring::with_store(store).unwrap();
    let identity_account = account().identity().expect("identity account");
    assert_eq!(
        identity_account.service,
        fs_vault::root_key::IDENTITY_SERVICE
    );
    assert!(
        own.get_bytes(&identity_account).unwrap().is_some(),
        "the identity has its own entry"
    );
}

#[test]
fn an_account_that_already_names_the_identity_service_gets_no_keyring_way() {
    let store: Arc<CredentialStore> = Store::new().unwrap();
    let ring = OsKeyring::with_store(store).unwrap();
    let taken = KeyAccount {
        service: fs_vault::root_key::IDENTITY_SERVICE.to_owned(),
        user: account().user,
    };
    assert!(taken.identity().is_none());
    assert!(OsKeyringUnsealer::new(ring, &taken).is_none());
    assert_eq!(
        account().identity().map(|a| a.service),
        Some(fs_vault::root_key::IDENTITY_SERVICE.to_owned())
    );
}
