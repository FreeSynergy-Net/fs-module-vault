//! `OsKeyring` against the real Credential Manager. Runs only on Windows, and only with `--ignored` because it
//! writes to the Credential Manager of the user running it (it removes its entry at the end).
//!
//! Pattern: Adapter test – the adapter against the real store behind it.
#![cfg(windows)]

use fs_vault::{KeyAccount, RootKeySource};
use fs_vault_keyring::OsKeyring;
use keyring_core::Entry;

#[test]
#[ignore = "writes to the Credential Manager of the current user; the Windows runner runs it with --ignored"]
fn real_credential_manager_create_fetch_and_refuse_to_overwrite() {
    let ring = OsKeyring::new().expect("Credential Manager");
    let person = format!(
        "urn:uuid:test-{}-{}",
        std::process::id(),
        "fs-vault-keyring"
    );
    let a = KeyAccount::of(&person);

    assert!(ring.fetch(&a).unwrap().is_none());
    let made = ring.create(&a).unwrap();
    assert_eq!(made.expose(), ring.fetch(&a).unwrap().unwrap().expose());
    assert!(ring.create(&a).is_err());

    let store: std::sync::Arc<keyring_core::CredentialStore> =
        windows_native_keyring_store::Store::new().unwrap();
    Entry::new_in_store(&store, &a.service, &a.user)
        .unwrap()
        .delete_credential()
        .unwrap();
}
