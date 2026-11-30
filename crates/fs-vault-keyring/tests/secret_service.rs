//! `OsKeyring` against a real Secret Service. Needs a session bus with an unlocked secret service, so it is
//! ignored by default. Run it with a private bus (never the session of a user):
//! `dbus-run-session -- sh -c 'printf pw | gnome-keyring-daemon --unlock --components=secrets; cargo test -p fs-vault-keyring -- --ignored'`
//!
//! Pattern: Adapter test – the adapter against the real store behind it.
#![cfg(target_os = "linux")]

use fs_vault::{KeyAccount, RootKeySource};
use fs_vault_keyring::OsKeyring;
use keyring_core::Entry;

#[test]
#[ignore = "needs a session bus with an unlocked secret service"]
fn real_secret_service_create_fetch_and_refuse_to_overwrite() {
    let ring = OsKeyring::new().expect("a Secret Service on the session bus");
    // one fresh entry per run, removed at the end
    let person = format!(
        "urn:uuid:test-{}-{}",
        std::process::id(),
        "fs-vault-keyring"
    );
    let a = KeyAccount::of(&person);

    assert!(ring.fetch(&a).unwrap().is_none(), "empty first");
    let made = ring.create(&a).unwrap();
    let got = ring.fetch(&a).unwrap().expect("stored");
    assert_eq!(made.expose(), got.expose());
    assert_eq!(made.expose().len(), 32);
    assert!(ring.create(&a).is_err(), "never overwrites");
    assert_eq!(
        ring.fetch(&a).unwrap().unwrap().expose(),
        made.expose(),
        "still the first key"
    );

    // clean up through the same store the adapter used (the default of keyring-core is not set)
    let store: std::sync::Arc<keyring_core::CredentialStore> =
        zbus_secret_service_keyring_store::Store::new().unwrap();
    Entry::new_in_store(&store, &a.service, &a.user)
        .unwrap()
        .delete_credential()
        .unwrap();
    assert!(ring.fetch(&a).unwrap().is_none(), "removed");
}
