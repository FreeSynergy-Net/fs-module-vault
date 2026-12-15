//! `open_or_init` with `OsKeyring` over a real Secret Service inside Tokio, and the drop of `OsKeyring` ON the
//! runtime thread (the zbus store used to abort the process there). Needs a private session bus with an unlocked
//! gnome-keyring, so it is ignored by default; the command lines are in DESIGN.md. Never run it on a user session.
//!
//! Pattern: Adapter test – the adapter against the real store, with the RAII guard exercised on a runtime thread.
#![cfg(target_os = "linux")]

use fs_vault::testing::TestUnsealer;
use fs_vault::{KeyAccount, RootKeySource, open_or_init};
use fs_vault_envelope::NoPerson;
use fs_vault_keyring::OsKeyring;
use keyring_core::Entry;

/// Direct calls of the blocking adapter must not run on a runtime thread (zbus blocks); the DROP may.
fn off<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| s.spawn(f).join().unwrap())
}

#[tokio::test]
#[ignore = "needs a private session bus with an unlocked gnome-keyring (see DESIGN)"]
async fn open_or_init_and_drop_on_the_runtime_with_the_real_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let a = KeyAccount::of(&format!("urn:uuid:test-{}-drop", std::process::id()));
    let ring = off(|| OsKeyring::new().expect("a Secret Service on the session bus"));

    assert!(off(|| ring.fetch(&a).unwrap().is_none()), "empty first");
    drop(
        open_or_init(&path, &a, &ring, &TestUnsealer, &NoPerson, 1)
            .await
            .expect("first start"),
    );
    let k1 = off(|| ring.fetch(&a).unwrap().expect("created at the first start"));
    drop(
        open_or_init(&path, &a, &ring, &TestUnsealer, &NoPerson, 2)
            .await
            .expect("second start"),
    );
    let k2 = off(|| ring.fetch(&a).unwrap().unwrap());
    assert_eq!(
        k1.expose(),
        k2.expose(),
        "the second start reads, never replaces"
    );

    // clean up through a store of our own (the default store of keyring-core is not set)
    off(|| {
        let store: std::sync::Arc<keyring_core::CredentialStore> =
            zbus_secret_service_keyring_store::Store::new().unwrap();
        Entry::new_in_store(&store, &a.service, &a.user)
            .unwrap()
            .delete_credential()
            .unwrap();
        drop(store);
    });

    // the point of this test: drop ON the runtime thread, inside the runtime (used to abort with rc=134)
    assert!(tokio::runtime::Handle::try_current().is_ok());
    drop(ring);
}
