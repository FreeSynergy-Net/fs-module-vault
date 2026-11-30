//! `OsKeyring` against `keyring_core::mock` (runs on every runner, needs no session bus).
//!
//! Pattern: Adapter test – the adapter is the unit; the mock store stands in for the system store.

use fs_vault::root_key::SourceError;
use fs_vault::{KeyAccount, RootKeySource};
use fs_vault_keyring::OsKeyring;
use keyring_core::mock::{Cred, Store};
use keyring_core::{CredentialStore, Entry, Error};
use std::sync::Arc;

const MARK: &[u8] = b"CANARY-key-bytes-do-not-leak-0123";

fn account() -> KeyAccount {
    KeyAccount::of("urn:uuid:0190aaaa-0000-7000-8000-000000000001")
}

fn setup() -> (Arc<CredentialStore>, OsKeyring) {
    let store: Arc<CredentialStore> = Store::new().unwrap();
    let ring = OsKeyring::with_store(store.clone()).unwrap();
    (store, ring)
}

/// The same credential the adapter uses (the mock hands out one per service and user).
fn entry(store: &Arc<CredentialStore>) -> Entry {
    let a = account();
    Entry::new_in_store(store, &a.service, &a.user).unwrap()
}

fn fail_next(store: &Arc<CredentialStore>, e: Error) {
    let en = entry(store);
    en.as_any().downcast_ref::<Cred>().unwrap().set_error(e);
}

#[test]
fn fetch_of_an_empty_store_is_none() {
    let (_s, ring) = setup();
    assert!(ring.fetch(&account()).unwrap().is_none());
    assert_eq!(ring.name(), "os-keyring");
}

#[test]
fn create_then_fetch_gives_the_same_32_bytes() {
    let (_s, ring) = setup();
    let made = ring.create(&account()).unwrap();
    let got = ring.fetch(&account()).unwrap().expect("stored");
    assert_eq!(made.expose().len(), 32);
    assert_eq!(made.expose(), got.expose());
}

#[test]
fn create_with_an_entry_present_is_an_error_and_keeps_the_old_key() {
    let (s, ring) = setup();
    let first = ring.create(&account()).unwrap();
    let again = ring.create(&account());
    assert_eq!(again.err(), Some(SourceError::AlreadyStored));
    let after = entry(&s).get_secret().unwrap();
    assert_eq!(after.as_slice(), first.expose(), "never overwritten");
}

#[test]
fn locked_store_is_an_error_never_none_on_fetch() {
    let (s, ring) = setup();
    fail_next(&s, Error::NoStorageAccess("locked".into()));
    let r = ring.fetch(&account());
    assert!(matches!(r, Err(SourceError::Unavailable(_))), "{r:?}");
}

#[test]
fn locked_store_is_an_error_on_create_and_writes_nothing() {
    let (s, ring) = setup();
    fail_next(&s, Error::NoStorageAccess("locked".into()));
    assert!(matches!(
        ring.create(&account()),
        Err(SourceError::Unavailable(_))
    ));
    assert!(ring.fetch(&account()).unwrap().is_none(), "nothing stored");
}

#[test]
fn platform_failure_is_an_error_never_none() {
    let (s, ring) = setup();
    fail_next(&s, Error::PlatformFailure("bus gone".into()));
    assert!(matches!(
        ring.fetch(&account()),
        Err(SourceError::Unavailable(_))
    ));
}

#[test]
fn a_stored_value_of_the_wrong_length_is_malformed_and_never_in_the_text() {
    let (s, ring) = setup();
    entry(&s).set_secret(MARK).unwrap();
    let e = ring.fetch(&account()).err().expect("error");
    assert_eq!(e, SourceError::Malformed);
    let text = format!("{e} {e:?}");
    assert!(!text.contains("CANARY"), "{text}");
}

#[test]
fn error_texts_carry_neither_key_bytes_nor_the_store_text() {
    let (s, ring) = setup();
    fail_next(&s, Error::NoStorageAccess("CANARY-from-the-store".into()));
    let e = ring.fetch(&account()).err().unwrap();
    let text = format!("{e} {e:?}");
    assert!(!text.contains("CANARY"), "{text}");
    // a wrong-length value of 40 bytes: its length is not in the text either
    entry(&s).set_secret(&[b'K'; 40]).unwrap();
    let e = ring.fetch(&account()).err().unwrap();
    let text = format!("{e} {e:?}");
    assert!(!text.contains("40") && !text.contains('K'), "{text}");
}

#[test]
fn one_entry_per_person_two_persons_two_keys() {
    let (_s, ring) = setup();
    let other = KeyAccount::of("urn:uuid:0190bbbb-0000-7000-8000-000000000002");
    let a = ring.create(&account()).unwrap();
    let b = ring.create(&other).unwrap();
    assert_ne!(a.expose(), b.expose());
}
