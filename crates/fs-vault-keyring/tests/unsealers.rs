//! Registry, profile and kit of the unsealers. Red first: open without the person is refused; under the keyring
//! object the capability "lock" is not offered, under the passphrase object it is.
//!
//! Pattern: Adapter test over the mock keyring store; every object of the registry runs the conformance kit.

use std::sync::Arc;

use fs_vault_envelope::VaultIdentity;
use fs_vault_keyring::KeyAccount;
use fs_vault_keyring::kit::{ScriptedAsk, run_unsealer_conformance};
use fs_vault_keyring::{
    NoPerson, OsKeyring, ProfileRefusal, RawProfile, SealedIdentity, UnsealProfile, UnsealRefusal,
    Unsealers,
};
use keyring_core::CredentialStore;
use keyring_core::mock::Store;

fn account() -> KeyAccount {
    KeyAccount::of("urn:uuid:0190aaaa-0000-7000-8000-000000000001")
}

/// The floor work factor keeps the tests fast; everything else is the shipped default.
fn raw(unsealer: &str, lock: bool) -> RawProfile {
    RawProfile {
        unsealer: unsealer.to_owned(),
        lock_allowed: lock,
        scrypt_log_n: 16,
        ..RawProfile::default()
    }
}

fn registry(p: &UnsealProfile) -> Unsealers {
    let store: Arc<CredentialStore> = Store::new().unwrap();
    Unsealers::standard(p, OsKeyring::with_store(store).unwrap(), &account()).unwrap()
}

#[test]
fn every_object_of_the_registry_passes_the_kit() {
    let p = UnsealProfile::parse(&raw("passphrase", true)).unwrap();
    let all = registry(&p);
    let keys: Vec<_> = all.iter().map(|w| w.key().to_owned()).collect();
    assert_eq!(keys, ["os-keyring", "passphrase"]);
    for way in all.iter() {
        run_unsealer_conformance(way);
    }
}

#[test]
fn open_without_the_person_is_refused() {
    let p = UnsealProfile::parse(&raw("passphrase", true)).unwrap();
    let all = registry(&p);
    let way = all.active(&p).unwrap();
    let id = VaultIdentity::generate();
    let sealed = way.seal(&id, &ScriptedAsk::new("pw")).unwrap();
    assert_eq!(
        way.unseal(&sealed, &NoPerson).err(),
        Some(UnsealRefusal::NoPerson)
    );
    assert_eq!(
        way.unseal(&sealed, &ScriptedAsk::new("other")).err(),
        Some(UnsealRefusal::Refused)
    );
}

#[test]
fn lock_is_offered_under_the_passphrase_object_not_under_the_keyring_object() {
    let pass = UnsealProfile::parse(&raw("passphrase", true)).unwrap();
    let ring = UnsealProfile::parse(&raw("os-keyring", true)).unwrap();
    let all = registry(&pass);
    let offer = all.offer(&pass).unwrap();
    assert!(offer.lock_offered());
    assert_eq!(offer.session().unwrap().duration().as_secs(), 900);
    // The profile says yes to a lock, the keyring object still gets none.
    let none = all.offer(&ring).unwrap();
    assert!(!none.lock_offered());
    assert!(none.session().is_none());
}

#[test]
fn the_profile_can_switch_the_lock_off_for_the_passphrase_object() {
    let p = UnsealProfile::parse(&raw("passphrase", false)).unwrap();
    assert!(!registry(&p).offer(&p).unwrap().lock_offered());
}

#[test]
fn a_profile_naming_no_object_is_refused() {
    let p = UnsealProfile::parse(&raw("fido2", true)).unwrap();
    assert_eq!(
        registry(&p).active(&p).err(),
        Some(UnsealRefusal::UnknownWay)
    );
}

#[test]
fn the_default_profile_is_the_passphrase() {
    let p = UnsealProfile::parse(&RawProfile::default()).unwrap();
    assert_eq!(p.unsealer().as_str(), "passphrase");
}

#[test]
fn the_work_factor_has_a_floor_and_a_ceiling() {
    let with = |f: fn(&mut RawProfile)| {
        let mut r = RawProfile::default();
        f(&mut r);
        UnsealProfile::parse(&r)
    };
    assert_eq!(
        with(|r| r.scrypt_log_n = 10),
        Err(ProfileRefusal::WorkBelowFloor)
    );
    assert_eq!(
        with(|r| r.scrypt_log_n = 30),
        Err(ProfileRefusal::WorkAboveCeiling)
    );
    assert_eq!(
        with(|r| r.session_secs = 0),
        Err(ProfileRefusal::NoSessionLife)
    );
    assert_eq!(with(|r| r.unsealer.clear()), Err(ProfileRefusal::EmptyKey));
}

#[test]
fn a_key_in_use_is_not_replaced() {
    let p = UnsealProfile::parse(&raw("passphrase", true)).unwrap();
    let mut all = registry(&p);
    let again = fs_vault_keyring::PassphraseUnsealer::new(p.work());
    assert!(all.register(Box::new(again)).is_err());
}

#[test]
fn the_keyring_object_never_overwrites_and_rejects_foreign_bytes() {
    let p = UnsealProfile::parse(&raw("os-keyring", true)).unwrap();
    let all = registry(&p);
    let way = all.active(&p).unwrap();
    let id = VaultIdentity::generate();
    let sealed = way.seal(&id, &NoPerson).unwrap();
    assert_eq!(way.seal(&id, &NoPerson).err(), Some(UnsealRefusal::Refused));
    assert_eq!(
        way.unseal(&SealedIdentity::from_bytes(b"nope".to_vec()), &NoPerson)
            .err(),
        Some(UnsealRefusal::Refused)
    );
    assert!(way.unseal(&sealed, &NoPerson).is_ok());
}
