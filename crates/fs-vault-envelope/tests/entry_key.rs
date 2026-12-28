//! Rows R1 and R6 of NOTE-vault-entry-keys (K-09): the entry key, its wrapping and the binding of both layers.

use fs_core_value::ObjectId;
use fs_vault_envelope::Secret;
use fs_vault_envelope::{
    AgeEnvelope, Binding, EntryKey, EntryVersion, Refusal, ValueEnvelope, VaultIdentity, WrappedKey,
};

const CANARY: &[u8] = b"CANARY-entry-key-value-91c2";

fn bind(id: u8, version: u64) -> Binding {
    Binding::new(
        ObjectId::from_bytes([id, 1, 1, 1, 1, 1, 0x70, 1, 0x80, 1, 1, 1, 1, 1, 1, 1])
            .expect("an id"),
        EntryVersion::new(version),
    )
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn value_opens_with_the_unwrapped_key_and_not_with_the_root_key() {
    let env = AgeEnvelope;
    let root = VaultIdentity::generate();
    let b = bind(1, 1);
    let key = EntryKey::generate();
    let wrapped = key.wrap(&env, b, &root.to_recipient()).expect("wrap");
    let sealed = env
        .seal(b, &Secret::new(CANARY.to_vec()), &[key.recipient()])
        .expect("seal to the entry");
    // The root key alone opens the value no more: only the entry key does (the point of K-09).
    assert_eq!(env.open(b, &sealed, &root).err(), Some(Refusal::Refused));
    let back = EntryKey::unwrap(&env, b, &wrapped, &root).expect("unwrap");
    let value = env.open(b, &sealed, back.identity()).expect("open");
    assert_eq!(value.expose_secret(), CANARY);
}

#[test]
fn r1_two_entries_have_different_wrapped_keys_and_one_does_not_open_as_the_other() {
    let env = AgeEnvelope;
    let root = VaultIdentity::generate();
    let (a, b) = (bind(1, 1), bind(2, 1));
    let wa = EntryKey::generate()
        .wrap(&env, a, &root.to_recipient())
        .unwrap();
    let wb = EntryKey::generate()
        .wrap(&env, b, &root.to_recipient())
        .unwrap();
    assert_ne!(wa.as_bytes(), wb.as_bytes());
    // The wrapped key of entry A put into the row of entry B.
    assert_eq!(
        EntryKey::unwrap(&env, b, &wa, &root).err(),
        Some(Refusal::Mismatch)
    );
    // An older write's wrapped key under a newer row, and the other way round.
    assert_eq!(
        EntryKey::unwrap(&env, bind(1, 2), &wa, &root).err(),
        Some(Refusal::Mismatch)
    );
}

#[test]
fn r6_wrong_root_damaged_and_empty_bytes_are_one_refusal() {
    let env = AgeEnvelope;
    let root = VaultIdentity::generate();
    let b = bind(1, 1);
    let wrapped = EntryKey::generate()
        .wrap(&env, b, &root.to_recipient())
        .unwrap();
    let wrong = EntryKey::unwrap(&env, b, &wrapped, &VaultIdentity::generate()).err();
    assert_eq!(wrong, Some(Refusal::Refused));
    let mut bytes = wrapped.as_bytes().to_vec();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    assert_eq!(
        EntryKey::unwrap(&env, b, &WrappedKey::from_bytes(bytes), &root).err(),
        wrong
    );
    assert_eq!(
        EntryKey::unwrap(&env, b, &WrappedKey::from_bytes(Vec::new()), &root).err(),
        wrong
    );
}

#[test]
fn a_rotate_makes_a_new_key_and_the_key_text_is_not_in_the_wrapped_bytes() {
    let env = AgeEnvelope;
    let root = VaultIdentity::generate();
    let b = bind(1, 1);
    let first = EntryKey::generate();
    let again = EntryKey::generate();
    assert_ne!(first.recipient().to_string(), again.recipient().to_string());
    let wrapped = first.wrap(&env, b, &root.to_recipient()).unwrap();
    assert!(!find(wrapped.as_bytes(), b"AGE-SECRET-KEY"));
    assert!(!format!("{first:?}").contains("AGE-SECRET-KEY"));
    assert!(!format!("{wrapped:?}").contains("AGE-SECRET-KEY"));
}
