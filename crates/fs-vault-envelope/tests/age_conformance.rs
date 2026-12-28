//! The age adapter runs the conformance kit, plus the age-specific rows.

use fs_core_value::ObjectId;
use fs_vault_envelope::Secret;
use fs_vault_envelope::kit::run_envelope_conformance;
use fs_vault_envelope::{
    AgeEnvelope, Binding, EntryVersion, Recipient, Refusal, ValueEnvelope, VaultIdentity,
};

fn bind(n: u8, v: u64) -> Binding {
    Binding::new(
        ObjectId::from_bytes([n, 1, 1, 1, 1, 1, 0x70, 1, 0x80, 1, 1, 1, 1, 1, 1, 1])
            .expect("an id"),
        EntryVersion::new(v),
    )
}

#[test]
fn the_age_envelope_passes_the_kit() {
    run_envelope_conformance(&AgeEnvelope);
}

#[test]
fn the_sealed_bytes_are_an_age_v1_file() {
    let me = VaultIdentity::generate();
    let sealed = AgeEnvelope
        .seal(
            bind(1, 1),
            &Secret::new(b"x".to_vec()),
            &[me.to_recipient()],
        )
        .unwrap();
    assert!(sealed.as_bytes().starts_with(b"age-encryption.org/v1\n"));
}

#[test]
fn an_empty_value_and_a_value_over_the_floor() {
    let me = VaultIdentity::generate();
    let empty = AgeEnvelope
        .seal(bind(1, 1), &Secret::new(Vec::new()), &[me.to_recipient()])
        .unwrap();
    let opened = AgeEnvelope.open(bind(1, 1), &empty, &me).unwrap();
    assert_eq!(opened.expose_secret().len(), 0);
    let big = Secret::new(vec![0u8; 1024 * 1024 + 1]);
    assert_eq!(
        AgeEnvelope
            .seal(bind(1, 1), &big, &[me.to_recipient()])
            .err(),
        Some(Refusal::TooLarge)
    );
}

#[test]
fn identity_and_recipient_survive_their_text_form() {
    let me = VaultIdentity::generate();
    let again = VaultIdentity::parse(&me.to_secret_text()).expect("parse identity");
    let r = Recipient::parse(&me.to_recipient().to_string()).expect("parse recipient");
    let sealed = AgeEnvelope
        .seal(bind(3, 7), &Secret::new(b"v".to_vec()), &[r])
        .unwrap();
    assert!(AgeEnvelope.open(bind(3, 7), &sealed, &again).is_ok());
    assert!(Recipient::parse("not a recipient").is_none());
}

#[test]
fn a_refusal_text_carries_no_detail() {
    for r in [
        Refusal::Mismatch,
        Refusal::Refused,
        Refusal::NoRecipient,
        Refusal::TooLarge,
    ] {
        assert!(r.to_string().len() < 16);
    }
}
