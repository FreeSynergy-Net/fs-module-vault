//! Pattern: Arrange-Act-Assert (the word `sign_text` of the vault: a canonical-text signature with the same fingerprint, purpose
//! checks, bound and audit record as the word `sign`; the verify operator `openpgp-detached` refuses it by its binary-only gate).

mod support;

use std::io::Cursor;

use fs_core_operators::Outcome;
use fs_vault_sign::SignRefused;
use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
use pgp::packet::SignatureType;
use support::{NOW, generated, vault, verified};

const TEXT: &[u8] = b"Origin: FreeSynergy\r\nSuite: stable\r\nSHA256:";

#[test]
fn a_text_signature_of_the_vault_is_type_text_and_verifies_over_the_text() {
    let vault = vault();
    let (stored, public) = generated(&vault);
    let signature = vault
        .signer
        .sign_text(&stored.entry, "repo-metadata", TEXT.to_vec())
        .expect("a signature");
    assert_eq!(signature.fingerprint(), stored.fingerprint);
    let (packet, _) =
        DetachedSignature::from_armor_single(Cursor::new(signature.armored())).unwrap();
    assert_eq!(packet.signature.typ(), Some(SignatureType::Text));
    let (key, _) = SignedPublicKey::from_string(&public).unwrap();
    let verifies = |data: &[u8]| {
        key.public_subkeys
            .iter()
            .any(|sub| packet.verify(&sub.key, data).is_ok())
    };
    assert!(verifies(TEXT));
    assert!(
        verifies(b"Origin: FreeSynergy\nSuite: stable\nSHA256:"),
        "text mode"
    );
    assert!(!verifies(
        b"Origin: FreeSynergy\r\nSuite: stablE\r\nSHA256:"
    ));
    assert!(
        !matches!(
            verified(&public, TEXT, &signature, "repo-metadata", *NOW),
            Outcome::Yes(_)
        ),
        "the verify operator takes binary-document signatures only"
    );
    let records = vault.audit.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].purpose, "repo-metadata");
    assert_eq!(records[0].data_len, TEXT.len() as u64);
}

#[test]
fn the_text_word_refuses_as_the_sign_word_does() {
    let vault = vault();
    let (stored, _) = generated(&vault);
    assert_eq!(
        vault
            .signer
            .sign_text(&stored.entry, "firmware", TEXT.to_vec()),
        Err(SignRefused::PurposeUnknown)
    );
    // `package` is listed but its data has no `text = true`: refused before the key opens, nothing is audited.
    assert_eq!(
        vault
            .signer
            .sign_text(&stored.entry, "package", TEXT.to_vec()),
        Err(SignRefused::PurposeNotText)
    );
    vault.audit.refuse();
    assert_eq!(
        vault
            .signer
            .sign_text(&stored.entry, "repo-metadata", TEXT.to_vec()),
        Err(SignRefused::AuditRefused)
    );
}
