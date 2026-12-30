//! Pattern: Arrange-Act-Assert (the word `sign` of the vault against the verify operator `openpgp-detached`: what the vault signs
//! is accepted with the same fingerprint; the purpose, the bound, the vault's clock and the one audit record per signature).

mod support;

use std::fmt::Write;
use std::io::Cursor;

use fs_core_operators::Outcome;
use fs_vault_sign::{SignRefused, SigningPurposes};
use pgp::composed::{Deserializable, DetachedSignature};
use sha2::{Digest, Sha256};
use support::{DATA, NOW, generated, vault, vault_with, verified};

#[test]
fn a_signature_of_the_vault_verifies_with_the_same_fingerprint() {
    let vault = vault();
    let (stored, public) = generated(&vault);
    let signature = vault
        .signer
        .sign(&stored.entry, "package", DATA.to_vec())
        .expect("a signature");
    assert_eq!(signature.fingerprint(), stored.fingerprint);
    let Outcome::Yes(found) = verified(&public, DATA, &signature, "package", *NOW) else {
        panic!("the verify operator refused the vault's signature")
    };
    assert_eq!(found.0, stored.fingerprint);
    assert!(
        !matches!(
            verified(&public, DATA, &signature, "catalog", *NOW),
            Outcome::Yes(_)
        ),
        "the purpose is in the signature"
    );
}

#[test]
fn an_unknown_or_empty_purpose_is_refused_before_any_key_is_opened() {
    let vault = vault();
    let (stored, _) = generated(&vault);
    for purpose in ["firmware", "", "Package", "key-check"] {
        assert_eq!(
            vault.signer.sign(&stored.entry, purpose, DATA.to_vec()),
            Err(SignRefused::PurposeUnknown),
            "{purpose:?}"
        );
    }
    // Before the key: a locked vault still answers purpose-unknown, never vault-locked.
    let mut locked = vault.signer;
    locked.source_mut().lock();
    assert_eq!(
        locked.sign(&stored.entry, "firmware", DATA.to_vec()),
        Err(SignRefused::PurposeUnknown)
    );
    assert_eq!(vault.audit.records().len(), 0, "a refusal is no signature");
}

fn two_per_hour() -> SigningPurposes {
    SigningPurposes::from_toml(
        "notation = \"purpose@freesynergy.net\"\nmax_data_bytes = 64\n\
         [purpose.package]\nmeaning = \"m\"\nper_hour = 2\n\
         [purpose.catalog]\nmeaning = \"m\"\nper_hour = 5\n",
    )
    .unwrap()
}

#[test]
fn at_most_per_hour_signatures_per_purpose_then_rate_limited() {
    let vault = vault_with(two_per_hour());
    let (stored, _) = generated(&vault);
    let sign = |purpose: &str| vault.signer.sign(&stored.entry, purpose, DATA.to_vec());
    assert!(sign("package").is_ok());
    vault.clock.advance(60);
    assert!(sign("package").is_ok());
    assert_eq!(sign("package"), Err(SignRefused::RateLimited));
    assert!(sign("catalog").is_ok(), "another purpose has its own bound");
    vault.clock.advance(3600 - 60);
    assert!(sign("package").is_ok(), "the first one is an hour old");
    assert_eq!(sign("package"), Err(SignRefused::RateLimited));
    assert_eq!(
        vault.audit.records().len(),
        4,
        "one record per signature, none per refusal"
    );
}

#[test]
fn a_refused_signature_does_not_use_up_the_bound_and_too_much_data_is_refused() {
    let vault = vault_with(two_per_hour());
    let (stored, _) = generated(&vault);
    let other =
        fs_vault_sign::EntryRef::new(stored.entry.id(), stored.entry.version().next().unwrap());
    for _ in 0..3 {
        assert_eq!(
            vault
                .signer
                .sign(&other, "package", DATA.to_vec())
                .map_err(|r| r.code().to_owned()),
            Err("entry-missing".to_owned())
        );
    }
    assert_eq!(
        vault.signer.sign(&stored.entry, "package", vec![0; 65]),
        Err(SignRefused::DataTooLarge)
    );
    assert!(
        vault
            .signer
            .sign(&stored.entry, "package", DATA.to_vec())
            .is_ok()
    );
    assert!(
        vault
            .signer
            .sign(&stored.entry, "package", DATA.to_vec())
            .is_ok()
    );
}

fn created_at(signature: &fs_vault_sign::DetachedSignature) -> u64 {
    let (parsed, _) =
        DetachedSignature::from_armor_single(Cursor::new(signature.armored())).unwrap();
    u64::from(parsed.signature.created().unwrap().as_secs())
}

#[test]
fn the_time_of_a_signature_is_the_vaults_clock_and_no_caller_sets_it() {
    let vault = vault();
    let (stored, _) = generated(&vault);
    let first = vault
        .signer
        .sign(&stored.entry, "package", DATA.to_vec())
        .unwrap();
    assert_eq!(created_at(&first), *NOW);
    vault.clock.advance(1234);
    let second = vault
        .signer
        .sign(&stored.entry, "package", DATA.to_vec())
        .unwrap();
    assert_eq!(
        created_at(&second),
        *NOW + 1234,
        "the vault's clock moved, so the time moved"
    );
    let records = vault.audit.records();
    assert_eq!(records[0].at, *NOW);
    assert_eq!(records[1].at, *NOW + 1234);
    // The word has exactly three inputs (entry, purpose, data): a caller has no parameter for the time. This line does not compile
    // with a fourth argument; it is the row that the signature of `sign` stays so.
    let _: fn(&support::TestSigner, &fs_vault_sign::EntryRef, &str, Vec<u8>) -> _ =
        support::TestSigner::sign;
}

#[test]
fn one_audit_record_per_signature_without_key_material_or_data() {
    let vault = vault();
    let (stored, public) = generated(&vault);
    for purpose in ["package", "catalog", "package"] {
        vault
            .signer
            .sign(&stored.entry, purpose, DATA.to_vec())
            .unwrap();
    }
    let records = vault.audit.records();
    assert_eq!(records.len(), 3);
    let digest = Sha256::digest(DATA)
        .iter()
        .fold(String::new(), |mut text, b| {
            let _ = write!(text, "{b:02x}");
            text
        });
    for record in &records {
        assert_eq!(record.entry, stored.entry.id());
        assert_eq!(record.version, stored.entry.version());
        assert_eq!(record.fingerprint, stored.fingerprint);
        assert_eq!(record.data_len, DATA.len() as u64);
        assert_eq!(record.data_sha256, digest);
        let text = format!("{record:?}");
        for canary in [
            "PRIVATE KEY",
            support::PASSPHRASE,
            "CANARY-data",
            &public[40..80],
        ] {
            assert!(!text.contains(canary), "the record holds {canary:?}");
        }
    }
    assert_eq!(records[1].purpose, "catalog");
}

#[test]
fn no_signature_leaves_when_its_record_cannot_be_written() {
    let vault = vault();
    let (stored, _) = generated(&vault);
    vault.audit.refuse();
    assert_eq!(
        vault.signer.sign(&stored.entry, "package", DATA.to_vec()),
        Err(SignRefused::AuditRefused)
    );
}
