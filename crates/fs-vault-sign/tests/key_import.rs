//! Pattern: Arrange-Act-Assert (the word `import_signing_key`: only a key the operator signs with is sealed; a v6, a weak, an
//! expired, a revoked, a public-only key and a wrong passphrase are refused and nothing is stored).

mod support;

use fs_core_operators::Outcome;
use fs_operator_signature_sign::testkeys::{
    ed25519_primary, ed25519_with_subkey, expire, public, revoke, rsa, secret, v6,
};
use fs_vault_envelope::{Passphrase, Secret};
use fs_vault_sign::ImportRefused;
use support::{DATA, DAY, NOW, TestVault, label, vault, verified};

fn created() -> u32 {
    u32::try_from(*NOW - DAY).unwrap()
}

fn import(
    vault: &TestVault,
    armored: String,
    passphrase: Option<&str>,
) -> Result<fs_vault_sign::StoredKey, ImportRefused> {
    vault.signer.import_signing_key(
        Secret::new(armored),
        passphrase.and_then(|p| Passphrase::new(p.to_owned())),
        &label(),
    )
}

fn refused(vault: &TestVault, armored: String, passphrase: Option<&str>) -> String {
    import(vault, armored, passphrase)
        .unwrap_err()
        .code()
        .to_owned()
}

#[test]
fn an_imported_v4_key_with_passphrase_signs_and_verifies() {
    let vault = vault();
    let key = ed25519_with_subkey(created(), Some("open sesame"));
    let stored = import(&vault, secret(&key), Some("open sesame")).expect("imported");
    assert_eq!(
        stored.fingerprint,
        fs_operator_signature_sign::testkeys::fingerprint(&key)
    );
    let signature = vault
        .signer
        .sign(&stored.entry, "release-index", DATA.to_vec())
        .unwrap();
    let Outcome::Yes(found) = verified(&public(&key), DATA, &signature, "release-index", *NOW)
    else {
        panic!("the verify operator refused")
    };
    assert_eq!(found.0, stored.fingerprint);
    let rows = vault.signer.source().shelf().rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].fingerprint, stored.fingerprint);
    assert_eq!(rows[0].label, label());
}

#[test]
fn a_v6_a_weak_and_an_unusable_key_are_refused_and_nothing_is_stored() {
    let vault = vault();
    assert_eq!(
        refused(&vault, secret(&v6(created())), None),
        "key-version-unsupported"
    );
    assert_eq!(
        refused(&vault, secret(&rsa(2048, created())), None),
        "weak-algorithm"
    );
    let mut expired = ed25519_primary(created());
    expire(&mut expired, 60);
    assert_eq!(refused(&vault, secret(&expired), None), "key-unusable");
    let mut revoked = ed25519_primary(created());
    revoke(&mut revoked);
    assert_eq!(refused(&vault, secret(&revoked), None), "key-unusable");
    let only_public = ed25519_primary(created());
    assert_eq!(refused(&vault, public(&only_public), None), "key-unusable");
    assert_eq!(refused(&vault, String::new(), None), "bad-material");
    assert_eq!(vault.signer.source().shelf().rows().len(), 0);
}

#[test]
fn a_wrong_or_missing_passphrase_is_key_locked() {
    let vault = vault();
    let key = ed25519_with_subkey(created(), Some("right"));
    assert_eq!(refused(&vault, secret(&key), Some("wrong")), "key-locked");
    assert_eq!(refused(&vault, secret(&key), None), "key-locked");
    assert_eq!(vault.signer.source().shelf().rows().len(), 0);
}

#[test]
fn a_refusal_carries_no_key_text_or_passphrase() {
    let vault = vault();
    let key = ed25519_with_subkey(created(), Some("CANARY-pass-77"));
    let refusal = import(&vault, secret(&key), Some("wrong-CANARY")).unwrap_err();
    let text = format!("{refusal:?} {refusal}");
    assert!(
        !text.contains("PRIVATE KEY") && !text.contains("CANARY"),
        "{text}"
    );
}
