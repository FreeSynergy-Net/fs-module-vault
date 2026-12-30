//! Pattern: Command – the word `import_signing_key`: the owner's armored secret key (and its passphrase) is checked by a test
//! signature through the same operator that signs later, and only then sealed into a new entry.
//!
//! # Guarantees
//! 1. Only a key the operator signs with is stored: an OpenPGP v4 key, Ed25519 (legacy `EdDSA`) or RSA of at least 3072 bits,
//!    with a component that may sign now, unlocked by the given passphrase. Anything else is refused with the operator's code.
//! 2. The test signature is made at the vault's time for a purpose of its own (`key-check`) and thrown
//!    away; it is not audited as a signature.
//! 3. The key text and the passphrase are taken over and wiped on drop; no refusal carries them.

use fs_core_operators::{Operator, Outcome};
use fs_operator_signature_sign::{OpenPgpSign, SignClaim};
use fs_vault_envelope::{Passphrase, Secret};

use crate::{
    ImportRefused, KeyLabel, KeyMaterial, SigningKeySource, SigningKeyStore, StoredKey, VaultSigner,
};

/// The purpose of the test signature of an import (the signature is thrown away).
const KEY_CHECK: &str = "key-check";
/// The bytes of the test signature.
const KEY_CHECK_DATA: &[u8] = b"fs-vault: the key check of an import";

impl<S: SigningKeySource + SigningKeyStore> VaultSigner<S> {
    /// The word `import_signing_key`: checks `armored` (an armored OpenPGP secret key, locked with `passphrase` or not) by a test
    /// signature and seals it into a new entry named `label`.
    ///
    /// # Errors
    /// [`ImportRefused`]: `bad-material` (empty or too long), the operator's code of the test signature (for example
    /// `key-version-unsupported`, `weak-algorithm`, `key-unusable`, `key-locked`), `vault-locked` or `store-refused`.
    pub fn import_signing_key(
        &self,
        armored: Secret<String>,
        passphrase: Option<Passphrase>,
        label: &KeyLabel,
    ) -> Result<StoredKey, ImportRefused> {
        let material =
            KeyMaterial::new(&armored, passphrase.as_ref()).ok_or(ImportRefused::BadMaterial)?;
        drop((armored, passphrase));
        let fingerprint = self.key_check(&material)?;
        let entry = self
            .source
            .seal_key(&material, label, &fingerprint)
            .map_err(ImportRefused::Source)?;
        Ok(StoredKey { entry, fingerprint })
    }

    /// The fingerprint of the primary key when the operator signs with `material` now.
    fn key_check(&self, material: &KeyMaterial) -> Result<String, ImportRefused> {
        let claim = SignClaim {
            data: KEY_CHECK_DATA.to_vec(),
            key: material.signing_key(),
            purpose: KEY_CHECK.to_owned(),
            purposes: vec![KEY_CHECK.to_owned()],
            notation_name: self.purposes.notation().to_owned(),
            at: self.clock.now(),
            max_data: self.purposes.max_data(),
        };
        let outcome = OpenPgpSign.decide(&claim);
        drop(claim);
        match outcome {
            Outcome::Yes(signature) => Ok(signature.fingerprint().to_owned()),
            Outcome::No(refusal) => Err(ImportRefused::KeyRefused(refusal.code)),
            Outcome::Nothing | Outcome::NotYet(_) => Err(ImportRefused::SignFailed),
        }
    }
}
