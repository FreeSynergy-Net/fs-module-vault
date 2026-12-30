//! Pattern: Factory – the word `generate_signing_key` for TEST vaults only (feature `testkeys`, never in a program build): a fresh
//! v4 key (an Ed25519 primary that only certifies, one Ed25519 signing subkey) made by rPGP, sealed through the same path as an import.
//!
//! # Guarantees
//! 1. Only behind the feature `testkeys`; the organization release key is never generated or touched here.
//! 2. The new key passes the same test signature as an imported one before it is sealed.
//! 3. Named limit (test vaults only): the passphrase is copied once into rPGP's key parameters, which do not wipe it.

use fs_vault_envelope::{Passphrase, Secret};
use pgp::composed::{ArmorOptions, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
use pgp::types::{KeyVersion, Timestamp};

use crate::{ImportRefused, KeyLabel, SigningKeySource, SigningKeyStore, StoredKey, VaultSigner};

impl<S: SigningKeySource + SigningKeyStore> VaultSigner<S> {
    /// The word `generate_signing_key` of a TEST vault: a new key for `user_id`, created at the vault's time, locked with
    /// `passphrase` when one is given, sealed into a new entry named `label`. The answer holds the stored key and the armored
    /// PUBLIC key (the secret half never leaves the vault).
    ///
    /// # Errors
    /// [`ImportRefused::SignFailed`] when rPGP cannot make the key; the refusals of
    /// [`VaultSigner::import_signing_key`] otherwise.
    pub fn generate_signing_key(
        &self,
        label: &KeyLabel,
        passphrase: Option<Passphrase>,
        user_id: &str,
    ) -> Result<(StoredKey, String), ImportRefused> {
        let created = Timestamp::from_secs(
            u32::try_from(self.clock.now()).map_err(|_| ImportRefused::SignFailed)?,
        );
        let typed = passphrase.as_ref().map(|p| p.expose().to_owned());
        let subkey = SubkeyParamsBuilder::default()
            .version(KeyVersion::V4)
            .key_type(KeyType::Ed25519Legacy)
            .can_sign(true)
            .created_at(created)
            .passphrase(typed.clone())
            .build()
            .map_err(|_| ImportRefused::SignFailed)?;
        let key = SecretKeyParamsBuilder::default()
            .version(KeyVersion::V4)
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .created_at(created)
            .primary_user_id(user_id.to_owned())
            .passphrase(typed)
            .subkeys(vec![subkey])
            .build()
            .map_err(|_| ImportRefused::SignFailed)?
            .generate(rand::thread_rng())
            .map_err(|_| ImportRefused::SignFailed)?;
        let armored = key
            .to_armored_string(ArmorOptions::default())
            .map_err(|_| ImportRefused::SignFailed)?;
        let public = key
            .to_public_key()
            .to_armored_string(ArmorOptions::default())
            .map_err(|_| ImportRefused::SignFailed)?;
        let stored = self.import_signing_key(Secret::new(armored), passphrase, label)?;
        Ok((stored, public))
    }
}
