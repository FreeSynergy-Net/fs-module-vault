//! The pass after the first unseal that gives every legacy value its own key (K-09, R7).
//!
//! Pattern: Migration (one way, per entry, resumable): a row made before the entry keys has no wrapped key; it is opened with the vault identity
//! and sealed again under a fresh key of its own, in ONE transaction per entry. A pending value is sealed again the same way. No dual format is
//! kept: after the pass no row without a wrapped key is left, and an entry that is not written again is migrated too, so its Forget erases a key.

use fs_kernel_types::SecretId;
use fs_objects::v5::codec::{get_id, id_value};
use fs_vault_envelope::Binding;

use crate::repository::RepoError;
use crate::store_v5::{V5Entries, err, int_of, sealed_of, sealed_text, version_of, wrapped_text};

impl V5Entries {
    /// Seal every value that has no wrapped key again under its own key. Returns how many entries were migrated.
    ///
    /// # Errors
    /// `Store` (no detail) when a value cannot be opened or written: the open of the vault then fails, never half-migrated (a failed entry stays
    /// as it was, the next start tries again).
    pub async fn reseal_legacy(&self) -> Result<usize, RepoError> {
        let rows = {
            let c = self.store.read().await;
            c.query(
                "SELECT entry, sealed, version, pending FROM vault_value WHERE wrapped IS NULL",
                Vec::new(),
            )
            .await
            .map_err(|e| err(&e))?
        };
        let mut migrated = 0;
        for r in &rows {
            let id = SecretId::new(get_id(r, 0).map_err(|e| err(&e))?);
            let version = version_of(r.get(2))?;
            let Some(sealed) = sealed_of(r.get(1))? else {
                continue;
            };
            let value = self.seal.open(Binding::new(id, version), &sealed)?;
            let (now, wrapped) = self.seal.seal_entry(Binding::new(id, version), &value)?;
            let mut statements = vec![(
                "UPDATE vault_value SET sealed = ?, wrapped = ? WHERE entry = ? AND version = ? AND wrapped IS NULL",
                vec![
                    sealed_text(&now),
                    wrapped_text(&wrapped),
                    id_value(id.object_id()),
                    int_of(version),
                ],
            )];
            if let Some(pending) = sealed_of(r.get(3))? {
                let next = version.next().ok_or(RepoError::VersionEnd)?;
                let value = self.seal.open(Binding::new(id, next), &pending)?;
                let (later, wrapped) = self.seal.seal_entry(Binding::new(id, next), &value)?;
                statements.push((
                    "UPDATE vault_value SET pending = ?, pending_wrapped = ? WHERE entry = ? AND version = ?",
                    vec![
                        sealed_text(&later),
                        wrapped_text(&wrapped),
                        id_value(id.object_id()),
                        int_of(version),
                    ],
                ));
            }
            self.tx(statements).await?;
            migrated += 1;
        }
        // The old root-sealed ciphertext of the migrated values lives in the log until it is truncated (advisor 3 K2, advisor 4 K3).
        if migrated > 0 {
            self.checkpoint().await?;
        }
        Ok(migrated)
    }
}
