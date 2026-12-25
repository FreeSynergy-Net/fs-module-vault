//! Making the new pair of a rotation: the new record and the copy of every row into `vault.db.new`.
//!
//! Pattern: Builder (the second half of `prepare`, run once the new identity is sealed).

use std::path::Path;
use std::sync::Arc;

use fs_kernel_types::Secret;
use fs_objects::v5::Store;
use fs_vault_envelope::{KeyFileText, KeyRecord, UnsealRefusal};

use crate::compaction::{ChangeMarker, copy_into};
use crate::db_binding;
use crate::key_file::create_private;
use crate::key_swap::NEW_DB_FILE;
use crate::open::{OpenError, open_failed};
use crate::root_key::{RootKey, VaultFileKey};
use crate::rotation::Prepared;
use crate::rotation_source::RotationSource;
use crate::seal::ValueSeal;
use crate::store_v5::V5Entries;
use crate::tables::DOMAIN;

/// Make the new pair from an open record vault whose db is `path` (the new identity already sealed by the new way). The old store stays open.
pub(super) async fn build(
    src: &RotationSource,
    path: &Path,
    new_seal: &ValueSeal,
    sealed: fs_vault_envelope::SealedIdentity,
    way: &str,
    now: i64,
) -> Result<Prepared, OpenError> {
    let refused = || OpenError::Unseal(UnsealRefusal::Refused);
    let text = &src.record;
    let old = src.seal.open_record(text).map_err(|_| refused())?;
    let next_binding = old.binding().rotated().map_err(|_| refused())?;
    let file_key = RootKey::random().map_err(OpenError::Source)?;
    let record = KeyRecord::new(next_binding, way, Secret::new(file_key.expose().to_vec()))
        .map_err(|_| refused())?;
    // The rotation is a counted write: the new file and the new record both say the old count plus one (the count never starts again).
    let writes = crate::counter::current(&src.store, &src.seal)
        .await
        .map_err(|_| refused())?
        .checked_add(1)
        .ok_or_else(refused)?;
    let next = KeyFileText {
        way: way.to_owned(),
        identity: sealed,
        payload: new_seal.seal_record(&record).map_err(|_| refused())?,
        counter: new_seal
            .record_counter(
                &db_binding::hash_of(next_binding),
                next_binding.generation,
                writes,
            )
            .map_err(|_| refused())?,
    };
    let dir = path
        .parent()
        .ok_or_else(|| OpenError::Io("no folder".into()))?;
    let new_db = dir.join(NEW_DB_FILE);
    create_private(&new_db).map_err(|e| OpenError::Io(e.to_string()))?;
    let from = db_binding::read(&src.store)
        .await
        .ok()
        .flatten()
        .ok_or(OpenError::KeyFile(crate::key_file::KeyFileError::Binding))?;
    let made = fill(&new_db, file_key, src, new_seal, next_binding, now).await;
    if made.is_err() {
        let _ = std::fs::remove_file(&new_db);
    }
    let marker = made?;
    Ok(Prepared::made(next, new_db, marker, from))
}

async fn fill(
    new_db: &Path,
    file_key: RootKey,
    old: &RotationSource,
    new_seal: &ValueSeal,
    binding: fs_vault_envelope::DbBinding,
    now: i64,
) -> Result<ChangeMarker, OpenError> {
    let name = new_db
        .to_str()
        .ok_or_else(|| OpenError::Store("path is not text".into()))?;
    let store = Store::open_encrypted(name, now, &VaultFileKey::new(file_key), "vault")
        .await
        .map_err(|e| open_failed(&e))?;
    store
        .register_domain(&DOMAIN, now)
        .await
        .map_err(|e| OpenError::Store(e.to_string()))?;
    let (_, marker) = copy_into(&old.store, &old.seal, &store, new_seal, binding)
        .await
        .map_err(|e| OpenError::Store(e.to_string()))?;
    // Truncate the log of the new file: `install_db` refuses a sidecar that holds frames (W6-M1).
    if !V5Entries::new(Arc::new(store), Arc::new(ValueSeal::generate()))
        .settle_log()
        .await
    {
        return Err(OpenError::Store("log not truncated".into()));
    }
    Ok(marker)
}
