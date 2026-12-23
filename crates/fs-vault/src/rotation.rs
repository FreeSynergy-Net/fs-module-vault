//! The first half of a password change for a record vault: the NEW pair, made beside the old one (H3a package 2 of the vault wave (a)+(b)).
//!
//! Pattern: Copy-and-swap, first half – [`prepare`] asks the person for the new password FIRST (R4: cancel or timeout leaves every file as it
//! was), then makes a new identity, a new file key and the record of the NEXT generation, and copies every row of the open vault into a new file
//! `vault.db.new` (`compaction::copy_into`: the keys of the values are wrapped to the new identity, the binding row says generation + 1). It writes
//! no `vault.key.next` and renames nothing: the swap (`key_swap::{write_next, install_db, finish}`) belongs to whoever has closed the old store (R2).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use fs_kernel_types::Secret;
use fs_objects::v5::Store;
use fs_vault_envelope::{Ask, KeyFileText, KeyRecord, UnsealRefusal, Unsealer};

use crate::compaction::copy_into;
use crate::key_file::{KeyFolder, create_private};
use crate::key_swap::{NEW_DB_FILE, finish, install_db, write_next};
use crate::open::{OpenError, Opened, open_failed};
use crate::root_key::{RootKey, VaultFileKey};
use crate::seal::ValueSeal;
use crate::store_v5::V5Entries;
use crate::tables::DOMAIN;

/// The new pair, ready for the swap: the new record text (to be written as `vault.key.next`) and the new db (`vault.db.new`, closed, log truncated).
pub struct Prepared {
    /// The record the next `vault.key` will hold: the NEW identity sealed by the new way, the record of generation + 1.
    pub next: KeyFileText,
    /// The new db file, complete and closed.
    pub new_db: PathBuf,
}

/// Make the new pair from an open record vault whose db is `path`. The old store stays open and untouched.
///
/// # Errors
/// `Unseal` when the person gave no new password or the way refused (nothing was written); `Store`/`Io` otherwise (the half-made new db is then
/// removed again); `KeyFileMissing` for a vault that was not opened by `open_record`.
pub async fn prepare(
    opened: &Opened,
    path: &Path,
    new_way: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
) -> Result<Prepared, OpenError> {
    let refused = || OpenError::Unseal(UnsealRefusal::Refused);
    let text = opened.record.as_ref().ok_or(OpenError::KeyFileMissing)?;
    let old = opened.seal.open_record(text).map_err(|_| refused())?;
    let next_binding = old.binding().rotated().map_err(|_| refused())?;
    // R4: the prompt for the new password runs BEFORE any file is written.
    let new_seal = ValueSeal::generate();
    let sealed = new_seal.seal_identity(new_way, ask)?;
    let file_key = RootKey::random().map_err(OpenError::Source)?;
    let record = KeyRecord::new(
        next_binding,
        new_way.key(),
        Secret::new(file_key.expose().to_vec()),
    )
    .map_err(|_| refused())?;
    let next = KeyFileText {
        way: new_way.key().to_owned(),
        identity: sealed,
        payload: new_seal.seal_record(&record).map_err(|_| refused())?,
    };
    let dir = path
        .parent()
        .ok_or_else(|| OpenError::Io("no folder".into()))?;
    let new_db = dir.join(NEW_DB_FILE);
    create_private(&new_db).map_err(|e| OpenError::Io(e.to_string()))?;
    let made = fill(&new_db, file_key, opened, &new_seal, next_binding, now).await;
    if made.is_err() {
        let _ = std::fs::remove_file(&new_db);
    }
    made?;
    Ok(Prepared { next, new_db })
}

async fn fill(
    new_db: &Path,
    file_key: RootKey,
    old: &Opened,
    new_seal: &ValueSeal,
    binding: fs_vault_envelope::DbBinding,
    now: i64,
) -> Result<(), OpenError> {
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
    copy_into(&old.store, &old.seal, &store, new_seal, binding)
        .await
        .map_err(|e| OpenError::Store(e.to_string()))?;
    // Truncate the log of the new file: `install_db` refuses a sidecar that holds frames (W6-M1).
    if !V5Entries::new(Arc::new(store), Arc::new(ValueSeal::generate()))
        .settle_log()
        .await
    {
        return Err(OpenError::Store("log not truncated".into()));
    }
    Ok(())
}

/// The second half of a password change: the swap, under the lock-out (A of JOINT 5). It CONSUMES the [`Opened`]: no core runs on it any more.
///
/// R2: every clone of the old store must be gone (`strong_count == 1`), else nothing is swapped and the new db is removed; the old log is truncated
/// before the old store closes. Then the three steps of `key_swap` run; the start lock is released at the end (R3: a fresh open can run) and the old
/// identity and file key are wiped with the dropped seal (R5). After `Ok` the vault is LOCKED: it is opened again with the NEW password.
///
/// # Errors
/// `Store("store in use")` when a clone of the store is still alive, `Store("log not truncated")`, `KeyFile(..)`/`Io` for a failed step. After a failure
/// before the first rename nothing of the old pair is changed; after a failed rename the next open settles the stop (`open_settle`).
pub async fn commit(opened: Opened, path: &Path, prepared: Prepared) -> Result<(), OpenError> {
    let dir = path
        .parent()
        .ok_or_else(|| OpenError::Io("no folder".into()))?;
    let (store, seal, lock) = opened.into_parts();
    let undo = |e: OpenError| {
        let _ = std::fs::remove_file(&prepared.new_db);
        e
    };
    if Arc::strong_count(&store) != 1 || Arc::strong_count(&seal) != 1 {
        return Err(undo(OpenError::Store("store in use".into())));
    }
    // The entries view is a temporary clone: it is dropped before the store closes.
    let truncated = V5Entries::new(store.clone(), seal.clone())
        .settle_log()
        .await;
    if !truncated {
        return Err(undo(OpenError::Store("log not truncated".into())));
    }
    drop((store, seal));
    let folder = KeyFolder::new(dir);
    write_next(&folder, &prepared.next).map_err(|e| undo(OpenError::KeyFile(e)))?;
    install_db(dir, &prepared.new_db).map_err(OpenError::KeyFile)?;
    finish(&folder).map_err(OpenError::KeyFile)?;
    drop(lock);
    Ok(())
}
