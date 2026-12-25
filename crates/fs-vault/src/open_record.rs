//! `open_record`: the open of a vault whose file key and identity live in `vault.key` (H1 of the vault wave (a)+(b)).
//!
//! Pattern: Template method over the files – the FILES decide the way (O2): `vault.key` present = this path; a db without `vault.key` is refused
//! (`KeyFileMissing`), never opened by another way and never given a new key. The identity is unsealed ONCE; the db is opened with the file key of the
//! record; the binding row is judged BEFORE any vault row is read; a stop of a rotation is finished or cleaned under the one start lock (W6-M4).
//!
//! Create (O1): the record is written as `vault.key.new` first, the db is made with its binding row, and only then `vault.key.new` is renamed to
//! `vault.key` (folder flushed). A `vault.key` is NEVER deleted by the open: a key file without its db is refused (`KeyFileOrphan`); only a leftover
//! `vault.key.new` WITHOUT a db is removed.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use fs_kernel_types::Secret;
use fs_objects::v5::Store;
use fs_vault_envelope::{Ask, DbBinding, KeyFileText, KeyRecord, UnsealRefusal, Unsealer};

use crate::create::Create;
use crate::db_binding::{self, Verdict, judge};
use crate::key_file::{KEY_FILE, KeyFileError, KeyFolder, NEW_FILE, create_private};
use crate::key_swap::{NEW_DB_FILE, install_db};
use crate::open::{OpenError, Opened, open_failed};
use crate::root_key::{RootKey, VaultFileKey};
use crate::seal::ValueSeal;
use crate::start_lock::StartLock;
use crate::store_v5::V5Entries;
use crate::tables::DOMAIN;

fn key_file(e: KeyFileError) -> OpenError {
    OpenError::KeyFile(e)
}

/// Open (or, under [`Create::May`], make) the vault at `path` whose record is `vault.key` beside it.
///
/// # Errors
/// [`OpenError`]: `Missing` for a missing db under [`Create::Never`]; `KeyFileMissing` for a db without `vault.key`; `KeyFileOrphan` for a
/// `vault.key` without its db; `WayDiffers` for a record of another way; `Unseal` (one refusal) for a wrong passphrase or a damaged record;
/// `KeyFile(Binding)` for a record that does not name this db and generation; `Busy`; `Store`; `Io`.
pub async fn open_record(
    path: &Path,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
    create: Create,
    wait: Duration,
) -> Result<Opened, OpenError> {
    let dir = path
        .parent()
        .ok_or_else(|| OpenError::Io("no folder".into()))?;
    let folder = KeyFolder::new(dir);
    // A chosen place that holds nothing of a vault is refused BEFORE the lock: no lock file, nothing is made there.
    if create == Create::Never {
        let nothing = [path.to_path_buf(), dir.join(KEY_FILE), dir.join(NEW_FILE)]
            .iter()
            .all(|p| !p.try_exists().unwrap_or(true));
        if nothing {
            return Err(OpenError::Missing);
        }
    }
    let lock = StartLock::acquire(path, wait).await?;
    let io = |e: std::io::Error| OpenError::Io(e.to_string());
    let db_there = path.try_exists().map_err(io)?;
    folder.clean_temps().map_err(key_file)?;
    let key = folder.read(KEY_FILE).map_err(key_file)?;
    match (key, db_there) {
        (Some(_), false) => Err(OpenError::KeyFileOrphan),
        (None, false) => {
            // Only a leftover `vault.key.new` without a db may be cleaned (O1).
            folder.remove(NEW_FILE).map_err(key_file)?;
            remove_half_made_db(&folder)?;
            if create == Create::Never {
                return Err(OpenError::Missing);
            }
            make(path, &folder, unsealer, ask, now, lock).await
        }
        (None, true) => {
            // A db made by `make` whose rename to `vault.key` was cut: the new record may finish it.
            let Some(text) = folder.read(NEW_FILE).map_err(key_file)? else {
                return Err(OpenError::KeyFileMissing);
            };
            let opened = open_with(path, &text, unsealer, ask, now, lock).await?;
            folder.rename(NEW_FILE, KEY_FILE).map_err(key_file)?;
            Ok(opened)
        }
        (Some(text), true) => {
            crate::open_settle::settle_open(path, &folder, &text, unsealer, ask, now, lock).await
        }
    }
}

pub(crate) async fn open_with(
    path: &Path,
    text: &KeyFileText,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
    lock: StartLock,
) -> Result<Opened, OpenError> {
    open_store(path, text, unsealer, ask, now)
        .await?
        .finish(lock)
        .await
}

/// A db opened with the key of a record, the binding judged, the identity ready: only the lock is missing from an [`Opened`].
pub(crate) struct Parts {
    pub(crate) store: Arc<Store>,
    pub(crate) seal: Arc<ValueSeal>,
    /// The folder of the files, the db id hash and the generation the open judged (for the counter mirror).
    pub(crate) folder: std::path::PathBuf,
    pub(crate) db_hash: String,
    pub(crate) generation: u64,
    /// The text of `vault.key` this open used: the sealed identity the password proof and the rotation read (the db has none).
    pub(crate) text: KeyFileText,
}

pub(crate) async fn open_store(
    path: &Path,
    text: &KeyFileText,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
) -> Result<Parts, OpenError> {
    if text.way != unsealer.key() {
        return Err(OpenError::WayDiffers);
    }
    let seal = ValueSeal::unseal_from_file(unsealer, &text.identity, ask)?;
    let record = seal
        .open_record(text)
        .map_err(|_| OpenError::Unseal(UnsealRefusal::Refused))?;
    open_db(path, &record, seal, text.clone(), now).await
}

/// The db at `path` opened with the file key of `record`, the binding judged BEFORE any vault row is read (W3-M1: no row is refused, never read as
/// "no check").
async fn open_db(
    path: &Path,
    record: &KeyRecord,
    seal: ValueSeal,
    text: KeyFileText,
    now: i64,
) -> Result<Parts, OpenError> {
    let key = RootKey::from_bytes(record.file_key().expose_secret().clone())
        .map_err(|_| OpenError::Unseal(UnsealRefusal::Refused))?;
    let name = path
        .to_str()
        .ok_or_else(|| OpenError::Store("path is not text".into()))?;
    let store = Store::open_encrypted(name, now, &VaultFileKey::new(key), "vault")
        .await
        .map_err(|e| open_failed(&e))?;
    store
        .register_domain(&DOMAIN, now)
        .await
        .map_err(|e| OpenError::Store(e.to_string()))?;
    let stored = db_binding::read(&store)
        .await
        .map_err(|_| OpenError::KeyFile(KeyFileError::Binding))?
        .ok_or(OpenError::KeyFile(KeyFileError::Binding))?;
    if judge(&stored, record.binding(), None) != Verdict::Ready {
        return Err(OpenError::KeyFile(KeyFileError::Binding));
    }
    Ok(Parts {
        store: Arc::new(store),
        seal: Arc::new(seal),
        folder: path
            .parent()
            .ok_or_else(|| OpenError::Io("no folder".into()))?
            .to_path_buf(),
        db_hash: stored.id_hash.clone(),
        generation: stored.generation,
        text,
    })
}

/// The temp db of a create that was cut before its rename (and its log files): never part of any state.
pub(crate) fn remove_half_made_db(folder: &KeyFolder) -> Result<(), OpenError> {
    for leftover in [NEW_DB_FILE, "vault.db.new-wal", "vault.db.new-shm"] {
        folder.remove(leftover).map_err(key_file)?;
    }
    Ok(())
}

/// Make a new vault (O1): the record as `vault.key.new`, the db under a TEMP name with its binding row (flushed, closed), the db renamed to `vault.db`,
/// and only then `vault.key.new` renamed to `vault.key`. A stop between any two steps leaves a state the open reads: before the db rename the temp db and
/// `vault.key.new` are cleaned together; after it `vault.key.new` beside the db finishes the create.
async fn make(
    path: &Path,
    folder: &KeyFolder,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
    lock: StartLock,
) -> Result<Opened, OpenError> {
    let seal = ValueSeal::generate();
    let sealed_identity = seal.seal_identity(unsealer, ask)?;
    let file_key = RootKey::random().map_err(OpenError::Source)?;
    let binding = DbBinding::fresh().map_err(|_| OpenError::Io("no OS randomness".into()))?;
    let record = KeyRecord::new(
        binding,
        unsealer.key(),
        Secret::new(file_key.expose().to_vec()),
    )
    .map_err(|_| OpenError::Store("record".into()))?;
    let db_hash = db_binding::hash_of(binding);
    let text = KeyFileText {
        way: unsealer.key().to_owned(),
        identity: sealed_identity,
        payload: seal
            .seal_record(&record)
            .map_err(|_| OpenError::Store("record".into()))?,
        counter: seal
            .record_counter(&db_hash, binding.generation, 0)
            .map_err(|_| OpenError::Store("record".into()))?,
    };
    folder.write(NEW_FILE, &text).map_err(key_file)?;
    let dir = path
        .parent()
        .ok_or_else(|| OpenError::Io("no folder".into()))?;
    let temp = dir.join(NEW_DB_FILE);
    // create-new, 0600: a leftover or a planted file of that name is never taken over.
    create_private(&temp).map_err(|e| OpenError::Io(e.to_string()))?;
    let name = temp
        .to_str()
        .ok_or_else(|| OpenError::Store("path is not text".into()))?;
    {
        let store = Store::open_encrypted(name, now, &VaultFileKey::new(file_key), "vault")
            .await
            .map_err(|e| open_failed(&e))?;
        store
            .register_domain(&DOMAIN, now)
            .await
            .map_err(|e| OpenError::Store(e.to_string()))?;
        db_binding::write(&store, binding)
            .await
            .map_err(|_| OpenError::KeyFile(KeyFileError::Binding))?;
        // The counter row of the new file: count 0, an empty log, no entries.
        let counted = async {
            let c = store.begin().await.map_err(|_| ())?;
            let guard = crate::row_guard::RowGuard::with_hash(&seal, &db_hash);
            let r = guard.counter_init(&c, 0).await.map_err(|_| ());
            c.finish(r.map_err(|()| fs_objects::v5::Error::Unavailable(String::new())))
                .await
                .map_err(|_| ())
        }
        .await;
        counted.map_err(|()| OpenError::Store("counter".into()))?;
        let entries = V5Entries::new(Arc::new(store), Arc::new(ValueSeal::generate()));
        if !entries.settle_log().await {
            return Err(OpenError::Store("log not truncated".into()));
        }
    }
    install_db(dir, &temp).map_err(key_file)?;
    folder.rename(NEW_FILE, KEY_FILE).map_err(key_file)?;
    open_db(path, &record, seal, text, now)
        .await?
        .finish(lock)
        .await
}
