//! Open the vault file, or make it: the one function and its table.
//!
//! Pattern: Template method – the fixed order take the start lock, fetch key, check the file, open encrypted, register
//! the tables; the variants (lock busy / no file / no key / wrong key / plaintext file / I/O or engine error) all end
//! in a refusal or a store, never in a silent new key. The start lock goes out with the store ([`Opened`]) and lives
//! as long as the [`crate::VaultCore`] that holds it: one core per file, in this process and in any other.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use fs_objects::v5::Store;
use fs_vault_envelope::{Ask, Unsealer};

use crate::create::Create;
use crate::old_shapes::{refuse_plain_identity, refuse_plain_values};
use crate::resolve::resolve_key;
use crate::root_key::{KeyAccount, RootKeySource, VaultFileKey};
use crate::seal::ValueSeal;
use crate::start_lock::{DEFAULT_WAIT, StartLock};
use crate::store_v5::V5Entries;
use crate::tables::DOMAIN;

pub use crate::open_error::OpenError;

/// The first 16 bytes of every plain `SQLite` file.
const PLAIN_HEADER: &[u8; 16] = b"SQLite format 3\0";

fn is_plaintext(path: &Path) -> bool {
    let mut head = [0_u8; 16];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && &head == PLAIN_HEADER
}

/// Only a failed decryption is the key's fault; every other engine message (damaged, short, locked) is `Store`, so
/// no screen may offer "new key" (= data loss) for a file that merely cannot be read now.
pub(crate) fn open_failed(e: &impl std::fmt::Display) -> OpenError {
    let msg = e.to_string();
    if msg.to_lowercase().contains("decryption failed") {
        OpenError::KeyWrong
    } else {
        OpenError::Store(msg)
    }
}

/// What `open_or_init` hands out: the store and the start lock that must live as long as the core built on it.
///
/// Pattern: Guard + Data holder – the lock rides along with the store; [`crate::VaultCore::open`] consumes it, so the
/// lock and every store clone fall together with the core. The fields are private: nobody can keep a store clone
/// that outlives the core (K1 of the review).
pub struct Opened {
    pub(crate) store: Arc<Store>,
    pub(crate) seal: Arc<ValueSeal>,
    lock: StartLock,
    log_truncated: bool,
    /// The text of `vault.key` when the file was opened by `open_record` (the sealed identity lives there); `None` for the old open path.
    pub(crate) record: Option<fs_vault_envelope::KeyFileText>,
}

impl Opened {
    pub(crate) fn from_parts(
        store: Arc<Store>,
        seal: Arc<ValueSeal>,
        lock: StartLock,
        log_truncated: bool,
        record: Option<fs_vault_envelope::KeyFileText>,
    ) -> Self {
        Self {
            store,
            seal,
            lock,
            log_truncated,
            record,
        }
    }

    /// `false` when the write-ahead log was busy at the open (a second reader held it): the old sealed bytes may still be in the log until the
    /// next start tries again. The open itself succeeded; this is a named state, never a refusal.
    #[must_use]
    pub fn log_truncated(&self) -> bool {
        self.log_truncated
    }

    pub(crate) fn into_parts(self) -> (Arc<Store>, Arc<ValueSeal>, StartLock) {
        (self.store, self.seal, self.lock)
    }

    /// Seal the identity of the file again under another way (the values stay readable; only the way to open them
    /// changes). The file was opened with the way that sealed it, so the old way has proven itself already.
    ///
    /// # Errors
    /// `Unseal` when the new way refuses (no person, key store unreachable); `Store`.
    pub async fn change_way(
        &self,
        unsealer: &dyn Unsealer,
        ask: &dyn Ask,
    ) -> Result<(), OpenError> {
        // W7: a record vault keeps its identity in `vault.key`; sealing a new one into the db would leave the old password opening and proving.
        if self.record.is_some() {
            return Err(OpenError::RotateInstead);
        }
        self.seal.rewrap(&self.store, unsealer, ask).await
    }

    /// What a rotation reads from this open record vault (clones of the store and the seal, the `vault.key` text); `None` for a vault of the old path.
    #[must_use]
    pub fn rotation_source(&self) -> Option<crate::rotation::RotationSource> {
        Some(crate::rotation::RotationSource {
            store: self.store.clone(),
            seal: self.seal.clone(),
            record: self.record.clone()?,
        })
    }

    /// The seal of the file, for tests that build a repository of their own (feature `testing`).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn seal(&self) -> &Arc<ValueSeal> {
        &self.seal
    }

    /// The store, for tests that look into the file (feature `testing`, never in the service binary).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Give up the store and keep the lock (tests of the lock with own parts).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn into_lock(self) -> StartLock {
        self.lock
    }
}

/// | lock | file | key in the source | result |
/// |---|---|---|---|
/// | held by another | any | any | `Busy` after the wait (default 30 s) |
/// | free | missing | missing | `create`, new encrypted file |
/// | free | missing | there | use it, new file |
/// | free | there | missing | `KeyMissing` |
/// | free | there, plain | there | `Plaintext` |
/// | free | there | there, wrong | `KeyWrong` |
/// | free | there | there | open, then the identity is opened by the way handed in |
/// | free | existence or file creation fails (I/O) | any | `Io`, no key made |
/// | free | there, damaged or engine says no (not decryption) | there | `Store` |
///
/// The identity of the sealed values is stored ONLY sealed by `unsealer` (the active way of the unseal profile; the
/// caller finds it in its registry and hands in `ask`, the way to the person). Under the passphrase way `NoPerson`
/// is refused as `Unseal(NoPerson)`; a file sealed by another way is `WayDiffers`; a file with an identity in the
/// clear is `PlainIdentity` (refused, untouched).
///
/// The lock lives in the result: hold it as long as the vault is in use.
///
/// # Errors
/// [`OpenError`].
pub async fn open_or_init(
    path: &Path,
    account: &KeyAccount,
    source: &dyn RootKeySource,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
) -> Result<Opened, OpenError> {
    open_or_init_within(path, account, source, unsealer, ask, now, DEFAULT_WAIT).await
}

/// [`open_or_init`] with an own cap for the wait on the start lock.
///
/// # Errors
/// [`OpenError`]; `Busy` when the lock is not free within `wait`.
pub async fn open_or_init_within(
    path: &Path,
    account: &KeyAccount,
    source: &dyn RootKeySource,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
    wait: std::time::Duration,
) -> Result<Opened, OpenError> {
    open_within(path, account, source, unsealer, ask, now, Create::May, wait).await
}

/// [`open_or_init_within`] with the policy of making a new vault: [`Create::Never`] refuses a missing file as
/// [`OpenError::Missing`] under the start lock, before any key is fetched or made and before any file is created.
///
/// Honest limit: the file can still be removed by a program of the same OS user in the short time between this check and the
/// engine opening it; that is the same-user limit of the whole vault (D8), not closed here.
///
/// # Errors
/// [`OpenError`]; `Missing` for a missing file under [`Create::Never`].
#[allow(clippy::too_many_arguments)] // one open: the file, who, the key, the way, the person, the clock, the policy, the wait
pub async fn open_within(
    path: &Path,
    account: &KeyAccount,
    source: &dyn RootKeySource,
    unsealer: &dyn Unsealer,
    ask: &dyn Ask,
    now: i64,
    create: Create,
    wait: std::time::Duration,
) -> Result<Opened, OpenError> {
    // A first look, only so that a refusal makes not even a lock file; the one that counts is made again under the lock.
    if create == Create::Never
        && !path
            .try_exists()
            .map_err(|e| OpenError::Io(e.to_string()))?
    {
        return Err(OpenError::Missing);
    }
    let lock = StartLock::acquire(path, wait).await?;
    let (exists, key) = resolve_key(path, account, source, create)?;
    if exists && is_plaintext(path) {
        return Err(OpenError::Plaintext);
    }
    let name = path
        .to_str()
        .ok_or_else(|| OpenError::Store("path is not text".into()))?;
    let keys = VaultFileKey::new(key);
    let store = Store::open_encrypted(name, now, &keys, "vault")
        .await
        .map_err(|e| open_failed(&e))?;
    refuse_plain_values(&store).await?;
    refuse_plain_identity(&store).await?;
    store
        .register_domain(&DOMAIN, now)
        .await
        .map_err(|e| OpenError::Store(e.to_string()))?;
    let seal = ValueSeal::load_or_make(&store, unsealer, ask).await?;
    let (store, seal) = (Arc::new(store), Arc::new(seal));
    // Every value gets its own key (K-09, R7): the pass runs right after the unseal, before anyone reads; a failure refuses the open.
    let entries = V5Entries::new(store.clone(), seal.clone());
    entries
        .reseal_legacy()
        .await
        .map_err(|_| OpenError::Store("entry keys: a value could not be sealed again".into()))?;
    // The old ciphertext leaves the log now; a busy log is tried again at the next start and never refuses the open (K5 on R2).
    let log_truncated = entries.settle_log().await;
    Ok(Opened {
        store,
        seal,
        lock,
        log_truncated,
        record: None,
    })
}
