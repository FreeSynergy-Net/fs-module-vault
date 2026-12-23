//! What the open of the vault file hands out: the store, the seal and the start lock ([`Opened`]), and the error word of a failed engine open.
//!
//! Pattern: Guard + Data holder – the open itself is `open_record` (the files decide the way, O2; a db without `vault.key` is refused, never given
//! a new key). The start lock goes out with the store ([`Opened`]) and lives as long as the [`crate::VaultCore`] that holds it: one core per file,
//! in this process and in any other.

use std::sync::Arc;

use fs_objects::v5::Store;
use fs_vault_envelope::{Ask, Unsealer};

use crate::seal::ValueSeal;
use crate::start_lock::StartLock;

pub use crate::open_error::OpenError;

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

/// What `open_record` hands out: the store and the start lock that must live as long as the core built on it.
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
