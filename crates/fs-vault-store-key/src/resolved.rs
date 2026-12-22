//! [`ResolvedStoreKey`]: the leased key, as the `KeyProvider` of ONE store.
//!
//! Pattern: Adapter (`KeyProvider`) over a value that wipes itself - the bytes sit in a zeroizing buffer and are
//! never printed, cloned or written; the only copy that leaves is the `EncryptionKey` that `key_for` hands to
//! fs-objects (it owns that one; honest limit: its memory is not ours to wipe).

use fs_kernel_interfaces::vault::VaultDenied;
use fs_kernel_types::Secret;
use fs_objects::{Cipher, EncryptionKey, KeyProvider};

use crate::StoreName;

/// Why no key came.
#[derive(Debug, thiserror::Error)]
pub enum StoreKeyError {
    /// The vault refused the lease. The store stays closed.
    #[error("the vault refused the store key: {0:?}")]
    Denied(VaultDenied),
    /// The purpose word did not parse (a bug of this crate).
    #[error("the purpose of a store key is not formed")]
    PurposeNotFormed,
    /// The leased value is not a key of the length the cipher needs.
    #[error("the leased value is not a store key")]
    NotAKey,
}

/// The key of one store. Not `Clone`; wiped when dropped.
pub struct ResolvedStoreKey {
    store: StoreName,
    bytes: Secret<Vec<u8>>,
}

impl ResolvedStoreKey {
    pub(crate) fn from_material(
        store: StoreName,
        bytes: Secret<Vec<u8>>,
    ) -> Result<Self, StoreKeyError> {
        if bytes.expose_secret().len() != Cipher::Aes256Gcm.key_len() {
            return Err(StoreKeyError::NotAKey);
        }
        Ok(Self { store, bytes })
    }
}

impl std::fmt::Debug for ResolvedStoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedStoreKey")
            .field("store", &self.store)
            .field("key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl KeyProvider for ResolvedStoreKey {
    fn key_for(&self, store_name: &str) -> fs_objects::Result<EncryptionKey> {
        if !self.store.is(store_name) {
            return Err(fs_objects::Error::Key(
                "this key is for another store".to_owned(),
            ));
        }
        EncryptionKey::new(Cipher::Aes256Gcm, self.bytes.expose_secret().clone())
    }
}
