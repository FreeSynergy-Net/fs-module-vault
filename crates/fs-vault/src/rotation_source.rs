//! What a rotation reads from an open record vault.
//!
//! Pattern: Value Object (parameter object) – the three things a rotation needs, taken once from the open vault.

use std::sync::Arc;

use fs_objects::v5::Store;
use fs_vault_envelope::KeyFileText;

use crate::seal::ValueSeal;

/// What a rotation reads from an open record vault: the store and the seal (clones), and the text of `vault.key` this open used.
pub struct RotationSource {
    pub(crate) store: Arc<Store>,
    pub(crate) seal: Arc<ValueSeal>,
    pub(crate) record: KeyFileText,
}

impl RotationSource {
    /// The store (for the rows of the swap: feature `testing`).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// The seal (for the rows of the swap: feature `testing`).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn seal(&self) -> &Arc<ValueSeal> {
        &self.seal
    }
}
