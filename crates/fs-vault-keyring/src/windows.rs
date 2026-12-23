//! Windows: the Credential Manager (DPAPI, one key per Windows user).
//!
//! Pattern: Adapter – keyring-core with the store of the system behind the keyring way; exactly ONE entry per person and
//! device (the identity secret of the vault).

use std::sync::Arc;

use fs_vault::root_key::SourceError;
use keyring_core::CredentialStore;

/// Pattern: Adapter – the store crate behind keyring-core's `CredentialStore`.
pub fn store() -> Result<Arc<CredentialStore>, SourceError> {
    let s = windows_native_keyring_store::Store::new()
        .map_err(|_| SourceError::Unavailable("Credential Manager not reachable".into()))?;
    Ok(s)
}
