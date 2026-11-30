//! Linux: the freedesktop Secret Service over `zbus` (pure Rust, no libdbus, no openssl).
//!
//! Pattern: Adapter – keyring-core mit dem Store des Systems hinter `RootKeySource`; genau EIN Eintrag je Person und
//! Gerät (der Schlüssel der Tresor-Datei).

use std::sync::Arc;

use fs_vault::root_key::SourceError;
use keyring_core::CredentialStore;

/// Pattern: Adapter – the store crate behind keyring-core's `CredentialStore`.
pub fn store() -> Result<Arc<CredentialStore>, SourceError> {
    let s = zbus_secret_service_keyring_store::Store::new()
        .map_err(|_| SourceError::Unavailable("no Secret Service on the session bus".into()))?;
    Ok(s)
}
