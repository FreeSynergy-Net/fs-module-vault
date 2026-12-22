//! The client side of a store key: a module gets the key of its OWN encrypted store from the vault.
//!
//! Pattern: Adapter - the vault's `VaultAccess` (a one-use lease) seen as the `KeyProvider` that
//! `Store::open_encrypted` takes. No new key trait (advisors 1 + 2, 22.12.2026).
//!
//! What this crate does NOT do: it never generates, lists or sets a key. The key is made by a person-started
//! workflow that binds the entry to the module's door; the module only leases it, with its own door, for the
//! purpose `store-key`. The vault checks that door and that purpose (not this crate). A refused lease, a locked
//! vault or an expired lease means the store stays closed: there is no unencrypted fallback and no cached key
//! that survives a refusal.

mod resolved;
mod store_name;

pub use resolved::{ResolvedStoreKey, StoreKeyError};
pub use store_name::StoreName;

use fs_kernel_interfaces::object::Stamped;
use fs_kernel_interfaces::vault::{Purpose, VaultAccess};
use fs_kernel_types::{CheckedName, SecretId};

/// The word of the purpose a store key is leased for.
const PURPOSE: &str = "store-key";

/// Lease the key of the store `store` from the vault, once, and hold it for opening that store.
///
/// `id` is the reference the module's settings hold (not a secret). `stamped` is the module's own stamp: the
/// vault takes the door from it.
///
/// # Errors
/// [`StoreKeyError::Denied`]: the vault refused (locked, not this door's entry, lease used or over). The
/// store must stay closed.
pub async fn resolve(
    access: &dyn VaultAccess,
    id: &SecretId,
    store: StoreName,
    stamped: &Stamped,
) -> Result<ResolvedStoreKey, StoreKeyError> {
    let purpose = Purpose::parse(PURPOSE).map_err(|_| StoreKeyError::PurposeNotFormed)?;
    let lease = access
        .lease(id, &purpose, stamped)
        .await
        .map_err(StoreKeyError::Denied)?;
    let material = lease.material().await.map_err(StoreKeyError::Denied)?;
    ResolvedStoreKey::from_material(store, material)
}
