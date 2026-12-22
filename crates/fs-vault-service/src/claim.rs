//! The claim of a typed secret by the door of the module it was typed for.
//!
//! Pattern: Command - the door's power first (a door without it learns nothing), then the core, which holds the target (door AND command).
//! The person-started check was made by the host decorator before the call crossed the socket (the stamp never does).

use fs_kernel_interfaces::object::Stamped;
use fs_kernel_interfaces::vault::{AccessKind, VaultAction, VaultDenied};
use fs_kernel_types::SecretId as WireId;

use crate::bridge;
use crate::shared::Shared;

/// The door `access` claims `id` for the command of `stamped` (the host's stamped command key, which the wire carries). A door without the
/// power learns nothing.
///
/// # Errors
/// `no-access` for everything that is not a clean claim (the vault never says why).
pub(crate) async fn claimed(
    shared: &Shared,
    access: &AccessKind,
    id: &WireId,
    stamped: &Stamped,
) -> Result<(), VaultDenied> {
    if !access.may(VaultAction::ClaimInput) {
        return Err(VaultDenied::no_access());
    }
    shared
        .core
        .claim_input(access, bridge::id_in(id), &stamped.command().what.command)
        .await
        .map_err(|e| bridge::denied(&e))
}
