//! The fresh proof in front of "change how the vault is opened".
//!
//! Pattern: Facade over [`Consent`](crate::consent::Consent) - the act is on the vault itself (no entry): the sentence names the vault
//! (the label is data, `vault_label` of the prompt words) and the door that asks.

use fs_kernel_interfaces::vault::{VaultAction, VaultDenied};
use fs_vault::{AccessKind, Spent, Verb};

use crate::consent::Wanted;
use crate::shared::Shared;

/// The person confirms the change NOW, or it is refused. The door's own power is checked FIRST: a door that may not change the way never
/// makes the person type the password.
///
/// # Errors
/// `no-access` when the door has no such power, the words are missing or management is absent; `not-yet` when the person did not prove.
pub(crate) async fn confirmed(shared: &Shared, access: &AccessKind) -> Result<Spent, VaultDenied> {
    if !access.may(VaultAction::ChangeWay) {
        return Err(VaultDenied::no_access());
    }
    let door = access.name().ok_or_else(VaultDenied::no_access)?.clone();
    let label = crate::prompt_texts::vault_label(crate::prompt_texts::SHIPPED)
        .ok_or_else(VaultDenied::no_access)?;
    let spent = shared
        .consent
        .require(Wanted {
            verb: Verb::ChangeWay,
            entry: None,
            kind: None,
            label,
            door: door.clone(),
            connection: shared.connection,
            peer: shared.peer.clone(),
            asker: door,
        })
        .await?;
    crate::peer_watch::after_the_wait(&*shared.peer_guard)?;
    Ok(spent)
}
