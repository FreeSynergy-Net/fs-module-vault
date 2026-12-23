//! The fresh proof of presence in front of a verb of the served access.
//!
//! Pattern: Facade over `Consent` - what the person is asked is built here, from what the verb is about, once.

use fs_kernel_interfaces::vault::VaultDenied;
use fs_kernel_types::SecretId as WireId;
use fs_vault::{AccessName, Spent, Verb};

use crate::bridge;
use crate::consent::Wanted;
use crate::served_base::ServedAccess;

impl ServedAccess {
    /// A fresh proof of presence for `verb` on the entry `id`: the person sees the verb, the entry label and `door` (the door that is
    /// given consent for `allow`, else the door that asks). The door's own right for the verb is checked FIRST (a dry run, no line, no
    /// change), so a door the vault would refuse never makes the person type the password.
    pub(crate) async fn confirmed(
        &self,
        verb: Verb,
        id: &WireId,
        door: Option<&AccessName>,
    ) -> Result<Spent, VaultDenied> {
        let meta = self
            .shared
            .core
            .preview(verb, &self.access, *id)
            .await
            .map_err(|e| bridge::denied(&e))?;
        let door = door
            .or_else(|| self.access.name())
            .ok_or_else(VaultDenied::no_access)?
            .clone();
        let spent = self
            .shared
            .consent
            .require(Wanted {
                verb,
                entry: Some(*id),
                kind: None,
                label: meta.label,
                door,
                connection: self.shared.connection,
                peer: self.shared.peer.clone(),
                asker: self
                    .access
                    .name()
                    .ok_or_else(VaultDenied::no_access)?
                    .clone(),
            })
            .await?;
        crate::peer_watch::after_the_wait(&*self.shared.peer_guard)?;
        Ok(spent)
    }

    /// The proof of a `generate` of a bound kind: bound to the verb, the kind and the door that asks.
    pub(crate) async fn confirmed_new(
        &self,
        new: &fs_vault::NewEntry,
        door: AccessName,
    ) -> Result<Spent, VaultDenied> {
        let spent = self
            .shared
            .consent
            .require(Wanted {
                verb: Verb::Generate,
                entry: None,
                kind: Some(new.kind.clone()),
                label: new.label.clone(),
                asker: door.clone(),
                door,
                connection: self.shared.connection,
                peer: self.shared.peer.clone(),
            })
            .await?;
        crate::peer_watch::after_the_wait(&*self.shared.peer_guard)?;
        Ok(spent)
    }
}
