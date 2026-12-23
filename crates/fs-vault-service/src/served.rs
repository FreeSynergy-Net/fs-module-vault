//! The capability of ONE introduced connection: every value method of the vault lives here and nowhere else.
//!
//! Pattern: Proxy (Capability) - made by `ServedRoot::introduce` only, bound to the [`AccessKind`] the vault resolved itself.
//! Every method asks the core, which asks the door's rules and writes the audit line (door-name column) first.
//!
//! HONEST LIMIT (CUT D8, R1): the `&Stamped` of each method is made by the door of the HOST process and never crosses the socket,
//! so the service cannot judge it. The host Decorator (`HostVaultAccess`) answers everything that needs a stamp (in person, run
//! line, stamp window) BEFORE the call arrives; this object ignores the stamp and trusts the introduction exactly as far as D8
//! says: a program of the same operating-system user can introduce itself as any access the installed catalogs declare, including the vault's own management field, give itself consent and read the values. No `Stamped` is invented here.

use std::cell::Cell;
use std::rc::Rc;

use async_trait::async_trait;
use fs_kernel_interfaces::object::Stamped;
use fs_kernel_interfaces::vault::{
    AccessKind, AccessName, EntryMeta as WireMeta, Lease as WireLease, NewEntry as WireNew,
    Purpose, SecretField, VaultAccess, VaultAction, VaultDenied,
};
use fs_kernel_types::{Secret as WireSecret, SecretId as WireId};
use fs_vault::Verb;

use crate::bridge;
use crate::field::{InputSink, RotateSink};
use crate::lease_source::{EndsAt, OneUse};
use crate::peer_watch::releases_nothing;

use crate::shared::Shared;

/// Pattern: Proxy (Capability) - one access, for one resolved kind.
pub struct ServedAccess {
    pub(crate) shared: Shared,
    pub(crate) access: AccessKind,
    /// Set when this access is dropped: every lease it made ends with it.
    closed: Rc<Cell<bool>>,
}

impl ServedAccess {
    /// The access of one resolved kind.
    #[must_use]
    pub fn new(shared: Shared, access: AccessKind) -> Self {
        Self {
            shared,
            access,
            closed: Rc::new(Cell::new(false)),
        }
    }

    /// Before every call that releases or changes material the peer must still be the process and program that connected (an `exec` keeps the socket); the
    /// answer is a stranger's. Only `peer_watch::releases_nothing` skips it; every call names its action here as its first line.
    fn looked(&self, action: VaultAction) -> Result<(), VaultDenied> {
        if !releases_nothing(action) && !self.shared.peer_guard.unchanged() {
            return Err(VaultDenied::no_access());
        }
        Ok(())
    }

    /// A kind without the power for `action` learns nothing: refused before any entry is looked at.
    fn power(&self, action: VaultAction) -> Result<(), VaultDenied> {
        self.looked(action)?;
        if self.access.may(action) {
            Ok(())
        } else {
            Err(VaultDenied::no_access())
        }
    }

    fn sink(&self, id: Option<WireId>, new: Option<fs_vault::NewEntry>) -> crate::field::Parts {
        crate::field::Parts {
            core: self.shared.core.clone(),
            access: self.access.clone(),
            id,
            new,
            target: None,
            guard: self.shared.peer_guard.clone(),
        }
    }
}

impl Drop for ServedAccess {
    fn drop(&mut self) {
        self.closed.set(true);
    }
}

#[async_trait(?Send)]
impl VaultAccess for ServedAccess {
    async fn lease(
        &self,
        id: &WireId,
        purpose: &Purpose,
        _stamped: &Stamped,
    ) -> Result<WireLease, VaultDenied> {
        self.looked(VaultAction::Lease)?;
        let purpose = bridge::purpose_in(purpose)?;
        let core = &self.shared.core;
        // The pace of the door (K-17): over its count in the window it hears `not-yet`, before the vault is asked anything.
        crate::lease_rate::within_pace(
            &*self.shared.life,
            self.access.name(),
            self.shared.clock.now().millis(),
        )?;
        let shared = &self.shared;
        let granted = |m: &fs_vault::EntryMeta| {
            // A key bound to one door: the leasing door must still be installed with this kind (checked again at EVERY lease).
            let kind = fs_vault::entry_kind(m.kind.as_str());
            match (self.access.name(), kind) {
                (Some(name), Some(kind)) => {
                    crate::bound_door::still_granted(&*shared.catalog, &shared.edge, name, &kind)
                }
                _ => false,
            }
        };
        let lease = core
            .lease_bound(&self.access, *id, purpose, &granted)
            .await
            .map_err(|e| bridge::denied(&e))?;
        let life = self.shared.life.life().millis();
        let ends = EndsAt::after(self.shared.clock.now().millis(), life);
        let source = OneUse::new(
            core.clone(),
            lease,
            ends,
            self.shared.clock.clone(),
            self.closed.clone(),
            self.shared.flaws,
            self.shared.peer_guard.clone(),
        );
        Ok(WireLease::from_source(Box::new(source)))
    }

    async fn show_once(
        &self,
        id: &WireId,
        _stamped: &Stamped,
    ) -> Result<WireSecret<Vec<u8>>, VaultDenied> {
        self.looked(VaultAction::ShowOnce)?;
        // A fresh proof first (the person sees WHAT is shown and to whom), then the core marks the entry shown and reads the value.
        let proof = self.confirmed(Verb::ShowOnce, id, None).await?;
        let value = self
            .shared
            .core
            .show_once(&self.access, *id, proof)
            .await
            .map_err(|e| bridge::denied(&e))?;
        Ok(bridge::secret_out(&value))
    }

    async fn input(&self, entry: &WireNew, _: &Stamped) -> Result<SecretField, VaultDenied> {
        self.power(VaultAction::Input)?;
        let new = bridge::new_entry_in(entry)?;
        let mut parts = self.sink(None, Some(new));
        parts.target = bridge::target_in(entry);
        Ok(SecretField::from_sink(Box::new(InputSink::new(parts))))
    }

    async fn generate(
        &self,
        entry: &WireNew,
        bytes: u16,
        _: &Stamped,
    ) -> Result<WireId, VaultDenied> {
        self.looked(VaultAction::Generate)?;
        let new = bridge::new_entry_in(entry)?;
        let core = &self.shared.core;
        let made = if core.is_bound_kind(&new.kind) {
            // A key bound to one door is made only after the person proves presence for exactly this kind and door (single use).
            let door = self
                .access
                .name()
                .ok_or_else(VaultDenied::no_access)?
                .clone();
            let proof = self.confirmed_new(&new, door).await?;
            core.generate_with(&self.access, new, usize::from(bytes), proof)
                .await
        } else {
            core.generate_of(&self.access, new, usize::from(bytes))
                .await
        }
        .map_err(|e| bridge::denied(&e))?;
        Ok(made)
    }

    async fn rotate(&self, id: &WireId, _: &Stamped) -> Result<SecretField, VaultDenied> {
        self.looked(VaultAction::Rotate)?;
        let proof = self.confirmed(Verb::Rotate, id, None).await?;
        let core = &self.shared.core;
        core.rotate(&self.access, *id, proof)
            .await
            .map_err(|e| bridge::denied(&e))?;
        Ok(SecretField::from_sink(Box::new(RotateSink::new(
            self.sink(Some(*id), None),
        ))))
    }

    async fn confirm(&self, id: &WireId, _: &Stamped) -> Result<(), VaultDenied> {
        self.looked(VaultAction::Confirm)?;
        let core = &self.shared.core;
        let done = core.confirm(&self.access, *id).await;
        done.map_err(|e| bridge::denied(&e))
    }

    async fn cancel_rotate(&self, id: &WireId, _: &Stamped) -> Result<(), VaultDenied> {
        self.looked(VaultAction::CancelRotate)?;
        let core = &self.shared.core;
        let done = core.cancel_rotate(&self.access, *id).await;
        done.map_err(|e| bridge::denied(&e))
    }

    async fn disable(&self, id: &WireId, _: &Stamped) -> Result<(), VaultDenied> {
        self.looked(VaultAction::Disable)?;
        let proof = self.confirmed(Verb::Disable, id, None).await?;
        let done = self.shared.core.disable(&self.access, *id, proof).await;
        done.map_err(|e| bridge::denied(&e))
    }

    async fn enable(&self, id: &WireId, _: &Stamped) -> Result<(), VaultDenied> {
        self.looked(VaultAction::Enable)?;
        let proof = self.confirmed(Verb::Enable, id, None).await?;
        let done = self.shared.core.enable(&self.access, *id, proof).await;
        done.map_err(|e| bridge::denied(&e))
    }

    async fn forget(&self, id: &WireId, _: &Stamped) -> Result<(), VaultDenied> {
        self.looked(VaultAction::Forget)?;
        let proof = self.confirmed(Verb::Forget, id, None).await?;
        let done = self.shared.core.forget(&self.access, *id, proof).await;
        done.map_err(|e| bridge::denied(&e))
    }

    async fn claim_input(&self, id: &WireId, stamped: &Stamped) -> Result<(), VaultDenied> {
        self.looked(VaultAction::ClaimInput)?;
        crate::claim::claimed(&self.shared, &self.access, id, stamped).await
    }

    async fn change_way(&self, _: &Stamped) -> Result<(), VaultDenied> {
        self.looked(VaultAction::ChangeWay)?;
        let proof = crate::change_way::confirmed(&self.shared, &self.access).await?;
        let done = self.shared.core.change_way(&self.access, proof).await;
        done.map_err(|e| bridge::denied(&e))
    }

    async fn meta(&self, id: &WireId, _: &Stamped) -> Result<WireMeta, VaultDenied> {
        self.looked(VaultAction::Meta)?;
        let meta = self
            .shared
            .core
            .meta(&self.access, *id)
            .await
            .map_err(|e| bridge::denied(&e))?;
        bridge::meta_out(&meta).ok_or_else(VaultDenied::no_access)
    }

    async fn list(&self, _: &Stamped) -> Result<Vec<WireMeta>, VaultDenied> {
        self.looked(VaultAction::List)?;
        let all = self
            .shared
            .core
            .list_mine(&self.access)
            .await
            .map_err(|e| bridge::denied(&e))?;
        Ok(all.iter().filter_map(bridge::meta_out).collect())
    }

    async fn allow(
        &self,
        id: &WireId,
        access: &AccessName,
        _: &Stamped,
    ) -> Result<(), VaultDenied> {
        self.looked(VaultAction::Allow)?;
        // The door's own right first (a door with none learns nothing of the entry, bound or not), then the catalog, then the person.
        let meta = self
            .shared
            .core
            .preview(Verb::Allow, &self.access, *id)
            .await
            .map_err(|e| bridge::denied(&e))?;
        if meta.props.bound_door() {
            // A key bound to one door may be bound only to a module the catalog grants with this kind.
            let kind =
                fs_vault::entry_kind(meta.kind.as_str()).ok_or_else(VaultDenied::no_access)?;
            if !crate::bound_door::still_granted(
                &*self.shared.catalog,
                &self.shared.edge,
                access,
                &kind,
            ) {
                return Err(VaultDenied::no_access());
            }
        }
        let proof = self.confirmed(Verb::Allow, id, Some(access)).await?;
        let done = self
            .shared
            .core
            .allow(&self.access, *id, access, proof)
            .await;
        done.map_err(|e| bridge::denied(&e))
    }
}
