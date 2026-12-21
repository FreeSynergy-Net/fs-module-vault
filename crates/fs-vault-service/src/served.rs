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
    Purpose, SecretField, StampClock, VaultAccess, VaultAction, VaultDenied,
};
use fs_types::{Secret as WireSecret, SecretId as WireId};
use fs_vault::{ConnectionId, Spent, VaultCore, Verb};

use crate::bridge;
use crate::consent::{Consent, Wanted};
use crate::field::{InputSink, RotateSink};
use crate::flaw::Flaws;
use crate::lease_source::{EndsAt, OneUse};
use crate::life::PermitLife;
use crate::program_file::ProgramFile;

/// Pattern: Parameter Object - what an introduced access shares with the root that made it.
#[derive(Clone)]
pub struct Shared {
    /// The core every access of this vault asks.
    pub core: Rc<VaultCore>,
    /// The active permit profile's life of a lease.
    pub life: Rc<dyn PermitLife>,
    /// The service's own clock.
    pub clock: Rc<dyn StampClock>,
    /// The switch of the flaws (empty in a service build).
    pub flaws: Flaws,
    /// What confirms a consent or a change with a fresh proof of presence (`NoManagement` when there is none: those verbs are absent).
    pub consent: Rc<dyn Consent>,
    /// This connection, as the service's own accept numbered it (never said by a client).
    pub connection: ConnectionId,
    /// The program file hygiene saw on the other end (the decline limit counts per program too, so a program that introduces itself
    /// under another door name does not start again).
    pub peer: Option<ProgramFile>,
}

/// Pattern: Proxy (Capability) - one access, for one resolved kind.
pub struct ServedAccess {
    shared: Shared,
    access: AccessKind,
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

    /// A kind without the power for `action` learns nothing: refused before any entry is looked at.
    fn power(&self, action: VaultAction) -> Result<(), VaultDenied> {
        if self.access.may(action) {
            Ok(())
        } else {
            Err(VaultDenied::no_access())
        }
    }

    /// A fresh proof of presence for `verb` on the entry `id`: the person sees the verb, the entry label and `door` (the door that is
    /// given consent for `allow`, else the door that asks). The door's own right for the verb is checked FIRST (a dry run, no line, no
    /// change), so a door the vault would refuse never makes the person type the password.
    async fn confirmed(
        &self,
        verb: Verb,
        id: &WireId,
        door: Option<&AccessName>,
    ) -> Result<Spent, VaultDenied> {
        let meta = self
            .shared
            .core
            .preview(verb, &self.access, bridge::id_in(id))
            .await
            .map_err(|e| bridge::denied(&e))?;
        let door = door
            .or_else(|| self.access.name())
            .ok_or_else(VaultDenied::no_access)?
            .clone();
        self.shared
            .consent
            .require(Wanted {
                verb,
                entry: Some(bridge::id_in(id)),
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
            .await
    }

    fn sink(&self, id: Option<WireId>, new: Option<fs_vault::NewEntry>) -> crate::field::Parts {
        crate::field::Parts {
            core: self.shared.core.clone(),
            access: self.access.clone(),
            id,
            new,
            target: None,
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
        let purpose = bridge::purpose_in(purpose)?;
        let core = &self.shared.core;
        // The pace of the door (K-17): over its count in the window it hears `not-yet`, before the vault is asked anything.
        crate::lease_rate::within_pace(
            &*self.shared.life,
            self.access.name(),
            self.shared.clock.now().millis(),
        )?;
        let lease = core
            .lease(&self.access, bridge::id_in(id), purpose)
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
        );
        Ok(WireLease::from_source(Box::new(source)))
    }

    async fn show_once(
        &self,
        id: &WireId,
        _stamped: &Stamped,
    ) -> Result<WireSecret<Vec<u8>>, VaultDenied> {
        // A fresh proof first (the person sees WHAT is shown and to whom), then the core marks the entry shown and reads the value.
        let proof = self.confirmed(Verb::ShowOnce, id, None).await?;
        let value = self
            .shared
            .core
            .show_once(&self.access, bridge::id_in(id), proof)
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
        let new = bridge::new_entry_in(entry)?;
        let made = self
            .shared
            .core
            .generate_of(&self.access, new, usize::from(bytes))
            .await
            .map_err(|e| bridge::denied(&e))?;
        Ok(bridge::id_out(made))
    }

    async fn rotate(&self, id: &WireId, _: &Stamped) -> Result<SecretField, VaultDenied> {
        let proof = self.confirmed(Verb::Rotate, id, None).await?;
        let core = &self.shared.core;
        core.rotate(&self.access, bridge::id_in(id), proof)
            .await
            .map_err(|e| bridge::denied(&e))?;
        Ok(SecretField::from_sink(Box::new(RotateSink::new(
            self.sink(Some(*id), None),
        ))))
    }

    async fn confirm(&self, id: &WireId, _: &Stamped) -> Result<(), VaultDenied> {
        let core = &self.shared.core;
        let done = core.confirm(&self.access, bridge::id_in(id)).await;
        done.map_err(|e| bridge::denied(&e))
    }

    async fn cancel_rotate(&self, id: &WireId, _: &Stamped) -> Result<(), VaultDenied> {
        let core = &self.shared.core;
        let done = core.cancel_rotate(&self.access, bridge::id_in(id)).await;
        done.map_err(|e| bridge::denied(&e))
    }

    async fn disable(&self, id: &WireId, _: &Stamped) -> Result<(), VaultDenied> {
        let proof = self.confirmed(Verb::Disable, id, None).await?;
        let done = self
            .shared
            .core
            .disable(&self.access, bridge::id_in(id), proof)
            .await;
        done.map_err(|e| bridge::denied(&e))
    }

    async fn enable(&self, id: &WireId, _: &Stamped) -> Result<(), VaultDenied> {
        let proof = self.confirmed(Verb::Enable, id, None).await?;
        let done = self
            .shared
            .core
            .enable(&self.access, bridge::id_in(id), proof)
            .await;
        done.map_err(|e| bridge::denied(&e))
    }

    async fn forget(&self, id: &WireId, _: &Stamped) -> Result<(), VaultDenied> {
        let proof = self.confirmed(Verb::Forget, id, None).await?;
        let done = self
            .shared
            .core
            .forget(&self.access, bridge::id_in(id), proof)
            .await;
        done.map_err(|e| bridge::denied(&e))
    }

    async fn claim_input(&self, id: &WireId, stamped: &Stamped) -> Result<(), VaultDenied> {
        // The command the id is claimed for comes with the call (the wire carries the host's stamped command key); the person-started check
        // was made by the host decorator before the call crossed the socket. A door without the power learns nothing.
        self.power(VaultAction::ClaimInput)?;
        self.shared
            .core
            .claim_input(
                &self.access,
                bridge::id_in(id),
                &stamped.command().what.command,
            )
            .await
            .map_err(|e| bridge::denied(&e))
    }

    async fn change_way(&self, _: &Stamped) -> Result<(), VaultDenied> {
        let proof = crate::change_way::confirmed(&self.shared, &self.access).await?;
        let done = self.shared.core.change_way(&self.access, proof).await;
        done.map_err(|e| bridge::denied(&e))
    }

    async fn meta(&self, id: &WireId, _: &Stamped) -> Result<WireMeta, VaultDenied> {
        let meta = self
            .shared
            .core
            .meta(&self.access, bridge::id_in(id))
            .await
            .map_err(|e| bridge::denied(&e))?;
        bridge::meta_out(&meta).ok_or_else(VaultDenied::no_access)
    }

    async fn list(&self, _: &Stamped) -> Result<Vec<WireMeta>, VaultDenied> {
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
        let proof = self.confirmed(Verb::Allow, id, Some(access)).await?;
        let done = self
            .shared
            .core
            .allow(&self.access, bridge::id_in(id), access, proof)
            .await;
        done.map_err(|e| bridge::denied(&e))
    }
}
