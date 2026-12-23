//! What every introduced access shares with the root that made it.
//!
//! Pattern: Parameter Object - moved out of `served.rs` (the file limit); its users import it from here (no re-export).

use std::rc::Rc;

use fs_kernel_interfaces::vault::StampClock;
use fs_vault::{ConnectionId, VaultCore};

use crate::catalog::CatalogLook;
use crate::consent::Consent;
use crate::flaw::Flaws;
use crate::life::PermitLife;
use crate::peer_watch::PeerGuard;
use crate::program_file::ProgramFile;
use crate::root::SpecEdge;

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
    /// The vault's own look into the installed catalog (a bound key asks it again at every lease).
    pub catalog: Rc<dyn CatalogLook>,
    /// How a door name becomes an access again.
    pub edge: Rc<SpecEdge>,
    /// The look at the peer of this connection: is it still the process and the program that connected (`peer_watch.rs`)?
    pub peer_guard: Rc<dyn PeerGuard>,
}
