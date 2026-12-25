//! The vault as a service: the base under the facade (hygiene of the peer program file, hardening, wire error codes) and the
//! serving objects of V6 (the root of one connection, the introduced access, the one-use lease) and, in `wire`,
//! their Cap'n Proto server objects and the serve loop on the fs-rpc socket (V6b).
//!
//! Pattern: Facade (base) – small parts the service of TS-2c-b is put together from; none of them holds a value of an entry
//! except the lease source, which reads it through the core at the moment of use.

pub mod bound_door;
pub mod bridge;
pub mod catalog;
mod change_way;
mod claim;
pub mod consent;
pub mod consent_limits;
pub mod end;
pub mod entry_kinds;
pub mod errors;
pub mod facts;
pub mod facts_look;
pub mod facts_read;
pub mod facts_refresh;
#[cfg(any(test, feature = "testing"))]
pub mod fakes;
pub mod field;
pub mod flaw;
pub mod fresh_proof;
pub mod harden;
pub mod hygiene;
pub mod lease_rate;
pub mod lease_source;
pub mod life;
pub mod new_password;
pub mod peer_watch;
pub mod program;
pub mod program_file;
mod prompt_gate;
pub mod prompt_texts;
pub mod repair_mode;
pub mod root;
pub mod served;
mod served_base;
mod served_proof;
mod shared;
pub mod start;
pub mod wire;

pub use catalog::{CatalogLook, CatalogSource, Declared, NoCatalogs, ReaderLook};
pub use consent::{
    Consent, ConsentLimits, FreshProof, Issuer, LimitsProblem, ManagementAbsent, NoManagement,
    Wanted,
};
pub use errors::RpcCode;
pub use facts::{FactRow, Facts, Part};
pub use facts_look::FactsLook;
pub use facts_read::{FactsProblem, read_facts, read_facts_from, read_facts_within};
pub use facts_refresh::{RefreshProblem, RefreshTime, RefreshedLook, keep_fresh};
pub use flaw::{Flaws, ServeFlaw};
pub use harden::{HardenError, Hardened, harden_process, is_hardened};
#[cfg(any(test, feature = "testing"))]
pub use hygiene::{FixedHygiene, ScriptedHygiene};
pub use hygiene::{HygieneSource, SystemHygiene, screen, screen_seen};
pub use lease_rate::{LeaseRate, PacedLife, RateProblem};
pub use life::{DataLife, LeaseLife, LifeProblem, PermitLife};
pub use program_file::{ProgramFile, ProgramLayout};
pub use root::{ServedRoot, SpecEdge, WireSpec};
pub use served_base::ServedAccess;
pub use start::{Composition, ManagementKit, VaultFile, open_connections};
pub use wire::{Connections, WireRoot, Wiring, keep_inputs_fresh, serve_until};
