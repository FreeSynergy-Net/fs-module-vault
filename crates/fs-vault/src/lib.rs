//! FreeSynergy vault core: the part of the vault without OS and without capnp.
//!
//! Pattern: Facade – [`VaultCore`] in front of the state table, the policy, the repository and the audit log; the
//! service (a later crate) only adds the wire and the peer identity.

pub mod audit;
pub mod audit_store;
pub mod core;
mod core_manage;
mod hex;
pub mod meta;
pub mod open;
pub mod policy;
pub mod refusal;
pub mod repository;
pub mod root_key;
pub mod state;
pub mod store_v5;
pub mod tables;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use crate::core::{Lease, NewEntry, VaultCore, VaultError};
pub use audit::{Action, AuditEvent, AuditLog};
pub use meta::{EntryMeta, Kind, Label, ProgramId, Purpose};
pub use open::{OpenError, open_or_init};
pub use policy::Peer;
pub use refusal::Refusal;
pub use repository::EntryRepository;
pub use root_key::{KeyAccount, RootKey, RootKeySource, VaultFileKey};
pub use state::{EntryState, Step};
