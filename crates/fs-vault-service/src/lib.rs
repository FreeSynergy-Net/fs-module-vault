//! The vault as a service: the base under the facade (peer identity, hardening, wire error codes).
//!
//! Pattern: Facade (base) – small parts the service of TS-2c-b is put together from; none of them holds a value of an entry.

pub mod errors;
pub mod exe_identity;
pub mod harden;
pub mod peers;

pub use errors::RpcCode;
pub use harden::{HardenError, harden_process, is_hardened};
#[cfg(any(test, feature = "testing"))]
pub use peers::ScriptedPeers;
pub use peers::{PeerSource, SystemPeers};
