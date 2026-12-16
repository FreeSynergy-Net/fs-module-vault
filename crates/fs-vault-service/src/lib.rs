//! The vault as a service: the base under the facade (hygiene of the peer program file, hardening, wire error codes).
//!
//! Pattern: Facade (base) – small parts the service of TS-2c-b is put together from; none of them holds a value of an entry.

pub mod errors;
pub mod harden;
pub mod hygiene;
pub mod program_file;

pub use errors::RpcCode;
pub use harden::{HardenError, harden_process, is_hardened};
#[cfg(any(test, feature = "testing"))]
pub use hygiene::ScriptedHygiene;
pub use hygiene::{HygieneSource, SystemHygiene, screen};
pub use program_file::ProgramFile;
