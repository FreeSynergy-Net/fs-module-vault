//! The vault on the wire: `vault.capnp` served over the socket of fs-rpc.
//!
//! Pattern: Adapter (Cap'n Proto server objects over the contract traits `VaultRoot` / `VaultAccess` / `Lease` / `SecretField`) +
//! Factory per connection ([`PerConnection`](fs_rpc::PerConnection): every connection gets its OWN root, so "one `introduce`
//! per connection" is a fact of the object, not of a counter shared between connections). Nothing here decides: every answer
//! is the answer of the served objects (`ServedRoot`, `ServedAccess`, `OneUse`); this module only turns text and ids into the
//! values of the contract at the edge (parse, do not validate) and a refusal into the closed set of codes of `VaultDenied`.
//!
//! Files: `root` (the root `Vault`), `access` (the `VaultAccess` capability), `lease` (one-use `Lease` and `SecretInput`),
//! `convert` (ids and metadata), `problem` (refusals), `stamp` (the stamp the served access ignores), `connection` (the factory),
//! `run` (the serve loop).

pub mod access;
pub mod connection;
pub mod convert;
pub mod lease;
pub mod problem;
pub mod root;
pub mod run;
pub mod stamp;

pub use connection::{Connections, Wiring, keep_inputs_fresh};
pub use root::WireRoot;
pub use run::{run_service, serve_until};
