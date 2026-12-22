//! The read side of the module contract for the vault: what the vault DECLARES, and nothing it holds.
//!
//! Pattern: Strategy (`ModuleRead`, the reading half of a module) + Null Object (a module that serves no records: every read refuses
//! with a code, the change feed never emits). Deviation: no `ModuleCore` (the changing half) on purpose: a generic `apply` would bypass the
//! presence proof of the vault's own verbs (CHECKLIST P3d gate), so changes stay on the proof-gated service.
//!
//! The vault shows nothing through the generic read path (DESIGN.md: metadata and list go only to a management field): `page`,
//! `blob` and `changes` REFUSE with a code (an empty `Ok` would say "no entries"), `feed` never emits, `rules` deny every command and
//! hide every field. What it declares ([`Declaration`]) comes from `VaultAction`, the table the service enforces from: define once.

mod declared;
mod module;
mod rules;

pub use declared::{Unspecified, declaration, declaration_from};
pub use module::VaultModule;
pub use rules::NoCommands;
