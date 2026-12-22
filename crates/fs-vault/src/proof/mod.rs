//! A fresh proof of presence for every consent and every change (B1, user yes 21.12.2026).
//!
//! Pattern: Specification (the [`Ledger`] decides if a proof counts for exactly THIS action) + Strategy ([`PresenceProof`]: one object per
//! kind of proof). Nothing here asks a person or draws a screen; a kind of proof does that, in the service, never relayed by a caller.

mod challenge;
mod kind;
mod ledger;
mod passphrase;
mod spent;
mod words;

pub use challenge::{At, Challenge, ChallengeId, ConnectionId, Verb};
pub use kind::{PresenceProof, ProofKind};
pub use ledger::{Ledger, LedgerFlaw, ProofRefusal, Proved, ask};
pub use passphrase::{NoPasswordProof, PassphraseProof};
pub use spent::Spent;
pub use words::{ChallengeWords, TemplateWords};
