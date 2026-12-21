//! The kinds of proof and the trait every kind implements.
//!
//! Pattern: Strategy - one object per kind (`passphrase` first, `os-presence` before V1, later `hardware-key`); a new kind is a new
//! object. The service calls [`PresenceProof::prove`] itself: a proof that a caller hands over is never a proof.

use super::challenge::Challenge;

/// Which proof a [`PresenceProof`] gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProofKind {
    /// The vault password, asked by the service through a prompt it starts itself.
    Passphrase,
    /// The login check of the operating system (polkit, Windows Hello).
    OsPresence,
}

/// One way to make a person prove presence for exactly one [`Challenge`].
pub trait PresenceProof: Send + Sync {
    /// The kind this object gives.
    fn kind(&self) -> ProofKind;

    /// Ask the person about `challenge` NOW. `true` only when the person proved presence for it; a cancel, a wrong password, a missing
    /// prompt and every error are `false` (fail closed).
    fn prove(&self, challenge: &Challenge) -> bool;
}
