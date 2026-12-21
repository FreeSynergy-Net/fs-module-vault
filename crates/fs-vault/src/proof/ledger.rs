//! The ledger: does a proof count for this action, now, once?
//!
//! Pattern: Specification + Ledger - the proof must name exactly the challenge that was asked (verb, entry, door, connection),
//! must be young enough, and may be used once. The life is data with a floor in code.

use std::collections::HashSet;
use std::sync::Mutex;

use super::challenge::{At, Challenge, ChallengeId};
use super::kind::ProofKind;

/// Why a proof did not count; a stable word, never a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofRefusal {
    /// There is no proof.
    NoProof,
    /// The proof was used before.
    Replayed,
    /// It answers another challenge.
    WrongChallenge,
    /// It was given for another action.
    WrongVerb,
    /// It was given for another entry.
    WrongEntry,
    /// It was given for another door.
    WrongDoor,
    /// It was given on another connection.
    WrongConnection,
    /// It is too old.
    Expired,
}

impl ProofRefusal {
    /// The stable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoProof => "no-proof",
            Self::Replayed => "proof-replayed",
            Self::WrongChallenge => "proof-wrong-challenge",
            Self::WrongVerb => "proof-wrong-verb",
            Self::WrongEntry => "proof-wrong-entry",
            Self::WrongDoor => "proof-wrong-door",
            Self::WrongConnection => "proof-wrong-connection",
            Self::Expired => "proof-expired",
        }
    }
}

/// What a kind of proof gives back: the challenge it showed the person, and the kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proved {
    /// The challenge the person confirmed, as it was shown.
    pub challenge: Challenge,
    /// The kind of proof.
    pub kind: ProofKind,
}

/// The one rule a ledger under test breaks on purpose (a mutant every row of the kit must catch); only the feature `testing` can switch
/// one on, so it is `None` in every service build.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LedgerFlaw {
    /// A correct ledger.
    #[default]
    None,
    /// No proof is enough.
    GrantsWithoutProof,
    /// A used proof counts again.
    IgnoresReplay,
    /// Another action's proof counts.
    IgnoresVerb,
    /// Another entry's proof counts.
    IgnoresEntry,
    /// Another door's proof counts.
    IgnoresDoor,
    /// Another connection's proof counts.
    IgnoresConnection,
    /// An old proof counts.
    IgnoresAge,
}

/// The ledger of used challenges and the life of a proof.
#[derive(Debug)]
pub struct Ledger {
    used: Mutex<HashSet<ChallengeId>>,
    life_millis: i64,
    #[cfg(any(test, feature = "testing"))]
    flaw: LedgerFlaw,
}

impl Ledger {
    /// A ledger where a proof lives `life_millis` (the caller takes it from the permit profile; it is at least 1 ms and the floor lives
    /// in the profile reader, not here).
    #[must_use]
    pub fn new(life_millis: i64) -> Self {
        Self {
            used: Mutex::new(HashSet::new()),
            life_millis: life_millis.max(1),
            #[cfg(any(test, feature = "testing"))]
            flaw: LedgerFlaw::None,
        }
    }

    /// The same with one rule broken (the kit's mutants).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn with_flaw(life_millis: i64, flaw: LedgerFlaw) -> Self {
        Self {
            flaw,
            ..Self::new(life_millis)
        }
    }

    /// Whether `flaw` is the rule broken here (never in a service build).
    #[cfg_attr(not(any(test, feature = "testing")), allow(clippy::unused_self))]
    fn flawed(&self, flaw: LedgerFlaw) -> bool {
        #[cfg(any(test, feature = "testing"))]
        return self.flaw == flaw;
        #[cfg(not(any(test, feature = "testing")))]
        {
            let _ = flaw;
            false
        }
    }

    /// Does `proved` count for `asked` at `now`? If yes, it is used up.
    ///
    /// # Errors
    /// [`ProofRefusal`].
    pub fn consume(
        &self,
        asked: &Challenge,
        proved: Option<&Proved>,
        now: At,
    ) -> Result<(), ProofRefusal> {
        if self.flawed(LedgerFlaw::GrantsWithoutProof) {
            return Ok(());
        }
        let given = &proved.ok_or(ProofRefusal::NoProof)?.challenge;
        if given.id != asked.id {
            return Err(ProofRefusal::WrongChallenge);
        }
        if given.verb != asked.verb && !self.flawed(LedgerFlaw::IgnoresVerb) {
            return Err(ProofRefusal::WrongVerb);
        }
        if given.entry != asked.entry && !self.flawed(LedgerFlaw::IgnoresEntry) {
            return Err(ProofRefusal::WrongEntry);
        }
        if given.door != asked.door && !self.flawed(LedgerFlaw::IgnoresDoor) {
            return Err(ProofRefusal::WrongDoor);
        }
        if given.connection != asked.connection && !self.flawed(LedgerFlaw::IgnoresConnection) {
            return Err(ProofRefusal::WrongConnection);
        }
        if now.0.saturating_sub(asked.asked_at.0) > self.life_millis
            && !self.flawed(LedgerFlaw::IgnoresAge)
        {
            return Err(ProofRefusal::Expired);
        }
        let mut used = self.used.lock().map_err(|_| ProofRefusal::NoProof)?;
        if !used.insert(asked.id) && !self.flawed(LedgerFlaw::IgnoresReplay) {
            return Err(ProofRefusal::Replayed);
        }
        Ok(())
    }
}
