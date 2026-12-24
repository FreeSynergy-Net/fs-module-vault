//! The ledger: does a proof count for this action, now, once?
//!
//! Pattern: Specification + Ledger - the proof must name exactly the challenge that was asked (verb, entry, door, asking door, connection),
//! must be young enough, and may be used once. The life is data with a floor in code.

use std::collections::HashMap;
use std::sync::Mutex;

use super::challenge::{At, Challenge, ChallengeId};
use super::kind::{PresenceProof, ProofKind};
use super::spent::Spent;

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
    /// It was given for a new entry of another kind.
    WrongKind,
    /// It was given for another door.
    WrongDoor,
    /// It was given for another asking door (the one named in the sentence of an `allow`).
    WrongAsker,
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
            Self::WrongKind => "proof-wrong-kind",
            Self::WrongDoor => "proof-wrong-door",
            Self::WrongAsker => "proof-wrong-asker",
            Self::WrongConnection => "proof-wrong-connection",
            Self::Expired => "proof-expired",
        }
    }
}

/// What a proof that really ran gives back: the challenge the person confirmed, and the kind. It is a capability: its fields are
/// private and the ONLY place that builds one is [`ask`] (which builds it only after [`PresenceProof::prove`] said yes), so no code can
/// make a proof up, and a caller can hand over no proof at all.
///
/// ```compile_fail
/// use fs_vault::{Challenge, ProofKind, Proved};
/// fn forge(challenge: Challenge) -> Proved {
///     Proved { challenge, kind: ProofKind::Passphrase }
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proved {
    challenge: Challenge,
    kind: ProofKind,
}

impl Proved {
    /// The kind of proof that ran.
    #[must_use]
    pub fn kind(&self) -> ProofKind {
        self.kind
    }
}

/// Run `proof` for `challenge` NOW and keep the result: `Some` only when the person proved presence for exactly this challenge.
#[must_use]
pub fn ask(proof: &dyn PresenceProof, challenge: &Challenge) -> Option<Proved> {
    proof.prove(challenge).then(|| Proved {
        challenge: challenge.clone(),
        kind: proof.kind(),
    })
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
    /// A proof for another kind of new entry counts.
    IgnoresKind,
    /// Another door's proof counts.
    IgnoresDoor,
    /// A proof given for another asking door counts.
    IgnoresAsker,
    /// Another connection's proof counts.
    IgnoresConnection,
    /// An old proof counts.
    IgnoresAge,
}

/// The ledger of used challenges and the life of a proof.
#[derive(Debug)]
pub struct Ledger {
    used: Mutex<HashMap<ChallengeId, At>>,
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
            used: Mutex::new(HashMap::new()),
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

    /// Does `proved` count for `asked` at `now`? If yes, it is used up and the [`Spent`] of the action comes back.
    ///
    /// # Errors
    /// [`ProofRefusal`].
    pub fn consume(
        &self,
        asked: &Challenge,
        proved: Option<&Proved>,
        now: At,
    ) -> Result<Spent, ProofRefusal> {
        let spent = || Spent {
            verb: asked.verb,
            entry: asked.entry,
            kind: asked.kind.clone(),
            door: asked.door.clone(),
        };
        if self.flawed(LedgerFlaw::GrantsWithoutProof) {
            return Ok(spent());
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
        if given.kind != asked.kind && !self.flawed(LedgerFlaw::IgnoresKind) {
            return Err(ProofRefusal::WrongKind);
        }
        if given.door != asked.door && !self.flawed(LedgerFlaw::IgnoresDoor) {
            return Err(ProofRefusal::WrongDoor);
        }
        if given.asker != asked.asker && !self.flawed(LedgerFlaw::IgnoresAsker) {
            return Err(ProofRefusal::WrongAsker);
        }
        if given.connection != asked.connection && !self.flawed(LedgerFlaw::IgnoresConnection) {
            return Err(ProofRefusal::WrongConnection);
        }
        if now.millis().saturating_sub(asked.asked_at.millis()) > self.life_millis
            && !self.flawed(LedgerFlaw::IgnoresAge)
        {
            return Err(ProofRefusal::Expired);
        }
        let mut used = self.used.lock().map_err(|_| ProofRefusal::NoProof)?;
        // An id older than the life can never count again (it is expired), so it is dropped: the ledger does not grow for ever.
        let life = self.life_millis;
        used.retain(|_, at| now.millis().saturating_sub(at.millis()) <= life);
        if used.insert(asked.id, asked.asked_at).is_some()
            && !self.flawed(LedgerFlaw::IgnoresReplay)
        {
            return Err(ProofRefusal::Replayed);
        }
        Ok(spent())
    }
}

#[cfg(test)]
mod tests {
    use super::super::challenge::Verb;
    use super::*;
    use crate::door::AccessName;
    use fs_kernel_types::SecretId;

    fn door() -> AccessName {
        crate::consent_name("runner:fs-test").expect("a door name")
    }

    #[test]
    fn a_proof_without_an_entry_never_opens_an_entry_verb_and_back() {
        let id = SecretId::new(fs_kernel_types::ObjectId([1; 16]));
        let about_the_vault = Spent::for_tests(Verb::ChangeWay, None, door());
        assert!(
            about_the_vault
                .check(Verb::ChangeWay, None, Some(&door()))
                .is_ok()
        );
        for verb in [Verb::Allow, Verb::Forget, Verb::Rotate, Verb::ShowOnce] {
            assert!(
                about_the_vault
                    .check(verb, Some(id), Some(&door()))
                    .is_err()
            );
        }
        let about_an_entry = Spent::for_tests(Verb::Forget, Some(id), door());
        assert!(
            about_an_entry
                .check(Verb::ChangeWay, None, Some(&door()))
                .is_err()
        );
    }
}
