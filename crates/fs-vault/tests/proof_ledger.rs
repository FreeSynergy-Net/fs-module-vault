//! The kit of the proof ledger: a fresh proof counts once for exactly the action it was given for; every rule has a mutant the rows catch.
//!
//! Pattern: Mutation test - the rows run against the real ledger (all must pass) and against a ledger with ONE rule broken (the
//! matching row must fail).

mod common;
use common::{door, me, runner};
use fs_kernel_types::SecretId;
use fs_vault::{
    At, Challenge, ChallengeId, ConnectionId, Ledger, LedgerFlaw, PresenceProof, ProofKind,
    ProofRefusal, Proved, Verb, ask,
};

const LIFE: i64 = 5_000;

fn entry(n: u128) -> SecretId {
    SecretId::new(fs_kernel_types::ObjectId(n.to_be_bytes()))
}

fn asked(id: u64) -> Challenge {
    Challenge {
        id: ChallengeId::new(id),
        verb: Verb::Allow,
        entry: Some(entry(1)),
        kind: None,
        label: fs_vault::Label::new("Mail login").unwrap(),
        door: runner().name().unwrap().clone(),
        asker: runner().name().unwrap().clone(),
        connection: ConnectionId::new(7),
        asked_at: At::from_millis(1_000),
        within: std::time::Duration::from_secs(60),
    }
}

/// A kind of proof that always says yes: the person "proved presence" for whatever challenge it is asked about. The only way to a `Proved`
/// is `ask`, so a proof for another action is made by asking about that other action.
struct Says(bool);

impl PresenceProof for Says {
    fn kind(&self) -> ProofKind {
        ProofKind::Passphrase
    }
    fn prove(&self, _: &Challenge) -> bool {
        self.0
    }
}

fn proved(c: &Challenge) -> Proved {
    ask(&Says(true), c).expect("the person said yes")
}

/// Every row; returns the rows that failed (empty = the ledger keeps all its rules).
fn rows(flaw: LedgerFlaw) -> Vec<&'static str> {
    let mut bad = Vec::new();
    let ledger = |()| Ledger::with_flaw(LIFE, flaw);
    let now = At::from_millis(2_000);
    let c = asked(1);

    if ledger(()).consume(&c, Some(&proved(&c)), now).is_err() {
        bad.push("a fresh proof for exactly this action counts");
    }
    if ledger(()).consume(&c, None, now) != Err(ProofRefusal::NoProof) {
        bad.push("no proof does not count");
    }
    let l = ledger(());
    let _ = l.consume(&c, Some(&proved(&c)), now);
    if l.consume(&c, Some(&proved(&c)), now) != Err(ProofRefusal::Replayed) {
        bad.push("a used proof does not count again");
    }
    let mut other = c.clone();
    other.verb = Verb::Forget;
    if ledger(()).consume(&c, Some(&proved(&other)), now) != Err(ProofRefusal::WrongVerb) {
        bad.push("a proof for another action does not count");
    }
    let mut other = c.clone();
    other.entry = Some(entry(2));
    if ledger(()).consume(&c, Some(&proved(&other)), now) != Err(ProofRefusal::WrongEntry) {
        bad.push("a proof for another entry does not count");
    }
    let mut a_new_key = c.clone();
    a_new_key.entry = None;
    a_new_key.kind = Some(fs_vault::Kind::new("store-key").unwrap());
    let mut other = a_new_key.clone();
    other.kind = Some(fs_vault::Kind::new("api-key").unwrap());
    if ledger(()).consume(&a_new_key, Some(&proved(&other)), now) != Err(ProofRefusal::WrongKind) {
        bad.push("a proof for another kind of new entry does not count");
    }
    let mut other = c.clone();
    other.door = door().name().unwrap().clone();
    if ledger(()).consume(&c, Some(&proved(&other)), now) != Err(ProofRefusal::WrongDoor) {
        bad.push("a proof for another door does not count");
    }
    let mut other = c.clone();
    other.asker = door().name().unwrap().clone();
    if ledger(()).consume(&c, Some(&proved(&other)), now) != Err(ProofRefusal::WrongAsker) {
        bad.push("a proof for another asking door does not count");
    }
    let mut other = c.clone();
    other.connection = ConnectionId::new(8);
    if ledger(()).consume(&c, Some(&proved(&other)), now) != Err(ProofRefusal::WrongConnection) {
        bad.push("a proof from another connection does not count");
    }
    if ledger(()).consume(&c, Some(&proved(&c)), At::from_millis(1_000 + LIFE + 1))
        != Err(ProofRefusal::Expired)
    {
        bad.push("an old proof does not count");
    }
    bad
}

#[test]
fn the_real_ledger_keeps_every_rule() {
    let _ = me();
    assert_eq!(rows(LedgerFlaw::None), Vec::<&str>::new());
}

#[test]
fn every_broken_rule_is_caught_by_its_row() {
    for flaw in [
        LedgerFlaw::GrantsWithoutProof,
        LedgerFlaw::IgnoresReplay,
        LedgerFlaw::IgnoresVerb,
        LedgerFlaw::IgnoresEntry,
        LedgerFlaw::IgnoresKind,
        LedgerFlaw::IgnoresDoor,
        LedgerFlaw::IgnoresAsker,
        LedgerFlaw::IgnoresConnection,
        LedgerFlaw::IgnoresAge,
    ] {
        assert!(!rows(flaw).is_empty(), "{flaw:?} slipped through");
    }
}

#[test]
fn a_refused_proof_does_not_use_up_the_challenge() {
    let l = Ledger::new(LIFE);
    let c = asked(1);
    let mut wrong = c.clone();
    wrong.verb = Verb::Rotate;
    assert!(
        l.consume(&c, Some(&proved(&wrong)), At::from_millis(2_000))
            .is_err()
    );
    assert!(
        l.consume(&c, Some(&proved(&c)), At::from_millis(2_000))
            .is_ok()
    );
}

#[test]
fn the_codes_are_stable_words() {
    assert_eq!(ProofRefusal::Replayed.code(), "proof-replayed");
    assert_eq!(ProofRefusal::Expired.code(), "proof-expired");
}

#[test]
fn a_proof_that_did_not_run_does_not_exist() {
    assert!(ask(&Says(false), &asked(1)).is_none());
}

#[test]
fn a_proof_given_for_an_entry_never_counts_for_the_vault_itself_and_back() {
    let ledger = Ledger::new(LIFE);
    let mut vault_itself = asked(30);
    vault_itself.verb = Verb::ChangeWay;
    vault_itself.entry = None;
    // proved for an ENTRY, asked about the vault
    let mut proved_for_entry = asked(30);
    proved_for_entry.verb = Verb::ChangeWay;
    let proof = ask(&Says(true), &proved_for_entry).expect("proved");
    assert_eq!(
        ledger
            .consume(&vault_itself, Some(&proof), At::from_millis(1_100))
            .err(),
        Some(ProofRefusal::WrongEntry)
    );
    // proved for the vault, asked about an entry
    let proof = ask(&Says(true), &vault_itself).expect("proved");
    let mut entry_ask = vault_itself.clone();
    entry_ask.entry = Some(entry(1));
    assert_eq!(
        ledger
            .consume(&entry_ask, Some(&proof), At::from_millis(1_100))
            .err(),
        Some(ProofRefusal::WrongEntry)
    );
}
