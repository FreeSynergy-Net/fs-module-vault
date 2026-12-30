//! Pattern: Arrange-Act-Assert (the door word `git-credential` over the tickets: one repository, one host, https, a few uses, a
//! short life, the peer's bound; every refusal is the same answer; the token is in no `Debug`, record or refusal).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use fs_vault_envelope::{Clock, Secret};
use fs_vault_lease::{
    AuditRefused, CredentialAsk, CredentialRefused, HelperAnswer, Lease, LeaseAudit, LeaseLimits,
    LeaseRecord, PeerName, RepoRef, Ticket, TokenSource,
};

/// A test token; no real token is anywhere in this repository.
const TOKEN: &str = "faketoken0123456789";
const OWNER: &str = "FreeSynergy-Net";
const REPO: &str = "fs-module-vault";
const PATH: &str = "FreeSynergy-Net/fs-module-vault.git";

struct FixedClock(AtomicU64);

impl Clock for FixedClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct TestTokens;

impl TokenSource for TestTokens {
    fn token(&self, repo: &RepoRef) -> Option<Secret<String>> {
        (repo.owner() == OWNER).then(|| Secret::new(TOKEN.to_owned()))
    }
}

#[derive(Default)]
struct Recorder {
    records: Mutex<Vec<LeaseRecord>>,
    refuse: AtomicBool,
}

impl LeaseAudit for Recorder {
    fn record(&self, record: &LeaseRecord) -> Result<(), AuditRefused> {
        if self.refuse.load(Ordering::SeqCst) {
            return Err(AuditRefused);
        }
        self.records.lock().unwrap().push(record.clone());
        Ok(())
    }
}

struct Vault {
    lease: Lease,
    clock: Arc<FixedClock>,
    audit: Arc<Recorder>,
}

fn vault() -> Vault {
    let clock = Arc::new(FixedClock(AtomicU64::new(1_000_000)));
    let audit = Arc::new(Recorder::default());
    let lease = Lease::new(
        LeaseLimits::shipped().unwrap(),
        clock.clone(),
        Arc::new(TestTokens),
        audit.clone(),
    );
    Vault {
        lease,
        clock,
        audit,
    }
}

fn ask(ticket: &str, protocol: &str, host: &str, path: &str) -> CredentialAsk {
    CredentialAsk {
        ticket: ticket.to_owned(),
        protocol: protocol.to_owned(),
        host: host.to_owned(),
        path: path.to_owned(),
    }
}

fn good(ticket: &Ticket) -> CredentialAsk {
    ask(ticket.as_text(), "https", "github.com", PATH)
}

fn peer() -> PeerName {
    PeerName::new("git run 1")
}

fn credential(vault: &Vault, ask: &CredentialAsk) -> Result<HelperAnswer, CredentialRefused> {
    vault.lease.credential(&peer(), ask)
}

#[test]
fn a_ticket_answers_the_token_of_its_repository_and_spends_a_use() {
    let vault = vault();
    let ticket = vault.lease.issue(OWNER, REPO, &peer()).unwrap();
    let answer = credential(&vault, &good(&ticket)).expect("an answer");
    assert_eq!(answer.username, "x-access-token");
    assert_eq!(answer.password.expose_secret(), TOKEN);
    let records = vault.audit.records.lock().unwrap().clone();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].repo, "FreeSynergy-Net/fs-module-vault");
    assert_eq!(records[0].host, "github.com");
    assert_eq!(records[0].use_count, 1);
    assert_eq!(records[0].at, 1_000_000);
}

#[test]
fn every_refusal_is_one_and_the_same_answer() {
    let vault = vault();
    let ticket = vault.lease.issue(OWNER, REPO, &peer()).unwrap();
    let text = ticket.as_text();
    let mut refusals = vec![
        credential(&vault, &ask(text, "https", "gitlab.com", PATH)),
        credential(
            &vault,
            &ask(text, "https", "github.com", "FreeSynergy-Net/other.git"),
        ),
        credential(
            &vault,
            &ask(text, "https", "github.com", "Other/fs-module-vault.git"),
        ),
        credential(&vault, &ask(text, "http", "github.com", PATH)),
        credential(&vault, &ask("", "https", "github.com", PATH)),
        credential(
            &vault,
            &ask("AAAAAAAAAAAAAAAAAAAAAA", "https", "github.com", PATH),
        ),
    ];
    // Use N+1.
    for _ in 0..4 {
        assert!(credential(&vault, &good(&ticket)).is_ok());
    }
    refusals.push(credential(&vault, &good(&ticket)));
    // Ended, and a second use after the end.
    let ended = vault.lease.issue(OWNER, REPO, &peer()).unwrap();
    assert!(credential(&vault, &good(&ended)).is_ok());
    vault.lease.end(ended.as_text(), &peer());
    refusals.push(credential(&vault, &good(&ended)));
    // Expired (the vault's clock), never ended.
    let expiring = vault.lease.issue(OWNER, REPO, &peer()).unwrap();
    vault.clock.0.fetch_add(120, Ordering::SeqCst);
    refusals.push(credential(&vault, &good(&expiring)));
    // A failed audit record.
    let audited = vault.lease.issue(OWNER, REPO, &peer()).unwrap();
    vault.audit.refuse.store(true, Ordering::SeqCst);
    refusals.push(credential(&vault, &good(&audited)));
    assert_eq!(refusals.len(), 10);
    for refusal in refusals {
        assert_eq!(refusal.map(|_| ()), Err(CredentialRefused));
    }
}

#[test]
fn a_refused_ask_spends_no_use_and_a_ticket_lives_until_one_second_before_its_end() {
    let vault = vault();
    let ticket = vault.lease.issue(OWNER, REPO, &peer()).unwrap();
    for _ in 0..3 {
        assert!(credential(&vault, &ask(ticket.as_text(), "https", "gitlab.com", PATH)).is_err());
    }
    vault.clock.0.fetch_add(119, Ordering::SeqCst);
    for _ in 0..4 {
        assert!(credential(&vault, &good(&ticket)).is_ok());
    }
}

#[test]
fn the_peers_bound_counts_every_ask() {
    let vault = vault();
    let ticket = vault.lease.issue(OWNER, REPO, &peer()).unwrap();
    for _ in 0..30 {
        assert!(credential(&vault, &ask("", "https", "github.com", PATH)).is_err());
    }
    assert_eq!(
        credential(&vault, &good(&ticket)).map(|_| ()),
        Err(CredentialRefused),
        "the bound"
    );
    let other = PeerName::new("git run 2");
    let own = vault.lease.issue(OWNER, REPO, &other).unwrap();
    assert!(
        vault.lease.credential(&other, &good(&own)).is_ok(),
        "another peer has its own bound"
    );
    vault.clock.0.fetch_add(60, Ordering::SeqCst);
    assert!(credential(&vault, &good(&ticket)).is_ok(), "a minute later");
}

#[test]
fn only_an_allowed_owner_gets_a_ticket() {
    let vault = vault();
    assert_eq!(
        vault
            .lease
            .issue("Other", REPO, &peer())
            .unwrap_err()
            .to_string(),
        "owner-not-allowed"
    );
    assert_eq!(
        vault
            .lease
            .issue(OWNER, "x.git", &peer())
            .unwrap_err()
            .to_string(),
        "bad-repository"
    );
}

#[test]
fn the_token_is_in_no_debug_record_or_refusal() {
    let vault = vault();
    let ticket = vault.lease.issue(OWNER, REPO, &peer()).unwrap();
    let answer = credential(&vault, &good(&ticket)).unwrap();
    let refusal = credential(&vault, &ask("", "https", "github.com", PATH)).unwrap_err();
    let records = vault.audit.records.lock().unwrap().clone();
    let texts = [
        format!("{answer:?}"),
        format!("{records:?}"),
        format!("{refusal:?} {refusal}"),
        format!("{:?}", vault.lease),
        format!("{:?} {ticket:?}", good(&ticket)),
    ];
    for text in texts {
        assert!(!text.contains(TOKEN), "{text}");
        assert!(!text.contains(ticket.as_text()), "the ticket text: {text}");
    }
}

#[test]
fn a_ticket_is_spent_and_ended_only_by_the_peer_it_was_issued_to() {
    let vault = vault();
    let ticket = vault.lease.issue(OWNER, REPO, &peer()).unwrap();
    let thief = PeerName::new("another process of the same user");
    // the text is readable from the environment of the run: another peer with the right text is refused, like every refusal
    assert_eq!(
        vault.lease.credential(&thief, &good(&ticket)).map(|_| ()),
        Err(CredentialRefused)
    );
    // it may not end the ticket either, and the refused ask spent no use
    vault.lease.end(ticket.as_text(), &thief);
    for _ in 0..4 {
        assert!(credential(&vault, &good(&ticket)).is_ok());
    }
}
