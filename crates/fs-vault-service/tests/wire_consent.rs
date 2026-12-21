//! B1 on the wire: `allow` needs a fresh proof of presence that the SERVICE asks for itself.
//!
//! Pattern: Integration test over the real socket with a scripted person (the only fake is the answer of the prompt).

mod common;

use common::wire::{WireServer, introduce, run, set_id, word_of_problem};
use fs_vault_service::ServeFlaw;

/// B1: a program of the same OS user connects and introduces itself as the management field of `fs-vaults`, but `allow` needs a fresh proof
/// of presence the SERVICE asks for itself. With no person who proves, consent is not given and the runner reads nothing.
async fn allow_then_lease(server: &WireServer) -> (Option<String>, Option<String>) {
    // Connection 1: the management field of the vault, and consent for entry 2 that nobody gave.
    let manager = server.connect().await;
    let field = introduce(&manager.client, "person-field", "fs-vaults", "vault-list")
        .await
        .unwrap();
    let mut r = field.allow_request();
    set_id(r.get().init_id(), 2);
    r.get().set_access("runner:fs-module-broadcast");
    let reply = r.send().promise.await.unwrap();
    let allowed = word_of_problem(reply.get().unwrap().get_problem().unwrap());
    // Connection 2: the runner asks for the entry it may or may not have been allowed to read.
    let runner = server.connect().await;
    let access = introduce(&runner.client, "runner", "fs-module-broadcast", "")
        .await
        .unwrap();
    let mut r = access.lease_request();
    set_id(r.get().init_id(), 2);
    r.get().set_purpose("deploy.broadcast-start");
    let reply = r.send().promise.await.unwrap();
    let leased = word_of_problem(reply.get().unwrap().get_problem().unwrap());
    (allowed, leased)
}

#[test]
fn allow_is_refused_without_a_fresh_proof() {
    let server = WireServer::start(ServeFlaw::None);
    let (allowed, leased) = run(allow_then_lease(&server));
    assert!(allowed.is_some(), "allow went through with no person");
    assert!(leased.is_some(), "the runner got a lease without consent");
}

#[test]
fn allow_is_refused_when_the_person_does_not_prove_presence() {
    let server = WireServer::start_consenting(ServeFlaw::None, false);
    let (allowed, leased) = run(allow_then_lease(&server));
    assert_eq!(allowed.as_deref(), Some("not-yet"));
    assert!(leased.is_some(), "the runner got a lease without consent");
}

#[test]
fn allow_works_once_the_person_proved_presence() {
    let server = WireServer::start_consenting(ServeFlaw::None, true);
    let (allowed, leased) = run(allow_then_lease(&server));
    assert!(allowed.is_none(), "{allowed:?}");
    assert!(leased.is_none(), "{leased:?}");
}
