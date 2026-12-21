//! `changeWay` on the wire: it needs a fresh proof the SERVICE asks for itself, only the management field has it, and a vault whose
//! core offers no way to change gives a refusal, never a yes. (The real change of the password is tested over a real file in
//! fs-vault-keyring: `way_change.rs`.)
//!
//! Pattern: Integration test over the real socket with a scripted person.

mod common;

use common::wire::{WireServer, introduce, run, word_of_problem};
use fs_vault_service::ServeFlaw;

/// The word of the refusal of `changeWay` asked by the access `kind package part`, or `None` when it went through.
async fn change_way_by(
    server: &WireServer,
    kind: &str,
    package: &str,
    part: &str,
) -> Option<String> {
    let connection = server.connect().await;
    let access = introduce(&connection.client, kind, package, part)
        .await
        .unwrap();
    let reply = access.change_way_request().send().promise.await.unwrap();
    word_of_problem(reply.get().unwrap().get_problem().unwrap())
}

#[test]
fn without_a_proof_kind_the_verb_is_refused() {
    let server = WireServer::start(ServeFlaw::None);
    let got = run(change_way_by(
        &server,
        "person-field",
        "fs-vaults",
        "vault-list",
    ));
    assert!(got.is_some(), "changeWay went through with no person");
}

#[test]
fn when_the_person_does_not_prove_presence_it_is_not_yet() {
    let server = WireServer::start_consenting(ServeFlaw::None, false);
    let got = run(change_way_by(
        &server,
        "person-field",
        "fs-vaults",
        "vault-list",
    ));
    assert_eq!(got.as_deref(), Some("not-yet"));
}

#[test]
fn a_door_without_the_power_is_refused_before_anybody_is_asked() {
    // The person WOULD prove: a plain field and a runner must be refused anyway.
    let server = WireServer::start_consenting(ServeFlaw::None, true);
    for (kind, package, part) in [
        ("person-field", "fs-broadcast", "stream-key"),
        ("runner", "fs-module-broadcast", ""),
    ] {
        let got = run(change_way_by(&server, kind, package, part));
        assert!(got.is_some(), "{kind} {package}: changeWay went through");
    }
}

#[test]
fn a_core_that_offers_no_change_refuses_even_with_a_proof() {
    let server = WireServer::start_consenting(ServeFlaw::None, true);
    let got = run(change_way_by(
        &server,
        "person-field",
        "fs-vaults",
        "vault-list",
    ));
    assert!(got.is_some(), "the harness core has no way changer");
}
