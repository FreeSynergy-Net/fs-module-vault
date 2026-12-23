//! B1 in the service: a fresh proof in front of every consent and every change; the audit line of each proof; no management in a
//! process that is not hardened.
//!
//! Pattern: Integration test over the real `FreshProof` with a scripted proof (the person's answer is the only fake).

mod common;

use std::rc::Rc;

use common::serve;
use fs_kernel_interfaces::object::Stamped;
use fs_kernel_interfaces::vault::conformance::{Sender, sender_stamp, standard_world};
use fs_kernel_types::{CheckedName, ObjectId, SecretId};
use fs_vault::{Action, ConnectionId};
use fs_vault_service::fakes::ScriptedProof;
use std::sync::Arc;

use fs_vault::PresenceProof;
use fs_vault_service::{
    ConsentLimits, FreshProof, Hardened, ManagementAbsent, ServeFlaw, WireSpec,
};

fn entry(n: u8) -> SecretId {
    SecretId::new(ObjectId([n; 16]))
}

fn manager_spec() -> WireSpec<'static> {
    WireSpec {
        kind: "person-field",
        package: "fs-vaults",
        part: "vault-list",
    }
}

fn root_with(vault: &common::Served, consent: Rc<FreshProof>) -> Rc<fs_vault_service::ServedRoot> {
    Rc::new(
        fs_vault_service::ServedRoot::with_flaws(
            vault.core.clone(),
            vault.catalog.clone(),
            Rc::new(fs_vault_service::fakes::FixedLife(30)),
            Rc::new(vault.clock.clone()),
            fs_kernel_interfaces::vault::VaultSettings::standard(),
            Some(fs_vault_service::ProgramFile::new("module:test").unwrap()),
            vault.flaws,
        )
        .with_consent(consent, ConnectionId::new(1))
        .with_peer_guard(std::rc::Rc::new(fs_vault_service::peer_watch::Always)),
    )
}

fn fresh(
    vault: &common::Served,
    proof: Arc<dyn PresenceProof>,
    limits: ConsentLimits,
) -> Rc<FreshProof> {
    Rc::new(FreshProof::new(
        vault.core.clone(),
        proof,
        limits,
        Rc::new(vault.clock.clone()),
        Hardened::for_tests(),
    ))
}

fn says(vault: &common::Served, yes: bool) -> Rc<fs_vault_service::ServedRoot> {
    root_with(
        vault,
        fresh(
            vault,
            Arc::new(ScriptedProof(yes)),
            ConsentLimits::standard(),
        ),
    )
}

fn stamp() -> Stamped {
    sender_stamp(
        Sender::Person,
        fs_kernel_types::Utc::from_millis(common::START),
    )
}

#[test]
fn a_test_process_is_dumpable_so_it_cannot_make_management_itself() {
    // `in_this_process` asks the system; a test process is dumpable (see tests/harden.rs), so the answer is: absent.
    let vault = serve(&standard_world(), ServeFlaw::None);
    let got = FreshProof::in_this_process(
        vault.core.clone(),
        Arc::new(ScriptedProof(true)),
        ConsentLimits::standard(),
        Rc::new(vault.clock.clone()),
    );
    assert_eq!(got.err(), Some(ManagementAbsent::NotHardened));
}

#[test]
fn every_proof_is_told_in_the_audit_log_with_entry_and_door_and_no_value() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let root = says(&vault, true);
    let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    futures::executor::block_on(access.disable(&entry(1), &stamp())).unwrap();
    let lines = vault.audit.lines.borrow();
    let proof = lines
        .iter()
        .find(|l| l.action == Action::ProofPassphrase)
        .expect("a proof line");
    assert!(proof.outcome_hint.is_none(), "it counted");
    assert!(proof.entry.is_some());
    assert_eq!(
        proof.door.as_ref().map(CheckedName::as_str),
        Some("field:fs-vaults/vault-list")
    );
    // The proof line comes BEFORE the line of the action itself.
    let at_proof = lines
        .iter()
        .position(|l| l.action == Action::ProofPassphrase);
    let at_disable = lines.iter().position(|l| l.action == Action::Disable);
    assert!(at_proof < at_disable);
}

#[test]
fn a_declined_prompt_is_told_and_the_action_does_not_run() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let root = says(&vault, false);
    let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    let done = futures::executor::block_on(access.forget(&entry(1), &stamp()));
    assert!(done.is_err());
    let lines = vault.audit.lines.borrow();
    assert!(
        lines
            .iter()
            .any(|l| l.action == Action::ProofPassphrase && l.outcome_hint.is_some()),
        "the refusal is told"
    );
    assert!(!lines.iter().any(|l| l.action == Action::Forget));
}

#[test]
fn the_door_of_an_allow_is_the_door_that_is_given_consent() {
    // The sentence the person sees names who is allowed, not who asks: checked at the challenge.
    let vault = serve(&standard_world(), ServeFlaw::None);
    let root = says(&vault, true);
    let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    let target = fs_vault::consent_name("runner:fs-module-broadcast").unwrap();
    futures::executor::block_on(access.allow(&entry(2), &target, &stamp())).unwrap();
    let lines = vault.audit.lines.borrow();
    let proof = lines
        .iter()
        .find(|l| l.action == Action::ProofPassphrase)
        .unwrap();
    assert_eq!(
        proof.door.as_ref().map(CheckedName::as_str),
        Some("runner:fs-module-broadcast")
    );
}

#[test]
fn a_value_is_shown_once_after_a_proof_and_never_again() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let root = says(&vault, true);
    let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    let first = futures::executor::block_on(access.show_once(&entry(1), &stamp()));
    assert!(
        first.is_ok(),
        "the first display after a proof: {:?}",
        first.err()
    );
    let again = futures::executor::block_on(access.show_once(&entry(1), &stamp()));
    assert!(again.is_err(), "the second display is refused");
    let lines = vault.audit.lines.borrow();
    assert!(lines.iter().any(|l| l.action == Action::ShowOnce));
}

#[test]
fn nothing_is_shown_without_a_proof_and_the_prompt_is_not_wasted_on_a_shown_value() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let declined = says(&vault, false);
    let access = futures::executor::block_on(declined.introduce_spec(&manager_spec())).unwrap();
    assert!(futures::executor::block_on(access.show_once(&entry(1), &stamp())).is_err());
    let lines = vault.audit.lines.borrow();
    assert!(
        !lines.iter().any(|l| l.action == Action::ShowOnce),
        "no proof, no display"
    );
}
