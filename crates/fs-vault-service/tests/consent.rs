//! B1 in the service: a fresh proof in front of every consent and every change; the audit line of each proof; no management in a
//! process that is not hardened.
//!
//! Pattern: Integration test over the real `FreshProof` with a scripted proof (the person's answer is the only fake).

mod common;

use std::rc::Rc;

use common::serve;
use fs_kernel_interfaces::object::Stamped;
use fs_kernel_interfaces::vault::conformance::{Sender, sender_stamp, standard_world};
use fs_types::{CheckedName, ObjectId, SecretId};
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

fn root_with(vault: &common::Served, consent: FreshProof) -> Rc<fs_vault_service::ServedRoot> {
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
        .with_consent(Rc::new(consent), ConnectionId::new(1)),
    )
}

fn fresh(
    vault: &common::Served,
    proof: Arc<dyn PresenceProof>,
    limits: ConsentLimits,
) -> FreshProof {
    FreshProof::new(
        vault.core.clone(),
        proof,
        limits,
        Rc::new(vault.clock.clone()),
        Hardened::for_tests(),
    )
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
    sender_stamp(Sender::Person, fs_types::Utc::from_millis(common::START))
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

use std::time::Duration;

use fs_vault_service::fakes::SlowProof;

fn limits(wait_ms: u64, max_declines: u32) -> ConsentLimits {
    ConsentLimits {
        life_millis: 120_000,
        wait: Duration::from_millis(wait_ms),
        max_declines,
    }
}

#[test]
fn a_door_that_may_not_forget_makes_nobody_type_a_password() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let person = Arc::new(SlowProof::new(true, Duration::ZERO));
    let root = root_with(
        &vault,
        fresh(&vault, person.clone(), ConsentLimits::standard()),
    );
    // A runner has no power for `forget`: refused by the door's rules, the prompt is never started.
    let spec = fs_vault_service::WireSpec {
        kind: "runner",
        package: "fs-module-broadcast",
        part: "",
    };
    let access = futures::executor::block_on(root.introduce_spec(&spec)).unwrap();
    let done = futures::executor::block_on(access.forget(&entry(1), &stamp()));
    assert!(done.is_err());
    assert_eq!(person.times_asked(), 0);
}

#[test]
fn a_person_who_does_not_answer_in_time_is_a_refusal_and_the_service_goes_on() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let person = Arc::new(SlowProof::new(true, Duration::from_millis(600)));
    let root = root_with(&vault, fresh(&vault, person.clone(), limits(50, 3)));
    let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    let started = std::time::Instant::now();
    let done = futures::executor::block_on(access.disable(&entry(1), &stamp()));
    assert!(
        started.elapsed() < Duration::from_millis(400),
        "the wait ended at the limit"
    );
    assert!(done.is_err(), "no answer in time is no proof");
    let lines = vault.audit.lines.borrow();
    assert!(
        lines
            .iter()
            .any(|l| l.action == Action::ProofPassphrase && l.outcome_hint.is_some()),
        "the refusal is told"
    );
}

#[test]
fn only_one_prompt_is_open_at_a_time() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let person = Arc::new(SlowProof::new(true, Duration::from_millis(400)));
    let root = root_with(&vault, fresh(&vault, person.clone(), limits(50, 5)));
    let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    // The first prompt times out at 50 ms but its thread still runs until 400 ms: a second question now is refused, not asked.
    assert!(futures::executor::block_on(access.disable(&entry(1), &stamp())).is_err());
    assert!(futures::executor::block_on(access.disable(&entry(1), &stamp())).is_err());
    assert_eq!(person.times_asked(), 1, "one person, one prompt");
}

#[test]
fn a_connection_that_is_declined_too_often_is_not_asked_again() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let person = Arc::new(SlowProof::new(false, Duration::ZERO));
    let root = root_with(&vault, fresh(&vault, person.clone(), limits(2_000, 2)));
    let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    for _ in 0..4 {
        assert!(futures::executor::block_on(access.disable(&entry(1), &stamp())).is_err());
    }
    assert_eq!(
        person.times_asked(),
        2,
        "the third and fourth were refused without a prompt"
    );
}
