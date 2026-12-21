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
use fs_vault_service::{FreshProof, ManagementAbsent, ServeFlaw, WireSpec};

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

fn root_with(
    vault: &common::Served,
    says: bool,
    hardened: bool,
) -> Result<Rc<fs_vault_service::ServedRoot>, ManagementAbsent> {
    let consent = FreshProof::new(
        vault.core.clone(),
        Box::new(ScriptedProof(says)),
        60_000,
        Rc::new(vault.clock.clone()),
        hardened,
    )?;
    Ok(Rc::new(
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
    ))
}

fn stamp() -> Stamped {
    sender_stamp(Sender::Person, fs_types::Utc::from_millis(common::START))
}

#[test]
fn a_process_that_is_not_hardened_has_no_management() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let got = root_with(&vault, true, false);
    assert_eq!(got.err(), Some(ManagementAbsent::NotHardened));
}

#[test]
fn every_proof_is_told_in_the_audit_log_with_entry_and_door_and_no_value() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let root = root_with(&vault, true, true).unwrap();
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
    let root = root_with(&vault, false, true).unwrap();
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
    let root = root_with(&vault, true, true).unwrap();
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
