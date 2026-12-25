//! V-M3 (full security review): a door without the power to generate is refused before the person is asked anything, also for a key
//! bound to one door (THREATS K-11: no power, no prompt).
//!
//! Pattern: Integration test over the real `FreshProof` with a scripted proof (the person's answer is the only fake).

mod common;

use std::rc::Rc;
use std::sync::Arc;

use common::serve;
use fs_kernel_interfaces::object::Stamped;
use fs_kernel_interfaces::vault::conformance::{Sender, sender_stamp, standard_world};
use fs_kernel_interfaces::vault::{EntryKind, EntryLabel, NewEntry};
use fs_kernel_types::{CheckedName, ProviderName};
use fs_vault::{Action, ConnectionId};
use fs_vault_service::fakes::ScriptedProof;
use fs_vault_service::{ConsentLimits, FreshProof, Hardened, ServeFlaw, ServedRoot, WireSpec};

fn stamp() -> Stamped {
    sender_stamp(
        Sender::Person,
        fs_kernel_types::Utc::from_millis(common::START),
    )
}

fn new_key() -> NewEntry {
    NewEntry::new(
        EntryKind::parse("store-key").unwrap(),
        EntryLabel::parse("survey store").unwrap(),
    )
}

#[test]
fn a_runner_that_may_not_generate_is_refused_before_any_prompt_for_a_bound_key() {
    let mut world = standard_world();
    world.runners.push((
        ProviderName::parse("fs-module-survey").unwrap(),
        vec![EntryKind::parse("store-key").unwrap()],
    ));
    let vault = serve(&world, ServeFlaw::None);
    let consent = Rc::new(FreshProof::new(
        vault.core.clone(),
        Arc::new(ScriptedProof(true)),
        ConsentLimits::standard(),
        Rc::new(vault.clock.clone()),
        Hardened::for_tests(),
    ));
    let root = ServedRoot::with_flaws(
        vault.core.clone(),
        vault.catalog.clone(),
        Rc::new(fs_vault_service::fakes::FixedLife(30)),
        Rc::new(vault.clock.clone()),
        fs_kernel_interfaces::vault::VaultSettings::standard(),
        Some(fs_vault_service::ProgramFile::new("module:test").unwrap()),
        vault.flaws,
    )
    .with_consent(consent, ConnectionId::new(1))
    .with_peer_guard(Rc::new(fs_vault_service::peer_watch::Always));
    futures::executor::block_on(async {
        let runner = root
            .introduce_spec(&WireSpec {
                kind: "runner",
                package: "fs-module-survey",
                part: "",
            })
            .await
            .unwrap();
        let made = runner.generate(&new_key(), 32, &stamp()).await;
        assert!(made.is_err(), "a runner may not generate");
    });
    assert!(
        !vault
            .audit
            .lines
            .borrow()
            .iter()
            .any(|l| l.action == Action::ProofPassphrase),
        "no power, no prompt"
    );
}
