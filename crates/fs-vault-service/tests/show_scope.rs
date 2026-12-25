//! V-M1 (full security review): show-once is narrowed. A plain field may show only an entry it made or the person agreed it for; any
//! other entry answers like an absent one BEFORE any prompt, and a door that keeps asking is paced.
//!
//! Pattern: Integration test over the real `FreshProof` with a scripted proof (the person's answer is the only fake).

mod common;

use std::rc::Rc;
use std::sync::Arc;

use common::serve;
use fs_kernel_interfaces::vault::conformance::{Sender, sender_stamp, standard_world};
use fs_kernel_types::{ObjectId, SecretId, Utc};
use fs_vault::{Action, ConnectionId};
use fs_vault_service::fakes::ScriptedProof;
use fs_vault_service::lease_rate::{LeaseRate, PacedLife};
use fs_vault_service::life::DataLife;
use fs_vault_service::{ConsentLimits, FreshProof, Hardened, ServedRoot, WireSpec};

fn entry(n: u8) -> SecretId {
    SecretId::new(ObjectId([n; 16]))
}

fn stamp() -> fs_kernel_interfaces::object::Stamped {
    sender_stamp(Sender::Person, Utc::from_millis(1))
}

fn field_spec() -> WireSpec<'static> {
    WireSpec {
        kind: "person-field",
        package: "fs-broadcast",
        part: "stream-key",
    }
}

fn manager_spec() -> WireSpec<'static> {
    WireSpec {
        kind: "person-field",
        package: "fs-vaults",
        part: "vault-list",
    }
}

fn root(
    vault: &common::Served,
    life: Rc<dyn fs_vault_service::life::PermitLife>,
) -> Rc<ServedRoot> {
    let consent = Rc::new(FreshProof::new(
        vault.core.clone(),
        Arc::new(ScriptedProof(true)),
        ConsentLimits::standard(),
        Rc::new(vault.clock.clone()),
        Hardened::for_tests(),
    ));
    Rc::new(
        ServedRoot::with_flaws(
            vault.core.clone(),
            vault.catalog.clone(),
            life,
            Rc::new(vault.clock.clone()),
            fs_kernel_interfaces::vault::VaultSettings::standard(),
            Some(fs_vault_service::ProgramFile::new("module:test").unwrap()),
            vault.flaws,
        )
        .with_consent(consent, ConnectionId::new(1))
        .with_peer_guard(Rc::new(fs_vault_service::peer_watch::Always)),
    )
}

fn asked(vault: &common::Served) -> bool {
    vault
        .audit
        .lines
        .borrow()
        .iter()
        .any(|l| l.action == Action::ProofPassphrase)
}

#[test]
fn a_plain_field_cannot_show_an_entry_it_did_not_make_and_is_not_asked_first() {
    let vault = serve(&standard_world(), fs_vault_service::ServeFlaw::None);
    let root = root(&vault, Rc::new(fs_vault_service::fakes::FixedLife(30)));
    let field = futures::executor::block_on(root.introduce_spec(&field_spec())).unwrap();
    for n in [1, 2, 3] {
        let shown = futures::executor::block_on(field.show_once(&entry(n), &stamp()));
        assert!(
            shown.is_err(),
            "entry {n} must not be shown to a plain field"
        );
    }
    assert!(
        !asked(&vault),
        "no prompt for an entry the door may not show"
    );
    let missing = futures::executor::block_on(field.show_once(&entry(9), &stamp())).err();
    let other = futures::executor::block_on(field.show_once(&entry(1), &stamp())).err();
    assert_eq!(
        format!("{missing:?}"),
        format!("{other:?}"),
        "an entry that exists answers like one that does not"
    );
}

#[test]
fn the_management_field_still_shows_any_live_entry() {
    let vault = serve(&standard_world(), fs_vault_service::ServeFlaw::None);
    let root = root(&vault, Rc::new(fs_vault_service::fakes::FixedLife(30)));
    let manager = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    assert!(futures::executor::block_on(manager.show_once(&entry(2), &stamp())).is_ok());
}

#[test]
fn a_door_that_keeps_asking_is_paced_even_when_every_call_is_refused() {
    let vault = serve(&standard_world(), fs_vault_service::ServeFlaw::None);
    let life = Rc::new(PacedLife::new(
        DataLife::standard(),
        LeaseRate::parse("max-leases = 2\nwindow-seconds = 60\n").unwrap(),
    ));
    let root = root(&vault, life);
    let field = futures::executor::block_on(root.introduce_spec(&field_spec())).unwrap();
    let word = |r: Result<_, fs_kernel_interfaces::vault::VaultDenied>| match r {
        Ok(_) => "ok".to_owned(),
        Err(e) => format!("{e:?}"),
    };
    let first = word(futures::executor::block_on(
        field.show_once(&entry(1), &stamp()),
    ));
    let second = word(futures::executor::block_on(
        field.show_once(&entry(1), &stamp()),
    ));
    let third = word(futures::executor::block_on(
        field.show_once(&entry(1), &stamp()),
    ));
    assert_eq!(first, second);
    assert_ne!(first, third, "the third call is over the pace: not-yet");
}
