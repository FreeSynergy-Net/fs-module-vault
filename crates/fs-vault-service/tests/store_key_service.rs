//! The store key on the REAL service (advisors 1 + 2, 22.12.2026): the vault makes the key through a person's management field, ONE
//! module door leases it for its one purpose, and no module can generate, list, type in or show it. The core rows prove the shape
//! (fs-vault/tests/store_key_rules.rs); these prove the floor through the served access.

mod common;

use common::serve;
use fs_kernel_interfaces::object::Stamped;
use fs_kernel_interfaces::vault::conformance::{Sender, sender_stamp, standard_world};
use fs_kernel_interfaces::vault::{EntryKind, NewEntry, Purpose, VaultAccess, VaultReason};
use fs_kernel_types::{CheckedName, ProviderName};
use fs_vault_service::{ServeFlaw, WireSpec};
use std::rc::Rc;

fn stamp() -> Stamped {
    sender_stamp(
        Sender::Person,
        fs_kernel_types::Utc::from_millis(common::START),
    )
}
fn manager() -> WireSpec<'static> {
    WireSpec {
        kind: "person-field",
        package: "fs-vaults",
        part: "vault-list",
    }
}
fn module(name: &'static str) -> WireSpec<'static> {
    WireSpec {
        kind: "runner",
        package: name,
        part: "",
    }
}
fn world() -> fs_kernel_interfaces::vault::conformance::VaultWorld {
    let mut w = standard_world();
    let store_key = EntryKind::parse("store-key").unwrap();
    for name in ["fs-module-survey", "fs-module-other"] {
        w.runners.retain(|(p, _)| p.as_str() != name);
        w.runners
            .push((ProviderName::parse(name).unwrap(), vec![store_key.clone()]));
    }
    w
}
fn new_key() -> NewEntry {
    NewEntry::new(
        EntryKind::parse("store-key").unwrap(),
        fs_kernel_interfaces::vault::EntryLabel::parse("survey store").unwrap(),
    )
}
async fn access(vault: &common::Served, spec: &WireSpec<'_>) -> Rc<dyn VaultAccess> {
    vault.connection().introduce_spec(spec).await.unwrap()
}

#[test]
fn a_module_seat_can_neither_generate_nor_list_a_store_key() {
    let vault = serve(&world(), ServeFlaw::None);
    futures::executor::block_on(async {
        let survey = access(&vault, &module("fs-module-survey")).await;
        let made = survey.generate(&new_key(), 32, &stamp()).await;
        assert_eq!(made.err().map(|d| d.reason()), Some(VaultReason::NoAccess));
        let listed = survey.list(&stamp()).await;
        assert_eq!(
            listed.err().map(|d| d.reason()),
            Some(VaultReason::NoAccess)
        );
    });
}

#[test]
fn the_person_makes_it_and_binds_one_module_which_leases_it() {
    let vault = serve(&world(), ServeFlaw::None);
    futures::executor::block_on(async {
        let person = access(&vault, &manager()).await;
        let id = person.generate(&new_key(), 32, &stamp()).await.unwrap();
        let survey_name = fs_vault::consent_name("runner:fs-module-survey").unwrap();
        person.allow(&id, &survey_name, &stamp()).await.unwrap();
        let survey = access(&vault, &module("fs-module-survey")).await;
        let purpose = Purpose::parse("store-key").unwrap();
        let lease = survey.lease(&id, &purpose, &stamp()).await.unwrap();
        assert_eq!(lease.material().await.unwrap().expose_secret().len(), 32);
    });
}

#[test]
fn module_b_cannot_lease_the_key_bound_to_module_a() {
    let vault = serve(&world(), ServeFlaw::None);
    futures::executor::block_on(async {
        let person = access(&vault, &manager()).await;
        let id = person.generate(&new_key(), 32, &stamp()).await.unwrap();
        let survey_name = fs_vault::consent_name("runner:fs-module-survey").unwrap();
        person.allow(&id, &survey_name, &stamp()).await.unwrap();
        let other = access(&vault, &module("fs-module-other")).await;
        let purpose = Purpose::parse("store-key").unwrap();
        let got = other.lease(&id, &purpose, &stamp()).await;
        assert!(got.is_err(), "module B must not lease module A's key");
    });
}

#[test]
fn a_second_module_cannot_be_allowed_on_a_bound_key() {
    let vault = serve(&world(), ServeFlaw::None);
    futures::executor::block_on(async {
        let person = access(&vault, &manager()).await;
        let id = person.generate(&new_key(), 32, &stamp()).await.unwrap();
        let a = fs_vault::consent_name("runner:fs-module-survey").unwrap();
        let b = fs_vault::consent_name("runner:fs-module-other").unwrap();
        person.allow(&id, &a, &stamp()).await.unwrap();
        assert!(person.allow(&id, &b, &stamp()).await.is_err());
    });
}

#[test]
fn the_person_cannot_show_a_store_key_once() {
    let vault = serve(&world(), ServeFlaw::None);
    futures::executor::block_on(async {
        let person = access(&vault, &manager()).await;
        let id = person.generate(&new_key(), 32, &stamp()).await.unwrap();
        assert!(person.show_once(&id, &stamp()).await.is_err());
    });
}

#[test]
fn a_store_key_is_not_made_when_the_person_does_not_prove_presence() {
    let vault = serve(&world(), ServeFlaw::None);
    // the same vault, a connection whose person answers "no"
    let consent = fs_vault_service::FreshProof::new(
        vault.core.clone(),
        std::sync::Arc::new(fs_vault_service::fakes::ScriptedProof(false)),
        fs_vault_service::ConsentLimits::standard(),
        Rc::new(vault.clock.clone()),
        fs_vault_service::Hardened::for_tests(),
    );
    let root = Rc::new(
        fs_vault_service::ServedRoot::with_flaws(
            vault.core.clone(),
            vault.catalog.clone(),
            Rc::new(fs_vault_service::fakes::FixedLife(30)),
            Rc::new(vault.clock.clone()),
            fs_kernel_interfaces::vault::VaultSettings::standard(),
            Some(fs_vault_service::ProgramFile::new("module:test").unwrap()),
            vault.flaws,
        )
        .with_consent(Rc::new(consent), fs_vault::ConnectionId::new(2))
        .with_peer_guard(std::rc::Rc::new(fs_vault_service::peer_watch::Always)),
    );
    futures::executor::block_on(async {
        let person = root.introduce_spec(&manager()).await.unwrap();
        let before = person.list(&stamp()).await.unwrap().len();
        assert!(person.generate(&new_key(), 32, &stamp()).await.is_err());
        let after = person.list(&stamp()).await.unwrap().len();
        assert_eq!(before, after, "nothing was made");
    });
}
