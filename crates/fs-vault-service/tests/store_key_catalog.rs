//! The store key on the real service, part 2 (S6): the bound door must be, and stay, installed with the kind in the catalog.

mod common;

use common::serve;
use fs_kernel_interfaces::object::Stamped;
use fs_kernel_interfaces::vault::conformance::{Sender, sender_stamp, standard_world};
use fs_kernel_interfaces::vault::{EntryKind, NewEntry, Purpose, VaultAccess};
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

use fs_vault_service::catalog::{CatalogLook, Declared};
use fs_vault_service::fakes::FakeCatalog;
use std::cell::RefCell;

/// A catalog the test can change while connections are open (a package removed, replaced, or its kinds changed).
struct Switch(RefCell<FakeCatalog>);

impl CatalogLook for Switch {
    fn declared(&self, access: &fs_kernel_interfaces::vault::AccessKind) -> Option<Declared> {
        self.0.borrow().declared(access)
    }
}

fn catalog_of(survey: Option<Vec<EntryKind>>) -> FakeCatalog {
    let mut runners = vec![];
    if let Some(kinds) = survey {
        runners.push(("fs-module-survey".to_owned(), kinds));
    }
    runners.push((
        "fs-module-plain".to_owned(),
        vec![EntryKind::parse("password").unwrap()],
    ));
    FakeCatalog::new(
        runners,
        vec![(
            "fs-vaults".to_owned(),
            fs_kernel_interfaces::vault::FieldName::parse("vault-list").unwrap(),
        )],
    )
}

fn store_key_kind() -> Vec<EntryKind> {
    vec![EntryKind::parse("store-key").unwrap()]
}

fn root_over(
    vault: &common::Served,
    catalog: Rc<Switch>,
    n: u64,
) -> Rc<fs_vault_service::ServedRoot> {
    let consent = fs_vault_service::FreshProof::new(
        vault.core.clone(),
        std::sync::Arc::new(fs_vault_service::fakes::ScriptedProof(true)),
        fs_vault_service::ConsentLimits::standard(),
        Rc::new(vault.clock.clone()),
        fs_vault_service::Hardened::for_tests(),
    );
    Rc::new(
        fs_vault_service::ServedRoot::with_flaws(
            vault.core.clone(),
            catalog,
            Rc::new(fs_vault_service::fakes::FixedLife(30)),
            Rc::new(vault.clock.clone()),
            fs_kernel_interfaces::vault::VaultSettings::standard(),
            Some(fs_vault_service::ProgramFile::new("module:test").unwrap()),
            vault.flaws,
        )
        .with_consent(Rc::new(consent), fs_vault::ConnectionId::new(n))
        .with_peer_guard(std::rc::Rc::new(fs_vault_service::peer_watch::Always)),
    )
}

#[test]
fn a_store_key_is_bound_only_to_a_module_the_catalog_grants_with_that_kind() {
    let vault = serve(&world(), ServeFlaw::None);
    let catalog = Rc::new(Switch(RefCell::new(catalog_of(Some(store_key_kind())))));
    futures::executor::block_on(async {
        let person = root_over(&vault, catalog.clone(), 1)
            .introduce_spec(&manager())
            .await
            .unwrap();
        let id = person.generate(&new_key(), 32, &stamp()).await.unwrap();
        let unknown = fs_vault::consent_name("runner:fs-module-nobody").unwrap();
        assert!(
            person.allow(&id, &unknown, &stamp()).await.is_err(),
            "unknown package"
        );
        let plain = fs_vault::consent_name("runner:fs-module-plain").unwrap();
        assert!(
            person.allow(&id, &plain, &stamp()).await.is_err(),
            "no store-key in runs_with"
        );
        let field = fs_vault::consent_name("field:fs-vaults/vault-list").unwrap();
        assert!(
            person.allow(&id, &field, &stamp()).await.is_err(),
            "only a runner can be bound"
        );
        let survey = fs_vault::consent_name("runner:fs-module-survey").unwrap();
        assert!(person.allow(&id, &survey, &stamp()).await.is_ok());
    });
}

#[test]
fn a_package_removed_or_changed_after_the_binding_gets_no_lease() {
    let vault = serve(&world(), ServeFlaw::None);
    let catalog = Rc::new(Switch(RefCell::new(catalog_of(Some(store_key_kind())))));
    futures::executor::block_on(async {
        let person = root_over(&vault, catalog.clone(), 1)
            .introduce_spec(&manager())
            .await
            .unwrap();
        let id = person.generate(&new_key(), 32, &stamp()).await.unwrap();
        let survey_name = fs_vault::consent_name("runner:fs-module-survey").unwrap();
        person.allow(&id, &survey_name, &stamp()).await.unwrap();
        let survey = root_over(&vault, catalog.clone(), 2)
            .introduce_spec(&module("fs-module-survey"))
            .await
            .unwrap();
        let purpose = Purpose::parse("store-key").unwrap();
        assert!(
            survey.lease(&id, &purpose, &stamp()).await.is_ok(),
            "installed: leases"
        );
        // the package is removed
        *catalog.0.borrow_mut() = catalog_of(None);
        assert!(
            survey.lease(&id, &purpose, &stamp()).await.is_err(),
            "removed: refused"
        );
        // the package comes back but without the kind
        *catalog.0.borrow_mut() = catalog_of(Some(vec![EntryKind::parse("password").unwrap()]));
        assert!(
            survey.lease(&id, &purpose, &stamp()).await.is_err(),
            "changed: refused"
        );
        // installed again with the kind: leases again (fail closed is not permanent)
        *catalog.0.borrow_mut() = catalog_of(Some(store_key_kind()));
        assert!(
            survey.lease(&id, &purpose, &stamp()).await.is_ok(),
            "installed again"
        );
    });
}

#[test]
fn a_door_with_no_right_to_allow_hears_the_same_for_a_bound_key_a_plain_entry_and_an_unknown_id() {
    let vault = serve(&world(), ServeFlaw::None);
    futures::executor::block_on(async {
        let person = access(&vault, &manager()).await;
        let bound = person.generate(&new_key(), 32, &stamp()).await.unwrap();
        // A real plain entry (a password the person made), and an id that is none.
        let plain = person
            .generate(
                &NewEntry::new(
                    EntryKind::parse("password").unwrap(),
                    fs_kernel_interfaces::vault::EntryLabel::parse("plain one").unwrap(),
                ),
                32,
                &stamp(),
            )
            .await
            .unwrap();
        let unknown = fs_kernel_types::SecretId::new(fs_kernel_types::ObjectId([2; 16]));
        let survey = access(&vault, &module("fs-module-survey")).await;
        let name = fs_vault::consent_name("runner:fs-module-survey").unwrap();
        let for_bound = survey
            .allow(&bound, &name, &stamp())
            .await
            .err()
            .map(|d| d.reason());
        let for_plain = survey
            .allow(&plain, &name, &stamp())
            .await
            .err()
            .map(|d| d.reason());
        let for_unknown = survey
            .allow(&unknown, &name, &stamp())
            .await
            .err()
            .map(|d| d.reason());
        assert!(for_bound.is_some());
        assert_eq!(
            for_bound, for_plain,
            "the answer must not tell a bound key from a plain entry"
        );
        assert_eq!(
            for_plain, for_unknown,
            "nor a real entry from an id that is none"
        );
    });
}

#[test]
fn a_store_key_of_any_other_length_than_the_cipher_key_is_refused_and_the_exact_one_is_made() {
    let vault = serve(&world(), ServeFlaw::None);
    futures::executor::block_on(async {
        let person = access(&vault, &manager()).await;
        for short in [16, 24, 31, 33, 64, 1024] {
            assert!(
                person.generate(&new_key(), short, &stamp()).await.is_err(),
                "{short} bytes"
            );
        }
        assert!(person.generate(&new_key(), 32, &stamp()).await.is_ok());
    });
}
