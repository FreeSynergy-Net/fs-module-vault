//! The rules of the kind `store-key`, on the real core: made by the vault only, leased by its ONE bound door, for its one purpose.

mod common;
use common::*;
use fs_kernel_types::CheckedName;
use fs_vault::Spent;
use fs_vault::Verb;
use fs_vault::testing::spent;
use fs_vault::{AccessKind, Kind, Label, NewEntry, Purpose, Refusal, VaultError};

fn store_key() -> NewEntry {
    NewEntry {
        kind: Kind::new("store-key").unwrap(),
        label: Label::new("survey store").unwrap(),
    }
}
async fn make(e: &Env) -> fs_kernel_types::SecretId {
    let proof = Spent::for_tests_kind(
        Verb::Generate,
        Kind::new("store-key").unwrap(),
        door().name().unwrap().clone(),
    );
    e.core
        .generate_with(&door(), store_key(), 32, proof)
        .await
        .unwrap()
}
fn module(name: &str) -> AccessKind {
    kinds()
        .parse_spec("runner", name, "")
        .unwrap()
        .resolved(vec![
            fs_kernel_interfaces::vault::EntryKind::parse("store-key").unwrap(),
        ])
}
fn p(s: &str) -> Purpose {
    Purpose::new(s).unwrap()
}
fn refused<T: std::fmt::Debug>(r: Result<T, VaultError>) -> Refusal {
    match r {
        Err(VaultError::Refused(x)) => x,
        other => panic!("expected a refusal, got {other:?}"),
    }
}
async fn bind(e: &Env, id: fs_kernel_types::SecretId, who: &AccessKind) {
    let name = who.name().unwrap().clone();
    e.core
        .allow(
            &door(),
            id,
            &name,
            spent(Verb::Allow, id, &door(), Some(&name)),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn the_bound_door_leases_for_the_store_key_purpose() {
    let e = env().await;
    let id = make(&e).await;
    let survey = module("fs-module-survey");
    bind(&e, id, &survey).await;
    let lease = e
        .core
        .lease_bound(&survey, id, p("store-key"), &|_| true)
        .await
        .unwrap();
    assert_eq!(
        e.core.material(&lease).await.unwrap().expose_secret().len(),
        32
    );
}

#[tokio::test]
async fn another_purpose_is_refused_for_a_store_key() {
    let e = env().await;
    let id = make(&e).await;
    let survey = module("fs-module-survey");
    bind(&e, id, &survey).await;
    assert_eq!(
        refused(
            e.core
                .lease_bound(&survey, id, p("deploy.start"), &|_| true)
                .await
        ),
        Refusal::NotAllowed
    );
}

#[tokio::test]
async fn the_store_key_purpose_is_refused_for_any_other_kind() {
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    agree(&e.core, id).await;
    assert_eq!(
        refused(e.core.lease(&runner(), id, p("store-key")).await),
        Refusal::NotAllowed
    );
}

#[tokio::test]
async fn module_b_cannot_lease_the_key_of_module_a() {
    let e = env().await;
    let id = make(&e).await;
    bind(&e, id, &module("fs-module-survey")).await;
    let other = module("fs-module-other");
    // not agreed: the person has not said yes to it
    assert_eq!(
        refused(
            e.core
                .lease_bound(&other, id, p("store-key"), &|_| true)
                .await
        ),
        Refusal::NotYet
    );
}

#[tokio::test]
async fn a_second_door_cannot_be_bound() {
    let e = env().await;
    let id = make(&e).await;
    bind(&e, id, &module("fs-module-survey")).await;
    let other = module("fs-module-other").name().unwrap().clone();
    let got = e
        .core
        .allow(
            &door(),
            id,
            &other,
            spent(Verb::Allow, id, &door(), Some(&other)),
        )
        .await;
    assert_eq!(refused(got), Refusal::NotAllowed);
}

#[tokio::test]
async fn a_store_key_cannot_be_typed_in_nor_shown_nor_rotated_by_input() {
    let e = env().await;
    // typed in: refused at the birth
    let typed = e.core.input(&door(), store_key(), secret(b"typed")).await;
    assert_eq!(refused(typed), Refusal::NotAllowed);
    let id = make(&e).await;
    // shown once: refused
    let shown = e
        .core
        .show_once(&door(), id, spent(Verb::ShowOnce, id, &door(), None))
        .await;
    assert_eq!(refused(shown), Refusal::NotAllowed);
    // rotation by input: the new value is refused
    e.core
        .rotate(&door(), id, spent(Verb::Rotate, id, &door(), None))
        .await
        .unwrap();
    let submitted = e.core.submit(&door(), id, secret(b"new")).await;
    assert_eq!(refused(submitted), Refusal::NotAllowed);
}

#[tokio::test]
async fn an_ordinary_kind_keeps_all_of_it() {
    let e = env().await;
    let id = e
        .core
        .input(&door(), new_entry(), secret(b"typed"))
        .await
        .unwrap();
    let shown = e
        .core
        .show_once(&door(), id, spent(Verb::ShowOnce, id, &door(), None))
        .await
        .unwrap();
    assert_eq!(shown.expose_secret(), b"typed");
}

#[tokio::test]
async fn a_store_key_is_not_made_without_a_proof() {
    let e = env().await;
    assert_eq!(
        refused(e.core.generate(&door(), store_key()).await),
        Refusal::NotYet
    );
}

#[tokio::test]
async fn a_proof_for_another_kind_or_another_door_makes_nothing() {
    let e = env().await;
    let other_kind = Spent::for_tests_kind(
        Verb::Generate,
        Kind::new("api-key").unwrap(),
        door().name().unwrap().clone(),
    );
    assert_eq!(
        refused(
            e.core
                .generate_with(&door(), store_key(), 32, other_kind)
                .await
        ),
        Refusal::NotYet
    );
    let other_door = Spent::for_tests_kind(
        Verb::Generate,
        Kind::new("store-key").unwrap(),
        runner().name().unwrap().clone(),
    );
    assert_eq!(
        refused(
            e.core
                .generate_with(&door(), store_key(), 32, other_door)
                .await
        ),
        Refusal::NotYet
    );
    let another_verb = Spent::for_tests_kind(
        Verb::Allow,
        Kind::new("store-key").unwrap(),
        door().name().unwrap().clone(),
    );
    assert_eq!(
        refused(
            e.core
                .generate_with(&door(), store_key(), 32, another_verb)
                .await
        ),
        Refusal::NotYet
    );
}

#[tokio::test]
async fn an_ordinary_kind_is_generated_without_a_proof_as_before() {
    let e = env().await;
    assert!(e.core.generate(&door(), new_entry()).await.is_ok());
}

#[tokio::test]
async fn the_plain_lease_refuses_a_bound_key() {
    let e = env().await;
    let id = make(&e).await;
    let survey = module("fs-module-survey");
    bind(&e, id, &survey).await;
    // even the bound door cannot lease it without the service's catalog check
    assert_eq!(
        refused(e.core.lease(&survey, id, p("store-key")).await),
        Refusal::NotAllowed
    );
}

#[tokio::test]
async fn the_bound_lease_refuses_when_the_catalog_no_longer_grants() {
    let e = env().await;
    let id = make(&e).await;
    let survey = module("fs-module-survey");
    bind(&e, id, &survey).await;
    assert_eq!(
        refused(
            e.core
                .lease_bound(&survey, id, p("store-key"), &|_| false)
                .await
        ),
        Refusal::NotAllowed
    );
}
