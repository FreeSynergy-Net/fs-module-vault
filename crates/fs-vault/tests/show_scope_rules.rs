//! V-M1: the rule of the show-once scope (`ShowScope`), its row in `DoorRules`, the entry a field made, and a flawed copy that the rows catch.
//!
//! Pattern: Specification test plus a mutant (the rules without the scope) that must turn a row red.

mod common;
use common::*;
use fs_kernel_interfaces::vault::VaultAction::ShowOnce;
use fs_kernel_interfaces::vault::{EntryFacts, EntryKind, VaultAsk};
use fs_kernel_interfaces::vault_capnp::EntryState as Wire;
use fs_kernel_types::CheckedName;
use fs_vault::policy::{All, EntryLive, KindMay, ShowScope, Spec};
use fs_vault::{AccessKind, DoorRules, Refusal};

fn facts(allowed: &[&AccessKind]) -> EntryFacts {
    EntryFacts::new(
        EntryKind::parse("api-key").unwrap(),
        Wire::Active,
        allowed.iter().filter_map(|d| d.name().cloned()).collect(),
    )
}

/// The rules as they were before V-M1: the power and the state, nothing about whose entry it is.
fn without_scope(ask: &VaultAsk<'_>) -> Result<(), Refusal> {
    All(vec![&KindMay, &EntryLive]).check(ask)
}

#[test]
fn a_plain_field_shows_only_an_entry_it_is_named_on_and_the_manager_any() {
    let (field, manager) = (plain_field(), door());
    let none = facts(&[]);
    let own = facts(&[&field]);
    assert_eq!(
        ShowScope.check(&VaultAsk::new(ShowOnce, &none, &field)),
        Err(Refusal::NotAllowed)
    );
    assert_eq!(
        ShowScope.check(&VaultAsk::new(ShowOnce, &own, &field)),
        Ok(())
    );
    assert_eq!(
        ShowScope.check(&VaultAsk::new(ShowOnce, &none, &manager)),
        Ok(())
    );
    assert_eq!(
        ShowScope.check(&VaultAsk::new(ShowOnce, &none, &fs_vault::no_door())),
        Err(Refusal::NotAllowed)
    );
    assert_eq!(
        DoorRules::check(&VaultAsk::new(ShowOnce, &none, &field)),
        Err(Refusal::NotAllowed)
    );
}

#[test]
fn the_rules_before_the_fix_let_a_plain_field_show_a_foreign_entry_and_the_row_sees_it() {
    let field = plain_field();
    let none = facts(&[]);
    let ask = VaultAsk::new(ShowOnce, &none, &field);
    assert_eq!(
        without_scope(&ask),
        Ok(()),
        "the flaw: shown without a name on the entry"
    );
    assert_ne!(DoorRules::check(&ask), Ok(()), "the real rules refuse it");
}

#[tokio::test]
async fn an_entry_a_field_made_names_that_field_but_a_manager_entry_names_nobody() {
    let e = env().await;
    let field = plain_field();
    let made = e
        .core
        .input(&field, new_entry(), secret(b"v"))
        .await
        .unwrap();
    let meta = e.core.meta(&door(), made).await.unwrap();
    assert_eq!(meta.allowed, vec![field.name().cloned().unwrap()]);
    let by_manager = e
        .core
        .input(&door(), new_entry(), secret(b"v"))
        .await
        .unwrap();
    let meta = e.core.meta(&door(), by_manager).await.unwrap();
    assert_eq!(meta.allowed, Vec::new());
}

#[tokio::test]
async fn a_door_that_may_lease_gets_no_creator_mark_and_so_no_lease_right_it_was_never_given() {
    let e = env().await;
    // The runner may lease and not show: whatever it makes carries no mark of its name (its lease still waits for the person).
    let made = e.core.input(&runner(), new_entry(), secret(b"v")).await;
    if let Ok(id) = made {
        let meta = e.core.meta(&door(), id).await.unwrap();
        assert_eq!(meta.allowed, Vec::new());
    }
    // A plain field has no lease power, so its mark cannot be read as a lease: the rule that decides leases refuses it by power.
    let none = facts(&[&plain_field()]);
    assert_eq!(
        KindMay.check(&VaultAsk::new(
            fs_kernel_interfaces::vault::VaultAction::Lease,
            &none,
            &plain_field()
        )),
        Err(Refusal::NotAllowed)
    );
    let mut meta = e
        .core
        .meta(
            &door(),
            e.core.generate(&door(), new_entry()).await.unwrap(),
        )
        .await
        .unwrap();
    fs_vault::policy::creator_consent(&runner(), &mut meta);
    assert_eq!(
        meta.allowed,
        Vec::new(),
        "a door that may lease is never marked"
    );
}
