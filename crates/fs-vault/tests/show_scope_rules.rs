//! V-M1: the rule of the show-once scope (`ShowScope`), its row in `DoorRules`, the entry a field made, and a flawed copy that the rows catch.
//!
//! Pattern: Specification test plus a mutant (the rules without the scope) that must turn a row red.

mod common;
use common::*;
use fs_kernel_interfaces::vault::VaultAction::ShowOnce;
use fs_kernel_interfaces::vault::{EntryFacts, EntryKind, VaultAsk};
use fs_kernel_interfaces::vault_capnp::EntryState as Wire;
use fs_kernel_types::CheckedName;
use fs_vault::policy::{All, EntryLive, KindMay, PersonAgreed, ShowScope, Spec, creator_mark};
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

/// A door that may show once AND lease (no standard kind is one: a later package version could make one). Without the lease line in
/// `creator_mark` this row goes RED: the entry it made would carry the door's name and the lease below would pass without the person's yes.
#[tokio::test]
async fn a_door_that_may_show_once_and_lease_gets_no_creator_mark_and_its_lease_waits_for_the_person()
 {
    use fs_kernel_interfaces::vault::VaultAction::{Lease, ShowOnce};
    let e = env().await;
    let id = e.core.generate(&door(), new_entry()).await.unwrap();
    let mut meta = e.core.meta(&door(), id).await.unwrap();
    let stand_in = runner(); // the name of the door; its powers are asked below as a door with both
    let both = |action| action == ShowOnce || action == Lease;
    creator_mark(stand_in.name(), both, &mut meta);
    assert_eq!(
        meta.allowed,
        Vec::new(),
        "(a) no creator mark for a door that may lease"
    );
    let f = EntryFacts::new(
        EntryKind::parse("api-key").unwrap(),
        Wire::Active,
        meta.allowed.clone(),
    );
    assert_eq!(
        PersonAgreed.check(&VaultAsk::new(Lease, &f, &stand_in)),
        Err(Refusal::NotYet),
        "(b) the lease waits until the person agrees"
    );
    // A door that only shows once is marked, as before.
    creator_mark(plain_field().name(), |a| a == ShowOnce, &mut meta);
    assert_eq!(meta.allowed.len(), 1);
}
