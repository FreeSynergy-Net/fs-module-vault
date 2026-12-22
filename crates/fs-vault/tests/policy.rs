mod common;
use common::*;
use fs_kernel_interfaces::vault::VaultAction::{Allow, Lease, Meta};
use fs_kernel_interfaces::vault::{EntryFacts, EntryKind, VaultAsk};
use fs_kernel_interfaces::vault_capnp::EntryState as Wire;
use fs_kernel_types::CheckedName;
use fs_kernel_types::Utc;
use fs_vault::door::consent_name;
use fs_vault::policy::{
    All, EntryCase, EntryLive, KindMay, OwnerIsMe, PersonAgreed, RunsWithKind, Spec, rule_on,
};
use fs_vault::{AccessKind, EntryMeta, EntryState, Kind, Label, Purpose, Refusal};

fn meta(
    state: EntryState,
    owner: fs_kernel_types::PersonRef,
    allowed: &[&AccessKind],
) -> EntryMeta {
    EntryMeta {
        id: fs_kernel_types::SecretId::new(fs_kernel_types::ObjectId([1; 16])),
        kind: Kind::new("api-key").unwrap(),
        label: Label::new("x").unwrap(),
        owner,
        allowed: allowed.iter().filter_map(|d| d.name().cloned()).collect(),
        state,
        created: Utc::from_millis(1),
        rotated: None,
        shown: false,
        props: fs_vault::kind_rules::KindProps::default(),
    }
}

fn facts(state: Wire, allowed: &[&AccessKind]) -> EntryFacts {
    EntryFacts::new(
        EntryKind::parse("api-key").unwrap(),
        state,
        allowed.iter().filter_map(|d| d.name().cloned()).collect(),
    )
}

#[test]
fn kind_may_alone() {
    let f = facts(Wire::Active, &[]);
    assert_eq!(KindMay.check(&VaultAsk::new(Lease, &f, &runner())), Ok(()));
    for (door, action) in [
        (runner(), Meta),
        (plain_field(), Lease),
        (plain_field(), Meta),
        (plain_field(), Allow),
        (fs_vault::no_door(), Lease),
        (fs_vault::no_door(), Meta),
    ] {
        assert_eq!(
            KindMay.check(&VaultAsk::new(action, &f, &door)),
            Err(Refusal::NotAllowed),
            "{} {action:?}",
            door.key()
        );
    }
    assert_eq!(KindMay.check(&VaultAsk::new(Allow, &f, &door())), Ok(()));
}

#[test]
fn runs_with_alone() {
    let f = facts(Wire::Active, &[]);
    let nothing = kinds().parse_spec("runner", "fs-module-x", "").unwrap();
    assert_eq!(
        RunsWithKind.check(&VaultAsk::new(Lease, &f, &runner())),
        Ok(())
    );
    assert_eq!(
        RunsWithKind.check(&VaultAsk::new(Lease, &f, &nothing)),
        Err(Refusal::NotAllowed),
        "a runner the catalog has not resolved runs with nothing"
    );
}

#[test]
fn person_agreed_alone_says_not_yet_and_nothing_else() {
    let (r, s) = (runner(), stranger());
    let f = facts(Wire::Active, &[&r]);
    assert_eq!(PersonAgreed.check(&VaultAsk::new(Lease, &f, &r)), Ok(()));
    assert_eq!(
        PersonAgreed.check(&VaultAsk::new(Lease, &f, &s)),
        Err(Refusal::NotYet)
    );
    assert_eq!(
        PersonAgreed.check(&VaultAsk::new(Lease, &f, &fs_vault::no_door())),
        Err(Refusal::NotYet),
        "a door without a name is never agreed to"
    );
}

#[test]
fn entry_live_alone() {
    let r = runner();
    for (s, want) in [
        (Wire::Active, Ok(())),
        (Wire::Disabled, Err(Refusal::NotAllowed)),
        (Wire::Rotating, Err(Refusal::NotAllowed)),
        (Wire::Forgotten, Err(Refusal::NotAllowed)),
    ] {
        assert_eq!(
            EntryLive.check(&VaultAsk::new(Lease, &facts(s, &[]), &r)),
            want
        );
    }
}

#[test]
fn owner_is_me_alone() {
    let o = me();
    let d = door();
    let c = |m| EntryCase {
        door: &d,
        meta: m,
        owner: &o,
    };
    let mine = meta(EntryState::Active, me(), &[]);
    let theirs = meta(EntryState::Active, other(), &[]);
    assert_eq!(OwnerIsMe.check(&c(&mine)), Ok(()));
    assert_eq!(OwnerIsMe.check(&c(&theirs)), Err(Refusal::NotOwner));
}

#[test]
fn rule_on_combination() {
    let o = me();
    let (r, s) = (runner(), stranger());
    let ok = meta(EntryState::Active, me(), &[&r]);
    let case = |d, m| EntryCase {
        door: d,
        meta: m,
        owner: &o,
    };
    let (r, s, ok) = (&r, &s, &ok);
    assert_eq!(rule_on(Lease, &case(r, ok)), Ok(()));
    assert_eq!(rule_on(Lease, &case(s, ok)), Err(Refusal::NotYet));
    let gone = meta(EntryState::Disabled, me(), &[r]);
    assert_eq!(rule_on(Lease, &case(r, &gone)), Err(Refusal::NotAllowed));
    let alien = meta(EntryState::Active, other(), &[r]);
    assert_eq!(rule_on(Lease, &case(r, &alien)), Err(Refusal::NotOwner));
}

#[test]
fn all_takes_the_first_refusal_in_order() {
    let s = stranger();
    let f = facts(Wire::Disabled, &[]);
    let ask = VaultAsk::new(Lease, &f, &s);
    assert_eq!(
        All(vec![&EntryLive, &PersonAgreed]).check(&ask),
        Err(Refusal::NotAllowed)
    );
    assert_eq!(
        All(vec![&PersonAgreed, &EntryLive]).check(&ask),
        Err(Refusal::NotYet)
    );
}

#[test]
fn consent_names_are_doors_never_programs() {
    for ok in ["runner:fs-module-broadcast", "field:fs-vaults/secret"] {
        assert!(consent_name(ok).is_ok(), "{ok}");
    }
    for bad in [
        "program:python3",
        "module:broadcast",
        "program:fs-starter",
        "/usr/bin/python3",
        "runner:",
        "runner:Bad Name",
        "",
    ] {
        assert_eq!(consent_name(bad).err(), Some(Refusal::BadInput), "{bad}");
    }
}

#[test]
fn purpose_refuses_anything_that_could_be_a_value() {
    assert!(Purpose::new("deploy.broadcast-start").is_ok());
    for bad in [
        "",
        "Has Space",
        "UPPER",
        "p@ss",
        &"a".repeat(65),
        "wert=geheim!",
    ] {
        assert_eq!(Purpose::new(bad).err(), Some(Refusal::BadInput), "{bad}");
    }
}
