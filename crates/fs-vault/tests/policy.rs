mod common;
use common::*;
use fs_types::Utc;
use fs_vault::policy::{
    All, InAllowed, IsPersonDoor, KnownProgram, LeaseCase, OwnerIsMe, Spec, StateActive, may_lease,
    may_manage, may_read,
};
use fs_vault::{EntryMeta, EntryState, Kind, Label, Peer, Purpose, Refusal};

fn meta(state: EntryState, owner: fs_types::PersonRef) -> EntryMeta {
    EntryMeta {
        id: fs_types::SecretId::new(fs_types::ObjectId([1; 16])),
        kind: Kind::new("api-key").unwrap(),
        label: Label::new("x").unwrap(),
        owner,
        allowed: vec![prog("module:broadcast")],
        state,
        created: Utc::from_millis(1),
        rotated: None,
        shown: false,
    }
}

fn case<'a>(peer: &'a Peer, m: &'a EntryMeta, o: &'a fs_types::PersonRef) -> LeaseCase<'a> {
    LeaseCase {
        peer,
        meta: m,
        owner: o,
    }
}

#[test]
fn known_program_alone() {
    let (m, o) = (meta(EntryState::Active, me()), me());
    assert_eq!(KnownProgram.check(&case(&runner(), &m, &o)), Ok(()));
    assert_eq!(
        KnownProgram.check(&case(&Peer::unknown(), &m, &o)),
        Err(Refusal::UnknownProgram)
    );
}

#[test]
fn in_allowed_alone() {
    let (m, o) = (meta(EntryState::Active, me()), me());
    assert_eq!(InAllowed.check(&case(&runner(), &m, &o)), Ok(()));
    assert_eq!(
        InAllowed.check(&case(&stranger(), &m, &o)),
        Err(Refusal::NotAllowed)
    );
    assert_eq!(
        InAllowed.check(&case(&Peer::unknown(), &m, &o)),
        Err(Refusal::NotAllowed)
    );
}

#[test]
fn state_active_alone() {
    let o = me();
    let p = runner();
    for (s, want) in [
        (EntryState::Active, Ok(())),
        (EntryState::Disabled, Err(Refusal::Disabled)),
        (EntryState::Rotating, Err(Refusal::Rotating)),
        (EntryState::Forgotten, Err(Refusal::Forgotten)),
    ] {
        assert_eq!(
            StateActive.check(&case(&p, &meta(s, me()), &o)),
            want,
            "{s:?}"
        );
    }
}

#[test]
fn owner_is_me_alone() {
    let o = me();
    let p = runner();
    assert_eq!(
        OwnerIsMe.check(&case(&p, &meta(EntryState::Active, me()), &o)),
        Ok(())
    );
    assert_eq!(
        OwnerIsMe.check(&case(&p, &meta(EntryState::Active, other()), &o)),
        Err(Refusal::NotOwner)
    );
}

#[test]
fn person_door_alone() {
    let (m, o) = (meta(EntryState::Active, me()), me());
    assert_eq!(IsPersonDoor.check(&case(&door(), &m, &o)), Ok(()));
    assert_eq!(
        IsPersonDoor.check(&case(&runner(), &m, &o)),
        Err(Refusal::NotPersonDoor)
    );
    assert_eq!(
        IsPersonDoor.check(&case(&Peer::unknown(), &m, &o)),
        Err(Refusal::NotPersonDoor)
    );
}

#[test]
fn may_lease_combination() {
    let o = me();
    let ok = meta(EntryState::Active, me());
    assert_eq!(may_lease(&case(&runner(), &ok, &o)), Ok(()));
    assert_eq!(
        may_lease(&case(&Peer::unknown(), &ok, &o)),
        Err(Refusal::UnknownProgram)
    );
    assert_eq!(
        may_lease(&case(&stranger(), &ok, &o)),
        Err(Refusal::NotAllowed)
    );
    assert_eq!(
        may_lease(&case(&runner(), &meta(EntryState::Disabled, me()), &o)),
        Err(Refusal::Disabled)
    );
    assert_eq!(
        may_lease(&case(&runner(), &meta(EntryState::Rotating, me()), &o)),
        Err(Refusal::Rotating)
    );
    assert_eq!(
        may_lease(&case(&runner(), &meta(EntryState::Active, other()), &o)),
        Err(Refusal::NotOwner)
    );
}

#[test]
fn may_manage_and_read_combination() {
    let o = me();
    let ok = meta(EntryState::Active, me());
    assert_eq!(may_manage(&case(&door(), &ok, &o)), Ok(()));
    assert_eq!(
        may_manage(&case(&runner(), &ok, &o)),
        Err(Refusal::NotPersonDoor)
    );
    assert_eq!(
        may_manage(&case(&Peer::unknown(), &ok, &o)),
        Err(Refusal::UnknownProgram)
    );
    assert_eq!(may_read(&case(&runner(), &ok, &o)), Ok(()));
    assert_eq!(
        may_read(&case(&stranger(), &ok, &o)),
        Ok(()),
        "reading the meta needs no allow-list entry"
    );
    assert_eq!(
        may_read(&case(&Peer::unknown(), &ok, &o)),
        Err(Refusal::UnknownProgram)
    );
    assert_eq!(
        may_read(&case(&runner(), &meta(EntryState::Active, other()), &o)),
        Err(Refusal::NotOwner)
    );
}

#[test]
fn all_takes_the_first_refusal_in_order() {
    let o = me();
    let m = meta(EntryState::Disabled, me());
    let p = stranger();
    let c = case(&p, &m, &o);
    assert_eq!(
        All(vec![&StateActive, &InAllowed]).check(&c),
        Err(Refusal::Disabled)
    );
    assert_eq!(
        All(vec![&InAllowed, &StateActive]).check(&c),
        Err(Refusal::NotAllowed)
    );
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
