//! What the kit does not say: the edge, the audit door name, a lease that ends with its access, the life at its boundary, the
//! caller's own `runs_with`, and no value on the root.

mod common;

use common::{LIFE_SECONDS, serve};
use fs_contract_types::{CheckedName, ObjectId, SecretId};
use fs_kernel_interfaces::vault::conformance::{
    Sender, canary_value, sender_stamp, standard_world,
};
use fs_kernel_interfaces::vault::{
    AccessKind, AccessKinds, EntryKind, Purpose, VaultReason, VaultRoot, VaultSettings,
};
use fs_vault::Action;
use fs_vault_service::{DataLife, PermitLife, ServeFlaw, SpecEdge, WireSpec};

fn id(n: u8) -> SecretId {
    SecretId::new(ObjectId([n; 16]))
}
fn purpose() -> Purpose {
    Purpose::parse("deploy.broadcast-start").unwrap()
}
fn stamp() -> fs_kernel_interfaces::object::Stamped {
    sender_stamp(
        Sender::Person,
        fs_contract_types::Utc::from_millis(common::START),
    )
}
fn broadcast() -> WireSpec<'static> {
    WireSpec {
        kind: "runner",
        package: "fs-module-broadcast",
        part: "",
    }
}

#[test]
fn an_unknown_spec_is_no_access_and_never_a_panic() {
    let edge = SpecEdge::standard(VaultSettings::standard());
    for (kind, package, part) in [
        ("hacker", "fs-module-broadcast", ""),
        ("runner", "", ""),
        ("runner", "Not A Name", ""),
        ("person-field", "fs-vaults", ""),
        ("", "", ""),
        ("runner", "fs-module-broadcast", "x"),
    ] {
        let access = edge.parse(&WireSpec {
            kind,
            package,
            part,
        });
        assert_eq!(access, AccessKind::none(), "{kind}/{package}/{part}");
    }
    let vault = serve(&standard_world(), ServeFlaw::None);
    let root = vault.connection();
    let refused = futures::executor::block_on(root.introduce_spec(&WireSpec {
        kind: "hacker",
        package: "x",
        part: "",
    }));
    assert_eq!(
        refused.err().map(|d| d.reason()),
        Some(VaultReason::NoAccess)
    );
}

#[test]
fn a_refused_introduce_spends_the_connections_one_door() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let root = vault.connection();
    let bad = WireSpec {
        kind: "runner",
        package: "fs-module-nowhere",
        part: "",
    };
    assert!(futures::executor::block_on(root.introduce_spec(&bad)).is_err());
    let good = futures::executor::block_on(root.introduce_spec(&broadcast()));
    assert_eq!(good.err().map(|d| d.reason()), Some(VaultReason::NoAccess));
}

#[test]
fn introduce_and_lease_are_audited_with_the_door_name() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let root = vault.connection();
    let access = futures::executor::block_on(root.introduce_spec(&broadcast())).unwrap();
    let lease = futures::executor::block_on(access.lease(&id(1), &purpose(), &stamp())).unwrap();
    drop(lease);
    let lines = vault.audit.lines.borrow();
    let name = "runner:fs-module-broadcast";
    let seen = |a: Action| {
        lines
            .iter()
            .any(|l| l.action == a && l.door.as_ref().map(CheckedName::as_str) == Some(name))
    };
    assert!(seen(Action::Introduce) && seen(Action::Lease));
    assert!(
        !lines.iter().any(|l| l.action == Action::Material),
        "no value was read"
    );
}

#[test]
fn a_refused_introduce_is_audited_too() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let root = vault.connection();
    let bad = WireSpec {
        kind: "runner",
        package: "fs-module-nowhere",
        part: "",
    };
    let _ = futures::executor::block_on(root.introduce_spec(&bad));
    let lines = vault.audit.lines.borrow();
    assert!(
        lines
            .iter()
            .any(|l| l.action == Action::Introduce && l.outcome_hint.is_some())
    );
}

fn lease_then_drop_access(flaw: ServeFlaw) -> Result<(), VaultReason> {
    let vault = serve(&standard_world(), flaw);
    let access =
        futures::executor::block_on(vault.connection().introduce_spec(&broadcast())).unwrap();
    let lease = futures::executor::block_on(access.lease(&id(1), &purpose(), &stamp())).unwrap();
    drop(access);
    futures::executor::block_on(lease.material())
        .map(|_| ())
        .map_err(|d| d.reason())
}

#[test]
fn a_lease_ends_when_its_access_is_dropped() {
    assert_eq!(
        lease_then_drop_access(ServeFlaw::None),
        Err(VaultReason::LeaseUsed)
    );
}

#[test]
fn mutant_a_lease_survives_its_access() {
    assert_eq!(
        lease_then_drop_access(ServeFlaw::LeaseSurvivesAccess),
        Ok(())
    );
}

#[test]
fn one_lease_one_value_and_the_life_has_a_boundary() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let access =
        futures::executor::block_on(vault.connection().introduce_spec(&broadcast())).unwrap();
    let a = futures::executor::block_on(access.lease(&id(1), &purpose(), &stamp())).unwrap();
    let b = futures::executor::block_on(access.lease(&id(1), &purpose(), &stamp())).unwrap();
    let value = futures::executor::block_on(a.material()).unwrap();
    assert_eq!(value.expose_secret(), &canary_value());
    vault
        .clock
        .advance(i64::try_from(LIFE_SECONDS * 1000).unwrap() - 1);
    let last = futures::executor::block_on(access.lease(&id(1), &purpose(), &stamp())).unwrap();
    // `b` was granted at the start: its life is over one millisecond before the clock reaches it, `last` has its own full life.
    vault.clock.advance(1);
    let late = futures::executor::block_on(b.material());
    assert_eq!(late.err().map(|d| d.reason()), Some(VaultReason::LeaseUsed));
    assert!(futures::executor::block_on(last.material()).is_ok());
}

#[test]
fn a_door_the_entry_does_not_list_gets_not_yet_and_no_value() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let access =
        futures::executor::block_on(vault.connection().introduce_spec(&broadcast())).unwrap();
    let got = futures::executor::block_on(access.lease(&id(2), &purpose(), &stamp()));
    assert_eq!(got.err().map(|d| d.reason()), Some(VaultReason::NotYet));
}

fn caller_filled_runs_with(flaw: ServeFlaw) -> Result<(), VaultReason> {
    let vault = serve(&standard_world(), flaw);
    let kinds = AccessKinds::standard(VaultSettings::standard());
    let own = kinds
        .parse_spec("runner", "fs-module-broadcast", "")
        .unwrap()
        .resolved(vec![EntryKind::parse("password").unwrap()]);
    let access = futures::executor::block_on(vault.connection().introduce(own)).unwrap();
    // entry 3 is a password the module's CATALOG line does not run with
    futures::executor::block_on(access.lease(&id(3), &purpose(), &stamp()))
        .map(|_| ())
        .map_err(|d| d.reason())
}

#[test]
fn the_callers_own_runs_with_is_replaced_by_the_catalogs() {
    assert_eq!(
        caller_filled_runs_with(ServeFlaw::None),
        Err(VaultReason::NoAccess)
    );
}

#[test]
fn mutant_the_callers_own_runs_with_is_kept() {
    assert_eq!(
        caller_filled_runs_with(ServeFlaw::CallerRunsWithKept),
        Ok(())
    );
}

#[test]
fn a_generated_value_of_eight_bytes_is_bad_input() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let spec = WireSpec {
        kind: "person-field",
        package: "fs-vaults",
        part: "vault-list",
    };
    let access = futures::executor::block_on(vault.connection().introduce_spec(&spec)).unwrap();
    let new = fs_kernel_interfaces::vault::NewEntry::new(
        EntryKind::parse("stream-key").unwrap(),
        fs_kernel_interfaces::vault::EntryLabel::parse("fresh").unwrap(),
    );
    let short = futures::executor::block_on(access.generate(&new, 8, &stamp()));
    assert_eq!(short.err().map(|d| d.reason()), Some(VaultReason::BadInput));
    assert!(futures::executor::block_on(access.generate(&new, 32, &stamp())).is_ok());
}

#[test]
fn the_life_is_data_and_has_a_ceiling() {
    assert_eq!(
        DataLife::standard().life(),
        fs_vault_service::LeaseLife::seconds(30)
    );
    let long = DataLife::parse("lease-life-seconds = 99999").unwrap();
    assert_eq!(long.life(), fs_vault_service::LeaseLife::seconds(300));
    assert!(DataLife::parse("nothing = 1").is_err());
    assert!(DataLife::parse("not toml {{").is_err());
}
