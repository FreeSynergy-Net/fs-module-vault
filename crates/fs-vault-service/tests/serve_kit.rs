//! The conformance kit of the vault access (rows K1..K13, interfaces 0.7.3) run against the real service objects, and the flaws
//! of the service that the kit must catch.

mod common;

use common::ServiceFixture;
use fs_kernel_interfaces::vault::conformance::run_vault_access_conformance;
use fs_vault_service::ServeFlaw;

#[test]
fn the_service_passes_every_row() {
    let report = run_vault_access_conformance(&ServiceFixture(ServeFlaw::None));
    assert!(report.failures().is_empty(), "{:?}", report.failures());
    eprintln!("kit rows checked: {}", report.checked());
    assert!(report.checked() >= 25);
}

fn caught(flaw: ServeFlaw, rule: &str) {
    let report = run_vault_access_conformance(&ServiceFixture(flaw));
    assert!(
        report.failed(rule),
        "{flaw:?} was not caught by {rule}: {:?}",
        report.failures()
    );
}

#[test]
fn mutant_second_introduce_accepted() {
    caught(
        ServeFlaw::SecondIntroduceAllowed,
        "K12.second-introduce-refused",
    );
}

#[test]
fn mutant_lease_outlives_its_life() {
    caught(ServeFlaw::LifeIgnored, "K9.a-lease-ends-with-its-life");
}

#[test]
fn mutant_unknown_spec_becomes_an_access() {
    caught(
        ServeFlaw::UnknownBecomesAccess,
        "K12.unknown-module-refused",
    );
}

#[test]
fn mutant_the_callers_runs_with_is_believed() {
    caught(
        ServeFlaw::CallerRunsWithKept,
        "K3.runner-leases-what-it-runs-with (positive)",
    );
}
