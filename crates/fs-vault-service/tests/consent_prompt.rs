//! The prompt of the consent: a wait limit, one prompt at a time, a decline limit per door with a cool-down, numbers that must work.
//!
//! Pattern: Integration test over the real `FreshProof` with a scripted, slow person.

mod common;

use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use common::serve;
use fs_kernel_interfaces::object::Stamped;
use fs_kernel_interfaces::vault::conformance::{Sender, sender_stamp, standard_world};
use fs_types::{ObjectId, SecretId};
use fs_vault::{Action, ConnectionId, PresenceProof};
use fs_vault_service::fakes::SlowProof;
use fs_vault_service::{ConsentLimits, FreshProof, Hardened, LimitsProblem, ServeFlaw, WireSpec};

fn entry(n: u8) -> SecretId {
    SecretId::new(ObjectId([n; 16]))
}

fn manager_spec() -> WireSpec<'static> {
    WireSpec {
        kind: "person-field",
        package: "fs-vaults",
        part: "vault-list",
    }
}

fn root_with(vault: &common::Served, consent: Rc<FreshProof>) -> Rc<fs_vault_service::ServedRoot> {
    Rc::new(
        fs_vault_service::ServedRoot::with_flaws(
            vault.core.clone(),
            vault.catalog.clone(),
            Rc::new(fs_vault_service::fakes::FixedLife(30)),
            Rc::new(vault.clock.clone()),
            fs_kernel_interfaces::vault::VaultSettings::standard(),
            Some(fs_vault_service::ProgramFile::new("module:test").unwrap()),
            vault.flaws,
        )
        .with_consent(consent, ConnectionId::new(1)),
    )
}

fn fresh(
    vault: &common::Served,
    proof: Arc<dyn PresenceProof>,
    limits: ConsentLimits,
) -> Rc<FreshProof> {
    Rc::new(FreshProof::new(
        vault.core.clone(),
        proof,
        limits,
        Rc::new(vault.clock.clone()),
        Hardened::for_tests(),
    ))
}

fn stamp() -> Stamped {
    sender_stamp(Sender::Person, fs_types::Utc::from_millis(common::START))
}

fn limits(wait_ms: u64, max_declines: u32) -> ConsentLimits {
    ConsentLimits::new(
        120_000,
        Duration::from_millis(wait_ms),
        Duration::from_millis(20),
        max_declines,
        Duration::from_secs(300),
    )
    .unwrap()
}

#[test]
fn a_door_that_may_not_forget_makes_nobody_type_a_password() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let person = Arc::new(SlowProof::new(true, Duration::ZERO));
    let root = root_with(
        &vault,
        fresh(&vault, person.clone(), ConsentLimits::standard()),
    );
    // A runner has no power for `forget`: refused by the door's rules, the prompt is never started.
    let spec = fs_vault_service::WireSpec {
        kind: "runner",
        package: "fs-module-broadcast",
        part: "",
    };
    let access = futures::executor::block_on(root.introduce_spec(&spec)).unwrap();
    let done = futures::executor::block_on(access.forget(&entry(1), &stamp()));
    assert!(done.is_err());
    assert_eq!(person.times_asked(), 0);
}

#[test]
fn a_person_who_does_not_answer_in_time_is_a_refusal_and_the_service_goes_on() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let person = Arc::new(SlowProof::new(true, Duration::from_millis(600)));
    let root = root_with(&vault, fresh(&vault, person.clone(), limits(50, 3)));
    let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    let started = std::time::Instant::now();
    let done = futures::executor::block_on(access.disable(&entry(1), &stamp()));
    assert!(
        started.elapsed() < Duration::from_millis(400),
        "the wait ended at the limit"
    );
    assert!(done.is_err(), "no answer in time is no proof");
    let lines = vault.audit.lines.borrow();
    assert!(
        lines
            .iter()
            .any(|l| l.action == Action::ProofPassphrase && l.outcome_hint.is_some()),
        "the refusal is told"
    );
}

#[test]
fn only_one_prompt_is_open_at_a_time() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let person = Arc::new(SlowProof::new(true, Duration::from_millis(300)));
    let root = root_with(&vault, fresh(&vault, person.clone(), limits(2_000, 5)));
    let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    // Two verbs at once: the second question is refused while the first is open, never queued behind it.
    let stamped = stamp();
    let (one, two) = (entry(1), entry(2));
    let (first, second) = futures::executor::block_on(async {
        futures::join!(
            access.disable(&one, &stamped),
            access.enable(&two, &stamped)
        )
    });
    assert!(
        first.is_ok() != second.is_ok(),
        "exactly one was asked and accepted"
    );
    assert_eq!(person.times_asked(), 1, "one person, one prompt");
}

#[test]
fn a_connection_that_is_declined_too_often_is_not_asked_again() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let person = Arc::new(SlowProof::new(false, Duration::ZERO));
    let root = root_with(&vault, fresh(&vault, person.clone(), limits(2_000, 2)));
    let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    for _ in 0..4 {
        assert!(futures::executor::block_on(access.disable(&entry(1), &stamp())).is_err());
    }
    assert_eq!(
        person.times_asked(),
        2,
        "the third and fourth were refused without a prompt"
    );
}

#[test]
fn numbers_that_cannot_work_are_refused_at_construction() {
    let secs = Duration::from_secs;
    assert_eq!(
        ConsentLimits::new(60_000, secs(60), secs(5), 3, secs(300)),
        Err(LimitsProblem::LifeNotAfterWait),
        "a proof must outlive the whole wait"
    );
    assert_eq!(
        ConsentLimits::new(65_000, secs(60), secs(5), 3, secs(300)),
        Err(LimitsProblem::LifeNotAfterWait),
        "equal is too short"
    );
    assert_eq!(
        ConsentLimits::new(120_000, Duration::ZERO, secs(5), 3, secs(300)),
        Err(LimitsProblem::NoWait)
    );
    assert!(ConsentLimits::new(65_001, secs(60), secs(5), 3, secs(300)).is_ok());
}

#[test]
fn a_hung_prompt_frees_its_place_at_the_end_of_the_wait() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let person = Arc::new(SlowProof::new(true, Duration::from_millis(900)));
    let root = root_with(&vault, fresh(&vault, person.clone(), limits(50, 5)));
    let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    assert!(futures::executor::block_on(access.disable(&entry(1), &stamp())).is_err());
    // The first prompt is still stuck (900 ms), but its place was freed at 50 ms + grace: the next question is asked.
    assert!(futures::executor::block_on(access.disable(&entry(1), &stamp())).is_err());
    assert_eq!(
        person.times_asked(),
        2,
        "a hung prompt does not hold the service for ever"
    );
}

#[test]
fn the_decline_count_belongs_to_the_door_not_to_the_connection() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let person = Arc::new(SlowProof::new(false, Duration::ZERO));
    let consent = fresh(&vault, person.clone(), limits(2_000, 2));
    for _ in 0..2 {
        let root = root_with(&vault, consent.clone());
        let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
        assert!(futures::executor::block_on(access.disable(&entry(1), &stamp())).is_err());
    }
    // A third connection of the same door starts no new count.
    let root = root_with(&vault, consent.clone());
    let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    assert!(futures::executor::block_on(access.disable(&entry(1), &stamp())).is_err());
    assert_eq!(
        person.times_asked(),
        2,
        "reconnecting does not reset the limit"
    );
}

#[test]
fn after_the_cool_down_a_declined_door_is_asked_again() {
    let vault = serve(&standard_world(), ServeFlaw::None);
    let person = Arc::new(SlowProof::new(false, Duration::ZERO));
    let root = root_with(&vault, fresh(&vault, person.clone(), limits(2_000, 1)));
    let access = futures::executor::block_on(root.introduce_spec(&manager_spec())).unwrap();
    assert!(futures::executor::block_on(access.disable(&entry(1), &stamp())).is_err());
    assert!(futures::executor::block_on(access.disable(&entry(1), &stamp())).is_err());
    assert_eq!(person.times_asked(), 1, "blocked during the cool-down");
    vault.clock.advance(301_000);
    assert!(futures::executor::block_on(access.disable(&entry(1), &stamp())).is_err());
    assert_eq!(person.times_asked(), 2, "asked again after the cool-down");
}

fn wanted(door: &str, peer: &str) -> fs_vault_service::Wanted {
    fs_vault_service::Wanted {
        verb: fs_vault::Verb::Disable,
        entry: entry(1),
        label: fs_vault::Label::new("Mail login").unwrap(),
        door: fs_vault::consent_name(door).unwrap(),
        connection: ConnectionId::new(1),
        asker: fs_vault::consent_name(door).unwrap(),
        peer: Some(fs_vault_service::ProgramFile::new(peer).unwrap()),
    }
}

#[test]
fn the_decline_count_also_belongs_to_the_program_so_another_door_name_does_not_start_again() {
    use fs_vault_service::Consent;
    let vault = serve(&standard_world(), ServeFlaw::None);
    let person = Arc::new(SlowProof::new(false, Duration::ZERO));
    let consent = fresh(&vault, person.clone(), limits(2_000, 2));
    for door in ["runner:fs-one", "runner:fs-two"] {
        assert!(
            futures::executor::block_on(consent.require(wanted(door, "module:greedy"))).is_err()
        );
    }
    // A third door name of the SAME program is not asked: the program reached its limit.
    assert!(
        futures::executor::block_on(consent.require(wanted("runner:fs-three", "module:greedy")))
            .is_err()
    );
    assert_eq!(person.times_asked(), 2);
    // Another program is asked as usual.
    assert!(
        futures::executor::block_on(consent.require(wanted("runner:fs-four", "module:other")))
            .is_err()
    );
    assert_eq!(person.times_asked(), 3);
}

#[test]
fn the_shipped_numbers_are_data_and_the_floors_hold_for_any_profile() {
    let shipped = ConsentLimits::parse(fs_vault_service::fresh_proof::LIMITS_SOURCE).unwrap();
    assert_eq!(shipped, ConsentLimits::standard());
    let with = |key: &str, value: &str| {
        fs_vault_service::fresh_proof::LIMITS_SOURCE
            .lines()
            .map(|l| {
                if l.starts_with(key) {
                    format!("{key} = {value}")
                } else {
                    l.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    // A profile may be stricter, never weaker than the floors in code.
    assert_eq!(
        ConsentLimits::parse(&with("wait-seconds", "301")),
        Err(LimitsProblem::WaitTooLong)
    );
    assert_eq!(
        ConsentLimits::parse(&with("max-declines", "11")),
        Err(LimitsProblem::TooManyDeclines)
    );
    assert_eq!(
        ConsentLimits::parse(&with("cooldown-seconds", "29")),
        Err(LimitsProblem::CooldownTooShort)
    );
    assert_eq!(
        ConsentLimits::parse(&with("life-seconds", "65")),
        Err(LimitsProblem::LifeNotAfterWait)
    );
    assert!(
        ConsentLimits::parse(&with("max-declines", "1")).is_ok(),
        "stricter is fine"
    );
    assert_eq!(
        ConsentLimits::parse("nonsense = = ="),
        Err(LimitsProblem::BadData)
    );
    assert_eq!(
        ConsentLimits::parse("life-seconds = 100"),
        Err(LimitsProblem::BadData)
    );
}
