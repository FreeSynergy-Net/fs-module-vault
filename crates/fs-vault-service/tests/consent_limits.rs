//! The numbers of the consent: shipped as data, held by floors in code.
//!
//! Pattern: Table test over `ConsentLimits::parse`.

use std::time::Duration;

use fs_vault_service::consent_limits::LIMITS_SOURCE;
use fs_vault_service::{ConsentLimits, LimitsProblem};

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
fn the_shipped_numbers_are_data_and_the_floors_hold_for_any_profile() {
    let shipped = ConsentLimits::parse(LIMITS_SOURCE).unwrap();
    assert_eq!(shipped, ConsentLimits::standard());
    let with = |key: &str, value: &str| {
        LIMITS_SOURCE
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
