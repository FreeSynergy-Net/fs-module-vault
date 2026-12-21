//! The numbers of the consent, as data with floors in code.
//!
//! Pattern: Value Object (parse, don't validate) - only [`ConsentLimits::new`] and [`ConsentLimits::parse`] make one, and they refuse
//! numbers that cannot work or that are weaker than the security floors.

use std::time::Duration;

/// The numbers of the consent: data of the permit profile, with these defaults until the profile store hands them in (card).
///
/// Pattern: Value Object (parse, don't validate) - only [`ConsentLimits::new`] makes one, and it refuses numbers that cannot work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsentLimits {
    life_millis: i64,
    wait: Duration,
    grace: Duration,
    max_declines: u32,
    cooldown: Duration,
}

/// Why a set of consent numbers was refused; a stable word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitsProblem {
    /// A proof must live longer than the whole wait (`wait` plus `grace`), or no proof could ever count.
    LifeNotAfterWait,
    /// A wait of nothing is no question.
    NoWait,
    /// The wait is longer than the floor allows (a prompt may not stay open for ever).
    WaitTooLong,
    /// A proof that lives longer than the ceiling is a weaker proof.
    LifeTooLong,
    /// A grace longer than the ceiling holds the one prompt place too long.
    GraceTooLong,
    /// More declines than the floor allows (the limit would be no limit).
    TooManyDeclines,
    /// A cool-down shorter than the floor allows (the limit would be no limit).
    CooldownTooShort,
    /// The text is no TOML or a number is missing or malformed.
    BadData,
}

/// Security floors in code: stricter yes, weaker never.
const WAIT_CEILING: Duration = Duration::from_secs(300);
const GRACE_CEILING: Duration = Duration::from_secs(30);
const LIFE_CEILING_MILLIS: i64 = 600_000;
const DECLINES_CEILING: u32 = 10;
const COOLDOWN_FLOOR: Duration = Duration::from_secs(30);

/// The shipped default numbers (`data/consent-limits.toml`).
pub const LIMITS_SOURCE: &str = include_str!("../data/consent-limits.toml");

impl ConsentLimits {
    /// How long a proof may be used after the question was asked, in milliseconds.
    #[must_use]
    pub const fn life_millis(&self) -> i64 {
        self.life_millis
    }

    /// How long the prompt stays open (it closes itself).
    #[must_use]
    pub const fn wait(&self) -> Duration {
        self.wait
    }

    /// How long the service waits after that before it stops waiting.
    #[must_use]
    pub const fn grace(&self) -> Duration {
        self.grace
    }

    /// How many refused or timed-out proofs a door or program may have.
    #[must_use]
    pub const fn max_declines(&self) -> u32 {
        self.max_declines
    }

    /// How long a door or program that reached the limit is not asked.
    #[must_use]
    pub const fn cooldown(&self) -> Duration {
        self.cooldown
    }

    /// The numbers: the prompt closes itself after `wait`; the service stops waiting `grace` later; a proof lives `life_millis` from the
    /// moment the question was asked; a door that was declined `max_declines` times is not asked again for `cooldown`.
    ///
    /// # Errors
    /// [`LimitsProblem`].
    pub fn new(
        life_millis: i64,
        wait: Duration,
        grace: Duration,
        max_declines: u32,
        cooldown: Duration,
    ) -> Result<Self, LimitsProblem> {
        if wait.is_zero() {
            return Err(LimitsProblem::NoWait);
        }
        if wait > WAIT_CEILING {
            return Err(LimitsProblem::WaitTooLong);
        }
        if grace > GRACE_CEILING {
            return Err(LimitsProblem::GraceTooLong);
        }
        if life_millis > LIFE_CEILING_MILLIS {
            return Err(LimitsProblem::LifeTooLong);
        }
        if max_declines > DECLINES_CEILING {
            return Err(LimitsProblem::TooManyDeclines);
        }
        if cooldown < COOLDOWN_FLOOR {
            return Err(LimitsProblem::CooldownTooShort);
        }
        let total = wait.saturating_add(grace);
        if i128::from(life_millis) <= i128::try_from(total.as_millis()).unwrap_or(i128::MAX) {
            return Err(LimitsProblem::LifeNotAfterWait);
        }
        Ok(Self {
            life_millis,
            wait,
            grace,
            max_declines,
            cooldown,
        })
    }

    /// The numbers a TOML text names (the shipped default, or the text of a permit profile).
    ///
    /// # Errors
    /// [`LimitsProblem`].
    pub fn parse(text: &str) -> Result<Self, LimitsProblem> {
        let table: toml::Table = text.parse().map_err(|_| LimitsProblem::BadData)?;
        let number = |key: &str| {
            table
                .get(key)
                .and_then(toml::Value::as_integer)
                .and_then(|n| u64::try_from(n).ok())
                .ok_or(LimitsProblem::BadData)
        };
        Self::new(
            i64::try_from(number("life-seconds")?.saturating_mul(1_000))
                .map_err(|_| LimitsProblem::BadData)?,
            Duration::from_secs(number("wait-seconds")?),
            Duration::from_secs(number("grace-seconds")?),
            u32::try_from(number("max-declines")?).map_err(|_| LimitsProblem::BadData)?,
            Duration::from_secs(number("cooldown-seconds")?),
        )
    }

    /// The shipped default (`data/consent-limits.toml`).
    ///
    /// # Panics
    /// Never: the shipped file is checked by a test.
    #[must_use]
    pub fn standard() -> Self {
        Self::parse(LIMITS_SOURCE).expect("the shipped consent limits are well formed")
    }
}
