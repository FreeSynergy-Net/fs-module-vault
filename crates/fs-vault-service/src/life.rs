//! How long a lease lives: the value, the permit profile's answer, and the shipped default.
//!
//! Pattern: Strategy (`PermitLife`: where the active PERMIT profile says the life; a settings-backed one is a new object, the
//! store is not reachable yet) + Value Object (`LeaseLife`: held between one second and the ceiling). The default is DATA
//! (`data/lease-life.toml`); only the security ceiling is code.

use std::time::Duration;

/// The shipped default, for programs that read it themselves.
pub const LIFE_SOURCE: &str = include_str!("../data/lease-life.toml");

/// Security floor in code: no profile may make a lease live longer than this (stricter yes, weaker never).
const LIFE_CEILING_SECONDS: u64 = 300;

/// Pattern: Value Object - how long ONE lease may be used after it was granted. Made only through [`LeaseLife::seconds`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseLife(Duration);

impl LeaseLife {
    /// The life a profile asks for, held to 1 second at least and the ceiling at most.
    #[must_use]
    pub fn seconds(asked: u64) -> Self {
        Self(Duration::from_secs(asked.clamp(1, LIFE_CEILING_SECONDS)))
    }

    /// The life in milliseconds.
    #[must_use]
    pub fn millis(self) -> i64 {
        i64::try_from(self.0.as_millis()).unwrap_or(i64::MAX)
    }
}

/// Pattern: Strategy - what the ACTIVE permit profile says about the life of a lease, asked when a lease is granted.
/// Nothing picks or changes its own profile: the service is handed one.
pub trait PermitLife {
    /// The life of a lease granted now.
    fn life(&self) -> LeaseLife;

    /// Whether `door` may take one more lease now (`now_millis` on the service's own clock); a profile with a pace says no after its
    /// count. The default says yes: no pace.
    fn admit_lease(&self, door: &str, now_millis: i64) -> bool {
        let _ = (door, now_millis);
        true
    }
}

/// What is wrong with a life text; a caller matches on it, never on words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LifeProblem {
    /// The text is no TOML.
    NotToml,
    /// `lease-life-seconds` is missing or not a whole number of seconds.
    LifeSeconds,
}

impl std::fmt::Display for LifeProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotToml => "the lease life data is no TOML",
            Self::LifeSeconds => "lease-life-seconds is missing or malformed",
        })
    }
}

impl std::error::Error for LifeProblem {}

/// Pattern: Strategy - the life from data: the shipped default, or the text of a profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataLife(LeaseLife);

impl DataLife {
    /// The life a TOML text names.
    ///
    /// # Errors
    /// [`LifeProblem`].
    pub fn parse(text: &str) -> Result<Self, LifeProblem> {
        let table: toml::Table = text.parse().map_err(|_| LifeProblem::NotToml)?;
        let seconds = table
            .get("lease-life-seconds")
            .and_then(toml::Value::as_integer)
            .and_then(|n| u64::try_from(n).ok())
            .ok_or(LifeProblem::LifeSeconds)?;
        Ok(Self(LeaseLife::seconds(seconds)))
    }

    /// The shipped default (`data/lease-life.toml`).
    ///
    /// # Panics
    /// Never: the shipped file is checked by a test.
    #[must_use]
    pub fn standard() -> Self {
        Self::parse(LIFE_SOURCE).expect("the shipped lease life data is well formed")
    }
}

impl PermitLife for DataLife {
    fn life(&self) -> LeaseLife {
        self.0
    }
}
