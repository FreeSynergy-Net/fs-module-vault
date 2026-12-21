//! Keeping the facts current: a removed package stops being declared, a newly installed one becomes declared, without a restart.
//!
//! Pattern: Proxy (`RefreshedLook` is a [`CatalogLook`] whose inner [`FactsLook`] is swapped as a whole) + Value Object
//! (`RefreshTime`, held between the floor and the ceiling). A reading that fails swaps in NO facts (fail closed: what cannot be
//! confirmed is not declared). The time between two readings is DATA (`data/facts-refresh.toml`); only the floors are code.

use std::cell::RefCell;
use std::future::Future;
use std::rc::Rc;
use std::time::Duration;

use fs_kernel_interfaces::vault::AccessKind;

use crate::catalog::{CatalogLook, Declared};
use crate::facts::Facts;
use crate::facts_look::FactsLook;
use crate::facts_read::FactsProblem;

/// The shipped default (`data/facts-refresh.toml`).
pub const REFRESH_SOURCE: &str = include_str!("../data/facts-refresh.toml");

/// Floors in code: stricter (shorter) down to the floor, weaker (longer) up to the ceiling, never beyond.
const FLOOR_SECONDS: u64 = 5;
const CEILING_SECONDS: u64 = 3600;
/// Used only when the shipped file is broken (a test reads it): the short default, never the weakest value.
const DEFAULT_SECONDS: u64 = 60;
/// One reading may take this long at most, whatever the refresh time: during a hang the OLD facts stay no longer (advisor 1).
const READING_SECONDS: u64 = 10;

/// Pattern: Value Object - the time between two readings of the facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefreshTime(Duration);

/// What is wrong with the refresh data; a stable word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshProblem {
    /// The text is no TOML.
    NotToml,
    /// `facts-refresh-seconds` is missing or not a whole number.
    Seconds,
}

impl RefreshTime {
    /// The time asked for, held between the floor and the ceiling.
    #[must_use]
    pub fn seconds(asked: u64) -> Self {
        Self(Duration::from_secs(
            asked.clamp(FLOOR_SECONDS, CEILING_SECONDS),
        ))
    }

    /// The time as a duration.
    #[must_use]
    pub const fn every(self) -> Duration {
        self.0
    }

    /// The time a TOML text names.
    ///
    /// # Errors
    /// [`RefreshProblem`].
    pub fn parse(text: &str) -> Result<Self, RefreshProblem> {
        let table: toml::Table = text.parse().map_err(|_| RefreshProblem::NotToml)?;
        table
            .get("facts-refresh-seconds")
            .and_then(toml::Value::as_integer)
            .and_then(|n| u64::try_from(n).ok())
            .map(Self::seconds)
            .ok_or(RefreshProblem::Seconds)
    }

    /// The longest ONE reading may take: the refresh time, but never more than the short border.
    #[must_use]
    pub fn reading(self) -> Duration {
        self.0.min(Duration::from_secs(READING_SECONDS))
    }

    /// How soon to read again after a FAILED reading (availability only: the floor).
    #[must_use]
    pub const fn retry() -> Duration {
        Duration::from_secs(FLOOR_SECONDS)
    }

    /// The shipped default.
    ///
    /// # Panics
    /// Never, for the shipped file (a test reads it).
    #[must_use]
    pub fn standard() -> Self {
        Self::parse(REFRESH_SOURCE).unwrap_or_else(|_| Self::seconds(DEFAULT_SECONDS))
    }
}

/// Pattern: Proxy - the vault's look, over facts that are swapped when they are read again.
#[derive(Debug)]
pub struct RefreshedLook {
    now: RefCell<FactsLook>,
}

impl RefreshedLook {
    /// A look over `facts` for now.
    #[must_use]
    pub fn new(facts: Facts) -> Self {
        Self {
            now: RefCell::new(FactsLook::new(facts)),
        }
    }

    /// Swap in the facts of a new reading (the old ones are gone as a whole: a package that is no longer there is no longer declared).
    pub fn replace(&self, facts: Facts) {
        *self.now.borrow_mut() = FactsLook::new(facts);
    }
}

impl CatalogLook for RefreshedLook {
    fn declared(&self, access: &AccessKind) -> Option<Declared> {
        self.now.borrow().declared(access)
    }
}

/// Read again every `every` (after a failed reading already after `retry`), for ever. The reader must end by itself within a time (see
/// `read_facts_within`): a good reading replaces the facts, a failed one replaces them with NONE and its reason word
/// goes to `log` (never a value). Runs on the service's `LocalSet`.
pub async fn keep_fresh<R, Fut>(
    look: Rc<RefreshedLook>,
    every: Duration,
    retry: Duration,
    read: R,
    log: impl Fn(&'static str),
) where
    R: Fn() -> Fut,
    Fut: Future<Output = Result<Facts, FactsProblem>>,
{
    let mut wait = every;
    loop {
        tokio::time::sleep(wait).await;
        wait = match read().await {
            Ok(facts) => {
                look.replace(facts);
                every
            }
            Err(why) => {
                look.replace(Facts::none());
                log(why.code());
                retry
            }
        };
    }
}
