//! The flaws the tests break on purpose, and the switch that holds them.
//!
//! Pattern: Strategy (a [`ServeFlaw`] breaks ONE rule of the service; every flaw is a mutant a test must catch). Only the
//! feature `testing` can switch one on ([`Flaws::with`]); a service build holds `ServeFlaw::None` and nothing else.

/// Pattern: Strategy - the ONE rule a service under test breaks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServeFlaw {
    /// A correct service.
    #[default]
    None,
    /// The one-introduce check removed.
    SecondIntroduceAllowed,
    /// The life of a lease ignored.
    LifeIgnored,
    /// A spec the catalog does not declare still becomes an access.
    UnknownBecomesAccess,
    /// A lease outlives the access that made it.
    LeaseSurvivesAccess,
    /// The caller's own `runs_with` is believed instead of the catalog's.
    CallerRunsWithKept,
    /// The root of a connection serves a value method itself (`list` answers an empty list instead of `no-access`).
    ValueMethodOnRoot,
    /// The hygiene screen of `introduce` removed: a stranger program file is not refused early (K2).
    HygieneSkipped,
}

/// Pattern: Null Object - the switch the service asks; `ServeFlaw::None` in every service build.
#[derive(Clone, Copy, Debug, Default)]
pub struct Flaws {
    flaw: ServeFlaw,
}

impl Flaws {
    /// The switch with `flaw` on.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn with(flaw: ServeFlaw) -> Self {
        Self { flaw }
    }

    /// Whether `flaw` is the broken rule.
    #[must_use]
    pub fn has(self, flaw: ServeFlaw) -> bool {
        self.flaw == flaw
    }
}
