//! Pattern: Value Object (read from data) – [`LeaseLimits`], the limits of the git credential tickets; the shipped copy is
//! `data/lease-limits.toml` (4 uses, 120 seconds).
//!
//! # Guarantees
//! 1. Checked once at load: every bound at least 1, a life of at most one hour, a lower-case host, at least one owner; unknown keys
//!    are refused, so a typo never turns a bound off.

use std::fmt;

use serde::Deserialize;

/// The shipped limits, the data file of the vault package.
const SHIPPED: &str = include_str!("../../../data/lease-limits.toml");
/// The longest life of a ticket the data may set, in seconds.
const MAX_SECONDS: u64 = 3600;

/// The limits of the tickets.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseLimits {
    /// The one host a ticket is good for (exact, lower case).
    pub host: String,
    /// The user name of a credential answer.
    pub username: String,
    /// At most this many answers per ticket.
    pub uses: u32,
    /// The life of a ticket after its issue, in seconds.
    pub seconds: u64,
    /// At most this many asks per peer in any minute.
    pub per_peer_per_minute: u32,
    /// At most this many tickets alive at once.
    pub live_tickets: u32,
    /// The organizations whose repositories get a ticket.
    pub owners: Vec<String>,
}

/// Why the limits data was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitsProblem {
    /// Not TOML of the expected shape (an unknown key included).
    Shape,
    /// A bound of 0, or a life over one hour.
    Bound,
    /// An empty or upper-case host, an empty user name, or no owner.
    Names,
}

impl fmt::Display for LimitsProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Shape => "limits-shape",
            Self::Bound => "limits-bound",
            Self::Names => "limits-names",
        })
    }
}

impl std::error::Error for LimitsProblem {}

impl LeaseLimits {
    /// The limits of the TOML `text` (the shape of `data/lease-limits.toml`).
    ///
    /// # Errors
    /// [`LimitsProblem`] for another shape, a bound of 0 or a life over an hour, or bad names.
    pub fn from_toml(text: &str) -> Result<Self, LimitsProblem> {
        let limits: Self = toml::from_str(text).map_err(|_| LimitsProblem::Shape)?;
        let bounds = limits.uses > 0
            && (1..=MAX_SECONDS).contains(&limits.seconds)
            && limits.per_peer_per_minute > 0
            && limits.live_tickets > 0;
        if !bounds {
            return Err(LimitsProblem::Bound);
        }
        let names = !limits.host.is_empty()
            && limits.host == limits.host.to_ascii_lowercase()
            && !limits.username.is_empty()
            && !limits.owners.is_empty();
        if !names {
            return Err(LimitsProblem::Names);
        }
        Ok(limits)
    }

    /// The limits the vault package ships.
    ///
    /// # Errors
    /// [`LimitsProblem`] when the shipped file is broken (a row of this crate holds that it is not).
    pub fn shipped() -> Result<Self, LimitsProblem> {
        Self::from_toml(SHIPPED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_limits_are_four_uses_in_two_minutes() {
        let limits = LeaseLimits::shipped().expect("the shipped data");
        assert_eq!((limits.uses, limits.seconds), (4, 120));
        assert_eq!(limits.host, "github.com");
        assert_eq!(limits.username, "x-access-token");
    }

    #[test]
    fn broken_limits_are_refused() {
        let good = SHIPPED.to_owned();
        assert_eq!(
            LeaseLimits::from_toml(&good.replace("uses = 4", "uses = 0")),
            Err(LimitsProblem::Bound)
        );
        assert_eq!(
            LeaseLimits::from_toml(&good.replace("seconds = 120", "seconds = 7200")),
            Err(LimitsProblem::Bound)
        );
        assert_eq!(
            LeaseLimits::from_toml(&good.replace("uses = 4", "usess = 4")),
            Err(LimitsProblem::Shape)
        );
        assert_eq!(
            LeaseLimits::from_toml(&good.replace("\"github.com\"", "\"GitHub.com\"")),
            Err(LimitsProblem::Names)
        );
    }
}
