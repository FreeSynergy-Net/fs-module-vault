//! How fast a door may take leases: a window and a count per door, from data, with floors in code.
//!
//! Pattern: Strategy (`PermitLife::admit_lease`, the default says yes; this object says no after the count) + Value Object
//! ([`LeaseRate`], held to the floors). A door over its count hears `not-yet` (the contract's word for "later"); the count is the
//! service's own, on its own clock, per door NAME (a program that opens another connection does not start again).

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};

use std::fmt::Display;

use fs_kernel_interfaces::vault::VaultDenied;

use crate::life::{DataLife, LeaseLife, PermitLife};

/// The shipped default (`data/lease-rate.toml`).
pub const RATE_SOURCE: &str = include_str!("../data/lease-rate.toml");

/// Security floors in code: no profile may let a door take more than this many leases per window, nor use a shorter window.
const MAX_CEILING: u32 = 600;
const WINDOW_FLOOR_SECONDS: u64 = 10;

/// Why a rate text was refused; a stable word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateProblem {
    /// The text is no TOML.
    NotToml,
    /// `max-leases` or `window-seconds` is missing or not a whole number.
    Number,
    /// Over the ceiling or under the floor: a weaker limit than the floor allows.
    BelowFloor,
}

/// Pattern: Value Object - the count and the window, made only through [`LeaseRate::parse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseRate {
    max: u32,
    window_millis: i64,
}

impl LeaseRate {
    /// The rate a TOML text names.
    ///
    /// # Errors
    /// [`RateProblem`].
    pub fn parse(text: &str) -> Result<Self, RateProblem> {
        let table: toml::Table = text.parse().map_err(|_| RateProblem::NotToml)?;
        let number = |key: &str| {
            table
                .get(key)
                .and_then(toml::Value::as_integer)
                .and_then(|n| u64::try_from(n).ok())
                .ok_or(RateProblem::Number)
        };
        let max = u32::try_from(number("max-leases")?).map_err(|_| RateProblem::BelowFloor)?;
        let window = number("window-seconds")?;
        if max == 0 || max > MAX_CEILING || window < WINDOW_FLOOR_SECONDS {
            return Err(RateProblem::BelowFloor);
        }
        let window_millis = i64::try_from(window.saturating_mul(1000)).unwrap_or(i64::MAX);
        Ok(Self { max, window_millis })
    }

    /// The shipped default.
    ///
    /// # Panics
    /// Never: the shipped file is checked by a test.
    #[must_use]
    pub fn standard() -> Self {
        Self::parse(RATE_SOURCE).expect("the shipped lease rate data is well formed")
    }
}

/// `Ok` while the door (`None` = the person's own) may take one more lease; else `not-yet`.
///
/// # Errors
/// `not-yet` over the pace.
pub(crate) fn within_pace(
    life: &dyn PermitLife,
    door: Option<&impl Display>,
    now_millis: i64,
) -> Result<(), VaultDenied> {
    let door = door.map(ToString::to_string).unwrap_or_default();
    if life.admit_lease(&door, now_millis) {
        Ok(())
    } else {
        Err(VaultDenied::not_yet())
    }
}

/// Pattern: Decorator over [`DataLife`] - the life as before, plus the pace of the leases per door.
pub struct PacedLife {
    life: DataLife,
    rate: LeaseRate,
    seen: RefCell<HashMap<String, VecDeque<i64>>>,
}

impl PacedLife {
    /// The life `life` with the pace `rate`.
    #[must_use]
    pub fn new(life: DataLife, rate: LeaseRate) -> Self {
        Self {
            life,
            rate,
            seen: RefCell::default(),
        }
    }

    /// The shipped life and the shipped rate.
    #[must_use]
    pub fn standard() -> Self {
        Self::new(DataLife::standard(), LeaseRate::standard())
    }
}

impl PermitLife for PacedLife {
    fn life(&self) -> LeaseLife {
        self.life.life()
    }

    fn admit_lease(&self, door: &str, now_millis: i64) -> bool {
        let mut seen = self.seen.borrow_mut();
        let times = seen.entry(door.to_owned()).or_default();
        while times
            .front()
            .is_some_and(|t| now_millis.saturating_sub(*t) >= self.rate.window_millis)
        {
            times.pop_front();
        }
        if times.len() >= self.rate.max as usize {
            return false;
        }
        times.push_back(now_millis);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rate(max: u32, window_seconds: u64) -> LeaseRate {
        LeaseRate::parse(&format!(
            "max-leases = {max}\nwindow-seconds = {window_seconds}\n"
        ))
        .unwrap()
    }

    #[test]
    fn the_shipped_rate_is_well_formed() {
        assert_eq!(LeaseRate::standard(), rate(60, 60));
    }

    #[test]
    fn weaker_than_the_floors_is_refused() {
        for text in [
            "max-leases = 601\nwindow-seconds = 60\n",
            "max-leases = 0\nwindow-seconds = 60\n",
            "max-leases = 10\nwindow-seconds = 9\n",
        ] {
            assert_eq!(
                LeaseRate::parse(text),
                Err(RateProblem::BelowFloor),
                "{text}"
            );
        }
        assert_eq!(
            LeaseRate::parse("max-leases = 1\n"),
            Err(RateProblem::Number)
        );
        assert_eq!(LeaseRate::parse("{{"), Err(RateProblem::NotToml));
    }

    #[test]
    fn a_door_over_its_count_waits_for_the_window_and_another_door_is_not_slowed() {
        let paced = PacedLife::new(DataLife::standard(), rate(2, 10));
        assert!(paced.admit_lease("runner:a", 0));
        assert!(paced.admit_lease("runner:a", 1_000));
        assert!(
            !paced.admit_lease("runner:a", 2_000),
            "the third lease within the window"
        );
        assert!(
            paced.admit_lease("runner:b", 2_000),
            "another door has its own count"
        );
        assert!(!paced.admit_lease("runner:a", 9_999));
        assert!(
            paced.admit_lease("runner:a", 10_000),
            "the first lease has left the window"
        );
    }
}
