//! Pattern: Token Bucket (sliding window) – [`HourlyBound`], at most `per_hour` signatures per purpose in any hour of the vault's clock.
//!
//! # Guarantees
//! 1. A place is taken BEFORE the key is opened and given back only when no signature was made, so concurrent calls never pass the
//!    bound together.
//! 2. A clock that goes back never frees a place early: a signature counts until one hour after its own time has passed.
//! 3. Memory is bounded: at most `per_hour` times are kept per purpose.
//! 4. The bound lives in memory: a restart of the vault starts it again (a card names the stored bound).

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

/// One hour, in seconds.
const HOUR: u64 = 3600;

/// The signatures of the last hour, per purpose.
#[derive(Debug, Default)]
pub(crate) struct HourlyBound {
    made: Mutex<HashMap<String, VecDeque<u64>>>,
}

impl HourlyBound {
    /// Takes a place for one signature for `purpose` at `now`; `false` when `per_hour` places of the last hour are taken.
    pub(crate) fn take(&self, purpose: &str, per_hour: u32, now: u64) -> bool {
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        let times = made.entry(purpose.to_owned()).or_default();
        while times
            .front()
            .is_some_and(|&at| at.saturating_add(HOUR) <= now)
        {
            times.pop_front();
        }
        let full = times.len() >= usize::try_from(per_hour).unwrap_or(usize::MAX);
        if !full {
            times.push_back(now);
        }
        !full
    }

    /// Gives back the place taken for `purpose` at `now` (no signature was made).
    pub(crate) fn give_back(&self, purpose: &str, now: u64) {
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(times) = made.get_mut(purpose)
            && let Some(at) = times.iter().rposition(|&at| at == now)
        {
            times.remove(at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bound_holds_per_purpose_and_frees_after_an_hour() {
        let bound = HourlyBound::default();
        assert!(bound.take("package", 2, 100));
        assert!(bound.take("package", 2, 200));
        assert!(!bound.take("package", 2, 300), "the third in the hour");
        assert!(
            bound.take("catalog", 2, 300),
            "another purpose has its own bound"
        );
        assert!(
            !bound.take("package", 2, 100 + HOUR - 1),
            "one second before the hour ends"
        );
        assert!(
            bound.take("package", 2, 100 + HOUR),
            "the first signature is an hour old"
        );
    }

    #[test]
    fn a_place_given_back_is_free_again_and_a_clock_going_back_frees_nothing() {
        let bound = HourlyBound::default();
        assert!(bound.take("package", 1, 5000));
        bound.give_back("package", 5000);
        assert!(bound.take("package", 1, 5000));
        assert!(!bound.take("package", 1, 10), "the clock went back");
    }
}
