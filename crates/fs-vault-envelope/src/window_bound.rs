//! Pattern: Token Bucket (sliding window) – [`WindowBound`], at most `limit` uses per key (a key, a peer) in any window of the
//! vault's clock (an hour for signatures, a minute for the git credential).
//!
//! # Guarantees
//! 1. A place is taken BEFORE the guarded work starts and given back only by a caller that did no work, so concurrent calls never
//!    pass the bound together.
//! 2. A clock that goes back never frees a place early: a use counts until one window after its own time has passed.
//! 3. Memory is bounded per key: at most `limit` times are kept.
//! 4. The bound lives in memory: a restart of the vault starts it again.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, PoisonError};

/// The uses of the last window, per key.
#[derive(Debug)]
pub struct WindowBound {
    window: u64,
    made: Mutex<HashMap<String, VecDeque<u64>>>,
}

impl WindowBound {
    /// A bound over windows of `window` seconds.
    #[must_use]
    pub fn new(window: u64) -> Self {
        Self {
            window,
            made: Mutex::new(HashMap::new()),
        }
    }

    /// Takes a place for one use for `key` at `now`; `false` when `limit` places of the last window are taken.
    pub fn take(&self, key: &str, limit: u32, now: u64) -> bool {
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        let times = made.entry(key.to_owned()).or_default();
        while times
            .front()
            .is_some_and(|&at| at.saturating_add(self.window) <= now)
        {
            times.pop_front();
        }
        let full = times.len() >= usize::try_from(limit).unwrap_or(usize::MAX);
        if !full {
            times.push_back(now);
        }
        !full
    }

    /// Gives back the place taken for `key` at `now` (no work was done).
    pub fn give_back(&self, key: &str, now: u64) {
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(times) = made.get_mut(key)
            && let Some(at) = times.iter().rposition(|&at| at == now)
        {
            times.remove(at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 3600;

    #[test]
    fn the_bound_holds_per_key_and_frees_after_an_hour() {
        let bound = WindowBound::new(HOUR);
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
        let bound = WindowBound::new(HOUR);
        assert!(bound.take("package", 1, 5000));
        bound.give_back("package", 5000);
        assert!(bound.take("package", 1, 5000));
        assert!(!bound.take("package", 1, 10), "the clock went back");
    }
}
