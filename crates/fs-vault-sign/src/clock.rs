//! Pattern: Port – the vault's own clock: the one place the time of a signature comes from.
//!
//! # Guarantees
//! 1. The caller of `sign` never hands a time in; the signer reads this clock (the test vault hands a fixed one).
//! 2. [`SystemClock`] answers 0 for a system time before 1970, so a key is then not yet valid and nothing signs (fail closed).

use std::time::{SystemTime, UNIX_EPOCH};

/// The vault's clock.
pub trait Clock: Send + Sync {
    /// Now, unix seconds.
    fn now(&self) -> u64;
}

/// The system clock of the machine the vault runs on.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
    }
}
