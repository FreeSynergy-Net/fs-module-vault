//! Ending the process after a password change replaced the vault file (H2 of the vault wave (a)+(b)).
//!
//! Pattern: Strategy (the ender is swapped by a test) – the old connections still hold the replaced file; nothing may close them, so the process ends
//! a moment after the answer left. A late close or checkpoint of an old store could write an old `-wal` beside the new `vault.db`, so the end is
//! `std::process::exit` (no destructors). Honest limit: the old key copies in memory are freed only by the exit itself.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

/// How long the answer has to leave before the process ends.
pub const GRACE: Duration = Duration::from_millis(800);

thread_local! {
    static ENDER: RefCell<Option<Rc<dyn Fn()>>> = const { RefCell::new(None) };
}

/// End the process after [`GRACE`] (or run the ender a test put in its place). Must run on the service's `LocalSet`.
pub fn soon() {
    let ender = ENDER.with(|e| e.borrow().clone());
    tokio::task::spawn_local(async move {
        tokio::time::sleep(GRACE).await;
        match ender {
            Some(f) => f(),
            None => std::process::exit(0),
        }
    });
}

/// Replace the end by `f` on this thread (rows only: the test process must not end).
#[cfg(any(test, feature = "testing"))]
pub fn replace_for_tests(f: Rc<dyn Fn()>) {
    ENDER.with(|e| *e.borrow_mut() = Some(f));
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[tokio::test]
    async fn the_end_runs_once_after_the_grace_and_never_before() {
        let local = tokio::task::LocalSet::new();
        let ran = Rc::new(Cell::new(0_u32));
        let seen = Rc::clone(&ran);
        local
            .run_until(async move {
                replace_for_tests(Rc::new(move || seen.set(seen.get() + 1)));
                soon();
                tokio::time::sleep(GRACE / 2).await;
                assert_eq!(ran.get(), 0, "never before the answer had its time");
                tokio::time::sleep(GRACE).await;
                assert_eq!(ran.get(), 1);
            })
            .await;
    }
}
