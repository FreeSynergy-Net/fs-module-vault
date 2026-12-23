//! What belongs to the lock-out of a core by a password change: the part that is never dropped, and the core as a changer sees it.
//!
//! Pattern: Guard (`Held`) + Adapter (`InTurn`: the core seen from inside its own `change_way` turn).

use crate::core::VaultCore;

/// The core as a changer sees it from INSIDE the `change_way` turn (the turn is held, so nothing else runs): open or not, and the one-way lock-out.
pub(crate) struct InTurn<'a>(pub(crate) &'a VaultCore);

impl crate::rotation_way::CoreSwitch for InTurn<'_> {
    fn is_open(&self) -> bool {
        !self.0.locked.get()
    }

    fn lock_out(&self) -> crate::rotation_way::LockOutProof {
        self.0.locked.set(true);
        self.0.locked_out.set(true);
        crate::rotation_way::LockOutProof::raised()
    }
}

/// Pattern: Guard – a part of the core that is NEVER dropped once a password change replaced the file: a late close or checkpoint of the old store
/// could write a stale `-wal` beside the new `vault.db`. The core's `Drop` forgets these parts when it was locked out by a change (the process ends
/// right after; the memory is freed by the exit).
pub(crate) struct Held<T>(Option<T>);

impl<T> Held<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(Some(value))
    }

    /// Give the part up WITHOUT dropping it.
    pub(crate) fn forget(&mut self) {
        std::mem::forget(self.0.take());
    }
}

impl<T> std::ops::Deref for Held<T> {
    type Target = T;

    fn deref(&self) -> &T {
        match &self.0 {
            Some(value) => value,
            // Only the core's own `Drop` empties it, and nothing runs on the core after that.
            None => unreachable!("a forgotten part of the core is never used"),
        }
    }
}

impl Drop for VaultCore {
    fn drop(&mut self) {
        if self.locked_out.get() {
            self.repo.forget();
            self.audit.forget();
            self.way.forget();
        }
    }
}
