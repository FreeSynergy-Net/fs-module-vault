//! The log of the vault file after an open.
//!
//! Pattern: Facade method over the engine's checkpoint – the log is truncated at every open, and a busy log is a named state, never a refusal.

use crate::repository::RepoError;
use crate::store_v5::V5Entries;

impl V5Entries {
    /// Truncate the write-ahead log, which holds the old root-sealed ciphertext of values that were sealed again (advisor 3 K2, advisor 4 K3).
    /// It runs at EVERY open, not only after a migration, so a busy log is tried again at the next start. Returns `true` when the log is truncated.
    /// A busy log (a second reader holds it) is a named state, never a refusal: the migration is already committed (advisors 3 + 4, K5 on R2).
    pub async fn settle_log(&self) -> bool {
        log_settled(&self.checkpoint().await)
    }
}

/// The one reading of a checkpoint answer for the open: only success counts as truncated; a failure never refuses the open.
fn log_settled(answer: &Result<(), RepoError>) -> bool {
    answer.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_busy_log_is_a_named_state_and_never_a_refusal() {
        assert!(log_settled(&Ok(())));
        assert!(!log_settled(&Err(RepoError::Store(
            "log not truncated".into()
        ))));
    }
}
