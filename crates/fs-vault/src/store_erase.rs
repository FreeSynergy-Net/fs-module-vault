//! The log truncation after a Forget (K-09, R2, the part the engine allows).
//!
//! Pattern: Checkpoint-then-delete. What was tried and does NOT work (23.12.2026, turso 0.8.3): `PRAGMA secure_delete` is accepted and does nothing;
//! `VACUUM` is refused unless the store layer builds the database with `experimental_vacuum(true)` (a switch of fs-objects, not of the vault; the advisors
//! decided NOT to turn it on for a security claim); an UPDATE that overwrites the row with zeros of the same length does NOT rewrite the cell in place
//! (the wrapped key was still found in the main file). So the vault truncates the log (the older copies of the page live there) and names the rest: the
//! freed cell in the main file keeps the old bytes (opening it needs the root identity; a compaction by copy is a card before V1).

use fs_objects::v5::codec::{get_int, text};
use turso::Value as Cell;

use crate::repository::RepoError;
use crate::store_v5::{V5Entries, err};

/// Whether the answer of `wal_checkpoint(TRUNCATE)` says the log is truncated: the first column (`busy`) is 0. A busy checkpoint did NOT truncate.
pub(crate) const fn truncated(busy: i64) -> bool {
    busy == 0
}

/// The one word a tombstone carries in the kind and the label columns (they cannot be empty); it says nothing about the entry that was.
pub const TOMBSTONE_WORD: &str = "forgotten";

impl V5Entries {
    /// The rows of a Forget in ONE transaction (K-19): the tombstone is the id and the state; no value, no door, no property stamp, no label, no kind
    /// word and no rotation mark are left.
    pub(crate) async fn erase_rows(&self, i: &Cell) -> Result<(), RepoError> {
        let entry = match i {
            Cell::Text(t) => t.clone(),
            _ => return Err(RepoError::Store("damaged row".into())),
        };
        self.tx(&entry, vec![
            ("DELETE FROM vault_value WHERE entry = ?", vec![i.clone()]),
            ("DELETE FROM vault_allowed WHERE entry = ?", vec![i.clone()]),
            ("DELETE FROM vault_entry_props WHERE entry = ?", vec![i.clone()]),
            (
                "UPDATE vault_entry SET state = 'forgotten', kind = ?, label = ?, rotated = NULL, shown = 0 WHERE id = ?",
                vec![text(TOMBSTONE_WORD), text(TOMBSTONE_WORD), i.clone()],
            ),
        ])
        .await
    }

    /// Write the log into the file and truncate it (`wal_checkpoint(TRUNCATE)`): the older copies of the pages are gone from it.
    ///
    /// # Errors
    /// `Store` when the engine refuses or when the checkpoint was busy (the log is NOT truncated).
    pub(crate) async fn checkpoint(&self) -> Result<(), RepoError> {
        let rows = {
            let c = self.store.read().await;
            c.query("PRAGMA wal_checkpoint(TRUNCATE)", Vec::new())
                .await
                .map_err(|e| err(&e))?
        };
        let busy = match rows.first() {
            Some(r) => get_int(r, 0).map_err(|e| err(&e))?,
            None => return Err(RepoError::Store("log not truncated".into())),
        };
        if truncated(busy) {
            Ok(())
        } else {
            Err(RepoError::Store("log not truncated".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::truncated;

    #[test]
    fn only_a_checkpoint_that_was_not_busy_truncated_the_log() {
        assert!(truncated(0));
        assert!(!truncated(1));
    }
}
