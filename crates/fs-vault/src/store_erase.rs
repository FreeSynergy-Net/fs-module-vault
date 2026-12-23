//! The log truncation after a Forget (K-09, R2, the part the engine allows).
//!
//! Pattern: Checkpoint-then-delete. What was tried and does NOT work (23.12.2026, turso 0.8.3): `PRAGMA secure_delete` is accepted and does nothing;
//! `VACUUM` is refused unless the store layer builds the database with `experimental_vacuum(true)` (a switch of fs-objects, not of the vault); an
//! UPDATE that overwrites the row with zeros of the same length does NOT rewrite the cell in place: the old cell stays in the freed space of the page
//! (the wrapped key was still found in the main file, the longer value in its overflow pages was overwritten). So the vault truncates the log (the older
//! copies of the page live there) and names the rest: the freed page of the main file keeps the old bytes until the engine can vacuum or overwrite.

use crate::repository::RepoError;
use crate::store_v5::{V5Entries, err};

impl V5Entries {
    /// Write the log into the file and truncate it (`wal_checkpoint(TRUNCATE)`): the older copies of the pages are gone from it.
    pub(crate) async fn checkpoint(&self) -> Result<(), RepoError> {
        let c = self.store.read().await;
        c.query("PRAGMA wal_checkpoint(TRUNCATE)", Vec::new())
            .await
            .map(|_| ())
            .map_err(|e| err(&e))
    }
}
