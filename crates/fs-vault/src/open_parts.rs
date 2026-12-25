//! What the open does with the parts of a vault it opened: the audit chain, the count (K-25) and the mirror of the count in `vault.key`.
//!
//! Pattern: Template method over [`Parts`] – `finish` checks the chain and the count and hands out the [`Opened`]; `settle` is the count rule alone (the repair of a
//! broken chain uses it without the chain).

use std::sync::Arc;

use crate::open::{OpenError, Opened};
use crate::open_record::Parts;
use crate::start_lock::StartLock;
use crate::store_v5::V5Entries;

impl Parts {
    pub(crate) async fn finish(self, lock: StartLock) -> Result<Opened, OpenError> {
        let bad = || OpenError::Store("damaged row".into());
        // A broken audit chain refuses the open (one answer, no detail); the person mends it with `repair_audit`.
        let tail = crate::audit_chain::verify_log(&self.store, &self.seal)
            .await
            .map_err(|_| bad())?;
        let mirror = self.settle(Some(&tail)).await.map_err(|_| bad())?;
        let log_truncated = V5Entries::new(self.store.clone(), self.seal.clone())
            .settle_log()
            .await;
        Ok(Opened::from_parts(
            self.store,
            self.seal,
            lock,
            log_truncated,
            self.text,
            mirror,
        ))
    }

    /// Compare the count of the db with the count of `vault.key` and make the mirror (K-25): the db behind the record = a rolled-back file, refused; equal =
    /// fine; the db ONE ahead = a cut between the db commit and the record write, settled (the record is written up); further ahead = refused. With
    /// `chain` the counter row is also checked against the entry MACs and the end of the audit chain; without it (the repair of a broken chain) only its MAC.
    pub(crate) async fn settle(
        &self,
        chain: Option<&crate::audit_chain::Tail>,
    ) -> Result<Arc<crate::record_mirror::RecordMirror>, crate::repository::RepoError> {
        let rec =
            self.seal
                .record_counter_value(&self.text.counter, &self.db_hash, self.generation)?;
        let dbw = {
            let c = self.store.read().await;
            let guard = crate::row_guard::RowGuard::of(&c, &self.seal).await?;
            match chain {
                Some(t) => guard.counter_check(&c, t).await?,
                None => guard.counter_read(&c).await?.writes,
            }
        };
        if dbw < rec || dbw > rec.saturating_add(1) {
            return Err(crate::row_shape::damaged());
        }
        let mirror = Arc::new(crate::record_mirror::RecordMirror::new(
            &self.folder,
            self.seal.clone(),
            self.text.clone(),
            self.db_hash.clone(),
            self.generation,
            rec,
        ));
        if dbw == rec + 1 {
            mirror.record(dbw)?;
        }
        Ok(mirror)
    }
}
