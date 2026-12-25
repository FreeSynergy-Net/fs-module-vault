//! Several statements in one transaction.
//!
//! Pattern: Transaction script – all statements or none; the first statement must change a row, else `NotFound`. The rows of the entry are
//! checked against their MACs BEFORE the first statement and sealed again AFTER the last one, in the same transaction (H3b).

use fs_objects::v5::Error as StoreError;
use turso::Value as Cell;

use crate::repository::RepoError;
use crate::row_guard::RowGuard;
use crate::store_v5::{V5Entries, err};

impl V5Entries {
    /// Run the statements on the rows of ONE entry in one transaction; `NotFound` when the first changed no row. A row that fails its MAC refuses
    /// the whole change (`damaged row`) and nothing is written.
    pub(crate) async fn tx(
        &self,
        entry: &str,
        sql: Vec<(&str, Vec<Cell>)>,
    ) -> Result<(), RepoError> {
        let c = self.store.begin().await.map_err(|e| err(&e))?;
        let r: Result<bool, RepoError> = async {
            let guard = RowGuard::of(&c, &self.seal).await?;
            guard.counter_check_now(&c).await?;
            guard.verify(&c, entry).await?;
            let mut first = true;
            for (s, p) in sql {
                let n = c.exec(s, p).await.map_err(|e| err(&e))?;
                if first && n == 0 {
                    return Ok(false);
                }
                first = false;
            }
            guard.seal(&c, entry).await?;
            Ok(true)
        }
        .await;
        match r {
            // The first statement changed no row: nothing was written, so nothing is counted (the transaction ends without a bump).
            Ok(false) => {
                let _ = c
                    .finish(Err::<(), _>(StoreError::Unavailable(String::new())))
                    .await;
                Err(RepoError::NotFound)
            }
            Ok(true) => self.end(c, Ok(())).await,
            Err(e) => self.end(c, Err(e)).await,
        }
    }

    /// Seal the MACs of a new entry's rows in the transaction `c` (after the inserts).
    pub(crate) async fn seal_rows(
        &self,
        c: &fs_objects::v5::Conn<'_>,
        entry: &str,
    ) -> Result<(), RepoError> {
        RowGuard::of(c, &self.seal).await?.seal(c, entry).await
    }

    /// Commit on `Ok`, roll back on `Err`; the vault's own error stays the answer. THE choke point of the repository's writes (K-25): on `Ok` the counter
    /// row is bumped in the same transaction (after every MAC is sealed), and after the commit the count goes into `vault.key`. Nothing commits without it.
    pub(crate) async fn end(
        &self,
        c: fs_objects::v5::Conn<'_>,
        r: Result<(), RepoError>,
    ) -> Result<(), RepoError> {
        let counted: Result<u64, RepoError> = async {
            r?;
            if let Some(m) = &self.mirror {
                m.ready()?;
            }
            RowGuard::of(&c, &self.seal).await?.counter_bump(&c).await
        }
        .await;
        match counted {
            Ok(writes) => {
                c.finish(Ok(())).await.map_err(|e| err(&e))?;
                match &self.mirror {
                    Some(m) => m.record(writes),
                    None => Ok(()),
                }
            }
            Err(e) => {
                let _ = c
                    .finish(Err::<(), _>(StoreError::Unavailable(String::new())))
                    .await;
                Err(e)
            }
        }
    }
}
