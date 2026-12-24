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
            Ok(false) => {
                Self::end(c, Ok(())).await?;
                Err(RepoError::NotFound)
            }
            Ok(true) => Self::end(c, Ok(())).await,
            Err(e) => Self::end(c, Err(e)).await,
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

    /// Commit on `Ok`, roll back on `Err`; the vault's own error stays the answer.
    pub(crate) async fn end(
        c: fs_objects::v5::Conn<'_>,
        r: Result<(), RepoError>,
    ) -> Result<(), RepoError> {
        match r {
            Ok(()) => c.finish(Ok(())).await.map_err(|e| err(&e)),
            Err(e) => {
                let _ = c
                    .finish(Err::<(), _>(StoreError::Unavailable(String::new())))
                    .await;
                Err(e)
            }
        }
    }
}
