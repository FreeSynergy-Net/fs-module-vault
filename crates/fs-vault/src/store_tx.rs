//! Several statements in one transaction.
//!
//! Pattern: Transaction script – all statements or none; the first statement must change a row, else `NotFound`.

use turso::Value as Cell;

use crate::repository::RepoError;
use crate::store_v5::{V5Entries, err};

impl V5Entries {
    /// Run the statements in one transaction; `NotFound` when the first changed no row.
    pub(crate) async fn tx(&self, sql: Vec<(&str, Vec<Cell>)>) -> Result<(), RepoError> {
        let c = self.store.begin().await.map_err(|e| err(&e))?;
        let r = async {
            let mut first = true;
            for (s, p) in sql {
                let n = c.exec(s, p).await?;
                if first && n == 0 {
                    return Ok(false);
                }
                first = false;
            }
            Ok(true)
        }
        .await;
        if c.finish(r).await.map_err(|e| err(&e))? {
            Ok(())
        } else {
            Err(RepoError::NotFound)
        }
    }
}
