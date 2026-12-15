//! Files of the interim table shapes: refused before any migration step could drop what they hold.
//!
//! Pattern: Guard clause – a check that runs before the schema steps; a refusal leaves the file untouched.

use fs_objects::v5::Store;
use fs_objects::v5::codec::get_text;

use crate::open::OpenError;

/// A file made before step 2 has the column `value` in `vault_value`: with rows in it the step must not run (it would
/// drop them), with none it may.
pub(crate) async fn refuse_plain_values(store: &Store) -> Result<(), OpenError> {
    let bad = |e: &dyn std::fmt::Display| OpenError::Store(e.to_string());
    let c = store.read().await;
    let cols = c
        .query("PRAGMA table_info(vault_value)", Vec::new())
        .await
        .map_err(|e| bad(&e))?;
    let old_shape = cols
        .iter()
        .any(|r| get_text(r, 1).is_ok_and(|n| n == "value"));
    if !old_shape {
        return Ok(());
    }
    let rows = c
        .query("SELECT 1 FROM vault_value LIMIT 1", Vec::new())
        .await
        .map_err(|e| bad(&e))?;
    if rows.is_empty() {
        Ok(())
    } else {
        Err(OpenError::PlainValues)
    }
}

/// A file of step 2 has the column `secret` in `vault_identity`: with a row in it step 3 must not run (it would drop
/// the identity and leave the values unreadable), with none it may.
pub(crate) async fn refuse_plain_identity(store: &Store) -> Result<(), OpenError> {
    let bad = |e: &dyn std::fmt::Display| OpenError::Store(e.to_string());
    let c = store.read().await;
    let cols = c
        .query("PRAGMA table_info(vault_identity)", Vec::new())
        .await
        .map_err(|e| bad(&e))?;
    if !cols
        .iter()
        .any(|r| get_text(r, 1).is_ok_and(|n| n == "secret"))
    {
        return Ok(());
    }
    let rows = c
        .query("SELECT 1 FROM vault_identity LIMIT 1", Vec::new())
        .await
        .map_err(|e| bad(&e))?;
    if rows.is_empty() {
        Ok(())
    } else {
        Err(OpenError::PlainIdentity)
    }
}
