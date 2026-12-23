//! Compaction by copy (W4 of the vault wave (a)+(b)): every row of an open vault file is copied into a fresh file under another key.
//!
//! Pattern: Copy-and-swap – the only way to rotate the file key (fs-objects 0.5 has no rekey) and the only way an old wrapped key or an old label
//! leaves the disk (the freed cells of the old file die with the file). The copy goes ROW BY ROW through the typed columns, never page by page; the
//! wrapped key of every value is opened with the old identity and wrapped again to the new one (R5), so the old passphrase opens nothing of the new
//! file. The copy is ONE transaction in the new file and is checked by row counts before it is reported done.
//!
//! This module only COPIES. The swap (a new `vault.key` next, the rename of the db, the rename of the key file) and the proof are the callers'.

use std::sync::Arc;

use fs_kernel_types::SecretId;
use fs_objects::v5::Store;
use fs_objects::v5::codec::get_id;
use fs_objects::v5::spec::Table;
use fs_vault_envelope::{Binding, SealedIdentity, WrappedKey};
use turso::Value as Cell;

use crate::repository::RepoError;
use crate::seal::ValueSeal;
use crate::store_v5::{err, version_of};
use crate::tables::{ALLOWED, AUDIT, ENTRY, ENTRY_PROPS, IDENTITY, VALUE};

/// The tables copied, parents before children.
const COPIED: [&Table; 5] = [&ENTRY, &ENTRY_PROPS, &ALLOWED, &VALUE, &AUDIT];
const SLOT: &str = "value-seal";

/// How many rows each table has, in the old file and in the new one (they are equal when the copy is done).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyCounts(pub Vec<(&'static str, usize)>);

/// The identity row of the new file: the way and the identity sealed by it (the caller sealed it, one prompt).
pub struct NewIdentity<'a> {
    /// The way word.
    pub way: &'a str,
    /// The new identity, sealed by that way.
    pub sealed: &'a SealedIdentity,
}

/// Copy every row of `old` into `new` (a fresh file with the vault domain registered and nothing in it).
///
/// # Errors
/// `Store` (no detail) when a row cannot be read, written or re-wrapped, when a value row has no wrapped key (a legacy row: the open's pass leaves
/// none), when the new file is not empty, or when the counts differ afterwards. The new file is then to be deleted by the caller; the old one is untouched.
pub async fn copy_into(
    old: &Arc<Store>,
    old_seal: &ValueSeal,
    new: &Store,
    new_seal: &ValueSeal,
    identity: &NewIdentity<'_>,
) -> Result<CopyCounts, RepoError> {
    for t in COPIED {
        if count(new, t.name).await? != 0 {
            return Err(RepoError::Store("new file is not empty".into()));
        }
    }
    let mut copied = Vec::new();
    for t in COPIED {
        let cols: Vec<&str> = t.cols.iter().map(|c| c.name).collect();
        let sql = format!("SELECT {} FROM {}", cols.join(", "), t.name);
        let rows = old
            .read()
            .await
            .query(&sql, Vec::new())
            .await
            .map_err(|e| err(&e))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let mut values: Vec<Cell> = (0..cols.len())
                .map(|i| r.get(i).cloned().unwrap_or(Cell::Null))
                .collect();
            if t.name == VALUE.name {
                rewrap_value_row(old_seal, new_seal, &mut values)?;
            }
            out.push(values);
        }
        copied.push((*t, out));
    }
    let c = new.begin().await.map_err(|e| err(&e))?;
    let done = write_all(&c, &copied, identity).await;
    c.finish(done).await.map_err(|e| err(&e))?;
    let mut counts = Vec::new();
    for (t, rows) in &copied {
        let (before, after) = (rows.len(), count(new, t.name).await?);
        if before != after || before != count(old, t.name).await? {
            return Err(RepoError::Store("row counts differ".into()));
        }
        counts.push((t.name, after));
    }
    Ok(CopyCounts(counts))
}

async fn write_all(
    c: &fs_objects::v5::Conn<'_>,
    copied: &[(Table, Vec<Vec<Cell>>)],
    identity: &NewIdentity<'_>,
) -> fs_objects::v5::Result<()> {
    for (t, rows) in copied {
        for values in rows {
            c.insert(t, values.clone()).await?;
        }
    }
    c.exec(
        &format!(
            "INSERT INTO {} (slot, way, sealed) VALUES (?,?,?)",
            IDENTITY.name
        ),
        vec![
            Cell::Text(SLOT.into()),
            Cell::Text(identity.way.into()),
            Cell::Text(crate::hex::encode(identity.sealed.as_bytes())),
        ],
    )
    .await
    .map(|_| ())
}

/// Columns of `vault_value`: entry, sealed, pending, version, wrapped, `pending_wrapped`. The value text stays; the two wrapped keys move to the new identity.
fn rewrap_value_row(old: &ValueSeal, new: &ValueSeal, v: &mut [Cell]) -> Result<(), RepoError> {
    let bad = || RepoError::Store("damaged row".into());
    let id = SecretId::new(get_id(&v.to_vec(), 0).map_err(|_| bad())?);
    let version = version_of(v.get(3))?;
    let next = version.next();
    let has_pending = matches!(v.get(2), Some(Cell::Text(_)));
    v[4] = rewrap_cell(old, new, Binding::new(id, version), v.get(4))?.ok_or_else(bad)?;
    if has_pending {
        let next = next.ok_or(RepoError::VersionEnd)?;
        v[5] = rewrap_cell(old, new, Binding::new(id, next), v.get(5))?.ok_or_else(bad)?;
    }
    Ok(())
}

fn rewrap_cell(
    old: &ValueSeal,
    new: &ValueSeal,
    bind: Binding,
    cell: Option<&Cell>,
) -> Result<Option<Cell>, RepoError> {
    let Some(Cell::Text(t)) = cell else {
        return Ok(None);
    };
    let bytes = crate::hex::decode(t).ok_or_else(|| RepoError::Store("damaged row".into()))?;
    let wrapped = old.rewrap_key(new, bind, &WrappedKey::from_bytes(bytes))?;
    Ok(Some(Cell::Text(crate::hex::encode(wrapped.as_bytes()))))
}

async fn count(store: &Store, table: &str) -> Result<usize, RepoError> {
    let rows = store
        .read()
        .await
        .query(&format!("SELECT COUNT(*) FROM {table}"), Vec::new())
        .await
        .map_err(|e| err(&e))?;
    let n = rows
        .first()
        .and_then(|r| fs_objects::v5::codec::get_int(r, 0).ok())
        .ok_or_else(|| RepoError::Store("count".into()))?;
    usize::try_from(n).map_err(|_| RepoError::Store("count".into()))
}
