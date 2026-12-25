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
use fs_vault_envelope::{Binding, DbBinding, WrappedKey};
use turso::Value as Cell;

use crate::db_binding;
use crate::repository::RepoError;
use crate::row_guard::RowGuard;
use crate::seal::ValueSeal;
use crate::store_v5::{err, version_of};
use crate::tables::{ALLOWED, AUDIT, AUDIT_EVIDENCE, ENTRY, ENTRY_PROPS, VALUE};

/// The tables copied, parents before children.
const COPIED: [&Table; 6] = [
    &ENTRY,
    &ENTRY_PROPS,
    &ALLOWED,
    &VALUE,
    &AUDIT,
    &AUDIT_EVIDENCE,
];

/// How many rows each table has, in the old file and in the new one (they are equal when the copy is done).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyCounts(pub Vec<(&'static str, usize)>);

/// What a file looked like when it was copied: for every copied table the row count and the highest row number. Every verb writes an audit row, so a
/// write between the copy and the swap changes it (M2 of the row on c236064a: such a write is not in the new file and would be lost silently).
///
/// Honest limit (K7): count + highest row number do not see an in-place UPDATE by themselves; the guard rests on "every write is an audited core step" (every
/// core verb appends its audit line, and the audit table is copied and counted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeMarker(Vec<(&'static str, usize, i64)>);

/// Read the [`ChangeMarker`] of an open file.
///
/// # Errors
/// `Store` (no detail) when a table cannot be read.
pub async fn change_marker(store: &Store) -> Result<ChangeMarker, RepoError> {
    let mut all = Vec::new();
    for t in COPIED {
        let rows = store
            .read()
            .await
            .query(
                &format!("SELECT COUNT(*), COALESCE(MAX(rowid), 0) FROM {}", t.name),
                Vec::new(),
            )
            .await
            .map_err(|e| err(&e))?;
        let bad = || RepoError::Store("marker".into());
        let row = rows.first().ok_or_else(bad)?;
        let n = fs_objects::v5::codec::get_int(row, 0).map_err(|_| bad())?;
        let top = fs_objects::v5::codec::get_int(row, 1).map_err(|_| bad())?;
        all.push((t.name, usize::try_from(n).map_err(|_| bad())?, top));
    }
    Ok(ChangeMarker(all))
}

/// Copy every row of `old` into `new` (a fresh file with the vault domain registered and nothing in it) and give `new` the binding row of `next`.
///
/// The identity is NOT copied: a record vault keeps its sealed identity in `vault.key`, never in the db (H1), so the copy has no identity row at all.
/// `next` must be the generation after the old file's own binding of the SAME db (W4-M2: the copy IS the rotation); anything else is refused.
///
/// # Errors
/// `Store` (no detail) when a row cannot be read, written or re-wrapped, when a value row has no wrapped key (a row of an earlier shape, which is never opened),
/// when the new file is not empty, or when the counts differ afterwards. The new file is then to be deleted by the caller; the old one is untouched.
pub async fn copy_into(
    old: &Arc<Store>,
    old_seal: &ValueSeal,
    new: &Store,
    new_seal: &ValueSeal,
    next: DbBinding,
) -> Result<(CopyCounts, ChangeMarker), RepoError> {
    let before = db_binding::read(old)
        .await?
        .ok_or_else(|| RepoError::Store("old file has no binding".into()))?;
    if before.id_hash != db_binding::hash_of(next)
        || before.generation.checked_add(1) != Some(next.generation)
    {
        return Err(RepoError::Store("binding is not the next one".into()));
    }
    if db_binding::read(new).await?.is_some() {
        return Err(RepoError::Store("new file is not empty".into()));
    }
    let binding_row = db_binding::insert_row(next)?;
    let marker = change_marker(old).await?;
    for t in COPIED {
        if count(new, t.name).await? != 0 {
            return Err(RepoError::Store("new file is not empty".into()));
        }
    }
    let (raw, old_writes) = read_checked(old, old_seal).await?;
    let mut copied = raw;
    for (t, rows) in &mut copied {
        if t.name == VALUE.name {
            for values in rows {
                rewrap_value_row(old_seal, new_seal, values)?;
            }
        }
    }
    let new_guard = RowGuard::with_hash(new_seal, &db_binding::hash_of(next));
    for (t, rows) in &mut copied {
        if t.name == AUDIT.name {
            // The old MACs are not kept, only the verified order: the log starts again at 1 / `genesis` under the new identity and db.
            new_guard.rechain(rows)?;
        }
    }
    let c = new.begin().await.map_err(|e| err(&e))?;
    let done = write_all(&c, &copied, binding_row).await;
    let done = match done {
        Ok(()) => match reseal_entries(&c, &new_guard, &copied).await {
            // The new file's counter row: the old count plus one (the rotation itself), over what the new file holds.
            Ok(()) => {
                new_guard
                    .counter_init(
                        &c,
                        old_writes
                            .checked_add(1)
                            .ok_or_else(|| RepoError::Store("damaged row".into()))?,
                    )
                    .await
            }
            Err(e) => Err(e),
        },
        Err(e) => Err(err(&e)),
    };
    match done {
        Ok(()) => c.finish(Ok(())).await.map_err(|e| err(&e))?,
        Err(e) => {
            let _ = c
                .finish(Err::<(), _>(fs_objects::v5::Error::Unavailable(
                    String::new(),
                )))
                .await;
            return Err(e);
        }
    }
    let mut counts = Vec::new();
    for (t, rows) in &copied {
        let (before, after) = (rows.len(), count(new, t.name).await?);
        if before != after || before != count(old, t.name).await? {
            return Err(RepoError::Store("row counts differ".into()));
        }
        counts.push((t.name, after));
    }
    // A write that reached the old file while it was copied is not in the new one: refused, never a silent loss.
    if change_marker(old).await? != marker {
        return Err(RepoError::Store("old file changed during the copy".into()));
    }
    Ok((CopyCounts(counts), marker))
}

/// Every row of every copied table of the OLD file, read once and checked on the rows that were read: the row MACs, the audit chain and the counter row.
/// Also the count of the old file (the rotation adds one).
async fn read_checked(
    old: &Arc<Store>,
    old_seal: &ValueSeal,
) -> Result<(Vec<(Table, Vec<Vec<Cell>>)>, u64), RepoError> {
    // The rows are read once, with the key of the old identity; the MACs are checked on THESE rows (not on a second read of the file), so a row that
    // another process changes between the check and the read is still the row that was checked; an orphan child fails too (H3b).
    let mut raw = Vec::new();
    let old_writes;
    {
        let oc = old.read().await;
        for t in COPIED {
            let cols: Vec<&str> = t.cols.iter().map(|c| c.name).collect();
            let sql = format!("SELECT {} FROM {}", cols.join(", "), t.name);
            let rows = oc.query(&sql, Vec::new()).await.map_err(|e| err(&e))?;
            raw.push((
                *t,
                rows.iter()
                    .map(|r| {
                        (0..cols.len())
                            .map(|i| r.get(i).cloned().unwrap_or(Cell::Null))
                            .collect::<Vec<Cell>>()
                    })
                    .collect::<Vec<_>>(),
            ));
        }
        let guard = RowGuard::of(&oc, old_seal).await?;
        let named: Vec<(&str, &[Vec<Cell>])> =
            raw.iter().map(|(t, r)| (t.name, r.as_slice())).collect();
        guard.verify_rows(&named)?;
        // The audit chain is verified in full BEFORE it is re-made: a broken chain stops the rotation.
        let log = raw
            .iter_mut()
            .find(|(t, _)| t.name == AUDIT.name)
            .map(|(_, rows)| rows)
            .ok_or_else(|| RepoError::Store("damaged row".into()))?;
        crate::audit_chain::sort_by_seq(log);
        let tail = guard.verify_chain(log)?;
        // The counter row of the old file agrees with what was read (entry MACs, end of the log); the rotation counts one more.
        old_writes = guard.counter_check(&oc, &tail).await?;
    }
    Ok((raw, old_writes))
}

/// The MACs of the new file: every entry's rows are sealed under the new identity, after the value rows are re-wrapped.
async fn reseal_entries(
    c: &fs_objects::v5::Conn<'_>,
    guard: &RowGuard<'_>,
    copied: &[(Table, Vec<Vec<Cell>>)],
) -> Result<(), RepoError> {
    for (t, rows) in copied {
        if t.name == ENTRY.name {
            for r in rows {
                let id = match r.first() {
                    Some(Cell::Text(t)) => t.clone(),
                    _ => return Err(RepoError::Store("damaged row".into())),
                };
                guard.seal(c, &id).await?;
            }
        }
    }
    Ok(())
}

async fn write_all(
    c: &fs_objects::v5::Conn<'_>,
    copied: &[(Table, Vec<Vec<Cell>>)],
    binding_row: (&'static str, Vec<Cell>),
) -> fs_objects::v5::Result<()> {
    for (t, rows) in copied {
        for values in rows {
            c.insert(t, values.clone()).await?;
        }
    }
    c.exec(binding_row.0, binding_row.1).await.map(|_| ())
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
