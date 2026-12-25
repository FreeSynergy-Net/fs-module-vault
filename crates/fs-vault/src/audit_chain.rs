//! The audit log as a chain (K-26): every line carries its place (`seq`, 1, 2, 3 ... without a gap), the MAC of the line before (`prev`, the word
//! `genesis` for the first) and its own MAC over all of that.
//!
//! Pattern: Hash chain (each element commits to its predecessor) over the existing row MAC; no new key and no new format: the key is the one of the
//! table (`vault_audit`), the MAC input is the row MAC input (db, schema, table, row id, every column but the last).
//!
//! What it catches: an edited line, a deleted line anywhere but the end (the gap or the broken `prev`), an inserted or swapped line, a line of another
//! db. What it does NOT catch (named limit, closed by the counter of K-25 in the sealed record): cutting the LAST lines, and putting back a consistent
//! older copy of the whole file.

use turso::Value as Cell;

use crate::repository::RepoError;
use crate::row_guard::RowGuard;
use crate::row_shape::{AUDIT_SHAPE, Shape, damaged};

/// The `prev` of the first line.
pub(crate) const GENESIS: &str = "genesis";

/// Columns of a line: id, at, action, entry, door, purpose, outcome, seq, prev, mac. The positions the chain reads.
const SEQ: usize = 7;
const PREV: usize = 8;

/// Where the chain stands: the number and the MAC of the last line (`0` and `genesis` for an empty log).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tail {
    pub(crate) seq: i64,
    pub(crate) mac: String,
}

impl Tail {
    pub(crate) fn empty() -> Self {
        Self {
            seq: 0,
            mac: GENESIS.to_owned(),
        }
    }
}

impl RowGuard<'_> {
    /// Make the `seq`, `prev` and `mac` cells of a line that follows `tail`. `row` is the ten cells in column order with the last three still unset.
    ///
    /// # Errors
    /// `Store("damaged row")` when the MAC cannot be made.
    pub(crate) fn chain_line(&self, row: &mut [Cell], tail: &Tail) -> Result<Tail, RepoError> {
        let seq = tail.seq.checked_add(1).ok_or_else(damaged)?;
        row[SEQ] = Cell::Integer(seq);
        row[PREV] = Cell::Text(tail.mac.clone());
        let mac = crate::hex::encode(&self.mac(&AUDIT_SHAPE, row, None)?);
        if let Some(last) = row.last_mut() {
            *last = Cell::Text(mac.clone());
        }
        Ok(Tail { seq, mac })
    }

    /// Check ONE line against the line before it: its number is the next one, its `prev` is the MAC of the line before, its own MAC holds.
    fn step(&self, tail: &Tail, row: &[Cell]) -> Result<Tail, RepoError> {
        let seq = match row.get(SEQ) {
            Some(Cell::Integer(n)) => *n,
            _ => return Err(damaged()),
        };
        match row.get(PREV) {
            Some(Cell::Text(p)) if *p == tail.mac && tail.seq.checked_add(1) == Some(seq) => {}
            _ => return Err(damaged()),
        }
        self.check(&AUDIT_SHAPE, row, None)?;
        Ok(Tail {
            seq,
            mac: crate::hex::encode(&Shape::stored_mac(row)?),
        })
    }

    /// Check a whole log, lines in `seq` order: each MAC, the gap-free numbers from 1, and every `prev` against the line before.
    ///
    /// # Errors
    /// `Store("damaged row")`, one answer for every failure, no detail.
    pub(crate) fn verify_chain(&self, rows: &[Vec<Cell>]) -> Result<Tail, RepoError> {
        rows.iter()
            .try_fold(Tail::empty(), |tail, row| self.step(&tail, row))
    }
}

/// Put the lines in `seq` order (the order the chain is read in).
pub(crate) fn sort_by_seq(rows: &mut [Vec<Cell>]) {
    rows.sort_by_key(|r| match r.get(SEQ) {
        Some(Cell::Integer(n)) => *n,
        _ => i64::MAX,
    });
}

impl RowGuard<'_> {
    /// Make the whole chain again over `rows` (already verified, in `seq` order) under this guard's identity and db.
    ///
    /// # Errors
    /// `Store("damaged row")`.
    pub(crate) fn rechain(&self, rows: &mut [Vec<Cell>]) -> Result<(), RepoError> {
        let mut tail = Tail::empty();
        for row in rows {
            tail = self.chain_line(row, &tail)?;
        }
        Ok(())
    }
}

/// Every line of the log, in `seq` order, as it stands in the file.
async fn read_log(c: &fs_objects::v5::Conn<'_>) -> Result<Vec<Vec<Cell>>, RepoError> {
    let rows = c
        .query(
            &format!(
                "SELECT {} FROM vault_audit ORDER BY seq",
                crate::audit_store::COLUMNS
            ),
            Vec::new(),
        )
        .await
        .map_err(|_| damaged())?;
    Ok(rows
        .iter()
        .map(|r| {
            (0..10)
                .map(|i| r.get(i).cloned().unwrap_or(Cell::Null))
                .collect()
        })
        .collect())
}

/// The whole log of an open file checked: the open refuses a file whose chain is broken (one answer, no detail).
///
/// # Errors
/// `Store("damaged row")`.
pub(crate) async fn verify_log(
    store: &fs_objects::v5::Store,
    seal: &crate::seal::ValueSeal,
) -> Result<Tail, RepoError> {
    let c = store.read().await;
    let guard = RowGuard::of(&c, seal).await?;
    guard.verify_chain(&read_log(&c).await?)
}

/// How many lines of the log are good from the start (the longest chain that verifies), and where it ends.
fn good_prefix(guard: &RowGuard<'_>, rows: &[Vec<Cell>]) -> (usize, Tail) {
    let mut tail = Tail::empty();
    let mut n = 0;
    for row in rows {
        match guard.step(&tail, row) {
            Ok(next) => {
                tail = next;
                n += 1;
            }
            Err(_) => break,
        }
    }
    (n, tail)
}

/// What the person's repair of a broken log did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repaired {
    /// Lines that still verify and stay in the log.
    pub kept: usize,
    /// Lines (good or not) after the break that were moved aside as evidence; `0` when the chain was whole.
    pub moved: usize,
}

/// The repair itself, on an open file, in ONE transaction: the lines after the last good one move to `vault_audit_evidence`, and the chain goes on from the
/// last good line with one line that says it was broken (`audit-broken`), so the log verifies again and the break stays visible. Nothing is deleted
/// without a copy; a whole chain changes nothing.
///
/// # Errors
/// `Store("damaged row")` when a table cannot be read or written (the transaction is then rolled back).
pub(crate) async fn mend_log(
    store: &fs_objects::v5::Store,
    seal: &crate::seal::ValueSeal,
    mirror: &crate::record_mirror::RecordMirror,
    now: i64,
) -> Result<Repaired, RepoError> {
    mirror.ready()?;
    let c = store.begin().await.map_err(|_| damaged())?;
    // The repair is a counted write like any other: the counter row follows the new end of the log in the same transaction.
    let r = async {
        // The entries must still be what the counter row says (V-M5); the log's own end is what this repair cuts.
        RowGuard::of(&c, seal)
            .await?
            .counter_check_entries(&c)
            .await?;
        let done = mend_in(&c, seal, now).await?;
        let writes = RowGuard::of(&c, seal).await?.counter_bump(&c).await?;
        Ok::<_, RepoError>((done, writes))
    }
    .await;
    match r {
        Ok((done, writes)) => {
            c.finish(Ok(())).await.map_err(|_| damaged())?;
            mirror.record(writes)?;
            Ok(done)
        }
        Err(e) => {
            let _ = c
                .finish(Err::<(), _>(fs_objects::v5::Error::Unavailable(
                    String::new(),
                )))
                .await;
            Err(e)
        }
    }
}

async fn mend_in(
    c: &fs_objects::v5::Conn<'_>,
    seal: &crate::seal::ValueSeal,
    now: i64,
) -> Result<Repaired, RepoError> {
    let guard = RowGuard::of(c, seal).await?;
    let rows = read_log(c).await?;
    let (kept, tail) = good_prefix(&guard, &rows);
    if kept == rows.len() {
        return Ok(Repaired { kept, moved: 0 });
    }
    let after = &rows[kept..];
    for row in after {
        c.exec(
            &format!(
                "INSERT INTO vault_audit_evidence ({}) VALUES (?,?,?,?,?,?,?,?,?,?)",
                crate::audit_store::COLUMNS
            ),
            row.clone(),
        )
        .await
        .map_err(|_| damaged())?;
    }
    c.exec(
        "DELETE FROM vault_audit WHERE seq > ?",
        vec![Cell::Integer(i64::try_from(kept).map_err(|_| damaged())?)],
    )
    .await
    .map_err(|_| damaged())?;
    let id = fs_objects::v5::codec::id_text(fs_objects::v5::new_id(now).map_err(|_| damaged())?);
    let mut line = vec![
        Cell::Text(id),
        Cell::Integer(now),
        Cell::Text("audit-broken".to_owned()),
        Cell::Null,
        Cell::Null,
        Cell::Null,
        Cell::Text("broken".to_owned()),
        Cell::Null,
        Cell::Null,
        Cell::Null,
    ];
    guard.chain_line(&mut line, &tail)?;
    c.exec(
        &format!(
            "INSERT INTO vault_audit ({}) VALUES (?,?,?,?,?,?,?,?,?,?)",
            crate::audit_store::COLUMNS
        ),
        line,
    )
    .await
    .map_err(|_| damaged())?;
    Ok(Repaired {
        kept,
        moved: after.len(),
    })
}

/// How many lines the log of an open file has, when the whole chain verifies.
///
/// # Errors
/// `Store("damaged row")`, one answer for every failure.
pub async fn check_log(
    store: &fs_objects::v5::Store,
    seal: &crate::seal::ValueSeal,
) -> Result<usize, RepoError> {
    let tail = verify_log(store, seal).await?;
    usize::try_from(tail.seq).map_err(|_| damaged())
}
