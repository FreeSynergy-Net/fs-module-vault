//! The counter of security-relevant writes (K-25): one MAC'd row in the db, mirrored in `vault.key`.
//!
//! Pattern: Version counter with a state digest – EVERY committed write transaction that changes a MAC'd row bumps `writes` in the same transaction (one
//! choke point: [`crate::store_tx`] `end` for the repository, [`crate::audit_store`] for the audit line, the repair of the audit chain, and the copy of a
//! rotation). The row also says what the file looked like at that count: a digest (SHA-256) of every entry id and MAC (an entry's MAC already commits to its children, so
//! the digest commits to every door, state, property and value row) and the audit line the chain ended with. The row has its own MAC, so a single older row
//! spliced into the current file, an older entry set, or an older counter row is found at the open.
//!
//! What it does NOT do: a consistent older PAIR (the db and `vault.key` together) still opens; a trusted counter outside both files is a card.

use fs_objects::v5::Conn;
use fs_objects::v5::codec::text;
use sha2::{Digest, Sha256};
use turso::Value as Cell;

use crate::audit_chain::Tail;
use crate::repository::RepoError;
use crate::row_guard::RowGuard;
use crate::row_shape::{COUNTER_SHAPE, damaged};

const SLOT: &str = "state";
const COLUMNS: &str = "slot, writes, audit_seq, audit_mac, digest, mac";

/// The count of an open file (the counter row's MAC checked).
///
/// # Errors
/// `Store("damaged row")`.
pub(crate) async fn current(
    store: &fs_objects::v5::Store,
    seal: &crate::seal::ValueSeal,
) -> Result<u64, RepoError> {
    let c = store.read().await;
    Ok(RowGuard::of(&c, seal).await?.counter_read(&c).await?.writes)
}

/// What the counter row says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) writes: u64,
    pub(crate) audit: Tail,
    digest: [u8; 32],
}

fn hex(bytes: &[u8]) -> String {
    crate::hex::encode(bytes)
}

/// SHA-256 over every entry row in id order, each with its length-prefixed id and MAC (the MAC of an entry already commits to its doors, state, properties and
/// values, so this commits to all of them). A hash, not a sum: an additive set hash of this width falls to a generalized birthday attack.
async fn entry_digest(c: &Conn<'_>) -> Result<[u8; 32], RepoError> {
    let rows = c
        .query("SELECT id, mac FROM vault_entry ORDER BY id", Vec::new())
        .await
        .map_err(|_| damaged())?;
    let mut h = Sha256::new();
    h.update(b"fs-vault-entry-set/1");
    h.update(
        u64::try_from(rows.len())
            .map_err(|_| damaged())?
            .to_be_bytes(),
    );
    for r in rows {
        let (Some(Cell::Text(id)), Some(Cell::Text(mac))) = (r.first(), r.get(1)) else {
            return Err(damaged());
        };
        let mac = crate::hex::decode(mac).ok_or_else(damaged)?;
        for part in [id.as_bytes(), mac.as_slice()] {
            h.update(
                u64::try_from(part.len())
                    .map_err(|_| damaged())?
                    .to_be_bytes(),
            );
            h.update(part);
        }
    }
    Ok(h.finalize().into())
}

async fn audit_tail(c: &Conn<'_>) -> Result<Tail, RepoError> {
    let rows = c
        .query(
            "SELECT seq, mac FROM vault_audit ORDER BY seq DESC LIMIT 1",
            Vec::new(),
        )
        .await
        .map_err(|_| damaged())?;
    match rows.first().map(|r| (r.first(), r.get(1))) {
        None => Ok(Tail::empty()),
        Some((Some(Cell::Integer(seq)), Some(Cell::Text(mac)))) => Ok(Tail {
            seq: *seq,
            mac: mac.clone(),
        }),
        Some(_) => Err(damaged()),
    }
}

impl RowGuard<'_> {
    fn counter_cells(state: &State) -> Result<Vec<Cell>, RepoError> {
        Ok(vec![
            Cell::Text(SLOT.to_owned()),
            Cell::Integer(i64::try_from(state.writes).map_err(|_| damaged())?),
            Cell::Integer(state.audit.seq),
            Cell::Text(state.audit.mac.clone()),
            Cell::Text(hex(&state.digest)),
            Cell::Text(String::new()),
        ])
    }

    /// The counter row as it stands, its MAC checked.
    ///
    /// # Errors
    /// `Store("damaged row")`.
    pub(crate) async fn counter_read(&self, c: &Conn<'_>) -> Result<State, RepoError> {
        let rows = c
            .query(
                &format!("SELECT {COLUMNS} FROM vault_counter WHERE slot = ?"),
                vec![text(SLOT)],
            )
            .await
            .map_err(|_| damaged())?;
        let row: Vec<Cell> = rows
            .first()
            .map(|r| {
                (0..6)
                    .map(|i| r.get(i).cloned().unwrap_or(Cell::Null))
                    .collect()
            })
            .ok_or_else(damaged)?;
        self.check(&COUNTER_SHAPE, &row, None)?;
        let (
            Some(Cell::Integer(w)),
            Some(Cell::Integer(seq)),
            Some(Cell::Text(am)),
            Some(Cell::Text(d)),
        ) = (row.get(1), row.get(2), row.get(3), row.get(4))
        else {
            return Err(damaged());
        };
        Ok(State {
            writes: u64::try_from(*w).map_err(|_| damaged())?,
            audit: Tail {
                seq: *seq,
                mac: am.clone(),
            },
            digest: crate::hex::decode(d)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(damaged)?,
        })
    }

    async fn counter_put(
        &self,
        c: &Conn<'_>,
        state: &State,
        insert: bool,
    ) -> Result<(), RepoError> {
        let mut row = Self::counter_cells(state)?;
        let mac = hex(&self.mac(&COUNTER_SHAPE, &row, None)?);
        if let Some(last) = row.last_mut() {
            *last = Cell::Text(mac);
        }
        if insert {
            c.exec(
                &format!("INSERT INTO vault_counter ({COLUMNS}) VALUES (?,?,?,?,?,?)"),
                row,
            )
            .await
        } else {
            c.exec(
                "UPDATE vault_counter SET writes = ?, audit_seq = ?, audit_mac = ?, digest = ?, mac = ? WHERE slot = ?",
                vec![
                    row[1].clone(),
                    row[2].clone(),
                    row[3].clone(),
                    row[4].clone(),
                    row[5].clone(),
                    row[0].clone(),
                ],
            )
            .await
        }
        .map(|_| ())
        .map_err(|_| damaged())
    }

    /// Write the counter row of a file that has none (create, or the new file of a rotation) with `writes` and what the file looks like NOW.
    ///
    /// # Errors
    /// `Store("damaged row")`.
    pub(crate) async fn counter_init(&self, c: &Conn<'_>, writes: u64) -> Result<(), RepoError> {
        let state = State {
            writes,
            audit: audit_tail(c).await?,
            digest: entry_digest(c).await?,
        };
        self.counter_put(c, &state, true).await
    }

    /// Count this transaction: `writes + 1`, the digest and the audit end as they are NOW. Called last, inside the transaction, after every MAC is sealed.
    ///
    /// # Errors
    /// `Store("damaged row")`; a counter at its largest value is refused, never wrapped.
    pub(crate) async fn counter_bump(&self, c: &Conn<'_>) -> Result<u64, RepoError> {
        let old = self.counter_read(c).await?;
        let writes = old
            .writes
            .checked_add(1)
            .filter(|w| i64::try_from(*w).is_ok())
            .ok_or_else(damaged)?;
        let state = State {
            writes,
            audit: audit_tail(c).await?,
            digest: entry_digest(c).await?,
        };
        self.counter_put(c, &state, false).await?;
        Ok(writes)
    }

    /// At the START of a counted transaction (review V-M5): the counter row's MAC holds, its digest is the digest of the entry MACs as they stand NOW and
    /// its audit end is the end of the log as it stands NOW. Without this a page rolled back while the file is open would be blessed by the next write
    /// (`counter_bump` recomputes both from what is there).
    ///
    /// # Errors
    /// `Store("damaged row")`.
    pub(crate) async fn counter_check_now(&self, c: &Conn<'_>) -> Result<(), RepoError> {
        let state = self.counter_read(c).await?;
        if state.digest != entry_digest(c).await? || state.audit != audit_tail(c).await? {
            return Err(damaged());
        }
        Ok(())
    }

    /// The same for the repair of the log (`mend_log`), which cuts the broken end of the log itself: only the counter row's MAC and the entry digest.
    ///
    /// # Errors
    /// `Store("damaged row")`.
    pub(crate) async fn counter_check_entries(&self, c: &Conn<'_>) -> Result<(), RepoError> {
        let state = self.counter_read(c).await?;
        if state.digest != entry_digest(c).await? {
            return Err(damaged());
        }
        Ok(())
    }

    /// Put the count at `writes` with the digest and the audit end as they are now (tests of the end of the range).
    ///
    /// # Errors
    /// `Store("damaged row")`.
    pub(crate) async fn counter_set(&self, c: &Conn<'_>, writes: u64) -> Result<(), RepoError> {
        let state = State {
            writes,
            audit: audit_tail(c).await?,
            digest: entry_digest(c).await?,
        };
        self.counter_put(c, &state, false).await
    }

    /// At the open: the counter row's MAC holds, its digest is the digest of the entry MACs as they stand, and its audit end is the end of the verified chain.
    ///
    /// # Errors
    /// `Store("damaged row")`.
    pub(crate) async fn counter_check(&self, c: &Conn<'_>, chain: &Tail) -> Result<u64, RepoError> {
        let state = self.counter_read(c).await?;
        if state.digest != entry_digest(c).await? || state.audit != *chain {
            return Err(damaged());
        }
        Ok(state.writes)
    }
}
