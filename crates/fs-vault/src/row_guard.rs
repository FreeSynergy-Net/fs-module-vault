//! The row MACs of the vault tables (H3b): every row of an entry carries a MAC, and the entry's MAC binds the whole set of its children.
//!
//! Pattern: Guard around a unit of work – `verify` runs BEFORE a change and on EVERY read, `seal` runs AFTER the change in the same transaction.
//! One field list per table: the fields of a row are ALL columns of its table spec except the last one (`mac`), so a column that is added later is
//! bound at once. The entry row has one more field, the digest of its child set (the `vault_allowed` rows, the `vault_entry_props` row and the
//! `vault_value` row, by table, row id and MAC): a deleted, resurrected, older or foreign child makes the entry's MAC fail, so a revoke cannot be
//! undone by putting back one row. One answer for every failure: "damaged row", no detail.
//!
//! Honest limit (THREATS): a consistent older copy of a WHOLE entry (entry and children) or of the whole file verifies.

use fs_objects::v5::Conn;
use fs_objects::v5::codec::text;
use fs_vault_envelope::{Field, RowRef};
use sha2::{Digest, Sha256};
use turso::Value as Cell;

use crate::repository::RepoError;
use crate::row_shape::{ENTRY_SHAPE, KIDS, Shape, damaged};
use crate::seal::ValueSeal;

/// The schema version the MACs are made under.
pub(crate) const ROW_SCHEMA: u32 = 1;

/// The rows of one entry as they are in the file.
struct Loaded {
    entry: Option<Vec<Cell>>,
    kids: Vec<(usize, Vec<Cell>)>,
}

/// The MAC check and the MAC writing of the vault rows, for ONE db and ONE identity.
pub(crate) struct RowGuard<'s> {
    seal: &'s ValueSeal,
    db: Vec<u8>,
}

impl<'s> RowGuard<'s> {
    /// The db names itself in its binding row; that hash is what the MACs are bound to.
    pub(crate) async fn of(c: &Conn<'_>, seal: &'s ValueSeal) -> Result<Self, RepoError> {
        let rows = c
            .query(
                "SELECT id_hash FROM vault_binding WHERE slot = ?",
                vec![text("db")],
            )
            .await
            .map_err(|_| damaged())?;
        match rows.first().and_then(|r| r.first()) {
            Some(Cell::Text(h)) => Ok(Self::with_hash(seal, h)),
            _ => Err(damaged()),
        }
    }

    /// For a db whose binding hash is known (the copy of a rotation).
    pub(crate) fn with_hash(seal: &'s ValueSeal, id_hash: &str) -> Self {
        Self {
            seal,
            db: id_hash.as_bytes().to_vec(),
        }
    }

    fn mac(
        &self,
        shape: &Shape,
        row: &[Cell],
        digest: Option<&str>,
    ) -> Result<[u8; 32], RepoError> {
        let id = shape.row_id(row);
        let at = RowRef {
            db: &self.db,
            schema: ROW_SCHEMA,
            table: shape.table.name,
            id: &id,
        };
        let mut fields = Shape::fields(row)?;
        if let Some(d) = digest {
            fields.push(Field::Text(d));
        }
        Ok(self.seal.row_key(shape.table.name)?.mac(&at, &fields))
    }

    fn check(&self, shape: &Shape, row: &[Cell], digest: Option<&str>) -> Result<(), RepoError> {
        let id = shape.row_id(row);
        let at = RowRef {
            db: &self.db,
            schema: ROW_SCHEMA,
            table: shape.table.name,
            id: &id,
        };
        let mut fields = Shape::fields(row)?;
        if let Some(d) = digest {
            fields.push(Field::Text(d));
        }
        self.seal
            .row_key(shape.table.name)?
            .verify(&at, &fields, &Shape::stored_mac(row)?)
            .map_err(|_| damaged())
    }

    async fn load(c: &Conn<'_>, entry: &str) -> Result<Loaded, RepoError> {
        let q = |s: &Shape| {
            format!(
                "SELECT {} FROM {} WHERE {} = ?",
                s.columns(),
                s.table.name,
                s.link
            )
        };
        let mut one = c
            .query(&q(&ENTRY_SHAPE), vec![text(entry)])
            .await
            .map_err(|_| damaged())?;
        let mut kids = Vec::new();
        for (i, s) in KIDS.iter().enumerate() {
            for r in c
                .query(&q(s), vec![text(entry)])
                .await
                .map_err(|_| damaged())?
            {
                kids.push((i, r));
            }
        }
        kids.sort_by_key(|(i, r)| (*i, KIDS[*i].row_id(r)));
        Ok(Loaded {
            entry: one.pop(),
            kids,
        })
    }

    /// Digest of the child set from the MACs the children carry.
    fn digest(macs: &[(usize, String, Vec<u8>)]) -> String {
        let mut h = Sha256::new();
        h.update(b"fs-vault-child-set/1");
        h.update(u64::try_from(macs.len()).unwrap_or(u64::MAX).to_be_bytes());
        for (i, id, mac) in macs {
            for part in [KIDS[*i].table.name.as_bytes(), id.as_bytes(), mac] {
                h.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
                h.update(part);
            }
        }
        crate::hex::encode(&h.finalize())
    }

    /// Check every row of the entry against its MAC and the entry against the set of its children. An entry with no row and no children passes
    /// (nothing is there); children without an entry do not.
    ///
    /// # Errors
    /// `Store("damaged row")`, one answer for every failure.
    pub(crate) async fn verify(&self, c: &Conn<'_>, entry: &str) -> Result<(), RepoError> {
        let l = Self::load(c, entry).await?;
        let mut macs = Vec::new();
        for (i, r) in &l.kids {
            self.check(&KIDS[*i], r, None)?;
            macs.push((*i, KIDS[*i].row_id(r), Shape::stored_mac(r)?));
        }
        match l.entry {
            None if l.kids.is_empty() => Ok(()),
            None => Err(damaged()),
            Some(row) => self.check(&ENTRY_SHAPE, &row, Some(&Self::digest(&macs))),
        }
    }

    /// Write the MACs of every row of the entry as the rows are NOW (call it after a change in the same transaction, and only after `verify`).
    ///
    /// # Errors
    /// `Store("damaged row")` when the entry row is not there or a statement fails.
    pub(crate) async fn seal(&self, c: &Conn<'_>, entry: &str) -> Result<(), RepoError> {
        let l = Self::load(c, entry).await?;
        let mut macs = Vec::new();
        for (i, r) in &l.kids {
            let s = &KIDS[*i];
            let mac = self.mac(s, r, None)?;
            let (names, mut params) = (Self::key_clause(s), Self::key_params(s, r));
            params.insert(0, text(&crate::hex::encode(&mac)));
            c.exec(
                &format!("UPDATE {} SET mac = ? WHERE {names}", s.table.name),
                params,
            )
            .await
            .map_err(|_| damaged())?;
            macs.push((*i, s.row_id(r), mac.to_vec()));
        }
        let row = l.entry.ok_or_else(damaged)?;
        let mac = self.mac(&ENTRY_SHAPE, &row, Some(&Self::digest(&macs)))?;
        c.exec(
            "UPDATE vault_entry SET mac = ? WHERE id = ?",
            vec![text(&crate::hex::encode(&mac)), text(entry)],
        )
        .await
        .map_err(|_| damaged())?;
        Ok(())
    }

    fn key_clause(s: &Shape) -> String {
        s.key
            .iter()
            .map(|&i| format!("{} = ?", s.table.cols[i].name))
            .collect::<Vec<_>>()
            .join(" AND ")
    }

    fn key_params(s: &Shape, row: &[Cell]) -> Vec<Cell> {
        s.key.iter().map(|&i| row[i].clone()).collect()
    }
}
