//! The db's side of the binding to `vault.key` (W3 of the vault wave (a)+(b)): a hash of the db id and the generation of its key.
//!
//! Pattern: Specification – [`judge`] is one pure rule over the three facts (the db's binding, the record of `vault.key`, the pending record of
//! `vault.key.next`); the file is read and written only at the edges. NOT wired into the open yet: the table is created by the wave's ONE schema
//! step (`BINDING` is not in `tables::STEPS` today), so nothing here changes a file in use.
//!
//! The rule (Advisor 3 + 4, 23.12.2026): the record must name the db (same id hash) AND the same generation. A record that is older or newer than the
//! db is refused. The one exception is the two-phase swap: the db was renamed to generation g+1 and `vault.key` still says g, but `vault.key.next`
//! says g+1 – then the swap is finished (promote the next record), never started over.

use fs_objects::v5::Store;
use fs_objects::v5::codec::{get_int, get_text, int, text};
use fs_objects::v5::spec::{
    Col,
    Logical::{Int, Text},
    Table,
};
use fs_vault_envelope::DbBinding;
use sha2::{Digest, Sha256};

use crate::repository::RepoError;

/// The binding row of the db: one row, slot `db`.
pub const BINDING: Table = Table {
    name: "vault_binding",
    cols: &[
        Col::req("slot", Text),
        Col::req("id_hash", Text),
        Col::req("generation", Int),
    ],
    constraints: &["PRIMARY KEY (slot)"],
    indexes: &[],
};

const SLOT: &str = "db";

/// What the db says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBinding {
    /// Hex of the hash of the db id.
    pub id_hash: String,
    /// The generation of the file key that opens this db.
    pub generation: u64,
}

impl StoredBinding {
    /// What a db made for `binding` says.
    #[must_use]
    pub fn of(binding: DbBinding) -> Self {
        Self {
            id_hash: hash_of(binding),
            generation: binding.generation,
        }
    }
}

/// The answer of [`judge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// `vault.key` names this db and this generation: open. A leftover `vault.key.next` is stale and is removed by the caller.
    Ready,
    /// `vault.key` is the generation before the db, and `vault.key.next` names the db: promote the next record, then open.
    FinishSwap,
    /// Another db, an older or newer record: nothing is opened, nothing is repaired.
    Refused,
}

/// Hex of SHA-256 over a fixed label and the db id. The generation is not part of it (it is stored beside).
#[must_use]
pub fn hash_of(binding: DbBinding) -> String {
    use std::fmt::Write;
    let mut h = Sha256::new();
    h.update(b"fs-vault-db-id/1");
    h.update(binding.id.0);
    h.finalize().iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The one rule.
#[must_use]
pub fn judge(db: &StoredBinding, key: DbBinding, next: Option<DbBinding>) -> Verdict {
    let names_db = |b: DbBinding| hash_of(b) == db.id_hash && b.generation == db.generation;
    if names_db(key) {
        return Verdict::Ready;
    }
    let same_db = hash_of(key) == db.id_hash;
    let one_behind = key.generation.checked_add(1) == Some(db.generation);
    match next {
        Some(n) if same_db && one_behind && names_db(n) => Verdict::FinishSwap,
        _ => Verdict::Refused,
    }
}

/// The SQL and the cells of the one binding row of a db made for `binding` (the compaction writes it inside its own transaction).
///
/// # Errors
/// `Store` (no detail) for a generation above `i64::MAX`.
pub(crate) fn insert_row(
    binding: DbBinding,
) -> Result<(&'static str, Vec<turso::Value>), RepoError> {
    let generation = i64::try_from(binding.generation)
        .map_err(|_| RepoError::Store("generation out of range".into()))?;
    Ok((
        "INSERT INTO vault_binding (slot, id_hash, generation) VALUES (?,?,?)",
        vec![text(SLOT), text(&hash_of(binding)), int(generation)],
    ))
}

/// Write the binding row of a NEW db (inside the wave's schema step or right after it).
///
/// # Errors
/// `Store` (no detail) when the row cannot be written; a generation above `i64::MAX` is refused.
pub async fn write(store: &Store, binding: DbBinding) -> Result<(), RepoError> {
    let generation = i64::try_from(binding.generation)
        .map_err(|_| RepoError::Store("generation out of range".into()))?;
    let c = store
        .begin()
        .await
        .map_err(|_| RepoError::Store("binding".into()))?;
    let r = c
        .exec(
            "INSERT INTO vault_binding (slot, id_hash, generation) VALUES (?,?,?)",
            vec![text(SLOT), text(&hash_of(binding)), int(generation)],
        )
        .await
        .map(|_| ());
    c.finish(r)
        .await
        .map_err(|_| RepoError::Store("binding".into()))
}

/// Read the binding row; `None` when the db has none (a db of the old shape).
///
/// # Errors
/// `Store` (no detail) for anything the engine says or a row that is not a binding.
pub async fn read(store: &Store) -> Result<Option<StoredBinding>, RepoError> {
    let bad = || RepoError::Store("binding".into());
    let rows = store
        .read()
        .await
        .query(
            "SELECT id_hash, generation FROM vault_binding WHERE slot = ?",
            vec![text(SLOT)],
        )
        .await
        .map_err(|_| bad())?;
    let Some(r) = rows.first() else {
        return Ok(None);
    };
    Ok(Some(StoredBinding {
        id_hash: get_text(r, 0).map_err(|_| bad())?,
        generation: u64::try_from(get_int(r, 1).map_err(|_| bad())?).map_err(|_| bad())?,
    }))
}

/// Move the db's generation from `from` to `from + 1` (a rotation of the file key), and only that: the row is changed by
/// `UPDATE ... WHERE generation = from`, so a second writer, a lower or an equal number changes nothing and is refused (Advisor 1: the generation only grows).
///
/// # Errors
/// `Store` (no detail) when the row is not at `from` (nothing was changed), when `from + 1` is out of range, or when the engine says no.
pub async fn advance(store: &Store, from: u64) -> Result<(), RepoError> {
    let bad = || RepoError::Store("binding".into());
    let to = from.checked_add(1).ok_or_else(bad)?;
    let (from, to) = (
        i64::try_from(from).map_err(|_| bad())?,
        i64::try_from(to).map_err(|_| bad())?,
    );
    let c = store.begin().await.map_err(|_| bad())?;
    let changed = c
        .exec(
            "UPDATE vault_binding SET generation = ? WHERE slot = ? AND generation = ?",
            vec![int(to), text(SLOT), int(from)],
        )
        .await;
    match changed {
        Ok(1) => c.finish(Ok(())).await.map_err(|_| bad()),
        Ok(_) => {
            let _ = c.finish(Ok(())).await;
            Err(bad())
        }
        Err(e) => c.finish(Err::<(), _>(e)).await.map_err(|_| bad()),
    }
}
