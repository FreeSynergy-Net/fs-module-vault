//! The repository over the encrypted fs-objects v5 file.
//!
//! Pattern: Adapter – `EntryRepository` over `fs_objects::v5::Store`; metadata rows are typed, the value row is a
//! `BLOB` in `vault_value` that never passes the change log (the vault does not write `activity` rows for it).

use std::sync::Arc;

use crate::hex;
use async_trait::async_trait;
use fs_objects::v5::codec::{
    Row, boolean, get_bool, get_id, get_int, get_opt_int, get_text, id_text, id_value, int,
    opt_int, person_of, person_values, text,
};
use fs_objects::v5::{Conn, Store};
use fs_types::{SecretId, Utc};
use turso::Value as Cell;

use crate::meta::{EntryMeta, Kind, Label, ProgramId};
use crate::repository::{EntryRepository, RepoError, Value};
use crate::state::EntryState;

/// The entries of one vault file.
pub struct V5Entries {
    store: Arc<Store>,
}

fn err(e: &impl std::fmt::Display) -> RepoError {
    RepoError::Store(e.to_string())
}

fn bytes_of(v: Option<&Cell>) -> Option<Value> {
    match v {
        Some(Cell::Text(t)) => crate::hex::decode(t),
        _ => None,
    }
}

const COLS: &str =
    "id, kind, label, owner_id, owner_art, owner_abzug, state, created, rotated, shown";

fn meta_of(r: &Row, allowed: Vec<ProgramId>) -> Result<EntryMeta, RepoError> {
    let bad = |_| RepoError::Store("damaged row".into());
    let state = EntryState::from_word(&get_text(r, 6).map_err(|e| err(&e))?)
        .ok_or_else(|| RepoError::Store("damaged row".into()))?;
    Ok(EntryMeta {
        id: SecretId::new(get_id(r, 0).map_err(|e| err(&e))?),
        kind: Kind::new(&get_text(r, 1).map_err(|e| err(&e))?).map_err(bad)?,
        label: Label::new(&get_text(r, 2).map_err(|e| err(&e))?).map_err(bad)?,
        owner: person_of(r, 3).map_err(|e| err(&e))?,
        allowed,
        state,
        created: Utc::from_millis(get_int(r, 7).map_err(|e| err(&e))?),
        rotated: get_opt_int(r, 8)
            .map_err(|e| err(&e))?
            .map(Utc::from_millis),
        shown: get_bool(r, 9).map_err(|e| err(&e))?,
    })
}

impl V5Entries {
    /// Over an open (and registered) store.
    #[must_use]
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }

    async fn allowed(c: &Conn<'_>, id: &str) -> Result<Vec<ProgramId>, RepoError> {
        let rows = c
            .query(
                "SELECT program FROM vault_allowed WHERE entry = ? ORDER BY program",
                vec![text(id)],
            )
            .await
            .map_err(|e| err(&e))?;
        rows.iter()
            .map(|r| {
                let t = get_text(r, 0).map_err(|e| err(&e))?;
                ProgramId::new(&t).map_err(|_| RepoError::Store("damaged row".into()))
            })
            .collect()
    }

    async fn many(&self, where_: &str, params: Vec<Cell>) -> Result<Vec<EntryMeta>, RepoError> {
        let c = self.store.read().await;
        let sql = format!("SELECT {COLS} FROM vault_entry {where_} ORDER BY created, id");
        let rows = c.query(&sql, params).await.map_err(|e| err(&e))?;
        let mut out = Vec::new();
        for row in &rows {
            let id = id_text(get_id(row, 0).map_err(|e| err(&e))?);
            out.push(meta_of(row, Self::allowed(&c, &id).await?)?);
        }
        Ok(out)
    }

    /// Run `f` in one transaction; `NotFound` when it changed no entry row.
    async fn tx(&self, sql: Vec<(&str, Vec<Cell>)>) -> Result<(), RepoError> {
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
        match c.finish(r).await.map_err(|e| err(&e))? {
            true => Ok(()),
            false => Err(RepoError::NotFound),
        }
    }
}

#[async_trait(?Send)]
impl EntryRepository for V5Entries {
    async fn insert(&self, m: &EntryMeta, value: Value) -> Result<(), RepoError> {
        let id = id_text(m.id.object_id());
        let c = self.store.begin().await.map_err(|e| err(&e))?;
        let r = async {
            let [oid, oart, oabz] = person_values(&m.owner);
            c.exec(
                &format!("INSERT INTO vault_entry ({COLS}) VALUES (?,?,?,?,?,?,?,?,?,?)"),
                vec![
                    text(&id),
                    text(m.kind.as_str()),
                    text(m.label.as_str()),
                    oid,
                    oart,
                    oabz,
                    text(m.state.word()),
                    int(m.created.millis()),
                    opt_int(m.rotated.map(|t| t.millis())),
                    boolean(m.shown),
                ],
            )
            .await?;
            for p in &m.allowed {
                c.exec(
                    "INSERT INTO vault_allowed (entry, program) VALUES (?,?)",
                    vec![text(&id), text(p.as_str())],
                )
                .await?;
            }
            c.exec(
                "INSERT INTO vault_value (entry, value) VALUES (?,?)",
                vec![
                    text(&id),
                    Cell::Text(hex::encode(&value).expose_secret().clone()),
                ],
            )
            .await
            .map(|_| ())
        }
        .await;
        c.finish(r).await.map_err(|e| err(&e))
    }

    async fn meta(&self, id: SecretId) -> Result<Option<EntryMeta>, RepoError> {
        Ok(self
            .many("WHERE id = ?", vec![id_value(id.object_id())])
            .await?
            .pop())
    }

    async fn list(&self) -> Result<Vec<EntryMeta>, RepoError> {
        self.many("", Vec::new()).await
    }

    async fn value(&self, id: SecretId) -> Result<Option<Value>, RepoError> {
        let c = self.store.read().await;
        let rows = c
            .query(
                "SELECT value FROM vault_value WHERE entry = ?",
                vec![id_value(id.object_id())],
            )
            .await
            .map_err(|e| err(&e))?;
        Ok(rows.first().and_then(|r| bytes_of(r.first())))
    }

    async fn set_state(&self, id: SecretId, state: EntryState) -> Result<(), RepoError> {
        let i = id_value(id.object_id());
        self.tx(vec![(
            "UPDATE vault_entry SET state = ? WHERE id = ?",
            vec![text(state.word()), i],
        )])
        .await
    }

    async fn put_pending(&self, id: SecretId, value: Value) -> Result<(), RepoError> {
        let i = id_value(id.object_id());
        self.tx(vec![(
            "UPDATE vault_value SET pending = ? WHERE entry = ?",
            vec![Cell::Text(hex::encode(&value).expose_secret().clone()), i],
        )])
        .await
    }

    async fn has_pending(&self, id: SecretId) -> Result<bool, RepoError> {
        let c = self.store.read().await;
        let rows = c
            .query(
                "SELECT pending FROM vault_value WHERE entry = ?",
                vec![id_value(id.object_id())],
            )
            .await
            .map_err(|e| err(&e))?;
        Ok(rows
            .first()
            .is_some_and(|r| matches!(r.first(), Some(Cell::Text(_)))))
    }

    async fn promote_pending(&self, id: SecretId, at: Utc) -> Result<(), RepoError> {
        let i = id_value(id.object_id());
        self.tx(vec![
            (
                "UPDATE vault_value SET value = pending, pending = NULL WHERE entry = ? AND pending IS NOT NULL",
                vec![i.clone()],
            ),
            (
                "UPDATE vault_entry SET state = 'active', rotated = ? WHERE id = ?",
                vec![int(at.millis()), i],
            ),
        ])
        .await
    }

    async fn drop_pending(&self, id: SecretId) -> Result<(), RepoError> {
        let i = id_value(id.object_id());
        self.tx(vec![
            (
                "UPDATE vault_value SET pending = NULL WHERE entry = ?",
                vec![i.clone()],
            ),
            (
                "UPDATE vault_entry SET state = 'active' WHERE id = ?",
                vec![i],
            ),
        ])
        .await
    }

    async fn wipe(&self, id: SecretId) -> Result<(), RepoError> {
        let i = id_value(id.object_id());
        self.tx(vec![
            ("DELETE FROM vault_value WHERE entry = ?", vec![i.clone()]),
            (
                "UPDATE vault_entry SET state = 'forgotten' WHERE id = ?",
                vec![i],
            ),
        ])
        .await
    }
}
