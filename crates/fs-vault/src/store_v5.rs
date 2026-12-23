//! The repository over the encrypted fs-objects v5 file.
//!
//! Pattern: Adapter – `EntryRepository` over `fs_objects::v5::Store`; metadata rows are typed, the value row holds the
//! SEALED value (age v1 bytes as hex `TEXT`, the v5 layer allows no blob here) and the entry's version in
//! `vault_value`; it never passes the change log (the vault does not write `activity` rows for it). Every write of
//! a value raises the version by one and seals under `Binding { id, version }`; a read opens with the vault's own
//! identity and compares id AND version with the row.

use std::sync::Arc;

use async_trait::async_trait;
use fs_kernel_types::{SecretId, Utc};
use fs_objects::v5::Store;
use fs_objects::v5::codec::{
    boolean, id_text, id_value, int, opt_int, opt_text, person_values, text,
};
use fs_vault_envelope::{Binding, EntryVersion, Sealed, WrappedKey};
use turso::Value as Cell;

use crate::door::AccessName;
use crate::meta::EntryMeta;
use crate::repository::{EntryRepository, RepoError, Value};
use crate::seal::ValueSeal;
use crate::state::EntryState;
use crate::store_read::COLS;

/// The entries of one vault file.
pub struct V5Entries {
    pub(crate) store: Arc<Store>,
    pub(crate) seal: Arc<ValueSeal>,
}

/// The version as the integer cell (the edge of the store); a counter beyond `i64` is the end of its range.
pub(crate) fn int_of(v: EntryVersion) -> Cell {
    int(i64::try_from(v.get()).unwrap_or(i64::MAX))
}

pub(crate) fn err(e: &impl std::fmt::Display) -> RepoError {
    RepoError::Store(e.to_string())
}

/// The version of a row (the edge of the store: a negative number is a damaged row).
pub(crate) fn version_of(v: Option<&Cell>) -> Result<EntryVersion, RepoError> {
    match v {
        Some(Cell::Integer(n)) => u64::try_from(*n)
            .map(EntryVersion::new)
            .map_err(|_| RepoError::Store("damaged row".into())),
        _ => Err(RepoError::Store("damaged row".into())),
    }
}

pub(crate) fn sealed_of(v: Option<&Cell>) -> Result<Option<Sealed>, RepoError> {
    match v {
        Some(Cell::Text(t)) => crate::hex::decode(t)
            .map(|b| Some(Sealed::from_bytes(b)))
            .ok_or_else(|| RepoError::Store("damaged row".into())),
        _ => Ok(None),
    }
}

pub(crate) fn sealed_text(s: &Sealed) -> Cell {
    Cell::Text(crate::hex::encode(s.as_bytes()))
}

/// The wrapped key of a value (the edge of the store): `None` for a row made before the entry keys.
fn wrapped_of(v: Option<&Cell>) -> Result<Option<WrappedKey>, RepoError> {
    match v {
        Some(Cell::Text(t)) => crate::hex::decode(t)
            .map(|b| Some(WrappedKey::from_bytes(b)))
            .ok_or_else(|| RepoError::Store("damaged row".into())),
        _ => Ok(None),
    }
}

pub(crate) fn wrapped_text(w: &WrappedKey) -> Cell {
    Cell::Text(crate::hex::encode(w.as_bytes()))
}

impl V5Entries {
    /// Over an open (and registered) store and the seal of its file.
    #[must_use]
    pub fn new(store: Arc<Store>, seal: Arc<ValueSeal>) -> Self {
        Self { store, seal }
    }

    /// The version the row of `id` holds now (`NotFound` without a row).
    async fn version(&self, id: SecretId) -> Result<EntryVersion, RepoError> {
        let c = self.store.read().await;
        let rows = c
            .query(
                "SELECT version FROM vault_value WHERE entry = ?",
                vec![id_value(id.object_id())],
            )
            .await
            .map_err(|e| err(&e))?;
        rows.first()
            .ok_or(RepoError::NotFound)
            .and_then(|r| version_of(r.first()))
    }
}

#[async_trait(?Send)]
impl EntryRepository for V5Entries {
    async fn insert(&self, m: &EntryMeta, value: Value) -> Result<(), RepoError> {
        let id = id_text(m.id.object_id());
        let first = EntryVersion::new(1);
        let (sealed, wrapped) = self.seal.seal_entry(Binding::new(m.id, first), &value)?;
        let c = self.store.begin().await.map_err(|e| err(&e))?;
        let r = async {
            let [oid, oart, oabz] = person_values(&m.owner)?;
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
                    "INSERT INTO vault_allowed (entry, door) VALUES (?,?)",
                    vec![text(&id), text(&p.to_string())],
                )
                .await?;
            }
            if !m.props.is_plain() {
                c.exec(
                    "INSERT INTO vault_entry_props (entry, generated_only, bound_door, purpose) VALUES (?,?,?,?)",
                    vec![
                        text(&id),
                        boolean(m.props.generated_only()),
                        boolean(m.props.bound_door()),
                        opt_text(m.props.purpose().map(crate::meta::Purpose::as_str)),
                    ],
                )
                .await?;
            }
            c.exec(
                "INSERT INTO vault_value (entry, sealed, version, wrapped) VALUES (?,?,?,?)",
                vec![
                    text(&id),
                    sealed_text(&sealed),
                    int_of(first),
                    wrapped_text(&wrapped),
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
        let rows = {
            let c = self.store.read().await;
            c.query(
                "SELECT sealed, version, wrapped FROM vault_value WHERE entry = ?",
                vec![id_value(id.object_id())],
            )
            .await
            .map_err(|e| err(&e))?
        };
        let Some(r) = rows.first() else {
            return Ok(None);
        };
        let Some(sealed) = sealed_of(r.first())? else {
            return Ok(None);
        };
        let bind = Binding::new(id, version_of(r.get(1))?);
        let wrapped = wrapped_of(r.get(2))?;
        self.seal
            .open_entry(bind, &sealed, wrapped.as_ref())
            .map(Some)
    }

    async fn allow(&self, id: SecretId, name: &AccessName) -> Result<(), RepoError> {
        let (e, n) = (id_text(id.object_id()), name.to_string());
        self.tx(vec![(
            "INSERT INTO vault_allowed (entry, door) SELECT ?, ? WHERE NOT EXISTS (SELECT 1 FROM vault_allowed WHERE entry = ? AND door = ?)",
            vec![text(&e), text(&n), text(&e), text(&n)],
        )])
        .await
    }

    async fn set_state(&self, id: SecretId, state: EntryState) -> Result<(), RepoError> {
        let i = id_value(id.object_id());
        self.tx(vec![(
            "UPDATE vault_entry SET state = ? WHERE id = ?",
            vec![text(state.word()), i],
        )])
        .await
    }

    async fn mark_shown(&self, id: SecretId) -> Result<(), RepoError> {
        let i = id_value(id.object_id());
        self.tx(vec![(
            "UPDATE vault_entry SET shown = ? WHERE id = ?",
            vec![boolean(true), i],
        )])
        .await
    }

    async fn put_pending(&self, id: SecretId, value: Value) -> Result<(), RepoError> {
        // the pending value is the NEXT write: it is sealed under the version the row has after `confirm`
        let now = self.version(id).await?;
        let next = now.next().ok_or(RepoError::VersionEnd)?;
        let (sealed, wrapped) = self.seal.seal_entry(Binding::new(id, next), &value)?;
        let i = id_value(id.object_id());
        self.tx(vec![(
            "UPDATE vault_value SET pending = ?, pending_wrapped = ? WHERE entry = ? AND version = ?",
            vec![sealed_text(&sealed), wrapped_text(&wrapped), i, int_of(now)],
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
                "UPDATE vault_value SET sealed = pending, wrapped = pending_wrapped, pending = NULL, pending_wrapped = NULL, version = version + 1 WHERE entry = ? AND pending IS NOT NULL",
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
                "UPDATE vault_value SET pending = NULL, pending_wrapped = NULL WHERE entry = ?",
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
        // K-09 R2, the part the engine lets us do: the write-ahead log is truncated BEFORE and AFTER the delete, so no copy of the row's pages (value and
        // WRAPPED KEY) is left in the log. The freed page in the main file is NOT overwritten: the engine has no `secure_delete` and its `VACUUM` is an
        // experimental switch of the store layer (see `store_erase.rs`).
        self.checkpoint().await?;
        self.tx(vec![
            ("DELETE FROM vault_value WHERE entry = ?", vec![i.clone()]),
            (
                "UPDATE vault_entry SET state = 'forgotten' WHERE id = ?",
                vec![i],
            ),
        ])
        .await?;
        // The delete is committed: a failure here is its own word, not a failed Forget (advisor 3 K1).
        self.checkpoint()
            .await
            .map_err(|_| RepoError::ForgottenLogOpen)
    }
}
