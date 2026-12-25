//! The audit log in the vault file.
//!
//! Pattern: Observer (sink) – `StoreAudit` writes one `vault_audit` row (data kind `activity`) per event into the same
//! encrypted file; a row that cannot be written is an error, so the action does not run. The rows form a chain
//! ([`crate::audit_chain`]): the line is chained to the one before in the same transaction as its insert.

use std::sync::Arc;

use async_trait::async_trait;
use fs_kernel_types::CheckedName as _;
use fs_objects::v5::Store;
use fs_objects::v5::codec::{id_text, int, opt_text, text};
use fs_objects::v5::new_id;
use turso::Value as Cell;

use crate::audit::{AuditError, AuditEvent, AuditLog};
use crate::audit_chain::Tail;
use crate::row_guard::RowGuard;
use crate::seal::ValueSeal;

/// The columns of a line, in order: the chain fills the last three.
pub(crate) const COLUMNS: &str = "id, at, action, entry, door, purpose, outcome, seq, prev, mac";

/// The sink over the vault file.
pub struct StoreAudit {
    store: Arc<Store>,
    seal: Arc<ValueSeal>,
    mirror: Option<Arc<crate::record_mirror::RecordMirror>>,
}

impl StoreAudit {
    /// Over an open and registered store; `seal` makes the chain MACs (the same identity as the entry rows).
    #[must_use]
    pub fn new(store: Arc<Store>, seal: Arc<ValueSeal>) -> Self {
        Self {
            store,
            seal,
            mirror: None,
        }
    }

    /// The same sink that also writes the write counter into `vault.key` after every audit line (an audit append is a counted write).
    #[must_use]
    pub fn with_mirror(mut self, mirror: Arc<crate::record_mirror::RecordMirror>) -> Self {
        self.mirror = Some(mirror);
        self
    }
}

/// The last line's place and MAC, read inside the transaction of the insert.
async fn tail_of(c: &fs_objects::v5::Conn<'_>) -> Result<Tail, AuditError> {
    let rows = c
        .query(
            "SELECT seq, mac FROM vault_audit ORDER BY seq DESC LIMIT 1",
            Vec::new(),
        )
        .await
        .map_err(|x| AuditError(x.to_string()))?;
    match rows.first().map(|r| (r.first(), r.get(1))) {
        None => Ok(Tail::empty()),
        Some((Some(Cell::Integer(seq)), Some(Cell::Text(mac)))) => Ok(Tail {
            seq: *seq,
            mac: mac.clone(),
        }),
        Some(_) => Err(AuditError("damaged row".into())),
    }
}

#[async_trait(?Send)]
impl AuditLog for StoreAudit {
    async fn before(&self, e: &AuditEvent) -> Result<(), AuditError> {
        let fail = |m: String| AuditError(m);
        let id = id_text(new_id(e.at.millis()).map_err(|x| fail(x.to_string()))?);
        let c = self.store.begin().await.map_err(|x| fail(x.to_string()))?;
        let r = async {
            if let Some(m) = &self.mirror {
                m.ready().map_err(|x| fail(x.to_string()))?;
            }
            let tail = tail_of(&c).await?;
            let guard = RowGuard::of(&c, &self.seal)
                .await
                .map_err(|x| fail(x.to_string()))?;
            guard
                .counter_check_now(&c)
                .await
                .map_err(|x| fail(x.to_string()))?;
            let entry = e.entry.map(|s| id_text(s.object_id()));
            let mut row = vec![
                Cell::Text(id),
                Cell::Integer(e.at.millis()),
                Cell::Text(e.action.word().to_owned()),
                entry.clone().map_or(Cell::Null, Cell::Text),
                e.door
                    .as_ref()
                    .map_or(Cell::Null, |d| Cell::Text(d.as_str().to_owned())),
                e.purpose
                    .as_ref()
                    .map_or(Cell::Null, |p| Cell::Text(p.as_str().to_owned())),
                e.outcome_hint
                    .map_or(Cell::Null, |o| Cell::Text(o.code().to_owned())),
                Cell::Null,
                Cell::Null,
                Cell::Null,
            ];
            guard
                .chain_line(&mut row, &tail)
                .map_err(|x| fail(x.to_string()))?;
            let params = vec![
                text(cell_text(&row[0])),
                int(e.at.millis()),
                text(e.action.word()),
                opt_text(entry.as_deref()),
                opt_text(e.door.as_ref().map(fs_kernel_types::CheckedName::as_str)),
                opt_text(e.purpose.as_ref().map(crate::meta::Purpose::as_str)),
                opt_text(e.outcome_hint.map(crate::refusal::Refusal::code)),
                int(match row[7] {
                    Cell::Integer(n) => n,
                    _ => 0,
                }),
                text(cell_text(&row[8])),
                text(cell_text(&row[9])),
            ];
            c.exec(
                &format!("INSERT INTO vault_audit ({COLUMNS}) VALUES (?,?,?,?,?,?,?,?,?,?)"),
                params,
            )
            .await
            .map_err(|x| fail(x.to_string()))?;
            // The line is a counted write: the counter row says what the log looks like now, in the same transaction.
            guard
                .counter_bump(&c)
                .await
                .map_err(|x| fail(x.to_string()))
        }
        .await;
        match r {
            Ok(writes) => {
                c.finish(Ok(())).await.map_err(|x| fail(x.to_string()))?;
                match &self.mirror {
                    Some(m) => m.record(writes).map_err(|x| fail(x.to_string())),
                    None => Ok(()),
                }
            }
            Err(e) => {
                let _ = c
                    .finish(Err::<(), _>(fs_objects::v5::Error::Unavailable(
                        e.0.clone(),
                    )))
                    .await;
                Err(e)
            }
        }
    }
}

fn cell_text(c: &Cell) -> &str {
    match c {
        Cell::Text(t) => t,
        _ => "",
    }
}
