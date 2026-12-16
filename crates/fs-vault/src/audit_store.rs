//! The audit log in the vault file.
//!
//! Pattern: Observer (sink) – `StoreAudit` writes one `vault_audit` row (data kind `activity`) per event into the same
//! encrypted file; a row that cannot be written is an error, so the action does not run.

use std::sync::Arc;

use async_trait::async_trait;
use fs_objects::v5::Store;
use fs_objects::v5::codec::{id_text, int, opt_text, text};
use fs_objects::v5::new_id;

use crate::audit::{AuditError, AuditEvent, AuditLog};

/// The sink over the vault file.
pub struct StoreAudit {
    store: Arc<Store>,
}

impl StoreAudit {
    /// Over an open and registered store.
    #[must_use]
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }
}

#[async_trait(?Send)]
impl AuditLog for StoreAudit {
    async fn before(&self, e: &AuditEvent) -> Result<(), AuditError> {
        let fail = |m: String| AuditError(m);
        let id = new_id(e.at.millis()).map_err(|x| fail(x.to_string()))?;
        let c = self.store.begin().await.map_err(|x| fail(x.to_string()))?;
        let r = c
            .exec(
                "INSERT INTO vault_audit (id, at, action, entry, door, purpose, outcome) VALUES (?,?,?,?,?,?,?)",
                vec![
                    text(&id_text(id)),
                    int(e.at.millis()),
                    text(e.action.word()),
                    opt_text(e.entry.map(|s| id_text(s.object_id())).as_deref()),
                    opt_text(e.door.as_ref().map(fs_contract_types::CheckedName::as_str)),
                    opt_text(e.purpose.as_ref().map(crate::meta::Purpose::as_str)),
                    opt_text(e.outcome_hint.map(crate::refusal::Refusal::code)),
                ],
            )
            .await
            .map(|_| ());
        c.finish(r).await.map_err(|x| fail(x.to_string()))
    }
}
