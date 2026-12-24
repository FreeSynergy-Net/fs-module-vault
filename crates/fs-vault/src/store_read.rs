//! Reading entry rows back into metadata.
//!
//! Pattern: Adapter (typed rows to `EntryMeta`); a row that cannot be read back is "damaged row", never a guess.

use fs_kernel_types::{SecretId, Utc};
use fs_objects::v5::Conn;
use fs_objects::v5::codec::{
    Row, get_bool, get_id, get_int, get_opt_int, get_opt_text, get_text, id_text, person_of, text,
};
use turso::Value as Cell;

use crate::door::{AccessName, consent_name};
use crate::kind_rules::KindProps;
use crate::meta::{EntryMeta, Kind, Label, Purpose};
use crate::repository::RepoError;
use crate::row_guard::RowGuard;
use crate::state::EntryState;
use crate::store_v5::{V5Entries, err};

pub(crate) const COLS: &str =
    "id, kind, label, owner_id, owner_art, owner_abzug, state, created, rotated, shown";

fn meta_of(r: &Row, allowed: Vec<AccessName>, props: KindProps) -> Result<EntryMeta, RepoError> {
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
        props,
    })
}

impl V5Entries {
    async fn allowed(c: &Conn<'_>, id: &str) -> Result<Vec<AccessName>, RepoError> {
        let rows = c
            .query(
                "SELECT door FROM vault_allowed WHERE entry = ? ORDER BY door",
                vec![text(id)],
            )
            .await
            .map_err(|e| err(&e))?;
        rows.iter()
            .map(|r| {
                let t = get_text(r, 0).map_err(|e| err(&e))?;
                consent_name(&t).map_err(|_| RepoError::Store("damaged row".into()))
            })
            .collect()
    }

    /// The stamped properties of an entry; no row = plain.
    async fn props(c: &Conn<'_>, id: &str) -> Result<KindProps, RepoError> {
        let rows = c
            .query(
                "SELECT generated_only, bound_door, purpose FROM vault_entry_props WHERE entry = ?",
                vec![text(id)],
            )
            .await
            .map_err(|e| err(&e))?;
        let Some(r) = rows.first() else {
            return Ok(KindProps::default());
        };
        let purpose = get_opt_text(r, 2)
            .map_err(|e| err(&e))?
            .map(|p| Purpose::new(&p))
            .transpose()
            .map_err(|_| RepoError::Store("damaged row".into()))?;
        Ok(KindProps::new(
            get_bool(r, 0).map_err(|e| err(&e))?,
            get_bool(r, 1).map_err(|e| err(&e))?,
            purpose,
        ))
    }

    pub(crate) async fn many(
        &self,
        where_: &str,
        params: Vec<Cell>,
    ) -> Result<Vec<EntryMeta>, RepoError> {
        let c = self.store.read().await;
        let sql = format!("SELECT {COLS} FROM vault_entry {where_} ORDER BY created, id");
        let rows = c.query(&sql, params).await.map_err(|e| err(&e))?;
        let mut out = Vec::new();
        let guard = RowGuard::of(&c, &self.seal).await?;
        for row in &rows {
            let id = id_text(get_id(row, 0).map_err(|e| err(&e))?);
            // Every entry the answer touches is checked, children included; one damaged row fails the whole answer (H3b).
            guard.verify(&c, &id).await?;
            out.push(meta_of(
                row,
                Self::allowed(&c, &id).await?,
                Self::props(&c, &id).await?,
            )?);
        }
        Ok(out)
    }
}
