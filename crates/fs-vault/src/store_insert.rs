//! The insert of a new entry: the rows of the entry, its doors, its properties and its sealed value in ONE transaction, then the row MACs.
//!
//! Pattern: Transaction script (the write half of `EntryRepository::insert`).

use fs_objects::v5::codec::{boolean, id_text, int, opt_int, opt_text, person_values, text};
use fs_vault_envelope::{Binding, EntryVersion};

use crate::meta::EntryMeta;
use crate::repository::{RepoError, Value};
use crate::row_guard::RowGuard;
use crate::store_read::COLS;
use crate::store_v5::{V5Entries, err, int_of, sealed_text, wrapped_text};

impl V5Entries {
    pub(crate) async fn insert_rows(&self, m: &EntryMeta, value: Value) -> Result<(), RepoError> {
        // No path stores a door its own read refuses (`consent_name`): refuse before any row is written.
        if m.allowed
            .iter()
            .any(|door| !crate::door::is_canonical(door))
        {
            return Err(RepoError::BadDoor);
        }
        let id = id_text(m.id.object_id());
        let first = EntryVersion::new(1);
        let (sealed, wrapped) = self.seal.seal_entry(Binding::new(m.id, first), &value)?;
        let c = self.store.begin().await.map_err(|e| err(&e))?;
        let empty = async {
            let guard = RowGuard::of(&c, &self.seal).await?;
            guard.counter_check_now(&c).await?;
            guard.nothing_under(&c, &id).await
        }
        .await;
        if let Err(e) = empty {
            return self.end(c, Err(e)).await;
        }
        let r = async {
            let [oid, oart, oabz] = person_values(&m.owner)?;
            c.exec(
                &format!("INSERT INTO vault_entry ({COLS}, mac) VALUES (?,?,?,?,?,?,?,?,?,?,'')"),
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
                    "INSERT INTO vault_allowed (entry, door, mac) VALUES (?,?,'')",
                    vec![text(&id), text(&p.to_string())],
                )
                .await?;
            }
            if !m.props.is_plain() {
                c.exec(
                    "INSERT INTO vault_entry_props (entry, generated_only, bound_door, purpose, mac) VALUES (?,?,?,?,'')",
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
                "INSERT INTO vault_value (entry, sealed, version, wrapped, mac) VALUES (?,?,?,?,'')",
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
        let sealed_rows = match r {
            Ok(()) => self.seal_rows(&c, &id).await,
            Err(e) => Err(err(&e)),
        };
        self.end(c, sealed_rows).await
    }
}
