//! What the kind of an entry means for the core: the stamp of a new entry and the offer of the table.
//!
//! Pattern: Factory (the metadata of a new entry, stamped with the properties of its kind) + Builder (`with_kinds`). The properties
//! are stamped ONCE, here, and the rules read the stamp on the entry (advisors 1 + 2, 22.12.2026).

use crate::core::VaultCore;
use crate::kind_rules::EntryKindRules;
use crate::meta::EntryMeta;
use crate::repository::RepoError;
use crate::state::EntryState;
use crate::types::{NewEntry, VaultError};
use fs_objects::v5::new_id;
use fs_types::SecretId;

impl VaultCore {
    /// This core stamps new entries with the properties `kinds` names (the floors stay in force whatever the table says).
    #[must_use]
    pub fn with_kinds(mut self, kinds: EntryKindRules) -> Self {
        self.kinds = kinds;
        self
    }

    /// The metadata of a new entry: a new id, mine, active, no consent yet, stamped with the properties of its kind.
    pub(crate) fn fresh_meta(&self, new: NewEntry) -> Result<EntryMeta, VaultError> {
        let id = SecretId::new(
            new_id(self.clock.now())
                .map_err(|e| VaultError::Repo(RepoError::Store(e.to_string())))?,
        );
        let props = self.kinds.props_of(&new.kind);
        Ok(EntryMeta {
            id,
            kind: new.kind,
            label: new.label,
            owner: self.me.clone(),
            allowed: Vec::new(),
            state: EntryState::Active,
            created: self.now(),
            rotated: None,
            shown: false,
            props,
        })
    }
}
