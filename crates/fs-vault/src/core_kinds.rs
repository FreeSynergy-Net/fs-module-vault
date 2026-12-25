//! What the kind of an entry means for the core: the stamp of a new entry and the offer of the table.
//!
//! Pattern: Factory (the metadata of a new entry, stamped with the properties of its kind) + Builder (`with_kinds`). The properties
//! are stamped ONCE, here, and the rules read the stamp on the entry (advisors 1 + 2, 22.12.2026).

use crate::audit::Action;
use crate::core::VaultCore;
use crate::core::{GENERATED_CEILING, GENERATED_FLOOR};

/// The length in bytes of the cipher key a bound (store) key is: exactly this many bytes are made.
const BOUND_KEY_BYTES: usize = 32;
use crate::door::AccessKind;
use crate::kind_rules::EntryKindRules;
use crate::meta::EntryMeta;
use crate::policy::{LeaseCase, PurposeCoupling, Spec as _};
use crate::proof::{Spent, Verb};
use crate::refusal::Refusal;
use crate::repository::RepoError;
use crate::repository::Value;
use crate::state::EntryState;
use crate::types::{NewEntry, VaultError};
use fs_kernel_types::SecretId;
use fs_objects::v5::new_id;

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

    /// Whether new entries of `kind` are bound to one door (they are made only with `generate_with`).
    #[must_use]
    pub fn is_bound_kind(&self, kind: &crate::meta::Kind) -> bool {
        self.kinds.props_of(kind).bound_door()
    }

    /// A new entry with `bytes` random bytes the vault makes, for a kind that is bound to one door: ONLY with a fresh presence proof
    /// of exactly this verb, this kind and this door, spent here (a replay or another kind or door is refused).
    ///
    /// # Errors
    /// [`VaultError`]; `not-yet` when the proof is not for exactly this.
    pub async fn generate_with(
        &self,
        door: &AccessKind,
        new: NewEntry,
        bytes: usize,
        proof: Spent,
    ) -> Result<SecretId, VaultError> {
        let _turn = self.turn().await?;
        // The door's power first (V-M3): a door that may not generate is refused whatever the proof says.
        let decision = match Action::Generate.power() {
            Some(p) if !door.may(p) => Err(Refusal::NotAllowed),
            _ => proof
                .check(Verb::Generate, None, door.name())
                .and_then(|()| proof.check_kind(&new.kind)),
        };
        self.gate(Action::Generate, door, None, None, decision)
            .await?;
        self.make(door, new, bytes).await
    }

    /// The range of `bytes`, the randomness and the creation of a generated entry (the caller holds the turn and has decided).
    pub(crate) async fn make(
        &self,
        door: &AccessKind,
        new: NewEntry,
        bytes: usize,
    ) -> Result<SecretId, VaultError> {
        // A bound key is a cipher key: exactly the cipher's key length, never shorter and never longer (a floor, not a setting).
        let (floor, ceiling) = if self.is_bound_kind(&new.kind) {
            (BOUND_KEY_BYTES, BOUND_KEY_BYTES)
        } else {
            (GENERATED_FLOOR, GENERATED_CEILING)
        };
        if !(floor..=ceiling).contains(&bytes) {
            let denied = Err(Refusal::BadInput);
            self.gate(Action::Generate, door, None, None, denied)
                .await?;
            return Err(VaultError::Refused(Refusal::BadInput));
        }
        let mut b = vec![0_u8; bytes];
        getrandom::fill(&mut b)
            .map_err(|_| VaultError::Repo(RepoError::Store("no OS randomness".into())))?;
        self.create(Action::Generate, door, new, Value::new(b))
            .await
    }

    /// A lease like [`VaultCore::lease`], and for an entry bound to one door ALSO `granted(entry)`: the service says whether that door is
    /// still installed with the entry's kind in its catalog (a package that was removed, replaced or changed is `not-allowed`, fail closed).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn lease_bound(
        &self,
        door: &AccessKind,
        id: SecretId,
        purpose: crate::meta::Purpose,
        granted: &dyn Fn(&EntryMeta) -> bool,
    ) -> Result<crate::types::Lease, VaultError> {
        let _turn = self.turn().await?;
        let check = |m: &EntryMeta| {
            PurposeCoupling
                .check(&LeaseCase {
                    meta: m,
                    purpose: &purpose,
                })
                .and_then(|()| {
                    if m.props.bound_door() && !granted(m) {
                        Err(Refusal::NotAllowed)
                    } else {
                        Ok(())
                    }
                })
        };
        self.guarded(Action::Lease, door, id, Some(&purpose), check)
            .await?;
        Ok(crate::types::Lease {
            id,
            door: door.clone(),
            purpose,
        })
    }
}
