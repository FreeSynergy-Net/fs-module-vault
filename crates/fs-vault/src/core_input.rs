//! A secret a dialog typed FOR a module: waiting, claimed once, cancelled or expired.
//!
//! Pattern: State (waiting -> in the file by the claim of the target door, or dropped) + Capability (the cancel belongs to the dialog
//! that made it). A waiting secret lives in MEMORY ONLY (its value is a zeroizing `Secret`): it is not an entry of the file, so it is
//! not listed, has no meta, cannot be leased and answers like an unknown entry; a restart loses it (the person types again). Only the
//! claim writes it to the file, as an active entry that the claiming door alone may lease.

use std::cell::RefCell;
use std::collections::HashMap;

use fs_kernel_interfaces::vault::VaultAction;
use fs_kernel_types::SecretId;

use crate::audit::Action;
use crate::core::VaultCore;
use crate::door::{AccessKind, AccessName};
use crate::meta::EntryMeta;
use crate::policy::NotByInput;
use crate::refusal::Refusal;
use crate::repository::Value;
use crate::types::{NewEntry, VaultError};

/// The most typed secrets one typing door may have waiting: a ceiling in code (the number is data, never more).
pub const PENDING_CAP_CEILING: usize = 32;

/// The longest a typed secret may wait for its module: a security floor in code (the life is data, never longer).
pub const PENDING_LIFE_CEILING_MILLIS: i64 = 600_000;

/// Pattern: Value Object - for whom a typed secret is: the door of the receiving module and the command it is given to. Both come from
/// the declaration of the form, never from what the person typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingTarget {
    /// The door (access name) of the module that receives the id.
    pub door: AccessName,
    /// The command key of that module the id is given to.
    pub command: String,
}

/// One waiting secret: its metadata (an entry once claimed), its value, for whom, when it was made, and through which door (the typing
/// field) for the audit lines.
struct Waiting {
    meta: EntryMeta,
    value: Value,
    target: PendingTarget,
    born: i64,
    made_by: AccessKind,
}

/// The waiting secrets of this core.
#[derive(Default)]
pub(crate) struct WaitingTable {
    entries: RefCell<HashMap<SecretId, Waiting>>,
}

impl VaultCore {
    /// How long an unclaimed typed secret waits before it is dropped; never more than [`PENDING_LIFE_CEILING_MILLIS`], never nothing.
    #[must_use]
    pub fn with_pending_life(self, millis: i64) -> Self {
        self.pending_life
            .set(millis.clamp(1, PENDING_LIFE_CEILING_MILLIS));
        self
    }

    /// How many typed secrets one typing door may have waiting at once; never more than [`PENDING_CAP_CEILING`], never none.
    #[must_use]
    pub fn with_pending_cap(self, per_door: usize) -> Self {
        self.pending_cap.set(per_door.clamp(1, PENDING_CAP_CEILING));
        self
    }

    /// A typed secret FOR a module: kept in memory, unusable until the door of `target` claims it with that command.
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn input_for(
        &self,
        door: &AccessKind,
        new: NewEntry,
        value: Value,
        target: PendingTarget,
    ) -> Result<SecretId, VaultError> {
        let _turn = self.turn().await?;
        self.sweep().await?;
        let meta = self.fresh_meta(new)?;
        let id = meta.id;
        // A door may not pile up waiting secrets (memory and prompts stay bounded): the cap counts per typing door.
        let waiting_here = self
            .waiting
            .entries
            .borrow()
            .values()
            .filter(|w| w.made_by.name() == door.name())
            .count();
        let decision = if !door.may(VaultAction::Input) {
            Err(Refusal::NotAllowed)
        } else if waiting_here >= self.pending_cap.get() {
            // Its own word: only the typing door hears it, and it knows its own waiting entries anyway.
            Err(Refusal::TooManyInputs)
        } else {
            NotByInput.check(&meta, Action::Input)
        };
        self.gate(Action::Input, door, Some(id), None, decision)
            .await?;
        self.waiting.entries.borrow_mut().insert(
            id,
            Waiting {
                meta,
                value,
                target,
                born: self.now().millis(),
                made_by: door.clone(),
            },
        );
        Ok(id)
    }

    /// The target door takes the secret: it becomes an entry of the file, once, and only this door may lease it afterwards (the person's
    /// typing was the consent). Everything but a clean claim answers like an unknown entry.
    ///
    /// # Errors
    /// [`VaultError`]; `not-found` hides every reason.
    pub async fn claim_input(
        &self,
        door: &AccessKind,
        id: SecretId,
        command: &str,
    ) -> Result<(), VaultError> {
        let _turn = self.turn().await?;
        self.sweep().await?;
        let right =
            self.waiting.entries.borrow().get(&id).is_some_and(|w| {
                door.name() == Some(&w.target.door) && w.target.command == command
            });
        let decision = match Action::ClaimInput.power() {
            Some(p) if !door.may(p) => Err(Refusal::NotAllowed),
            _ if right => Ok(()),
            _ => Err(Refusal::NotFound),
        };
        self.gate(Action::ClaimInput, door, Some(id), None, decision)
            .await?;
        let name = door.name().ok_or(VaultError::Refused(Refusal::NotFound))?;
        let taken = self.waiting.entries.borrow_mut().remove(&id);
        let Some(w) = taken else {
            return Err(VaultError::Refused(Refusal::NotFound));
        };
        let mut meta = w.meta;
        meta.allowed.push(name.clone());
        self.repo.insert(&meta, w.value).await?;
        Ok(())
    }

    /// The dialog that made the secret gives it up (it holds the capability, so it IS the maker): dropped and zeroized, one audit line.
    /// Only while it is still waiting; the answer is the same whatever the state.
    ///
    /// # Errors
    /// [`VaultError`]; `not-found` when nothing waits under `id` any more.
    pub async fn cancel_input(&self, id: SecretId) -> Result<(), VaultError> {
        let _turn = self.turn().await?;
        self.sweep().await?;
        let made_by = self
            .waiting
            .entries
            .borrow()
            .get(&id)
            .map(|w| w.made_by.clone());
        let Some(made_by) = made_by else {
            return Err(VaultError::Refused(Refusal::NotFound));
        };
        self.gate(Action::CancelInput, &made_by, Some(id), None, Ok(()))
            .await?;
        self.waiting.entries.borrow_mut().remove(&id);
        Ok(())
    }

    /// Drop every waiting secret whose time is over (the service calls this from its own timer; every action also does it first).
    ///
    /// # Errors
    /// [`VaultError`].
    pub async fn expire_inputs(&self) -> Result<(), VaultError> {
        let _turn = self.turn().await?;
        self.sweep().await
    }

    /// Waiting secrets whose time is over are dropped (zeroized), each with its audit line.
    async fn sweep(&self) -> Result<(), VaultError> {
        let now = self.now().millis();
        let life = self.pending_life.get();
        let over: Vec<(SecretId, AccessKind)> = self
            .waiting
            .entries
            .borrow()
            .iter()
            .filter(|(_, w)| now.saturating_sub(w.born) >= life)
            .map(|(id, w)| (*id, w.made_by.clone()))
            .collect();
        for (id, made_by) in over {
            self.gate(Action::ExpireInput, &made_by, Some(id), None, Ok(()))
                .await?;
            self.waiting.entries.borrow_mut().remove(&id);
        }
        Ok(())
    }
}
