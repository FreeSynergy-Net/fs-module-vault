//! The secret field of a form, served: it takes ONE value and hands it to the core.
//!
//! Pattern: Strategy (the [`FieldSink`] inner object of the contract's `SecretField`; `submit` takes `self`, so a second value
//! does not compile). The value goes into the core at once and is never kept here.

use std::rc::Rc;

use async_trait::async_trait;
use fs_kernel_interfaces::vault::{AccessKind, FieldSink, PendingInput, PendingSink, VaultDenied};
use fs_kernel_types::{Secret as WireSecret, SecretId as WireId};
use fs_vault::{NewEntry, PendingTarget, VaultCore};

use crate::bridge;
use crate::peer_watch::{PeerGuard, after_the_wait};

/// Pattern: Parameter Object - what a field needs to reach the core later.
pub struct Parts {
    /// The core.
    pub core: Rc<VaultCore>,
    /// The access that made the field.
    pub access: AccessKind,
    /// The entry of a rotation.
    pub id: Option<WireId>,
    /// The entry of an input.
    pub new: Option<NewEntry>,
    /// Whom a typed secret is for: with it the secret waits for that module's door.
    pub target: Option<PendingTarget>,
    /// The look at the peer of the connection: the value comes in a LATER call, from the field the person fills.
    pub guard: Rc<dyn PeerGuard>,
}

/// Pattern: Strategy - the field of a NEW entry.
pub struct InputSink(Parts);

impl InputSink {
    /// The field of a new entry.
    #[must_use]
    pub fn new(parts: Parts) -> Self {
        Self(parts)
    }
}

#[async_trait(?Send)]
impl FieldSink for InputSink {
    async fn submit(self: Box<Self>, value: WireSecret<Vec<u8>>) -> Result<WireId, VaultDenied> {
        self.store(value).await.map(|(id, _)| id)
    }

    async fn submit_pending(
        self: Box<Self>,
        value: WireSecret<Vec<u8>>,
    ) -> Result<(WireId, PendingInput), VaultDenied> {
        let core = Rc::clone(&self.0.core);
        let guard = Rc::clone(&self.0.guard);
        let (id, waiting) = self.store(value).await?;
        // The cancel exists only for a secret that waits for a module; any other new entry has nothing to cancel.
        let cancel: Box<dyn PendingSink> = Box::new(CancelInput {
            core,
            id,
            waiting,
            guard,
        });
        Ok((id, PendingInput::from_sink(cancel)))
    }
}

impl InputSink {
    /// Takes the value into the core: waiting for the target's door when the dialog named one, else a new entry at once.
    async fn store(self, value: WireSecret<Vec<u8>>) -> Result<(WireId, bool), VaultDenied> {
        let Parts {
            core,
            access,
            new,
            target,
            guard,
            ..
        } = self.0;
        after_the_wait(&*guard)?;
        let new = new.ok_or_else(VaultDenied::no_access)?;
        let value = bridge::secret_in(&value);
        match target {
            Some(target) => core
                .input_for(&access, new, value, target)
                .await
                .map(|made| (made, true)),
            None => core
                .input(&access, new, value)
                .await
                .map(|made| (made, false)),
        }
        .map_err(|e| bridge::denied(&e))
    }
}

/// Pattern: Capability - the cancel of ONE waiting typed secret; held by the dialog that made it, so no id is looked up for a caller.
struct CancelInput {
    core: Rc<VaultCore>,
    id: fs_kernel_types::SecretId,
    /// Whether the secret waits for a module (an entry made at once has nothing to cancel).
    waiting: bool,
    /// The look at the peer: the cancel is a change.
    guard: Rc<dyn PeerGuard>,
}

#[async_trait(?Send)]
impl PendingSink for CancelInput {
    async fn cancel(self: Box<Self>) -> Result<(), VaultDenied> {
        after_the_wait(&*self.guard)?;
        if !self.waiting {
            return Err(VaultDenied::no_access());
        }
        self.core
            .cancel_input(self.id)
            .await
            .map_err(|e| bridge::denied(&e))
    }
}

/// Pattern: Strategy - the field of the NEW value of a rotation.
pub struct RotateSink(Parts);

impl RotateSink {
    /// The field of a rotation.
    #[must_use]
    pub fn new(parts: Parts) -> Self {
        Self(parts)
    }
}

#[async_trait(?Send)]
impl FieldSink for RotateSink {
    async fn submit(self: Box<Self>, value: WireSecret<Vec<u8>>) -> Result<WireId, VaultDenied> {
        let Parts {
            core,
            access,
            id,
            guard,
            ..
        } = self.0;
        after_the_wait(&*guard)?;
        let id = id.ok_or_else(VaultDenied::no_access)?;
        core.submit(&access, id, bridge::secret_in(&value))
            .await
            .map_err(|e| bridge::denied(&e))?;
        Ok(id)
    }
}
