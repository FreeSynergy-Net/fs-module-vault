//! The secret field of a form, served: it takes ONE value and hands it to the core.
//!
//! Pattern: Strategy (the [`FieldSink`] inner object of the contract's `SecretField`; `submit` takes `self`, so a second value
//! does not compile). The value goes into the core at once and is never kept here.

use std::rc::Rc;

use async_trait::async_trait;
use fs_contract_types::{Secret as WireSecret, SecretId as WireId};
use fs_kernel_interfaces::vault::{AccessKind, FieldSink, VaultDenied};
use fs_vault::{NewEntry, VaultCore};

use crate::bridge;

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
        let Parts {
            core, access, new, ..
        } = self.0;
        let new = new.ok_or_else(VaultDenied::no_access)?;
        let made = core
            .input(&access, new, bridge::secret_in(&value))
            .await
            .map_err(|e| bridge::denied(&e))?;
        Ok(bridge::id_out(made))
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
            core, access, id, ..
        } = self.0;
        let id = id.ok_or_else(VaultDenied::no_access)?;
        core.submit(&access, bridge::id_in(&id), bridge::secret_in(&value))
            .await
            .map_err(|e| bridge::denied(&e))?;
        Ok(id)
    }
}
