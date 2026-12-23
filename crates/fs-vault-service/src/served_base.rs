//! `ServedAccess`: the object of one access (one resolved kind), its look at the peer and its power check. The calls themselves are in `served.rs`
//! (`impl VaultAccess for ServedAccess`), split off so that neither file reaches the length limit.
//!
//! Pattern: Proxy (Capability) - one access, for one resolved kind.

use std::cell::Cell;
use std::rc::Rc;

use fs_kernel_interfaces::vault::{AccessKind, VaultAction, VaultDenied};
use fs_kernel_types::SecretId as WireId;

use crate::shared::Shared;

/// Pattern: Proxy (Capability) - one access, for one resolved kind.
pub struct ServedAccess {
    pub(crate) shared: Shared,
    pub(crate) access: AccessKind,
    /// Set when this access is dropped: every lease it made ends with it.
    pub(crate) closed: Rc<Cell<bool>>,
}

impl ServedAccess {
    /// The access of one resolved kind.
    #[must_use]
    pub fn new(shared: Shared, access: AccessKind) -> Self {
        Self {
            shared,
            access,
            closed: Rc::new(Cell::new(false)),
        }
    }

    /// Before EVERY call (also `meta` and `list`: labels are Sensitive, review C4.1) the peer must still be the process and program that connected (an `exec`
    /// keeps the socket); the answer is a stranger's. Every call names its action here as its first line.
    pub(crate) fn looked(&self, _action: VaultAction) -> Result<(), VaultDenied> {
        if !self.shared.peer_guard.unchanged() {
            return Err(VaultDenied::no_access());
        }
        Ok(())
    }

    /// A kind without the power for `action` learns nothing: refused before any entry is looked at.
    pub(crate) fn power(&self, action: VaultAction) -> Result<(), VaultDenied> {
        self.looked(action)?;
        if self.access.may(action) {
            Ok(())
        } else {
            Err(VaultDenied::no_access())
        }
    }

    pub(crate) fn sink(
        &self,
        id: Option<WireId>,
        new: Option<fs_vault::NewEntry>,
    ) -> crate::field::Parts {
        crate::field::Parts {
            core: self.shared.core.clone(),
            access: self.access.clone(),
            id,
            new,
            target: None,
            guard: self.shared.peer_guard.clone(),
        }
    }
}

impl Drop for ServedAccess {
    fn drop(&mut self) {
        self.closed.set(true);
    }
}
