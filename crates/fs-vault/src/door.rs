//! The doors of the vault: who asks, as objects of the interface contract, never as a program file.
//!
//! Pattern: Registry (the kinds `person-field` and `runner` of the contract, [`fs_kernel_interfaces::vault::AccessKinds`]) + Value
//! object ([`AccessName`]); a door is GIVEN by the host at `introduce`, the vault never reads who is at the door from the system.
//! A new kind of door is a new entry in the registry and touches nothing here.

pub use fs_kernel_interfaces::vault::{AccessKind, AccessKinds, AccessName, VaultSettings};
use fs_kernel_interfaces::vault::{EntryKind, VaultAction};
use fs_types::CheckedName;

use crate::audit::Action;
use crate::refusal::Refusal;

/// The one door every connection has before `introduce`, and every AI seat, run, step and description for ever: it may do nothing.
///
/// Pattern: Null Object.
#[must_use]
pub fn no_door() -> AccessKind {
    AccessKind::none()
}

/// The door-name an entry stores as its consent, parsed ONCE at the edge: only `runner:<module>` and
/// `field:<package>/<field>` are names. A program file, an interpreter (`program:python3`) or a path is `bad-input`.
///
/// # Errors
/// `BadInput`.
pub fn consent_name(text: &str) -> Result<AccessName, Refusal> {
    AccessName::parse(text).map_err(|_| Refusal::BadInput)
}

/// The kind of an entry as the contract names it; `None` for a kind the contract cannot name (it then runs with no door).
#[must_use]
pub fn entry_kind(text: &str) -> Option<EntryKind> {
    EntryKind::parse(text).ok()
}

impl Action {
    /// What a door must be able to do at all for this action (before any entry is looked at); `None` for the lock, which every
    /// connection may ask (it only closes), and for `introduce` (the host's act, decided by the catalog, not by a power).
    #[must_use]
    pub const fn power(self) -> Option<VaultAction> {
        Some(match self {
            Self::Generate => VaultAction::Generate,
            Self::Input => VaultAction::Input,
            Self::Lease | Self::Material => VaultAction::Lease,
            Self::Rotate | Self::Submit => VaultAction::Rotate,
            Self::Confirm => VaultAction::Confirm,
            Self::CancelRotate => VaultAction::CancelRotate,
            Self::Disable => VaultAction::Disable,
            Self::Enable => VaultAction::Enable,
            Self::Forget => VaultAction::Forget,
            Self::ShowOnce => VaultAction::ShowOnce,
            Self::Meta => VaultAction::Meta,
            Self::List => VaultAction::List,
            Self::Allow => VaultAction::Allow,
            Self::ChangeWay => VaultAction::ChangeWay,
            Self::ClaimInput => VaultAction::ClaimInput,
            // Cancel and expiry are the dialog's own capability and the vault's own clock, never a door's power.
            Self::CancelInput | Self::ExpireInput => VaultAction::Input,
            Self::Lock | Self::Introduce | Self::ProofPassphrase | Self::ProofOsPresence => {
                return None;
            }
        })
    }
}
